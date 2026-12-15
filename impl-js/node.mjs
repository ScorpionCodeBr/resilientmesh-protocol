// ResilientMesh Protocol (RMP) — JavaScript node.
//
// An independent node built on the wire layer in rmp.mjs, mirroring
// the Python reference node's core behavior (rmp/node.py,
// rmp/router.py, rmp/presence.py, rmp/limits.py) closely enough to
// join a mesh with it in simulation: signed presence beacons,
// neighbor discovery with the X25519 key for automatic end-to-end
// encryption, controlled-flooding relay with deduplication,
// per-origin rate limiting, fragment reassembly on receive, and a
// minimal in-memory store-and-forward queue.
//
// Transport is the caller's (transport.mjs provides an emulated
// medium and real loopback TCP): the caller sets
// `node.transmit = (frame) => reachedCount` (broadcast one frame to
// the neighbors in range; return how many neighbors it reached,
// or false/0 when it reached nobody) and feeds every received frame
// to `node.receive(frame)`. linkNodes() wires nodes together
// in-memory for tests and simulation. There is no radio here and no
// claim about radio behavior: frames crossing between nodes in the
// tests are simulation, not a field test.
//
// Key rotation and revocation (SPEC section 4.6) are handled like
// the Python reference: a signed rotation moves peers to the new
// address and encryption key (the retired address stays a delivery
// alias on the rotated node), a self- or trusted-official-signed
// revocation drops that origin's packets and beacons network-wide,
// and both frames flood once with TTL 5. A forged copy never poisons
// the flood deduplication: a frame is remembered only once the
// registry accepts it.
//
// Fragmentation and reliable delivery (SPEC sections 6.5-6.6) work
// like the Python reference: with `maxFrameBytes` set (200 for a
// LoRa-sized frame), an oversized packet is fragmented on send and
// on relay; the destination answers fragments addressed to it with
// signed bitmap ACKs — partial while incomplete, complete only
// after the reassembled packet verifies AND is delivered, an
// empty-bitmap reset when verification or delivery fails — and
// `sendTextReliable` resends only the unconfirmed fragments.
// ACKs flood back with per-signer deduplication (this node's
// transport is broadcast-only, so there are no routed-ACK
// breadcrumbs), and reassembly carries the reference's DoS limits
// (16 concurrent partials, 1 MB held, 60 s expiry on the node's
// clock). Transports live in transport.mjs (emulated medium and
// real loopback TCP, SPEC section 6). Honest limits: no routing
// tables (flooding only), no radio and no persistence (identity,
// inbox, queue and key registry live in memory). Route-update
// frames are dropped, not relayed.
//
// Node.js standard library only, like the wire layer.

import {
  createCipheriv,
  createHash,
  createDecipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
} from "node:crypto";

import {
  FragmentReassembler,
  MAX_FRAGMENT_BYTES,
  Packet,
  ackSigningBytes,
  decodeAck,
  decodeBeacon,
  decodeCbor,
  decodeFragment,
  decodeRevocation,
  decodeRotation,
  encodeAck,
  encodeBeacon,
  encodeCbor,
  encodeRevocation,
  encodeRotation,
  fragmentBytes,
  microsToIso,
  nodeIdFromPublicKey,
} from "./rmp.mjs";

export const DEFAULT_TTL = 5;
export const BROADCAST_DESTINATION = "*";
export const MAX_NEIGHBORS = 256;
export const NEIGHBOR_EXPIRY_MS = 90_000; // 3 missed 30 s beacon rounds
export const MAX_FUTURE_SKEW_MS = 300_000;
export const MAX_INBOX_MESSAGES = 1_000;
export const MAX_PENDING_PACKETS = 500;
export const MAX_SEEN_PACKETS = 10_000;
// Per-origin packet budget (SPEC section 4.5): 30 valid packets per
// minute, then a 5-minute block, as in rmp/limits.py.
export const RATE_LIMIT_PACKETS = 30;
export const RATE_LIMIT_WINDOW_MS = 60_000;
export const RATE_LIMIT_BLOCK_MS = 300_000;
const MAX_TRACKED_ORIGINS = 1_024;
const MAX_BEACON_NAME_LEN = 32;
// Key registry bounds (SPEC section 4.6, rmp/rotation.py + rmp/node.py).
export const MAX_ROTATIONS = 1_024;
export const MAX_REVOCATIONS = 1_024;
export const MAX_CONTACT_KEYS = 1_024;
const MAX_SEEN_ROTATIONS = 256;
// Fragment ACK bounds (SPEC section 6.6, rmp/ack.py + rmp/node.py).
export const MAX_TRACKED_PACKETS = 64;
const MAX_SEEN_ACKS = 1_000;
const MAX_COMPLETED_FRAGMENTS = 256;
const MAX_LAST_ACK_SENT = 256;
const MAX_SENT_PACKETS = 1_000;
export const DEFAULT_MAX_ATTEMPTS = 3;
const MAX_SEEN_REVOCATIONS = 256;
const MAX_RESOLVE_HOPS = 16;
const MAX_REASON_LEN = 32;

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const E2EE_INFO = Buffer.from("rmp-v1-e2ee", "utf8");

function rawPublicKey(keyObject) {
  return keyObject.export({ format: "der", type: "spki" }).subarray(-32);
}

function x25519PublicKey(raw) {
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(raw)]),
    format: "der",
    type: "spki",
  });
}

// X25519 ephemeral + HKDF-SHA256 (salt empty, which is the RFC 5869
// zero salt the Python reference's salt=None means) +
// ChaCha20-Poly1305 with the 16-byte tag appended to the ciphertext,
// exactly as rmp/crypto.py encrypt_for.
function encryptFor(recipientPubkey, text) {
  const ephemeral = generateKeyPairSync("x25519");
  const shared = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: x25519PublicKey(recipientPubkey),
  });
  const key = Buffer.from(
    hkdfSync("sha256", shared, Buffer.alloc(0), E2EE_INFO, 32),
  );
  const nonce = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, {
    authTagLength: 16,
  });
  const ciphertext = Buffer.concat([
    cipher.update(text, "utf8"),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  return {
    encrypted: true,
    ephemeral_pubkey: rawPublicKey(ephemeral.publicKey).toString("base64"),
    nonce: nonce.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

function asKeyBytes(value, what) {
  let bytes = null;
  if (value instanceof Uint8Array) bytes = Buffer.from(value);
  else if (typeof value === "string" && /^[0-9a-fA-F]{64}$/.test(value))
    bytes = Buffer.from(value, "hex");
  if (bytes === null || bytes.length !== 32)
    throw new TypeError(`${what} must be a 32-byte X25519 public key`);
  return bytes;
}

// The CBOR packet form spells packet_id/destination as raw bytes, so
// it only represents the canonical hex forms. Anything else (a JSON
// packet with a free-form id or destination) relays in JSON, where
// the signature still verifies: the signature covers the semantic
// fields, not the encoding.
function encodePacket(packet) {
  const cborFits =
    /^[0-9a-f]{32}$/.test(packet.packet_id) &&
    (packet.destination === BROADCAST_DESTINATION ||
      /^[0-9a-f]{64}$/.test(packet.destination));
  return cborFits
    ? packet.toCbor()
    : Buffer.from(packet.toJson(), "utf8");
}

export class MeshNode {
  constructor(options = {}) {
    const {
      name = "",
      now = () => Date.now(),
      transmit = null,
      onMessage = null,
      maxNeighbors = MAX_NEIGHBORS,
      maxInbox = MAX_INBOX_MESSAGES,
      maxPending = MAX_PENDING_PACKETS,
      maxFrameBytes = null,
      trustedOfficialKeys = [],
    } = options;
    for (const [what, cap] of [
      ["maxNeighbors", maxNeighbors],
      ["maxInbox", maxInbox],
      ["maxPending", maxPending],
    ]) {
      if (!Number.isInteger(cap) || cap < 1)
        throw new TypeError(`${what} must be a positive integer`);
    }
    this.name = name;
    this._now = now;
    this.transmit = transmit;
    this.onMessage = onMessage;
    this.maxNeighbors = maxNeighbors;
    this.maxInbox = maxInbox;
    this.maxPending = maxPending;
    // Largest frame the caller's transport carries (200 for LoRa);
    // null means frames are unbounded and packets go out whole.
    // Oversized packets fragment when this is set (SPEC 6.5).
    if (
      maxFrameBytes !== null &&
      (!Number.isInteger(maxFrameBytes) || maxFrameBytes < 1)
    )
      throw new TypeError("maxFrameBytes must be a positive integer or null");
    this.maxFrameBytes = maxFrameBytes;

    const signing = generateKeyPairSync("ed25519");
    const encryption = generateKeyPairSync("x25519");
    this._signingPrivateKey = signing.privateKey;
    this._encryptionPrivateKey = encryption.privateKey;
    this.signingPubkey = Buffer.from(rawPublicKey(signing.publicKey));
    this.encryptionPubkey = Buffer.from(rawPublicKey(encryption.publicKey));
    this.nodeId = nodeIdFromPublicKey(this.signingPubkey);

    this.inbox = []; // {packet, text} — text is the readable text or null
    this.inboxDropped = 0;
    this.neighbors = new Map(); // nodeId -> neighbor record (see _handleBeacon)
    this.pending = []; // store-and-forward queue: {packet, relay}
    this.pendingDropped = 0;

    this._beaconCounter = 0;
    this._seen = new Map(); // "origin:packet_id" -> best TTL processed, or null if originated here
    this._rate = new Map(); // origin -> {arrivals: [ms], blockedUntil: ms}
    this._reassembler = new FragmentReassembler({ now: this._now });
    this._linkedPeers = new Set();
    this._retrying = false;
    // Key registry (SPEC section 4.6): rotations old id -> new id,
    // signed revocations, unsigned local blocks, learned contact
    // keys, retired own addresses kept as delivery aliases, and the
    // trusted official signing keys (hex) whose revocations count.
    this._rotations = new Map();
    this._revocations = new Set();
    this._localBlocks = new Set();
    this._contactKeys = new Map(); // nodeId -> X25519 public key
    this._aliases = new Set();
    this._seenRotations = new Set();
    this._seenRevocations = new Set();
    this._revokedSelf = false;
    // Fragment ACK state (SPEC section 6.6): packets sent reliably
    // and what their destination confirmed, ACKs already forwarded,
    // completed packets' chunk hashes (late-duplicate full ACKs),
    // the last partial bitmap ACKed per packet, and packets this
    // node originated (their ACKs end here).
    this._ackTracker = new Map(); // packet_id -> {total, received:Set, destination, complete}
    this._seenAcks = new Set(); // "packet_id:bitmapHex:signerHex"
    this._completedFragments = new Map(); // "packet_id:total" -> [chunk hashes]
    this._lastAckSent = new Map(); // "packet_id:total" -> received key
    this._sentPacketIds = new Map(); // packet_id -> Set of destinations
    this.trustedOfficialKeys = new Set(
      [...trustedOfficialKeys].map((key) =>
        asKeyBytes(key, "trustedOfficialKeys").toString("hex"),
      ),
    );
  }

  // -- identity ------------------------------------------------------

  get shortId() {
    return this.nodeId.slice(0, 8);
  }

  // Follow the rotation chain from nodeId to the current address
  // (SPEC section 4.6). Unchanged when no rotation is known —
  // including the broadcast destination. A cycle or a chain longer
  // than MAX_RESOLVE_HOPS stops at the last id reached.
  resolve(nodeId) {
    const seen = new Set([nodeId]);
    let current = nodeId;
    for (let hop = 0; hop < MAX_RESOLVE_HOPS; hop++) {
      const next = this._rotations.get(current);
      if (next === undefined || seen.has(next)) return current;
      seen.add(next);
      current = next;
    }
    return current;
  }

  // True when nodeId is dead here: signed revocation, local block,
  // or it rotated into a revoked id. A revoked id never comes back.
  isRevoked(nodeId) {
    if (this._revocations.has(nodeId) || this._localBlocks.has(nodeId))
      return true;
    const resolved = this.resolve(nodeId);
    return this._revocations.has(resolved) || this._localBlocks.has(resolved);
  }

  // Block nodeId on this node only (no signature, no broadcast):
  // its packets and beacons are dropped and it is forgotten as a
  // neighbor, but nobody else is told. Returns true when newly
  // blocked, false when already blocked or revoked.
  revokeLocal(nodeId) {
    if (this.isRevoked(nodeId)) return false;
    this._localBlocks.add(nodeId);
    this.neighbors.delete(nodeId);
    this._contactKeys.delete(nodeId);
    return true;
  }

  _rememberContactKey(nodeId, key) {
    this._contactKeys.delete(nodeId); // refresh moves it to newest
    this._contactKeys.set(nodeId, Buffer.from(key));
    while (this._contactKeys.size > MAX_CONTACT_KEYS) {
      // A current neighbor's key is never evicted by a rotation
      // flood; only when every remembered key is a neighbor's does
      // the oldest go (rmp/node.py _remember_contact_key).
      let victim = null;
      for (const known of this._contactKeys.keys()) {
        if (!this.neighbors.has(known)) {
          victim = known;
          break;
        }
      }
      this._contactKeys.delete(victim ?? this._contactKeys.keys().next().value);
    }
  }

  // Retire this node's key and move to a fresh one (SPEC section
  // 4.6): the announcement is signed with the OLD key and carries
  // the new X25519 key, so peers follow and keep encrypting. The
  // old address stays a delivery alias and the beacon counter
  // restarts. Returns the announcement frame that was broadcast.
  rotateIdentity() {
    if (this._revokedSelf) throw new Error("cannot rotate a revoked identity");
    const signing = generateKeyPairSync("ed25519");
    const encryption = generateKeyPairSync("x25519");
    const fields = {
      old_pubkey: this.signingPubkey,
      new_pubkey: Buffer.from(rawPublicKey(signing.publicKey)),
      new_enc_pubkey: Buffer.from(rawPublicKey(encryption.publicKey)),
      timestamp_us: Math.floor(this._now()) * 1000,
      ttl: DEFAULT_TTL,
    };
    const signingBytes = encodeCbor(
      new Map([
        [1, "RMP-ROTATE"],
        [2, fields.old_pubkey],
        [3, fields.new_pubkey],
        [4, fields.new_enc_pubkey],
        [5, fields.timestamp_us],
      ]),
    );
    const frame = encodeRotation({
      ...fields,
      signature: cryptoSign(null, signingBytes, this._signingPrivateKey),
    });
    const oldNodeId = this.nodeId;
    if (this._applyRotation(decodeRotation(frame)) !== "applied")
      throw new Error("own rotation was rejected by the registry");
    this._aliases.add(oldNodeId);
    this.neighbors.delete(oldNodeId);
    this._contactKeys.delete(oldNodeId);
    this._signingPrivateKey = signing.privateKey;
    this._encryptionPrivateKey = encryption.privateKey;
    this.signingPubkey = fields.new_pubkey;
    this.encryptionPubkey = fields.new_enc_pubkey;
    this.nodeId = nodeIdFromPublicKey(this.signingPubkey);
    this._beaconCounter = 0;
    this._rememberSeen(this._seenRotations, `${oldNodeId}:${this.nodeId}`, MAX_SEEN_ROTATIONS);
    this._transmitFrame(frame);
    return frame;
  }

  _createRevocation(pubkey, reason) {
    const fields = {
      pubkey,
      revoker_pubkey: this.signingPubkey,
      reason: [...String(reason)].slice(0, MAX_REASON_LEN).join(""),
      timestamp_us: Math.floor(this._now()) * 1000,
      ttl: DEFAULT_TTL,
    };
    const signingBytes = encodeCbor(
      new Map([
        [1, "RMP-REVOKE"],
        [2, fields.pubkey],
        [3, fields.revoker_pubkey],
        [4, fields.reason],
        [5, fields.timestamp_us],
      ]),
    );
    return encodeRevocation({
      ...fields,
      signature: cryptoSign(null, signingBytes, this._signingPrivateKey),
    });
  }

  // Revoke this node's own key (SPEC section 4.6): broadcasts a
  // self-signed revocation and stops sending/beaconing. Permanent —
  // there is no un-revoke. Returns the revocation frame broadcast.
  revokeSelf(reason = "compromised") {
    if (this._revokedSelf) throw new Error("identity already revoked");
    const frame = this._createRevocation(this.signingPubkey, reason);
    if (this._applyRevocation(decodeRevocation(frame)) !== "applied")
      throw new Error("own revocation was rejected by the registry");
    this.trustedOfficialKeys.delete(this.signingPubkey.toString("hex"));
    this._revokedSelf = true;
    this._rememberSeen(this._seenRevocations, this.nodeId, MAX_SEEN_REVOCATIONS);
    this._transmitFrame(frame);
    return frame;
  }

  // Revoke another node's key with this node's signature (the
  // official-channel path of SPEC section 4.6): the frame counts
  // only at nodes that trust this key as an official key. Applied
  // locally too — an official does not keep hearing a key it just
  // revoked. Returns the revocation frame broadcast.
  revokeOther(pubkey, reason = "revoked by official") {
    const target = asKeyBytes(pubkey, "pubkey");
    if (target.equals(this.signingPubkey)) return this.revokeSelf(reason);
    if (this._revokedSelf)
      throw new Error("cannot send: this identity was revoked");
    const frame = this._createRevocation(target, reason);
    const revocation = decodeRevocation(frame);
    // Locally this node's own signature is trusted by definition.
    const trusted = new Set(this.trustedOfficialKeys);
    trusted.add(this.signingPubkey.toString("hex"));
    const result = this._applyRevocation(revocation, trusted);
    if (result !== "applied" && result !== "duplicate")
      throw new Error("own revocation was rejected by the registry");
    if (result === "applied") {
      this.neighbors.delete(revocation.node_id);
      this._contactKeys.delete(revocation.node_id);
      this.trustedOfficialKeys.delete(target.toString("hex"));
    }
    this._rememberSeen(this._seenRevocations, revocation.node_id, MAX_SEEN_REVOCATIONS);
    this._transmitFrame(frame);
    return frame;
  }

  _rememberSeen(set, key, cap) {
    set.delete(key);
    set.add(key);
    while (set.size > cap) set.delete(set.keys().next().value);
  }

  // Registry rules (rmp/rotation.py KeyRegistry): first valid
  // announcement wins, a revoked key cannot rotate, far-future
  // announcements are not credible.
  _applyRotation(announcement) {
    if (this._rotations.has(announcement.old_node_id)) return "duplicate";
    if (!announcement.verify()) return "bad-signature";
    if (announcement.timestamp_us > (this._now() + MAX_FUTURE_SKEW_MS) * 1000)
      return "future-timestamp";
    if (this.isRevoked(announcement.old_node_id)) return "revoked-origin";
    while (this._rotations.size >= MAX_ROTATIONS)
      this._rotations.delete(this._rotations.keys().next().value);
    this._rotations.set(announcement.old_node_id, announcement.new_node_id);
    return "applied";
  }

  _applyRevocation(revocation, trusted = this.trustedOfficialKeys) {
    if (this._revocations.has(revocation.node_id)) return "duplicate";
    if (!revocation.verify(trusted)) return "bad-signature";
    if (revocation.timestamp_us > (this._now() + MAX_FUTURE_SKEW_MS) * 1000)
      return "future-timestamp";
    while (this._revocations.size >= MAX_REVOCATIONS)
      this._revocations.delete(this._revocations.values().next().value);
    this._revocations.add(revocation.node_id);
    return "applied";
  }

  _handleRotation(frame) {
    let announcement;
    try {
      announcement = decodeRotation(frame);
    } catch {
      return "invalid";
    }
    const key = `${announcement.old_node_id}:${announcement.new_node_id}`;
    if (this._seenRotations.has(key)) return "rotation";
    const result = this._applyRotation(announcement);
    // Remembered for flood deduplication only once accepted, so a
    // forged copy racing ahead cannot poison the seen set and block
    // the genuine announcement (rmp/node.py _handle_rotation).
    if (result !== "applied" && result !== "duplicate") return "invalid";
    this._rememberSeen(this._seenRotations, key, MAX_SEEN_ROTATIONS);
    if (result !== "applied") return "rotation";
    this._contactKeys.delete(announcement.old_node_id);
    this._rememberContactKey(announcement.new_node_id, announcement.new_enc_pubkey);
    // A rotated official key moves the trust with it.
    const oldHex = announcement.old_pubkey.toString("hex");
    if (this.trustedOfficialKeys.delete(oldHex))
      this.trustedOfficialKeys.add(announcement.new_pubkey.toString("hex"));
    if (announcement.ttl > 1)
      this._transmitFrame(encodeRotation({ ...announcement, ttl: announcement.ttl - 1 }));
    return "rotation";
  }

  _handleRevocation(frame) {
    let revocation;
    try {
      revocation = decodeRevocation(frame);
    } catch {
      return "invalid";
    }
    if (this._seenRevocations.has(revocation.node_id)) return "revocation";
    const result = this._applyRevocation(revocation);
    if (result !== "applied" && result !== "duplicate") return "invalid";
    this._rememberSeen(this._seenRevocations, revocation.node_id, MAX_SEEN_REVOCATIONS);
    if (result !== "applied") return "revocation";
    this.neighbors.delete(revocation.node_id);
    this._contactKeys.delete(revocation.node_id);
    this.trustedOfficialKeys.delete(revocation.pubkey.toString("hex"));
    if (revocation.node_id === this.nodeId) this._revokedSelf = true;
    if (revocation.ttl > 1)
      this._transmitFrame(encodeRevocation({ ...revocation, ttl: revocation.ttl - 1 }));
    return "revocation";
  }

  // -- transport -----------------------------------------------------

  // Broadcast one frame through the caller's transmit callback.
  // Returns how many neighbors it reached: the callback's numeric
  // return, 1 for a truthy/undefined return, 0 when there is no
  // callback, it returns false/0/null, or it throws (a transport
  // that throws reached nobody the caller can count on).
  _transmitFrame(frame) {
    if (typeof this.transmit !== "function") return 0;
    let result;
    try {
      result = this.transmit(frame);
    } catch {
      return 0;
    }
    if (typeof result === "number") return Math.max(0, result);
    if (result === false || result === null) return 0;
    return 1;
  }

  // Transmit a packet, fragmenting it when it exceeds the frame cap
  // (SPEC section 6.5): the CBOR form is split, every fragment
  // carries the destination (unicast) and this version's TTL, and
  // the receiver reassembles before routing. Returns how many
  // neighbors the transmission reached (the best fragment count).
  _transmitPacket(packet) {
    const raw = encodePacket(packet);
    if (this.maxFrameBytes === null || raw.length <= this.maxFrameBytes)
      return this._transmitFrame(raw);
    let reached = 0;
    for (const fragment of fragmentBytes(packet.toCbor(), packet.packet_id, {
      maxBytes: this.maxFrameBytes,
      destination: packet.destination,
      ttl: packet.ttl,
    }))
      reached = Math.max(reached, this._transmitFrame(fragment));
    return reached;
  }

  // Remember a packet this node originated, so an ACK signed by its
  // destination ends here even without a tracker entry (bounded).
  _noteSent(packetId, destination) {
    let destinations = this._sentPacketIds.get(packetId);
    if (!destinations) {
      destinations = new Set();
      this._sentPacketIds.set(packetId, destinations);
      while (this._sentPacketIds.size > MAX_SENT_PACKETS)
        this._sentPacketIds.delete(this._sentPacketIds.keys().next().value);
    }
    destinations.add(destination);
  }

  // -- presence beacons (SPEC section 4.4) ---------------------------

  sendBeacon() {
    if (this._revokedSelf)
      throw new Error("cannot beacon: this identity was revoked");
    this._beaconCounter += 1;
    const fields = {
      signing_pubkey: this.signingPubkey,
      encryption_pubkey: this.encryptionPubkey,
      counter: this._beaconCounter,
      timestamp_us: Math.floor(this._now()) * 1000,
      name: [...this.name].slice(0, MAX_BEACON_NAME_LEN).join(""),
    };
    // The signature covers keys 1-6 as canonical CBOR, as in
    // rmp/presence.py Beacon.signing_bytes.
    const signingBytes = encodeCbor(
      new Map([
        [1, "RMP-BEACON"],
        [2, fields.signing_pubkey],
        [3, fields.encryption_pubkey],
        [4, fields.counter],
        [5, fields.timestamp_us],
        [6, fields.name],
      ]),
    );
    const frame = encodeBeacon({
      ...fields,
      signature: cryptoSign(null, signingBytes, this._signingPrivateKey),
    });
    // Beacons are presence, not messages: never queued, never relayed.
    this._transmitFrame(frame);
    return frame;
  }

  pruneNeighbors(nowMs = this._now()) {
    const removed = [];
    for (const [nodeId, info] of this.neighbors) {
      if (nowMs - info.lastSeenMs > NEIGHBOR_EXPIRY_MS) {
        this.neighbors.delete(nodeId);
        this._contactKeys.delete(nodeId);
        removed.push(nodeId);
      }
    }
    return removed;
  }

  // The X25519 key learned from a beacon or a rotation
  // announcement, following the rotation chain first, or null. A
  // neighbor's key is forgotten when the neighbor expires; a
  // rotation-learned key is a contact key and stays (bounded,
  // oldest forgotten first), as in the Python reference.
  knownEncryptionKey(nodeId) {
    this.pruneNeighbors();
    const resolved = this.resolve(nodeId);
    const info = this.neighbors.get(resolved);
    if (info) return Buffer.from(info.encryptionPubkey);
    const key = this._contactKeys.get(resolved);
    if (!key) return null;
    this._rememberContactKey(resolved, key); // using it refreshes its place
    return Buffer.from(key);
  }

  _handleBeacon(frame) {
    let beacon;
    try {
      beacon = decodeBeacon(frame);
    } catch {
      return "invalid";
    }
    if (
      beacon.counter < 1 ||
      beacon.timestamp_us <= 0 ||
      [...beacon.name].length > MAX_BEACON_NAME_LEN
    )
      return "invalid";
    if (beacon.node_id === this.nodeId || this._aliases.has(beacon.node_id))
      return "beacon"; // own echo (current or retired alias), not a neighbor
    if (this.isRevoked(beacon.node_id)) return "dropped";
    if (!beacon.verify()) return "invalid";
    const nowMs = this._now();
    // Clock-skew guard: a beacon from the far future is not credible.
    if (beacon.timestamp_us > (nowMs + MAX_FUTURE_SKEW_MS) * 1000)
      return "invalid";
    this.pruneNeighbors(nowMs);
    const existing = this.neighbors.get(beacon.node_id);
    // The counter is strictly increasing per node; anything else is a
    // replay of an old frame. (The Python reference also accepts a
    // restarted node's lower counter when its signed timestamp is
    // newer; this node keeps the stricter rule — an expired entry is
    // forgotten, so a restart is rediscovered within the expiry.)
    if (existing && beacon.counter <= existing.counter) return "invalid";
    if (!existing && this.neighbors.size >= this.maxNeighbors)
      return "dropped"; // table full: strangers wait, neighbors stay
    this.neighbors.delete(beacon.node_id); // refresh moves it to newest
    this.neighbors.set(beacon.node_id, {
      nodeId: beacon.node_id,
      signingPubkey: Buffer.from(beacon.signing_pubkey),
      encryptionPubkey: Buffer.from(beacon.encryption_pubkey),
      name: beacon.name,
      counter: beacon.counter,
      timestampUs: beacon.timestamp_us,
      lastSeenMs: nowMs,
    });
    this._rememberContactKey(beacon.node_id, beacon.encryption_pubkey);
    // A new neighbor is the first chance to hand over whatever was
    // stored while nobody was in range (flooding: any neighbor can
    // carry it onward).
    if (!existing) this.retryPending();
    return "beacon";
  }

  // -- sending -------------------------------------------------------

  _createPacket(type, destination, payload) {
    if (this._revokedSelf)
      throw new Error("cannot send: this identity was revoked");
    const packet = new Packet({
      type,
      packet_id: randomBytes(16).toString("hex"),
      origin: this.nodeId,
      origin_pubkey: this.signingPubkey,
      destination: this.resolve(destination),
      ttl: DEFAULT_TTL,
      timestamp: microsToIso(Math.floor(this._now()) * 1000),
      payload,
      signature: null,
    });
    packet.signature = cryptoSign(
      null,
      packet.signingBytes(),
      this._signingPrivateKey,
    );
    return packet;
  }

  // Originate a packet: mark it seen before transmitting (a copy
  // coming back through the mesh is a duplicate), and store it for
  // store-and-forward when the transmission reached nobody — the
  // origin is the one node that knows for certain it went nowhere.
  _send(packet) {
    this._remember(packet.origin, packet.packet_id, null);
    this._noteSent(packet.packet_id, packet.destination);
    const reached = this._transmitPacket(packet);
    if (reached === 0) this._queuePending(packet, false);
    return packet;
  }

  // Send a text message. Encrypted end to end when the recipient's
  // X25519 key is known — explicitly via options.recipientEncKey
  // (Buffer/Uint8Array/hex, out-of-band exchange) or learned from
  // the destination's beacon — and readable (signed, not
  // confidential) otherwise. options.encrypt === false forces the
  // readable form.
  sendText(destination, text, options = {}) {
    return this._send(
      this._createPacket(
        "TEXT",
        destination,
        this._textPayload(destination, text, options),
      ),
    );
  }

  // SOS is a broadcast: every node delivers and relays it.
  sendSos(text) {
    return this._send(
      this._createPacket("SOS", BROADCAST_DESTINATION, { text }),
    );
  }

  // Send a text with ACK and retransmission (SPEC section 6.6,
  // rmp/node.py send_text_reliable). Async because attempts wait
  // `ackWaitMs` (doubled each round) for ACKs to travel; on the
  // synchronous in-memory link they arrive during transmission.
  // Resolves to {packet, result} where result is
  // {packetId, delivered, attempts, fragmentsSent, missing, stored,
  // note}. Only a fragmented unicast packet takes the reliable
  // path; anything else is sent best-effort and the result says so.
  async sendTextReliable(destination, text, options = {}) {
    const packet = this._createPacket(
      "TEXT",
      destination,
      this._textPayload(destination, text, options),
    );
    const result = await this.sendReliable(packet, options);
    return { packet, result };
  }

  _textPayload(destination, text, options = {}) {
    const explicit = options.recipientEncKey ?? options.encryptTo ?? null;
    const key =
      options.encrypt === false
        ? null
        : explicit !== null
          ? asKeyBytes(explicit, "recipientEncKey")
          : destination === BROADCAST_DESTINATION
            ? null
            : this.knownEncryptionKey(destination);
    return key ? encryptFor(key, text) : { encrypted: false, text };
  }

  async sendReliable(packet, options = {}) {
    const {
      maxAttempts = DEFAULT_MAX_ATTEMPTS,
      ackWaitMs = 200,
      maxFrameBytes = this.maxFrameBytes ?? MAX_FRAGMENT_BYTES,
    } = options;
    const cbor = packet.toCbor();
    if (
      packet.destination === BROADCAST_DESTINATION ||
      cbor.length <= maxFrameBytes
    ) {
      this._send(packet);
      return {
        packetId: packet.packet_id,
        delivered: false,
        attempts: 0,
        fragmentsSent: 0,
        missing: [],
        stored: false,
        note:
          packet.destination === BROADCAST_DESTINATION
            ? "broadcast: sent best-effort, delivery unknown"
            : "packet fits one frame: sent best-effort, delivery unknown",
      };
    }
    const fragments = fragmentBytes(cbor, packet.packet_id, {
      maxBytes: maxFrameBytes,
      destination: packet.destination,
      ttl: packet.ttl,
    });
    const total = fragments.length;
    // The tracker entry exists before the first transmission: ACKs
    // can arrive synchronously while transmitting.
    this._remember(packet.origin, packet.packet_id, null);
    this._noteSent(packet.packet_id, packet.destination);
    while (this._ackTracker.size >= MAX_TRACKED_PACKETS)
      this._ackTracker.delete(this._ackTracker.keys().next().value);
    const tracker = {
      total,
      received: new Set(),
      destination: packet.destination,
      complete: false,
    };
    this._ackTracker.set(packet.packet_id, tracker);
    let fragmentsSent = 0;
    let attemptsUsed = 0;
    try {
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        attemptsUsed = attempt;
        const missing = [];
        for (let i = 0; i < total; i++)
          if (!tracker.received.has(i)) missing.push(i);
        if (missing.length === 0) break;
        for (const index of missing) this._transmitFrame(fragments[index]);
        fragmentsSent += missing.length;
        if (tracker.complete) break;
        if (attempt < maxAttempts && ackWaitMs > 0)
          await new Promise((resolve) =>
            setTimeout(resolve, ackWaitMs * 2 ** (attempt - 1)),
          );
      }
      if (tracker.complete)
        return {
          packetId: packet.packet_id,
          delivered: true,
          attempts: attemptsUsed,
          fragmentsSent,
          missing: [],
          stored: false,
          note: "",
        };
      const missing = [];
      for (let i = 0; i < total; i++)
        if (!tracker.received.has(i)) missing.push(i);
      // Give up cleanly: store-and-forward keeps the packet for a
      // later retryPending() instead of dropping it silently.
      const before = this.pending.length;
      this._queuePending(packet, false);
      return {
        packetId: packet.packet_id,
        delivered: false,
        attempts: attemptsUsed,
        fragmentsSent,
        missing,
        stored: this.pending.length > before,
        note: `gave up after ${maxAttempts} attempts; ${missing.length} of ${total} fragments unconfirmed`,
      };
    } finally {
      this._ackTracker.delete(packet.packet_id);
    }
  }

  // Decrypt an encrypted TEXT packet addressed to this node (throws
  // when it was not encrypted for this node or was altered), or
  // return the readable text of a plain one. Mirrors
  // rmp/node.py Node.decrypt_text.
  decryptText(packet) {
    const payload = packet.payload;
    if (!payload.encrypted)
      return typeof payload.text === "string" ? payload.text : "";
    const ephemeral = Buffer.from(payload.ephemeral_pubkey, "base64");
    const nonce = Buffer.from(payload.nonce, "base64");
    const ciphertext = Buffer.from(payload.ciphertext, "base64");
    if (ephemeral.length !== 32 || nonce.length !== 12 || ciphertext.length < 16)
      throw new Error("encrypted TEXT envelope has invalid field lengths");
    const shared = diffieHellman({
      privateKey: this._encryptionPrivateKey,
      publicKey: x25519PublicKey(ephemeral),
    });
    const key = Buffer.from(
      hkdfSync("sha256", shared, Buffer.alloc(0), E2EE_INFO, 32),
    );
    const decipher = createDecipheriv("chacha20-poly1305", key, nonce, {
      authTagLength: 16,
    });
    decipher.setAuthTag(ciphertext.subarray(-16));
    return Buffer.concat([
      decipher.update(ciphertext.subarray(0, -16)),
      decipher.final(),
    ]).toString("utf8");
  }

  // -- receiving -----------------------------------------------------

  // Feed one received frame (JSON packet, CBOR packet, beacon or
  // fragment). Returns what was done, with the Python router's
  // vocabulary: "delivered", "relayed", "stored", "duplicate",
  // "invalid", "dropped", "rate_limited", "revoked", plus "beacon"
  // for an accepted presence beacon, "rotation"/"revocation" for
  // accepted key announcements, "ack" for a fragment ACK recorded
  // or relayed, and "fragment" for a fragment whose packet is not
  // complete yet. Malformed or forged frames are dropped silently
  // — no reply, so as not to inform an attacker.
  receive(frame) {
    if (!(frame instanceof Uint8Array) || frame.length === 0)
      return "invalid";
    frame = Buffer.from(frame);
    if (frame[0] === 0x7b) return this._receivePacketBytes(frame); // "{": JSON
    let marker;
    try {
      const decoded = decodeCbor(frame);
      if (!(decoded instanceof Map)) return "invalid";
      marker = decoded.get(1);
    } catch {
      return "invalid";
    }
    if (marker === "RMP-BEACON") return this._handleBeacon(frame);
    if (marker === "RMP-FRAG") return this._handleFragment(frame);
    if (marker === "RMP-ROTATE") return this._handleRotation(frame);
    if (marker === "RMP-REVOKE") return this._handleRevocation(frame);
    if (marker === "RMP-ACK") return this._handleAck(frame);
    if (typeof marker === "string" && marker.startsWith("RMP-"))
      return "dropped"; // route update: not handled here
    return this._receivePacketBytes(frame);
  }

  // -- fragment ACKs (SPEC section 6.6) ------------------------------

  // Sign and broadcast an ACK for a fragmented packet addressed to
  // this node. Remembered first, so the copy that comes back
  // through the flood is not forwarded again by this node.
  _sendAck(packetId, total, received) {
    const ack = {
      packet_id: packetId,
      total,
      received,
      ttl: DEFAULT_TTL,
      signer_pubkey: this.signingPubkey,
    };
    ack.signature = cryptoSign(
      null,
      ackSigningBytes(ack),
      this._signingPrivateKey,
    );
    const frame = encodeAck(ack);
    const bitmap = decodeAck(frame).bitmap;
    this._rememberSeen(
      this._seenAcks,
      `${packetId}:${bitmap.toString("hex")}:${this.signingPubkey.toString("hex")}`,
      MAX_SEEN_ACKS,
    );
    this._transmitFrame(frame);
  }

  _sendResetAck(fragment) {
    // Empty bitmap: "my reassembly failed verification and was
    // discarded — retransmit everything" (rmp/node.py).
    this._lastAckSent.delete(`${fragment.packet_id}:${fragment.total}`);
    this._sendAck(fragment.packet_id, fragment.total, []);
  }

  // An ACK arrived: record it when it answers a packet this node
  // sent reliably, then flood it onward once — unless this node
  // originated the packet (its final recipient) or its TTL is
  // spent. Verification happens before remembering, so a forged ACK
  // cannot poison the flood deduplication and block the genuine
  // one: a relay verifies the signature against the signer key in
  // the frame and deduplicates per signer; the origin additionally
  // requires the signer to be the packet's destination. Completion
  // needs a single complete ACK — a union of partial bitmaps can
  // cover every index while no version ever verified — and an
  // empty bitmap is the destination's reset, clearing every
  // confirmation. Returns "ack" when recorded or relayed, "dropped"
  // for a duplicate/forged/spent ACK, "invalid" when malformed.
  _handleAck(frame) {
    let ack;
    try {
      ack = decodeAck(frame);
    } catch {
      return "invalid";
    }
    const tracker = this._ackTracker.get(ack.packet_id);
    if (tracker && ack.total === tracker.total && ack.verify(tracker.destination)) {
      if (ack.received.length === 0) {
        tracker.received.clear();
        tracker.complete = false;
      } else if (ack.received.length === ack.total) {
        tracker.received = new Set(ack.received);
        tracker.complete = true;
      } else {
        for (const index of ack.received) tracker.received.add(index);
      }
      return "ack"; // originated here and genuine: it ends here
    }
    // An ACK the tracker rejects may answer another origin's packet
    // reusing this id for a different destination — relayed below.
    // But one signed by a destination this node sent the id to ends
    // here even best-effort: this node is its final recipient.
    const signerId = nodeIdFromPublicKey(ack.signer_pubkey);
    if (this._sentPacketIds.get(ack.packet_id)?.has(signerId)) return "ack";
    if (!ack.verifySigner()) return "dropped"; // forged: unremembered
    const key = `${ack.packet_id}:${ack.bitmap.toString("hex")}:${ack.signer_pubkey.toString("hex")}`;
    if (this._seenAcks.has(key)) return "dropped";
    this._rememberSeen(this._seenAcks, key, MAX_SEEN_ACKS);
    if (ack.ttl <= 1) return "dropped"; // last hop
    this._transmitFrame(encodeAck({ ...ack, ttl: ack.ttl - 1 }));
    return "ack";
  }

  _handleFragment(frame) {
    let fragment;
    try {
      fragment = decodeFragment(frame);
    } catch {
      return "invalid"; // corrupt fragment: silently ignored
    }
    const mine =
      fragment.destination === this.nodeId ||
      this._aliases.has(fragment.destination);
    // Already have this packet? A resend whose complete ACK was
    // lost gets a full ACK instead of a new reassembly — but only
    // when the chunk really is a chunk of the completed packet
    // (the same id from another origin is a different packet; a
    // mismatching chunk drops the entry so a later coincidental
    // match cannot draw a complete ACK mid-stream).
    if (mine) {
      const key = `${fragment.packet_id}:${fragment.total}`;
      const chunkHashes = this._completedFragments.get(key);
      if (chunkHashes) {
        const hash = createHash("sha256").update(fragment.chunk).digest();
        if (chunkHashes[fragment.index]?.equals(hash)) {
          this._sendAck(
            fragment.packet_id,
            fragment.total,
            [...Array(fragment.total).keys()],
          );
          return "fragment";
        }
        this._completedFragments.delete(key);
      }
    }
    let completed;
    try {
      completed = this._reassembler.addWithChunks(frame);
    } catch {
      return "invalid";
    }
    if (completed === null) {
      // Partial: ACK what this version holds, only when the bitmap
      // changed, so a duplicate fragment draws no repeat ACK.
      if (mine) {
        const snapshot = this._reassembler.snapshot(fragment.packet_id, {
          total: fragment.total,
          destination: fragment.destination,
          ttl: fragment.ttl,
        });
        if (snapshot) {
          const key = `${fragment.packet_id}:${snapshot.total}`;
          const receivedKey = snapshot.received.join(",");
          if (this._lastAckSent.get(key) !== receivedKey) {
            this._sendAck(fragment.packet_id, snapshot.total, snapshot.received);
            this._lastAckSent.delete(key);
            this._lastAckSent.set(key, receivedKey);
            while (this._lastAckSent.size > MAX_LAST_ACK_SENT)
              this._lastAckSent.delete(this._lastAckSent.keys().next().value);
          }
        }
      }
      return "fragment";
    }
    if (mine)
      this._lastAckSent.delete(`${fragment.packet_id}:${fragment.total}`);
    let packet;
    try {
      packet = Packet.fromBytes(completed.packet);
    } catch {
      // Unparseable reassembly addressed here: a forged fragment
      // (valid CRC, wrong bytes) can do this — reset, so the sender
      // retransmits everything instead of trusting partial bitmaps.
      if (mine) this._sendResetAck(fragment);
      return "invalid";
    }
    // The signature is verified on the reassembled packet, never on
    // a single fragment. A completion addressed here is confirmed
    // only after the router delivered it (or a first copy did): a
    // verified packet can still be dropped here — rate limit,
    // revoked origin — and confirming it would report a delivery
    // that never happened. Anything else gets the reset. A TTL-0
    // completion is a dead copy, not a poisoning: no ACK, no reset,
    // not remembered, so a later live version still arrives.
    const addressedHere =
      packet.destination === this.nodeId ||
      this._aliases.has(packet.destination);
    if (addressedHere && packet.ttl > 0) {
      const result = this._handlePacket(packet);
      if (result === "delivered" || result === "duplicate") {
        const key = `${packet.packet_id}:${fragment.total}`;
        this._completedFragments.delete(key);
        this._completedFragments.set(
          key,
          completed.chunks.map((chunk) =>
            createHash("sha256").update(chunk).digest(),
          ),
        );
        while (this._completedFragments.size > MAX_COMPLETED_FRAGMENTS)
          this._completedFragments.delete(
            this._completedFragments.keys().next().value,
          );
        this._sendAck(
          packet.packet_id,
          fragment.total,
          [...Array(fragment.total).keys()],
        );
      } else {
        this._sendResetAck(fragment);
      }
      return result;
    }
    return this._handlePacket(packet);
  }

  _receivePacketBytes(frame) {
    let packet;
    try {
      packet = Packet.fromBytes(frame);
    } catch {
      return "invalid";
    }
    return this._handlePacket(packet);
  }

  // Controlled flooding, mirroring rmp/router.py Router.handle —
  // including its order of checks, which is load-bearing:
  // deduplication first, then the TTL-0 drop WITHOUT remembering (a
  // dead copy must not poison a later live copy of the same packet),
  // then validity, then the per-origin rate limit, and only then is
  // the packet remembered.
  _handlePacket(packet) {
    // Packets from a revoked origin are dropped before anything
    // else: not delivered, not relayed, not stored (SPEC 4.6).
    if (this.isRevoked(packet.origin)) return "revoked";
    const key = `${packet.origin}:${packet.packet_id}`;
    const alreadySeen = this._seen.has(key);
    const bestTtl = this._seen.get(key);
    // A copy with more hops left than the best copy already
    // processed is processed again (relayed further): hearing a
    // packet first via a long detour must not starve the nodes
    // behind this one. The application still gets it only once.
    // A packet originated here (best TTL null) is always a duplicate.
    if (alreadySeen && (bestTtl === null || packet.ttl <= bestTtl))
      return "duplicate";
    if (packet.ttl === 0) return "dropped";
    if (packet.ttl < 0 || packet.ttl > DEFAULT_TTL) return "invalid";
    if (!packet.verify()) return "invalid"; // origin/key mismatch or bad signature
    // Only validly signed packets count against an origin's budget,
    // and a better-TTL copy of an already-processed packet is not
    // charged again: the origin already paid for it once.
    if (!alreadySeen && !this._rateCheck(packet.origin))
      return "rate_limited";
    this._remember(packet.origin, packet.packet_id, packet.ttl);

    const isMine =
      packet.destination === this.nodeId ||
      this._aliases.has(packet.destination);
    const isBroadcast = packet.destination === BROADCAST_DESTINATION;
    if ((isMine || isBroadcast) && !alreadySeen) this._deliver(packet);
    if (isMine) return "delivered"; // reached its destination; no relay

    // Relay the flooded copy with one hop spent. With TTL 1 the
    // relayed copy carries TTL 0 and the next node drops it
    // unremembered, exactly as the Python router forwards it.
    const forwarded = new Packet({ ...packet, ttl: packet.ttl - 1 });
    const reached = this._transmitPacket(forwarded);
    // Store-and-forward: a unicast relay that reached nobody is
    // kept for the next neighbor. (The transmit contract reports
    // how many neighbors were reached, not which, so "somebody
    // heard it" is where this node's responsibility ends; the
    // Python router can also store when the destination itself was
    // not among those reached.) Broadcasts are not stored by a
    // relay — the origin stores its own when nobody heard it.
    if (!isBroadcast && reached === 0) {
      this._queuePending(packet, true);
      return "stored";
    }
    return "relayed";
  }

  _deliver(packet) {
    let text = null;
    if (packet.type === "TEXT") {
      if (!packet.payload.encrypted)
        text = typeof packet.payload.text === "string" ? packet.payload.text : null;
      else if (
        packet.destination === this.nodeId ||
        this._aliases.has(packet.destination)
      ) {
        try {
          text = this.decryptText(packet);
        } catch {
          text = null; // delivered, but not readable by this node
        }
      }
    } else if (
      (packet.type === "SOS" || packet.type === "BROADCAST") &&
      typeof packet.payload.text === "string"
    ) {
      text = packet.payload.text;
    }
    const entry = { packet, text };
    this.inbox.push(entry);
    while (this.inbox.length > this.maxInbox) {
      this.inbox.shift();
      this.inboxDropped += 1;
    }
    if (this.onMessage) this.onMessage(entry);
  }

  // -- deduplication and rate limiting -------------------------------

  _remember(origin, packetId, bestTtl) {
    const key = `${origin}:${packetId}`;
    if (this._seen.has(key)) {
      // A better-TTL copy raises the recorded best; an originated
      // packet (null) stays a permanent duplicate.
      const current = this._seen.get(key);
      if (current !== null && bestTtl !== null && bestTtl > current)
        this._seen.set(key, bestTtl);
      return;
    }
    while (this._seen.size >= MAX_SEEN_PACKETS)
      this._seen.delete(this._seen.keys().next().value); // oldest forgotten
    this._seen.set(key, bestTtl);
  }

  // Sliding-window budget per origin (rmp/limits.py): the packet
  // that crosses the budget blocks the origin, and blocked packets
  // are not counted, so the window is not extended forever.
  _rateCheck(origin) {
    const nowMs = this._now();
    let entry = this._rate.get(origin);
    if (entry && nowMs < entry.blockedUntil) {
      this._rate.delete(origin); // still active: refresh its place
      this._rate.set(origin, entry);
      return false;
    }
    if (!entry) {
      while (this._rate.size >= MAX_TRACKED_ORIGINS) {
        // Forget the least recently active origin that is not
        // blocked; a block is the limiter's whole answer to a
        // flooder and must not be evictable by fresh identities.
        let victim = null;
        for (const [candidate, state] of this._rate) {
          if (nowMs >= state.blockedUntil) {
            victim = candidate;
            break;
          }
        }
        this._rate.delete(victim ?? this._rate.keys().next().value);
      }
      entry = { arrivals: [], blockedUntil: 0 };
    } else {
      this._rate.delete(origin);
    }
    this._rate.set(origin, entry);
    entry.arrivals = entry.arrivals.filter(
      (t) => t > nowMs - RATE_LIMIT_WINDOW_MS,
    );
    if (entry.arrivals.length >= RATE_LIMIT_PACKETS) {
      entry.blockedUntil = nowMs + RATE_LIMIT_BLOCK_MS;
      return false;
    }
    entry.arrivals.push(nowMs);
    return true;
  }

  // -- store-and-forward ---------------------------------------------

  _queuePending(packet, relay) {
    const key = `${packet.origin}:${packet.packet_id}`;
    if (this.pending.some((e) => `${e.packet.origin}:${e.packet.packet_id}` === key))
      return;
    this.pending.push({ packet, relay });
    while (this.pending.length > this.maxPending) {
      this.pending.shift(); // oldest forgotten first, and counted
      this.pendingDropped += 1;
    }
  }

  // Retry every stored packet (called when a new neighbor's beacon
  // arrives, and callable directly). Originated packets go out at
  // their original TTL; relayed packets go out with one hop spent,
  // as they would have. Returns the packet_ids that reached at
  // least one neighbor; the rest stay queued.
  retryPending() {
    if (this._retrying) return [];
    this._retrying = true;
    try {
      const sent = [];
      for (const entry of [...this.pending]) {
        const packet = entry.relay
          ? new Packet({ ...entry.packet, ttl: entry.packet.ttl - 1 })
          : entry.packet;
        if (this._transmitPacket(packet) > 0) {
          this.pending.splice(this.pending.indexOf(entry), 1);
          sent.push(entry.packet.packet_id);
        }
      }
      return sent;
    } finally {
      this._retrying = false;
    }
  }
}

// Wire two nodes together in-memory: each one's transmit delivers
// the frame to the other (and to any other linked peer) and reports
// how many peers it reached. This is the simulated medium for tests
// — synchronous, lossless, no radio. It owns both nodes' transmit
// callbacks; setting transmit manually afterwards replaces the link.
export function linkNodes(a, b) {
  a._linkedPeers.add(b);
  b._linkedPeers.add(a);
  for (const node of [a, b]) {
    node.transmit = (frame) => {
      let reached = 0;
      for (const peer of node._linkedPeers) {
        peer.receive(frame);
        reached += 1;
      }
      return reached;
    };
  }
}

export function unlinkNodes(a, b) {
  a._linkedPeers.delete(b);
  b._linkedPeers.delete(a);
}
