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
// Transport is deliberately not included: the caller sets
// `node.transmit = (frame) => reachedCount` (broadcast one frame to
// the neighbors in range; return how many neighbors it reached,
// or false/0 when it reached nobody) and feeds every received frame
// to `node.receive(frame)`. linkNodes() wires nodes together
// in-memory for tests and simulation. There is no radio here and no
// claim about radio behavior: frames crossing between nodes in the
// tests are simulation, not a field test.
//
// Honest limits of this round: no sending-side fragmentation and no
// reliable/bitmap ACKs, no routing tables (flooding only), no key
// rotation or revocation handling, no persistence (identity, inbox
// and queue live in memory), and fragment reassembly inherits the
// wire layer's minimal reassembler (no partial caps or expiry).
// Unsupported signed frames (ACK, rotation, revocation, route
// update) are dropped, not relayed.
//
// Node.js standard library only, like the wire layer.

import {
  createCipheriv,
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
  Packet,
  decodeBeacon,
  decodeCbor,
  encodeBeacon,
  encodeCbor,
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
    this._reassembler = new FragmentReassembler();
    this._linkedPeers = new Set();
    this._retrying = false;
  }

  // -- identity ------------------------------------------------------

  get shortId() {
    return this.nodeId.slice(0, 8);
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

  // -- presence beacons (SPEC section 4.4) ---------------------------

  sendBeacon() {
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
        removed.push(nodeId);
      }
    }
    return removed;
  }

  // The X25519 key learned from a neighbor's beacon, or null. The
  // key goes with the neighbor entry: an expired neighbor's key is
  // forgotten, so automatic encryption stops for a node that is gone
  // (the Python reference drops learned keys on prune the same way).
  knownEncryptionKey(nodeId) {
    this.pruneNeighbors();
    const info = this.neighbors.get(nodeId);
    return info ? Buffer.from(info.encryptionPubkey) : null;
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
    if (beacon.node_id === this.nodeId) return "beacon"; // own echo, not a neighbor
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
    // A new neighbor is the first chance to hand over whatever was
    // stored while nobody was in range (flooding: any neighbor can
    // carry it onward).
    if (!existing) this.retryPending();
    return "beacon";
  }

  // -- sending -------------------------------------------------------

  _createPacket(type, destination, payload) {
    const packet = new Packet({
      type,
      packet_id: randomBytes(16).toString("hex"),
      origin: this.nodeId,
      origin_pubkey: this.signingPubkey,
      destination,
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
    const reached = this._transmitFrame(encodePacket(packet));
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
    let payload;
    const explicit =
      options.recipientEncKey ?? options.encryptTo ?? null;
    const key =
      options.encrypt === false
        ? null
        : explicit !== null
          ? asKeyBytes(explicit, "recipientEncKey")
          : destination === BROADCAST_DESTINATION
            ? null
            : this.knownEncryptionKey(destination);
    payload = key
      ? encryptFor(key, text)
      : { encrypted: false, text };
    return this._send(this._createPacket("TEXT", destination, payload));
  }

  // SOS is a broadcast: every node delivers and relays it.
  sendSos(text) {
    return this._send(
      this._createPacket("SOS", BROADCAST_DESTINATION, { text }),
    );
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
  // "invalid", "dropped", "rate_limited", plus "beacon" for an
  // accepted presence beacon and "fragment" for a fragment whose
  // packet is not complete yet. Malformed or forged frames are
  // dropped silently — no reply, so as not to inform an attacker.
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
    if (typeof marker === "string" && marker.startsWith("RMP-"))
      return "dropped"; // ACK/rotation/revocation/route: not handled here
    return this._receivePacketBytes(frame);
  }

  _handleFragment(frame) {
    let completed;
    try {
      completed = this._reassembler.add(frame);
    } catch {
      return "invalid";
    }
    if (completed === null) return "fragment";
    // The signature is verified on the reassembled packet, never on
    // a single fragment.
    return this._receivePacketBytes(completed);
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

    const isMine = packet.destination === this.nodeId;
    const isBroadcast = packet.destination === BROADCAST_DESTINATION;
    if ((isMine || isBroadcast) && !alreadySeen) this._deliver(packet);
    if (isMine) return "delivered"; // reached its destination; no relay

    // Relay the flooded copy with one hop spent. With TTL 1 the
    // relayed copy carries TTL 0 and the next node drops it
    // unremembered, exactly as the Python router forwards it.
    const forwarded = new Packet({ ...packet, ttl: packet.ttl - 1 });
    const reached = this._transmitFrame(encodePacket(forwarded));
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
      else if (packet.destination === this.nodeId) {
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
        if (this._transmitFrame(encodePacket(packet)) > 0) {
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
