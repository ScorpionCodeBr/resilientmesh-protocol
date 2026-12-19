// Node-behavior suite for the JavaScript implementation
// (impl-js/node.mjs): beacons and neighbor discovery, automatic
// E2EE, controlled-flooding relay, deduplication, TTL handling,
// forged/replayed frame rejection, SOS broadcast, fragment
// reassembly on receive, rate limiting, inbox/queue caps,
// store-and-forward, distance-vector routing (SPEC section
// 4.7: feasibility, retractions, ETX link costs, routed unicast
// and fragments over the emulated medium), routed ACK
// breadcrumbs (SPEC section 6.6), and persistence
// (identity PEM + store JSON files, restart survival) — all in
// simulation over
// the in-memory link helper and the emulated medium, no radio
// involved. Cross-implementation exchange with the Python
// reference lives in tests/test_js_interop.py.
//
// Run: node impl-js/test-node.mjs   (exit code 0 = all checks passed)

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  sign as cryptoSign,
} from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { Identity, loadOrCreateIdentity } from "./identity.mjs";
import {
  MAX_ACK_BREADCRUMBS,
  MAX_DELIVERED_PAYMENT_INTENTS,
  MAX_INBOX_BYTES,
  MAX_PACKET_BYTES,
  MAX_PAYMENT_AMOUNT_CENTS,
  MAX_PAYMENT_MEMO_BYTES,
  MAX_SEEN_PACKETS,
  MAX_TRACKED_PACKETS,
  MAX_TRACKED_ORIGINS,
  MIN_BEACON_GAP_MS,
  MeshNode,
  RATE_LIMIT_BLOCK_MS,
  RATE_LIMIT_PACKETS,
  RATE_LIMIT_WINDOW_MS,
  linkNodes,
  unlinkNodes,
} from "./node.mjs";
import {
  DEFAULT_MAX_STORE_BYTES,
  PacketStore,
  storeLoadCapBytes,
  storeLoadEntryCaps,
} from "./store.mjs";
import {
  INFINITY_METRIC,
  LINK_COST,
  MAX_LINK_COST,
  RouteTable,
  decodeRouteUpdate,
  encodeRouteUpdate,
  isRouteUpdate,
  linkCostForQuality,
  signRouteUpdate,
} from "./routing.mjs";
import { SimulatedMedium, TcpNodeLink, WIFI_DIRECT } from "./transport.mjs";
import {
  CborFloat,
  MAX_FRAGMENTED_PACKET_BYTES,
  Packet,
  REASSEMBLY_MAX_CONCURRENT,
  REASSEMBLY_MAX_TOTAL_BYTES,
  REASSEMBLY_TIMEOUT_MS,
  canonicalJson,
  decodeAck,
  decodeBeacon,
  decodeCbor,
  decodeFragment,
  decodeRevocation,
  decodeRotation,
  encodeAck,
  encodeBeacon,
  encodeCbor,
  encodeFragment,
  encodeRevocation,
  encodeRotation,
  fragmentBytes,
  verifySignature,
} from "./rmp.mjs";

let checks = 0;
function check(name, fn) {
  fn();
  checks++;
  console.log(`ok ${checks} - ${name}`);
}

// A node whose transmit captures frames instead of delivering them,
// reporting one neighbor reached so nothing is queued.
function capturingNode(options = {}) {
  const node = new MeshNode(options);
  const frames = [];
  node.transmit = (frame) => {
    frames.push(Buffer.from(frame));
    return 1;
  };
  return { node, frames };
}

// One ttl_proof chain step, computed here from the contract
// (first 16 bytes of SHA-256) rather than through the code
// under test, so the checks below are an independent oracle.
function ttlStep(value) {
  return Buffer.from(
    createHash("sha256").update(value).digest().subarray(0, 16),
  );
}

function advanceProof(proof, steps) {
  let value = Buffer.from(proof);
  for (let i = 0; i < steps; i++) value = ttlStep(value);
  return value;
}

// The same signed packet as a genuine copy at a lower TTL: the
// proof advances one step per hop spent, as a relay's
// forwarded() would leave it. Asking for a higher TTL keeps
// the proof as it is — that is an inflated copy, and invalid.
function withTtl(frame, ttl) {
  const packet = Packet.fromBytes(frame);
  const ttl_proof =
    ttl < packet.ttl
      ? advanceProof(packet.ttl_proof, packet.ttl - ttl)
      : packet.ttl_proof;
  return new Packet({ ...packet, ttl, ttl_proof }).toCbor();
}

check("beacon teaches the neighbor and its encryption key; text auto-encrypts", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  a.sendBeacon();
  b.sendBeacon();
  assert.deepEqual([...a.neighbors.keys()], [b.nodeId]);
  assert.deepEqual([...b.neighbors.keys()], [a.nodeId]);
  assert.ok(a.knownEncryptionKey(b.nodeId).equals(b.encryptionPubkey));
  const packet = a.sendText(b.nodeId, "hello B");
  assert.equal(packet.payload.encrypted, true);
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, "hello B");
  assert.equal(b.inbox[0].packet.origin, a.nodeId);
});

check("multi-hop: B relays an encrypted text it cannot read, C decrypts", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  linkNodes(a, b);
  linkNodes(b, c);
  a.sendBeacon();
  b.sendBeacon();
  c.sendBeacon();
  // A and C are not neighbors and beacons are never relayed, so A
  // never learned C's key from a beacon: the explicit out-of-band
  // key is what encrypts this, as in the Python API.
  assert.equal(a.knownEncryptionKey(c.nodeId), null);
  const packet = a.sendText(c.nodeId, "secret for C", {
    recipientEncKey: c.encryptionPubkey,
  });
  assert.equal(packet.payload.encrypted, true);
  assert.equal(b.inbox.length, 0); // relayed, not delivered to B
  assert.equal(c.inbox.length, 1);
  assert.equal(c.inbox[0].text, "secret for C");
  assert.throws(() => b.decryptText(packet));
  // Without any key the text travels readable, still signed.
  const plain = a.sendText(c.nodeId, "readable");
  assert.equal(plain.payload.encrypted, false);
  assert.equal(c.inbox[1].text, "readable");
});

check("duplicate copies are dropped; a better-TTL copy relays again", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const { node: b, frames: relayed } = capturingNode({ name: "B" });
  const elsewhere = new MeshNode({ name: "D" });
  a.sendText(elsewhere.nodeId, "for D");
  // First heard via a long detour (TTL 3), then via the short path
  // (TTL 5): the second copy must relay again or the branch behind
  // B starves. A third copy at TTL 5 is a plain duplicate.
  assert.equal(b.receive(withTtl(frames[0], 3)), "relayed");
  assert.equal(b.receive(frames[0]), "relayed");
  assert.equal(b.receive(frames[0]), "duplicate");
  assert.equal(relayed.length, 2);
  assert.equal(Packet.fromBytes(relayed[0]).ttl, 2);
  assert.equal(Packet.fromBytes(relayed[1]).ttl, 4);
  assert.equal(b.inbox.length, 0);
});

check("TTL 0 is dropped unremembered; absurd TTLs are invalid", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  a.sendText(b.nodeId, "still alive");
  assert.equal(b.receive(withTtl(frames[0], 0)), "dropped");
  assert.equal(b.inbox.length, 0);
  // The dead copy did not poison the live one.
  assert.equal(b.receive(frames[0]), "delivered");
  assert.equal(b.inbox[0].text, "still alive");
  const { node: a2, frames: frames2 } = capturingNode({ name: "A2" });
  a2.sendText(b.nodeId, "too far");
  assert.equal(b.receive(withTtl(frames2[0], 6)), "invalid");
  assert.equal(b.receive(withTtl(frames2[0], -1)), "invalid");
  assert.equal(b.inbox.length, 1);
});

check("TTL 1 relay is dropped, never stored or reported delivered", () => {
  // TTL is the maximum number of transmissions and a TTL-0 copy
  // is dropped without delivery, so relaying a TTL-1 copy could
  // only send a dead TTL-0 copy. Every frame a watched node
  // transmits, flooded or directed, is recorded, so "no onward
  // frame" is observed on the wire, not inferred from a status.
  const watch = (node) => {
    const frames = [];
    const transmit = node.transmit;
    const transmitTo = node.transmitTo;
    node.transmit = (frame, ...rest) => {
      frames.push(Buffer.from(frame));
      return transmit(frame, ...rest);
    };
    if (typeof transmitTo === "function")
      node.transmitTo = (frame, ...rest) => {
        frames.push(Buffer.from(frame));
        return transmitTo(frame, ...rest);
      };
    return frames;
  };

  // (a) A TTL-1 unicast for someone else, with the destination
  // itself linked and in range: dropped, not relayed, not stored,
  // and no frame leaves the relay for it.
  {
    const { node: a, frames } = capturingNode({ name: "A" });
    const relay = new MeshNode({ name: "relay" });
    const destination = new MeshNode({ name: "D" });
    linkNodes(relay, destination);
    const sentFrames = watch(relay);
    a.sendText(destination.nodeId, "one hop too few");
    assert.equal(relay.receive(withTtl(frames[0], 1)), "dropped");
    assert.equal(destination.inbox.length, 0);
    assert.equal(relay.store.size, 0);
    assert.equal(relay.pending.length, 0);
    assert.equal(sentFrames.length, 0);
    // The dead copy stays remembered at its best TTL, so a later
    // copy with more hops left still relays and arrives.
    assert.equal(relay.receive(withTtl(frames[0], 2)), "relayed");
    assert.deepEqual(
      destination.inbox.map((entry) => entry.text),
      ["one hop too few"],
    );
  }

  // (b) A TTL-1 broadcast is delivered locally, once, and not
  // flooded onward as a dead copy.
  {
    const { node: a, frames } = capturingNode({ name: "A" });
    const relay = new MeshNode({ name: "relay" });
    const peer = new MeshNode({ name: "peer" });
    linkNodes(relay, peer);
    const sentFrames = watch(relay);
    a.sendSos("last hop SOS");
    assert.equal(relay.receive(withTtl(frames[0], 1)), "delivered");
    assert.deepEqual(
      relay.inbox.map((entry) => entry.text),
      ["last hop SOS"],
    );
    assert.equal(peer.inbox.length, 0);
    assert.equal(relay.store.size, 0);
    assert.equal(sentFrames.length, 0);
  }

  // (c) A TTL-1 unicast addressed to this node still delivers:
  // the last hop was spent reaching it.
  {
    const { node: a, frames } = capturingNode({ name: "A" });
    const destination = new MeshNode({ name: "D" });
    const peer = new MeshNode({ name: "peer" });
    linkNodes(destination, peer);
    const sentFrames = watch(destination);
    a.sendText(destination.nodeId, "arrived on the last hop");
    assert.equal(destination.receive(withTtl(frames[0], 1)), "delivered");
    assert.deepEqual(
      destination.inbox.map((entry) => entry.text),
      ["arrived on the last hop"],
    );
    assert.equal(sentFrames.length, 0);
  }

  // (d) A legacy store can still hold a TTL-1 relay copy (the
  // router used to store one). Retrying it with the destination
  // reachable removes it honestly: no frame, and its id is never
  // reported as sent.
  {
    const { node: a, frames } = capturingNode({ name: "A" });
    const relay = new MeshNode({ name: "relay" });
    const destination = new MeshNode({ name: "D" });
    linkNodes(relay, destination);
    const sentFrames = watch(relay);
    const packet = a.sendText(destination.nodeId, "legacy dead relay");
    relay.store.add(Packet.fromBytes(withTtl(frames[0], 1)));
    assert.equal(relay.store.size, 1);
    const sent = relay.retryPending();
    assert.equal(sent.includes(packet.packet_id), false);
    assert.deepEqual(sent, []);
    assert.equal(relay.store.size, 0);
    assert.equal(destination.inbox.length, 0);
    assert.equal(sentFrames.length, 0);
  }

  // (e) Control: a TTL-2 relay still spends one hop and delivers
  // to the destination in range, at TTL 1.
  {
    const { node: a, frames } = capturingNode({ name: "A" });
    const relay = new MeshNode({ name: "relay" });
    const destination = new MeshNode({ name: "D" });
    linkNodes(relay, destination);
    const sentFrames = watch(relay);
    a.sendText(destination.nodeId, "two hops are enough");
    assert.equal(relay.receive(withTtl(frames[0], 2)), "relayed");
    assert.deepEqual(
      destination.inbox.map((entry) => entry.text),
      ["two hops are enough"],
    );
    assert.equal(sentFrames.length, 1);
    assert.equal(Packet.fromBytes(sentFrames[0]).ttl, 1);
    assert.equal(relay.store.size, 0);
  }

  // An own TTL-1 copy in the store is not a dead relay: it still
  // goes out at TTL 1, delivers to a neighbor in range, and is
  // honestly reported sent.
  {
    const { node: sender, frames } = capturingNode({ name: "sender" });
    const destination = new MeshNode({ name: "D" });
    const packet = sender.sendText(destination.nodeId, "my last hop");
    sender.store.add(Packet.fromBytes(withTtl(frames[0], 1)));
    linkNodes(sender, destination);
    const sentFrames = watch(sender);
    assert.deepEqual(sender.retryPending(), [packet.packet_id]);
    assert.deepEqual(
      destination.inbox.map((entry) => entry.text),
      ["my last hop"],
    );
    assert.equal(sentFrames.length, 1);
    assert.equal(Packet.fromBytes(sentFrames[0]).ttl, 1);
    assert.equal(sender.store.size, 0);
  }
});

check("inflated TTL copy is invalid; genuine copy relays with advanced proof", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const { node: b, frames: relayed } = capturingNode({ name: "B" });
  const elsewhere = new MeshNode({ name: "D" });
  const sent = a.sendText(elsewhere.nodeId, "for D");
  // The genuine copy after three hops: TTL 2, proof advanced
  // three steps from the seed. The inflated copy claims TTL 5
  // on that same proof — the signature still verifies over the
  // signed fields, but the chain does not authenticate TTL 5.
  const genuine = withTtl(frames[0], 2);
  const genuinePacket = Packet.fromBytes(genuine);
  assert.deepEqual(
    genuinePacket.ttl_proof,
    advanceProof(sent.ttl_proof, 3),
  );
  const inflated = new Packet({ ...genuinePacket, ttl: 5 }).toCbor();
  assert.equal(new Packet({ ...genuinePacket, ttl: 5 }).verify(), false);
  assert.throws(() => Packet.fromBytes(inflated), /ttl_proof/);
  // Invalid before everything: not delivered, relayed, stored,
  // remembered, charged to the origin, or noted as a neighbor.
  assert.equal(b.receive(inflated, a.nodeId), "invalid");
  assert.equal(b.inbox.length, 0);
  assert.equal(relayed.length, 0);
  assert.equal(b.pending.length, 0);
  assert.equal(b._seen.size, 0);
  assert.equal(b._rate.size, 0);
  assert.deepEqual(b.heardNeighbors, []);
  // The genuine copy was not poisoned by the inflated one: it
  // relays at TTL 1 with the proof advanced one more step.
  assert.equal(b.receive(genuine), "relayed");
  assert.equal(relayed.length, 1);
  const relayedPacket = Packet.fromBytes(relayed[0]);
  assert.equal(relayedPacket.ttl, 1);
  assert.deepEqual(
    relayedPacket.ttl_proof,
    advanceProof(genuinePacket.ttl_proof, 1),
  );
  assert.equal(relayedPacket.verify(), true);
  // forwarded() owns a fresh proof buffer: mutating the
  // forwarded copy's proof leaves the original untouched.
  const forwarded = genuinePacket.forwarded();
  assert.notEqual(forwarded.ttl_proof, genuinePacket.ttl_proof);
  forwarded.ttl_proof[0] ^= 0xff;
  assert.deepEqual(
    genuinePacket.ttl_proof,
    advanceProof(sent.ttl_proof, 3),
  );
});

check("ttl_proof wire form is mandatory and exact in JSON and CBOR", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const packet = a.sendText(b.nodeId, "proof on the wire");
  // JSON: the exact field set, ttl_proof canonical base64 of
  // exactly 16 bytes.
  const dict = packet.toDict();
  assert.equal(
    Buffer.from(dict.ttl_proof, "base64").length,
    16,
  );
  assert.deepEqual(
    Packet.fromBytes(Buffer.from(packet.toJson(), "utf8")).ttl_proof,
    packet.ttl_proof,
  );
  const jsonVariant = (mutate) => {
    const variant = { ...dict };
    mutate(variant);
    return Buffer.from(JSON.stringify(variant), "utf8");
  };
  assert.throws(
    () => Packet.fromBytes(jsonVariant((v) => delete v.ttl_proof)),
    /missing field ttl_proof/,
  );
  assert.throws(
    () => Packet.fromBytes(jsonVariant((v) => (v.extra = 1))),
    /unknown field extra/,
  );
  assert.throws(
    () =>
      Packet.fromBytes(
        jsonVariant((v) => (v.ttl_proof = `${v.ttl_proof}=`)),
      ),
    /not canonical base64/,
  );
  assert.throws(
    () =>
      Packet.fromBytes(
        jsonVariant(
          (v) => (v.ttl_proof = Buffer.alloc(15).toString("base64")),
        ),
      ),
    /ttl_proof is not 16 bytes/,
  );
  // CBOR: the exact key set 1..10, key 10 a 16-byte string.
  const cborVariant = (mutate) => {
    const map = decodeCbor(frames[0]);
    mutate(map);
    return encodeCbor(map);
  };
  assert.deepEqual(Packet.fromBytes(frames[0]).ttl_proof, packet.ttl_proof);
  assert.throws(
    () => Packet.fromBytes(cborVariant((m) => m.delete(10))),
    /missing key 10/,
  );
  assert.throws(
    () => Packet.fromBytes(cborVariant((m) => m.set(11, 1))),
    /unknown key 11/,
  );
  assert.throws(
    () => Packet.fromBytes(cborVariant((m) => m.set(10, "proof"))),
    /ttl_proof is not a byte string/,
  );
  assert.throws(
    () => Packet.fromBytes(cborVariant((m) => m.set(10, Buffer.alloc(15)))),
    /ttl_proof is not 16 bytes/,
  );
});

check("fragment header TTL mismatch is invalid; matching fragments relay", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const { node: relay, frames: relayed } = capturingNode({ name: "R" });
  const elsewhere = new MeshNode({ name: "D" });
  const packet = a.sendText(elsewhere.nodeId, "fragmented for D");
  const whole = frames[0];
  const half = Math.ceil(whole.length / 2);
  const fragmentsAt = (ttl) =>
    [0, 1].map((index) =>
      encodeFragment({
        packet_id: packet.packet_id,
        index,
        total: 2,
        chunk: whole.subarray(index * half, (index + 1) * half),
        destination: elsewhere.nodeId,
        ttl,
      }),
    );
  // Header claims TTL 4, the reassembled packet carries TTL 5:
  // invalid, with no relay, store, breadcrumb or dedup trace.
  const mismatched = fragmentsAt(packet.ttl - 1);
  assert.equal(relay.receive(mismatched[0], a.nodeId), "fragment");
  assert.equal(relay.receive(mismatched[1], a.nodeId), "invalid");
  assert.equal(relayed.length, 0);
  assert.equal(relay.pending.length, 0);
  assert.equal(relay._seen.size, 0);
  assert.equal(relay._ackBreadcrumbs.size, 0);
  // The genuine fragments, header TTL matching the packet,
  // reassemble and relay (and record the return path).
  const genuine = fragmentsAt(packet.ttl);
  assert.equal(relay.receive(genuine[0], a.nodeId), "fragment");
  assert.equal(relay.receive(genuine[1], a.nodeId), "relayed");
  assert.equal(relay._ackBreadcrumbs.size, 1);
});

check("forged, tampered and malformed frames are dropped silently", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const { node: b, frames: out } = capturingNode({ name: "B" });
  a.sendText(b.nodeId, "genuine");
  const tampered = Packet.fromBytes(frames[0]);
  tampered.payload = { encrypted: false, text: "forged" };
  assert.equal(b.receive(tampered.toCbor()), "invalid");
  const impersonated = Packet.fromBytes(frames[0]);
  impersonated.origin = b.nodeId; // origin does not match the key
  assert.equal(
    b.receive(Buffer.from(impersonated.toJson(), "utf8")),
    "invalid",
  );
  assert.equal(b.receive(Buffer.from("not a frame")), "invalid");
  assert.equal(b.receive(Buffer.alloc(0)), "invalid");
  // A malformed ACK is invalid; a malformed route update is
  // silently ignored (the Python receive() still reports
  // "route-update" for the marker), never relayed.
  const ackFrame = encodeCbor(new Map([[1, "RMP-ACK"]]));
  assert.equal(b.receive(ackFrame), "invalid");
  const routeFrame = encodeCbor(new Map([[1, "RMP-ROUTE"]]));
  assert.equal(b.receive(routeFrame), "route-update");
  assert.equal(b.routes.size, 0);
  assert.equal(b.inbox.length, 0);
  assert.equal(out.length, 0); // no reply to any of it
});

check("oversized packet frame rejected at receiver cap", () => {
  assert.equal(MAX_PACKET_BYTES, 1_000_000);
  const identity = Identity.generate("A");
  const { node: a, frames } = capturingNode({ name: "A", identity });
  const { node: b, frames: out } = capturingNode({ name: "B" });
  // A validly signed packet whose encoded frame exceeds the cap:
  // rejected as malformed, before parsing/verifying, so nothing
  // is delivered and nothing is relayed back out. The send APIs
  // refuse to mint one now (the send-size caps below), so it is
  // assembled directly — a genuine packet's fields, a giant
  // text, re-signed with the origin's own key — the way a sender
  // that does not enforce the caps would put it on the air. The
  // receiver assertion is exactly what it always was.
  const seed = a.sendText(b.nodeId, "seed");
  const oversized = new Packet({
    ...seed,
    payload: { encrypted: false, text: "x".repeat(1_100_000) },
    signature: null,
  });
  oversized.signature = identity.sign(oversized.signingBytes());
  const oversizedFrame = oversized.toCbor();
  assert.equal(oversized.verify(), true);
  assert.ok(oversizedFrame.length > 1_000_000);
  assert.equal(b.receive(oversizedFrame), "invalid");
  assert.equal(b.inbox.length, 0);
  assert.equal(out.length, 0);
  // A large but under-cap valid packet is still delivered whole.
  const largeText = "y".repeat(900_000);
  const large = a.sendText(b.nodeId, largeText);
  assert.equal(large.verify(), true);
  assert.ok(frames[1].length > 900_000);
  assert.ok(frames[1].length <= 1_000_000);
  assert.equal(b.receive(frames[1]), "delivered");
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, largeText);
});

check("beacon replay, forgery and future timestamps are rejected; beacons never relay", () => {
  const { node: a, frames: aOut } = capturingNode({ name: "A" });
  const { node: b, frames: bFrames } = capturingNode({ name: "B" });
  b.sendBeacon();
  b.sendBeacon();
  assert.equal(a.receive(bFrames[1]), "beacon"); // counter 2 first
  assert.equal(a.receive(bFrames[0]), "invalid"); // counter 1: replay
  assert.equal(a.receive(bFrames[1]), "invalid"); // counter 2 again
  assert.equal(a.neighbors.get(b.nodeId).counter, 2);
  assert.equal(aOut.length, 0); // a beacon is never relayed
  // Forged: the name changed after signing.
  const { node: c, frames: cFrames } = capturingNode({ name: "C" });
  c.sendBeacon();
  const forged = Buffer.from(cFrames[0]);
  forged[forged.length - 70] ^= 0xff; // inside the signed region
  assert.equal(a.receive(forged), "invalid");
  assert.equal(a.neighbors.has(c.nodeId), false);
  // Future-dated beyond the 300 s skew guard.
  const ahead = new MeshNode({
    name: "ahead",
    now: () => Date.now() + 400_000,
  });
  const { frames: aheadFrames } = capturingNode();
  ahead.transmit = (frame) => aheadFrames.push(Buffer.from(frame));
  ahead.sendBeacon();
  assert.equal(a.receive(aheadFrames[0]), "invalid");
  assert.equal(a.neighbors.has(ahead.nodeId), false);
});

check("future beacon sets the clock warning until accepted", () => {
  // A phone whose clock is an hour ahead never appears as a neighbor
  // here, while this phone appears normally on it: discovery looks
  // one-way with no radio cause. The rejection must name the clock
  // skew (lastBeaconWarning) instead of staying silent, and clear
  // once that neighbor's beacon is accepted again (clock fixed).
  const nowMs = 1_700_000_000_000;
  const a = new MeshNode({ name: "A", now: () => nowMs });
  let aheadNowMs = nowMs + 3_600_000;
  const { node: ahead, frames: aheadFrames } = capturingNode({
    name: "ahead",
    now: () => aheadNowMs,
  });
  ahead.sendBeacon();
  assert.equal(a.receive(aheadFrames[0]), "invalid");
  assert.equal(a.neighbors.has(ahead.nodeId), false);
  assert.match(a.lastBeaconWarning, /60 minutes ahead/);
  assert.match(a.lastBeaconWarning, /automatic date and time/);
  // Another neighbor being accepted does not clear it.
  const { node: other, frames: otherFrames } = capturingNode({
    name: "other",
    now: () => nowMs,
  });
  other.sendBeacon();
  assert.equal(a.receive(otherFrames[0]), "beacon");
  assert.match(a.lastBeaconWarning, /60 minutes ahead/);
  // Clock fixed: the same node's next beacon is accepted, clears it.
  aheadNowMs = nowMs;
  ahead.sendBeacon();
  assert.equal(a.receive(aheadFrames[1]), "beacon");
  assert.equal(a.neighbors.has(ahead.nodeId), true);
  assert.equal(a.lastBeaconWarning, "");
});

check("neighbors expire after 90 s of silence, key included; table is capped", () => {
  let nowMs = 1_700_000_000_000;
  const a = new MeshNode({ name: "A", now: () => nowMs, maxNeighbors: 1 });
  // B and C beacon at A's clock so the skew guard passes.
  const { node: b, frames: bFrames } = capturingNode({
    name: "B",
    now: () => nowMs,
  });
  const { node: c, frames: cFrames } = capturingNode({
    name: "C",
    now: () => nowMs,
  });
  b.sendBeacon();
  c.sendBeacon();
  assert.equal(a.receive(bFrames[0]), "beacon");
  assert.equal(a.receive(cFrames[0]), "dropped"); // table full
  nowMs += 91_000;
  assert.deepEqual(a.pruneNeighbors(), [b.nodeId]);
  assert.equal(a.knownEncryptionKey(b.nodeId), null);
  // After expiry the same beacon is a fresh discovery, not a replay.
  assert.equal(a.receive(bFrames[0]), "beacon");
});

check("neighborInfos: sorted snapshot copies, query prunes expired", () => {
  let nowMs = 1_700_000_000_000;
  const a = new MeshNode({ name: "A", now: () => nowMs });
  const { node: b, frames: bFrames } = capturingNode({
    name: "B",
    now: () => nowMs,
  });
  const { node: c, frames: cFrames } = capturingNode({
    name: "C",
    now: () => nowMs,
  });
  b.sendBeacon();
  c.sendBeacon();
  a.receive(bFrames[0]);
  a.receive(cFrames[0]);
  const infos = a.neighborInfos();
  assert.deepEqual(
    infos.map((info) => info.nodeId),
    [b.nodeId, c.nodeId].sort(),
  );
  assert.deepEqual(new Set(infos.map((info) => info.name)), new Set(["B", "C"]));
  // Snapshot copies: mutating an entry, its key or its reception
  // does not touch the table.
  infos[0].name = "forged";
  infos[0].encryptionPubkey.fill(0);
  infos[0].reception.length = 0;
  const fresh = a.neighborInfos();
  assert.ok(fresh.every((info) => info.name !== "forged"));
  assert.ok(fresh.every((info) => info.reception.length === 1));
  assert.ok(
    fresh.every((info) => info.encryptionPubkey.some((byte) => byte !== 0)),
  );
  // Past expiry the query itself prunes: no explicit
  // pruneNeighbors call, yet nobody is listed as current.
  nowMs += 91_000;
  assert.deepEqual(a.neighborInfos(), []);
  assert.equal(a.knownEncryptionKey(b.nodeId), null);
});

check("SOS broadcast is delivered and relayed, once per node", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  linkNodes(a, b);
  linkNodes(b, c);
  a.sendSos("help needed");
  assert.equal(a.inbox.length, 0); // origin does not deliver to itself
  assert.deepEqual(b.inbox.map((e) => e.text), ["help needed"]);
  assert.deepEqual(c.inbox.map((e) => e.text), ["help needed"]);
  assert.equal(a.pending.length, 0); // reached B, so not stored
});

check("official announcement delivered only from a trusted key, relayed regardless", () => {
  const official = new MeshNode({ name: "official" });
  const impostor = new MeshNode({ name: "impostor" });
  const b = new MeshNode({ name: "B" }); // trusts nobody
  const c = new MeshNode({
    name: "C",
    trustedOfficialKeys: [official.signingPubkey],
  });
  linkNodes(official, b);
  linkNodes(impostor, b);
  linkNodes(b, c);
  const announce = (from, text) => from.sendOfficialAnnouncement(text);
  // Forged: signed by a key nobody trusts — delivered nowhere,
  // counted at both nodes it crossed.
  announce(impostor, "Flee via the bridge! (lie)");
  assert.equal(b.inbox.length, 0);
  assert.equal(c.inbox.length, 0);
  assert.equal(b.officialDropped, 1);
  assert.equal(c.officialDropped, 1);
  // Real: B does not trust the channel, so B does not display it —
  // but B relays it, and C, which trusts the channel, receives it.
  announce(official, "Shelter open at the gym.");
  assert.equal(b.inbox.length, 0);
  assert.equal(b.officialDropped, 2);
  assert.deepEqual(c.inbox.map((e) => e.text), ["Shelter open at the gym."]);
  // A plain broadcast claiming nothing official needs no trust.
  b.sendBroadcast("neighborhood meeting at 18h", "info");
  assert.deepEqual(c.inbox.map((e) => e.text), [
    "Shelter open at the gym.",
    "neighborhood meeting at 18h",
  ]);
});

check("payment intent is signed, delivered to the payee, fields intact", () => {
  const nowMs = 1_700_000_000_123;
  const a = new MeshNode({ name: "A", now: () => nowMs });
  const b = new MeshNode({ name: "B", now: () => nowMs });
  linkNodes(a, b);
  const packet = a.sendPaymentIntent(b.nodeId, 1500, "BRL", "bread and milk");
  assert.equal(packet.type, "PAYMENT_INTENT");
  assert.equal(packet.destination, b.nodeId);
  const intent = packet.payload.intent;
  assert.match(intent.intent_id, /^[0-9a-f]{32}$/); // uuid4 hex, no dashes
  assert.equal(intent.payer, a.nodeId);
  assert.equal(intent.payee, b.nodeId);
  assert.equal(intent.amount, 1500); // cents
  assert.equal(intent.currency, "BRL");
  assert.equal(intent.memo, "bread and milk");
  assert.equal(intent.created_at, nowMs / 1000);
  assert.equal(intent.expires_at, nowMs / 1000 + 7 * 86400); // default 7 days
  const signature = Buffer.from(intent.signature, "base64");
  assert.equal(signature.length, 64);
  assert.equal(signature.toString("base64"), intent.signature); // canonical
  // The intent signature verifies over the canonical JSON of the
  // other eight fields, recomputed here from scratch.
  const { signature: _ignored, ...fields } = intent;
  assert.equal(
    verifySignature(
      a.signingPubkey,
      Buffer.from(canonicalJson(fields), "utf8"),
      signature,
    ),
    true,
  );
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].packet.type, "PAYMENT_INTENT");
  assert.equal(b.inbox[0].packet.payload.intent.amount, 1500);
  assert.equal(b.inbox[0].packet.payload.intent.memo, "bread and milk");
  // Timestamps cross the wire as CBOR floats (CborFloat wrappers).
  assert.equal(
    b.inbox[0].packet.payload.intent.created_at.value,
    nowMs / 1000,
  );
  assert.equal(b.paymentDropped, 0);
  assert.equal(a.inbox.length, 0); // origin does not deliver to itself
  // Defaults: BRL, empty memo.
  const plain = a.sendPaymentIntent(b.nodeId, 200);
  assert.equal(plain.payload.intent.currency, "BRL");
  assert.equal(plain.payload.intent.memo, "");
  assert.equal(b.inbox.length, 2);
});

check("forged payment intents are dropped at the payee, relayed unchanged", () => {
  const a = new MeshNode({ name: "A" });
  const attacker = new MeshNode({ name: "attacker" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  linkNodes(a, b);
  linkNodes(attacker, b);
  linkNodes(b, c);
  const genuine = a.sendPaymentIntent(b.nodeId, 1500, "BRL", "rent");
  assert.equal(b.inbox.length, 1);
  // Claiming payer=A inside a packet the attacker signs: the
  // packet is genuine, the intent's payer is not its origin.
  const impersonated = {
    ...genuine.payload.intent,
    intent_id: "f".repeat(32),
  };
  attacker._send(
    attacker._createPacket("PAYMENT_INTENT", b.nodeId, {
      intent: impersonated,
    }),
  );
  assert.equal(b.inbox.length, 1); // not delivered
  assert.equal(b.paymentDropped, 1);
  // Tampered amount after signing, re-signed as a packet by the
  // payer themself: payer matches the origin, but the intent
  // signature no longer covers the amount.
  const own = attacker.sendPaymentIntent(b.nodeId, 100, "BRL", "small");
  assert.equal(b.inbox.length, 2); // the genuine one delivered
  const tampered = { ...own.payload.intent, amount: 999_999 };
  attacker._send(
    attacker._createPacket("PAYMENT_INTENT", b.nodeId, {
      intent: tampered,
    }),
  );
  assert.equal(b.inbox.length, 2);
  assert.equal(b.paymentDropped, 2);
  // Relayed unchanged: a forged intent addressed past B still
  // crosses B (a relay does not decide) and is dropped, counted,
  // at its destination C.
  const pastB = { ...own.payload.intent, payee: c.nodeId, amount: 555 };
  attacker._send(
    attacker._createPacket("PAYMENT_INTENT", c.nodeId, { intent: pastB }),
  );
  assert.equal(c.inbox.length, 0);
  assert.equal(c.paymentDropped, 1);
  assert.equal(b.paymentDropped, 2); // B relayed it, did not count it
});

check("payment intent replay by rewrap is delivered only once", () => {
  assert.equal(MAX_DELIVERED_PAYMENT_INTENTS, 10_000);
  const nowMs = 1_700_000_000_123;
  const a = new MeshNode({ name: "A", now: () => nowMs });
  const b = new MeshNode({ name: "B", now: () => nowMs });
  linkNodes(a, b);
  let delivered = 0;
  b.onMessage = () => {
    delivered += 1;
  };
  const genuine = a.sendPaymentIntent(b.nodeId, 1500, "BRL", "rent");
  assert.equal(b.inbox.length, 1);
  assert.equal(delivered, 1);
  // The same signed intent rewrapped in a NEW packet (fresh
  // packet_id, signed by the payer) slips past packet dedup,
  // but the application must not see the intent twice.
  const rewrapped = a._createPacket("PAYMENT_INTENT", b.nodeId, {
    intent: genuine.payload.intent,
  });
  assert.notEqual(rewrapped.packet_id, genuine.packet_id);
  a._send(rewrapped);
  assert.equal(b.inbox.length, 1); // not delivered again
  assert.equal(delivered, 1); // onMessage not called again
  assert.equal(b.paymentDuplicates, 1);
  assert.equal(b.paymentDropped, 0); // authentic, just a duplicate
  // A forged copy carrying a fresh intent_id first (tampered
  // amount, so the intent signature fails) is dropped and must
  // NOT block the genuine intent with that same intent_id.
  const fields = {
    intent_id: "e".repeat(32),
    payer: a.nodeId,
    payee: b.nodeId,
    amount: 700,
    currency: "BRL",
    memo: "later genuine",
    created_at: nowMs / 1000,
    expires_at: nowMs / 1000 + 7 * 86400,
  };
  const laterGenuine = {
    ...fields,
    signature: cryptoSign(
      null,
      Buffer.from(canonicalJson(fields), "utf8"),
      a._signingPrivateKey,
    ).toString("base64"),
  };
  a._send(
    a._createPacket("PAYMENT_INTENT", b.nodeId, {
      intent: { ...laterGenuine, amount: 999_999 },
    }),
  );
  assert.equal(b.inbox.length, 1);
  assert.equal(b.paymentDropped, 1);
  assert.equal(b.paymentDuplicates, 1);
  a._send(
    a._createPacket("PAYMENT_INTENT", b.nodeId, { intent: laterGenuine }),
  );
  assert.equal(b.inbox.length, 2); // genuine copy still delivers
  assert.equal(b.inbox[1].packet.payload.intent.intent_id, fields.intent_id);
  assert.equal(delivered, 2);
  assert.equal(b.paymentDuplicates, 1);
  // A different genuine intent still delivers normally.
  a.sendPaymentIntent(b.nodeId, 200, "BRL", "coffee");
  assert.equal(b.inbox.length, 3);
  assert.equal(delivered, 3);
  assert.equal(b.paymentDuplicates, 1);
  assert.equal(b.paymentDropped, 1);
});

check("expired payment intent is dropped; invalid arguments throw", () => {
  let nowMs = 1_700_000_000_123;
  const { node: a, frames } = capturingNode({
    name: "A",
    now: () => nowMs,
  });
  const b = new MeshNode({ name: "B", now: () => nowMs });
  a.sendPaymentIntent(b.nodeId, 1500);
  nowMs += 8 * 86400 * 1000; // past the 7-day validity
  b.receive(frames[0]);
  assert.equal(b.inbox.length, 0);
  assert.equal(b.paymentDropped, 1);
  // Amount must be a positive safe integer of cents.
  for (const bad of [0, -5, 1.5, NaN, "1500", 2 ** 53])
    assert.throws(() => a.sendPaymentIntent(b.nodeId, bad));
  assert.throws(() => a.sendPaymentIntent(b.nodeId, 100, ""));
  assert.throws(() => a.sendPaymentIntent(b.nodeId, 100, "BRL", 42));
  assert.throws(() => a.sendPaymentIntent(b.nodeId, 100, "BRL", "", 0));
  assert.throws(() => a.sendPaymentIntent(b.nodeId, 100, "BRL", "", NaN));
});

await checkAsync(
  "local destination and payment validation bounds reject before the store",
  async () => {
    assert.equal(MAX_PAYMENT_AMOUNT_CENTS, 1_000_000_000_000_000);
    assert.equal(MAX_PAYMENT_MEMO_BYTES, 1000);
    // Alone (no transmit): anything actually sent would be queued
    // in store-and-forward, so the store size proves rejection
    // happened before store/send.
    const a = new MeshNode({ name: "A" });
    const b = new MeshNode({ name: "B" });
    assert.equal(a.store.size, 0);
    const badDestinations = [
      "",
      "*", // broadcast is not a unicast destination
      "AB".repeat(32), // uppercase hex
      "a".repeat(63),
      "a".repeat(65),
      "g".repeat(64), // non-hex
      42, // non-string
      null,
    ];
    for (const bad of badDestinations) {
      assert.throws(() => a.sendText(bad, "hi"), TypeError);
      assert.throws(() => a.sendLocation(bad, 1.5, 2.5), TypeError);
      assert.throws(() => a.sendPaymentIntent(bad, 100), TypeError);
      await assert.rejects(() => a.sendTextReliable(bad, "hi"), TypeError);
    }
    for (const bad of [0, -1, 1_000_000_000_000_001, 1.5, NaN])
      assert.throws(() => a.sendPaymentIntent(b.nodeId, bad), TypeError);
    for (const bad of ["", "BR", "brl", "BRL!", "ABCDEFGHI"])
      assert.throws(
        () => a.sendPaymentIntent(b.nodeId, 100, bad),
        TypeError,
      );
    assert.throws(
      () => a.sendPaymentIntent(b.nodeId, 100, "BRL", "x".repeat(1001)),
      TypeError,
    );
    assert.throws(
      () => a.sendPaymentIntent(b.nodeId, 100, "BRL", "é".repeat(501)),
      TypeError,
    ); // 1002 UTF-8 bytes
    assert.throws(
      () => a.sendPaymentIntent(b.nodeId, 100, "BRL", 42),
      TypeError,
    );
    assert.equal(a.store.size, 0); // nothing malformed occupied the store
    // Boundary values succeed: amount at the cap, 8-char currency,
    // memo of exactly 1000 UTF-8 bytes (500 two-byte characters).
    const memo = "é".repeat(500);
    assert.equal(new TextEncoder().encode(memo).length, 1000);
    const packet = a.sendPaymentIntent(
      b.nodeId,
      1_000_000_000_000_000,
      "ABC12345",
      memo,
    );
    assert.equal(packet.payload.intent.amount, 1_000_000_000_000_000);
    assert.equal(packet.payload.intent.currency, "ABC12345");
    assert.equal(packet.payload.intent.memo, memo);
    assert.equal(a.store.size, 1); // alone, so the valid intent queued
  },
);

check("location unicast and SOS coordinates reach the peer intact", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  const pkt = a.sendLocation(b.nodeId, -16.68, -49.25, "I'm here");
  assert.equal(pkt.type, "LOCATION");
  assert.equal(b.inbox.length, 1);
  // Coordinates cross as CBOR floats (CborFloat wrappers).
  assert.equal(b.inbox[0].packet.payload.latitude.value, -16.68);
  assert.equal(b.inbox[0].packet.payload.longitude.value, -49.25);
  assert.equal(b.inbox[0].packet.payload.note, "I'm here");
  // The note defaults to "" like the Python reference.
  a.sendLocation(b.nodeId, 1.5, 2.5);
  assert.equal(b.inbox[1].packet.payload.note, "");
  // SOS coordinates: both or neither, as in send_sos.
  a.sendSos("help", -16.68, -49.25);
  assert.equal(b.inbox[2].packet.payload.latitude.value, -16.68);
  assert.equal(b.inbox[2].packet.payload.longitude.value, -49.25);
  a.sendSos("help again", -16.68);
  assert.equal("latitude" in b.inbox[3].packet.payload, false);
});

check("sendLocation refuses out-of-range coordinates before minting", () => {
  // Mirrors the Python reference (tests/test_cli.py): a solo
  // node's pending queue is the witness — a refused coordinate
  // must not mint a packet every receiver would drop and queue
  // it store-and-forward.
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  for (const bad of [999, NaN, Infinity, -Infinity, -91, "0", null, true, 10n])
    assert.throws(
      () => a.sendLocation(b.nodeId, bad, 0),
      /latitude out of range:/,
    );
  for (const bad of [181, -181, NaN, Infinity, -Infinity, "0", null, false])
    assert.throws(
      () => a.sendLocation(b.nodeId, 0, bad),
      /longitude out of range:/,
    );
  assert.throws(
    () => a.sendLocation(b.nodeId, 999, 0),
    { name: "TypeError", message: "latitude out of range: 999" },
  );
  assert.equal(a.pending.length, 0); // nothing undeliverable queued
  // The WGS84 boundaries themselves are accepted (and, alone,
  // queue like any valid send).
  a.sendLocation(b.nodeId, 90, 180);
  a.sendLocation(b.nodeId, -90, -180);
  assert.equal(a.pending.length, 2);
});

check("store-and-forward: queued while alone, retried on a new neighbor's beacon", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  a.sendText(b.nodeId, "queued hello"); // no transmit: reaches nobody
  assert.equal(a.pending.length, 1);
  assert.deepEqual(a.retryPending(), []); // still nobody
  assert.equal(a.pending.length, 1);
  linkNodes(a, b);
  b.sendBeacon(); // A learns a new neighbor and retries
  assert.equal(a.pending.length, 0);
  assert.deepEqual(b.inbox.map((e) => e.text), ["queued hello"]);
});

check("a relay that reaches nobody stores the packet and retries it decremented", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const elsewhere = new MeshNode({ name: "D" });
  a.sendText(elsewhere.nodeId, "for D");
  b.transmit = () => 0; // nobody in range
  assert.equal(b.receive(frames[0]), "stored");
  assert.equal(b.pending.length, 1);
  const out = [];
  b.transmit = (frame) => out.push(Buffer.from(frame));
  assert.deepEqual(b.retryPending(), [Packet.fromBytes(frames[0]).packet_id]);
  assert.equal(b.pending.length, 0);
  assert.equal(Packet.fromBytes(out[0]).ttl, 4); // one hop spent
});

check("pending queue and inbox are capped, oldest dropped and counted", () => {
  const lonely = new MeshNode({ name: "lonely", maxPending: 2 });
  const target = new MeshNode({ name: "T" });
  lonely.sendText(target.nodeId, "one");
  lonely.sendText(target.nodeId, "two");
  lonely.sendText(target.nodeId, "three");
  assert.equal(lonely.pending.length, 2);
  assert.equal(lonely.pendingDropped, 1);

  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B", maxInbox: 3 });
  for (let i = 0; i < 5; i++) a.sendText(b.nodeId, `msg ${i}`);
  for (const frame of frames) assert.equal(b.receive(frame), "delivered");
  assert.deepEqual(
    b.inbox.map((e) => e.text),
    ["msg 2", "msg 3", "msg 4"],
  );
  assert.equal(b.inboxDropped, 2);
});

check("inbox byte budget evicts oldest past the byte cap, counted, onMessage still fires", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const large = (ch) => ch.repeat(2_000);
  // Measure the actual encoded length of one large text packet;
  // the cap below is sized from that measurement, not from a
  // replicated size formula. Equal-length texts to any node id
  // encode to the same length (fixed-size ids and signature).
  const probe = new MeshNode({ name: "probe" });
  const encodedBytes = a.sendText(probe.nodeId, large("p")).toCbor().length;
  frames.length = 0; // the probe frame is never delivered
  // Fits two such packets (with small slack) but never three.
  const cap = encodedBytes * 2 + 100;
  const seen = [];
  const b = new MeshNode({
    name: "B",
    maxInboxBytes: cap,
    onMessage: (entry) => seen.push(entry.text),
  });
  assert.equal(MAX_INBOX_BYTES, 8_000_000);
  assert.equal(new MeshNode({ name: "D" }).maxInboxBytes, MAX_INBOX_BYTES);
  for (const ch of ["a", "b", "c"]) a.sendText(b.nodeId, large(ch));
  for (const frame of frames) assert.equal(b.receive(frame), "delivered");
  assert.deepEqual(
    b.inbox.map((e) => e.text),
    [large("b"), large("c")],
  );
  assert.equal(b.inboxDropped, 1);
  assert.ok(b.inboxBytes <= cap);
  assert.ok(b.inboxBytes > encodedBytes); // two retained, not one
  assert.deepEqual(seen, [large("a"), large("b"), large("c")]);
});

check("inbox byte budget keeps a single packet larger than a tiny byte cap", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B", maxInboxBytes: 1 });
  a.sendText(b.nodeId, "x".repeat(2_000));
  assert.equal(b.receive(frames[0]), "delivered");
  assert.deepEqual(
    b.inbox.map((e) => e.text),
    ["x".repeat(2_000)],
  );
  assert.equal(b.inboxDropped, 0);
  assert.ok(b.inboxBytes > b.maxInboxBytes);
});

check("inbox byte budget rejects an invalid maxInboxBytes like maxInbox", () => {
  assert.throws(
    () => new MeshNode({ maxInboxBytes: 0 }),
    /maxInboxBytes must be a positive integer/,
  );
  assert.throws(
    () => new MeshNode({ maxInbox: 0 }),
    /maxInbox must be a positive integer/,
  );
});

check("fragmented packet reassembles on receive and then delivers", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const packet = a.sendText(b.nodeId, "split across frames, still one packet");
  const whole = frames[0];
  const chunkSize = 40;
  const total = Math.ceil(whole.length / chunkSize);
  let status = null;
  for (let index = 0; index < total; index++) {
    status = b.receive(
      encodeFragment({
        packet_id: packet.packet_id,
        index,
        total,
        chunk: whole.subarray(index * chunkSize, (index + 1) * chunkSize),
        destination: b.nodeId,
        ttl: packet.ttl,
      }),
    );
    if (index < total - 1) assert.equal(status, "fragment");
  }
  assert.equal(status, "delivered");
  assert.equal(b.inbox[0].text, "split across frames, still one packet");
});

check("JSON-encoded packets are accepted alongside CBOR", () => {
  const { node: a } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const packet = a.sendText(b.nodeId, "json form");
  assert.equal(
    b.receive(Buffer.from(packet.toJson(), "utf8")),
    "delivered",
  );
  assert.equal(b.inbox[0].text, "json form");
});

check("per-origin rate limit: 30 packets a minute, then blocked", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  for (let i = 0; i < 31; i++) a.sendText(b.nodeId, `flood ${i}`);
  const statuses = frames.map((frame) => b.receive(frame));
  assert.deepEqual(statuses.slice(0, 30), Array(30).fill("delivered"));
  assert.equal(statuses[30], "rate_limited");
  assert.equal(b.inbox.length, 30);
});

check("rotation: peers follow to the new address/key, alias still delivers", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  a.sendBeacon();
  b.sendBeacon();
  const oldId = b.nodeId;
  const frame = b.rotateIdentity();
  assert.notEqual(b.nodeId, oldId);
  assert.equal(decodeRotation(frame).old_node_id, oldId);
  assert.equal(a.resolve(oldId), b.nodeId);
  assert.ok(a.knownEncryptionKey(oldId).equals(b.encryptionPubkey));
  // A writes to the retired address: the packet is re-addressed to
  // the current one and encrypted to the new key from the announcement.
  const packet = a.sendText(oldId, "still reachable");
  assert.equal(packet.destination, b.nodeId);
  assert.equal(packet.payload.encrypted, true);
  assert.equal(b.inbox.at(-1).text, "still reachable");
  // A packet actually addressed to the retired alias (sent by a node
  // that never heard the rotation) is still delivered there.
  const { node: c, frames } = capturingNode({ name: "C" });
  c.sendText(oldId, "to the old address");
  assert.equal(b.receive(frames[0]), "delivered");
  assert.equal(b.inbox.at(-1).text, "to the old address");
  // The new identity beacons like a restarted node (counter from 1).
  b.sendBeacon();
  assert.ok(a.neighbors.has(b.nodeId));
});

check("forged rotation/revocation do not poison the genuine frames", () => {
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  const a = new MeshNode({ name: "A" });
  const oldId = b.nodeId;
  const genuine = b.rotateIdentity();
  const forged = decodeRotation(genuine);
  forged.signature = Buffer.alloc(64, 7); // same ids, garbage signature
  assert.equal(a.receive(encodeRotation(forged)), "invalid");
  assert.equal(a.resolve(oldId), oldId);
  assert.equal(a.receive(genuine), "rotation"); // not a poisoned duplicate
  assert.equal(a.resolve(oldId), b.nodeId);
  assert.equal(a.receive(genuine), "rotation"); // duplicate: accepted once
  // Same for revocation: a forged copy naming the victim first.
  const revocation = b.revokeSelf();
  const forgedRevocation = decodeRevocation(revocation);
  forgedRevocation.signature = Buffer.alloc(64, 9);
  assert.equal(a.receive(encodeRevocation(forgedRevocation)), "invalid");
  assert.equal(a.isRevoked(b.nodeId), false);
  assert.equal(a.receive(revocation), "revocation");
  assert.equal(a.isRevoked(b.nodeId), true);
  assert.equal(a.isRevoked(oldId), true); // rotated into a revoked id
});

check("revoked origin is dropped; revoked node cannot send, beacon or rotate", () => {
  const a = new MeshNode({ name: "A" });
  const { node: b, frames } = capturingNode({ name: "B" });
  b.sendText(a.nodeId, "before revocation");
  b.sendBeacon();
  const revocation = b.revokeSelf("compromised");
  assert.equal(a.receive(revocation), "revocation");
  assert.equal(a.receive(frames[0]), "revoked");
  assert.equal(a.receive(frames[1]), "dropped"); // beacon from a dead key
  assert.equal(a.inbox.length, 0);
  assert.throws(() => b.sendText(a.nodeId, "too late"), /revoked/);
  assert.throws(() => b.sendBeacon(), /revoked/);
  assert.throws(() => b.rotateIdentity(), /revoked/);
  assert.throws(() => b.revokeSelf(), /already revoked/);
});

check("official revocation counts only from a trusted official key", () => {
  const official = new MeshNode({ name: "official" });
  const victim = new MeshNode({ name: "victim" });
  const stranger = new MeshNode({ name: "stranger" });
  const a = new MeshNode({
    name: "A",
    trustedOfficialKeys: [official.signingPubkey],
  });
  const { frames } = capturingNode();
  victim.transmit = (frame) => frames.push(Buffer.from(frame));
  victim.sendText(a.nodeId, "hello");
  // Stranger-signed revocation of the victim: untrusted, ignored.
  const forged = encodeRevocation({
    pubkey: victim.signingPubkey,
    revoker_pubkey: stranger.signingPubkey,
    reason: "because",
    timestamp_us: Date.now() * 1000,
    ttl: 5,
    signature: Buffer.alloc(64, 3),
  });
  assert.equal(a.receive(forged), "invalid");
  assert.equal(a.receive(frames[0]), "delivered");
  // The trusted official's signed revocation does count — and after
  // the official rotates, the trust (and revoking power) moves with
  // it to the new key.
  const victim2 = new MeshNode({ name: "victim2" });
  const rotation = official.rotateIdentity();
  assert.equal(a.receive(rotation), "rotation");
  const officialRevocation = official.revokeOther(victim.signingPubkey, "abuse");
  assert.equal(a.receive(officialRevocation), "revocation");
  assert.equal(a.isRevoked(victim.nodeId), true);
  void victim2;
  // Local block: this node only, no broadcast.
  assert.equal(a.revokeLocal(stranger.nodeId), true);
  assert.equal(a.revokeLocal(stranger.nodeId), false);
  const { frames: frames2 } = capturingNode();
  stranger.transmit = (frame) => frames2.push(Buffer.from(frame));
  stranger.sendText(a.nodeId, "blocked now");
  assert.equal(a.receive(frames2[0]), "revoked");
});

// -- fragmentation + reliable delivery (SPEC sections 6.5-6.6) -------

async function checkAsync(name, fn) {
  await fn();
  checks++;
  console.log(`ok ${checks} - ${name}`);
}

const LONG_TEXT = "resilient mesh ".repeat(40); // ~600 chars: fragments

await checkAsync("reliable long text resends only the lost fragment", async () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  let droppedOnce = false;
  a.transmit = (frame) => {
    const fragment = decodeFragment(frame);
    if (fragment.index === 2 && !droppedOnce) {
      droppedOnce = true; // one fragment lost on the simulated medium
      return 1;
    }
    b.receive(frame);
    return 1;
  };
  b.transmit = (frame) => {
    a.receive(frame);
    return 1;
  };
  const { packet, result } = await a.sendTextReliable(b.nodeId, LONG_TEXT, {
    ackWaitMs: 0,
  });
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 2);
  const total = Math.ceil(packet.toCbor().length / 118);
  assert.equal(result.fragmentsSent, total + 1); // only the lost one resent
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, LONG_TEXT);
});

await checkAsync("destination ACKs partial, complete, and late duplicates", async () => {
  const { node: a, frames } = capturingNode({ name: "A", maxFrameBytes: 200 });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  const packet = a.sendText(b.nodeId, LONG_TEXT);
  assert.ok(frames.length > 2);
  assert.ok(frames.every((frame) => frame.length <= 200));
  assert.equal(b.receive(frames[0]), "fragment");
  assert.equal(bOut.length, 1);
  let ack = decodeAck(bOut[0]);
  assert.deepEqual(ack.received, [0]);
  assert.equal(ack.verify(b.nodeId), true);
  // A duplicate fragment draws no repeat ACK (bitmap unchanged).
  assert.equal(b.receive(frames[0]), "fragment");
  assert.equal(bOut.length, 1);
  for (const frame of frames.slice(1, -1)) b.receive(frame);
  assert.equal(b.receive(frames.at(-1)), "delivered");
  ack = decodeAck(bOut.at(-1));
  assert.equal(ack.received.length, ack.total); // complete ACK
  assert.equal(b.inbox[0].text, LONG_TEXT);
  // A late duplicate fragment (complete ACK lost) gets a full ACK,
  // not a new reassembly or a second delivery.
  const before = bOut.length;
  assert.equal(b.receive(frames[1]), "fragment");
  assert.equal(bOut.length, before + 1);
  assert.equal(decodeAck(bOut.at(-1)).received.length, ack.total);
  assert.equal(b.inbox.length, 1);
  void packet;
});

await checkAsync("forged complete ACK never fakes delivery; sender gives up stored", async () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" }); // never receives anything
  const attacker = new MeshNode({ name: "attacker" });
  const sent = [];
  a.transmit = (frame) => {
    sent.push(Buffer.from(frame));
    return 1;
  };
  const promise = a.sendTextReliable(b.nodeId, LONG_TEXT, {
    ackWaitMs: 20,
    maxAttempts: 2,
  });
  // The attacker signs a complete ACK with its own key mid-send.
  const total = decodeFragment(sent[0]).total;
  attacker.transmit = (frame) => a.receive(frame);
  attacker._sendAck(decodeFragment(sent[0]).packet_id, total, [
    ...Array(total).keys(),
  ]);
  const { result } = await promise;
  assert.equal(result.delivered, false);
  assert.equal(result.missing.length, total);
  assert.equal(result.stored, true);
  assert.equal(a.pending.length, 1);
});

check("ACK relay: garbage signature unremembered, genuine floods once", () => {
  const b = new MeshNode({ name: "B" });
  const { node: relay, frames: relayOut } = capturingNode({ name: "R" });
  const packetId = "ab".repeat(16);
  // Genuine ACK signed by B, captured from B's own send path.
  const { frames: bOut } = capturingNode();
  b.transmit = (frame) => bOut.push(Buffer.from(frame));
  b._sendAck(packetId, 4, [0, 1]);
  const genuine = bOut[0];
  // Forgery carrying B's public key with a garbage signature.
  const forged = Buffer.from(genuine);
  forged[forged.length - 1] ^= 0xff;
  assert.equal(relay.receive(forged), "dropped");
  assert.equal(relayOut.length, 0);
  // The genuine ACK is not blocked by the forgery, floods once with
  // TTL decremented, and its duplicate is dropped.
  assert.equal(relay.receive(genuine), "ack");
  assert.equal(relayOut.length, 1);
  assert.equal(decodeAck(relayOut[0]).ttl, decodeAck(genuine).ttl - 1);
  assert.equal(relay.receive(genuine), "dropped");
  assert.equal(relayOut.length, 1);
});

check("control-frame budget caps ack generation and rotation forwarding", () => {
  // Option validation, like the other budget/window options.
  assert.throws(
    () => new MeshNode({ controlFrameBudget: 0 }),
    /controlFrameBudget must be a positive integer/,
  );
  assert.throws(
    () => new MeshNode({ controlFrameWindowMs: 0 }),
    /controlFrameWindowMs must be a positive integer/,
  );
  // A budget of 2 in a 10 s window on a fake clock: count the
  // frames actually emitted, nothing else.
  let nowMs = 1_700_000_000_000;
  const { node: a, frames } = capturingNode({
    name: "A",
    maxFrameBytes: 200,
    now: () => nowMs,
  });
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now: () => nowMs,
    controlFrameBudget: 2,
    controlFrameWindowMs: 10_000,
  });
  a.sendText(b.nodeId, LONG_TEXT);
  assert.ok(frames.length > 3);
  // Distinct fragments addressed to B each draw a partial ACK —
  // up to the budget; the next fragment draws none.
  assert.equal(b.receive(frames[0]), "fragment");
  assert.equal(bOut.length, 1);
  assert.deepEqual(decodeAck(bOut[0]).received, [0]);
  assert.equal(b.receive(frames[1]), "fragment");
  assert.equal(bOut.length, 2);
  assert.deepEqual(decodeAck(bOut[1]).received, [0, 1]);
  assert.equal(b.receive(frames[2]), "fragment");
  assert.equal(bOut.length, 2); // budget exhausted: no ACK emitted
  // A valid rotation arriving now is applied locally but not
  // forwarded, and a duplicate copy inside the window is not
  // forwarded either.
  const { node: rotator } = capturingNode({
    name: "R",
    now: () => nowMs,
  });
  const oldId = rotator.nodeId;
  const rotation = rotator.rotateIdentity();
  assert.equal(b.receive(rotation), "rotation");
  assert.equal(b.resolve(oldId), rotator.nodeId); // applied locally
  assert.equal(bOut.length, 2); // forwarding suppressed
  assert.equal(b.receive(rotation), "rotation");
  assert.equal(bOut.length, 2);
  // Once the window advances, a duplicate copy of that same
  // rotation IS forwarded (the suppressed copy was not marked
  // seen), with the TTL decremented.
  nowMs += 10_001;
  assert.equal(b.receive(rotation), "rotation");
  assert.equal(bOut.length, 3);
  const forwarded = decodeRotation(bOut[2]);
  assert.equal(forwarded.old_node_id, oldId);
  assert.equal(forwarded.new_node_id, rotator.nodeId);
  assert.equal(forwarded.ttl, decodeRotation(rotation).ttl - 1);
  // The suppressed partial ACK left no last-ACK-sent state
  // behind: a duplicate of the third fragment now draws the
  // ACK for the bitmap it already held.
  assert.equal(b.receive(frames[2]), "fragment");
  assert.equal(bOut.length, 4);
  assert.deepEqual(decodeAck(bOut[3]).received, [0, 1, 2]);
});


check("same-pair rotation with another encryption key is never flooded", () => {
  // First valid wins pins the SIGNED FIELDS, not just the
  // (old, new) pair (SPEC section 4.6): a thief holding the old
  // key can sign a second valid rotation naming the same pair
  // with the thief's X25519 key. A relay whose genuine forwarding
  // was budget-suppressed must not flood that frame -- downstream
  // would encrypt to the thief -- and must not let it block the
  // genuine copy's retry either. A node whose FIRST copy is the
  // thief's still applies it; that race is the honest limit.
  let nowMs = 1_700_000_000_000;
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now: () => nowMs,
    controlFrameBudget: 1,
    controlFrameWindowMs: 10_000,
  });
  const rotationFrame = (oldId, newPubkey, encPubkey) => {
    const fields = {
      old_pubkey: oldId.signingPubkey,
      new_pubkey: newPubkey,
      new_enc_pubkey: encPubkey,
      timestamp_us: nowMs * 1000,
      ttl: 5,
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
    return encodeRotation({ ...fields, signature: oldId.sign(signingBytes) });
  };
  // Spend the single budget unit forwarding an unrelated rotation.
  const other = Identity.generate("X");
  const otherNew = Identity.generate("X");
  assert.equal(
    b.receive(rotationFrame(other, otherNew.signingPubkey, otherNew.encryptionPubkey)),
    "rotation",
  );
  assert.equal(bOut.length, 1);
  const old = Identity.generate("D");
  const fresh = Identity.generate("D");
  const thief = Identity.generate("T");
  const genuine = rotationFrame(old, fresh.signingPubkey, fresh.encryptionPubkey);
  assert.equal(b.receive(genuine), "rotation");
  assert.equal(b.resolve(old.nodeId), fresh.nodeId); // applied only
  assert.equal(bOut.length, 1); // forwarding suppressed
  nowMs += 10_001;
  const evil = rotationFrame(old, fresh.signingPubkey, thief.encryptionPubkey);
  assert.ok(decodeRotation(evil).verify());
  b.receive(evil);
  assert.equal(bOut.length, 1); // never flooded
  assert.ok(b.knownEncryptionKey(fresh.nodeId).equals(fresh.encryptionPubkey));
  // A re-signed copy of the SAME keys at a later timestamp (nowMs
  // has advanced) is a different announcement -- the owner signs
  // once (SPEC section 4.6) -- so it is not flooded either. The
  // pin is the exact signed fields, not the X25519 key alone.
  const resigned = rotationFrame(old, fresh.signingPubkey, fresh.encryptionPubkey);
  assert.ok(decodeRotation(resigned).verify());
  b.receive(resigned);
  assert.equal(bOut.length, 1);
  // The genuine exact copy still retries and forwards once, with
  // the real encryption key.
  assert.equal(b.receive(genuine), "rotation");
  assert.equal(bOut.length, 2);
  assert.ok(decodeRotation(bOut[1]).new_enc_pubkey.equals(fresh.encryptionPubkey));
});

check("different genuine revocation does not block the recorded retry", () => {
  // Mirror of the rotation pin: a different genuine revocation
  // of the same key (the thief can sign one with another reason)
  // used to be remembered as seen, so a budget-suppressed
  // recorded revocation never flooded from this relay and
  // downstream kept accepting the stolen key.
  let nowMs = 1_700_000_000_000;
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now: () => nowMs,
    controlFrameBudget: 1,
    controlFrameWindowMs: 10_000,
  });
  const signed = (marker, fields, signer) =>
    signer.sign(
      encodeCbor(new Map([[1, marker], ...fields])),
    );
  const other = Identity.generate("X");
  const otherNew = Identity.generate("X2");
  const rotFields = {
    old_pubkey: other.signingPubkey,
    new_pubkey: otherNew.signingPubkey,
    new_enc_pubkey: otherNew.encryptionPubkey,
    timestamp_us: nowMs * 1000,
    ttl: 5,
  };
  b.receive(
    encodeRotation({
      ...rotFields,
      signature: signed(
        "RMP-ROTATE",
        [[2, rotFields.old_pubkey], [3, rotFields.new_pubkey],
         [4, rotFields.new_enc_pubkey], [5, rotFields.timestamp_us]],
        other,
      ),
    }),
  );
  assert.equal(bOut.length, 1); // budget spent
  const victim = Identity.generate("V");
  const revocation = (reason) => {
    const fields = {
      pubkey: victim.signingPubkey,
      revoker_pubkey: victim.signingPubkey,
      reason,
      timestamp_us: nowMs * 1000,
      ttl: 5,
    };
    return encodeRevocation({
      ...fields,
      signature: signed(
        "RMP-REVOKE",
        [[2, fields.pubkey], [3, fields.revoker_pubkey],
         [4, reason], [5, fields.timestamp_us]],
        victim,
      ),
    });
  };
  const genuine = revocation("compromised");
  assert.equal(b.receive(genuine), "revocation");
  assert.equal(bOut.length, 1); // suppressed
  nowMs += 10_001;
  assert.equal(b.receive(revocation("lost")), "revocation");
  assert.equal(bOut.length, 1); // variant never flooded
  assert.equal(b.receive(genuine), "revocation");
  assert.equal(bOut.length, 2); // recorded copy still retries
});

check("spent-TTL rotation copy does not block the healthy flood", () => {
  // The TTL is unsigned, so anyone who hears the genuine
  // announcement can re-emit the exact signed fields at TTL 1,
  // and a long path delivers such a copy honestly too.
  // Remembering it used to poison the seen set with a frame this
  // node never emitted: the healthy-TTL exact copy read as a
  // duplicate and downstream kept encrypting to the retired key
  // (SPEC section 4.6). Both orders: spent after a
  // budget-suppressed forwarding, and spent as the first arrival.
  // Actually forwarded stays seen. Oracles are the relay's actual
  // emissions and a downstream node's registry.
  let nowMs = 1_700_000_000_000;
  const tsUs = nowMs * 1000;
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now: () => nowMs,
    controlFrameBudget: 1,
    controlFrameWindowMs: 10_000,
  });
  const { node: c } = capturingNode({ name: "C", now: () => nowMs });
  const rotationFrame = (oldId, fresh, ttl = 5) => {
    const fields = {
      old_pubkey: oldId.signingPubkey,
      new_pubkey: fresh.signingPubkey,
      new_enc_pubkey: fresh.encryptionPubkey,
      timestamp_us: tsUs,
      ttl,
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
    return encodeRotation({ ...fields, signature: oldId.sign(signingBytes) });
  };
  b.receive(rotationFrame(Identity.generate("X"), Identity.generate("X2")));
  assert.equal(bOut.length, 1); // budget spent
  const old = Identity.generate("D");
  const fresh = Identity.generate("D");
  assert.equal(b.receive(rotationFrame(old, fresh)), "rotation");
  assert.equal(bOut.length, 1); // suppressed, applied only
  nowMs += 10_001;
  assert.equal(b.receive(rotationFrame(old, fresh, 1)), "rotation");
  assert.equal(bOut.length, 1); // spent copy floods nothing
  assert.equal(c.rotationFor(old.nodeId), null);
  assert.equal(b.receive(rotationFrame(old, fresh)), "rotation");
  assert.equal(bOut.length, 2); // healthy copy still floods
  c.receive(bOut[1]);
  assert.equal(c.rotationFor(old.nodeId), fresh.nodeId);
  // First arrival spent.
  nowMs += 10_001;
  const old2 = Identity.generate("E");
  const fresh2 = Identity.generate("E");
  assert.equal(b.receive(rotationFrame(old2, fresh2, 1)), "rotation");
  assert.equal(b.rotationFor(old2.nodeId), fresh2.nodeId);
  assert.equal(bOut.length, 2);
  assert.equal(b.receive(rotationFrame(old2, fresh2)), "rotation");
  assert.equal(bOut.length, 3);
  c.receive(bOut[2]);
  assert.equal(c.rotationFor(old2.nodeId), fresh2.nodeId);
  // Actually forwarded is still seen, fresh budget or not.
  nowMs += 10_001;
  assert.equal(b.receive(rotationFrame(old2, fresh2)), "rotation");
  assert.equal(bOut.length, 3);
});

check("spent-TTL revocation copy does not block the healthy flood", () => {
  // The sharper mirror: the TTL is unsigned, so the thief can
  // re-emit a stolen key's genuine revocation at TTL 1 ahead of
  // the healthy flood. Remembering it suppressed the revocation
  // at this relay with one frame, and downstream kept accepting
  // the stolen key (SPEC section 4.6). Both orders pinned;
  // actually forwarded stays seen.
  let nowMs = 1_700_000_000_000;
  const tsUs = nowMs * 1000;
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now: () => nowMs,
    controlFrameBudget: 1,
    controlFrameWindowMs: 10_000,
  });
  const { node: c } = capturingNode({ name: "C", now: () => nowMs });
  const signed = (marker, fields, signer) =>
    signer.sign(encodeCbor(new Map([[1, marker], ...fields])));
  const other = Identity.generate("X");
  const otherNew = Identity.generate("X2");
  const rot = {
    old_pubkey: other.signingPubkey,
    new_pubkey: otherNew.signingPubkey,
    new_enc_pubkey: otherNew.encryptionPubkey,
    timestamp_us: tsUs,
    ttl: 5,
  };
  b.receive(
    encodeRotation({
      ...rot,
      signature: signed(
        "RMP-ROTATE",
        [[2, rot.old_pubkey], [3, rot.new_pubkey],
         [4, rot.new_enc_pubkey], [5, rot.timestamp_us]],
        other,
      ),
    }),
  );
  assert.equal(bOut.length, 1); // budget spent
  const revocation = (victim, ttl = 5) => {
    const fields = {
      pubkey: victim.signingPubkey,
      revoker_pubkey: victim.signingPubkey,
      reason: "compromised",
      timestamp_us: tsUs,
      ttl,
    };
    return encodeRevocation({
      ...fields,
      signature: signed(
        "RMP-REVOKE",
        [[2, fields.pubkey], [3, fields.revoker_pubkey],
         [4, fields.reason], [5, fields.timestamp_us]],
        victim,
      ),
    });
  };
  const victim = Identity.generate("V");
  assert.equal(b.receive(revocation(victim)), "revocation");
  assert.equal(bOut.length, 1); // suppressed
  nowMs += 10_001;
  assert.equal(b.receive(revocation(victim, 1)), "revocation");
  assert.equal(bOut.length, 1);
  assert.equal(c.isRevoked(victim.nodeId), false);
  assert.equal(b.receive(revocation(victim)), "revocation");
  assert.equal(bOut.length, 2);
  c.receive(bOut[1]);
  assert.equal(c.isRevoked(victim.nodeId), true);
  // First arrival spent.
  nowMs += 10_001;
  const victim2 = Identity.generate("W");
  assert.equal(b.receive(revocation(victim2, 1)), "revocation");
  assert.equal(b.isRevoked(victim2.nodeId), true);
  assert.equal(bOut.length, 2);
  assert.equal(b.receive(revocation(victim2)), "revocation");
  assert.equal(bOut.length, 3);
  c.receive(bOut[2]);
  assert.equal(c.isRevoked(victim2.nodeId), true);
  nowMs += 10_001;
  assert.equal(b.receive(revocation(victim2)), "revocation");
  assert.equal(bOut.length, 3);
});

await checkAsync("spent-TTL ACK copy does not block the healthy forward", async () => {
  // The ACK mirror of the two checks above: the TTL is unsigned
  // (the signature covers packet id, total and bitmap), so anyone
  // who heard the genuine ACK can re-emit its exact signed fields
  // at TTL 1, and a long honest path delivers such a copy too.
  // Remembering it poisoned the seen set with a frame this relay
  // never emitted: the healthy copy read as a duplicate, the
  // sender never learned of the delivery -- and for an
  // empty-bitmap reset, never retransmitted everything (SPEC
  // section 6.6). Oracles are the relay's actual emissions and
  // the sender's own reliable-send result.
  const { node: a, frames: aOut } = capturingNode({ name: "A" });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  const { node: relay, frames: relayOut } = capturingNode({ name: "R" });
  const promise = a.sendTextReliable(b.nodeId, LONG_TEXT, {
    ackWaitMs: 50,
    maxAttempts: 2,
  });
  // The fragments reach B off-relay; B's last answer is the
  // genuine complete ACK, captured instead of delivered.
  for (const frame of aOut) b.receive(frame);
  assert.equal(b.inbox[0].text, LONG_TEXT);
  const genuine = bOut.at(-1);
  const ack = decodeAck(genuine);
  assert.equal(ack.received.length, ack.total); // complete ACK
  assert.ok(ack.ttl > 1);
  // Exact signed fields at TTL 1 first: no emission at all.
  assert.equal(relay.receive(encodeAck({ ...ack, ttl: 1 })), "dropped");
  assert.equal(relayOut.length, 0);
  // The healthy copy is still forwarded, exactly once, one hop
  // spent -- and it is that emission that confirms the sender.
  assert.equal(relay.receive(genuine), "ack");
  assert.equal(relayOut.length, 1);
  assert.equal(decodeAck(relayOut[0]).ttl, ack.ttl - 1);
  assert.equal(a.receive(relayOut[0]), "ack");
  // Actually forwarded stays seen: neither a healthy repeat nor
  // another spent copy draws a second emission.
  assert.equal(relay.receive(genuine), "dropped");
  assert.equal(relay.receive(encodeAck({ ...ack, ttl: 1 })), "dropped");
  assert.equal(relayOut.length, 1);
  const { result } = await promise;
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 1);
  assert.deepEqual(result.missing, []);
});

await checkAsync("better-TTL control copy re-floods past a deflated forward (rotation, revocation, ACK)", async () => {
  // The deflated-but-not-spent mirror of the spent-TTL checks
  // above. The control TTL is unsigned, so a genuine frame can
  // arrive at a relay at TTL 2 first -- re-emitted by anyone who
  // heard it, or delivered by a long honest detour. The relay
  // forwards it at TTL 1, the next hop applies it and emits
  // nothing, and plain seen-set dedup then made the later
  // healthy TTL-5 exact copy read as a duplicate: nodes beyond
  // the next hop never got the rotation, revocation or ACK. The
  // seen tables now store the best TTL forwarded, so only a
  // copy at or below that best is a duplicate. Oracles are the
  // nodes' actual emissions and the far node's own state (the
  // sender's reliable-send result for the ACK), all in
  // simulation over captured in-memory frames, no radio.
  let nowMs = 1_700_000_000_000;
  const tsUs = nowMs * 1000;
  const signed = (marker, fields, signer) =>
    signer.sign(encodeCbor(new Map([[1, marker], ...fields])));
  const rotationFrame = (oldId, fresh, ttl = 5, enc = fresh.encryptionPubkey) => {
    const fields = {
      old_pubkey: oldId.signingPubkey,
      new_pubkey: fresh.signingPubkey,
      new_enc_pubkey: enc,
      timestamp_us: tsUs,
      ttl,
    };
    return encodeRotation({
      ...fields,
      signature: signed(
        "RMP-ROTATE",
        [[2, fields.old_pubkey], [3, fields.new_pubkey],
         [4, fields.new_enc_pubkey], [5, fields.timestamp_us]],
        oldId,
      ),
    });
  };
  const revocationFrame = (victim, ttl = 5, reason = "compromised") => {
    const fields = {
      pubkey: victim.signingPubkey,
      revoker_pubkey: victim.signingPubkey,
      reason,
      timestamp_us: tsUs,
      ttl,
    };
    return encodeRevocation({
      ...fields,
      signature: signed(
        "RMP-REVOKE",
        [[2, fields.pubkey], [3, fields.revoker_pubkey],
         [4, fields.reason], [5, fields.timestamp_us]],
        victim,
      ),
    });
  };

  // Rotation, with a one-frame budget so the same chain also
  // pins that a budget-suppressed better copy does not raise
  // the stored best TTL.
  {
    const { node: relay, frames: relayOut } = capturingNode({
      name: "R",
      now: () => nowMs,
      controlFrameBudget: 1,
      controlFrameWindowMs: 10_000,
    });
    const { node: next, frames: nextOut } = capturingNode({
      name: "N",
      now: () => nowMs,
    });
    const { node: far } = capturingNode({ name: "F", now: () => nowMs });
    const old = Identity.generate("D");
    const fresh = Identity.generate("D");
    // Deflated exact copy first: forwarded once, one hop only.
    assert.equal(relay.receive(rotationFrame(old, fresh, 2)), "rotation");
    assert.equal(relayOut.length, 1);
    assert.equal(decodeRotation(relayOut[0]).ttl, 1);
    assert.equal(next.receive(relayOut[0]), "rotation");
    assert.equal(next.rotationFor(old.nodeId), fresh.nodeId);
    assert.equal(nextOut.length, 0); // spent there: nothing onward
    assert.equal(far.rotationFor(old.nodeId), null);
    // A higher-TTL copy that is not the recorded signed fields
    // (same pair, a thief's X25519 key) is never forwarded.
    assert.equal(
      relay.receive(
        rotationFrame(old, fresh, 5, Identity.generate("T").encryptionPubkey),
      ),
      "invalid",
    );
    assert.equal(relayOut.length, 1);
    // The healthy copy while the budget window is full: no
    // emission, and the stored best stays deflated, so the same
    // copy retries once the window slides.
    assert.equal(relay.receive(rotationFrame(old, fresh, 5)), "rotation");
    assert.equal(relayOut.length, 1);
    nowMs += 10_001;
    assert.equal(relay.receive(rotationFrame(old, fresh, 5)), "rotation");
    assert.equal(relayOut.length, 2);
    assert.equal(decodeRotation(relayOut[1]).ttl, 4);
    assert.equal(next.receive(relayOut[1]), "rotation");
    assert.equal(nextOut.length, 1);
    assert.equal(decodeRotation(nextOut[0]).ttl, 3);
    assert.equal(far.receive(nextOut[0]), "rotation");
    assert.equal(far.rotationFor(old.nodeId), fresh.nodeId);
    // At or below the best is a duplicate again, fresh budget
    // or not.
    nowMs += 10_001;
    assert.equal(relay.receive(rotationFrame(old, fresh, 5)), "rotation");
    assert.equal(relay.receive(rotationFrame(old, fresh, 3)), "rotation");
    assert.equal(relayOut.length, 2);
  }

  // Revocation: the thief's deflated re-emission must not
  // strand the stolen key's revocation one hop out.
  {
    const { node: relay, frames: relayOut } = capturingNode({
      name: "R",
      now: () => nowMs,
    });
    const { node: next, frames: nextOut } = capturingNode({
      name: "N",
      now: () => nowMs,
    });
    const { node: far } = capturingNode({ name: "F", now: () => nowMs });
    const victim = Identity.generate("V");
    assert.equal(relay.receive(revocationFrame(victim, 2)), "revocation");
    assert.equal(relayOut.length, 1);
    assert.equal(decodeRevocation(relayOut[0]).ttl, 1);
    assert.equal(next.receive(relayOut[0]), "revocation");
    assert.equal(next.isRevoked(victim.nodeId), true);
    assert.equal(nextOut.length, 0);
    assert.equal(far.isRevoked(victim.nodeId), false);
    // A different genuine revocation of the same key at a higher
    // TTL is not the recorded copy: never forwarded, and it does
    // not block the recorded copy's better-TTL retry.
    assert.equal(
      relay.receive(revocationFrame(victim, 5, "another reason")),
      "revocation",
    );
    assert.equal(relayOut.length, 1);
    assert.equal(relay.receive(revocationFrame(victim, 5)), "revocation");
    assert.equal(relayOut.length, 2);
    assert.equal(decodeRevocation(relayOut[1]).ttl, 4);
    assert.equal(next.receive(relayOut[1]), "revocation");
    assert.equal(nextOut.length, 1);
    assert.equal(decodeRevocation(nextOut[0]).ttl, 3);
    assert.equal(far.receive(nextOut[0]), "revocation");
    assert.equal(far.isRevoked(victim.nodeId), true);
    assert.equal(relay.receive(revocationFrame(victim, 5)), "revocation");
    assert.equal(relay.receive(revocationFrame(victim, 4)), "revocation");
    assert.equal(relayOut.length, 2);
  }

  // ACK: a deflated forward dies at the next hop, so the sender
  // beyond it never learns of the delivery unless the healthy
  // copy is forwarded again.
  {
    const { node: a, frames: aOut } = capturingNode({ name: "A" });
    const { node: b, frames: bOut } = capturingNode({ name: "B" });
    const { node: relay, frames: relayOut } = capturingNode({ name: "R" });
    const { node: next, frames: nextOut } = capturingNode({ name: "N" });
    const promise = a.sendTextReliable(b.nodeId, LONG_TEXT, {
      ackWaitMs: 50,
      maxAttempts: 2,
    });
    for (const frame of aOut) b.receive(frame);
    assert.equal(b.inbox[0].text, LONG_TEXT);
    const ack = decodeAck(bOut.at(-1));
    assert.equal(ack.received.length, ack.total); // complete ACK
    assert.equal(relay.receive(encodeAck({ ...ack, ttl: 2 })), "ack");
    assert.equal(relayOut.length, 1);
    assert.equal(decodeAck(relayOut[0]).ttl, 1);
    assert.equal(next.receive(relayOut[0]), "dropped"); // spent there
    assert.equal(nextOut.length, 0);
    // A higher-TTL copy whose signature does not verify is never
    // forwarded and does not raise the stored best.
    assert.equal(
      relay.receive(
        encodeAck({ ...ack, ttl: 5, signature: Buffer.alloc(64, 9) }),
      ),
      "dropped",
    );
    assert.equal(relayOut.length, 1);
    assert.equal(relay.receive(encodeAck({ ...ack, ttl: 5 })), "ack");
    assert.equal(relayOut.length, 2);
    assert.equal(decodeAck(relayOut[1]).ttl, 4);
    assert.equal(next.receive(relayOut[1]), "ack");
    assert.equal(nextOut.length, 1);
    assert.equal(decodeAck(nextOut[0]).ttl, 3);
    assert.equal(a.receive(nextOut[0]), "ack");
    assert.equal(relay.receive(encodeAck({ ...ack, ttl: 5 })), "dropped");
    assert.equal(relay.receive(encodeAck({ ...ack, ttl: 4 })), "dropped");
    assert.equal(relayOut.length, 2);
    const { result } = await promise;
    assert.equal(result.delivered, true);
    assert.equal(result.attempts, 1);
    assert.deepEqual(result.missing, []);
  }
});

await checkAsync("same-bitmap ACK for another total does not block the genuine forward", async () => {
  // The signed total is part of an ACK's identity, not decoration:
  // the bitmap is ceil(total / 8) bytes, so a partial ACK for
  // total 8 holding fragments 0..4 and the complete ACK for
  // total 5 holding 0..4 carry the identical bitmap byte (0x1f),
  // and an empty-bitmap reset is 0x00 for either total. This is
  // reachable without any key: fragments are unauthenticated
  // (CRC32 only) and the packet_id and destination travel in
  // cleartext, so anyone who heard the genuine fragments can send
  // the destination forged fragments claiming total 8 under the
  // same id, and the destination itself signs the partial ACK
  // below (id reuse across origins reaches the same collision
  // honestly). Deduplicating the flood by id, bitmap and signer
  // alone made that genuinely signed decoy, forwarded first at
  // TTL 5, swallow the genuine complete ACK at the same TTL as a
  // duplicate, so the sender beyond the relay never confirmed a
  // delivered message. Oracles are the relay's actual emissions,
  // the sender's tracker and its reliable-send result, in
  // simulation over captured in-memory frames, no radio.
  const { node: a, frames: aOut } = capturingNode({ name: "A" });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  const { node: relay, frames: relayOut } = capturingNode({ name: "R" });
  const text = "resilient mesh ".repeat(20); // 300 chars: 5 fragments
  const promise = a.sendTextReliable(b.nodeId, text, {
    ackWaitMs: 50,
    maxAttempts: 2,
  });
  assert.equal(aOut.length, 5);
  const genuineFragment = decodeFragment(aOut[0]);
  assert.equal(genuineFragment.total, 5);
  // Forged fragments claiming total 8 under the genuine id,
  // addressed to B: B signs a partial ACK for what that version
  // holds, fragments 0..4.
  for (let index = 0; index < 5; index++)
    b.receive(
      encodeFragment({
        packet_id: genuineFragment.packet_id,
        index,
        total: 8,
        chunk: Buffer.alloc(10, 0x78),
        destination: b.nodeId,
        ttl: genuineFragment.ttl,
      }),
    );
  const decoyFrame = bOut.at(-1);
  const decoy = decodeAck(decoyFrame);
  assert.equal(decoy.total, 8);
  assert.deepEqual(decoy.received, [0, 1, 2, 3, 4]); // partial, not complete
  assert.equal(decoy.ttl, 5);
  assert.equal(decoy.verify(b.nodeId), true); // B really signed it
  // The decoy floods first, exactly once, and confirms nothing at
  // the sender: its total is not the tracked packet's total.
  assert.equal(relay.receive(decoyFrame), "ack");
  assert.equal(relayOut.length, 1);
  assert.equal(decodeAck(relayOut[0]).total, 8);
  assert.equal(decodeAck(relayOut[0]).ttl, 4);
  assert.equal(a.receive(relayOut[0]), "ack"); // ends at A, unrecorded
  const tracker = a._ackTracker.get(genuineFragment.packet_id);
  assert.equal(tracker.complete, false);
  assert.equal(tracker.received.size, 0);
  // The genuine fragments deliver off-relay; B's complete ACK
  // differs from the decoy only in the signed total (and so the
  // signature): same id, same bitmap bytes, same signer, TTL 5.
  for (const frame of aOut) b.receive(frame);
  assert.equal(b.inbox[0].text, text);
  const genuineFrame = bOut.at(-1);
  const genuine = decodeAck(genuineFrame);
  assert.equal(genuine.total, 5);
  assert.deepEqual(genuine.received, [0, 1, 2, 3, 4]); // complete
  assert.equal(genuine.ttl, 5);
  assert.equal(genuine.packet_id, decoy.packet_id);
  assert.deepEqual(genuine.bitmap, decoy.bitmap);
  assert.deepEqual(genuine.signer_pubkey, decoy.signer_pubkey);
  // A different signed ACK, not a duplicate: it must forward at
  // the same TTL the decoy was forwarded at, and that emission
  // is what completes the sender's tracker.
  assert.equal(relay.receive(genuineFrame), "ack");
  assert.equal(relayOut.length, 2);
  assert.equal(decodeAck(relayOut[1]).total, 5);
  assert.equal(decodeAck(relayOut[1]).ttl, 4);
  assert.equal(a.receive(relayOut[1]), "ack");
  assert.equal(tracker.complete, true);
  // Each total stays deduplicated on its own: neither repeat
  // draws another emission.
  assert.equal(relay.receive(genuineFrame), "dropped");
  assert.equal(relay.receive(decoyFrame), "dropped");
  assert.equal(relayOut.length, 2);
  // The originated copies coming back to B through the flood are
  // not forwarded again by B either, for either total: the
  // remember-on-send key and the relay lookup key are the same.
  const bEmissions = bOut.length;
  assert.equal(b.receive(genuineFrame), "dropped");
  assert.equal(b.receive(decoyFrame), "dropped");
  assert.equal(bOut.length, bEmissions);
  const { result } = await promise;
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 1);
  assert.deepEqual(result.missing, []);

  // Empty-bitmap mirror: a reset is 0x00 for total 8 and total 5
  // alike. Junk reassemblies under one id draw a genuinely
  // signed reset per total from the destination, and the relay
  // must forward both -- swallowing the second would leave that
  // sender trusting partial bitmaps instead of retransmitting
  // everything (SPEC section 6.6).
  {
    const { node: dest, frames: destOut } = capturingNode({ name: "B" });
    const { node: resetRelay, frames: resetRelayOut } = capturingNode({
      name: "R",
    });
    const packetId = "ab".repeat(16);
    const junkReassembly = (total) => {
      for (let index = 0; index < total; index++)
        dest.receive(
          encodeFragment({
            packet_id: packetId,
            index,
            total,
            chunk: Buffer.alloc(10, 0xff),
            destination: dest.nodeId,
            ttl: 5,
          }),
        );
      return destOut.at(-1);
    };
    const reset8Frame = junkReassembly(8);
    const reset5Frame = junkReassembly(5);
    const reset8 = decodeAck(reset8Frame);
    const reset5 = decodeAck(reset5Frame);
    assert.deepEqual(reset8.received, []);
    assert.deepEqual(reset5.received, []);
    assert.deepEqual(reset5.bitmap, reset8.bitmap);
    assert.equal(reset8.verify(dest.nodeId), true);
    assert.equal(reset5.verify(dest.nodeId), true);
    assert.equal(resetRelay.receive(reset8Frame), "ack");
    assert.equal(resetRelay.receive(reset5Frame), "ack");
    assert.equal(resetRelayOut.length, 2);
    assert.equal(decodeAck(resetRelayOut[0]).total, 8);
    assert.equal(decodeAck(resetRelayOut[1]).total, 5);
    assert.equal(resetRelay.receive(reset8Frame), "dropped");
    assert.equal(resetRelay.receive(reset5Frame), "dropped");
    assert.equal(resetRelayOut.length, 2);
  }
});

// -- routed ACKs (SPEC section 6.6): breadcrumbs carry ACKs back
// along the fragments' return path instead of flooding them,
// mirroring tests/test_ack.py. Simulation only: frames cross
// over hand-wired in-memory links naming the delivering
// neighbor, never a radio.

function isAckFrame(frame) {
  try {
    decodeAck(frame);
    return true;
  } catch {
    return false;
  }
}

// Wire nodes to explicit peer lists, counting ACK transmissions
// by method: broadcast (flood) vs unicast (directed transmitTo
// that reached its target). Deliveries name the sending
// neighbor, as the emulated medium and linkNodes() do.
function wirePeers(peersByNode) {
  const counts = new Map();
  for (const [node, peers] of peersByNode) {
    const count = { unicastAck: 0, broadcastAck: 0 };
    counts.set(node, count);
    node.transmit = (frame) => {
      if (isAckFrame(frame)) count.broadcastAck += 1;
      for (const peer of peers) peer.receive(frame, node.nodeId);
      return peers.length;
    };
    node.transmitTo = (frame, targetNodeId) => {
      const peer = peers.find((candidate) => candidate.nodeId === targetNodeId);
      if (!peer) return 0;
      if (isAckFrame(frame)) count.unicastAck += 1;
      peer.receive(frame, node.nodeId);
      return 1;
    };
  }
  return counts;
}

await checkAsync("ACKs route back along the breadcrumb chain, never flooding", async () => {
  // A - B - C line, no beacons and no routes: the fragments
  // flood, so this tests the breadcrumb mechanism on its own,
  // not the route table. B records a breadcrumb (the packet
  // came from A) when its reassembly verifies; C unicasts each
  // ACK to B and B unicasts it on to A — one ACK per fragment,
  // two directed hops each, none flooded. The destination and
  // the origin record no breadcrumb: C answers the delivering
  // neighbor directly and A's ACKs end in its tracker.
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
  const c = new MeshNode({ name: "C", maxFrameBytes: 200 });
  const counts = wirePeers(
    new Map([
      [a, [b]],
      [b, [a, c]],
      [c, [b]],
    ]),
  );
  const { packet, result } = await a.sendTextReliable(c.nodeId, LONG_TEXT, {
    ackWaitMs: 0,
  });
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 1);
  assert.equal(c.inbox.length, 1);
  assert.equal(c.inbox[0].text, LONG_TEXT);
  const key = `${packet.packet_id}:${c.nodeId}`;
  assert.equal(b._ackBreadcrumbs.get(key), a.nodeId);
  assert.equal(c._ackBreadcrumbs.has(key), false);
  assert.equal(a._ackBreadcrumbs.has(key), false);
  const unicast = [...counts.values()].reduce(
    (sum, count) => sum + count.unicastAck,
    0,
  );
  const broadcast = [...counts.values()].reduce(
    (sum, count) => sum + count.broadcastAck,
    0,
  );
  // One ACK per fragment x 2 hops, all unicast, none flooded.
  assert.equal(unicast, 2 * result.fragmentsSent);
  assert.equal(broadcast, 0);
});

check("ACK without a breadcrumb floods; a broadcast-only transport floods too", () => {
  // The relay never saw a fragment of the packet, so it has no
  // breadcrumb for it: the ACK floods onward, as before routed
  // ACKs. A missing breadcrumb can only cost airtime, never
  // delivery. The same holds when a breadcrumb exists but the
  // transport cannot address one neighbor (no transmitTo).
  const a = new MeshNode({ name: "A" });
  const c = new MeshNode({ name: "C" });
  const { frames: cOut } = capturingNode();
  c.transmit = (frame) => cOut.push(Buffer.from(frame));
  c._sendAck("dd".repeat(16), 6, [0, 1]);
  const ackFrame = cOut[0];

  const relay = new MeshNode({ name: "B" });
  let broadcast = 0;
  let directed = 0;
  relay.transmit = () => {
    broadcast += 1;
    return 1;
  };
  relay.transmitTo = () => {
    directed += 1;
    return 1;
  };
  assert.equal(relay.receive(ackFrame, c.nodeId), "ack");
  assert.equal(
    relay._ackBreadcrumbs.has(`${"dd".repeat(16)}:${c.nodeId}`),
    false,
  );
  assert.equal(broadcast, 1); // flooded onward
  assert.equal(directed, 0);

  const broadcastOnly = new MeshNode({ name: "B2" });
  broadcastOnly._rememberBreadcrumb("dd".repeat(16), c.nodeId, a.nodeId);
  let broadcast2 = 0;
  broadcastOnly.transmit = () => {
    broadcast2 += 1;
    return 1;
  };
  broadcastOnly.transmitTo = null; // cannot address one neighbor
  assert.equal(broadcastOnly.receive(ackFrame, c.nodeId), "ack");
  assert.equal(broadcast2, 1); // breadcrumb known, still floods
});

check("ACK breadcrumb next hop unreachable falls back to flooding", () => {
  // B's breadcrumb points at A, but A is offline when the ACK
  // arrives: the unicast reaches nobody, so B floods the ACK
  // instead — nothing is lost but airtime.
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  b._rememberBreadcrumb("ee".repeat(16), c.nodeId, a.nodeId);
  let directedAttempts = 0;
  let broadcast = 0;
  b.transmitTo = () => {
    directedAttempts += 1;
    return 0; // A unreachable
  };
  b.transmit = () => {
    broadcast += 1;
    return 1;
  };
  const { frames: cOut } = capturingNode();
  c.transmit = (frame) => cOut.push(Buffer.from(frame));
  c._sendAck("ee".repeat(16), 6, [0, 1]);
  assert.equal(b.receive(cOut[0], c.nodeId), "ack");
  assert.equal(directedAttempts, 1); // tried the breadcrumb first
  assert.equal(broadcast, 1); // then flooded
});

check("breadcrumb table is bounded at 256; first verified receipt wins", () => {
  // A flood of fragments for distinct packets cannot grow the
  // table without limit: the oldest entries are evicted first.
  const a = new MeshNode({ name: "A" });
  const destination = "ee".repeat(32);
  const neighbor = "ff".repeat(32);
  for (let i = 0; i < MAX_ACK_BREADCRUMBS + 10; i++)
    a._rememberBreadcrumb(
      i.toString(16).padStart(32, "0"),
      destination,
      neighbor,
    );
  assert.equal(a._ackBreadcrumbs.size, MAX_ACK_BREADCRUMBS);
  assert.equal(
    a._ackBreadcrumbs.has(`${(0).toString(16).padStart(32, "0")}:${destination}`),
    false,
  );
  assert.equal(
    a._ackBreadcrumbs.has(`${(9).toString(16).padStart(32, "0")}:${destination}`),
    false,
  );
  const newest = (MAX_ACK_BREADCRUMBS + 9).toString(16).padStart(32, "0");
  assert.equal(a._ackBreadcrumbs.get(`${newest}:${destination}`), neighbor);
  // First receipt wins: re-remembering a packet still in the
  // table does not move it to another neighbor.
  const kept = (200).toString(16).padStart(32, "0");
  a._rememberBreadcrumb(kept, destination, "aa".repeat(32));
  assert.equal(a._ackBreadcrumbs.get(`${kept}:${destination}`), neighbor);
  // The same id addressed elsewhere is a different packet with
  // its own return path, not a duplicate of the first.
  const elsewhere = "dd".repeat(32);
  a._rememberBreadcrumb(kept, elsewhere, "aa".repeat(32));
  assert.equal(a._ackBreadcrumbs.get(`${kept}:${elsewhere}`), "aa".repeat(32));
});

await checkAsync("forged fragment cannot poison the ACK breadcrumb", async () => {
  // Fragments are unauthenticated (CRC32 only) and the packet_id
  // travels in cleartext, so an attacker who learned the id
  // could race one forged fragment naming it to a relay before
  // the genuine fragments arrived. Recording the return path
  // from that first fragment would unicast every genuine ACK to
  // the attacker — reachable, so the flood fallback would never
  // fire and the ACK would die there. The breadcrumb is
  // recorded only when a reassembled packet verifies, from the
  // neighbor that delivered the completing fragment.
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
  const c = new MeshNode({ name: "C", maxFrameBytes: 200 });
  const d = new MeshNode({ name: "D", maxFrameBytes: 200 });
  // D is a neighbor of the relay B only, so an ACK unicast to D
  // would reach it and never fall back to flooding.
  const counts = wirePeers(
    new Map([
      [a, [b]],
      [b, [a, c, d]],
      [c, [b]],
      [d, [b]],
    ]),
  );
  const packet = a._createPacket("TEXT", c.nodeId, {
    encrypted: false,
    text: LONG_TEXT,
  });
  const total = fragmentBytes(packet.toCbor(), packet.packet_id, {
    maxBytes: 200,
    destination: c.nodeId,
    ttl: packet.ttl,
  }).length;
  const forged = encodeFragment({
    packet_id: packet.packet_id,
    index: 0,
    total,
    chunk: Buffer.alloc(10, 0x78),
    destination: c.nodeId,
    ttl: packet.ttl,
  });
  assert.equal(b.receive(forged, d.nodeId), "fragment");
  // The forged fragment taught B no return path.
  const key = `${packet.packet_id}:${c.nodeId}`;
  assert.equal(b._ackBreadcrumbs.has(key), false);
  const result = await a.sendReliable(packet, { ackWaitMs: 0 });
  // The forged fragment still poisons B's first reassembly (the
  // reset/retransmission machinery answers that), so delivery
  // takes a second round — but the ACKs return via A, the
  // neighbor that delivered the verified packet's fragments,
  // and none is sent to D or flooded.
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 2);
  assert.equal(c.inbox.length, 1);
  assert.equal(c.inbox[0].text, LONG_TEXT);
  assert.equal(b._ackBreadcrumbs.get(key), a.nodeId);
  assert.equal(counts.get(d).unicastAck, 0);
  assert.equal(counts.get(d).broadcastAck, 0);
  const broadcast = [...counts.values()].reduce(
    (sum, count) => sum + count.broadcastAck,
    0,
  );
  assert.equal(broadcast, 0);
});

check("poisoned reassembly draws a reset ACK, then genuine fragments deliver", () => {
  const { node: a, frames } = capturingNode({ name: "A", maxFrameBytes: 200 });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  a.sendText(b.nodeId, LONG_TEXT);
  const genuine = decodeFragment(frames[0]);
  const poisoned = encodeFragment({
    ...genuine,
    chunk: Buffer.alloc(genuine.chunk.length, 0x5a),
  });
  b.receive(poisoned); // forged chunk wins the slot (CRC is not a MAC)
  for (const frame of frames) b.receive(frame);
  assert.equal(b.inbox.length, 0); // never delivered, never confirmed
  const reset = decodeAck(bOut.at(-1));
  assert.deepEqual(reset.received, []); // empty bitmap: retransmit all
  assert.equal(reset.verify(b.nodeId), true);
  for (const frame of frames) b.receive(frame);
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, LONG_TEXT);
  const complete = decodeAck(bOut.at(-1));
  assert.equal(complete.received.length, complete.total);
});

await checkAsync("lost reset ACK: union of partials retransmits all", async () => {
  // SPEC section 6.6: "A lost ACK is harmless", and delivery
  // needs a single complete ACK, never a union of partials. A
  // forged fragment 0 poisons B's reassembly, so B partial-ACKs
  // every index but the last, then discards the poisoned packet
  // and answers the last fragment with an empty-bitmap reset —
  // which is lost on the air here. A resends only the one
  // unconfirmed fragment, B (now holding just it) partial-ACKs
  // just it, and the union of the two versions covers every
  // index while no version ever verified. The sender must not
  // stop with budget unused: confirmations that cover
  // everything yet brought no complete ACK are stale, so the
  // next round clears them and retransmits every fragment.
  const run = async (maxAttempts) => {
    const a = new MeshNode({ name: "A" });
    const b = new MeshNode({ name: "B" });
    const transmitted = [];
    let total = 0;
    let injected = false;
    let resetsDropped = 0;
    a.transmit = (frame) => {
      const fragment = decodeFragment(frame);
      total = fragment.total;
      transmitted.push(fragment.index);
      if (!injected) {
        injected = true; // forged chunk wins slot 0 (CRC is not a MAC)
        b.receive(
          encodeFragment({
            ...fragment,
            chunk: Buffer.alloc(fragment.chunk.length, 0x58),
          }),
        );
      }
      b.receive(frame);
      return 1;
    };
    b.transmit = (frame) => {
      if (decodeAck(frame).received.length === 0) {
        resetsDropped++; // the reset ACK is lost on the air
        return 1;
      }
      a.receive(frame);
      return 1;
    };
    const { result } = await a.sendTextReliable(b.nodeId, LONG_TEXT, {
      ackWaitMs: 0,
      maxAttempts,
    });
    return { a, b, result, transmitted, total, resetsDropped };
  };
  const { b, result, transmitted, total, resetsDropped } = await run(3);
  const all = [...Array(total).keys()];
  assert.ok(total > 2);
  assert.equal(resetsDropped, 1);
  // Everything, then only the unconfirmed last fragment, then —
  // the union full but nothing verified — everything again,
  // inside the same 3-attempt budget.
  assert.deepEqual(transmitted, [...all, total - 1, ...all]);
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 3);
  assert.equal(result.fragmentsSent, 2 * total + 1);
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, LONG_TEXT);
  // The same union with the budget spent gives up honestly: the
  // attempts actually used, and no claim of unconfirmed
  // fragments when every index was confirmed held at some point.
  const spent = await run(2);
  assert.equal(spent.resetsDropped, 1);
  assert.equal(spent.result.delivered, false);
  assert.equal(spent.result.attempts, 2);
  assert.deepEqual(spent.result.missing, []);
  assert.equal(spent.result.stored, true);
  assert.equal(
    spent.result.note,
    "gave up after 2 attempts; every fragment was confirmed held but no complete ACK arrived",
  );
  // A complete ACK arriving during the wait ends the send
  // without counting a round that transmitted nothing.
  const a = new MeshNode({ name: "A" });
  const late = new MeshNode({ name: "B" });
  const acks = [];
  a.transmit = (frame) => {
    late.receive(frame);
    return 1;
  };
  late.transmit = (frame) => {
    acks.push(Buffer.from(frame));
    return 1;
  };
  const promise = a.sendTextReliable(late.nodeId, LONG_TEXT, {
    ackWaitMs: 20,
  });
  a.receive(acks.at(-1)); // the complete ACK, mid-wait
  const { result: waited } = await promise;
  assert.equal(waited.delivered, true);
  assert.equal(waited.attempts, 1);
});

check("maxFrameBytes fragments on send and relay; every frame fits", () => {
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
  const c = new MeshNode({ name: "C", maxFrameBytes: 200 });
  const seen = [];
  for (const [node, peers] of [
    [a, [b]],
    [b, [a, c]],
    [c, [b]],
  ])
    node.transmit = (frame) => {
      seen.push(frame.length);
      for (const peer of peers) peer.receive(frame);
      return peers.length;
    };
  a.sendText(c.nodeId, LONG_TEXT);
  assert.ok(seen.length > 3);
  assert.ok(seen.every((length) => length <= 200));
  assert.equal(c.inbox.length, 1);
  assert.equal(c.inbox[0].text, LONG_TEXT);
});

await checkAsync("reliable short text is best-effort and says so", async () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  const { result } = await a.sendTextReliable(b.nodeId, "hi", {
    ackWaitMs: 0,
  });
  assert.equal(result.delivered, false);
  assert.match(result.note, /fits one frame/);
  assert.equal(b.inbox[0].text, "hi");
});

check("stale partial reassembly expires; a full resend still delivers", () => {
  let nowMs = 1_000_000;
  // Sender on B's fake clock too: a real-clock packet would be
  // signed decades in B's future and rejected as such, which is
  // not what this reassembly-expiry check is about.
  const { node: a, frames } = capturingNode({
    name: "A",
    now: () => nowMs,
  });
  const b = new MeshNode({ name: "B", now: () => nowMs });
  const packet = a.sendText(b.nodeId, "first half now, rest a minute later");
  const whole = frames[0];
  const half = Math.ceil(whole.length / 2);
  const fragment = (index) =>
    encodeFragment({
      packet_id: packet.packet_id,
      index,
      total: 2,
      chunk: whole.subarray(index * half, (index + 1) * half),
      destination: b.nodeId,
      ttl: packet.ttl,
    });
  assert.equal(b.receive(fragment(0)), "fragment");
  nowMs += 61_000; // past the 60 s reassembly timeout
  // The held half expired, so the second half alone delivers
  // nothing; resending the first half completes it.
  assert.equal(b.receive(fragment(1)), "fragment");
  assert.equal(b.inbox.length, 0);
  assert.equal(b.receive(fragment(0)), "delivered");
  assert.equal(b.inbox[0].text, "first half now, rest a minute later");
});

// -- distance-vector routing (SPEC section 4.7) ----------------------
//
// Simulation only: nodes exchange frames over the in-memory link
// helper and the emulated medium (transport.mjs). No radio, no
// field claim.

const LOSSLESS_WIFI = { ...WIFI_DIRECT, lossRate: 0 };

// Beacon once and advertise until every node routes to every other
// (triggered updates propagate synchronously, so one round is
// usually enough; the loop is a safety net, as in the Python
// suite's converge()).
function convergeRouting(nodes) {
  for (const node of nodes) node.sendBeacon();
  for (let round = 0; round < 3; round++) {
    for (const node of nodes) node.advertiseRoutes();
    if (
      nodes.every((node) =>
        nodes.every(
          (other) =>
            other === node || node.routes.lookup(other.nodeId) !== null,
        ),
      )
    )
      return;
  }
  throw new Error("routes did not converge");
}

check("route table: feasibility, refresh re-costing, retraction, expiry", () => {
  let nowMs = 1_000_000;
  const table = new RouteTable("self", { now: () => nowMs });
  // Stored metric adds the link cost to the advertised metric.
  assert.equal(table.update("d1", "b", 1, 0), "accepted");
  assert.equal(table.lookup("d1").metric, LINK_COST);
  assert.equal(table.lookup("d1").nextHop, "b");
  // Same seqno, worse metric: rejected. Same seqno, lower: accepted.
  assert.equal(table.update("d1", "c", 1, 512), "rejected");
  assert.equal(table.lookup("d1").nextHop, "b");
  assert.equal(table.update("d1", "c", 1, 0, { linkCost: 128 }), "accepted");
  assert.equal(table.lookup("d1").metric, 128);
  // Older seqno: rejected even at metric 0. Newer seqno wins even
  // with a worse metric — genuinely newer information.
  assert.equal(table.update("d1", "b", 0, 0), "rejected"); // seqno < 1
  assert.equal(table.update("d1", "b", 2, 4096), "accepted");
  assert.equal(table.lookup("d1").metric, 4096 + LINK_COST);
  assert.equal(table.update("d1", "b", 1, 0), "rejected"); // stale generation
  // Refresh from the same neighbor at the same advertised metric
  // re-costs when only the measured link cost moved (degrade and
  // improve), without changing the next hop.
  assert.equal(table.update("d1", "b", 2, 4096, { linkCost: 512 }), "refreshed");
  assert.equal(table.lookup("d1").metric, 4096 + 512);
  // Improving again lowers the total, which is a strictly better
  // route for the same generation: accepted, same next hop.
  assert.equal(table.update("d1", "b", 2, 4096, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("d1").metric, 4096 + 256);
  assert.equal(table.lookup("d1").nextHop, "b");
  // But a metric increase ADVERTISED by the neighbor is rejected:
  // counting to infinity stays impossible.
  assert.equal(table.update("d1", "b", 2, 8192), "rejected");
  assert.equal(table.lookup("d1").metric, 4096 + 256);
  // A refresh extends expiry: 80 s on, still live after a refresh.
  nowMs += 80_000;
  assert.equal(table.update("d1", "b", 2, 4096), "refreshed");
  nowMs += 80_000;
  assert.ok(table.lookup("d1"));
  // Self-routes and malformed updates are rejected.
  assert.equal(table.update("self", "b", 1, 0), "rejected");
  assert.equal(table.update("d2", "self", 1, 0), "rejected");
  assert.equal(table.update("d2", "b", 1, INFINITY_METRIC + 1), "rejected");
  assert.equal(table.update("d2", "b", 1, 0, { linkCost: 0 }), "rejected");
  assert.equal(
    table.update("d2", "b", 1, 0, { linkCost: MAX_LINK_COST + 1 }),
    "rejected",
  );
  // Retraction only concerns the path through its sender: c's
  // retraction cannot kill the route via b; b's can, and then a
  // stale finite advertisement from the same generation cannot
  // resurrect it — until the source entry expires (90 s).
  assert.equal(table.update("d1", "c", 2, INFINITY_METRIC), "rejected");
  assert.ok(table.lookup("d1"));
  assert.equal(table.update("d1", "b", 2, INFINITY_METRIC), "retracted");
  assert.equal(table.lookup("d1"), null);
  assert.equal(table.update("d1", "b", 2, 0), "rejected");
  nowMs += 91_000;
  assert.equal(table.update("d1", "b", 2, 0), "accepted");
  // Expiry prunes silently; removeVia returns destination order.
  table.update("d2", "b", 1, 0);
  table.update("d3", "c", 1, 0);
  assert.deepEqual(
    table.removeVia("b").map((route) => route.destination),
    ["d1", "d2"],
  );
  nowMs += 91_000;
  assert.deepEqual(
    table.prune().map((route) => route.destination),
    ["d3"],
  );
  assert.equal(table.size, 0);
  // Own seqno and reidentify (rotation): the old address stays a
  // self-route, the table keeps its routes.
  assert.equal(table.bumpOwnSeqno(), 2);
  table.update("d9", "b", 1, 0);
  table.reidentify("self2");
  assert.equal(table.ownNodeId, "self2");
  assert.equal(table.update("self", "b", 1, 0), "rejected");
  assert.equal(table.update("d8", "self", 1, 0), "rejected");
  assert.ok(table.lookup("d9"));
});

check("route table caps: full table and source-table eviction", () => {
  let nowMs = 1_000_000;
  const full = new RouteTable("self", { now: () => nowMs, maxRoutes: 2 });
  assert.equal(full.update("d1", "n", 1, 0), "accepted");
  assert.equal(full.update("d2", "n", 1, 0), "accepted");
  assert.equal(full.update("d3", "n", 1, 0), "rejected"); // table full
  assert.equal(full.update("d1", "n", 2, 0), "accepted"); // existing improves
  // Source table capped against a retraction flood: oldest
  // retraction-only entry evicted, live routes never evicted.
  const table = new RouteTable("self", {
    now: () => nowMs,
    maxSeenDestinations: 3,
  });
  for (let i = 0; i < 16; i++)
    assert.equal(table.update(`r${i}`, "n", 1, INFINITY_METRIC), "ignored");
  assert.equal(table.size, 0);
  assert.equal(table.update("r15", "n", 1, 0), "rejected"); // still remembered
  assert.equal(table.update("r0", "n", 1, 0), "accepted"); // evicted: re-learned
  for (let i = 16; i < 24; i++)
    assert.equal(table.update(`r${i}`, "n", 1, INFINITY_METRIC), "ignored");
  assert.equal(table.seenSeqno("r0"), 1); // live route's entry kept
  assert.ok(table.lookup("r0"));
  // Every entry backing a live route: a retraction for an unknown
  // destination is ignored and not remembered, and a new finite
  // route is rejected rather than stored unremembered.
  const capped = new RouteTable("self", {
    now: () => nowMs,
    maxRoutes: 8,
    maxSeenDestinations: 2,
  });
  capped.update("d1", "n", 1, 0);
  capped.update("d2", "n", 1, 0);
  assert.equal(capped.update("dx", "n", 1, INFINITY_METRIC), "ignored");
  assert.equal(capped.seenSeqno("dx"), null);
  assert.equal(capped.update("d3", "n", 1, 0), "rejected");
  assert.equal(capped.update("d1", "n", 1, INFINITY_METRIC), "retracted");
  assert.equal(capped.update("d1", "n", 1, 0), "rejected");
  assert.throws(
    () => new RouteTable("self", { maxSeenDestinations: 0 }),
    RangeError,
  );
});

check("route metric never reaches infinity: too-far rejected unremembered, ETX crossing drops and recovers", () => {
  let nowMs = 1_000_000;
  const table = new RouteTable("self", { now: () => nowMs });
  // Boundary: a total of 65534 is a real route, 65535 is infinity
  // and never stored — and the too-far advertisement leaves no
  // source-table entry, so the same seqno at a clean metric is
  // still learned afterwards.
  assert.equal(table.update("d1", "b", 1, 65278, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("d1").metric, 65534);
  assert.equal(table.update("d2", "b", 1, 65279, { linkCost: 256 }), "rejected");
  assert.equal(table.lookup("d2"), null);
  assert.equal(table.seenSeqno("d2"), null);
  assert.equal(table.update("d2", "b", 1, 0, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("d2").metric, 256);
  // A finite advertisement far past infinity once the link cost is
  // added (65534 + 256) is likewise rejected unremembered, never
  // stored to be re-advertised in a frame peers would refuse whole.
  assert.equal(table.update("d3", "b", 1, 65534, { linkCost: 256 }), "rejected");
  assert.equal(table.lookup("d3"), null);
  assert.equal(table.seenSeqno("d3"), null);
  assert.equal(table.update("d3", "b", 1, 0, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("d3").metric, 256);
  // ETX crossing: the neighbor still advertises 63000, but this
  // node's measured link cost degrades to 4096, so the re-costed
  // total (67096) reaches past infinity. The route is dropped as
  // unreachable, not stored at an impossible metric, while its
  // generation stays remembered.
  assert.equal(table.update("d4", "b", 5, 63000, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("d4").metric, 63256);
  assert.equal(
    table.update("d4", "b", 5, 63000, { linkCost: 4096 }),
    "unreachable",
  );
  assert.equal(table.lookup("d4"), null);
  assert.equal(table.seenSeqno("d4"), 5);
  // An older generation stays stale, and a same-generation path no
  // better than the dropped route's 63256 (65000 + 256 = 65256 via
  // another neighbor) cannot resurrect it; a strictly better one
  // can, from any neighbor.
  assert.equal(table.update("d4", "c", 4, 0, { linkCost: 256 }), "rejected");
  assert.equal(table.update("d4", "c", 5, 65000, { linkCost: 256 }), "rejected");
  assert.equal(table.lookup("d4"), null);
  assert.equal(table.update("d4", "c", 5, 1000, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("d4").metric, 1256);
  assert.equal(table.lookup("d4").nextHop, "c");
  // Recovery on the same path: after the same drop, the same
  // neighbor advertising the same 63000 over a link improved to
  // 512 is stored again at 63512, even though that is worse than
  // the dropped 63256 — only this node's link cost moved.
  const fresh = new RouteTable("self", { now: () => nowMs });
  assert.equal(fresh.update("d4", "b", 5, 63000, { linkCost: 256 }), "accepted");
  assert.equal(fresh.lookup("d4").metric, 63256);
  assert.equal(
    fresh.update("d4", "b", 5, 63000, { linkCost: 4096 }),
    "unreachable",
  );
  assert.equal(fresh.lookup("d4"), null);
  assert.equal(fresh.update("d4", "b", 5, 63000, { linkCost: 512 }), "accepted");
  assert.equal(fresh.lookup("d4").metric, 63512);
  assert.equal(fresh.lookup("d4").nextHop, "b");
});

check("link cost for quality: ETX units, cap, unknown neighbor", () => {
  assert.equal(linkCostForQuality(null), LINK_COST);
  assert.equal(linkCostForQuality(1.0), 256);
  assert.equal(linkCostForQuality(0.5), 512);
  assert.equal(linkCostForQuality(0.25), 1024);
  assert.equal(linkCostForQuality(1 / 16), MAX_LINK_COST);
  assert.equal(linkCostForQuality(0), MAX_LINK_COST);
  assert.throws(() => linkCostForQuality(1.5), RangeError);
  assert.throws(() => linkCostForQuality(-0.1), RangeError);
});

check("route-update frame is byte-identical with the Python reference", () => {
  // Produced by rmp/routing.py encode_route_update with the fixed
  // Ed25519 seed 00..1f, entries given unsorted: (22..22, 256, 1)
  // then (11..11, 0, 1). 192 bytes: 2 entries fit a LoRa frame.
  const pythonFrame = Buffer.from(
    "a40169524d502d524f55544502582003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b80382835820111111111111111111111111111111111111111111111111111111111111111100018358202222222222222222222222222222222222222222222222222222222222222222190100010458401a1e77978cd2abfca00bb12b417a80b2920c62ed6c11bbc3be95539b00de7bf3916942e2b841f96cd7f15e460cfd2231dea2599ac59af4e77f68f8a4bfb1d906",
    "hex",
  );
  assert.equal(pythonFrame.length, 192);
  assert.ok(isRouteUpdate(pythonFrame));
  const update = decodeRouteUpdate(pythonFrame);
  assert.deepEqual(update.entries, [
    { destination: "11".repeat(32), metric: 0, seqno: 1 },
    { destination: "22".repeat(32), metric: 256, seqno: 1 },
  ]);
  const signerId =
    "56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c";
  assert.equal(update.verify(signerId), true);
  assert.equal(update.verify("11".repeat(32)), false); // signer only
  assert.deepEqual(encodeRouteUpdate(update), pythonFrame);
  // Signing the same entries with the same seed in JavaScript
  // produces the identical bytes (Ed25519 is deterministic).
  const seed = Buffer.from([...Array(32).keys()]);
  const privateKey = createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      seed,
    ]),
    format: "der",
    type: "pkcs8",
  });
  const signed = signRouteUpdate(
    [
      { destination: "22".repeat(32), metric: 256, seqno: 1 },
      { destination: "11".repeat(32), metric: 0, seqno: 1 },
    ],
    update.signer_pubkey,
    (bytes) => cryptoSign(null, bytes, privateKey),
  );
  assert.deepEqual(encodeRouteUpdate(signed), pythonFrame);
  // Strict decode, mirroring decode_route_update: too many
  // entries, a destination twice, metric above infinity, seqno 0,
  // a short destination, a short signature.
  const entry = (destination, metric, seqno) => [
    Buffer.from(destination, "hex"),
    metric,
    seqno,
  ];
  const frameWith = (entries, signature = Buffer.alloc(64)) =>
    encodeCbor(
      new Map([
        [1, "RMP-ROUTE"],
        [2, update.signer_pubkey],
        [3, entries],
        [4, signature],
      ]),
    );
  const d1 = "11".repeat(32);
  const d2 = "22".repeat(32);
  assert.throws(() =>
    decodeRouteUpdate(frameWith([entry(d1, 0, 1), entry(d2, 0, 1), entry(d1, 0, 1)])),
  );
  assert.throws(() =>
    decodeRouteUpdate(frameWith([entry(d1, 0, 1), entry(d1, 256, 1)])),
  );
  assert.throws(() => decodeRouteUpdate(frameWith([entry(d1, 65_536, 1)])));
  assert.throws(() => decodeRouteUpdate(frameWith([entry(d1, 0, 0)])));
  assert.throws(() =>
    decodeRouteUpdate(frameWith([[Buffer.alloc(16), 0, 1]])),
  );
  assert.throws(() =>
    decodeRouteUpdate(frameWith([entry(d1, 0, 1)], Buffer.alloc(63))),
  );
  assert.equal(isRouteUpdate(Buffer.from("{}")), false);
  // Encode refuses an unsigned update and an oversized one.
  assert.throws(() =>
    encodeRouteUpdate({ signer_pubkey: update.signer_pubkey, entries: [] }),
  );
  assert.throws(() =>
    encodeRouteUpdate({
      signer_pubkey: update.signer_pubkey,
      entries: [
        { destination: d1, metric: 0, seqno: 1 },
        { destination: d2, metric: 0, seqno: 1 },
        { destination: d1, metric: 0, seqno: 1 },
      ],
      signature: Buffer.alloc(64),
    }),
  );
});

check("routes converge on a line; routed unicast takes the next-hop path", () => {
  // A - B - C line on the emulated medium, D a bystander neighbor
  // of B only: a flood from A would be delivered to D as well, a
  // routed send must not be.
  const medium = new SimulatedMedium({ seed: 1 });
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  const d = new MeshNode({ name: "D" });
  medium.attach(a, LOSSLESS_WIFI, 0, 0);
  medium.attach(b, LOSSLESS_WIFI, 60, 0);
  medium.attach(c, LOSSLESS_WIFI, 120, 0);
  medium.attach(d, LOSSLESS_WIFI, 60, -90);
  convergeRouting([a, b, c, d]);
  assert.equal(a.routes.lookup(b.nodeId).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(b.nodeId).metric, LINK_COST);
  assert.equal(a.routes.lookup(c.nodeId).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(c.nodeId).metric, 2 * LINK_COST);
  assert.equal(c.routes.lookup(a.nodeId).nextHop, b.nodeId);
  assert.equal(c.routes.lookup(a.nodeId).metric, 2 * LINK_COST);
  const packet = a.sendText(c.nodeId, "Hi C, routed!");
  assert.equal(c.inbox.at(-1).text, "Hi C, routed!");
  // Exactly two transmissions, A -> B and B -> C (delivery records
  // carry the packet id): nobody else relayed or even heard it.
  assert.deepEqual(
    medium.pathFor(packet.packet_id).map((hop) => [hop.fromNode, hop.toNode]),
    [
      [a.nodeId, b.nodeId],
      [b.nodeId, c.nodeId],
    ],
  );
  assert.equal(d.inbox.length, 0);
  // Broadcasts still flood with routes known.
  a.sendSos("SOS routed mesh");
  assert.ok(b.inbox.some((entry) => entry.text === "SOS routed mesh"));
  assert.ok(c.inbox.some((entry) => entry.text === "SOS routed mesh"));
  assert.ok(d.inbox.some((entry) => entry.text === "SOS routed mesh"));
});

check("advertiseRoutes chunks the table by 2 and refuses when revoked", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const neighbor = new MeshNode({ name: "N" });
  for (let i = 0; i < 5; i++)
    a.routes.update(`${i}`.repeat(64).slice(0, 64), neighbor.nodeId, 1, 0);
  // Own route + 5 known = 6 entries = 3 frames of 2, each fitting
  // a 200-byte LoRa frame and verifying for A.
  assert.equal(a.advertiseRoutes(), 3);
  assert.equal(frames.length, 3);
  let entries = 0;
  for (const frame of frames) {
    assert.ok(frame.length <= 200);
    const update = decodeRouteUpdate(frame);
    assert.ok(update.entries.length <= 2);
    assert.equal(update.verify(a.nodeId), true);
    entries += update.entries.length;
  }
  assert.equal(entries, 6);
  const { node: revoked } = capturingNode({ name: "R" });
  revoked.revokeSelf();
  assert.throws(() => revoked.advertiseRoutes(), /revoked/);
});

check("triggered updates are damped: better path rides the next round", () => {
  const { node: a, frames: aOut } = capturingNode({ name: "A" });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  const { node: c, frames: cOut } = capturingNode({ name: "C" });
  // Everyone beacons; each frame is handed to the nodes it names as
  // neighbors (A-B, A-C, B-C triangle, by hand).
  b.sendBeacon();
  c.sendBeacon();
  const bBeacon = bOut.shift();
  const cBeacon = cOut.shift();
  a.receive(bBeacon);
  a.receive(cBeacon);
  b.receive(cBeacon);
  // C advertises to B: B learns C direct. B then advertises (own
  // route + C): A learns C via B at 512 — both routes new, so A
  // triggered-advertises them at once.
  c.advertiseRoutes();
  b.receive(cOut.shift());
  bOut.length = 0;
  b.advertiseRoutes();
  aOut.length = 0;
  assert.equal(a.receive(bOut.shift()), "route-update");
  assert.equal(a.routes.lookup(c.nodeId).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(c.nodeId).metric, 2 * LINK_COST);
  assert.ok(aOut.length > 0); // triggered: new routes
  // C advertises its own route to A: a strictly better path to a
  // KNOWN destination. The table improves, but nothing is
  // triggered — the improvement rides the next periodic round.
  cOut.length = 0;
  c.advertiseRoutes();
  aOut.length = 0;
  assert.equal(a.receive(cOut.shift()), "route-update");
  assert.equal(a.routes.lookup(c.nodeId).nextHop, c.nodeId);
  assert.equal(a.routes.lookup(c.nodeId).metric, LINK_COST);
  assert.equal(aOut.length, 0);
});

// One genuinely signed single-entry route-update frame from
// signer, built with the wire helpers the way a neighbor — honest
// or flooding — would build it. The budget checks below count
// only real frames captured at transmission, never a formula.
function signedRouteFrame(signer, destination, metric, seqno) {
  return encodeRouteUpdate(
    signRouteUpdate(
      [{ destination, metric, seqno }],
      signer.signingPubkey,
      (bytes) => cryptoSign(null, bytes, signer._signingPrivateKey),
    ),
  );
}

// Beacon from one capturing node to another, so the receiver
// counts the sender as a current neighbor (the route trust
// boundary), leaving both capture lists empty.
function beaconTo(from, fromOut, to) {
  from.sendBeacon();
  to.receive(fromOut.shift());
  fromOut.length = 0;
}

check("triggered route flood caps at 4 per destination, starves nobody", () => {
  // A current neighbor alternating one ghost destination between
  // finite and infinite with rising sequence numbers qualifies
  // as new/retracted every time: without a budget, 1,000 signed
  // frames drew 1,000 victim emissions. Frozen clock, so the
  // whole flood lands in one window.
  const nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { node: a, frames: aOut } = capturingNode({ name: "A", now });
  const { node: b, frames: bOut } = capturingNode({ name: "B", now });
  const { node: c, frames: cOut } = capturingNode({ name: "C", now });
  const { node: f, frames: fOut } = capturingNode({ name: "F", now });
  beaconTo(a, aOut, b);
  beaconTo(b, bOut, c); // C is downstream of B only, unlinked to A
  const ghost = "d1".repeat(32);
  for (let i = 0; i < 1000; i++)
    assert.equal(
      b.receive(
        signedRouteFrame(a, ghost, i % 2 ? INFINITY_METRIC : 256, i + 1),
      ),
      "route-update",
    );
  // Exactly 4 real triggered frames left B, all about the ghost,
  // new/retract/new/retract — the legitimate shape the cap keeps.
  assert.equal(bOut.length, 4);
  assert.deepEqual(
    bOut.map((frame) => decodeRouteUpdate(frame).entries),
    [
      [{ destination: ghost, metric: 512, seqno: 1 }],
      [{ destination: ghost, metric: INFINITY_METRIC, seqno: 2 }],
      [{ destination: ghost, metric: 512, seqno: 3 }],
      [{ destination: ghost, metric: INFINITY_METRIC, seqno: 4 }],
    ],
  );
  // The local table was always applied despite suppression: the
  // flood ended on a retraction, and one more (suppressed) finite
  // advertisement installs the route locally again.
  assert.equal(b.routes.lookup(ghost), null);
  b.receive(signedRouteFrame(a, ghost, 256, 1001));
  assert.equal(bOut.length, 4);
  assert.equal(b.routes.lookup(ghost).nextHop, a.nodeId);
  // Downstream sees no more than the cap either.
  for (const frame of bOut) c.receive(frame);
  assert.equal(cOut.length, 4);
  // Anti-starvation: right after the flood, another neighbor
  // presents a legitimate new route — B triggers it at once and
  // C learns it, because the ghost only spent its own cap.
  bOut.length = 0;
  cOut.length = 0;
  beaconTo(f, fOut, b);
  const legit = "e1".repeat(32);
  b.receive(signedRouteFrame(f, legit, 0, 1));
  assert.equal(bOut.length, 1);
  assert.equal(decodeRouteUpdate(bOut[0]).entries[0].destination, legit);
  c.receive(bOut[0]);
  assert.equal(c.routes.lookup(legit).nextHop, b.nodeId);
});

check("triggered route aggregate budget slides; periodic and ACKs exempt", () => {
  assert.throws(
    () => new MeshNode({ triggeredRouteBudget: 0 }),
    /triggeredRouteBudget must be a positive integer/,
  );
  let nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { node: a, frames: aOut } = capturingNode({
    name: "A",
    now,
    maxFrameBytes: 200,
  });
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now,
    triggeredRouteBudget: 2,
    controlFrameBudget: 1,
  });
  beaconTo(a, aOut, b);
  const dest = (n) => `d${n}`.repeat(32);
  // Distinct destinations, so only the aggregate can bite: one
  // frame at t, one at t+30 s, then the 60 s window is full.
  b.receive(signedRouteFrame(a, dest(1), 0, 1));
  assert.equal(bOut.length, 1);
  nowMs += 30_000;
  b.receive(signedRouteFrame(a, dest(2), 0, 1));
  assert.equal(bOut.length, 2);
  // A third destination flip-flops ten times and two more arrive:
  // nothing is emitted, but every local table state is applied.
  for (let seqno = 1; seqno <= 10; seqno++)
    b.receive(
      signedRouteFrame(a, dest(3), seqno % 2 ? 0 : INFINITY_METRIC, seqno),
    );
  b.receive(signedRouteFrame(a, dest(4), 0, 1));
  b.receive(signedRouteFrame(a, dest(5), 0, 1));
  assert.equal(bOut.length, 2);
  assert.equal(b.routes.lookup(dest(3)), null); // ended retracted
  assert.ok(b.routes.lookup(dest(4)));
  assert.ok(b.routes.lookup(dest(5)));
  // Isolation: the route budget is not the control budget, so a
  // fragment addressed to B still draws its one budgeted ACK.
  a.sendText(b.nodeId, LONG_TEXT);
  assert.ok(aOut.length > 1);
  assert.equal(b.receive(aOut[0]), "fragment");
  assert.equal(bOut.length, 3);
  assert.deepEqual(decodeAck(bOut[2]).received, [0]);
  // The own periodic advertisement stays exempt with the
  // triggered budget spent: own route + 4 live routes, 3 frames.
  bOut.length = 0;
  assert.equal(b.advertiseRoutes(), 3);
  assert.equal(bOut.length, 3);
  assert.ok(bOut.every((frame) => isRouteUpdate(frame)));
  // Advancing past the first emission's window (t+61 s) frees
  // exactly one slot. The flip-flopped destination takes it: its
  // ten suppressed attempts at t+30 s are still inside the
  // window, so they plainly counted for nobody — had they been
  // recorded, the per-destination cap would refuse it here.
  nowMs += 31_000;
  bOut.length = 0;
  b.receive(signedRouteFrame(a, dest(3), 0, 11));
  assert.equal(bOut.length, 1);
  assert.equal(decodeRouteUpdate(bOut[0]).entries[0].destination, dest(3));
  // And the window is full again (t+30 s and t+61 s emissions).
  b.receive(signedRouteFrame(a, dest(6), 0, 1));
  assert.equal(bOut.length, 1);
  assert.ok(b.routes.lookup(dest(6))); // local state still applied
});

check("neighbor-expiry retractions share the triggered route budget", () => {
  let nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { node: a, frames: aOut } = capturingNode({ name: "A", now });
  const { node: b, frames: bOut } = capturingNode({
    name: "B",
    now,
    triggeredRouteBudget: 1,
    neighborExpiryMs: 10_000,
  });
  beaconTo(a, aOut, b);
  const d1 = "d1".repeat(32);
  const d2 = "d2".repeat(32);
  b.receive(signedRouteFrame(a, d1, 0, 1)); // spends the one unit
  b.receive(signedRouteFrame(a, d2, 0, 1)); // suppressed, applied
  assert.equal(bOut.length, 1);
  assert.ok(b.routes.lookup(d2));
  // The neighbor expires well inside the budget window: routes
  // are dropped locally, but the retraction frame is suppressed
  // like any other triggered frame (the stale downstream copy
  // then lives at most the route expiry — a declared residual).
  bOut.length = 0;
  nowMs += 11_000;
  assert.deepEqual(b.pruneNeighbors(), [a.nodeId]);
  assert.equal(bOut.length, 0);
  assert.equal(b.routes.lookup(d1), null);
  assert.equal(b.routes.lookup(d2), null);
  // With budget available the same expiry path does emit its
  // retraction — the budget caps it, it does not disable it.
  const { node: x, frames: xOut } = capturingNode({ name: "X", now });
  const { node: y, frames: yOut } = capturingNode({
    name: "Y",
    now,
    neighborExpiryMs: 10_000,
  });
  beaconTo(x, xOut, y);
  y.receive(signedRouteFrame(x, d1, 0, 1));
  yOut.length = 0;
  nowMs += 11_000;
  assert.deepEqual(y.pruneNeighbors(), [x.nodeId]);
  assert.equal(yOut.length, 1);
  assert.deepEqual(decodeRouteUpdate(yOut[0]).entries, [
    { destination: d1, metric: INFINITY_METRIC, seqno: 1 },
  ]);
});

check("stranger, forged and revoked advertisers are ignored", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const stranger = new MeshNode({ name: "M" });
  linkNodes(a, b);
  convergeRouting([a, b]);
  assert.equal(a.routes.lookup(b.nodeId).metric, LINK_COST);
  // A signed update from a node A never beaconed with: ignored,
  // even though the signature is genuine (neighbor trust boundary).
  const ghost = new MeshNode({ name: "Ghost" });
  const { frames: strangerOut } = capturingNode();
  stranger.transmit = (frame) => strangerOut.push(Buffer.from(frame));
  stranger.routes.update(ghost.nodeId, b.nodeId, 1, 0);
  stranger.advertiseRoutes();
  for (const frame of strangerOut)
    assert.equal(a.receive(frame), "route-update");
  assert.equal(a.routes.lookup(ghost.nodeId), null);
  assert.equal(a.routes.lookup(stranger.nodeId), null);
  // A forged update naming B (metric tampered after signing): the
  // signature fails and A's direct route is untouched.
  const genuine = signRouteUpdate(
    [{ destination: b.nodeId, metric: 0, seqno: 1 }],
    b.signingPubkey,
    (bytes) => cryptoSign(null, bytes, b._signingPrivateKey),
  );
  const forged = encodeRouteUpdate({
    ...genuine,
    entries: [{ destination: b.nodeId, metric: 9999, seqno: 1 }],
  });
  assert.equal(a.receive(forged), "route-update");
  assert.equal(a.routes.lookup(b.nodeId).metric, LINK_COST);
  // B revokes itself: the revocation drops A's route via B, and a
  // later update from B is ignored (a revoked node stays silent).
  b.revokeSelf("compromised");
  assert.equal(a.routes.lookup(b.nodeId), null);
  assert.equal(a.receive(encodeRouteUpdate(genuine)), "route-update");
  assert.equal(a.routes.lookup(b.nodeId), null);
});

check("neighbor loss retracts routes downstream; then flooding delivers", () => {
  let nowMs = Date.now();
  const now = () => nowMs;
  const nodes = ["A", "B", "C", "D"].map(
    (name) => new MeshNode({ name, now }),
  );
  const [a, b, c, d] = nodes;
  linkNodes(a, b);
  linkNodes(b, c);
  linkNodes(c, d);
  convergeRouting(nodes);
  assert.equal(a.routes.lookup(d.nodeId).nextHop, b.nodeId);
  assert.equal(b.routes.lookup(d.nodeId).nextHop, c.nodeId);
  // D goes silent. A, B and C keep beaconing and advertising (the
  // beacon schedule), so only D expires: after 90 s of silence C
  // prunes it and retracts D, so B and A drop their routes at once
  // (B's direct route to C itself is untouched: the retraction
  // only concerns the path through C).
  for (let round = 0; round < 4; round++) {
    nowMs += 25_000;
    for (const node of [a, b, c]) {
      node.sendBeacon();
      node.advertiseRoutes();
    }
  }
  assert.equal(c.routes.lookup(d.nodeId), null);
  assert.equal(b.routes.lookup(d.nodeId), null);
  assert.equal(a.routes.lookup(d.nodeId), null);
  assert.equal(b.routes.lookup(c.nodeId).nextHop, c.nodeId);
  // A message to D now floods (no route) instead of dying at a dead
  // next hop: D is still linked, just silent, and receives it.
  const packet = a.sendText(d.nodeId, "D, are you there?");
  assert.ok(d.inbox.some((entry) => entry.packet.packet_id === packet.packet_id));
});

check("failed directed send floods with the honest remaining TTL; return copy is a duplicate", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  const e = new MeshNode({ name: "E" });
  const f = new MeshNode({ name: "F" });
  linkNodes(a, b);
  linkNodes(b, c);
  linkNodes(a, e);
  linkNodes(e, f);
  linkNodes(f, c);
  convergeRouting([a, b, c, e, f]);
  // A's route to C is the short way via B; the detour A-E-F-C is
  // 3 hops. B then vanishes from A's link.
  assert.equal(a.routes.lookup(c.nodeId).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(c.nodeId).metric, 2 * LINK_COST);
  unlinkNodes(a, b);
  // A packet that arrives at A with 4 hops left: A spends one
  // relaying, the directed send to B fails, and the flood
  // fallback carries the honest remaining TTL 3 around the
  // detour — the proof chain cannot be rewound to 5. E and F
  // spend one hop each, so C receives it at TTL 1 (a restarted
  // flood would have delivered it at TTL 3).
  const { node: origin, frames } = capturingNode({ name: "O" });
  const sent = origin.sendText(c.nodeId, "around the dead relay");
  assert.equal(a.receive(withTtl(frames[0], 4)), "relayed");
  const delivered = c.inbox.find(
    (entry) => entry.packet.packet_id === sent.packet_id,
  );
  assert.ok(delivered);
  assert.equal(delivered.text, "around the dead relay");
  assert.equal(delivered.packet.ttl, 1); // 4 at A, 3 relays spent
  assert.deepEqual(
    delivered.packet.ttl_proof,
    advanceProof(sent.ttl_proof, 4),
  );
  // The flood's own copy coming back to A (TTL 3) is a
  // duplicate, not a second flood: A already processed the
  // better TTL-4 copy.
  let aTransmissions = 0;
  const transmit = a.transmit;
  a.transmit = (frame, meta) => {
    aTransmissions += 1;
    return transmit(frame, meta);
  };
  assert.equal(a.receive(withTtl(frames[0], 3)), "duplicate");
  assert.equal(aTransmissions, 0);
  // With only 2 hops left at A the same detour is honestly too
  // long: A relays at TTL 1 to E, and E drops the copy without
  // transmitting or storing it — an onward hop would leave TTL 0,
  // which nobody delivers — so F never hears it, instead of the
  // copy being revived by a restarted TTL. E still remembers it
  // at TTL 1, so a later better-TTL copy could relay.
  const short = origin.sendText(c.nodeId, "not enough hops left");
  assert.equal(a.receive(withTtl(frames[1], 2)), "relayed");
  assert.equal(
    c.inbox.some((entry) => entry.packet.packet_id === short.packet_id),
    false,
  );
  assert.equal(e._seen.get(`${origin.nodeId}:${short.packet_id}`), 1);
  assert.equal(
    e.pending.some((entry) => entry.packet.packet_id === short.packet_id),
    false,
  );
  assert.equal(f._seen.has(`${origin.nodeId}:${short.packet_id}`), false);
});

check("ETX: beacon gaps price the link into the route metric", () => {
  // minBeaconGapMs 0: this check feeds two beacons back to back
  // to measure the counter gap, not the SPEC 4.4 rate limit.
  const { node: a } = capturingNode({ name: "A", minBeaconGapMs: 0 });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  for (let i = 0; i < 4; i++) b.sendBeacon();
  assert.equal(a.receive(bOut[0]), "beacon"); // counter 1
  assert.equal(a.linkQuality(b.nodeId), 1.0); // assumed good
  assert.equal(a.receive(bOut[3]), "beacon"); // counter 4: two lost
  assert.equal(a.linkQuality(b.nodeId), 0.5);
  // B advertises its own route at metric 0; A stores it at the
  // measured link cost 256 / 0.5 = 512.
  b.advertiseRoutes();
  assert.equal(a.receive(bOut.at(-1)), "route-update");
  assert.equal(a.routes.lookup(b.nodeId).metric, 512);
  assert.equal(a.routes.lookup(b.nodeId).linkCost, 512);
  assert.equal(a.linkQuality("ff".repeat(32)), null);
});

await checkAsync("routed fragments and reliable delivery over the medium", async () => {
  const medium = new SimulatedMedium({ seed: 3 });
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
  const c = new MeshNode({ name: "C", maxFrameBytes: 200 });
  const d = new MeshNode({ name: "D", maxFrameBytes: 200 });
  medium.attach(a, LOSSLESS_WIFI, 0, 0);
  medium.attach(b, LOSSLESS_WIFI, 60, 0);
  medium.attach(c, LOSSLESS_WIFI, 120, 0);
  medium.attach(d, LOSSLESS_WIFI, 60, -90); // bystander, neighbor of B only
  convergeRouting([a, b, c, d]);
  const packet = a.sendText(c.nodeId, LONG_TEXT);
  assert.equal(c.inbox.at(-1).text, LONG_TEXT);
  // Every fragment traveled A -> B and B -> C, directed, and
  // every ACK came back C -> B and B -> A along the breadcrumbs
  // (ACK deliveries are recorded under the packet id, as in the
  // Python medium): the bystander heard none of either.
  const path = medium.pathFor(packet.packet_id);
  assert.ok(path.length >= 8);
  assert.equal(path.length % 2, 0);
  for (const hop of path) {
    assert.ok(
      (hop.fromNode === a.nodeId && hop.toNode === b.nodeId) ||
        (hop.fromNode === b.nodeId && hop.toNode === c.nodeId) ||
        (hop.fromNode === c.nodeId && hop.toNode === b.nodeId) ||
        (hop.fromNode === b.nodeId && hop.toNode === a.nodeId),
    );
  }
  assert.ok(
    path.some((hop) => hop.fromNode === c.nodeId && hop.toNode === b.nodeId),
  );
  // Reliable delivery routes its fragments the same way and the
  // destination's ACKs route back along the breadcrumbs.
  const { result } = await a.sendTextReliable(c.nodeId, LONG_TEXT, {
    ackWaitMs: 0,
  });
  assert.equal(result.delivered, true);
  assert.equal(c.inbox.at(-1).text, LONG_TEXT);
});

check("rotation moves the table; destination follows the chain; local block drops routes", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  linkNodes(a, b);
  linkNodes(b, c);
  convergeRouting([a, b, c]);
  assert.equal(a.routes.lookup(c.nodeId).nextHop, b.nodeId);
  const oldB = b.nodeId;
  b.rotateIdentity();
  // B's table moved with it: its route to C survived, its own
  // address is the new one, and the old address is a self-route.
  assert.equal(b.routes.ownNodeId, b.nodeId);
  assert.equal(b.routes.lookup(c.nodeId).nextHop, c.nodeId);
  assert.equal(b.routes.update(oldB, c.nodeId, 1, 0), "rejected");
  // B beacons and advertises under the new identity; A learns the
  // new direct route, and a packet addressed to the retired
  // address resolves and routes to the current one.
  b.sendBeacon();
  b.advertiseRoutes();
  assert.equal(a.routes.lookup(b.nodeId).nextHop, b.nodeId);
  const packet = a.sendText(oldB, "still routed after rotation");
  assert.equal(packet.destination, b.nodeId);
  assert.equal(b.inbox.at(-1).text, "still routed after rotation");
  // A local block drops routes via the blocked node silently.
  let aFrames = 0;
  const transmit = a.transmit;
  a.transmit = (frame, meta) => {
    aFrames += 1;
    return transmit(frame, meta);
  };
  assert.equal(a.revokeLocal(b.nodeId), true);
  assert.equal(a.routes.lookup(b.nodeId), null);
  assert.equal(aFrames, 0); // no retraction for a local decision
});

check("startBeaconing beacons and advertises on the same schedule", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  a.startBeaconing(60_000);
  try {
    // The first round is immediate: B discovered A from the beacon
    // and learned the direct route from the advertisement.
    assert.ok(b.neighbors.has(a.nodeId));
    assert.equal(b.routes.lookup(a.nodeId).nextHop, a.nodeId);
    assert.equal(b.routes.lookup(a.nodeId).metric, LINK_COST);
    a.startBeaconing(60_000); // second call does nothing
  } finally {
    a.stopBeaconing();
  }
});

// -- persistence (identity.mjs, store.mjs) ---------------------------
// Files live in a fresh temp directory per check and are removed
// after; the cross-language file compatibility (Python writes, JS
// loads and vice versa) is proved in tests/test_js_interop.py.

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "rmp-js-test-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

check("persistence: identity and queued packet survive a restart", () => {
  withTempDir((dir) => {
    const identityPath = join(dir, "identity.pem");
    const storePath = join(dir, "store.json");
    const b = new MeshNode({ name: "B" });
    const first = new MeshNode({ name: "A", identityPath, storePath });
    // First run generated and saved the identity: two PEM blocks,
    // owner-only permissions, never printed here.
    const pem = readFileSync(identityPath, "utf8");
    assert.equal(pem.split("-----BEGIN PRIVATE KEY-----").length - 1, 2);
    assert.equal(statSync(identityPath).mode & 0o777, 0o600);
    const packet = first.sendText(b.nodeId, "queued across restart");
    assert.equal(first.pending.length, 1);
    assert.equal(first.isQueued(packet.packet_id), true);
    // The store file is the reference's JSON shape, keyed by
    // origin:packet_id with destination/packet/stored_at/attempts.
    const onDisk = JSON.parse(readFileSync(storePath, "utf8"));
    const entry = onDisk[`${first.nodeId}:${packet.packet_id}`];
    assert.equal(entry.destination, b.nodeId);
    assert.equal(entry.packet.packet_id, packet.packet_id);
    assert.equal(entry.attempts, 0);
    assert.ok(Math.abs(entry.stored_at - Date.now() / 1000) < 60);
    // Restart: same files, same identity, queue intact — and
    // constructing the node transmits nothing on its own.
    const second = new MeshNode({ name: "A", identityPath, storePath });
    assert.equal(second.nodeId, first.nodeId);
    assert.ok(second.encryptionPubkey.equals(first.encryptionPubkey));
    assert.equal(second.pending.length, 1);
    assert.equal(second.pending[0].relay, false); // originated here
    assert.equal(b.inbox.length, 0);
    // The neighbor appears: its beacon triggers the retry.
    linkNodes(second, b);
    b.sendBeacon();
    assert.deepEqual(b.inbox.map((e) => e.text), ["queued across restart"]);
    assert.equal(second.pending.length, 0);
    assert.equal(second.isQueued(packet.packet_id), false);
    assert.deepEqual(JSON.parse(readFileSync(storePath, "utf8")), {});
    // The object form wires the same way (the Python Node's
    // shape): caller-owned Identity and PacketStore.
    const identity = Identity.generate("C");
    const objectStorePath = join(dir, "object-store.json");
    const c = new MeshNode({
      identity,
      store: new PacketStore({ path: objectStorePath }),
    });
    assert.equal(c.nodeId, identity.nodeId);
    c.sendText(b.nodeId, "queued via objects");
    assert.equal(new PacketStore({ path: objectStorePath }).size, 1);
    assert.throws(
      () => new MeshNode({ identity, identityPath }),
      /identity or identityPath/,
    );
    assert.throws(
      () => new MeshNode({ store: c.store, maxPending: 2 }),
      /belong on the PacketStore/,
    );
  });
});

check("persistence: identityPath and storePath on one file refused", () => {
  withTempDir((dir) => {
    // One file cannot be both: the store quarantined the PEM as
    // corrupt JSON and the next start silently minted a new
    // identity under a different node_id. Refuse before touching
    // anything, in every spelling of the same file.
    const same = join(dir, "same.pem");
    assert.throws(
      () => new MeshNode({ name: "A", identityPath: same, storePath: same }),
      /must be different files/,
    );
    assert.equal(existsSync(same), false);
    assert.equal(existsSync(`${same}.corrupt`), false);
    const identityPath = join(dir, "identity.pem");
    const first = new MeshNode({ name: "A", identityPath });
    const before = readFileSync(identityPath, "utf8");
    assert.throws(
      () =>
        new MeshNode({
          name: "A",
          identityPath,
          storePath: join(dir, ".", "identity.pem"),
        }),
      /must be different files/,
    );
    assert.equal(readFileSync(identityPath, "utf8"), before);
    assert.equal(new MeshNode({ name: "A", identityPath }).nodeId, first.nodeId);
  });
});

check("persistence: corrupt store starts empty, corrupt identity throws", () => {
  withTempDir((dir) => {
    const storePath = join(dir, "store.json");
    writeFileSync(storePath, "this is not json {{{", "utf8");
    const b = new MeshNode({ name: "B" });
    // A corrupt queue file must not crash the node: it is
    // quarantined aside (contents preserved, not overwritten by
    // the next save), the node starts empty, and the next queue
    // change writes a fresh file.
    const a = new MeshNode({ name: "A", storePath });
    assert.equal(a.pending.length, 0);
    assert.equal(a.store.quarantinedPath, `${storePath}.corrupt`);
    assert.match(a.store.lastLoadError, /quarantined/);
    assert.equal(
      readFileSync(`${storePath}.corrupt`, "utf8"),
      "this is not json {{{",
    );
    assert.equal(existsSync(storePath), false); // moved aside
    a.sendText(b.nodeId, "after corruption");
    assert.equal(a.pending.length, 1);
    const fresh = new PacketStore({ path: storePath });
    assert.equal(fresh.size, 1);
    assert.equal(fresh.quarantinedPath, null);
    assert.equal(fresh.lastLoadError, null);
    assert.equal(
      readFileSync(`${storePath}.corrupt`, "utf8"),
      "this is not json {{{", // untouched by the save
    );
    // Malformed entries are dropped on load, a legacy bare
    // packet_id key is rekeyed from the stored packet, and the
    // attempt count survives.
    const packet = a.pending[0].packet;
    const storedAt = Date.now() / 1000;
    writeFileSync(
      storePath,
      JSON.stringify({
        [packet.packet_id]: {
          destination: b.nodeId,
          packet: packet.toDict(),
          stored_at: storedAt,
          attempts: 2,
        },
        junk: 42,
        broken: { packet: { nope: true }, stored_at: storedAt, attempts: 0 },
        negative: {
          destination: b.nodeId,
          packet: packet.toDict(),
          stored_at: storedAt,
          attempts: -1,
        },
      }),
      "utf8",
    );
    const reloaded = new PacketStore({ path: storePath });
    assert.equal(reloaded.size, 1);
    // A valid JSON object with malformed entries is not
    // corruption: entries dropped, no quarantine.
    assert.equal(reloaded.quarantinedPath, null);
    assert.equal(reloaded.lastLoadError, null);
    assert.equal(existsSync(`${storePath}.corrupt.1`), false);
    assert.equal(reloaded.contains(packet.packet_id, a.nodeId), true);
    reloaded.markAttempt(packet.packet_id, a.nodeId);
    const entry = JSON.parse(readFileSync(storePath, "utf8"))[
      `${a.nodeId}:${packet.packet_id}`
    ];
    assert.equal(entry.attempts, 3);
    // A corrupt identity file is the opposite: loading throws and
    // the file is left untouched — silently generating a fresh
    // identity would change the node_id without a word.
    const identityPath = join(dir, "identity.pem");
    writeFileSync(identityPath, "not a pem file\n", "utf8");
    assert.throws(() => new MeshNode({ identityPath }), /invalid identity/);
    assert.equal(readFileSync(identityPath, "utf8"), "not a pem file\n");
  });
});

check("persistence: store quarantine naming, empty and non-object", () => {
  withTempDir((dir) => {
    // Missing file and in-memory store: clean, nothing recorded.
    const missingPath = join(dir, "missing.json");
    const missing = new PacketStore({ path: missingPath });
    assert.equal(missing.size, 0);
    assert.equal(missing.quarantinedPath, null);
    assert.equal(missing.lastLoadError, null);
    assert.equal(existsSync(`${missingPath}.corrupt`), false);
    const inMemory = new PacketStore();
    assert.equal(inMemory.quarantinedPath, null);
    assert.equal(inMemory.lastLoadError, null);
    // A valid store file is not quarantined and is left as-is.
    const validPath = join(dir, "valid.json");
    writeFileSync(validPath, "{}", "utf8");
    const valid = new PacketStore({ path: validPath });
    assert.equal(valid.size, 0);
    assert.equal(valid.quarantinedPath, null);
    assert.equal(valid.lastLoadError, null);
    assert.equal(readFileSync(validPath, "utf8"), "{}");
    assert.equal(existsSync(`${validPath}.corrupt`), false);
    // Valid JSON whose top level is not an object is corrupt:
    // quarantined with contents preserved, store starts empty
    // and stays usable — the next save writes a fresh file and
    // leaves the quarantined evidence untouched.
    const storePath = join(dir, "store.json");
    writeFileSync(storePath, "[1, 2, 3]", "utf8");
    const first = new PacketStore({ path: storePath });
    assert.equal(first.size, 0);
    assert.equal(first.quarantinedPath, `${storePath}.corrupt`);
    assert.match(first.lastLoadError, /not a JSON object/);
    assert.equal(readFileSync(`${storePath}.corrupt`, "utf8"), "[1, 2, 3]");
    const b = new MeshNode({ name: "B" });
    const { node: sender, frames } = capturingNode({ name: "A" });
    sender.sendText(b.nodeId, "stored after quarantine");
    assert.equal(first.add(Packet.fromBytes(frames[0])), true);
    assert.equal(new PacketStore({ path: storePath }).size, 1);
    assert.equal(readFileSync(`${storePath}.corrupt`, "utf8"), "[1, 2, 3]");
    // A second corruption (an empty file counts) gets the next
    // free name; the first quarantined file is never overwritten.
    writeFileSync(storePath, "", "utf8");
    const second = new PacketStore({ path: storePath });
    assert.equal(second.size, 0);
    assert.equal(second.quarantinedPath, `${storePath}.corrupt.1`);
    assert.ok(second.lastLoadError);
    assert.equal(readFileSync(`${storePath}.corrupt.1`, "utf8"), "");
    assert.equal(readFileSync(`${storePath}.corrupt`, "utf8"), "[1, 2, 3]");
  });
});

check("store: save never destroys a neighbor .tmp file", () => {
  withTempDir((dir) => {
    // The save temp must be a fresh unique file, never the
    // deterministic stem + ".tmp": for a store at queue.json
    // that name is queue.tmp, which may be a file the user
    // already owns — truncating and renaming it destroyed that
    // file on the first save.
    const neighbor = join(dir, "queue.tmp");
    writeFileSync(neighbor, "IMPORTANT USER NOTES\n", "utf8");
    const storePath = join(dir, "queue.json");
    const store = new PacketStore({ path: storePath });
    const b = new MeshNode({ name: "B" });
    const { node: sender, frames } = capturingNode({ name: "A" });
    sender.sendText(b.nodeId, "queued");
    assert.equal(store.add(Packet.fromBytes(frames[0])), true);
    assert.equal(readFileSync(neighbor, "utf8"), "IMPORTANT USER NOTES\n");
    assert.equal(new PacketStore({ path: storePath }).size, 1);
  });
});

check("store: a pre-ttl_proof entry is dropped on load", () => {
  withTempDir((dir) => {
    const { node: a, frames } = capturingNode({ name: "A" });
    const b = new MeshNode({ name: "B" });
    const legacy = a.sendText(b.nodeId, "written before the chain");
    const current = a.sendText(b.nodeId, "written with a proof");
    const legacyDict = legacy.toDict();
    delete legacyDict.ttl_proof; // the old on-disk shape
    const path = join(dir, "store.json");
    const nowSeconds = Date.now() / 1000;
    writeFileSync(
      path,
      JSON.stringify({
        [`${a.nodeId}:${legacy.packet_id}`]: {
          destination: b.nodeId,
          packet: legacyDict,
          stored_at: nowSeconds,
          attempts: 0,
        },
        [`${a.nodeId}:${current.packet_id}`]: {
          destination: b.nodeId,
          packet: current.toDict(),
          stored_at: nowSeconds,
          attempts: 0,
        },
      }),
      "utf8",
    );
    const store = new PacketStore({ path });
    assert.equal(store.size, 1);
    assert.equal(store.contains(legacy.packet_id, a.nodeId), false);
    assert.equal(store.contains(current.packet_id, a.nodeId), true);
    assert.deepEqual(
      store.allPending()[0].ttl_proof,
      Packet.fromBytes(frames[1]).ttl_proof,
    );
  });
});

check("store: cap eviction, expiry, attempts, higher-TTL replacement", () => {
  withTempDir((dir) => {
    let nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const { node: a, frames } = capturingNode({ name: "A" });
    const b = new MeshNode({ name: "B" });
    const packets = [];
    for (let i = 0; i < 3; i++) {
      a.sendText(b.nodeId, `stored ${i}`);
      packets.push(Packet.fromBytes(frames[i]));
    }
    // Cap: the oldest packet is evicted first, and counted.
    const capped = new PacketStore({
      path: join(dir, "capped.json"),
      maxPackets: 2,
      now,
    });
    for (const packet of packets) assert.equal(capped.add(packet), true);
    assert.equal(capped.size, 2);
    assert.equal(capped.evicted, 1);
    assert.equal(capped.contains(packets[0].packet_id, a.nodeId), false);
    assert.equal(capped.contains(packets[2].packet_id, a.nodeId), true);
    // A better-TTL copy replaces the stored one, keeping the
    // original stored_at and attempt count; an equal or worse
    // copy changes nothing. Another origin reusing the packet_id
    // is a different packet with its own entry.
    const store = new PacketStore({
      path: join(dir, "store.json"),
      maxAgeSeconds: 60,
      now,
    });
    const detour = packets[0].forwarded().forwarded(); // TTL 3
    assert.equal(store.add(detour), true);
    store.markAttempt(detour.packet_id, detour.origin);
    nowMs += 10_000;
    assert.equal(store.add(packets[0]), true); // TTL 5 beats TTL 3
    assert.equal(store.add(packets[0]), false); // equal: no change
    assert.equal(store.add(detour), false); // worse: no change
    // TTL-only: improved in memory, no save of its own (the
    // dedicated check at the end of this file counts them); the
    // file still holds the old-TTL entry until a real mutation.
    assert.equal(store.allPending()[0].ttl, 5);
    assert.equal(
      JSON.parse(readFileSync(join(dir, "store.json"), "utf8"))[
        `${a.nodeId}:${packets[0].packet_id}`
      ].packet.ttl,
      3,
    );
    const impostor = new Packet({ ...packets[0], origin: b.nodeId });
    assert.equal(store.add(impostor), true); // real: saves, improvement in it
    const entry = JSON.parse(
      readFileSync(join(dir, "store.json"), "utf8"),
    )[`${a.nodeId}:${packets[0].packet_id}`];
    assert.equal(entry.packet.ttl, 5);
    assert.equal(entry.attempts, 1);
    assert.equal(entry.stored_at, 1_700_000_000); // first stored, kept
    assert.equal(store.size, 2);
    assert.equal(store.remove(packets[0].packet_id, a.nodeId), true);
    assert.equal(store.contains(packets[0].packet_id, b.nodeId), true);
    // Expiry runs from stored_at on the store's clock: past
    // maxAgeSeconds the packet is pruned, file included.
    nowMs += 61_000;
    assert.equal(store.size, 0);
    assert.deepEqual(store.allPending(), []);
    assert.deepEqual(
      JSON.parse(readFileSync(join(dir, "store.json"), "utf8")),
      {},
    );
  });
});

check("malformed store entries dropped, load capped and clamped", () => {
  withTempDir((dir) => {
    const nowMs = 1_700_000_000_000;
    const nowSeconds = nowMs / 1000;
    const storePath = join(dir, "store.json");
    const { node: a, frames } = capturingNode({ name: "A" });
    const b = new MeshNode({ name: "B" });
    const packets = [];
    for (let i = 0; i < 8; i++) {
      a.sendText(b.nodeId, `load ${i}`);
      packets.push(Packet.fromBytes(frames[i]));
    }
    const [old, tieEarly, tieLate, future, newest, expired, stringAt, negative] =
      packets;
    const entry = (packet, storedAt, attempts = 0) => ({
      destination: b.nodeId,
      packet: packet.toDict(),
      stored_at: storedAt,
      attempts,
    });
    // Five live entries against a cap of 3, one already expired,
    // and three malformed entries (bad packet, string stored_at,
    // negative attempts) — all valid JSON, none of it trustworthy.
    // The two tie entries share a stored_at at the cap boundary:
    // the later-inserted one is kept, the earlier evicted.
    writeFileSync(
      storePath,
      JSON.stringify({
        [`k-${old.packet_id}`]: entry(old, nowSeconds - 300),
        [`k-${tieEarly.packet_id}`]: entry(tieEarly, nowSeconds - 100),
        [`k-${tieLate.packet_id}`]: entry(tieLate, nowSeconds - 100),
        [`k-${newest.packet_id}`]: entry(newest, nowSeconds - 10),
        [`k-${future.packet_id}`]: entry(future, nowSeconds + 999_999),
        [`k-${expired.packet_id}`]: entry(expired, nowSeconds - 3601),
        broken: { packet: { nope: true }, stored_at: nowSeconds, attempts: 0 },
        [`k-${stringAt.packet_id}`]: entry(stringAt, String(nowSeconds)),
        [`k-${negative.packet_id}`]: entry(negative, nowSeconds, -1),
      }),
      { encoding: "utf8", mode: 0o644 },
    );
    // Loading must not crash, quarantine, or resurrect the lot.
    const store = new PacketStore({
      path: storePath,
      maxAgeSeconds: 3600,
      maxPackets: 3,
      now: () => nowMs,
    });
    assert.equal(store.quarantinedPath, null);
    assert.equal(store.size, 3); // cap respected, newest kept
    assert.equal(store.contains(tieLate.packet_id, a.nodeId), true);
    assert.equal(store.contains(newest.packet_id, a.nodeId), true);
    assert.equal(store.contains(future.packet_id, a.nodeId), true);
    assert.equal(store.contains(old.packet_id, a.nodeId), false);
    assert.equal(store.contains(tieEarly.packet_id, a.nodeId), false);
    // Expired and malformed entries are gone, and only the two
    // cap evictions count as evicted.
    assert.equal(store.contains(expired.packet_id, a.nodeId), false);
    assert.equal(store.contains(stringAt.packet_id, a.nodeId), false);
    assert.equal(store.contains(negative.packet_id, a.nodeId), false);
    assert.equal(store.evicted, 2);
    // The clamp write-back at load, and this next save, persist
    // exactly the survivors, with the future stored_at clamped
    // to now (not evading expiry), and tighten the pre-existing
    // wider-mode file to owner-only.
    store.markAttempt(future.packet_id, a.nodeId);
    const onDisk = JSON.parse(readFileSync(storePath, "utf8"));
    assert.deepEqual(
      Object.keys(onDisk).sort(),
      [tieLate, newest, future]
        .map((packet) => `${a.nodeId}:${packet.packet_id}`)
        .sort(),
    );
    const futureEntry = onDisk[`${a.nodeId}:${future.packet_id}`];
    assert.ok(futureEntry.stored_at <= nowSeconds);
    assert.equal(futureEntry.attempts, 1);
    if (process.platform !== "win32")
      assert.equal(statSync(storePath).mode & 0o777, 0o600);
  });
});

check("future stored_at clamp persisted at load, expiry survives restart", () => {
  withTempDir((dir) => {
    // Fixed oracle times: the clamp must land on exactly T0, and
    // T0 + 30 days is far past the one-day expiry, so neither
    // expectation is read back from the code under test.
    const t0Ms = 1_700_000_000_000;
    const t0Seconds = 1_700_000_000;
    const storePath = join(dir, "store.json");
    const { node: a, frames } = capturingNode({ name: "A" });
    const b = new MeshNode({ name: "B" });
    a.sendText(b.nodeId, "stored ten years in the future");
    const packet = Packet.fromBytes(frames[0]);
    const key = `${a.nodeId}:${packet.packet_id}`;
    writeFileSync(
      storePath,
      JSON.stringify({
        [key]: {
          destination: b.nodeId,
          packet: packet.toDict(),
          stored_at: t0Seconds + 315_360_000, // ten years ahead
          attempts: 0,
        },
      }),
      "utf8",
    );
    // Load at T0 and make no mutating call: a clamp kept only in
    // memory would leave the future value on disk, so every
    // restart would re-clamp it and the entry would never expire.
    // The file itself must already hold T0 when the constructor
    // returns, before any accessor runs.
    const store = new PacketStore({
      path: storePath,
      maxAgeSeconds: 86400,
      now: () => t0Ms,
    });
    const onDisk = JSON.parse(readFileSync(storePath, "utf8"));
    assert.equal(onDisk[key].stored_at, t0Seconds);
    assert.deepEqual(
      store.allPending().map((pending) => pending.packet_id),
      [packet.packet_id],
    );
    // Restart 30 days later on the same file: the entry is long
    // past its one-day expiry, so load drops it instead of
    // clamping it back to life.
    const restarted = new PacketStore({
      path: storePath,
      maxAgeSeconds: 86400,
      now: () => t0Ms + 30 * 86400 * 1000,
    });
    assert.equal(restarted.contains(packet.packet_id, a.nodeId), false);
    assert.deepEqual(restarted.allPending(), []);
    // A clean load with nothing to clamp must not rewrite the
    // file. Pretty-printed on purpose, so any rewrite in the
    // store's own canonical spelling would change the bytes.
    const cleanPath = join(dir, "clean.json");
    writeFileSync(
      cleanPath,
      `${JSON.stringify(
        {
          [key]: {
            destination: b.nodeId,
            packet: packet.toDict(),
            stored_at: t0Seconds - 60,
            attempts: 0,
          },
        },
        null,
        2,
      )}\n`,
      "utf8",
    );
    const before = readFileSync(cleanPath);
    const clean = new PacketStore({
      path: cleanPath,
      maxAgeSeconds: 86400,
      now: () => t0Ms,
    });
    assert.ok(readFileSync(cleanPath).equals(before));
    assert.equal(clean.contains(packet.packet_id, a.nodeId), true);
  });
});

// The store charges the encoded JSON packet bytes (the store
// file is JSON), so the byte-budget checks measure that spelling
// directly and size every cap from the measurement, with margin
// — never from a replicated size formula or an exact boundary.
function jsonPacketBytes(packet) {
  return Buffer.byteLength(packet.toJson(), "utf8");
}

function storeTestPackets(texts) {
  const { node: a } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  return { a, b, packets: texts.map((text) => a.sendText(b.nodeId, text)) };
}

check("store byte budget evicts oldest, newest always kept", () => {
  assert.equal(DEFAULT_MAX_STORE_BYTES, 8_000_000);
  assert.equal(new PacketStore().maxBytes, DEFAULT_MAX_STORE_BYTES);
  let nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { packets } = storeTestPackets(
    ["a", "b", "c", "d"].map((ch) => ch.repeat(1_000)),
  );
  const sizes = packets.map(jsonPacketBytes);
  // Fits two such packets (with slack), never three.
  const cap = sizes[1] + sizes[2] + 100;
  const store = new PacketStore({ maxBytes: cap, maxAgeSeconds: 3600, now });
  for (const packet of packets.slice(0, 3)) {
    assert.equal(store.add(packet), true);
    nowMs += 1_000;
  }
  assert.deepEqual(
    store.allPending().map((pending) => pending.packet_id),
    [packets[1].packet_id, packets[2].packet_id],
  );
  assert.equal(store.evicted, 1);
  assert.equal(store.storedBytes, sizes[1] + sizes[2]);
  assert.ok(store.storedBytes <= cap);
  assert.equal(store.add(packets[3]), true);
  assert.deepEqual(
    store.allPending().map((pending) => pending.packet_id),
    [packets[2].packet_id, packets[3].packet_id],
  );
  assert.equal(store.evicted, 2);
  assert.equal(store.storedBytes, sizes[2] + sizes[3]);
  // Removal and expiry give the bytes back.
  assert.equal(store.remove(packets[2].packet_id, packets[2].origin), true);
  assert.equal(store.storedBytes, sizes[3]);
  nowMs += 3_601_000;
  assert.equal(store.storedBytes, 0);
  assert.equal(store.size, 0);

  // Eviction is a loop, not one oldest per add: one large packet
  // landing in a queue of small ones evicts as many of the
  // oldest as the cap requires, and no more.
  let loopNowMs = 1_700_000_000_000;
  const { packets: smalls } = storeTestPackets(
    [0, 1, 2, 3, 4].map((i) => `s${i}-` + "x".repeat(50)),
  );
  const { packets: bigOnes } = storeTestPackets(["y".repeat(4_000)]);
  const big = bigOnes[0];
  const smallSizes = smalls.map(jsonPacketBytes);
  const loop = new PacketStore({
    // The large packet plus one small one, with slack.
    maxBytes: jsonPacketBytes(big) + smallSizes.at(-1) + 100,
    now: () => loopNowMs,
  });
  for (const packet of smalls) {
    assert.equal(loop.add(packet), true);
    loopNowMs += 1_000;
  }
  assert.equal(loop.evicted, 0);
  assert.equal(loop.add(big), true);
  assert.deepEqual(
    loop.allPending().map((pending) => pending.packet_id),
    [smalls.at(-1).packet_id, big.packet_id],
  );
  assert.equal(loop.evicted, 4);
  assert.equal(loop.storedBytes, smallSizes.at(-1) + jsonPacketBytes(big));

  // A packet larger than the whole cap is still stored, alone:
  // the just-added newest is never the eviction victim.
  const tiny = new PacketStore({ maxBytes: 100, now: () => loopNowMs });
  assert.equal(tiny.add(packets[0]), true);
  loopNowMs += 1_000;
  assert.equal(tiny.add(packets[1]), true);
  assert.deepEqual(
    tiny.allPending().map((pending) => pending.packet_id),
    [packets[1].packet_id],
  );
  assert.equal(tiny.evicted, 1);
  assert.equal(tiny.storedBytes, sizes[1]);
  assert.ok(tiny.storedBytes > tiny.maxBytes);
  for (const bad of [0, -1, 1.5, "8000000"])
    assert.throws(
      () => new PacketStore({ maxBytes: bad }),
      /maxBytes must be a positive integer/,
    );
  // A packet with no JSON spelling is refused by the measurement
  // before anything mutates: never stored, never charged zero,
  // and the full queue it would have displaced is untouched.
  const unencodable = new Packet({
    ...packets[2],
    payload: { ...packets[2].payload, text: Number.NaN },
  });
  assert.throws(() => tiny.add(unencodable));
  assert.deepEqual(
    tiny.allPending().map((pending) => pending.packet_id),
    [packets[1].packet_id],
  );
  assert.equal(tiny.evicted, 1);
  assert.equal(tiny.storedBytes, sizes[1]);
});

check("better copy cannot grow the store past the byte cap", () => {
  withTempDir((dir) => {
    let nowMs = 1_700_000_000_000;
    const { a, packets } = storeTestPackets(
      [0, 1, 2, 3].map((i) => `s${i}-` + "x".repeat(50)),
    );
    // An id-reusing copy of the first packet with more TTL left
    // and a far larger payload: the key is only
    // (origin, packet_id), so without re-accounting this swap
    // grows the queue straight past the cap.
    const bigCopy = new Packet({
      ...packets[0],
      payload: { ...packets[0].payload, text: "x".repeat(4_000) },
    });
    const sizes = packets.map(jsonPacketBytes);
    const path = join(dir, "store.json");
    const store = new PacketStore({
      path,
      // The large copy plus one small packet, with slack.
      maxBytes: jsonPacketBytes(bigCopy) + sizes[3] + 100,
      now: () => nowMs,
    });
    // The oldest entry is the small detour copy (TTL 3).
    assert.equal(store.add(packets[0].forwarded().forwarded()), true);
    for (const packet of packets.slice(1)) {
      nowMs += 1_000;
      assert.equal(store.add(packet), true);
    }
    assert.equal(store.evicted, 0);
    nowMs += 1_000;
    assert.equal(store.add(bigCopy), true); // TTL 5 beats TTL 3
    // The replaced entry survives even though its kept stored_at
    // makes it the oldest in the queue; the other oldest entries
    // are evicted instead, and the total respects the cap.
    assert.deepEqual(
      store.allPending().map((pending) => pending.packet_id),
      [packets[0].packet_id, packets[3].packet_id],
    );
    assert.equal(store.evicted, 2);
    assert.equal(store.storedBytes, jsonPacketBytes(bigCopy) + sizes[3]);
    assert.ok(store.storedBytes <= store.maxBytes);
    const kept = store.allPending()[0];
    assert.equal(kept.ttl, 5);
    assert.equal(kept.payload.text.length, 4_000);
    // The file format is unchanged: the per-entry byte cache is
    // memory only, and the replacement kept the first stored_at.
    const entry = JSON.parse(readFileSync(path, "utf8"))[
      `${a.nodeId}:${packets[0].packet_id}`
    ];
    assert.deepEqual(Object.keys(entry).sort(), [
      "attempts",
      "destination",
      "packet",
      "stored_at",
    ]);
    assert.equal(entry.stored_at, 1_700_000_000);
  });
});

check("store load trims past the byte cap without quarantine", () => {
  withTempDir((dir) => {
    const nowMs = 1_700_000_000_000;
    const nowSeconds = nowMs / 1000;
    const { b, packets } = storeTestPackets(
      ["a", "b", "c", "d"].map((ch) => ch.repeat(1_000)),
    );
    const sizes = packets.map(jsonPacketBytes);
    const writeQueue = (path, entries) =>
      writeFileSync(
        path,
        JSON.stringify(
          Object.fromEntries(
            entries.map(([packet, storedAt]) => [
              `${packet.origin}:${packet.packet_id}`,
              {
                destination: b.nodeId,
                packet: packet.toDict(),
                stored_at: storedAt,
                attempts: 0,
              },
            ]),
          ),
        ),
        "utf8",
      );
    // A legitimate pre-upgrade queue over the byte cap must
    // load-and-trim once, never be quarantined for its size.
    const path = join(dir, "store.json");
    writeQueue(
      path,
      packets.map((packet, i) => [packet, nowSeconds - 400 + i * 100]),
    );
    const store = new PacketStore({
      path,
      maxPackets: 3, // the byte cap below is the stricter one
      maxBytes: sizes[2] + sizes[3] + 100,
      now: () => nowMs,
    });
    assert.equal(store.quarantinedPath, null);
    assert.equal(store.lastLoadError, null);
    assert.deepEqual(
      store.allPending().map((pending) => pending.packet_id),
      [packets[2].packet_id, packets[3].packet_id],
    );
    assert.equal(store.evicted, 2);
    assert.equal(store.storedBytes, sizes[2] + sizes[3]);

    // A single newest packet larger than the whole cap is kept
    // alone on load, the older entries counted as evicted.
    const { packets: bigOnes } = storeTestPackets(["y".repeat(4_000)]);
    const big = bigOnes[0];
    const tinyPath = join(dir, "tiny.json");
    writeQueue(tinyPath, [
      [packets[0], nowSeconds - 300],
      [packets[1], nowSeconds - 200],
      [big, nowSeconds - 100],
    ]);
    const tiny = new PacketStore({
      path: tinyPath,
      maxBytes: Math.floor(jsonPacketBytes(big) / 2),
      now: () => nowMs,
    });
    assert.equal(tiny.quarantinedPath, null);
    assert.deepEqual(
      tiny.allPending().map((pending) => pending.packet_id),
      [big.packet_id],
    );
    assert.equal(tiny.evicted, 2);
    assert.equal(tiny.storedBytes, jsonPacketBytes(big));
    assert.ok(tiny.storedBytes > tiny.maxBytes);
  });
});

check("store cap enforcement matches the naive one-at-a-time loop", () => {
  // The oracle is the original loop, transcribed plainly: rescan
  // the whole queue for the oldest unprotected entry (a strict
  // `<` from Infinity, so ties go to the earliest-inserted and a
  // non-finite stored_at is never picked), drop it, repeat while
  // either cap is exceeded and more than one entry remains. The
  // sort-once implementation must leave the same survivors in
  // the same insertion order, count the same evictions and keep
  // the same byte accounting -- across ties (-0 against 0
  // included), a protected entry that is the oldest or the
  // newest, an absent or undefined protected key, one packet
  // alone past the byte cap, count-only, bytes-only and both
  // caps together, exact boundaries, and queues already within
  // both caps. Rows go straight into the store's maps: the
  // eviction rule reads keys, stored_at and charged bytes only,
  // and the load and add paths that fill those maps for real are
  // checked around this one.
  const naive = (rows, maxPackets, maxBytes, protectedKey) => {
    const kept = [...rows];
    let storedBytes = rows.reduce((sum, row) => sum + row[2], 0);
    let evicted = 0;
    while (
      kept.length > 1 &&
      (kept.length > maxPackets || storedBytes > maxBytes)
    ) {
      let oldest = -1;
      let oldestAt = Infinity;
      for (let i = 0; i < kept.length; i++) {
        if (kept[i][0] === protectedKey) continue;
        if (kept[i][1] < oldestAt) {
          oldestAt = kept[i][1];
          oldest = i;
        }
      }
      if (oldest < 0) break;
      storedBytes -= kept[oldest][2];
      kept.splice(oldest, 1);
      evicted += 1;
    }
    return { keys: kept.map((row) => row[0]), evicted, storedBytes };
  };
  const run = (label, rows, maxPackets, maxBytes, protectedKey) => {
    const store = new PacketStore({ maxPackets, maxBytes });
    for (const [key, storedAt, bytes] of rows) {
      store._entries.set(key, {
        destination: "dest",
        packet: {},
        stored_at: storedAt,
        attempts: 0,
      });
      store._entryBytes.set(key, bytes);
      store._packetBuffer.set(key, Buffer.from("x"));
      store._storedBytes += bytes;
    }
    store._enforceCaps(protectedKey);
    const expected = naive(rows, maxPackets, maxBytes, protectedKey);
    const where =
      `${label}: rows=${rows.map((row) => row.join("/")).join(" ")} ` +
      `caps=${maxPackets}/${maxBytes} protected=${String(protectedKey)}`;
    assert.deepEqual([...store._entries.keys()], expected.keys, where);
    assert.equal(store.evicted, expected.evicted, where);
    assert.equal(store._storedBytes, expected.storedBytes, where);
    // The side maps leave with the entry, never behind it.
    assert.deepEqual([...store._entryBytes.keys()], expected.keys, where);
    assert.deepEqual([...store._packetBuffer.keys()], expected.keys, where);
    return expected;
  };
  const huge = 1_000_000_000;
  // Ties, -0 against 0 among them: earliest-inserted goes first.
  assert.deepEqual(
    run("ties", [["a", -0, 10], ["b", 0, 10], ["c", -0, 10],
                 ["d", 1, 10], ["e", 1, 10]], 2, huge, "e").keys,
    ["d", "e"],
  );
  // The protected entry oldest (a replacement keeping its
  // stored_at) and newest (a fresh add, or load's newest).
  assert.deepEqual(
    run("protected oldest", [["a", 0, 10], ["b", 1, 10], ["c", 2, 10],
                             ["d", 3, 10]], 2, huge, "a").keys,
    ["a", "d"],
  );
  assert.deepEqual(
    run("protected newest", [["a", 0, 10], ["b", 1, 10], ["c", 2, 10],
                             ["d", 3, 10]], 2, huge, "d").keys,
    ["c", "d"],
  );
  // No such key, and none at all (load of an empty queue spells
  // it undefined): nothing is spared, the last entry still stays.
  run("absent protected", [["a", 0, 900], ["b", 1, 900], ["c", 2, 900]],
      500, 100, "absent");
  run("undefined protected", [["a", 0, 10], ["b", 1, 10]], 1, huge, undefined);
  // One packet larger than the whole byte budget, kept alone --
  // protected as the newest, and as the oldest.
  assert.deepEqual(
    run("alone past byte cap", [["a", 0, 100], ["b", 1, 100],
                                ["c", 2, 5_000]], 500, 1_000, "c").keys,
    ["c"],
  );
  assert.deepEqual(
    run("oldest past byte cap", [["a", 0, 5_000], ["b", 1, 100],
                                 ["c", 2, 100]], 500, 1_000, "a").keys,
    ["a"],
  );
  // Each cap alone, then both, each the stricter once.
  run("count only", [["a", 3, 10], ["b", 1, 10], ["c", 2, 10], ["d", 0, 10]],
      2, huge, "a");
  run("bytes only", [["a", 3, 400], ["b", 1, 400], ["c", 2, 400],
                     ["d", 0, 400]], 500, 900, "a");
  run("both, count stricter", [["a", 0, 100], ["b", 1, 100], ["c", 2, 100],
                               ["d", 3, 100]], 2, 350, "d");
  run("both, bytes stricter", [["a", 0, 100], ["b", 1, 100], ["c", 2, 100],
                               ["d", 3, 100]], 3, 250, "d");
  // Exactly at either cap is within it, including landing
  // exactly on the byte cap partway through the evictions.
  assert.equal(
    run("exact caps", [["a", 0, 100], ["b", 1, 100]], 2, 200, "b").evicted,
    0,
  );
  run("lands exact", [["a", 0, 100], ["b", 1, 100], ["c", 2, 100]],
      500, 200, "c");
  run("within caps", [["a", 0, 10]], 500, huge, "a");
  run("single past byte cap", [["a", 0, 5_000]], 500, 100, "a");
  run("empty", [], 500, 100, undefined);
  // A stored_at the old scan could never pick -- Infinity or
  // NaN, from a broken injected clock, never from a store file
  // -- is still never a victim, even left over the cap.
  assert.deepEqual(
    run("non-finite", [["a", NaN, 10], ["b", Infinity, 10], ["c", 1, 10],
                       ["d", 2, 10], ["e", 3, 10]], 1, huge, "e").keys,
    ["a", "b", "e"],
  );
  run("minus infinity", [["a", -Infinity, 10], ["b", -Infinity, 10],
                         ["c", 0, 10]], 1, huge, "c");
  // Deterministic rounds over the same shapes: a fixed-seed
  // generator, stamps chosen for ties, the cap shapes rotated
  // so count-only, bytes-only, both tight and both generous all
  // occur by construction, not by luck.
  let state = 0x2545f491;
  const next = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state >>> 8;
  };
  const stamps = [-0, 0, 1, 1, 1, 2.5, 3, 3, 4, 10, 99, 99,
                  NaN, Infinity, -Infinity];
  for (let round = 0; round < 400; round++) {
    const n = next() % 41;
    const rows = Array.from({ length: n }, (_, i) => [
      `k${i}`,
      stamps[next() % stamps.length],
      1 + (next() % 900),
    ]);
    const [maxPackets, maxBytes] = [
      [1 + (next() % 12), huge],
      [1000, 1 + (next() % 6_000)],
      [1 + (next() % 12), 1 + (next() % 6_000)],
      [1 + (next() % 50), 1 + (next() % 30_000)],
    ][round % 4];
    const pick = next() % 5;
    const protectedKey =
      pick === 0 ? "absent"
      : pick === 1 ? undefined
      : n === 0 ? undefined
      : pick === 2 ? "k0"
      : pick === 3 ? `k${n - 1}`
      : `k${next() % n}`;
    run(`round ${round}`, rows, maxPackets, maxBytes, protectedKey);
  }
});

check("store load trims a large queue once, eviction not quadratic", () => {
  withTempDir((dir) => {
    // A hand-grown file far past the count cap, through the real
    // load path: 50 entries already expired (dropped, never
    // counted as evictions) and 2,000 live ones against a
    // 500-packet queue. One packet dict rekeyed under 2,050
    // origins -- load validates a stored packet's shape and
    // ttl_proof, not its signature, which the node checked when
    // the packet arrived. The survivors are exactly the newest
    // 500 in file order, and a trim with nothing clamped owes
    // no save: the file's bytes are what they were.
    const nowMs = 1_700_000_000_000;
    const nowSeconds = nowMs / 1000;
    const { packets } = storeTestPackets(["ordinary queued mail"]);
    const dict = packets[0].toDict();
    const entries = {};
    for (let i = 0; i < 50; i++)
      entries[`k-x${i}`] = {
        packet: { ...dict, origin: `x${i}` },
        stored_at: nowSeconds - 90_000 - i,
        attempts: 0,
      };
    for (let i = 0; i < 2_000; i++)
      entries[`k-o${i}`] = {
        packet: { ...dict, origin: `o${i}` },
        stored_at: nowSeconds - 2_000 + i,
        attempts: 0,
      };
    const path = join(dir, "store.json");
    writeFileSync(path, JSON.stringify(entries), "utf8");
    const before = readFileSync(path);
    const store = new PacketStore({
      path,
      maxAgeSeconds: 86_400,
      now: () => nowMs,
    });
    assert.equal(store.lastLoadError, null);
    assert.equal(store.evicted, 1_500);
    assert.deepEqual(
      [...store._entries.keys()],
      Array.from(
        { length: 500 },
        (_, i) => `o${1_500 + i}:${packets[0].packet_id}`,
      ),
    );
    assert.ok(readFileSync(path).equals(before), "a trim alone rewrote the file");
  });
  // The scaling bound, on the eviction itself: 40,000 entries
  // in no particular age order against a 500-packet queue. The
  // rescanning loop walked roughly 800 million map entries here
  // (the 20,000-entry load alone measured about 7 s of CPU,
  // Dec/2026, shared machine); sorting once is tens of
  // milliseconds. Best of three, and a bound only the quadratic
  // could cross, so a loaded machine does not flake it; the
  // survivors are asserted, not just the time.
  let best = Infinity;
  for (let rep = 0; rep < 3; rep++) {
    const store = new PacketStore({ maxPackets: 500, maxBytes: 1_000_000_000 });
    for (let i = 0; i < 40_000; i++) {
      store._entries.set(`k${i}`, {
        destination: "dest",
        packet: {},
        stored_at: (i * 7_919) % 40_000,
        attempts: 0,
      });
      store._entryBytes.set(`k${i}`, 300);
      store._storedBytes += 300;
    }
    const started = performance.now();
    store._enforceCaps("k0");
    best = Math.min(best, performance.now() - started);
    assert.equal(store._entries.size, 500);
    assert.equal(store.evicted, 39_500);
    assert.equal(store._entries.has("k0"), true); // protected, age 0
    assert.equal(store._storedBytes, 500 * 300);
  }
  assert.ok(best < 2_000, `40,000-entry eviction took ${best.toFixed(1)} ms`);
});

check("store load cap: exact cap loads, cap+1 refused untouched", () => {
  // The declared cap, pinned as literals from the contract
  // (4 * maxBytes + 1,000,000 + 65,536), not recomputed.
  assert.equal(storeLoadCapBytes(DEFAULT_MAX_STORE_BYTES), 33_065_536);
  assert.equal(new PacketStore().loadCapBytes, 33_065_536);
  assert.equal(storeLoadCapBytes(2_000), 1_073_536);
  withTempDir((dir) => {
    let nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const { b, packets } = storeTestPackets(["queued"]);
    const packet = packets[0];
    const base = JSON.stringify({
      [`${packet.origin}:${packet.packet_id}`]: {
        destination: b.nodeId,
        packet: packet.toDict(),
        stored_at: nowMs / 1000 - 100,
        attempts: 0,
      },
    });
    // A valid queue padded with trailing whitespace (which the
    // strict parser accepts) to exactly the cap of a small
    // budget loads cleanly: the cap refuses only past itself.
    const maxBytes = 2_000;
    const cap = 1_073_536;
    const exact =
      base + " ".repeat(cap - Buffer.byteLength(base, "utf8"));
    assert.equal(Buffer.byteLength(exact, "utf8"), cap);
    const exactPath = join(dir, "exact.json");
    writeFileSync(exactPath, exact, "utf8");
    const loaded = new PacketStore({ path: exactPath, maxBytes, now });
    assert.equal(loaded.loadCapBytes, cap);
    assert.equal(loaded.lastLoadError, null);
    assert.equal(loaded.quarantinedPath, null);
    assert.deepEqual(
      loaded.allPending().map((pending) => pending.packet_id),
      [packet.packet_id],
    );

    // One byte past the cap: refused by stat before any read —
    // empty store, the error names the actual size and the cap,
    // and the file is neither quarantined nor renamed.
    const overPath = join(dir, "over.json");
    const over = Buffer.from(exact + " ", "utf8");
    writeFileSync(overPath, over);
    const refused = new PacketStore({ path: overPath, maxBytes, now });
    assert.equal(refused.size, 0);
    assert.ok(refused.lastLoadError.includes(String(cap + 1)));
    assert.ok(refused.lastLoadError.includes(String(cap)));
    assert.match(refused.lastLoadError, /load cap/);
    assert.equal(refused.quarantinedPath, null);
    assert.equal(existsSync(`${overPath}.corrupt`), false);
    assert.deepEqual(readFileSync(overPath), over);
    // Later mutations keep working in memory but never overwrite
    // the unread file; the save error is its own over-cap
    // message, not the foreign-PEM one.
    assert.equal(refused.add(packet), true);
    assert.equal(refused.size, 1);
    assert.match(refused.lastSaveError, /load cap/);
    assert.match(refused.lastSaveError, /refusing to overwrite/);
    assert.doesNotMatch(refused.lastSaveError, /PEM/);
    assert.deepEqual(readFileSync(overPath), over);
    assert.equal(refused.remove(packet.packet_id, packet.origin), true);
    assert.deepEqual(readFileSync(overPath), over);
    assert.equal(existsSync(`${overPath}.corrupt`), false);

    // An honest store filled to near a small byte budget writes
    // a file far under its load cap and reloads whole.
    const { packets: queued } = storeTestPackets(
      ["a", "b", "c"].map((ch) => ch.repeat(1_000)),
    );
    const sizes = queued.map(jsonPacketBytes);
    const budget = sizes[1] + sizes[2] + 100;
    const honestPath = join(dir, "honest.json");
    const honest = new PacketStore({
      path: honestPath,
      maxBytes: budget,
      now,
    });
    for (const entry of queued) {
      assert.equal(honest.add(entry), true);
      nowMs += 1_000;
    }
    assert.equal(honest.storedBytes, sizes[1] + sizes[2]);
    assert.ok(budget - honest.storedBytes <= 100);
    assert.ok(statSync(honestPath).size < storeLoadCapBytes(budget));
    const reloaded = new PacketStore({
      path: honestPath,
      maxBytes: budget,
      now,
    });
    assert.equal(reloaded.lastLoadError, null);
    assert.equal(reloaded.quarantinedPath, null);
    assert.deepEqual(
      reloaded.allPending().map((pending) => pending.packet_id),
      [queued[1].packet_id, queued[2].packet_id],
    );
  });
});

check("store load cap: tiny budget reloads its own lone large packet", () => {
  // The 1,000,000 term: one newest packet over the whole budget
  // is kept alone, so a tiny budget writes a file far past
  // 4 * maxBytes + 65,536 (here 69,536); one maximum wire packet
  // plus slack must always fit.
  withTempDir((dir) => {
    const { packets } = storeTestPackets(["x".repeat(300_000)]);
    const path = join(dir, "lone.json");
    const store = new PacketStore({ path, maxBytes: 1_000 });
    assert.equal(store.add(packets[0]), true);
    assert.ok(statSync(path).size > 69_536);
    const reloaded = new PacketStore({ path, maxBytes: 1_000 });
    assert.equal(reloaded.lastLoadError, null);
    assert.deepEqual(
      reloaded.allPending().map((pending) => pending.packet_id),
      [packets[0].packet_id],
    );
  });
});

check("store entry caps refused intact, exact caps load", () => {
  // The declared caps, pinned as literals from the contract
  // shared by all four implementations (top-level members at
  // 4 * maxPackets + 512, container entries in total at
  // 1,040 * maxPackets + 65,536), not recomputed. An extreme
  // configuration saturates instead of overflowing.
  assert.deepEqual(storeLoadEntryCaps(1), { topLevel: 516, total: 66_576 });
  assert.deepEqual(storeLoadEntryCaps(500), {
    topLevel: 2_512,
    total: 585_536,
  });
  assert.deepEqual(new PacketStore().loadEntryCaps, {
    topLevel: 2_512,
    total: 585_536,
  });
  assert.deepEqual(storeLoadEntryCaps(1e308), {
    topLevel: Number.MAX_SAFE_INTEGER,
    total: Number.MAX_SAFE_INTEGER,
  });
  withTempDir((dir) => {
    let nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const { b, packets } = storeTestPackets(["queued"]);
    const packet = packets[0];
    const tinyMembers = (count) =>
      "{" +
      Array.from({ length: count }, (_, i) => `"k${i}":0`).join(",") +
      "}";
    // Refused intact, the whole contract in one place: empty in
    // memory, no quarantine, the error naming the cap crossed,
    // and the bytes identical after the load and after a later
    // add whose save is refused and recorded.
    const refusedIntact = (name, text, capPattern) => {
      const path = join(dir, name);
      const bytes = Buffer.from(text, "utf8");
      writeFileSync(path, bytes);
      const store = new PacketStore({ path, maxPackets: 1, now });
      assert.equal(store.size, 0);
      assert.match(store.lastLoadError, capPattern);
      assert.equal(store.quarantinedPath, null);
      assert.equal(existsSync(`${path}.corrupt`), false);
      assert.deepEqual(readFileSync(path), bytes);
      assert.equal(store.add(packet), true);
      assert.equal(store.size, 1); // in memory only
      assert.match(store.lastSaveError, capPattern);
      assert.match(store.lastSaveError, /refusing to overwrite/);
      assert.deepEqual(readFileSync(path), bytes);
      assert.equal(existsSync(`${path}.corrupt`), false);
    };

    // (1) Exactly the top-level cap of tiny invalid members
    // loads with no error and no quarantine: the members are
    // dropped as malformed entries, as they always were, and a
    // clean load never rewrites the file.
    const exactTopPath = join(dir, "exact-top.json");
    const exactTop = Buffer.from(tinyMembers(516), "utf8");
    writeFileSync(exactTopPath, exactTop);
    const exactTopStore = new PacketStore({
      path: exactTopPath,
      maxPackets: 1,
      now,
    });
    assert.equal(exactTopStore.size, 0);
    assert.equal(exactTopStore.lastLoadError, null);
    assert.equal(exactTopStore.quarantinedPath, null);
    assert.deepEqual(readFileSync(exactTopPath), exactTop);

    // (2) One member past it: refused intact, never trimmed to
    // the cap. A repeated key as the crossing member counts as
    // encountered, so that file is refused for the cap too, not
    // quarantined for the repetition.
    refusedIntact("over-top.json", tinyMembers(517), /516-entry top-level entry cap/);
    refusedIntact(
      "duplicate-over-top.json",
      tinyMembers(516).slice(0, -1) + ',"k0":0}',
      /516-entry top-level entry cap/,
    );

    // (3) Exactly the total cap: the top-level member, its one
    // nested member and 66,574 array items are 66,576 container
    // entries, and the file loads clean (the one entry is not a
    // stored packet and is dropped).
    const zeros = (count) => `{"a":{"x":[${"0,".repeat(count - 1)}0]}}`;
    const exactTotalPath = join(dir, "exact-total.json");
    writeFileSync(exactTotalPath, zeros(66_574), "utf8");
    const exactTotalStore = new PacketStore({
      path: exactTotalPath,
      maxPackets: 1,
      now,
    });
    assert.equal(exactTotalStore.size, 0);
    assert.equal(exactTotalStore.lastLoadError, null);
    assert.equal(exactTotalStore.quarantinedPath, null);

    // (4) One zero past it: refused intact for the total cap,
    // the top level carrying a single member.
    refusedIntact("over-total.json", zeros(66_575), /66576-entry total entry cap/);

    // (5) Honest equivalence, expected by hand: a queue of five
    // valid packets within both caps still load-and-trims under
    // maxPackets 2 exactly as before the caps -- the two newest
    // by stored_at survive, three cap evictions counted, no
    // error -- and the store's own file round-trips unchanged.
    const { packets: five } = storeTestPackets(["1", "2", "3", "4", "5"]);
    const legacyPath = join(dir, "legacy.json");
    writeFileSync(
      legacyPath,
      JSON.stringify(
        Object.fromEntries(
          five.map((entry, i) => [
            `${entry.origin}:${entry.packet_id}`,
            {
              destination: b.nodeId,
              packet: entry.toDict(),
              stored_at: nowMs / 1000 - (5 - i) * 100,
              attempts: 0,
            },
          ]),
        ),
      ),
      "utf8",
    );
    const trimmed = new PacketStore({ path: legacyPath, maxPackets: 2, now });
    assert.equal(trimmed.lastLoadError, null);
    assert.equal(trimmed.quarantinedPath, null);
    assert.equal(trimmed.evicted, 3);
    assert.deepEqual(
      trimmed.allPending().map((pending) => pending.packet_id),
      [five[3].packet_id, five[4].packet_id],
    );
    const ownPath = join(dir, "own.json");
    const own = new PacketStore({ path: ownPath, maxPackets: 2, now });
    assert.equal(own.add(five[0]), true);
    nowMs += 1_000;
    assert.equal(own.add(five[1]), true);
    const ownBytes = readFileSync(ownPath);
    const reloaded = new PacketStore({ path: ownPath, maxPackets: 2, now });
    assert.equal(reloaded.lastLoadError, null);
    assert.equal(reloaded.quarantinedPath, null);
    assert.deepEqual(
      reloaded.allPending().map((pending) => pending.packet_id),
      [five[0].packet_id, five[1].packet_id],
    );
    assert.deepEqual(readFileSync(ownPath), ownBytes);
  });
});

check("persistence: rotation saves the new identity over the file", () => {
  withTempDir((dir) => {
    const identityPath = join(dir, "identity.pem");
    const first = new MeshNode({ name: "A", identityPath });
    const oldId = first.nodeId;
    first.rotateIdentity();
    assert.notEqual(first.nodeId, oldId);
    // A restart comes back as the current address, not the
    // retired one the file used to name.
    const second = new MeshNode({ name: "A", identityPath });
    assert.equal(second.nodeId, first.nodeId);
    assert.ok(second.encryptionPubkey.equals(first.encryptionPubkey));
  });
});

check("trust API: trust delivers, untrust drops, invalid key rejected", () => {
  const official = new MeshNode({ name: "official" });
  const b = new MeshNode({ name: "B" });
  linkNodes(official, b);
  assert.equal(b.isTrustedOfficial(official.signingPubkey), false);
  // Hex form is accepted, as in the constructor.
  b.trustOfficialKey(official.signingPubkey.toString("hex"));
  b.trustOfficialKey(official.signingPubkey); // idempotent
  assert.equal(b.isTrustedOfficial(official.signingPubkey), true);
  // allTrustedOfficialKeys: sorted raw-key snapshot, listed once.
  const snapshot = b.allTrustedOfficialKeys();
  assert.deepEqual(snapshot, [official.signingPubkey]);
  snapshot[0][0] ^= 0xff; // mutating the snapshot changes nothing
  assert.equal(b.isTrustedOfficial(official.signingPubkey), true);
  assert.deepEqual(b.allTrustedOfficialKeys(), [official.signingPubkey]);
  official.sendOfficialAnnouncement("Shelter open at the gym.");
  assert.deepEqual(b.inbox.map((e) => e.text), ["Shelter open at the gym."]);
  b.removeTrustedOfficialKey(official.signingPubkey);
  assert.equal(b.isTrustedOfficial(official.signingPubkey), false);
  assert.deepEqual(b.allTrustedOfficialKeys(), []);
  official.sendOfficialAnnouncement("Shelter closed.");
  assert.equal(b.inbox.length, 1);
  assert.equal(b.officialDropped, 1);
  b.removeTrustedOfficialKey(Buffer.alloc(32, 1)); // never trusted: harmless
  assert.throws(() => b.trustOfficialKey(Buffer.alloc(31)), TypeError);
  assert.throws(() => b.trustOfficialKey("not-a-key"), TypeError);
  assert.equal(b.isRevoked(official.nodeId), false);
  assert.equal(b.linkQuality("0".repeat(64)), null); // unknown neighbor
  assert.equal(b.revokeLocal(official.nodeId), true);
  assert.equal(b.isRevoked(official.nodeId), true);
});

check("routeTo: public query mirrors the Rust node", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  assert.equal(a.routeTo(b.nodeId), null); // nothing learned yet
  assert.equal(a.routeTo(a.nodeId), null); // no route to self
  assert.equal(a.routeTo("*"), null); // broadcasts never route
  a.sendBeacon();
  b.sendBeacon();
  a.advertiseRoutes();
  b.advertiseRoutes();
  const route = a.routeTo(b.nodeId);
  assert.equal(route.destination, b.nodeId);
  assert.equal(route.nextHop, b.nodeId);
  assert.equal(a.routeTo("0".repeat(64)), null);
  // allRoutes: the whole live table, sorted by destination.
  const snapshot = a.allRoutes();
  assert.deepEqual(
    snapshot.map((r) => r.destination),
    snapshot.map((r) => r.destination).sort(),
  );
  assert.ok(snapshot.some((r) => r.destination === b.nodeId));
  snapshot.length = 0; // a snapshot: mutating it leaves the table alone
  assert.ok(a.allRoutes().length > 0);
  assert.deepEqual(new MeshNode({ name: "solo" }).allRoutes(), []);
  // ownSeqno: advertised with the node's own route at metric 0, so
  // the route a peer learned to b carries b's value exactly.
  assert.equal(b.ownSeqno, 1);
  assert.equal(route.seqno, b.ownSeqno);
  b.routes.bumpOwnSeqno(); // origin overrides stale self-info
  assert.equal(b.ownSeqno, 2);
  b.advertiseRoutes();
  assert.equal(a.routeTo(b.nodeId).seqno, 2); // newer generation wins
});


check("identity state queries mirror the Rust node", () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  linkNodes(a, b);
  assert.equal(b.isRevokedSelf, false);
  assert.deepEqual(b.oldNodeIds, []);
  assert.deepEqual(b.rotationHistory, []);
  assert.equal(b.rotationFor(b.nodeId), null);
  assert.equal(b.revocationFor(b.nodeId), null);

  const firstId = b.nodeId;
  b.rotateIdentity();
  assert.deepEqual(b.oldNodeIds, [firstId]);
  assert.equal(b.rotationHistory.length, 1);
  assert.equal(b.rotationHistory[0].old_node_id, firstId);
  assert.equal(b.rotationHistory[0].new_node_id, b.nodeId);
  assert.equal(b.rotationFor(firstId), b.nodeId);
  // A peer that heard the announcement answers the same query.
  assert.equal(a.rotationFor(firstId), b.nodeId);
  assert.deepEqual(a.oldNodeIds, []); // only own retirements

  const secondId = b.nodeId;
  b.rotateIdentity();
  assert.deepEqual(b.oldNodeIds, [firstId, secondId]); // order kept
  assert.equal(b.rotationHistory.length, 2);
  // Snapshots: mutating the returned array changes nothing.
  b.oldNodeIds.push("0".repeat(64));
  assert.deepEqual(b.oldNodeIds, [firstId, secondId]);

  // A local block is not a signed revocation.
  const c = new MeshNode({ name: "C" });
  assert.equal(a.revokeLocal(c.nodeId), true);
  assert.equal(a.revocationFor(c.nodeId), null);

  b.revokeSelf("compromised");
  assert.equal(b.isRevokedSelf, true);
  assert.equal(b.revocationFor(b.nodeId).reason, "compromised");
  assert.equal(a.revocationFor(b.nodeId).reason, "compromised");
});

check("packet-heard neighbors: expiry, cap, retry, beacon takeover", () => {
  // SPEC section 4.2, mirroring tests/test_presence.py: a sender
  // learned from a packet alone (no beacon) is a neighbor until
  // the silence horizon, capped longest-silent first, and its
  // first arrival retries what was stored for it.
  let t = 1_700_000_000_000;
  const now = () => t;
  const { node: a, frames: aFrames } = capturingNode({ name: "A", now });
  const b = new MeshNode({ name: "B", now });
  const c = new MeshNode({ name: "C", now });

  // Stored while nobody was in range: for A, a broadcast, and C.
  b.sendText(a.nodeId, "queued for A");
  b.sendSos("queued SOS");
  b.sendText(c.nodeId, "queued for C");
  assert.equal(b.pending.length, 3);

  const bFrames = [];
  b.transmit = (frame) => {
    bFrames.push(Buffer.from(frame));
    return 1;
  };
  a.sendText(b.nodeId, "hi, no beacon");
  assert.equal(b.receive(aFrames.at(-1), a.nodeId), "delivered");
  assert.deepEqual(b.heardNeighbors, [a.nodeId]);
  assert.deepEqual(b.neighborInfos(), []); // heard-only, no beacon
  // The new neighbor retried exactly its own packet + broadcast.
  assert.equal(bFrames.length, 2);
  assert.deepEqual(
    b.pending.map((entry) => entry.packet.destination),
    [c.nodeId],
  );

  // Speaking again is not new: no second retry.
  a.sendText(b.nodeId, "again");
  b.receive(aFrames.at(-1), a.nodeId);
  assert.equal(bFrames.length, 2);

  // Expiry on the beacon silence horizon; speaking re-teaches.
  t += 90_000;
  assert.deepEqual(b.pruneNeighbors(), []);
  t += 1;
  assert.deepEqual(b.pruneNeighbors(), [a.nodeId]);
  assert.deepEqual(b.heardNeighbors, []);
  a.sendText(b.nodeId, "back");
  b.receive(aFrames.at(-1), a.nodeId);
  assert.deepEqual(b.heardNeighbors, [a.nodeId]);

  // An accepted beacon takes over expiry and is not "new" again:
  // a packet queued for A in the meantime is not retried by it.
  b.transmit = null;
  b.sendText(a.nodeId, "queued again");
  const before = bFrames.length;
  b.transmit = (frame) => {
    bFrames.push(Buffer.from(frame));
    return 1;
  };
  a.sendBeacon();
  assert.equal(b.receive(aFrames.at(-1)), "beacon");
  assert.deepEqual(b.heardNeighbors, []);
  assert.equal(b.neighborInfos().length, 1);
  assert.equal(bFrames.length, before);
  assert.equal(b.pending.length, 2); // for C and for A

  // This node is never its own neighbor, and an unknown sender
  // (no transport report) teaches nothing.
  const d = new MeshNode({ name: "D", now });
  a.sendText(d.nodeId, "hi D");
  d.receive(aFrames.at(-1), d.nodeId);
  assert.deepEqual(d.heardNeighbors, []);
  d.receive(aFrames.at(-1));
  assert.deepEqual(d.heardNeighbors, []);

  // Cap: longest-silent forgotten first, speaking refreshes.
  const capped = new MeshNode({ name: "E", now, maxHeardNeighbors: 3 });
  const senders = [0, 1, 2, 3, 4].map((i) =>
    i.toString(16).padStart(64, "0"),
  );
  for (const sender of senders) capped.receive(aFrames.at(-1), sender);
  assert.deepEqual(capped.heardNeighbors, senders.slice(2).sort());
  capped.receive(aFrames.at(-1), senders[2]);
  const extra = (99).toString(16).padStart(64, "0");
  capped.receive(aFrames.at(-1), extra);
  assert.deepEqual(
    capped.heardNeighbors,
    [senders[2], senders[4], extra].sort(),
  );
  assert.throws(
    () => new MeshNode({ maxHeardNeighbors: 0 }),
    /maxHeardNeighbors must be a positive integer/,
  );
});

check("store save failure recorded, queue survives, next save clears", () => {
  withTempDir((dir) => {
    const blocker = join(dir, "blocker");
    writeFileSync(blocker, "not a directory");
    const path = join(blocker, "store.json");
    const store = new PacketStore({ path });
    const node = new MeshNode({ name: "queued", store });
    const { packets } = storeTestPackets(["stored", "also stored"]);
    const [packet, other] = packets;
    assert.equal(store.lastSaveError, null);
    assert.equal(node.storeError, null);
    // A store mutation never throws for I/O: the failure is
    // recorded, the in-memory queue stays authoritative, and
    // the caller sees the ordinary result.
    assert.equal(store.add(packet), true);
    assert.ok(store.lastSaveError);
    assert.equal(node.storeError, store.lastSaveError);
    assert.deepEqual(
      node.pending.map((e) => e.packet.packet_id),
      [packet.packet_id],
    );
    assert.equal(store.add(other), true);
    store.markAttempt(packet.packet_id, packet.origin);
    assert.equal(store.remove(other.packet_id, other.origin), true);
    assert.ok(store.lastSaveError);
    assert.deepEqual(
      node.pending.map((e) => e.packet.packet_id),
      [packet.packet_id],
    );
    // The next successful save persists the surviving queue and
    // clears the recorded error.
    rmSync(blocker);
    store.markAttempt(packet.packet_id, packet.origin);
    assert.equal(store.lastSaveError, null);
    assert.equal(node.storeError, null);
    assert.equal(new PacketStore({ path }).size, 1);

    // The foreign-PEM refusal is recorded the same way, never
    // thrown: the packet queues in memory and the identity file
    // is left byte-for-byte alone.
    const pemPath = join(dir, "identity.pem");
    const pem =
      "-----BEGIN PRIVATE KEY-----\nnot a queue\n" +
      "-----END PRIVATE KEY-----\n";
    writeFileSync(pemPath, pem);
    const foreign = new PacketStore({ path: pemPath });
    assert.match(foreign.lastLoadError, /PEM identity file/);
    assert.equal(foreign.add(packet), true);
    assert.match(foreign.lastSaveError, /PEM identity file/);
    assert.deepEqual(
      foreign.allPending().map((pending) => pending.packet_id),
      [packet.packet_id],
    );
    assert.equal(readFileSync(pemPath, "utf8"), pem);
  });
});

check("full disk does not crash receive", () => {
  withTempDir((dir) => {
    // The store path sits under a regular file, so every save
    // fails the way a full or unwritable disk fails it. The
    // relayed packet was already handled; crashing the receive
    // path over the queue file would protect nothing.
    const blocker = join(dir, "blocker");
    writeFileSync(blocker, "not a directory");
    const path = join(blocker, "store.json");
    const { node: a, frames } = capturingNode({ name: "A" });
    const b = new MeshNode({ name: "B", store: new PacketStore({ path }) });
    const elsewhere = new MeshNode({ name: "D" });
    b.transmit = () => 0; // nobody in range: the unicast is stored
    const first = a.sendText(elsewhere.nodeId, "for D");
    assert.equal(b.receive(frames[0]), "stored");
    assert.deepEqual(
      b.pending.map((e) => e.packet.packet_id),
      [first.packet_id],
    );
    assert.ok(b.storeError);
    // The disk comes back: the next stored packet persists the
    // whole in-memory queue and clears the error.
    rmSync(blocker);
    const second = a.sendText(elsewhere.nodeId, "also for D");
    assert.equal(b.receive(frames[1]), "stored");
    assert.equal(b.storeError, null);
    assert.deepEqual(
      new PacketStore({ path })
        .allPending()
        .map((pending) => pending.packet_id)
        .sort(),
      [first.packet_id, second.packet_id].sort(),
    );
  });
});

check("table caps are constructor options, as in the other nodes", () => {
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.maxLastAckSent, 256);
  assert.equal(dflt.maxContactKeys, 1024);
  assert.equal(dflt.maxRotations, 1024);
  assert.equal(dflt.maxRevocations, 1024);
  assert.equal(dflt.maxRoutes, 1024);
  assert.equal(dflt.maxSeenDestinations, 1024);
  for (const cap of [
    "maxLastAckSent",
    "maxContactKeys",
    "maxRotations",
    "maxRevocations",
    "maxRoutes",
    "maxSeenDestinations",
  ]) {
    assert.throws(
      () => new MeshNode({ [cap]: 0 }),
      new RegExp(`${cap} must be a positive integer`),
    );
  }
  // The route caps reach the route table the node actually uses.
  const routed = new MeshNode({ maxRoutes: 3, maxSeenDestinations: 2 });
  assert.equal(routed.routes.maxRoutes, 3);
  assert.equal(routed.routes.maxSeenDestinations, 2);
  // A one-entry rotation registry forgets the oldest announcement:
  // the first retired address stops resolving, the second still does.
  const a = new MeshNode({ name: "A", maxRotations: 1, maxRevocations: 1 });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  const bOld = b.nodeId;
  assert.equal(a.receive(b.rotateIdentity()), "rotation");
  assert.equal(a.resolve(bOld), b.nodeId);
  const cOld = c.nodeId;
  assert.equal(a.receive(c.rotateIdentity()), "rotation");
  assert.equal(a.resolve(bOld), bOld); // evicted, as after expiry
  assert.equal(a.resolve(cOld), c.nodeId);
  // Same for revocations: only the newest dead key is remembered.
  assert.equal(a.receive(b.revokeSelf()), "revocation");
  assert.equal(a.isRevoked(b.nodeId), true);
  assert.equal(a.receive(c.revokeSelf()), "revocation");
  assert.equal(a.isRevoked(b.nodeId), false); // evicted
  assert.equal(a.isRevoked(c.nodeId), true);
  // A one-entry contact-key table keeps only the newest learned key
  // (rotation announcements teach keys for non-neighbors here).
  const keys = new MeshNode({ name: "keys", maxContactKeys: 1 });
  const d = new MeshNode({ name: "D" });
  const e = new MeshNode({ name: "E" });
  assert.equal(keys.receive(d.rotateIdentity()), "rotation");
  assert.ok(keys.knownEncryptionKey(d.nodeId).equals(d.encryptionPubkey));
  assert.equal(keys.receive(e.rotateIdentity()), "rotation");
  assert.equal(keys.knownEncryptionKey(d.nodeId), null); // evicted
  assert.ok(keys.knownEncryptionKey(e.nodeId).equals(e.encryptionPubkey));
});

check("route expiry is a constructor option, as in the other nodes", () => {
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.routeExpiryMs, 90_000);
  assert.equal(dflt.routes.expiryMs, 90_000);
  for (const bad of [0, -1, 1.5, "90000"]) {
    assert.throws(
      () => new MeshNode({ routeExpiryMs: bad }),
      /routeExpiryMs must be a positive integer/,
    );
  }
  // A short expiry is enforced on the node's own clock: the
  // route learned now is live just before the horizon and gone
  // just after it.
  let nowMs = 1_000_000;
  const node = new MeshNode({ name: "a", now: () => nowMs, routeExpiryMs: 5_000 });
  assert.equal(node.routeExpiryMs, 5_000);
  assert.equal(node.routes.expiryMs, 5_000);
  assert.equal(node.routes.update("d1", "n", 1, 0), "accepted");
  nowMs += 4_000;
  assert.ok(node.routeTo("d1"));
  nowMs += 2_000;
  assert.equal(node.routeTo("d1"), null);
});

check("neighbor expiry is a constructor option, as in the other nodes", () => {
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.neighborExpiryMs, 90_000);
  for (const bad of [0, -1, 1.5, "90000"]) {
    assert.throws(
      () => new MeshNode({ neighborExpiryMs: bad }),
      /neighborExpiryMs must be a positive integer/,
    );
  }
  // A short expiry is enforced on the node's own clock: the
  // neighbor heard from is still listed just before the horizon
  // and gone (key included) just after it.
  let nowMs = 1_700_000_000_000;
  const a = new MeshNode({ name: "A", now: () => nowMs, neighborExpiryMs: 5_000 });
  assert.equal(a.neighborExpiryMs, 5_000);
  const { node: b, frames: bFrames } = capturingNode({
    name: "B",
    now: () => nowMs,
  });
  b.sendBeacon();
  assert.equal(a.receive(bFrames[0]), "beacon");
  nowMs += 4_000;
  assert.deepEqual(a.pruneNeighbors(), []);
  assert.ok(a.knownEncryptionKey(b.nodeId));
  nowMs += 2_000;
  assert.deepEqual(a.pruneNeighbors(), [b.nodeId]);
  assert.equal(a.knownEncryptionKey(b.nodeId), null);
});

check("min beacon gap is a constructor option; beacons are rate-limited", () => {
  // The minimum gap between accepted beacons from one sender
  // (SPEC 4.4) was missing here entirely — no rate limit at
  // all — while Python/Kotlin reached it only by injecting a
  // whole neighbor table and Rust hardcoded 500 ms. It is now
  // a validated constructor option (0 disables the limit),
  // enforced before signature verification, measured from the
  // last ACCEPTED beacon: only an accepted beacon advances it.
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(MIN_BEACON_GAP_MS, 500);
  assert.equal(dflt.minBeaconGapMs, 500);
  for (const bad of [-1, 1.5, "500", true]) {
    assert.throws(
      () => new MeshNode({ minBeaconGapMs: bad }),
      /minBeaconGapMs must be a non-negative integer/,
    );
  }
  let nowMs = 1_700_000_000_000;
  const a = new MeshNode({ name: "A", now: () => nowMs });
  const { node: b, frames: bFrames } = capturingNode({
    name: "B",
    now: () => nowMs,
  });
  b.sendBeacon(); // counter 1, accepted at t
  assert.equal(a.receive(bFrames[0]), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 1);
  b.sendBeacon(); // counter 2, inside the gap
  assert.equal(a.receive(bFrames[1]), "invalid");
  assert.equal(a.neighbors.get(b.nodeId).counter, 1);
  // Past the gap the same frame is accepted: the rate-limited
  // arrival neither consumed it nor advanced the limiter.
  nowMs += 600;
  assert.equal(a.receive(bFrames[1]), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 2);
  // A forged beacon naming B does not advance the limiter: it
  // arrives 400 ms after the accepted beacon and is rejected,
  // and the genuine next beacon at +600 ms is still accepted
  // (had the forgery advanced the clock, it would be inside
  // the gap and rate-limited).
  b.sendBeacon(); // counter 3, the genuine frame
  const forged = Buffer.from(bFrames[2]);
  forged[forged.length - 1] ^= 0xff; // break the signature
  nowMs += 400;
  assert.equal(a.receive(forged), "invalid");
  nowMs += 200;
  assert.equal(a.receive(bFrames[2]), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 3);
  // A zero gap disables the limit: back-to-back beacons pass.
  const open = new MeshNode({ name: "open", now: () => nowMs, minBeaconGapMs: 0 });
  assert.equal(open.minBeaconGapMs, 0);
  assert.equal(open.receive(bFrames[0]), "beacon");
  assert.equal(open.receive(bFrames[1]), "beacon");
  assert.equal(open.neighbors.get(b.nodeId).counter, 2);
});

check("restarted node beacon is accepted; replay is not", () => {
  // SPEC 4.4 restart acceptance, as in the Python/Kotlin/Rust
  // nodes: a restarted node's counter resets to 1, and its
  // lower counter with a newer signed timestamp is a new
  // incarnation, not a replay. This node used to keep the
  // stricter rule and rediscover a restart only after expiry.
  let nowMs = 1_700_000_000_000;
  const a = new MeshNode({ name: "A", now: () => nowMs });
  const identity = Identity.generate("B");
  const { node: b, frames: bFrames } = capturingNode({
    name: "B",
    identity,
    now: () => nowMs,
  });
  for (let i = 0; i < 3; i++) {
    b.sendBeacon(); // counters 1, 2, 3
    assert.equal(a.receive(bFrames[i]), "beacon");
    nowMs += 600; // past the min beacon gap each round
  }
  assert.equal(a.neighbors.get(b.nodeId).counter, 3);
  assert.deepEqual(a.neighbors.get(b.nodeId).reception, [true, true, true]);
  // B restarts: same identity, counter back to 1, newer signed
  // timestamp. Accepted, reception window fresh, and not a new
  // neighbor for the store-and-forward retry.
  let retries = 0;
  a.retryPending = () => {
    retries += 1;
    return 0;
  };
  const { node: b2, frames: b2Frames } = capturingNode({
    name: "B",
    identity,
    now: () => nowMs,
  });
  b2.sendBeacon(); // counter 1 again, timestamp newer
  assert.equal(a.receive(b2Frames[0]), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 1);
  assert.deepEqual(a.neighbors.get(b.nodeId).reception, [true]);
  assert.equal(retries, 0);
  // The restarted sequence continues normally...
  nowMs += 600;
  b2.sendBeacon(); // counter 2
  assert.equal(a.receive(b2Frames[1]), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 2);
  // ...while a replay of the counter-1 frame (lower counter,
  // older timestamp) and of the counter-2 frame (equal counter)
  // are both rejected, judged past the rate-limit gap so the
  // replay rule is what refuses them.
  nowMs += 600;
  assert.equal(a.receive(b2Frames[0]), "invalid");
  assert.equal(a.receive(b2Frames[1]), "invalid");
  assert.equal(a.neighbors.get(b.nodeId).counter, 2);
});

check("captured pre-restart beacon cannot ping-pong presence", () => {
  // SPEC 4.4 replay resistance across incarnations, fixed times
  // and counters: a captured pre-restart frame (counter 100,
  // signed at T-120 s) and the post-restart frame (counter 1,
  // signed at T-60 s) are both validly signed and inside the
  // 300 s freshness window. Judging by counter alone accepted
  // the old frame again (100 > 1), then the new one again as a
  // "restart" (lower counter, newer timestamp), so alternating
  // the two captures kept a ghost neighbor alive far past the
  // 90 s expiry. A beacon signed before the last accepted one
  // is a replay, whatever its counter.
  const T = 1_700_000_000_000;
  const identity = Identity.generate("B");
  const oldClock = T - 120_000;
  const { node: b, frames: oldFrames } = capturingNode({
    name: "B",
    identity,
    now: () => oldClock,
  });
  for (let i = 0; i < 100; i++) b.sendBeacon();
  const oldFrame = oldFrames[99]; // counter 100, T-120 s
  let newClock = T - 60_000;
  const b2 = capturingNode({ name: "B", identity, now: () => newClock });
  b2.node.sendBeacon(); // counter 1, T-60 s
  b2.node.sendBeacon(); // counter 2, same signed timestamp
  newClock = T;
  b2.node.sendBeacon(); // counter 3, genuinely later
  const [newFrame, equalTsFrame, laterFrame] = b2.frames;
  // The fixed oracle: exactly these counters and signed times.
  assert.equal(decodeBeacon(oldFrame).counter, 100);
  assert.equal(decodeBeacon(oldFrame).timestamp_us, (T - 120_000) * 1000);
  assert.equal(decodeBeacon(newFrame).counter, 1);
  assert.equal(decodeBeacon(newFrame).timestamp_us, (T - 60_000) * 1000);
  assert.equal(decodeBeacon(equalTsFrame).counter, 2);
  assert.equal(decodeBeacon(equalTsFrame).timestamp_us, (T - 60_000) * 1000);
  assert.equal(decodeBeacon(laterFrame).counter, 3);
  assert.equal(decodeBeacon(laterFrame).timestamp_us, T * 1000);
  const receiver = (name) => {
    let clock = T;
    return {
      node: new MeshNode({ name, now: () => clock }),
      set: (value) => {
        clock = value;
      },
    };
  };
  // The ping-pong itself: new accepted, old capture refused
  // despite its higher counter, new again refused too, and
  // neither refusal refreshes lastSeen — silence still expires
  // the entry 90 s after the one accepted beacon.
  const main = receiver("main");
  assert.equal(main.node.receive(newFrame), "beacon");
  main.set(T + 600); // past the 0.5 s accepted-beacon gap
  assert.equal(main.node.receive(oldFrame), "invalid");
  main.set(T + 1_200);
  assert.equal(main.node.receive(newFrame), "invalid");
  assert.equal(main.node.neighbors.get(b.nodeId).counter, 1);
  assert.equal(main.node.neighbors.get(b.nodeId).lastSeenMs, T);
  main.set(T + 90_001);
  assert.deepEqual(main.node.pruneNeighbors(), [b.nodeId]);
  assert.equal(main.node.neighbors.size, 0);
  // Control: an EQUAL signed timestamp is not a replay — a
  // rising counter signed in the same millisecond passes.
  const equal = receiver("equal");
  assert.equal(equal.node.receive(newFrame), "beacon");
  equal.set(T + 600);
  assert.equal(equal.node.receive(equalTsFrame), "beacon");
  assert.equal(equal.node.neighbors.get(b.nodeId).counter, 2);
  // Control: a genuine restart is still accepted, once.
  const restart = receiver("restart");
  assert.equal(restart.node.receive(oldFrame), "beacon");
  restart.set(T + 600);
  assert.equal(restart.node.receive(newFrame), "beacon");
  restart.set(T + 1_200);
  assert.equal(restart.node.receive(newFrame), "invalid");
  assert.equal(restart.node.neighbors.get(b.nodeId).counter, 1);
  // Control: a genuinely later beacon passes, and the refused
  // capture did not advance the rate-limiter clock — 700 ms
  // after the accepted beacon (100 ms after the refusal) is
  // already past the 0.5 s gap measured from acceptance.
  const later = receiver("later");
  assert.equal(later.node.receive(newFrame), "beacon");
  later.set(T + 600);
  assert.equal(later.node.receive(oldFrame), "invalid");
  later.set(T + 700);
  assert.equal(later.node.receive(laterFrame), "beacon");
  assert.equal(later.node.neighbors.get(b.nodeId).counter, 3);
});

check("dedup/remember caps are constructor options, as in the other nodes", () => {
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.maxCompletedFragments, 256);
  assert.equal(dflt.maxSeenRotations, 256);
  assert.equal(dflt.maxSeenRevocations, 256);
  assert.equal(dflt.maxAckBreadcrumbs, 256);
  assert.equal(dflt.maxSentPackets, 1_000);
  assert.equal(dflt.maxSeenAcks, 1_000);
  for (const cap of [
    "maxCompletedFragments",
    "maxSeenRotations",
    "maxSeenRevocations",
    "maxAckBreadcrumbs",
    "maxSentPackets",
    "maxSeenAcks",
  ]) {
    for (const bad of [0, -1, 1.5]) {
      assert.throws(
        () => new MeshNode({ [cap]: bad }),
        new RegExp(`${cap} must be a positive integer`),
      );
    }
  }
  const capped = new MeshNode({
    name: "capped",
    maxCompletedFragments: 11,
    maxSeenRotations: 12,
    maxSeenRevocations: 13,
    maxAckBreadcrumbs: 14,
    maxSentPackets: 2,
    maxSeenAcks: 16,
  });
  assert.equal(capped.maxCompletedFragments, 11);
  assert.equal(capped.maxSeenRotations, 12);
  assert.equal(capped.maxSeenRevocations, 13);
  assert.equal(capped.maxAckBreadcrumbs, 14);
  assert.equal(capped.maxSentPackets, 2);
  assert.equal(capped.maxSeenAcks, 16);
  // The sent-packets cap is enforced oldest-first via sendText.
  const sent = [0, 1, 2].map((i) =>
    capped.sendText("ee".repeat(32), `msg ${i}`),
  );
  assert.deepEqual(
    [...capped._sentPacketIds.keys()],
    sent.slice(1).map((p) => p.packet_id),
  );
});

check("rate-limiter parameters are constructor options, as in Python/Kotlin", () => {
  // The Python/Kotlin nodes take a configured RateLimiter
  // (max_packets/window/block/max_tracked_senders); the JS node
  // hardcoded 30 per minute, a 5-minute block and 1,024 tracked
  // origins, so a deployment could not tune the DoS budget.
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.rateLimitPackets, RATE_LIMIT_PACKETS);
  assert.equal(dflt.rateLimitPackets, 30);
  assert.equal(dflt.rateLimitWindowMs, RATE_LIMIT_WINDOW_MS);
  assert.equal(dflt.rateLimitWindowMs, 60_000);
  assert.equal(dflt.rateLimitBlockMs, RATE_LIMIT_BLOCK_MS);
  assert.equal(dflt.rateLimitBlockMs, 300_000);
  assert.equal(dflt.rateLimitMaxTrackedOrigins, MAX_TRACKED_ORIGINS);
  assert.equal(dflt.rateLimitMaxTrackedOrigins, 1_024);
  // Validation mirrors rmp/limits.py: packets >= 1, window > 0,
  // block >= 0 (zero allowed), tracked origins >= 1.
  assert.throws(
    () => new MeshNode({ rateLimitPackets: 0 }),
    /rateLimitPackets must be a positive integer/,
  );
  assert.throws(
    () => new MeshNode({ rateLimitPackets: 1.5 }),
    /rateLimitPackets must be a positive integer/,
  );
  assert.throws(
    () => new MeshNode({ rateLimitWindowMs: 0 }),
    /rateLimitWindowMs must be a positive integer/,
  );
  assert.throws(
    () => new MeshNode({ rateLimitBlockMs: -1 }),
    /rateLimitBlockMs must be a non-negative integer/,
  );
  assert.throws(
    () => new MeshNode({ rateLimitMaxTrackedOrigins: 0 }),
    /rateLimitMaxTrackedOrigins must be a positive integer/,
  );
  assert.equal(new MeshNode({ rateLimitBlockMs: 0 }).rateLimitBlockMs, 0);

  // A custom budget is enforced, with its own window and block:
  // 2 packets per 1 s window, then a 5 s block. The packet at
  // +2 s is still blocked (window empty, block running); the one
  // at +5,001 ms delivers (block over, and the 1 s window no
  // longer holds the first two arrivals).
  let nowMs = Date.now();
  const b = new MeshNode({
    name: "B",
    now: () => nowMs,
    rateLimitPackets: 2,
    rateLimitWindowMs: 1_000,
    rateLimitBlockMs: 5_000,
    rateLimitMaxTrackedOrigins: 2,
  });
  assert.equal(b.rateLimitPackets, 2);
  assert.equal(b.rateLimitWindowMs, 1_000);
  assert.equal(b.rateLimitBlockMs, 5_000);
  assert.equal(b.rateLimitMaxTrackedOrigins, 2);
  const { node: a, frames } = capturingNode({ name: "A" });
  for (let i = 0; i < 5; i++) a.sendText(b.nodeId, `custom ${i}`);
  assert.equal(b.receive(frames[0]), "delivered");
  assert.equal(b.receive(frames[1]), "delivered");
  assert.equal(b.receive(frames[2]), "rate_limited");
  nowMs += 2_000;
  assert.equal(b.receive(frames[3]), "rate_limited"); // block, not window
  nowMs += 3_001;
  assert.equal(b.receive(frames[4]), "delivered");

  // The tracked-origins cap is enforced too: with room for one
  // origin, a second origin evicts the first (here the only
  // tracked origin is blocked, so it is the one forgotten), and
  // the first origin then returns with a fresh budget.
  const capped = new MeshNode({
    name: "capped",
    rateLimitPackets: 1,
    rateLimitMaxTrackedOrigins: 1,
  });
  const { node: first, frames: firstFrames } = capturingNode({ name: "first" });
  const { node: second, frames: secondFrames } = capturingNode({
    name: "second",
  });
  first.sendText(capped.nodeId, "one");
  first.sendText(capped.nodeId, "two");
  first.sendText(capped.nodeId, "three");
  second.sendText(capped.nodeId, "other origin");
  assert.equal(capped.receive(firstFrames[0]), "delivered");
  assert.equal(capped.receive(firstFrames[1]), "rate_limited");
  assert.equal(capped.receive(secondFrames[0]), "delivered");
  assert.equal(capped.receive(firstFrames[2]), "delivered"); // evicted, fresh
});

check("reassembly DoS limits are constructor options, as in the other nodes", () => {
  // The fragment-reassembly DoS limits (simultaneous incomplete
  // reassemblies, total bytes held, incomplete lifetime) were
  // hardcoded at the reassembler's defaults in every node: a
  // small-memory deployment could not shrink them, and a
  // node-level test could not reach the cap without flooding.
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.reassemblyMaxConcurrent, REASSEMBLY_MAX_CONCURRENT);
  assert.equal(dflt.reassemblyMaxConcurrent, 16);
  assert.equal(dflt.reassemblyMaxTotalBytes, REASSEMBLY_MAX_TOTAL_BYTES);
  assert.equal(dflt.reassemblyMaxTotalBytes, 1_000_000);
  assert.equal(dflt.reassemblyTimeoutMs, REASSEMBLY_TIMEOUT_MS);
  assert.equal(dflt.reassemblyTimeoutMs, 60_000);
  for (const cap of [
    "reassemblyMaxConcurrent",
    "reassemblyMaxTotalBytes",
    "reassemblyTimeoutMs",
  ]) {
    for (const bad of [0, -1, 1.5, "16"]) {
      assert.throws(
        () => new MeshNode({ [cap]: bad }),
        new RegExp(`${cap} must be a positive integer`),
      );
    }
  }
  // Two real packets to B, each split in two fragments by hand
  // (the stale-partial test's shape).
  const { node: a, frames } = capturingNode({ name: "A" });
  const halves = (b, packet, whole) => {
    const half = Math.ceil(whole.length / 2);
    return [0, 1].map((index) =>
      encodeFragment({
        packet_id: packet.packet_id,
        index,
        total: 2,
        chunk: whole.subarray(index * half, (index + 1) * half),
        destination: b.nodeId,
        ttl: packet.ttl,
      }),
    );
  };
  // A one-slot table is enforced by eviction, not refusal:
  // A's first fragment is held, B's first fragment evicts A's
  // partial (the only, hence least-progress, one) and B
  // completes and delivers; A's second fragment then starts a
  // fresh partial and resending A's first completes A.
  const b = new MeshNode({
    name: "B",
    reassemblyMaxConcurrent: 1,
    reassemblyMaxTotalBytes: 4096,
    reassemblyTimeoutMs: 5_000,
  });
  assert.equal(b.reassemblyMaxConcurrent, 1);
  assert.equal(b.reassemblyMaxTotalBytes, 4096);
  assert.equal(b.reassemblyTimeoutMs, 5_000);
  assert.equal(b._reassembler.maxConcurrent, 1);
  const packetA = a.sendText(b.nodeId, "first packet, held first");
  const packetB = a.sendText(b.nodeId, "second packet, waits its turn");
  const fragA = halves(b, packetA, frames[0]);
  const fragB = halves(b, packetB, frames[1]);
  assert.equal(b.receive(fragA[0]), "fragment");
  assert.equal(b.receive(fragB[0]), "fragment"); // evicts A's partial
  assert.equal(b.receive(fragB[1]), "delivered");
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, "second packet, waits its turn");
  assert.equal(b.receive(fragA[1]), "fragment"); // fresh partial
  assert.equal(b.inbox.length, 1);
  assert.equal(b.receive(fragA[0]), "delivered");
  assert.equal(b.inbox[1].text, "first packet, held first");
  // A short timeout is enforced on the node's own clock: the
  // held half expires, so the second half alone delivers
  // nothing; resending the first half completes it.
  let nowMs = 1_000_000;
  const timed = new MeshNode({
    name: "timed",
    now: () => nowMs,
    reassemblyTimeoutMs: 5_000,
  });
  // Sender on the timed node's fake clock, as in the
  // stale-partial check: a real-clock packet is decades in its
  // future and would be rejected before reassembly matters.
  const { node: timedSender, frames: timedFrames } = capturingNode({
    name: "timed sender",
    now: () => nowMs,
  });
  const packetC = timedSender.sendText(
    timed.nodeId,
    "half now, rest after expiry",
  );
  const fragC = halves(timed, packetC, timedFrames[0]);
  assert.equal(timed.receive(fragC[0]), "fragment");
  nowMs += 6_000; // past the 5 s reassembly timeout
  assert.equal(timed.receive(fragC[1]), "fragment");
  assert.equal(timed.inbox.length, 0);
  assert.equal(timed.receive(fragC[0]), "delivered");
  assert.equal(timed.inbox[0].text, "half now, rest after expiry");
});


await checkAsync("maxTrackedPackets is a constructor option, as in the other nodes", async () => {
  // Reliable sends tracked at once were hardcoded at the ACK
  // tracker's default (64) in every node: a deployment sending
  // many long messages at once could not raise it, and a
  // small-memory one could not shrink it.
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.maxTrackedPackets, MAX_TRACKED_PACKETS);
  assert.equal(dflt.maxTrackedPackets, 64);
  for (const bad of [0, -1, 1.5, "64"]) {
    assert.throws(
      () => new MeshNode({ maxTrackedPackets: bad }),
      /maxTrackedPackets must be a positive integer/,
    );
  }
  // A one-slot tracker is enforced: a second reliable send
  // started while the first still waits for ACKs evicts the
  // first, so only the second packet stays tracked.
  const a = new MeshNode({ name: "A", maxTrackedPackets: 1 });
  const b = new MeshNode({ name: "B" }); // never receives anything
  assert.equal(a.maxTrackedPackets, 1);
  const sent = [];
  a.transmit = (frame) => {
    sent.push(Buffer.from(frame));
    return 1;
  };
  const first = a.sendTextReliable(b.nodeId, LONG_TEXT, {
    ackWaitMs: 50,
    maxAttempts: 2,
  });
  const firstId = decodeFragment(sent[0]).packet_id;
  assert.deepEqual([...a._ackTracker.keys()], [firstId]);
  const second = a.sendTextReliable(b.nodeId, LONG_TEXT + " again", {
    ackWaitMs: 50,
    maxAttempts: 2,
  });
  const secondId = decodeFragment(sent.at(-1)).packet_id;
  assert.notEqual(secondId, firstId);
  assert.deepEqual([...a._ackTracker.keys()], [secondId]);
  const [firstResult, secondResult] = await Promise.all([first, second]);
  assert.equal(firstResult.result.delivered, false);
  assert.equal(secondResult.result.delivered, false);
});

check("maxSeenPackets is a constructor option, as in the other nodes", () => {
  // The deduplication table cap was hardcoded at 10,000
  // (origin, packet_id) pairs in every node: a busy deployment
  // could not raise it, and a small-memory one could not shrink
  // it.
  const dflt = new MeshNode({ name: "defaults" });
  assert.equal(dflt.maxSeenPackets, MAX_SEEN_PACKETS);
  assert.equal(dflt.maxSeenPackets, 10_000);
  for (const bad of [0, -1, 1.5, "10000"]) {
    assert.throws(
      () => new MeshNode({ maxSeenPackets: bad }),
      /maxSeenPackets must be a positive integer/,
    );
  }
  // A two-slot table is enforced: the third distinct packet
  // evicts the first, whose copy is then processed again
  // instead of reading as a duplicate.
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B", maxSeenPackets: 2 });
  assert.equal(b.maxSeenPackets, 2);
  a.sendText(b.nodeId, "one");
  a.sendText(b.nodeId, "two");
  a.sendText(b.nodeId, "three");
  assert.equal(b.receive(frames[0]), "delivered");
  assert.equal(b.receive(frames[0]), "duplicate");
  assert.equal(b.receive(frames[1]), "delivered");
  assert.equal(b.receive(frames[2]), "delivered");
  assert.equal(b._seen.size, 2);
  assert.equal(b.receive(frames[0]), "delivered");
  assert.equal(b._seen.size, 2);
  assert.equal(b.inbox.length, 4);
});

// Payload schema and canonical-field validation on receive
// (F1/F2, mirroring tests/test_payload_schema.py): a valid
// signature proves who signed a packet, not that its fields mean
// anything. Every malformed packet below is properly signed by
// its origin — the signature is not what rejects it (the
// non-canonical-origin spellings are the exception: no signature
// can make an uppercase origin match its key, and the gate runs
// before verification either way). A malformed packet must be
// "invalid" and leave no trace: not delivered, not relayed, not
// stored, and not remembered by deduplication.
const schemaSender = new MeshNode({ name: "schema sender" });

function signedSchemaPacket(type, destination, payload, overrides = {}) {
  // A fixed TTL chain: the seed rides as the TTL-5 proof and
  // its sixth step is the signed packet_id, computed with the
  // test's own ttlStep so verify() is checked against the
  // contract, not against the implementation's chain code.
  const seed = Buffer.alloc(16, 0x5a);
  const packet = new Packet({
    type,
    packet_id: advanceProof(seed, 6).toString("hex"),
    origin: schemaSender.nodeId,
    origin_pubkey: schemaSender.signingPubkey,
    destination,
    ttl: 5,
    timestamp: "2026-12-07T12:00:00+00:00",
    payload,
    signature: null,
    ttl_proof: seed,
    ...overrides,
  });
  packet.signature = cryptoSign(
    null,
    packet.signingBytes(),
    schemaSender._signingPrivateKey,
  );
  // The JSON frame is built lazily: a NaN coordinate has no JSON
  // spelling, so that case takes packet.toCbor() instead and
  // never touches frame.
  return {
    packet,
    get frame() {
      return Buffer.from(packet.toJson(), "utf8");
    },
  };
}

function assertSchemaInvalid(receiver, out, packet, frame, signed = true) {
  if (signed) assert.equal(packet.verify(), true);
  assert.equal(receiver.receive(frame), "invalid");
  assert.equal(receiver.inbox.length, 0);
  assert.equal(receiver.pending.length, 0);
  assert.equal(receiver._seen.size, 0);
  assert.equal(receiver._rate.size, 0); // not charged to the origin
  assert.equal(out.length, 0); // not relayed either
}

check("malformed TEXT payloads are invalid; well-formed ones delivered", () => {
  const malformed = [
    {},
    { text: 123 },
    { text: null },
    { encrypted: false },
    { encrypted: false, text: 123 },
    { encrypted: "yes", text: "hi" },
    { encrypted: 1, text: "hi" },
    { encrypted: null, text: "hi" },
    // Envelope without the encrypted flag, and plaintext mixed
    // with envelope fields: ambiguous, not one or the other.
    { ephemeral_pubkey: "AA==", nonce: "AA==", ciphertext: "AA==" },
    { text: "hi", ciphertext: "AA==" },
    // Encrypted but missing / mistyped envelope fields, or
    // carrying plaintext alongside the envelope.
    { encrypted: true },
    { encrypted: true, ephemeral_pubkey: "AA==", nonce: "AA==" },
    {
      encrypted: true,
      ephemeral_pubkey: 7,
      nonce: "AA==",
      ciphertext: "AA==",
    },
    {
      encrypted: true,
      text: "hi",
      ephemeral_pubkey: "AA==",
      nonce: "AA==",
      ciphertext: "AA==",
    },
  ];
  for (const payload of malformed) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      "TEXT",
      receiver.nodeId,
      payload,
    );
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  const wellFormed = [
    { text: "hi" }, // bare form older senders use
    { encrypted: false, text: "hi" },
    { text: "hi", future_field: 123 }, // extra fields tolerated
    {
      encrypted: true,
      ephemeral_pubkey: "AA==",
      nonce: "AA==",
      ciphertext: "AA==",
    },
  ];
  for (const payload of wellFormed) {
    const receiver = new MeshNode();
    const { packet, frame } = signedSchemaPacket(
      "TEXT",
      receiver.nodeId,
      payload,
    );
    assert.equal(receiver.receive(frame), "delivered");
    assert.deepEqual(
      receiver.inbox.map((entry) => entry.packet.packet_id),
      [packet.packet_id],
    );
  }
  // The envelope form is delivered unreadable (the fake envelope
  // does not decrypt), never as plaintext.
  const receiver = new MeshNode();
  const { frame } = signedSchemaPacket("TEXT", receiver.nodeId, {
    encrypted: true,
    ephemeral_pubkey: "AA==",
    nonce: "AA==",
    ciphertext: "AA==",
  });
  assert.equal(receiver.receive(frame), "delivered");
  assert.equal(receiver.inbox[0].text, null);
});

check("malformed SOS/LOCATION/BROADCAST payloads are invalid", () => {
  const malformedSos = [
    {},
    { text: 123 },
    { text: "help", latitude: -16.68 }, // one coordinate only
    { text: "help", longitude: -49.25 },
    { text: "help", latitude: 90.1, longitude: 0.0 },
    { text: "help", latitude: 0.0, longitude: -180.1 },
    { text: "help", latitude: "north", longitude: 0.0 },
    { text: "help", latitude: true, longitude: 0.0 },
    { text: "help", latitude: null, longitude: 0.0 },
    { text: "help", latitude: 10n ** 400n, longitude: 0.0 },
  ];
  for (const payload of malformedSos) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket("SOS", "*", payload);
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  // NaN has no JSON spelling, but CBOR carries it as a float.
  {
    const { node: receiver, frames: out } = capturingNode();
    const { packet } = signedSchemaPacket("SOS", "*", {
      text: "help",
      latitude: Number.NaN,
      longitude: 0.0,
    });
    assertSchemaInvalid(receiver, out, packet, packet.toCbor());
  }
  const wellFormedSos = [
    { text: "help" },
    { text: "help", latitude: -16.68, longitude: -49.25 },
    { text: "help", latitude: 90, longitude: -180 }, // WGS84 corners
    { text: "help", latitude: -90.0, longitude: 180.0 },
  ];
  for (const payload of wellFormedSos) {
    const receiver = new MeshNode();
    const { packet, frame } = signedSchemaPacket("SOS", "*", payload);
    assert.equal(receiver.receive(frame), "relayed");
    assert.deepEqual(
      receiver.inbox.map((entry) => entry.packet.packet_id),
      [packet.packet_id],
    );
  }

  const malformedLocation = [
    {},
    { latitude: -16.68 },
    { longitude: -49.25 },
    { latitude: -90.1, longitude: 0.0 },
    { latitude: 0.0, longitude: 180.1 },
    { latitude: null, longitude: 0.0 },
    { latitude: 0.0, longitude: false },
    { latitude: 0.0, longitude: 0.0, note: 123 },
    { latitude: 0.0, longitude: 0.0, note: null },
  ];
  for (const payload of malformedLocation) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      "LOCATION",
      receiver.nodeId,
      payload,
    );
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  const wellFormedLocation = [
    { latitude: -16.68, longitude: -49.25 },
    { latitude: 0, longitude: 0, note: "" },
    { latitude: 90.0, longitude: 180.0, note: "here" },
  ];
  for (const payload of wellFormedLocation) {
    const receiver = new MeshNode();
    const { packet, frame } = signedSchemaPacket(
      "LOCATION",
      receiver.nodeId,
      payload,
    );
    assert.equal(receiver.receive(frame), "delivered");
    assert.deepEqual(
      receiver.inbox.map((entry) => entry.packet.packet_id),
      [packet.packet_id],
    );
  }

  const malformedBroadcast = [
    {},
    { text: 123 },
    { text: "alert", official: "yes" },
    { text: "alert", official: 1 },
    { text: "alert", official: null },
  ];
  for (const payload of malformedBroadcast) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      "BROADCAST",
      "*",
      payload,
    );
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  const wellFormedBroadcast = [
    { text: "alert" },
    { text: "alert", category: "info", official: false },
  ];
  for (const payload of wellFormedBroadcast) {
    const receiver = new MeshNode();
    const { packet, frame } = signedSchemaPacket("BROADCAST", "*", payload);
    assert.equal(receiver.receive(frame), "relayed");
    assert.deepEqual(
      receiver.inbox.map((entry) => entry.packet.packet_id),
      [packet.packet_id],
    );
  }
});

check("malformed PAYMENT_INTENT payloads are invalid; bounds delivered", () => {
  const intent = (overrides = {}) => ({
    intent_id: "ab".repeat(16),
    payer: schemaSender.nodeId,
    payee: "cd".repeat(32),
    amount: 1500,
    currency: "BRL",
    memo: "bread",
    created_at: 1700000000.0,
    expires_at: 4000000000.0,
    signature: "AA==",
    ...overrides,
  });
  const malformed = [
    {},
    { intent: "pay me" },
    { intent: null },
    { intent: intent({ amount: 0 }) },
    { intent: intent({ amount: -1 }) },
    { intent: intent({ amount: 1000000000000001 }) },
    { intent: intent({ amount: true }) },
    { intent: intent({ amount: new CborFloat(15.0) }) }, // float spelling
    { intent: intent({ amount: "1500" }) },
    { intent: intent({ currency: "brl" }) },
    { intent: intent({ currency: "BR" }) },
    { intent: intent({ currency: "BRLBRLBRL" }) },
    { intent: intent({ currency: 123 }) },
    { intent: intent({ memo: "x".repeat(1001) }) },
    // 501 two-byte characters: over the byte bound, not the
    // character count.
    { intent: intent({ memo: "é".repeat(501) }) },
    { intent: intent({ memo: 123 }) },
    { intent: intent({ memo: null }) },
    { intent: intent({ memo: "\ud800" }) }, // no UTF-8 spelling
  ];
  for (const payload of malformed) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      "PAYMENT_INTENT",
      receiver.nodeId,
      payload,
    );
    assertSchemaInvalid(receiver, out, packet, frame);
    assert.equal(receiver.paymentDropped, 0); // schema, not delivery gate
  }
  // At the creation bounds exactly, an authentic intent is
  // delivered: amount 10^15, an 8-character currency, and a memo
  // of 500 two-byte characters (1000 UTF-8 bytes).
  {
    const { node: payer, frames } = capturingNode({ name: "payer" });
    const receiver = new MeshNode();
    const packet = payer.sendPaymentIntent(
      receiver.nodeId,
      1000000000000000,
      "ABC12345",
      "é".repeat(500),
    );
    assert.equal(receiver.receive(frames[0]), "delivered");
    assert.deepEqual(
      receiver.inbox.map((entry) => entry.packet.packet_id),
      [packet.packet_id],
    );
    assert.equal(receiver.paymentDropped, 0);
  }
  // The lower bound, a 3-character currency and an absent memo
  // (which counts as "") are likewise well-formed.
  {
    const receiver = new MeshNode();
    const fields = {
      intent_id: "ab".repeat(16),
      payer: schemaSender.nodeId,
      payee: receiver.nodeId,
      amount: 1,
      currency: "AB1",
      memo: "",
      created_at: 1700000000,
      expires_at: 4000000000,
    };
    const { memo: _omitted, ...wireFields } = fields;
    const authentic = {
      ...wireFields,
      signature: cryptoSign(
        null,
        Buffer.from(canonicalJson(fields), "utf8"),
        schemaSender._signingPrivateKey,
      ).toString("base64"),
    };
    const { frame } = signedSchemaPacket("PAYMENT_INTENT", receiver.nodeId, {
      intent: authentic,
    });
    assert.equal(receiver.receive(frame), "delivered");
    assert.equal(receiver.inbox.length, 1);
    assert.equal(receiver.paymentDropped, 0);
  }
});

check("non-canonical packet fields and destinations are invalid", () => {
  const overridesList = [
    { packet_id: "AB".repeat(16) }, // uppercase
    { packet_id: "ab".repeat(15) }, // too short
    { packet_id: "ab".repeat(17) }, // too long
    { packet_id: "zz".repeat(16) }, // not hex
    { packet_id: "" },
    { timestamp: "not a timestamp" },
    { timestamp: "2026-12-07" }, // date only
    { timestamp: "2026-12-07T12:00:00" }, // naive, not UTC
    { timestamp: "2026-12-07T12:00:00-03:00" }, // not UTC
    { timestamp: "2026-12-07T12:00:00+03:00" }, // not UTC
    { timestamp: "2026-02-30T12:00:00+00:00" }, // no such day
    { timestamp: "2026-02-29T12:00:00Z" }, // 2026 is not a leap year
    { timestamp: "2026-13-07T12:00:00Z" }, // no such month
    { timestamp: "2026-12-07T24:00:00Z" }, // no such hour
    { timestamp: "2026-12-07T12:60:00Z" }, // no such minute
    { timestamp: "2026-12-07T12:00:60Z" }, // no leap second here
    { timestamp: "0000-12-07T12:00:00Z" }, // no year zero
    { timestamp: "2026-12-07 12:00:00+00:00" }, // space separator
    { timestamp: "2026-12-07T12:00:00z" }, // lowercase z
  ];
  for (const overrides of overridesList) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      "TEXT",
      receiver.nodeId,
      { text: "hi" },
      overrides,
    );
    // A replaced packet_id also breaks the ttl_proof chain,
    // so only the timestamp cases prove the gate rejects a
    // packet that otherwise verifies.
    const verifies = !("packet_id" in overrides);
    assertSchemaInvalid(receiver, out, packet, frame, verifies);
  }
  // A non-canonical origin cannot verify against its key either;
  // the gate still answers "invalid" before verification.
  for (const origin of [schemaSender.nodeId.toUpperCase(), "ab".repeat(31)]) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      "TEXT",
      receiver.nodeId,
      { text: "hi" },
      { origin },
    );
    assertSchemaInvalid(receiver, out, packet, frame, false);
  }
  const destinations = ["AB".repeat(32), "ab".repeat(31), "not-a-node-id", ""];
  for (const destination of destinations) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket("TEXT", destination, {
      text: "hi",
    });
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  const canonicalTimestamps = [
    "2026-12-07T12:00:00+00:00",
    "2026-12-07T12:00:00.123456+00:00",
    "2026-12-07T12:00:00Z",
    "2026-12-07T12:00:00.123Z", // JavaScript's spelling
    "2026-12-07T12:00:00+0000",
    "2026-12-07T12:00:00+00",
    // Leap day, long fraction. A past leap day: the 2028 spelling
    // this used is now signed in the future and rejected by the
    // freshness guard, which is not what this canonical-spelling
    // check is about.
    "2024-02-29T23:59:59.123456789Z",
  ];
  for (const timestamp of canonicalTimestamps) {
    const receiver = new MeshNode();
    const { frame } = signedSchemaPacket(
      "TEXT",
      receiver.nodeId,
      { text: "hi" },
      { timestamp },
    );
    assert.equal(receiver.receive(frame), "delivered");
    assert.equal(receiver.inbox[0].text, "hi");
  }
});

check("type/destination consistency: broadcast types broadcast, unicast types unicast", () => {
  const broadcastTypes = [
    ["SOS", { text: "help" }],
    ["BROADCAST", { text: "alert" }],
  ];
  for (const [type, payload] of broadcastTypes) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(
      type,
      receiver.nodeId, // unicast: malformed for these types
      payload,
    );
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  const unicastTypes = [
    ["TEXT", { text: "hi" }],
    ["LOCATION", { latitude: 0.0, longitude: 0.0 }],
    [
      "PAYMENT_INTENT",
      {
        intent: {
          intent_id: "ab".repeat(16),
          payer: schemaSender.nodeId,
          payee: "cd".repeat(32),
          amount: 1500,
          currency: "BRL",
          memo: "bread",
          created_at: 1700000000.0,
          expires_at: 4000000000.0,
          signature: "AA==",
        },
      },
    ],
    ["ACK", {}],
  ];
  for (const [type, payload] of unicastTypes) {
    const { node: receiver, frames: out } = capturingNode();
    const { packet, frame } = signedSchemaPacket(type, "*", payload);
    assertSchemaInvalid(receiver, out, packet, frame);
  }
  // The reserved ACK type has no payload schema beyond its
  // unicast destination: any object payload is well-formed.
  const receiver = new MeshNode();
  const { frame } = signedSchemaPacket("ACK", receiver.nodeId, {
    anything: 1,
  });
  assert.equal(receiver.receive(frame), "delivered");
  assert.equal(receiver.inbox.length, 1);
});

check("malformed packets are not relayed/stored and do not poison dedup", () => {
  // Relay path: nobody in range, so a genuine packet would be
  // stored — the malformed one is neither relayed nor stored,
  // and the genuine packet reusing its id is accepted after it.
  const elsewhere = new MeshNode({ name: "elsewhere" });
  const relay = new MeshNode({ name: "relay" });
  const relayed = [];
  relay.transmit = (frame) => {
    relayed.push(Buffer.from(frame));
    return 0; // reached nobody
  };
  const malformed = signedSchemaPacket("TEXT", elsewhere.nodeId, {
    text: 123,
  });
  assert.equal(relay.receive(malformed.frame), "invalid");
  assert.equal(relayed.length, 0);
  assert.equal(relay.pending.length, 0);
  assert.equal(relay._seen.size, 0);
  const genuine = signedSchemaPacket("TEXT", elsewhere.nodeId, {
    text: "hi",
  });
  assert.equal(genuine.packet.packet_id, malformed.packet.packet_id);
  assert.equal(relay.receive(genuine.frame), "stored");
  assert.deepEqual(
    relay.pending.map((entry) => entry.packet.packet_id),
    [genuine.packet.packet_id],
  );

  // Delivery path: the same id delivered after a malformed copy.
  const receiver = new MeshNode();
  const badCopy = signedSchemaPacket("TEXT", receiver.nodeId, { text: 123 });
  assert.equal(receiver.receive(badCopy.frame), "invalid");
  const goodCopy = signedSchemaPacket("TEXT", receiver.nodeId, {
    text: "hi",
  });
  assert.equal(receiver.receive(goodCopy.frame), "delivered");
  assert.deepEqual(
    receiver.inbox.map((entry) => entry.text),
    ["hi"],
  );

  // A non-canonical timestamp does not poison the id either.
  const receiver2 = new MeshNode();
  const badTime = signedSchemaPacket(
    "TEXT",
    receiver2.nodeId,
    { text: "hi" },
    { timestamp: "2026-12-07T12:00:00-03:00" },
  );
  assert.equal(receiver2.receive(badTime.frame), "invalid");
  const goodTime = signedSchemaPacket("TEXT", receiver2.nodeId, {
    text: "hi",
  });
  assert.equal(receiver2.receive(goodTime.frame), "delivered");
  assert.equal(receiver2.inbox.length, 1);
});

// Timestamp freshness: a packet signed more than 300 s in the
// future is "invalid" (the schema gate's result) before dedup,
// neighbor noting, store, relay and inbox; a beacon signed more
// than 300 s ago is "stale-timestamp". Offsets are literal from
// Date.now() as the other implementations' checks spell them.
const isoAt = (ms) => new Date(ms).toISOString();

check("future-dated packet is invalid and leaves no trace; genuine same id delivers", () => {
  const { node: receiver, frames: out } = capturingNode();
  const future = signedSchemaPacket(
    "TEXT",
    receiver.nodeId,
    { text: "from the future" },
    { timestamp: isoAt(Date.now() + 3_600_000) },
  );
  assert.equal(future.packet.verify(), true); // signed; freshness rejects it
  assert.equal(
    receiver.receive(future.frame, schemaSender.nodeId),
    "invalid",
  );
  assert.equal(receiver.inbox.length, 0);
  assert.equal(receiver.pending.length, 0); // not stored
  assert.equal(receiver._seen.size, 0); // not remembered by dedup
  assert.equal(receiver._rate.size, 0); // not charged to the origin
  assert.equal(receiver._heardNeighbors.size, 0); // sender not noted
  assert.equal(receiver.neighbors.size, 0);
  assert.equal(out.length, 0); // not relayed
  // The genuine packet reusing the same id is delivered after it:
  // the future copy did not poison deduplication.
  const genuine = signedSchemaPacket(
    "TEXT",
    receiver.nodeId,
    { text: "genuine" },
    { timestamp: isoAt(Date.now()) },
  );
  assert.equal(genuine.packet.packet_id, future.packet.packet_id);
  assert.equal(receiver.receive(genuine.frame), "delivered");
  assert.deepEqual(
    receiver.inbox.map((entry) => entry.text),
    ["genuine"],
  );
});

check("packet freshness edge: +299 s and exactly +300 s accepted, +301 s invalid; old packet delivered", () => {
  const soon = new MeshNode();
  const at299 = signedSchemaPacket(
    "TEXT",
    soon.nodeId,
    { text: "299 s ahead" },
    { timestamp: isoAt(Date.now() + 299_000) },
  );
  assert.equal(soon.receive(at299.frame), "delivered");
  assert.equal(soon.inbox[0].text, "299 s ahead");

  const tooFar = new MeshNode();
  const at301 = signedSchemaPacket(
    "TEXT",
    tooFar.nodeId,
    { text: "301 s ahead" },
    { timestamp: isoAt(Date.now() + 301_000) },
  );
  assert.equal(tooFar.receive(at301.frame), "invalid");
  assert.equal(tooFar.inbox.length, 0);

  // Exactly +300 s is accepted (the guard is strictly greater),
  // and 1 ms past it is not: pinned on a fixed receiver clock so
  // the edge itself, not test timing, decides.
  const base = Date.now();
  const edge = new MeshNode({ now: () => base });
  const at300 = signedSchemaPacket(
    "TEXT",
    edge.nodeId,
    { text: "exactly 300 s ahead" },
    { timestamp: isoAt(base + 300_000) },
  );
  assert.equal(edge.receive(at300.frame), "delivered");
  const pastEdge = new MeshNode({ now: () => base });
  const at300001 = signedSchemaPacket(
    "TEXT",
    pastEdge.nodeId,
    { text: "300.001 s ahead" },
    { timestamp: isoAt(base + 300_001) },
  );
  assert.equal(pastEdge.receive(at300001.frame), "invalid");
  assert.equal(pastEdge.inbox.length, 0);

  // No age limit: store-and-forward delivers a packet signed
  // 7 days ago.
  const patient = new MeshNode();
  const old = signedSchemaPacket(
    "TEXT",
    patient.nodeId,
    { text: "a week in transit" },
    { timestamp: isoAt(Date.now() - 7 * 86_400_000) },
  );
  assert.equal(patient.receive(old.frame), "delivered");
  assert.equal(patient.inbox[0].text, "a week in transit");

  // Official BROADCAST is covered too, trust notwithstanding:
  // rejected before delivery/relay, not even counted as an
  // untrusted-official drop, and the genuine same-id
  // announcement after it is delivered and relayed.
  const { node: trusting, frames: trustingOut } = capturingNode({
    trustedOfficialKeys: [schemaSender.signingPubkey],
  });
  const futureOfficial = signedSchemaPacket(
    "BROADCAST",
    "*",
    { text: "future alert", official: true },
    { timestamp: isoAt(Date.now() + 301_000) },
  );
  assert.equal(futureOfficial.packet.verify(), true);
  assert.equal(trusting.receive(futureOfficial.frame), "invalid");
  assert.equal(trusting.inbox.length, 0);
  assert.equal(trusting.officialDropped, 0);
  assert.equal(trusting._seen.size, 0);
  assert.equal(trustingOut.length, 0);
  const genuineOfficial = signedSchemaPacket(
    "BROADCAST",
    "*",
    { text: "present alert", official: true },
    { timestamp: isoAt(Date.now()) },
  );
  assert.equal(
    genuineOfficial.packet.packet_id,
    futureOfficial.packet.packet_id,
  );
  assert.equal(trusting.receive(genuineOfficial.frame), "relayed");
  assert.deepEqual(
    trusting.inbox.map((entry) => entry.text),
    ["present alert"],
  );
});

check("stale beacon is stale-timestamp and changes nothing; fresh beacon after accepted", () => {
  const base = Date.now();
  let senderNowMs = base - 301_000;
  const { node: sender, frames: senderFrames } = capturingNode({
    name: "stale sender",
    now: () => senderNowMs,
  });
  const receiver = new MeshNode({ name: "receiver", now: () => base });
  sender.sendBeacon(); // signed 301 s ago
  assert.equal(receiver.receive(senderFrames[0]), "stale-timestamp");
  assert.equal(receiver.neighbors.size, 0); // no neighbor entry
  assert.equal(receiver._lastAcceptedBeacon.size, 0); // clock not advanced
  assert.equal(receiver.lastBeaconWarning, "");
  // The sender's next, fresh beacon is accepted at once: had the
  // stale one advanced the rate-limiter clock, this arrival at
  // the same receiver instant would fall inside the 500 ms gap.
  senderNowMs = base;
  sender.sendBeacon();
  assert.equal(receiver.receive(senderFrames[1]), "beacon");
  assert.deepEqual([...receiver.neighbors.keys()], [sender.nodeId]);

  // -299 s is accepted, and exactly -300 s too (the guard is
  // strictly older than the edge).
  for (const offsetMs of [-299_000, -300_000]) {
    const { node: peer, frames: peerFrames } = capturingNode({
      name: "peer",
      now: () => base + offsetMs,
    });
    const fresh = new MeshNode({ now: () => base });
    peer.sendBeacon();
    assert.equal(fresh.receive(peerFrames[0]), "beacon");
    assert.deepEqual([...fresh.neighbors.keys()], [peer.nodeId]);
  }
});

check("schema-valid but untranscodable packet relays as JSON, fragmented too", () => {
  // An encrypted envelope whose fields are strings (schema-valid)
  // but not base64 cannot transcode JSON -> CBOR. The relay must
  // not raise out of receive(): the JSON form relays where it
  // fits, and where only fragments would fit the JSON spelling
  // is what fragments -- a fragmenting profile used to store it
  // forever because the fragment path re-encoded CBOR alone,
  // the same re-encode that emitted lossy frames for an
  // extra-field packet (see the faithful-spelling checks). A
  // spelling past the fragmented bound still queues honestly,
  // checked there.
  const elsewhere = new MeshNode({ name: "elsewhere" });
  const payload = {
    encrypted: true,
    ephemeral_pubkey: "not base64!",
    nonce: "not base64!",
    ciphertext: "not base64!",
  };
  const { node: relay, frames: out } = capturingNode({ name: "relay" });
  const { packet, frame } = signedSchemaPacket(
    "TEXT",
    elsewhere.nodeId,
    payload,
  );
  assert.equal(relay.receive(frame), "relayed");
  assert.equal(out.length, 1);
  assert.equal(out[0][0], 0x7b); // "{" — the JSON form
  assert.equal(Packet.fromBytes(out[0]).packet_id, packet.packet_id);

  const { node: smallFrame, frames: smallOut } = capturingNode({
    name: "small frame",
    maxFrameBytes: 200,
  });
  assert.equal(smallFrame.receive(frame), "relayed");
  assert.ok(smallOut.length > 1);
  assert.equal(smallFrame.pending.length, 0);
  // The fragments carry the JSON spelling whole: reassembled by
  // hand here, it is the signed packet, verifiable, one hop spent.
  const chunks = smallOut
    .map((f) => decodeFragment(f))
    .sort((x, y) => x.index - y.index)
    .map((f) => f.chunk);
  const reassembled = Packet.fromBytes(Buffer.concat(chunks));
  assert.equal(reassembled.verify(), true);
  assert.ok(reassembled.signingBytes().equals(packet.signingBytes()));
  assert.equal(reassembled.ttl, packet.ttl - 1);
});

check("control frames over 200 bytes or with extra keys are rejected", () => {
  // SPEC 6.3: every control frame fits one 200-byte LoRa frame and
  // carries exactly the encoder's keys. The frames below are
  // genuinely signed (the extra key rides outside the signed
  // prefix, which is exactly why it must be rejected on shape),
  // so rejection cannot be blamed on a bad signature.
  const signer = Identity.generate("signer");
  const other = Identity.generate("other");
  const nowUs = Date.now() * 1000;
  const signedFrame = (entries, unsignedEntries, signatureKey) =>
    encodeCbor(
      new Map([
        ...entries,
        ...unsignedEntries,
        [signatureKey, signer.sign(encodeCbor(new Map(entries)))],
      ]),
    );
  const beaconEntries = (name) => [
    [1, "RMP-BEACON"],
    [2, signer.signingPubkey],
    [3, signer.encryptionPubkey],
    [4, 1],
    [5, nowUs],
    [6, name],
  ];
  const beacon = signedFrame(beaconEntries("Ana"), [], 7);
  const ack = signedFrame(
    [
      [1, "RMP-ACK"],
      [2, Buffer.from("ab".repeat(16), "hex")],
      [3, 2],
      [4, Buffer.from([0b11])],
    ],
    [
      [5, 5],
      [6, signer.signingPubkey],
    ],
    7,
  );
  const rotation = signedFrame(
    [
      [1, "RMP-ROTATE"],
      [2, signer.signingPubkey],
      [3, other.signingPubkey],
      [4, other.encryptionPubkey],
      [5, nowUs],
    ],
    [[6, 5]],
    7,
  );
  const revocationEntries = (reason) => [
    [1, "RMP-REVOKE"],
    [2, other.signingPubkey],
    [3, signer.signingPubkey],
    [4, reason],
    [5, nowUs],
  ];
  const revocation = signedFrame(revocationEntries("compromised"), [[6, 5]], 7);
  const routeEntries = (entries) => [
    [1, "RMP-ROUTE"],
    [2, signer.signingPubkey],
    [3, entries],
  ];
  const route = signedFrame(
    routeEntries([[Buffer.from(other.nodeId, "hex"), 256, 1]]),
    [],
    4,
  );
  const fragment = encodeFragment({
    packet_id: "ab".repeat(16),
    index: 0,
    total: 1,
    chunk: Buffer.from("hi"),
    destination: other.nodeId,
    ttl: 5,
  });
  // The genuine frames decode and verify.
  assert.equal(decodeBeacon(beacon).verify(), true);
  assert.equal(decodeAck(ack).verify(signer.nodeId), true);
  assert.equal(decodeRotation(rotation).verify(), true);
  assert.equal(
    decodeRevocation(revocation).verify(new Set([signer.signingPubkey])),
    true,
  );
  assert.equal(decodeRouteUpdate(route).verify(signer.nodeId), true);
  assert.equal(decodeFragment(fragment).chunk.toString(), "hi");
  // A fragment without the optional keys 7/8 still decodes.
  assert.equal(
    decodeFragment(
      encodeFragment({
        packet_id: "ab".repeat(16),
        index: 0,
        total: 1,
        chunk: Buffer.from("hi"),
      }),
    ).destination,
    null,
  );

  const withExtraKey = (frame, key, value) => {
    const map = decodeCbor(frame);
    map.set(key, value);
    return encodeCbor(map);
  };
  const cases = [
    ["beacon", beacon, decodeBeacon, 8],
    ["ack", ack, decodeAck, 8],
    ["rotation", rotation, decodeRotation, 8],
    ["revocation", revocation, decodeRevocation, 8],
    ["route update", route, decodeRouteUpdate, 5],
    ["fragment", fragment, decodeFragment, 9],
  ];
  for (const [name, frame, decode, extraKey] of cases) {
    assert.ok(frame.length <= 200, `${name} frame fits 200 bytes`);
    const extra = withExtraKey(frame, extraKey, 1);
    assert.ok(extra.length <= 200, `${name} extra-key variant stays small`);
    assert.throws(() => decode(extra), /unknown key/, name);
    const oversized = withExtraKey(frame, extraKey, Buffer.alloc(160));
    assert.ok(oversized.length > 200, `${name} oversized variant is over`);
    assert.throws(() => decode(oversized), /200-byte/, name);
    // The size gate runs before CBOR decoding: 201 bytes that are
    // not CBOR at all still fail on size, not on syntax.
    assert.throws(() => decode(Buffer.alloc(201, 0xff)), /200-byte/, name);
  }
  // Genuinely signed oversized frames with no extra key: a long
  // beacon name, a long revocation reason, and two route entries
  // whose seqnos encode wide.
  const oversizedBeacon = signedFrame(beaconEntries("A".repeat(80)), [], 7);
  assert.ok(oversizedBeacon.length > 200);
  assert.throws(() => decodeBeacon(oversizedBeacon), /200-byte/);
  const oversizedRevocation = signedFrame(
    revocationEntries("r".repeat(80)),
    [[6, 5]],
    7,
  );
  assert.ok(oversizedRevocation.length > 200);
  assert.throws(() => decodeRevocation(oversizedRevocation), /200-byte/);
  const oversizedRoute = signedFrame(
    routeEntries([
      [Buffer.from(other.nodeId, "hex"), 65_535, Number.MAX_SAFE_INTEGER],
      [Buffer.from(signer.nodeId, "hex"), 65_535, Number.MAX_SAFE_INTEGER],
    ]),
    [],
    4,
  );
  assert.ok(oversizedRoute.length > 200);
  assert.throws(() => decodeRouteUpdate(oversizedRoute), /200-byte/);
  assert.equal(isRouteUpdate(route), true);
  assert.equal(isRouteUpdate(oversizedRoute), false);

  // Node level: an extra-key or oversized beacon teaches no
  // neighbor; the normal beacon does. A packet over 200 bytes is
  // still a packet and still delivered.
  const receiver = new MeshNode({ name: "receiver" });
  assert.equal(receiver.receive(withExtraKey(beacon, 8, 1)), "invalid");
  assert.equal(receiver.receive(oversizedBeacon), "invalid");
  assert.equal(receiver.neighbors.size, 0);
  assert.equal(receiver.receive(beacon), "beacon");
  assert.deepEqual([...receiver.neighbors.keys()], [signer.nodeId]);
  const { node: sender, frames: sent } = capturingNode({ name: "sender" });
  sender.sendText(receiver.nodeId, "x".repeat(300), {
    recipientEncKey: receiver.encryptionPubkey,
  });
  assert.ok(sent[0].length > 200, "the packet really is over 200 bytes");
  assert.equal(receiver.receive(sent[0]), "delivered");
  assert.equal(receiver.inbox[0].text, "x".repeat(300));

  // The sender never emits over 200: a 32-character name of
  // four-byte characters truncates to whole characters that fit,
  // and the peer accepts the beacon.
  const { node: loud } = capturingNode({ name: "\u{1F600}".repeat(32) });
  const loudBeacon = loud.sendBeacon();
  assert.ok(loudBeacon.length <= 200);
  const heard = decodeBeacon(loudBeacon);
  assert.ok([...heard.name].length < 32);
  assert.ok([...heard.name].every((ch) => ch === "\u{1F600}"));
  assert.equal(heard.verify(), true);
  const peer = new MeshNode({ name: "peer" });
  assert.equal(peer.receive(loudBeacon), "beacon");
  assert.equal(peer.neighbors.get(loud.nodeId).name, heard.name);
  // Same for a revocation reason of multibyte characters.
  const { node: revoker } = capturingNode({ name: "revoker" });
  const loudRevocation = revoker.revokeSelf("\u{1F600}".repeat(32));
  assert.ok(loudRevocation.length <= 200);
  const decodedRevocation = decodeRevocation(loudRevocation);
  assert.ok([...decodedRevocation.reason].length < 32);
  assert.ok([...decodedRevocation.reason].every((ch) => ch === "\u{1F600}"));
  assert.equal(decodedRevocation.verify(), true);
});

// -- relay fragment repair (SPEC sections 6.5-6.6) ------------------
//
// A fragment lost downstream of a relay used to be unrecoverable:
// the relay's partial was deleted when its reassembly completed,
// the sender's signed partial ACK made it resend only the missing
// fragment, and that lone fragment never reassembled at the relay
// again. The relay now keeps a bounded repair cache of the
// verified packets it relayed, records what the destination's
// signed ACKs say is missing, and re-emits the downstream twin
// when a genuine copy of a missing fragment arrives again. All
// of this is simulation over the in-memory peer wiring above, on
// the 200-byte LoRa-sized frame cap; no radio is involved.

// An A - R - D line with no beacons and no routes, so fragments
// flood and ACKs come back along the breadcrumb. Every fragment
// A sends upstream and every fragment R hands to its transport
// is recorded, so repairs (and their absence) are counted on the
// wire. shouldDropDownstream(fragment) decides, per relay
// fragment, whether the simulated medium loses it: the frame is
// recorded as transmitted and then reaches nobody, as a frame
// lost on the air does.
function relayRepairLine(
  shouldDropDownstream = () => false,
  relayOptions = {},
) {
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const r = new MeshNode({ name: "R", maxFrameBytes: 200, ...relayOptions });
  const d = new MeshNode({ name: "D", maxFrameBytes: 200 });
  wirePeers(
    new Map([
      [a, [r]],
      [r, [a, d]],
      [d, [r]],
    ]),
  );
  const asFragment = (frame) => {
    try {
      return decodeFragment(frame);
    } catch {
      return null;
    }
  };
  const upstream = []; // fragment frames A transmitted, in order
  const relayed = []; // fragments R transmitted, decoded, in order
  const aTransmit = a.transmit;
  a.transmit = (frame, meta) => {
    if (asFragment(frame)) upstream.push(Buffer.from(frame));
    return aTransmit(frame, meta);
  };
  for (const method of ["transmit", "transmitTo"]) {
    const original = r[method];
    r[method] = (frame, ...rest) => {
      const fragment = asFragment(frame);
      if (fragment) {
        relayed.push(fragment);
        if (shouldDropDownstream(fragment)) return 1; // lost on the air
      }
      return original(frame, ...rest);
    };
  }
  return { a, r, d, upstream, relayed };
}

await checkAsync("relay repairs a fragment lost downstream", async () => {
  // Fragment 2 is lost only on R's downstream transmission, once.
  // D's signed partial ACKs tell R (and A) that 2 is missing; A
  // resends only fragment 2, and R — which already relayed the
  // verified packet — must re-emit fragment 2's downstream twin
  // instead of waiting for a reassembly that can never complete.
  let dropped = false;
  const { a, d, relayed } = relayRepairLine((fragment) => {
    if (fragment.index === 2 && !dropped) {
      dropped = true;
      return true;
    }
    return false;
  });
  const { result } = await a.sendTextReliable(d.nodeId, LONG_TEXT, {
    ackWaitMs: 0,
  });
  assert.equal(dropped, true, "the downstream loss really happened");
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 2);
  assert.equal(d.inbox.length, 1);
  assert.equal(d.inbox[0].text, LONG_TEXT);
  // Exactly one repair, of exactly the lost fragment: every other
  // fragment crossed the relay once, fragment 2 twice (the lost
  // original and the repair).
  const total = relayed[0].total;
  assert.ok(total > 2);
  for (let index = 0; index < total; index++)
    assert.equal(
      relayed.filter((fragment) => fragment.index === index).length,
      index === 2 ? 2 : 1,
      `relay transmissions of fragment ${index}`,
    );
});

await checkAsync(
  "no signed evidence, no relay repair: replayed fragments draw nothing",
  async () => {
    // Lossless multi-hop delivery: D's complete ACK clears the
    // missing-fragment evidence at R, so replaying every genuine
    // upstream fragment afterward — duplicate copies of a packet
    // R already relayed, normal in a flood — draws no downstream
    // re-emission at all. A repair cache must never amplify.
    const { a, r, d, upstream, relayed } = relayRepairLine();
    const { result } = await a.sendTextReliable(d.nodeId, LONG_TEXT, {
      ackWaitMs: 0,
    });
    assert.equal(result.delivered, true);
    assert.equal(result.attempts, 1);
    assert.equal(d.inbox.length, 1);
    const relayedBefore = relayed.length;
    assert.equal(relayedBefore, relayed[0].total);
    for (const frame of upstream) r.receive(frame, a.nodeId);
    assert.equal(relayed.length, relayedBefore);
    assert.equal(d.inbox.length, 1);
  },
);

await checkAsync(
  "forged chunk draws no relay repair and does not evict the cache",
  async () => {
    // Fragment 2 is lost downstream once and the sender gives up
    // after one attempt, leaving signed evidence at R that 2 is
    // missing. A fragment with the genuine header but different
    // chunk bytes (valid CRC, as any attacker can mint) is not a
    // copy of the relayed packet: it draws no repair, delivers
    // nothing, and must not evict the cache entry either — the
    // genuine fragment arriving afterward still repairs.
    let dropped = false;
    const { a, r, d, upstream, relayed } = relayRepairLine((fragment) => {
      if (fragment.index === 2 && !dropped) {
        dropped = true;
        return true;
      }
      return false;
    });
    const { result } = await a.sendTextReliable(d.nodeId, LONG_TEXT, {
      ackWaitMs: 0,
      maxAttempts: 1,
    });
    assert.equal(result.delivered, false);
    assert.deepEqual(result.missing, [2]);
    assert.equal(d.inbox.length, 0);
    const genuine = upstream.find(
      (frame) => decodeFragment(frame).index === 2,
    );
    const header = decodeFragment(genuine);
    const chunk = Buffer.from(header.chunk);
    chunk[0] ^= 0xff;
    const forged = encodeFragment({ ...header, chunk });
    const relayedBefore = relayed.length;
    r.receive(forged, a.nodeId);
    assert.equal(relayed.length, relayedBefore, "no repair for a forgery");
    assert.equal(d.inbox.length, 0);
    // The entry survived the forgery: the genuine resend repairs.
    r.receive(genuine, a.nodeId);
    assert.equal(relayed.length, relayedBefore + 1);
    assert.equal(relayed.at(-1).index, 2);
    assert.equal(d.inbox.length, 1);
    assert.equal(d.inbox[0].text, LONG_TEXT);
  },
);

await checkAsync(
  "relay repairs stop at four per fragment when the downstream twin keeps being lost",
  async () => {
    // Fragment 2's downstream twin is lost every time. Each
    // genuine upstream resend may draw one budget-charged repair,
    // but only four per fragment: further resends — an honest
    // sender configured for more rounds, or a replay — draw
    // nothing, so one fragment in can never become unbounded
    // fragments out.
    const { a, r, d, upstream, relayed } = relayRepairLine(
      (fragment) => fragment.index === 2,
    );
    const { result } = await a.sendTextReliable(d.nodeId, LONG_TEXT, {
      ackWaitMs: 0,
      maxAttempts: 1,
    });
    assert.equal(result.delivered, false);
    assert.deepEqual(result.missing, [2]);
    const genuine = upstream.find(
      (frame) => decodeFragment(frame).index === 2,
    );
    for (let resend = 0; resend < 7; resend++) r.receive(genuine, a.nodeId);
    // The lost original plus exactly four repairs, and no other
    // fragment was ever re-emitted.
    assert.equal(
      relayed.filter((fragment) => fragment.index === 2).length,
      5,
    );
    assert.equal(relayed.length, relayed[0].total + 4);
    assert.equal(d.inbox.length, 0);
  },
);

await checkAsync(
  "relay repair is budget-charged, a denial burns no repair, and the entry expires",
  async () => {
    // A repair is attacker-triggerable, so it is charged to the
    // control-frame budget: with the relay's budget spent
    // forwarding the destination's partial ACKs, genuine resends
    // draw nothing — and burn none of the four repairs, so the
    // first resend after the budget window slides still repairs
    // and delivers. LONG_TEXT is 7 fragments on this line, so
    // the 6 forwarded partial ACKs exactly spend a budget of 6.
    let clock = Date.now();
    let dropped = false;
    const line = relayRepairLine(
      (fragment) => {
        if (fragment.index === 2 && !dropped) {
          dropped = true;
          return true;
        }
        return false;
      },
      { now: () => clock, controlFrameBudget: 6 },
    );
    const { result } = await line.a.sendTextReliable(
      line.d.nodeId,
      LONG_TEXT,
      { ackWaitMs: 0, maxAttempts: 1 },
    );
    assert.deepEqual(result.missing, [2]);
    assert.equal(line.relayed[0].total, 7);
    const genuine = line.upstream.find(
      (frame) => decodeFragment(frame).index === 2,
    );
    const relayedBefore = line.relayed.length;
    for (let resend = 0; resend < 6; resend++)
      line.r.receive(genuine, line.a.nodeId);
    assert.equal(line.relayed.length, relayedBefore, "budget spent");
    clock += 60_001; // the budget window slides; the entry lives 120 s
    line.r.receive(genuine, line.a.nodeId);
    assert.equal(line.relayed.length, relayedBefore + 1);
    assert.equal(line.d.inbox.length, 1);
    assert.equal(line.d.inbox[0].text, LONG_TEXT);

    // The same loss, but the resend arrives after the entry's
    // 120 s: the cache has forgotten the packet, so nothing is
    // re-emitted and the honest limit holds.
    let lateClock = Date.now();
    let lateDropped = false;
    const late = relayRepairLine(
      (fragment) => {
        if (fragment.index === 2 && !lateDropped) {
          lateDropped = true;
          return true;
        }
        return false;
      },
      { now: () => lateClock },
    );
    await late.a.sendTextReliable(late.d.nodeId, LONG_TEXT, {
      ackWaitMs: 0,
      maxAttempts: 1,
    });
    const lateGenuine = late.upstream.find(
      (frame) => decodeFragment(frame).index === 2,
    );
    const lateBefore = late.relayed.length;
    lateClock += 120_001;
    late.r.receive(lateGenuine, late.a.nodeId);
    assert.equal(late.relayed.length, lateBefore);
    assert.equal(late.d.inbox.length, 0);
  },
);

// -- application callback isolation ----------------------------------
//
// onMessage is application code, not part of the protocol: it may
// throw, run slowly, or call back into the node. Delivery therefore
// records the inbox state and only QUEUES the callback; the queue
// drains synchronously when the outermost receive() on that node
// leaves, after the relay (and any ACK) is already on the wire.
// These checks observe the order on the wire, not the internals.

check("a throwing onMessage cannot kill the relay, which is emitted first", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  const events = [];
  const relayed = [];
  b.transmit = (frame) => {
    events.push("relay");
    relayed.push(Buffer.from(frame));
    c.receive(frame, b.nodeId);
    // Clearing the handler mid-cascade must not lose the delivery
    // already queued: it was captured when the message arrived.
    b.onMessage = null;
    return 1;
  };
  b.onMessage = function (entry) {
    assert.equal(this, b); // still called as the node's own callback
    // By the time application code runs, the downstream node
    // already holds the message: a slow callback cannot delay
    // the cascade either, only the outermost receive()'s return.
    events.push(`callback:${entry.text}:downstream=${c.inbox.length}`);
    throw new Error("application bug");
  };
  a.sendSos("help");
  // The exception neither escapes receive() nor changes its
  // result, and the callback has already run when it returns:
  // the drain is synchronous, not a microtask.
  assert.equal(b.receive(frames[0], a.nodeId), "relayed");
  assert.deepEqual(events, ["relay", "callback:help:downstream=1"]);
  assert.equal(relayed.length, 1);
  assert.equal(
    Packet.fromBytes(relayed[0]).ttl,
    Packet.fromBytes(frames[0]).ttl - 1,
  );
  assert.deepEqual(
    b.inbox.map((entry) => entry.text),
    ["help"],
  );
  assert.deepEqual(
    c.inbox.map((entry) => entry.text),
    ["help"],
  );
  // Exactly once: a duplicate copy neither relays nor calls back.
  assert.equal(b.receive(frames[0], a.nodeId), "duplicate");
  assert.deepEqual(events, ["relay", "callback:help:downstream=1"]);
});

check("callbacks queued in one cascade drain FIFO at the outermost exit, each isolated", () => {
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const events = [];
  let injected = false;
  b.transmit = (frame) => {
    events.push(`relay:${Packet.fromBytes(frame).payload.text}`);
    if (!injected) {
      injected = true;
      // A second packet arrives at this same node while the first
      // is still being relayed (a synchronous transport does
      // exactly this when a neighbor answers at once). Its
      // delivery joins the same queue; the nested receive() must
      // not drain it on the way out.
      events.push(`nested:${b.receive(frames[1], a.nodeId)}`);
    }
    return 1;
  };
  b.onMessage = (entry) => {
    events.push(`callback:${entry.text}`);
    if (entry.text === "first") throw new Error("application bug");
  };
  a.sendSos("first");
  a.sendSos("second");
  assert.equal(b.receive(frames[0], a.nodeId), "relayed");
  // Both relays precede both callbacks, the callbacks keep
  // delivery order, and the first one's exception does not eat
  // the second.
  assert.deepEqual(events, [
    "relay:first",
    "relay:second",
    "nested:relayed",
    "callback:first",
    "callback:second",
  ]);
  assert.equal(b.receive(frames[0], a.nodeId), "duplicate");
  assert.equal(b.receive(frames[1], a.nodeId), "duplicate");
  assert.equal(events.length, 5); // still exactly once each
});

check("a callback may send and receive; the drain never recurses or loses a message", () => {
  // A chain: every callback feeds the next packet into the same
  // node. Each delivery joins the queue being drained, so every
  // callback finishes before the next one starts — a recursive
  // drain would interleave the markers below inside out and grow
  // the stack by one drain per message.
  const { node: a, frames } = capturingNode({ name: "A" });
  const b = new MeshNode({ name: "B", rateLimitPackets: 1_000 });
  const total = 64;
  for (let i = 0; i < total; i++) a.sendText(b.nodeId, `msg ${i}`);
  const events = [];
  let nextToFeed = 1;
  b.onMessage = (entry) => {
    const i = Number(entry.text.slice("msg ".length));
    events.push(`start:${i}`);
    if (nextToFeed < frames.length) b.receive(frames[nextToFeed++], a.nodeId);
    events.push(`end:${i}`);
    // Even a callback that throws after queueing the next delivery
    // loses neither that delivery nor the rest of the chain.
    if (i === 10) throw new Error("application bug");
  };
  assert.equal(b.receive(frames[0], a.nodeId), "delivered");
  assert.deepEqual(
    events,
    Array.from({ length: total }, (_, i) => [`start:${i}`, `end:${i}`]).flat(),
  );
  assert.equal(b.inbox.length, total);

  // The same freedom over a live link: the callback answers the
  // SOS with a send of its own and a peer's follow-up arrives
  // while it is still running. The reply crosses the mesh, the
  // follow-up is called back after the running callback returns,
  // and nothing is delivered twice.
  const x = new MeshNode({ name: "X" });
  const y = new MeshNode({ name: "Y" });
  const z = new MeshNode({ name: "Z" });
  linkNodes(x, y);
  linkNodes(y, z);
  const seen = [];
  y.onMessage = (entry) => {
    seen.push(`callback:${entry.text}`);
    if (entry.text === "help") {
      y.sendText(z.nodeId, "on my way");
      x.sendText(y.nodeId, "follow-up");
      seen.push("callback:help done");
    }
  };
  x.sendSos("help");
  assert.deepEqual(seen, [
    "callback:help",
    "callback:help done",
    "callback:follow-up",
  ]);
  assert.deepEqual(
    z.inbox.map((entry) => entry.text),
    ["help", "on my way"],
  );
  assert.deepEqual(
    y.inbox.map((entry) => entry.text),
    ["help", "follow-up"],
  );
});

check("a throwing onMessage cannot kill the complete fragment ACK", () => {
  const { node: a, frames } = capturingNode({ name: "A", maxFrameBytes: 200 });
  const { node: b, frames: bOut } = capturingNode({ name: "B" });
  let ackAtCallback = null;
  let callbacks = 0;
  b.onMessage = () => {
    callbacks += 1;
    ackAtCallback = decodeAck(bOut.at(-1));
    throw new Error("application bug");
  };
  a.sendText(b.nodeId, LONG_TEXT);
  assert.ok(frames.length > 2);
  for (const frame of frames.slice(0, -1)) b.receive(frame, a.nodeId);
  assert.equal(callbacks, 0); // nothing delivered yet
  assert.equal(b.receive(frames.at(-1), a.nodeId), "delivered");
  assert.equal(callbacks, 1);
  // The complete ACK was already emitted when application code
  // ran, so its exception cannot make the sender resend a
  // message this node holds.
  assert.equal(ackAtCallback.received.length, ackAtCallback.total);
  assert.deepEqual(
    b.inbox.map((entry) => entry.text),
    [LONG_TEXT],
  );
});

check("replayed retraction cannot keep a destination dead", () => {
  // A retraction is one-shot state, never a refresh (SPEC 4.7).
  // Route frames carry no timestamp or nonce, so anyone in range can
  // capture an honest neighbor's one-shot retraction and replay the
  // exact bytes while the signer remains a neighbor. That used to
  // renew the tombstone's 90 s expiry (and its eviction place) every
  // time, even with no route left to remove, so one captured frame a
  // minute suppressed a live destination's route forever. Times are
  // literals against the 90 s expiry; the oracle is the observable
  // outcome and lookup. Simulation only; no radio.
  let nowMs = Date.now();
  const now = () => nowMs;
  const { node: victim } = capturingNode({ name: "V", now });
  const { node: relay, frames: relayOut } = capturingNode({ name: "R", now });
  const destination = new MeshNode({ name: "D" }).nodeId;
  const frame = (metric) =>
    encodeRouteUpdate(
      signRouteUpdate(
        [{ destination, metric, seqno: 1 }],
        relay.signingPubkey,
        (bytes) => cryptoSign(null, bytes, relay._signingPrivateKey),
      ),
    );
  const finite = frame(256);
  const retraction = frame(65_535);
  // The signer stays an honest current neighbor throughout: that is
  // what makes the captured frame replayable at all.
  const beacon = () => {
    relayOut.length = 0;
    relay.sendBeacon();
    victim.receive(relayOut.shift());
  };
  beacon();
  assert.equal(victim.receive(finite), "route-update");
  assert.equal(victim.routes.lookup(destination).nextHop, relay.nodeId);
  assert.equal(victim.routes.lookup(destination).metric, 512);
  assert.equal(victim.receive(retraction), "route-update");
  assert.equal(victim.routes.lookup(destination), null);
  nowMs += 60_000;
  beacon();
  victim.receive(retraction); // the captured bytes, replayed
  // (a) Inside the original 90 s the tombstone still does its job.
  nowMs += 20_000; // 80 s after the retraction
  beacon();
  victim.receive(finite);
  assert.equal(victim.routes.lookup(destination), null);
  // Past the original expiry the replay bought nothing: the live
  // destination is re-learned. (A replay after this point would
  // remove the live route again, like any retraction from its next
  // hop -- no tombstone is ever held open by replaying into an
  // empty table.)
  nowMs += 15_000; // 95 s after the retraction
  beacon();
  victim.receive(finite);
  assert.equal(victim.routes.lookup(destination).metric, 512);

  // (b) Never seen: the tombstone is still created, but born
  // non-renewable.
  let t = 1_000_000;
  let table = new RouteTable("self", { now: () => t });
  assert.equal(table.update("dest", "next", 1, 65_535), "ignored");
  t += 60_000;
  assert.equal(table.update("dest", "next", 1, 65_535), "ignored");
  t += 20_000; // 80 s: still blocked
  assert.equal(table.update("dest", "next", 1, 0), "rejected");
  t += 15_000; // 95 s: learnable
  assert.equal(table.update("dest", "next", 1, 0), "accepted");
  assert.ok(table.lookup("dest"));

  // (c) A strictly higher sequence number replaces the tombstone and
  // blocks for its own window; a replay of it renews nothing.
  t = 1_000_000;
  table = new RouteTable("self", { now: () => t });
  assert.equal(table.update("dest", "next", 1, 65_535), "ignored");
  t += 60_000;
  assert.equal(table.update("dest", "next", 2, 65_535), "ignored");
  t += 35_000; // 95 s after the first, 35 s into the second
  assert.equal(table.update("dest", "next", 2, 0), "rejected");
  assert.equal(table.update("dest", "next", 2, 65_535), "ignored"); // replay
  t += 60_000; // 155 s: past the second window (60 + 90)
  assert.equal(table.update("dest", "next", 2, 0), "accepted");
  assert.ok(table.lookup("dest"));

  // (d) A distance-dropped generation: a same-sequence retraction
  // still locks it, but keeps the original expiry.
  t = 1_000_000;
  table = new RouteTable("self", { now: () => t });
  assert.equal(table.update("dest", "next-a", 5, 63_000, { linkCost: 256 }), "accepted");
  assert.equal(table.update("dest", "next-a", 5, 63_000, { linkCost: 4_096 }), "unreachable");
  assert.equal(table.lookup("dest"), null);
  t += 60_000;
  assert.equal(table.update("dest", "next-a", 5, 65_535), "ignored");
  t += 10_000; // 70 s: locked, so even a clean path is refused
  assert.equal(table.update("dest", "next-b", 5, 1_000, { linkCost: 256 }), "rejected");
  t += 25_000; // 95 s after the drop: the lock expired with it
  assert.equal(table.update("dest", "next-b", 5, 1_000, { linkCost: 256 }), "accepted");
  assert.equal(table.lookup("dest").metric, 1_256);

  // (e) No eviction-place touch: a replayed tombstone is still the
  // oldest entry, so past the cap it is the one evicted.
  t = 1_000_000;
  table = new RouteTable("self", { now: () => t, maxSeenDestinations: 3 });
  for (const dest of ["r0", "r1", "r2"])
    assert.equal(table.update(dest, "next", 1, 65_535), "ignored");
  t += 60_000;
  assert.equal(table.update("r0", "next", 1, 65_535), "ignored"); // replay
  assert.equal(table.update("r3", "next", 1, 65_535), "ignored");
  assert.equal(table.update("r1", "next", 1, 0), "rejected");
  assert.equal(table.update("r0", "next", 1, 0), "accepted");
  assert.ok(table.lookup("r0"));
});


// -- retired alias / ACK after key rotation (SPEC sections 4.6, 6.6) --
// A packet built for a retired address is confirmed on completion
// or reset only, signed with the current key, never with partial
// ACKs; a sender who knows the recorded rotation chain accepts
// any key in it, and a sender who never learned the rotation gets
// delivery without confirmation. Oracles are the frames actually
// emitted at the transport and the reliable-send results, in
// simulation over in-memory links, no radio. Packets are built
// before the sender learns a rotation (normal construction
// resolves to the current address), plaintext, and every ACK and
// rotation below is a real signed frame.

function aliasPacket(sender, oldId) {
  return sender._createPacket("TEXT", oldId, {
    encrypted: false,
    text: LONG_TEXT,
  });
}

function aliasFragments(packet, ttl = packet.ttl) {
  return fragmentBytes(packet.toCbor(), packet.packet_id, {
    maxBytes: 200,
    destination: packet.destination,
    ttl,
  });
}

const ackKinds = (frames) =>
  frames.map((frame) => {
    const ack = decodeAck(frame);
    return ack.received.length === 0
      ? "reset"
      : ack.received.length === ack.total
        ? "complete"
        : "partial";
  });

// Wire sender and destination directly, counting every ACK frame
// the destination actually emits.
function wireAliasPair(a, b, bAcks) {
  a.transmit = (frame) => {
    b.receive(frame, a.nodeId);
    return 1;
  };
  b.transmit = (frame) => {
    if (isAckFrame(frame)) bAcks.push(Buffer.from(frame));
    a.receive(frame, b.nodeId);
    return 1;
  };
}

await checkAsync("alias completion confirmed when chain known, no partials", async () => {
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
  const oldId = b.nodeId;
  const packet = aliasPacket(a, oldId); // built while partitioned
  const rotation = b.rotateIdentity();
  assert.equal(a.receive(rotation), "rotation"); // learned in flight
  assert.equal(packet.destination, oldId); // the packet never moved
  assert.equal(a.resolve(oldId), b.nodeId);
  const bAcks = [];
  wireAliasPair(a, b, bAcks);
  const result = await a.sendReliable(packet, { ackWaitMs: 0 });
  assert.ok(result.fragmentsSent > 2);
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 1);
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, LONG_TEXT);
  // Exactly one ACK left B, the complete one, signed with the
  // current key. This is red on the old alias-aware node twice
  // over: it emitted a partial ACK per fragment for the alias
  // (the airtime-worst behavior of the four implementations),
  // and the origin's exact-signer check rejected them all.
  assert.deepEqual(ackKinds(bAcks), ["complete"]);
  assert.equal(decodeAck(bAcks[0]).verify(b.nodeId), true);
});

await checkAsync("unknown rotation delivered, honestly unconfirmed", async () => {
  const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
  const packet = aliasPacket(a, b.nodeId);
  b.rotateIdentity(); // A never hears the announcement
  const bAcks = [];
  wireAliasPair(a, b, bAcks);
  const result = await a.sendReliable(packet, { ackWaitMs: 0 });
  // The honest limit, by decision (no re-announcement mechanism):
  // delivered through the alias, never confirmed, stored for a
  // later retry after the full attempt budget.
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, LONG_TEXT);
  assert.equal(result.delivered, false);
  assert.equal(result.attempts, 3);
  assert.equal(result.stored, true);
  assert.equal(a.pending.length, 1);
  // The airtime bound is pinned, not just the result: B answered
  // completions and duplicates, and not one partial ACK — a
  // sender who missed the rotation would reject and forward each
  // partial from the unknown signer.
  assert.ok(bAcks.length > 0);
  assert.ok(ackKinds(bAcks).every((kind) => kind === "complete"));
});

await checkAsync("alias ACK forgery and broken chain refused", async () => {
  // Forgery: an attacker with neither the old nor the new key,
  // knowing the cleartext id, total and both public ids.
  {
    const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
    const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
    const attacker = new MeshNode({ name: "attacker" });
    const oldId = b.nodeId;
    const oldPubkey = b.signingPubkey;
    const packet = aliasPacket(a, oldId);
    const total = aliasFragments(packet).length;
    const rotation = b.rotateIdentity();
    // A stranger cannot extend the chain: a rotation naming the
    // victim's old key but signed with the attacker's own key is
    // refused, and does not block the genuine announcement.
    const thief = Identity.generate("attacker");
    const fields = {
      old_pubkey: oldPubkey,
      new_pubkey: thief.signingPubkey,
      new_enc_pubkey: thief.encryptionPubkey,
      timestamp_us: Date.now() * 1000,
      ttl: 5,
    };
    const stranger = encodeRotation({
      ...fields,
      signature: thief.sign(
        encodeCbor(
          new Map([
            [1, "RMP-ROTATE"],
            [2, fields.old_pubkey],
            [3, fields.new_pubkey],
            [4, fields.new_enc_pubkey],
            [5, fields.timestamp_us],
          ]),
        ),
      ),
    });
    assert.equal(a.receive(stranger), "invalid");
    assert.equal(a.resolve(oldId), oldId);
    assert.equal(a.receive(rotation), "rotation");
    const sent = [];
    a.transmit = (frame) => {
      sent.push(Buffer.from(frame));
      return 1;
    };
    const promise = a.sendReliable(packet, { ackWaitMs: 50, maxAttempts: 2 });
    const fragments = sent.filter((frame) => !isAckFrame(frame));
    assert.equal(fragments.length, total);
    const tracker = a._ackTracker.get(packet.packet_id);
    // A complete ACK signed with the attacker's own key, and a
    // copy carrying the destination's new public key with a
    // garbage signature: neither confirms anything.
    const forgedOut = [];
    attacker.transmit = (frame) => forgedOut.push(Buffer.from(frame));
    attacker._sendAck(packet.packet_id, total, [...Array(total).keys()]);
    a.receive(forgedOut[0]);
    assert.equal(tracker.complete, false);
    assert.equal(
      a.receive(
        encodeAck({
          packet_id: packet.packet_id,
          total,
          received: [...Array(total).keys()],
          ttl: 5,
          signer_pubkey: b.signingPubkey,
          signature: Buffer.alloc(64, 9),
        }),
      ),
      "dropped",
    );
    assert.equal(tracker.complete, false);
    assert.equal(tracker.received.size, 0);
    // No dedup state from either forgery blocks the genuine ACK.
    b.transmit = (frame) => {
      a.receive(frame, b.nodeId);
      return 1;
    };
    for (const frame of fragments) b.receive(frame, a.nodeId);
    const result = await promise;
    assert.equal(result.delivered, true);
    assert.equal(result.attempts, 1);
    assert.equal(b.inbox.length, 1);
  }

  // The whole chain, not only its end: an ACK signed by an
  // intermediate key, before a second rotation the sender
  // already learned, is still the destination answering — and a
  // signer beyond a broken chain is refused.
  const d = new MeshNode({ name: "D", maxFrameBytes: 200 });
  const oldId = d.nodeId;
  const known = new MeshNode({ name: "known", maxFrameBytes: 200 });
  const broken = new MeshNode({ name: "broken", maxFrameBytes: 200 });
  const packet = aliasPacket(known, oldId);
  const otherPacket = aliasPacket(broken, oldId);
  const first = d.rotateIdentity();
  const intermediateId = d.nodeId;
  // The genuine intermediate ACK, signed while that key was
  // current, captured before the second rotation.
  const dOut = [];
  d.transmit = (frame) => {
    dOut.push(Buffer.from(frame));
    return 1;
  };
  const total = aliasFragments(packet).length;
  d._sendAck(packet.packet_id, total, [...Array(total).keys()]);
  const intermediateAck = dOut.at(-1);
  assert.equal(decodeAck(intermediateAck).verify(intermediateId), true);
  const second = d.rotateIdentity();
  const otherTotal = aliasFragments(otherPacket).length;
  d._sendAck(otherPacket.packet_id, otherTotal, [
    ...Array(otherTotal).keys(),
  ]);
  const currentAck = dOut.at(-1); // signed by the current key
  assert.equal(known.receive(first), "rotation");
  assert.equal(known.receive(second), "rotation");
  assert.equal(known.resolve(oldId), d.nodeId);
  known.transmit = () => 1;
  const knownPromise = known.sendReliable(packet, {
    ackWaitMs: 50,
    maxAttempts: 2,
  });
  assert.equal(known.receive(intermediateAck), "ack");
  const knownResult = await knownPromise;
  assert.equal(knownResult.delivered, true);
  assert.equal(knownResult.attempts, 1);
  // The other sender knows only the first link, so the current
  // key is beyond its chain: the same kind of genuine frame
  // confirms nothing there.
  assert.equal(broken.receive(first), "rotation");
  assert.equal(broken.resolve(oldId), intermediateId);
  broken.transmit = () => 1;
  const brokenPromise = broken.sendReliable(otherPacket, {
    ackWaitMs: 30,
    maxAttempts: 2,
  });
  broken.receive(currentAck);
  assert.equal(broken._ackTracker.get(otherPacket.packet_id).complete, false);
  const brokenResult = await brokenPromise;
  assert.equal(brokenResult.delivered, false);
  assert.equal(brokenResult.attempts, 2);
  assert.equal(brokenResult.stored, true);
});

check("alias poisoned and TTL-mismatch resets; duplicate re-draws the complete ACK", () => {
  const { node: a, frames } = capturingNode({ name: "A", maxFrameBytes: 200 });
  const { node: b, frames: bOut } = capturingNode({ name: "B", maxFrameBytes: 200 });
  a.sendText(b.nodeId, LONG_TEXT); // addressed to what becomes the alias
  b.rotateIdentity();
  bOut.length = 0; // the rotation announcement is not an ACK
  const genuine = decodeFragment(frames[0]);
  const poisoned = encodeFragment({
    ...genuine,
    chunk: Buffer.alloc(genuine.chunk.length, 0x5a),
  });
  b.receive(poisoned); // forged chunk wins the slot (CRC is not a MAC)
  for (const frame of frames) b.receive(frame);
  assert.equal(b.inbox.length, 0);
  // Exactly one signed reset, no partials on the way, no complete.
  assert.deepEqual(ackKinds(bOut), ["reset"]);
  assert.equal(decodeAck(bOut[0]).verify(b.nodeId), true);
  for (const frame of frames) b.receive(frame);
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, LONG_TEXT);
  assert.deepEqual(ackKinds(bOut), ["reset", "complete"]);
  // A duplicate fragment after completion re-draws the complete
  // ACK from the chunk hashes, alias included, with no second
  // delivery.
  assert.equal(b.receive(frames[1]), "fragment");
  assert.deepEqual(ackKinds(bOut), ["reset", "complete", "complete"]);
  assert.equal(b.inbox.length, 1);

  // The TTL-version-mismatch reset was the one alias answer this
  // node used to withhold: fragments whose header TTL names a
  // different version than the packet inside draw the same
  // empty-bitmap reset for an alias as for the current address.
  const sender = new MeshNode({ name: "S", maxFrameBytes: 200 });
  const { node: dest, frames: destOut } = capturingNode({
    name: "D",
    maxFrameBytes: 200,
  });
  const packet = aliasPacket(sender, dest.nodeId);
  dest.rotateIdentity();
  destOut.length = 0;
  for (const frame of aliasFragments(packet, packet.ttl - 1))
    dest.receive(frame);
  assert.equal(dest.inbox.length, 0);
  assert.deepEqual(ackKinds(destOut), ["reset"]);
  assert.equal(decodeAck(destOut[0]).verify(dest.nodeId), true);
});

await checkAsync("alias ACK routes multi-hop to the origin; poisoned alias repairs through the relay", async () => {
  // A - R - B, no beacons and no routes. R learned the rotation,
  // so the breadcrumb stored under the retired address still
  // carries the current key's ACK back: one unicast per hop,
  // nothing flooded.
  {
    const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
    const r = new MeshNode({ name: "R", maxFrameBytes: 200 });
    const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
    const oldId = b.nodeId;
    const packet = aliasPacket(a, oldId);
    const rotation = b.rotateIdentity();
    assert.equal(a.receive(rotation), "rotation");
    assert.equal(r.receive(rotation), "rotation");
    const counts = wirePeers(
      new Map([
        [a, [r]],
        [r, [a, b]],
        [b, [r]],
      ]),
    );
    const result = await a.sendReliable(packet, { ackWaitMs: 0 });
    assert.equal(result.delivered, true);
    assert.equal(result.attempts, 1);
    assert.equal(b.inbox.length, 1);
    assert.equal(b.inbox[0].text, LONG_TEXT);
    assert.equal(r._ackBreadcrumbs.get(`${packet.packet_id}:${oldId}`), a.nodeId);
    const unicast = [...counts.values()].reduce((n, c) => n + c.unicastAck, 0);
    const broadcast = [...counts.values()].reduce(
      (n, c) => n + c.broadcastAck,
      0,
    );
    assert.equal(unicast, 2); // B -> R -> A, the one complete ACK
    assert.equal(broadcast, 0);
  }

  // The same line, poisoned downstream: a forged chunk of the
  // relayed version is already at B, so B's first reassembly
  // fails and resets under its current key. The relay must hear
  // that reset as repair evidence for the packet it cached under
  // the retired address — refused, the sender's whole
  // retransmission would be consumed by the repair cache as
  // known duplicates and the packet could never complete.
  {
    const a = new MeshNode({ name: "A", maxFrameBytes: 200 });
    const r = new MeshNode({ name: "R", maxFrameBytes: 200 });
    const b = new MeshNode({ name: "B", maxFrameBytes: 200 });
    const oldId = b.nodeId;
    const packet = aliasPacket(a, oldId);
    const rotation = b.rotateIdentity();
    assert.equal(a.receive(rotation), "rotation");
    assert.equal(r.receive(rotation), "rotation");
    wirePeers(
      new Map([
        [a, [r]],
        [r, [a, b]],
        [b, [r]],
      ]),
    );
    const downstream = fragmentBytes(
      withTtl(packet.toCbor(), packet.ttl - 1),
      packet.packet_id,
      { maxBytes: 200, destination: oldId, ttl: packet.ttl - 1 },
    );
    const first = decodeFragment(downstream[0]);
    b.receive(
      encodeFragment({ ...first, chunk: Buffer.alloc(first.chunk.length, 0x5a) }),
      r.nodeId,
    );
    const result = await a.sendReliable(packet, { ackWaitMs: 0 });
    assert.equal(result.delivered, true);
    assert.equal(result.attempts, 2); // reset, then the repaired round
    assert.equal(b.inbox.length, 1);
    assert.equal(b.inbox[0].text, LONG_TEXT);
  }

  // The breadcrumb chain scan stays bounded to the newest
  // MAX_ACK_BREADCRUMBS entries however large a cap was
  // configured: an alias return path older than the scan floods
  // (null here), a recent one is found, and matches naming
  // different neighbors flood rather than guess.
  {
    const relay = new MeshNode({ maxAckBreadcrumbs: MAX_ACK_BREADCRUMBS + 44 });
    const dest = new MeshNode({ name: "D" });
    const oldId = dest.nodeId;
    assert.equal(relay.receive(dest.rotateIdentity()), "rotation");
    const packetId = "cd".repeat(16);
    const neighbor = "aa".repeat(32);
    relay._rememberBreadcrumb(packetId, oldId, neighbor);
    for (let i = 0; i < MAX_ACK_BREADCRUMBS; i++)
      relay._rememberBreadcrumb(
        i.toString(16).padStart(32, "0"),
        "bb".repeat(32),
        neighbor,
      );
    assert.equal(relay._breadcrumbNextHop(packetId, dest.nodeId), null);
    const recent = "ce".repeat(16);
    relay._rememberBreadcrumb(recent, oldId, neighbor);
    assert.equal(relay._breadcrumbNextHop(recent, dest.nodeId), neighbor);
    relay._rememberBreadcrumb(recent, dest.nodeId, "ee".repeat(32));
    // The exact entry wins first, as before the chain scan existed.
    assert.equal(relay._breadcrumbNextHop(recent, dest.nodeId), "ee".repeat(32));
    // Two chain addresses of one id naming different neighbors are
    // two packets, not one return path: flood, never guess.
    const intermediateId = dest.nodeId;
    assert.equal(relay.receive(dest.rotateIdentity()), "rotation");
    const ambiguous = "cf".repeat(16);
    relay._rememberBreadcrumb(ambiguous, oldId, neighbor);
    relay._rememberBreadcrumb(ambiguous, intermediateId, "ee".repeat(32));
    assert.equal(relay._breadcrumbNextHop(ambiguous, dest.nodeId), null);
  }
});

check("pending order is by stored_at, not file order", () => {
  // Oldest first means by stored_at, not by however the file
  // lists entries: this store saves sorted keys, so a reloaded
  // queue used to iterate by random packet id, and a hand-edited
  // file can be in any order. This file lists the newest first
  // and the oldest last; a same-timestamp pair keeps the order
  // it arrived in (the tie rule eviction uses), in all four
  // implementations.
  withTempDir((dir) => {
    const nowMs = 1_700_000_000_000;
    const nowSeconds = nowMs / 1000;
    const { b, packets } = storeTestPackets(["old", "t1", "t2", "new"]);
    const [oldest, tieFirst, tieSecond, newest] = packets;
    const path = join(dir, "store.json");
    writeFileSync(
      path,
      JSON.stringify(
        Object.fromEntries(
          [
            [newest, nowSeconds - 10],
            [tieFirst, nowSeconds - 20],
            [tieSecond, nowSeconds - 20],
            [oldest, nowSeconds - 30],
          ].map(([packet, storedAt]) => [
            `${packet.origin}:${packet.packet_id}`,
            {
              destination: b.nodeId,
              packet: packet.toDict(),
              stored_at: storedAt,
              attempts: 0,
            },
          ]),
        ),
      ),
      "utf8",
    );
    const store = new PacketStore({ path, now: () => nowMs });
    const expected = [oldest, tieFirst, tieSecond, newest].map(
      (packet) => packet.packet_id,
    );
    assert.deepEqual(
      store.allPending().map((pending) => pending.packet_id),
      expected,
    );
    assert.deepEqual(
      store.pendingFor(b.nodeId).map((pending) => pending.packet_id),
      expected,
    );
  });
});

// -- int32 beacon counter / route seqno cap (SPEC sections 4.4, 4.7) --
//
// Both wire counters live in 1..2147483647 (positive int32) in every
// implementation. The literals below are the oracle, never the code's
// own cap constant read back. Over-cap frames are genuinely signed raw
// CBOR, built by hand because the encoders themselves now refuse to
// create them, so rejection cannot be blamed on a bad signature.
// Simulation only; no radio.

function rawSignedBeacon(signer, counter, timestampMs) {
  const entries = [
    [1, "RMP-BEACON"],
    [2, signer.signingPubkey],
    [3, signer.encryptionPubkey],
    [4, counter],
    [5, timestampMs * 1000],
    [6, signer.name],
  ];
  return encodeCbor(
    new Map([
      ...entries,
      [
        7,
        cryptoSign(
          null,
          encodeCbor(new Map(entries)),
          signer._signingPrivateKey,
        ),
      ],
    ]),
  );
}

function rawSignedRouteFrame(signer, entries) {
  const sorted = [...entries].sort((x, y) =>
    x.destination < y.destination ? -1 : x.destination > y.destination ? 1 : 0,
  );
  const fields = [
    [1, "RMP-ROUTE"],
    [2, signer.signingPubkey],
    [
      3,
      sorted.map((e) => [Buffer.from(e.destination, "hex"), e.metric, e.seqno]),
    ],
  ];
  return encodeCbor(
    new Map([
      ...fields,
      [
        4,
        cryptoSign(
          null,
          encodeCbor(new Map(fields)),
          signer._signingPrivateKey,
        ),
      ],
    ]),
  );
}

check("route seqno past int32 cap rejected whole frame", () => {
  // A route seqno is authenticated to the advertising neighbor, not
  // to the origin, so a neighbor could advertise a third party past
  // the cap; an honest node that stored it would re-advertise it in
  // 2-entry chunks that stricter peers drop whole, starving the
  // innocent co-chunked destination. The cap makes every
  // implementation refuse the same frame, whole, at decode.
  const nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { node: a, frames: aOut } = capturingNode({ name: "A", now });
  const { node: b, frames: bOut } = capturingNode({ name: "B", now });
  const c = new MeshNode({ name: "C", now });
  beaconTo(b, bOut, a); // B is a real current neighbor first
  const ghost = "d1".repeat(32);
  const poisoned = rawSignedRouteFrame(b, [
    { destination: ghost, metric: 256, seqno: 2147483648 },
    { destination: c.nodeId, metric: 0, seqno: 1 },
  ]);
  assert.ok(poisoned.length <= 200, "the poisoned frame fits one frame");
  assert.equal(a.receive(poisoned), "route-update");
  // Whole-frame rejection, pinned honestly: neither the ghost nor
  // the innocent destination in the same frame is installed, and
  // nothing is triggered onward.
  assert.equal(a.routes.lookup(ghost), null);
  assert.equal(a.routes.lookup(c.nodeId), null);
  assert.equal(aOut.length, 0);
  assert.throws(() => decodeRouteUpdate(poisoned), /seqno out of range/);
  // B's next clean frame installs the innocent destination: the
  // refused frame remembered nothing.
  assert.equal(a.receive(signedRouteFrame(b, c.nodeId, 0, 1)), "route-update");
  assert.equal(a.routes.lookup(c.nodeId).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(c.nodeId).seqno, 1);
  // Boundary twin: the cap itself is a legitimate generation,
  // accepted and stored exactly.
  const atCap = rawSignedRouteFrame(b, [
    { destination: ghost, metric: 256, seqno: 2147483647 },
  ]);
  assert.equal(a.receive(atCap), "route-update");
  assert.equal(a.routes.lookup(ghost).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(ghost).seqno, 2147483647);
  assert.equal(a.routes.lookup(ghost).metric, 512);
});

check("beacon counter past int32 cap rejected, cap accepted", () => {
  const nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { node: a } = capturingNode({ name: "A", now });
  const b = new MeshNode({ name: "B", now });
  // Genuinely signed, fresh, and one past the cap: not a neighbor,
  // and the refusal advances no rate-limiter clock, so the boundary
  // twin at the same instant is judged on its own merits.
  const pastCap = rawSignedBeacon(b, 2147483648, nowMs);
  assert.equal(a.receive(pastCap), "invalid");
  assert.equal(a.neighbors.size, 0);
  assert.throws(() => decodeBeacon(pastCap), /beacon counter out of range/);
  const atCap = rawSignedBeacon(b, 2147483647, nowMs);
  assert.equal(a.receive(atCap), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 2147483647);
  assert.deepEqual(a.neighbors.get(b.nodeId).reception, [true]);
});

check("own beacon counter resets at cap, peer accepts restart", () => {
  // A counter that would pass the cap resets to 1 instead of wrapping
  // or throwing: receivers already accept a lower counter with a
  // newer signed timestamp as a restart, so the node stays visible
  // and keeps advertising routes.
  let nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const { node: a } = capturingNode({ name: "A", now });
  const { node: b, frames: bOut } = capturingNode({ name: "B", now });
  b._beaconCounter = 2147483646;
  const atCap = b.sendBeacon();
  assert.equal(decodeBeacon(atCap).counter, 2147483647);
  assert.equal(a.receive(atCap), "beacon");
  assert.equal(a.neighbors.get(b.nodeId).counter, 2147483647);
  nowMs += 30_000; // the next round: newer signed timestamp
  const reset = b.sendBeacon();
  assert.equal(decodeBeacon(reset).counter, 1);
  assert.equal(a.receive(reset), "beacon"); // accepted as a restart
  assert.equal(a.neighbors.get(b.nodeId).counter, 1);
  assert.deepEqual(a.neighbors.get(b.nodeId).reception, [true]);
  // Routes still go out after the reset, and the peer installs them.
  bOut.length = 0;
  assert.ok(b.advertiseRoutes() >= 1);
  for (const frame of bOut) a.receive(frame);
  assert.equal(a.routes.lookup(b.nodeId).nextHop, b.nodeId);
  assert.equal(a.routes.lookup(b.nodeId).seqno, 1);
});

check("int32 counter cap: creation and table refuse past cap, seqno bump saturates", () => {
  const nowMs = 1_700_000_000_000;
  const now = () => nowMs;
  const b = new MeshNode({ name: "B", now });
  // The table refuses a past-cap seqno even when a caller bypasses
  // the wire decoder, and remembers nothing: a clean generation for
  // the same destination still wins, finite or after a past-cap
  // retraction. The cap itself is accepted.
  const table = new RouteTable("self", { now });
  assert.equal(table.update("d1", "n", 2147483648, 0), "rejected");
  assert.equal(table.lookup("d1"), null);
  assert.equal(table.update("d1", "n", 1, 0), "accepted");
  assert.equal(table.update("d2", "n", 2147483648, 65_535), "rejected");
  assert.equal(table.update("d2", "n", 1, 0), "accepted");
  assert.equal(table.update("d3", "n", 2147483647, 0), "accepted");
  assert.equal(table.lookup("d3").seqno, 2147483647);
  // Creation refuses too: no encoder or signer emits a counter or
  // seqno outside 1..2147483647, while the cap encodes and decodes
  // exactly.
  const beacon = (counter) => ({
    signing_pubkey: b.signingPubkey,
    encryption_pubkey: b.encryptionPubkey,
    counter,
    timestamp_us: nowMs * 1000,
    name: "B",
    signature: Buffer.alloc(64),
  });
  assert.throws(() => encodeBeacon(beacon(2147483648)), /out of range/);
  assert.throws(() => encodeBeacon(beacon(0)), /out of range/);
  assert.equal(decodeBeacon(encodeBeacon(beacon(2147483647))).counter, 2147483647);
  const ghost = "d1".repeat(32);
  assert.throws(
    () =>
      signRouteUpdate(
        [{ destination: ghost, metric: 0, seqno: 2147483648 }],
        b.signingPubkey,
        (bytes) => cryptoSign(null, bytes, b._signingPrivateKey),
      ),
    /out of range/,
  );
  assert.throws(
    () =>
      encodeRouteUpdate({
        signer_pubkey: b.signingPubkey,
        entries: [{ destination: ghost, metric: 0, seqno: 2147483648 }],
        signature: Buffer.alloc(64),
      }),
    /out of range/,
  );
  // The own seqno saturates at the cap rather than wrapping or
  // passing it; rotating identity is the way to a newer generation,
  // and the new address starts at 1 like its beacon counter.
  table.ownSeqno = 2147483646;
  assert.equal(table.bumpOwnSeqno(), 2147483647);
  assert.equal(table.bumpOwnSeqno(), 2147483647);
  table.reidentify("self2");
  assert.equal(table.ownSeqno, 1);
  // Past 2^53 a CBOR integer stays a BigInt, and the cap is judged
  // before any Number conversion could round it: 2^53 + 1 (which
  // Number would silently spell 2^53) is refused on the wire for
  // both fields, and teaches no neighbor.
  const { node: a } = capturingNode({ name: "A", now });
  const hugeBeacon = rawSignedBeacon(b, 9007199254740993n, nowMs);
  assert.throws(() => decodeBeacon(hugeBeacon), /beacon counter out of range/);
  assert.equal(a.receive(hugeBeacon), "invalid");
  assert.equal(a.neighbors.size, 0);
  const hugeRoute = rawSignedRouteFrame(b, [
    { destination: ghost, metric: 0, seqno: 9007199254740993n },
  ]);
  assert.throws(() => decodeRouteUpdate(hugeRoute), /seqno out of range/);
  // A counter jump straight to the cap prices the link, it does not
  // blow up the window: the gap is clamped to the 16-beacon ETX
  // window, one received beacon in it.
  let t = nowMs;
  const { node: peer } = capturingNode({ name: "P", now: () => t });
  assert.equal(peer.receive(rawSignedBeacon(b, 1, t)), "beacon");
  t += 30_000;
  assert.equal(peer.receive(rawSignedBeacon(b, 2147483647, t)), "beacon");
  const reception = peer.neighbors.get(b.nodeId).reception;
  assert.equal(reception.length, 16);
  assert.equal(reception.filter(Boolean).length, 1);
});


// -- store save coalescing + per-entry packet-text cache ------------
// The retry sweep used to rewrite the whole queue file twice per
// stored packet (mark, then remove), quadratic in queue size and
// measured at seconds of CPU at the caps; a save also
// re-serialized every packet. batch() coalesces a sweep to one
// atomic save and each packet's JSON text is cached from its
// measurement. The proofs below are counts and bytes, never
// timing: how many times the file was actually written, and
// byte-identity against the uncached serializer this replaced,
// canonicalJson(Object.fromEntries(entries), true), spelled out
// here as the oracle over entries the check tracks itself.

// Count real file writes by wrapping the one method that does
// them, on the instance: test instrumentation only, no counter
// in the store's own API.
function countFileSaves(store) {
  const counter = { saves: 0 };
  const write = store._saveToFile.bind(store);
  store._saveToFile = () => {
    counter.saves += 1;
    write();
  };
  return counter;
}

function uncachedStoreText(expected) {
  return canonicalJson(Object.fromEntries(expected), true);
}

function expectedEntry(packet, storedAt, attempts = 0) {
  return {
    destination: packet.destination,
    packet: packet.toDict(),
    stored_at: storedAt,
    attempts,
  };
}

function assertStoreFile(path, expected) {
  const text = uncachedStoreText(expected);
  // The string comparison first, for a readable diff; then the raw
  // bytes, since the save now concatenates cached buffers and a
  // decoded comparison alone could forgive an encoding slip.
  assert.equal(readFileSync(path, "utf8"), text);
  assert.ok(
    readFileSync(path).equals(Buffer.from(text, "utf8")),
    "store file bytes differ from the uncached serializer's",
  );
}

check("store batch: one save, nesting, exception, pre-batch file", () => {
  withTempDir((dir) => {
    const path = join(dir, "store.json");
    const { packets } = storeTestPackets(["one", "two", "three"]);
    const store = new PacketStore({ path });
    const counter = countFileSaves(store);
    assert.equal(store.add(packets[0]), true);
    assert.equal(counter.saves, 1); // unbatched: as always
    const before = readFileSync(path, "utf8");

    // Nested batches save once, at the outermost exit, and the
    // file is still the pre-batch one in between — which is
    // exactly what a crash mid-batch would leave behind.
    const result = store.batch(() => {
      assert.equal(store.add(packets[1]), true);
      const inner = store.batch(() => {
        assert.equal(store.add(packets[2]), true);
        store.markAttempt(packets[0].packet_id, packets[0].origin);
        return "inner";
      });
      assert.equal(inner, "inner");
      assert.equal(
        store.remove(packets[1].packet_id, packets[1].origin),
        true,
      );
      assert.equal(counter.saves, 1);
      assert.equal(readFileSync(path, "utf8"), before);
      return "outer";
    });
    assert.equal(result, "outer");
    assert.equal(counter.saves, 2);
    assert.equal(new PacketStore({ path }).size, 2);

    // A batch that changed nothing saves nothing, and neither
    // does a duplicate or a missing removal outside one.
    store.batch(() => {
      assert.equal(store.add(packets[0]), false);
      assert.equal(store.remove("00".repeat(16), packets[0].origin), false);
      store.markAttempt("00".repeat(16), packets[0].origin);
    });
    assert.equal(store.add(packets[2]), false);
    assert.equal(counter.saves, 2);

    // The exception path saves in the finally, the exception
    // still propagates, and the store is not left inside a batch.
    assert.throws(
      () =>
        store.batch(() => {
          store.markAttempt(packets[2].packet_id, packets[2].origin);
          throw new Error("sweep failed");
        }),
      /sweep failed/,
    );
    assert.equal(counter.saves, 3);
    const onDisk = JSON.parse(readFileSync(path, "utf8"));
    assert.equal(
      onDisk[`${packets[2].origin}:${packets[2].packet_id}`].attempts,
      1,
    );
    store.markAttempt(packets[2].packet_id, packets[2].origin);
    assert.equal(counter.saves, 4); // saving per mutation again

    assert.throws(() => store.batch("not a function"), TypeError);
    // An in-memory store batches the same way, minus the file.
    const memory = new PacketStore();
    memory.batch(() => memory.add(packets[0]));
    assert.equal(memory.size, 1);
  });
});

check("retry sweep writes the queue file once, not twice per packet", () => {
  withTempDir((dir) => {
    const path = join(dir, "store.json");
    let nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const store = new PacketStore({ path, maxAgeSeconds: 60, now });
    const a = new MeshNode({ name: "A", store, now });
    const b = new MeshNode({ name: "B", now });
    a.transmit = () => 1;
    const stale = a.sendText(b.nodeId, "stale");
    const packets = Array.from({ length: 20 }, (_, i) =>
      a.sendText(b.nodeId, `queued ${i}`),
    );
    assert.equal(store.add(stale), true);
    nowMs += 30_000;
    for (const packet of packets) assert.equal(store.add(packet), true);
    const counter = countFileSaves(store);

    // Nobody in range, and the stale entry expires in the same
    // sweep: the prune plus twenty attempt marks are one save
    // (twenty-one before coalescing), and every attempt is on
    // disk afterwards.
    nowMs += 31_000;
    a.transmit = () => 0;
    assert.deepEqual(a.retryPending(), []);
    assert.equal(counter.saves, 1);
    const onDisk = JSON.parse(readFileSync(path, "utf8"));
    assert.equal(Object.keys(onDisk).length, 20);
    assert.ok(Object.values(onDisk).every((entry) => entry.attempts === 1));

    // A neighbor in range: twenty marks and twenty removals are
    // still one save (forty before), and the queue is empty.
    counter.saves = 0;
    a.transmit = () => 1;
    assert.equal(a.retryPending().length, 20);
    assert.equal(counter.saves, 1);
    assert.equal(readFileSync(path, "utf8"), "{}");
    // An empty sweep changes nothing and writes nothing.
    assert.deepEqual(a.retryPending(), []);
    assert.equal(counter.saves, 1);
  });
});

check("cached store file byte-identical to the uncached serializer", () => {
  withTempDir((dir) => {
    const path = join(dir, "store.json");
    const t0 = 1_700_000_000_123;
    let nowMs = t0;
    const now = () => nowMs;
    const { node: a } = capturingNode({ name: "A", now });
    const b = new MeshNode({ name: "B", now });
    const c = new MeshNode({ name: "C", now });
    const store = new PacketStore({ path, maxAgeSeconds: 60, now });
    const expected = new Map();
    const track = (packet, attempts = 0) =>
      expected.set(
        `${packet.origin}:${packet.packet_id}`,
        expectedEntry(packet, nowMs / 1000, attempts),
      );

    // The oldest entry, pruned at the end; non-ASCII and a
    // surrogate pair ride in its text until then.
    const old = a.sendText(b.nodeId, "olá, mundo \u{1f600} ☂");
    assert.equal(store.add(old), true);
    track(old);
    nowMs = t0 + 30_000;
    const escapes = a.sendText(
      b.nodeId,
      'quote " backslash \\ \b\f\n\r\t\u0000\u0001\u001f\u007f end',
    );
    const lone = a.sendText(b.nodeId, "lone \ud800 and \udfff surrogates");
    const long = a.sendText(b.nodeId, "x".repeat(20_000) + "é".repeat(500));
    const place = a.sendLocation(b.nodeId, -15.793889, -47.882778, "aqui ☂");
    const sos = a.sendSos("socorro", -15.5, -47.25);
    const empty = a.sendText(b.nodeId, "");
    for (const packet of [escapes, lone, long, place, sos, empty]) {
      assert.equal(store.add(packet), true);
      track(packet);
    }
    // A detour copy, replaced below by a better one; stored on an
    // exact second so both stored_at spellings are covered.
    const better = a.sendText(b.nodeId, "better copy wins");
    const detour = better.forwarded().forwarded();
    nowMs = 1_700_000_040_000;
    assert.equal(store.add(detour), true);
    track(detour);
    assertStoreFile(path, expected);
    assert.equal(statSync(path).mode & 0o777, 0o600);
    assert.equal(
      store.storedBytes,
      [old, escapes, lone, long, place, sos, empty, detour]
        .map(jsonPacketBytes)
        .reduce((sum, bytes) => sum + bytes, 0),
    );

    // Every mutable field, one at a time. Attempts: spelled
    // fresh over the cached packet text.
    store.markAttempt(long.packet_id, long.origin);
    store.markAttempt(long.packet_id, long.origin);
    expected.get(`${long.origin}:${long.packet_id}`).attempts = 2;
    store.markAttempt(detour.packet_id, detour.origin);
    expected.get(`${detour.origin}:${detour.packet_id}`).attempts = 1;
    assertStoreFile(path, expected);

    // Packet and destination: an id-reusing better copy aimed
    // elsewhere replaces both, keeping stored_at and attempts —
    // the cached bytes must be the new packet's, and the byte
    // accounting the new packet's exactly.
    const redirected = new Packet({ ...better, destination: c.nodeId });
    assert.equal(store.add(redirected), true);
    const kept = expected.get(`${better.origin}:${better.packet_id}`);
    kept.destination = c.nodeId;
    kept.packet = redirected.toDict();
    assertStoreFile(path, expected);
    assert.equal(
      store.storedBytes,
      [old, escapes, lone, long, place, sos, empty, redirected]
        .map(jsonPacketBytes)
        .reduce((sum, bytes) => sum + bytes, 0),
    );

    // A duplicate changes nothing: no save, same bytes.
    const counter = countFileSaves(store);
    const before = readFileSync(path, "utf8");
    assert.equal(store.add(long), false);
    assert.equal(counter.saves, 0);
    assert.equal(readFileSync(path, "utf8"), before);

    // Removal, then expiry of the oldest entry alone.
    assert.equal(store.remove(empty.packet_id, empty.origin), true);
    expected.delete(`${empty.origin}:${empty.packet_id}`);
    assertStoreFile(path, expected);
    nowMs = t0 + 61_000;
    assert.equal(store.size, expected.size - 1);
    expected.delete(`${old.origin}:${old.packet_id}`);
    assertStoreFile(path, expected);
    // And the file the cache wrote loads back whole.
    assert.equal(new PacketStore({ path, maxAgeSeconds: 60, now }).size, 6);

    // Eviction, by count and by bytes: the survivors' cached
    // bytes, the victims gone from file and accounting alike.
    let evictMs = 1_700_000_000_000;
    const { packets } = storeTestPackets(["e1", "e2", "e3"]);
    const counted = new PacketStore({
      path: join(dir, "counted.json"),
      maxPackets: 2,
      now: () => evictMs,
    });
    const countedExpected = new Map();
    for (const packet of packets) {
      assert.equal(counted.add(packet), true);
      countedExpected.set(
        `${packet.origin}:${packet.packet_id}`,
        expectedEntry(packet, evictMs / 1000),
      );
      evictMs += 1_000;
    }
    countedExpected.delete(`${packets[0].origin}:${packets[0].packet_id}`);
    assert.equal(counted.evicted, 1);
    assertStoreFile(join(dir, "counted.json"), countedExpected);

    const sizes = packets.map(jsonPacketBytes);
    const budgeted = new PacketStore({
      path: join(dir, "budgeted.json"),
      maxBytes: sizes[1] + sizes[2] + 10,
      now: () => evictMs,
    });
    const budgetedExpected = new Map();
    for (const packet of packets) {
      assert.equal(budgeted.add(packet), true);
      budgetedExpected.set(
        `${packet.origin}:${packet.packet_id}`,
        expectedEntry(packet, evictMs / 1000),
      );
      evictMs += 1_000;
    }
    budgetedExpected.delete(`${packets[0].origin}:${packets[0].packet_id}`);
    assert.equal(budgeted.evicted, 1);
    assert.equal(budgeted.storedBytes, sizes[1] + sizes[2]);
    assertStoreFile(join(dir, "budgeted.json"), budgetedExpected);

    // The buffer-cache edges: a second save of an unchanged queue
    // reproduces the file exactly (nothing a save does may mutate
    // a cached buffer), and an emptied queue is the bare "{}".
    const edgePath = join(dir, "edge.json");
    const edge = new PacketStore({ path: edgePath, now: () => evictMs });
    assert.equal(edge.add(packets[0]), true);
    const once = readFileSync(edgePath);
    edge._saveToFile();
    assert.ok(readFileSync(edgePath).equals(once));
    assert.equal(edge.remove(packets[0].packet_id, packets[0].origin), true);
    assert.ok(readFileSync(edgePath).equals(Buffer.from("{}")));
    assertStoreFile(edgePath, new Map());
  });
});

check("old and legacy store files load and re-save byte-identical", () => {
  withTempDir((dir) => {
    const nowMs = 1_700_000_100_456;
    const now = () => nowMs;
    const { packets } = storeTestPackets(["héllo \u{1f600}", "plain", "temp"]);

    // A file in the uncached serializer's exact bytes, integer
    // and fractional stored_at, attempts already counted: a
    // clean load does not rewrite it, and a save that returns
    // the queue to the same logical contents reproduces it
    // byte for byte from the cache filled on load.
    const path = join(dir, "store.json");
    const expected = new Map([
      [
        `${packets[0].origin}:${packets[0].packet_id}`,
        expectedEntry(packets[0], 1_700_000_000, 3),
      ],
      [
        `${packets[1].origin}:${packets[1].packet_id}`,
        expectedEntry(packets[1], 1_700_000_000.123, 0),
      ],
    ]);
    const original = uncachedStoreText(expected);
    writeFileSync(path, original, "utf8");
    const store = new PacketStore({ path, now });
    assert.equal(store.size, 2);
    assert.equal(readFileSync(path, "utf8"), original);
    assert.equal(store.add(packets[2]), true);
    assert.equal(store.remove(packets[2].packet_id, packets[2].origin), true);
    assert.equal(readFileSync(path, "utf8"), original);

    // A legacy file: bare packet_id key, another writer's
    // spacing and field order. It rekeys from the packet, and
    // its re-save is the uncached serializer's bytes for the
    // same logical queue (the legacy spelling itself is not
    // preserved, and never was).
    const legacyPath = join(dir, "legacy.json");
    writeFileSync(
      legacyPath,
      JSON.stringify({
        [packets[0].packet_id]: {
          attempts: 2,
          stored_at: 1_700_000_000.5,
          packet: packets[0].toDict(),
          destination: packets[0].destination,
        },
      }),
      "utf8",
    );
    const legacy = new PacketStore({ path: legacyPath, now });
    assert.equal(legacy.size, 1);
    legacy.markAttempt(packets[0].packet_id, packets[0].origin);
    assertStoreFile(
      legacyPath,
      new Map([
        [
          `${packets[0].origin}:${packets[0].packet_id}`,
          expectedEntry(packets[0], 1_700_000_000.5, 3),
        ],
      ]),
    );

    // stored_at's one mutation: a future time clamped on load
    // and written back, byte-identical to the uncached spelling
    // of the clamped queue.
    const clampPath = join(dir, "clamp.json");
    writeFileSync(
      clampPath,
      uncachedStoreText(
        new Map([
          [
            `${packets[1].origin}:${packets[1].packet_id}`,
            expectedEntry(packets[1], 1_900_000_000, 1),
          ],
        ]),
      ),
      "utf8",
    );
    const clamped = new PacketStore({ path: clampPath, now });
    assert.equal(clamped.size, 1);
    assertStoreFile(
      clampPath,
      new Map([
        [
          `${packets[1].origin}:${packets[1].packet_id}`,
          expectedEntry(packets[1], nowMs / 1000, 1),
        ],
      ]),
    );
  });
});

// -- TTL-only improvement and one save per received frame -----------
// A better-TTL copy of an already-stored packet is not charged to
// the rate limiter (an honest mesh delivers better copies
// naturally), so rewriting the whole queue file for it let anyone
// replaying such copies buy a full-file save per copy. When the
// replacement is truly TTL-only -- equal except ttl and ttl_proof,
// encoded size unchanged -- it updates memory only and piggybacks
// on the next real save; a crash before that leaves the old-TTL
// entry durable, no mail lost. Any other replacement saves as
// always. And one received frame pays at most one store save: the
// discovery sweep and the routing store share one batch.

check("TTL-only better copy: no save, piggybacks on the next real one", () => {
  withTempDir((dir) => {
    const path = join(dir, "store.json");
    let nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const { node: a } = capturingNode({ name: "A", now });
    const b = new MeshNode({ name: "B", now });
    const store = new PacketStore({ path, maxAgeSeconds: 60, now });
    const better = a.sendText(b.nodeId, "same packet, more hops");
    const detour = better.forwarded().forwarded(); // TTL 3
    const other = a.sendText(b.nodeId, "other");
    assert.equal(store.add(detour), true);
    assert.equal(store.add(other), true);
    store.markAttempt(detour.packet_id, detour.origin);
    const counter = countFileSaves(store);
    const before = readFileSync(path, "utf8");
    const bytesBefore = store.storedBytes;

    // The genuine TTL-5 copy: changed in memory (packet, proof and
    // cached bytes), zero saves, file still the old-TTL queue, byte
    // accounting unchanged, stored_at/attempts kept.
    assert.equal(store.add(better), true);
    assert.equal(counter.saves, 0);
    assert.equal(readFileSync(path, "utf8"), before);
    assert.equal(store.storedBytes, bytesBefore);
    const inMemory = store
      .allPending()
      .find((packet) => packet.packet_id === better.packet_id);
    assert.equal(inMemory.ttl, better.ttl);
    assert.ok(inMemory.ttl_proof.equals(better.ttl_proof));
    // A crash here (a reload of the untouched file) loses only the
    // improvement, never the mail.
    const crashed = new PacketStore({ path, maxAgeSeconds: 60, now });
    assert.equal(
      crashed.allPending().find((p) => p.packet_id === better.packet_id).ttl,
      detour.ttl,
    );
    assert.equal(crashed.size, 2);

    // The next real mutation saves once, improvement included, and
    // the file is the uncached serializer's bytes for the improved
    // queue (attempts and stored_at of the replaced entry kept).
    store.markAttempt(other.packet_id, other.origin);
    assert.equal(counter.saves, 1);
    assertStoreFile(
      path,
      new Map([
        [
          `${better.origin}:${better.packet_id}`,
          expectedEntry(better, nowMs / 1000, 1),
        ],
        [
          `${other.origin}:${other.packet_id}`,
          expectedEntry(other, nowMs / 1000, 1),
        ],
      ]),
    );
    const reloaded = new PacketStore({ path, maxAgeSeconds: 60, now });
    assert.equal(
      reloaded.allPending().find((p) => p.packet_id === better.packet_id).ttl,
      better.ttl,
    );

    // Inside a batch: a TTL-only improvement alone owes no save at
    // exit; with a real mutation it is one save, improvement in it.
    const second = a.sendText(b.nodeId, "batched improvement");
    const secondDetour = second.forwarded().forwarded(); // TTL 3
    assert.equal(store.add(secondDetour), true);
    counter.saves = 0;
    const ttl4 = second.forwarded();
    store.batch(() => assert.equal(store.add(ttl4), true));
    assert.equal(counter.saves, 0);
    assert.equal(
      JSON.parse(readFileSync(path, "utf8"))[
        `${second.origin}:${second.packet_id}`
      ].packet.ttl,
      secondDetour.ttl,
    );
    store.batch(() => {
      assert.equal(store.add(second), true);
      store.markAttempt(other.packet_id, other.origin);
    });
    assert.equal(counter.saves, 1);
    assert.equal(
      JSON.parse(readFileSync(path, "utf8"))[
        `${second.origin}:${second.packet_id}`
      ].packet.ttl,
      second.ttl,
    );

    // An expiry pruned by the same add is a real mutation and
    // saves once, as in the other three implementations; the
    // TTL-only improvement itself adds no save on top, the file
    // keeps the old-TTL entry (the prune saved first), and no
    // later free copy can re-trigger the prune's save.
    const stalePath = join(dir, "stale.json");
    const stale = new PacketStore({ path: stalePath, maxAgeSeconds: 60, now });
    const expiring = a.sendText(b.nodeId, "expiring");
    const kept = a.sendText(b.nodeId, "kept");
    const keptDetour = kept.forwarded().forwarded();
    assert.equal(stale.add(expiring), true);
    nowMs += 30_000;
    assert.equal(stale.add(keptDetour), true);
    const staleCounter = countFileSaves(stale);
    nowMs += 31_000; // expiring is 61 s old, kept 31 s
    assert.equal(stale.add(kept.forwarded()), true); // TTL 3 -> 4
    assert.equal(staleCounter.saves, 1); // the prune, once
    assert.deepEqual(Object.keys(JSON.parse(readFileSync(stalePath, "utf8"))), [
      `${kept.origin}:${kept.packet_id}`,
    ]);
    assert.equal(stale.add(kept), true); // TTL 4 -> 5
    assert.equal(staleCounter.saves, 1); // not re-triggerable
    assert.deepEqual(
      stale.allPending().map((packet) => packet.packet_id),
      [kept.packet_id],
    );
    const staleReload = new PacketStore({
      path: stalePath,
      maxAgeSeconds: 60,
      now,
    });
    assert.deepEqual(
      staleReload.allPending().map((packet) => [packet.packet_id, packet.ttl]),
      [[kept.packet_id, keptDetour.ttl]],
    );
  });
});

check("any replacement that is not TTL-only saves normally", () => {
  withTempDir((dir) => {
    const nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const { node: a } = capturingNode({ name: "A", now });
    const b = new MeshNode({ name: "B", now });
    const c = new MeshNode({ name: "C", now });
    // One fresh store per case: an id-reusing better copy differing
    // in destination (same encoded size), in payload at the same
    // size, in size, and in ttl digit count alone (9 -> 10 grows
    // the encoding by a byte, so it is not TTL-only by the rule).
    const cases = [];
    {
      const p = a.sendText(b.nodeId, "redirect me");
      cases.push([
        p.forwarded().forwarded(),
        new Packet({ ...p, destination: c.nodeId }),
      ]);
    }
    {
      const p = a.sendText(b.nodeId, "aaaa");
      cases.push([
        p.forwarded().forwarded(),
        new Packet({ ...p, payload: { ...p.payload, text: "bbbb" } }),
      ]);
    }
    {
      const p = a.sendText(b.nodeId, "small");
      cases.push([
        p.forwarded().forwarded(),
        new Packet({ ...p, payload: { ...p.payload, text: "x".repeat(500) } }),
      ]);
    }
    {
      const p = a.sendText(b.nodeId, "digit count");
      cases.push([new Packet({ ...p, ttl: 9 }), new Packet({ ...p, ttl: 10 })]);
    }
    cases.forEach(([stored, replacement], index) => {
      const path = join(dir, `case-${index}.json`);
      const store = new PacketStore({ path, now });
      assert.equal(store.add(stored), true);
      const counter = countFileSaves(store);
      assert.equal(store.add(replacement), true);
      assert.equal(counter.saves, 1, `case ${index} must save`);
      const onDisk = JSON.parse(readFileSync(path, "utf8"));
      assert.equal(
        onDisk[`${replacement.origin}:${replacement.packet_id}`].packet.ttl,
        replacement.ttl,
      );
      assert.equal(store.storedBytes, jsonPacketBytes(replacement));
    });
    // The same-size cases really are the same size, so only the
    // field comparison -- never the size -- sent them to disk.
    assert.equal(jsonPacketBytes(cases[0][0]), jsonPacketBytes(cases[0][1]));
    assert.equal(jsonPacketBytes(cases[1][0]), jsonPacketBytes(cases[1][1]));
  });
});

check("one received frame pays at most one store save", () => {
  withTempDir((dir) => {
    const nowMs = 1_700_000_000_000;
    const now = () => nowMs;
    const { node: origin } = capturingNode({ name: "O", now });
    const neighbor = new MeshNode({ name: "N", now });
    const destination = new MeshNode({ name: "D", now });

    // A new neighbor's packet: discovery retries what was stored
    // for that neighbor (an attempt mark, one save on its own) and
    // routing then stores the incoming unicast that reached nobody
    // (a second save before the frame shared one batch). Transmit
    // order is the old one -- sweep first, then the relay -- and
    // both mutations are on disk when receive() returns.
    const path = join(dir, "relay.json");
    const store = new PacketStore({ path, now });
    const relay = new MeshNode({ name: "R", store, now });
    const queued = origin.sendText(neighbor.nodeId, "waiting for N");
    assert.equal(store.add(queued), true);
    const sent = [];
    relay.transmit = (frame, meta) => {
      sent.push(meta?.packetId);
      return 0;
    };
    const counter = countFileSaves(store);
    const incoming = origin.sendText(destination.nodeId, "for D");
    assert.equal(relay.receive(incoming.toCbor(), neighbor.nodeId), "stored");
    assert.equal(counter.saves, 1);
    assert.deepEqual(sent, [queued.packet_id, incoming.packet_id]);
    const onDisk = JSON.parse(readFileSync(path, "utf8"));
    assert.equal(onDisk[`${queued.origin}:${queued.packet_id}`].attempts, 1);
    assert.ok(onDisk[`${incoming.origin}:${incoming.packet_id}`]);

    // Reentrancy: a synchronous transport that feeds a second frame
    // back into this node during the first frame's relay joins the
    // same batch -- still one save, both packets stored.
    const nestedPath = join(dir, "nested.json");
    const nestedStore = new PacketStore({ path: nestedPath, now });
    const nested = new MeshNode({ name: "R2", store: nestedStore, now });
    const first = origin.sendText(destination.nodeId, "first");
    const second = origin.sendText(destination.nodeId, "second");
    let reentered = false;
    nested.transmit = () => {
      if (!reentered) {
        reentered = true;
        assert.equal(nested.receive(second.toCbor(), neighbor.nodeId), "stored");
      }
      return 0;
    };
    const nestedCounter = countFileSaves(nestedStore);
    assert.equal(nested.receive(first.toCbor(), neighbor.nodeId), "stored");
    assert.equal(nestedCounter.saves, 1);
    assert.equal(new PacketStore({ path: nestedPath, now }).size, 2);

    // Application callbacks still run after the save: a broadcast
    // from a new neighbor sweeps the queue, and onMessage observes
    // the sweep already on disk, as before the batch existed.
    const cbPath = join(dir, "callback.json");
    const cbStore = new PacketStore({ path: cbPath, now });
    const waiting = origin.sendText(neighbor.nodeId, "also waiting");
    assert.equal(cbStore.add(waiting), true);
    let attemptsAtCallback = null;
    const listener = new MeshNode({
      name: "L",
      store: cbStore,
      now,
      onMessage: () => {
        attemptsAtCallback = JSON.parse(readFileSync(cbPath, "utf8"))[
          `${waiting.origin}:${waiting.packet_id}`
        ].attempts;
      },
    });
    listener.transmit = () => 0;
    const cbCounter = countFileSaves(cbStore);
    const broadcast = origin.sendBroadcast("meeting at 18h", "info");
    listener.receive(broadcast.toCbor(), neighbor.nodeId);
    assert.equal(attemptsAtCallback, 1);
    assert.equal(cbCounter.saves, 1);
  });
});

check("persistence: identity file at the 65536-byte cap loads, one byte past refused intact", () => {
  withTempDir((dir) => {
    const path = join(dir, "identity.pem");
    const identity = Identity.generate("A");
    identity.save(path);
    const honest = readFileSync(path);
    // The honest round trip first: two PKCS#8 PEM blocks, some
    // 238 bytes, the same node and the same public keys back.
    assert.ok(honest.length < 1_000);
    const loaded = Identity.load(path);
    assert.equal(loaded.nodeId, identity.nodeId);
    assert.ok(loaded.signingPubkey.equals(identity.signingPubkey));
    assert.ok(loaded.encryptionPubkey.equals(identity.encryptionPubkey));
    // Exactly the cap proceeds: the honest file padded with
    // trailing whitespace to 65,536 bytes still loads whole.
    const atCap = Buffer.concat([
      honest,
      Buffer.alloc(65_536 - honest.length, 0x20),
    ]);
    assert.equal(atCap.length, 65_536);
    writeFileSync(path, atCap);
    assert.equal(Identity.load(path).nodeId, identity.nodeId);
    // One byte past is refused on the stat, unread, with the
    // exact size and cap named -- and the file is never modified,
    // trimmed or overwritten, by load or by loadOrCreateIdentity
    // minting a fresh identity over it.
    const overCap = Buffer.concat([atCap, Buffer.from(" ")]);
    writeFileSync(path, overCap);
    const refusal = {
      name: "Error",
      message:
        `invalid identity file: ${path} ` +
        "(65537 bytes, over the 65536-byte cap)",
    };
    assert.throws(() => Identity.load(path), refusal);
    assert.ok(readFileSync(path).equals(overCap));
    assert.throws(() => loadOrCreateIdentity(path), refusal);
    assert.ok(readFileSync(path).equals(overCap));
  });
});

check("persistence: many-block identity within the cap refused on the count", () => {
  withTempDir((dir) => {
    const path = join(dir, "identity.pem");
    const identity = Identity.generate("A");
    identity.save(path);
    const honest = readFileSync(path);
    // 200 honest copies fit the cap (some 47,600 bytes) and carry
    // 400 perfectly valid key blocks: refused on the block count,
    // which load() judges before any crypto parsing. The refusal
    // message is the same one a bad block earns, so no black-box
    // case can witness the order itself -- it holds by
    // construction in identity.mjs, and this pins the outcome.
    const many = Buffer.concat(Array(200).fill(honest));
    assert.ok(many.length <= 65_536);
    writeFileSync(path, many);
    assert.throws(() => Identity.load(path), {
      message: `invalid identity file: ${path}`,
    });
    assert.ok(readFileSync(path).equals(many));
    // Zero, one and three blocks are the same refusal, and the
    // two-block behavior is untouched: the honest blocks swapped
    // (X25519 first) are still not an identity.
    const [signing, encryption] = honest
      .toString("utf8")
      .split("-----END PRIVATE KEY-----")
      .map((part) => part.trim())
      .filter((block) => block)
      .map((block) => `${block}\n-----END PRIVATE KEY-----\n`);
    const refused = [
      "",
      " \n",
      signing,
      signing + encryption + signing,
      encryption + signing,
    ];
    for (const text of refused) {
      writeFileSync(path, text, "utf8");
      assert.throws(() => Identity.load(path), {
        message: `invalid identity file: ${path}`,
      });
    }
    writeFileSync(path, signing + encryption, "utf8");
    assert.equal(Identity.load(path).nodeId, identity.nodeId);
  });
});

check("persistence: missing identity file is ENOENT, and loadOrCreate mints it", () => {
  withTempDir((dir) => {
    const path = join(dir, "identity.pem");
    assert.throws(
      () => Identity.load(path),
      (error) => error?.code === "ENOENT",
    );
    const created = loadOrCreateIdentity(path);
    assert.equal(Identity.load(path).nodeId, created.nodeId);
    assert.equal(loadOrCreateIdentity(path).nodeId, created.nodeId);
  });
});

check("node and routing errors bound an untrusted token at 64 characters", () => {
  // JavaScript lets a caller fill a number-shaped parameter with
  // a long string; the message keeps 64 characters and the true
  // total, and a short value is spelled exactly as always.
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  assert.throws(() => a.sendLocation(b.nodeId, "n".repeat(70), 0), {
    message:
      "latitude out of range: " + "n".repeat(64) + "... (70 characters total)",
  });
  assert.throws(() => a.sendLocation(b.nodeId, 0, "w".repeat(65)), {
    message:
      "longitude out of range: " + "w".repeat(64) + "... (65 characters total)",
  });
  assert.throws(() => linkCostForQuality(1.5), {
    message: "reception ratio must be between 0 and 1, got 1.5",
  });
  assert.throws(() => linkCostForQuality("r".repeat(70)), {
    message:
      "reception ratio must be between 0 and 1, got " +
      "r".repeat(64) +
      "... (70 characters total)",
  });
  assert.throws(
    () => new RouteTable(a.nodeId, { maxSeenDestinations: "m".repeat(70) }),
    {
      message:
        "maxSeenDestinations must be >= 1, got " +
        "m".repeat(64) +
        "... (70 characters total)",
    },
  );
  // The interop harness answers an unknown command with a
  // retained error string, not a throw: bounded the same way,
  // over its real stdin/stdout lines.
  const harness = join(
    dirname(fileURLToPath(import.meta.url)),
    "interop-harness.mjs",
  );
  const run = spawnSync(process.execPath, [harness, "T"], {
    input:
      JSON.stringify({ cmd: "c".repeat(70) }) +
      "\n" +
      JSON.stringify({ cmd: "quit" }) +
      "\n",
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(
    JSON.parse(run.stdout.split("\n")[0]).error,
    "unknown cmd: " + "c".repeat(64) + "... (70 characters total)",
  );
});

// -- originated send-size caps (SPEC sections 2.2 and 6.5) --------
//
// A send nobody can receive is refused with a clear error naming
// the size and the cap — never truncated, never stored. The
// cheap stage says "at least N bytes" (a lower bound on the user
// strings' lengths, before any encryption or signing); the exact
// stage names the true encoded CBOR size. That wording is what
// lets these checks pin which stage refused, with no timing
// assertion on a shared machine.
function sizeRefusal(cap, { atLeast = false, size = null } = {}) {
  return (error) => {
    assert.ok(error instanceof RangeError, String(error));
    assert.match(
      error.message,
      new RegExp(
        `packet would be ${atLeast ? "at least " : ""}` +
          `${size ?? "\\d+"} bytes encoded, over the ${cap}-byte limit`,
      ),
    );
    if (!atLeast) assert.doesNotMatch(error.message, /at least/);
    return true;
  };
}

check("send size cap: exact encoded cap accepted, one byte past refused", () => {
  const T = 1_700_000_000_000;
  const now = () => T;
  const b = new MeshNode({ name: "B", now });
  // Calibrate from a probe's real encoded length, not a copied
  // overhead: 900,000 ASCII characters spell their CBOR length
  // in the same five bytes the near-cap text will, and every
  // other field (ids, proof, timestamp, 64-byte signature) is
  // the same size on the same clock, so the probe's overhead is
  // the exact packet's overhead.
  const { node: probe } = capturingNode({ name: "probe", now });
  const probePacket = probe.sendText(b.nodeId, "x".repeat(900_000));
  const overhead = probePacket.toCbor().length - 900_000;
  const exactText = "x".repeat(MAX_PACKET_BYTES - overhead);

  const { node: a, frames } = capturingNode({ name: "A", now });
  const exact = a.sendText(b.nodeId, exactText);
  assert.equal(exact.toCbor().length, 1_000_000);
  assert.equal(frames[0].length, 1_000_000);
  // Exactly the receiver cap too: delivered whole, not refused
  // by either side.
  assert.equal(b.receive(frames[0]), "delivered");
  assert.equal(b.inbox[0].text, exactText);

  // One ASCII character more is one encoded byte more. Its
  // length alone is still under the cap, so this is the exact
  // stage refusing, with the true size — and nothing stored,
  // marked seen or transmitted.
  const seenBefore = a._seen.size;
  assert.throws(
    () => a.sendText(b.nodeId, `${exactText}x`),
    sizeRefusal(1_000_000, { size: 1_000_001 }),
  );
  assert.equal(a.pending.length, 0);
  assert.equal(a._seen.size, seenBefore);
  assert.equal(frames.length, 1);
  // The node is unharmed: an honest send still goes out.
  a.sendText(b.nodeId, "still here");
  assert.equal(frames.length, 2);
});

check("send size cap: encrypted, broadcast, SOS, location and giant inputs", () => {
  const T = 1_700_000_000_000;
  const now = () => T;
  const { node: a, frames } = capturingNode({ name: "A", now });
  const b = new MeshNode({ name: "B", now });
  const refused = (fn, checkError) => {
    const framesBefore = frames.length;
    assert.throws(fn, checkError);
    assert.equal(frames.length, framesBefore);
    assert.equal(a.pending.length, 0);
    assert.equal(a._seen.size, 0);
  };

  // Encrypted: a text calibrated to fill the cap exactly when
  // plain (a probe's real encoded length, as above) crosses it
  // under the envelope — ephemeral key, nonce and tag — so the
  // exact stage refuses it, its length alone still under the cap.
  const { node: probe } = capturingNode({ name: "probe", now });
  const plainOverhead =
    probe.sendText(b.nodeId, "x".repeat(900_000)).toCbor().length - 900_000;
  refused(
    () =>
      a.sendText(b.nodeId, "x".repeat(MAX_PACKET_BYTES - plainOverhead), {
        recipientEncKey: b.encryptionPubkey,
      }),
    sizeRefusal(1_000_000),
  );
  // Broadcast counts category and text together: neither string
  // is near the cap alone, their sum plus overhead is past it.
  refused(
    () => a.sendBroadcast("x".repeat(500_000), "c".repeat(499_950)),
    sizeRefusal(1_000_000),
  );
  // An official announcement under a giant category is refused
  // by the cheap stage, category included in the bound.
  refused(
    () => a.sendOfficialAnnouncement("hi", "c".repeat(1_000_000)),
    sizeRefusal(1_000_000, { atLeast: true, size: 1_000_002 }),
  );
  // SOS and a location note answer to the same exact gate.
  refused(() => a.sendSos("x".repeat(999_950)), sizeRefusal(1_000_000));
  refused(
    () => a.sendLocation(b.nodeId, 0, 0, "n".repeat(999_950)),
    sizeRefusal(1_000_000),
  );
  // A payment memo was already bounded; a giant one is refused
  // on its length alone, with the memo error it always earned.
  refused(
    () => a.sendPaymentIntent(b.nodeId, 100, "BRL", "m".repeat(2_000_000)),
    /memo must be a string of at most 1000 UTF-8 bytes/,
  );
  // The giant input: 20,000,000 characters refused by the cheap
  // stage — "at least" is the proof no packet was encrypted,
  // encoded or signed to learn it — plain and encrypted alike.
  const giant = "x".repeat(20_000_000);
  refused(
    () => a.sendText(b.nodeId, giant),
    sizeRefusal(1_000_000, { atLeast: true, size: 20_000_000 }),
  );
  refused(
    () =>
      a.sendText(b.nodeId, giant, { recipientEncKey: b.encryptionPubkey }),
    sizeRefusal(1_000_000, { atLeast: true, size: 20_000_000 }),
  );
  // Multibyte text is judged in encoded bytes, not characters:
  // 400,000 three-byte characters are under the cap in length
  // and over it on the wire. The lower bound never refused a
  // deliverable packet; the exact stage catches this one.
  refused(
    () => a.sendText(b.nodeId, "☂".repeat(400_000)),
    sizeRefusal(1_000_000),
  );
  // Honest sends on every one of those APIs still go out.
  a.sendSos("help");
  a.sendBroadcast("water here", "alert");
  a.sendLocation(b.nodeId, -15.5, -47.25, "here");
  a.sendPaymentIntent(b.nodeId, 100, "BRL", "thanks");
  assert.equal(frames.length, 4);
});

await checkAsync(
  "send size cap: reliable LoRa path capped at 15104, best-effort is not",
  async () => {
    const T = 1_700_000_000_000;
    const now = () => T;
    const b = new MeshNode({ name: "B", now });
    assert.equal(MAX_FRAGMENTED_PACKET_BYTES, 15_104);
    // Calibrate the exact fragmented packet from a probe, as
    // above: 1,000 ASCII characters and the near-cap text spell
    // their CBOR length in the same three bytes.
    const { node: probe } = capturingNode({ name: "probe", now });
    const overhead =
      probe.sendText(b.nodeId, "x".repeat(1_000)).toCbor().length - 1_000;
    const exactText = "x".repeat(MAX_FRAGMENTED_PACKET_BYTES - overhead);

    // No frame size set: sendReliable defaults to the 200-byte
    // LoRa frame, so this packet really takes the fragmented
    // path. Nobody answers, so one attempt sends every fragment
    // and the packet is stored, honestly.
    const { node: a, frames } = capturingNode({ name: "A", now });
    const { packet, result } = await a.sendTextReliable(b.nodeId, exactText, {
      ackWaitMs: 0,
      maxAttempts: 1,
    });
    assert.equal(packet.toCbor().length, 15_104);
    assert.equal(result.fragmentsSent, 128);
    assert.equal(frames.length, 128);
    assert.ok(frames.every((frame) => frame.length <= 200));
    assert.equal(result.stored, true);
    assert.equal(a.pending.length, 1);

    // One byte past, on the same path: the exact stage refuses
    // before the store, the tracker and the air. A plainly
    // oversized text is refused by the cheap stage instead.
    await assert.rejects(
      () => a.sendTextReliable(b.nodeId, `${exactText}x`, { ackWaitMs: 0 }),
      sizeRefusal(15_104, { size: 15_105 }),
    );
    await assert.rejects(
      () => a.sendTextReliable(b.nodeId, "x".repeat(20_000), { ackWaitMs: 0 }),
      sizeRefusal(15_104, { atLeast: true, size: 20_000 }),
    );
    assert.equal(a.pending.length, 1); // only the exact packet
    assert.equal(frames.length, 128);
    assert.equal(a._ackTracker.size, 0);

    // The condition is the path, not the API name: with a frame
    // the packet fits in, the same 20,000 characters are
    // best-effort under the general cap and go out whole.
    const { node: wide, frames: wideFrames } = capturingNode({
      name: "wide",
      now,
    });
    const bestEffort = await wide.sendTextReliable(
      b.nodeId,
      "x".repeat(20_000),
      { ackWaitMs: 0, maxFrameBytes: 1_000_000 },
    );
    assert.match(bestEffort.result.note, /fits one frame/);
    assert.equal(wideFrames.length, 1);
    assert.ok(wideFrames[0].length > 15_104);

    // A packet handed to sendReliable directly answers to the
    // same cap: a unicast past 15,104 on the fragmented path is
    // refused before sending or storing, while a broadcast of
    // the same size stays best-effort, as it always was.
    const { node: maker } = capturingNode({ name: "maker", now });
    const unicast = maker.sendText(b.nodeId, "x".repeat(20_000));
    const broadcast = maker.sendBroadcast("x".repeat(20_000));
    const { node: c, frames: cFrames } = capturingNode({ name: "C", now });
    await assert.rejects(
      () => c.sendReliable(unicast, { ackWaitMs: 0 }),
      sizeRefusal(15_104, { size: unicast.toCbor().length }),
    );
    assert.equal(cFrames.length, 0);
    assert.equal(c.pending.length, 0);
    assert.equal(c._seen.size, 0);
    const sent = await c.sendReliable(broadcast, { ackWaitMs: 0 });
    assert.match(sent.note, /broadcast: sent best-effort/);
    assert.equal(cFrames.length, 1);
  },
);

check("fragment size cap: exact accepted, one past refused before copying", () => {
  // Exactly 128 x 118 at the default frame size: 128 fragments,
  // each inside one frame, reassembling byte for byte.
  const data = Buffer.from(
    Array.from({ length: 15_104 }, (_, i) => i % 251),
  );
  const fragments = fragmentBytes(data, "ab".repeat(16));
  assert.equal(fragments.length, 128);
  assert.ok(fragments.every((frame) => frame.length <= 200));
  assert.deepEqual(
    Buffer.concat(fragments.map((frame) => decodeFragment(frame).chunk)),
    data,
  );
  // One byte past is refused on the length alone, naming the
  // size and the cap. No black-box case can witness that the
  // copy and the slicing never ran — the order holds by
  // construction in fragmentBytes, where the length is judged
  // before Buffer.from — so this pins the refusal itself; the
  // measured 100 MB numbers are in the round report.
  assert.throws(
    () => fragmentBytes(Buffer.alloc(15_105, 7), "ab".repeat(16)),
    /cannot fragment 15105 bytes, over the 15104-byte limit \(128 fragments of 118 bytes\)/,
  );
  // A custom smaller frame inside the cap keeps its behavior:
  // small data shrinks its chunks to fit, and data whose smaller
  // chunks no longer fit 128 fragments earns the fragment-count
  // refusal it always did.
  const small = fragmentBytes(Buffer.alloc(1_000, 7), "ab".repeat(16), {
    maxBytes: 80,
  });
  assert.ok(small.length > 1);
  assert.ok(small.every((frame) => frame.length <= 80));
  assert.throws(
    () =>
      fragmentBytes(Buffer.alloc(15_104, 7), "ab".repeat(16), {
        maxBytes: 100,
      }),
    /packet needs 149 fragments, over the limit of 128/,
  );
});

check("neighbor table refuses a directly assembled overlong name", () => {
  const T = 1_700_000_000_000;
  const identity = Identity.generate("B");
  // Directly assembled and genuinely signed: the sender's own
  // beacon fits its name to 32 characters, and the wire decoder
  // caps only the whole 200-byte frame, so 33 ASCII characters
  // really do arrive inside one frame for the table to judge.
  const beacon = (name, counter) => {
    const fields = {
      signing_pubkey: identity.signingPubkey,
      encryption_pubkey: identity.encryptionPubkey,
      counter,
      timestamp_us: T * 1000,
      name,
    };
    const signingBytes = encodeCbor(
      new Map([
        [1, "RMP-BEACON"],
        [2, fields.signing_pubkey],
        [3, fields.encryption_pubkey],
        [4, counter],
        [5, fields.timestamp_us],
        [6, name],
      ]),
    );
    return encodeBeacon({ ...fields, signature: identity.sign(signingBytes) });
  };
  const overlong = beacon("n".repeat(33), 1);
  assert.ok(overlong.length <= 200);
  assert.equal(decodeBeacon(overlong).verify(), true);

  const a = new MeshNode({ name: "A", now: () => T });
  // "invalid" is this node's documented receive() word for a
  // malformed frame; the refusal changes nothing — no neighbor,
  // and no rate-limiter clock for the sender.
  assert.equal(a.receive(overlong), "invalid");
  assert.equal(a.neighbors.size, 0);
  assert.equal(a._lastAcceptedBeacon.size, 0);

  // Exactly 32 characters is accepted at once, on the same
  // clock — had the refusal advanced the accepted-beacon clock,
  // the 500 ms gap would refuse this too. Counted in code
  // points: 31 ASCII characters and one astral character are 32
  // characters in 33 UTF-16 units, filling the frame exactly.
  const exactName = `${"n".repeat(31)}\u{1F600}`;
  assert.equal([...exactName].length, 32);
  assert.equal(exactName.length, 33);
  const exact = beacon(exactName, 2);
  assert.equal(exact.length, 200);
  assert.equal(a.receive(exact), "beacon");
  assert.equal(a.neighbors.get(identity.nodeId).name, exactName);
});

check("too big for the fragmenting profile: skipped and stored, never a throw", () => {
  const T = 1_700_000_000_000;
  const now = () => T;
  // The general cap is profile-independent, so 20,000 characters
  // is a deliverable packet that one 200-byte fragmenting profile
  // cannot carry (past 15,104 encoded bytes). The profile is
  // skipped, nobody is reached, and the existing store logic
  // queues it honestly — no throw out of the send, after marking
  // or anywhere else. This node carries one profile at a time
  // (maxFrameBytes plus the transmit callbacks), so "another
  // profile" in this simulation is the large-frame wiring below,
  // not a second simultaneous one.
  const a = new MeshNode({ name: "A", now, maxFrameBytes: 200 });
  const b = new MeshNode({ name: "B", now });
  linkNodes(a, b);
  const text = "x".repeat(20_000);
  const packet = a.sendText(b.nodeId, text);
  assert.ok(packet.toCbor().length > MAX_FRAGMENTED_PACKET_BYTES);
  assert.equal(packet.verify(), true);
  assert.equal(b.inbox.length, 0);
  assert.equal(a.isQueued(packet.packet_id), true);
  assert.equal(a.pending.length, 1);
  // A retry on the same profile is the same honest nothing: no
  // throw, nothing sent, the packet still queued.
  assert.deepEqual(a.retryPending(), []);
  assert.equal(a.pending.length, 1);
  assert.equal(b.inbox.length, 0);
  // With a large-frame profile wired in instead, the stored
  // packet goes out whole and is delivered.
  a.maxFrameBytes = null;
  assert.deepEqual(a.retryPending(), [packet.packet_id]);
  assert.equal(a.pending.length, 0);
  assert.equal(b.inbox.length, 1);
  assert.equal(b.inbox[0].text, text);

  // Relay and retry answer the same way. A wide origin puts a
  // 20,000-character unicast on the air; a 200-byte relay cannot
  // fragment it onward, so receive() stores it instead of
  // throwing, and its retry leaves it queued.
  const { node: origin, frames } = capturingNode({ name: "origin", now });
  const destination = new MeshNode({ name: "destination", now });
  origin.sendText(destination.nodeId, text);
  const { node: relay, frames: relayFrames } = capturingNode({
    name: "relay",
    now,
    maxFrameBytes: 200,
  });
  assert.equal(relay.receive(frames[0]), "stored");
  assert.equal(relayFrames.length, 0);
  assert.equal(relay.pending.length, 1);
  assert.deepEqual(relay.retryPending(), []);
  assert.equal(relay.pending.length, 1);
  // A broadcast relay keeps the existing relay rule: delivered
  // locally, not stored by the relay, and still no throw.
  origin.sendBroadcast(text);
  assert.equal(relay.receive(frames[1]), "relayed");
  assert.equal(relay.inbox.length, 1);
  assert.equal(relay.pending.length, 1); // only the unicast
  assert.equal(relayFrames.length, 0);

  // Inside the fragment cap but past a smaller custom frame's
  // 128 fragments is the same skipped profile, not a throw:
  // fragmentBytes itself still refuses both, as the check above
  // pins; the transmit path is what absorbs it.
  const { node: narrow, frames: narrowFrames } = capturingNode({
    name: "narrow",
    now,
    maxFrameBytes: 100,
  });
  const narrowPacket = narrow.sendText(b.nodeId, "x".repeat(14_000));
  assert.ok(narrowPacket.toCbor().length <= MAX_FRAGMENTED_PACKET_BYTES);
  assert.equal(narrowFrames.length, 0);
  assert.equal(narrow.isQueued(narrowPacket.packet_id), true);
});


// -- relay re-encode failure and pre-cap queues -----------------------
// A third party can validly sign a packet this node cannot send
// onward: no CBOR and no JSON spelling, a re-encoding past the
// receiver cap, or no JSON spelling for the store file. And a
// queue file written before the send-size caps can hold a packet
// nobody can receive. The oracle throughout is the declared cap
// (1,000,000 encoded bytes, SPEC section 2.2) and counted bytes,
// never the code under test saying what it did. Simulation only.

let hostileSeed = 0;
function signedHostile(sender, type, destination, payload, timestamp = "2026-12-07T12:00:00+00:00") {
  const seed = Buffer.alloc(16, ++hostileSeed);
  const packet = new Packet({
    type,
    packet_id: advanceProof(seed, 6).toString("hex"),
    origin: sender.nodeId,
    origin_pubkey: sender.signingPubkey,
    destination,
    ttl: 5,
    timestamp,
    payload,
    signature: null,
    ttl_proof: seed,
  });
  packet.signature = cryptoSign(
    null,
    packet.signingBytes(),
    sender._signingPrivateKey,
  );
  assert.equal(packet.verify(), true);
  return packet;
}

// The JSON frame of a packet carrying an Infinity extra field:
// 1e999 is a legal JSON number that parses to Infinity, and the
// signature covers the canonical "Infinity" spelling of it.
function infinityFrame(packet) {
  const placeholder = new Packet({
    ...packet,
    payload: JSON.parse(
      JSON.stringify(packet.payload, (_k, v) =>
        v instanceof CborFloat ? 123456789 : v,
      ),
    ),
  });
  return Buffer.from(
    placeholder.toJson().replace("123456789", "1e999"),
    "utf8",
  );
}

check("a packet with no wire spelling is dropped counted, never thrown", () => {
  const sender = new MeshNode({ name: "hostile sender" });
  const elsewhere = new MeshNode({ name: "elsewhere" });
  // (a) BROADCAST without category (no CBOR) plus Infinity (no
  // JSON): the delivery accounting itself once threw Malformed
  // out of receive().
  {
    const { node: r, frames: out } = capturingNode();
    const p = signedHostile(sender, "BROADCAST", "*", {
      text: "hi",
      x: new CborFloat(Infinity),
    });
    assert.equal(r.receive(infinityFrame(p)), "dropped");
    assert.equal(r.inbox.length, 0);
    assert.equal(out.length, 0);
    assert.equal(r.store.size, 0);
    assert.equal(r.undeliverableDropped, 1);
    // The node continues: a genuine packet right after delivers.
    const { node: a, frames } = capturingNode();
    a.sendText(r.nodeId, "still alive");
    assert.equal(r.receive(frames[0]), "delivered");
    assert.equal(r.inbox[0].text, "still alive");
  }
  // (b) Unicast relay, non-base64 envelope plus Infinity: the
  // relay re-encode once threw; now nothing partial goes out,
  // nothing is stored, and it is not reported relayed.
  {
    const { node: r, frames: out } = capturingNode();
    const p = signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: true,
      ephemeral_pubkey: "!!",
      nonce: "!!",
      ciphertext: "!!",
      x: new CborFloat(Infinity),
    });
    assert.equal(r.receive(infinityFrame(p)), "dropped");
    assert.equal(out.length, 0);
    assert.equal(r.store.size, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
  // (c) Plain TEXT plus Infinity, reaching nobody: the CBOR form
  // drops the extra field (lossy, so no spelling at all -- see
  // the faithful-spelling checks below) and the JSON store could
  // not hold it either; the store measurement once threw out of
  // receive().
  {
    const r = new MeshNode();
    r.transmit = () => 0;
    const p = signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: false,
      text: "hi",
      x: new CborFloat(Infinity),
    });
    assert.equal(r.receive(infinityFrame(p)), "dropped"); // not "stored"
    assert.equal(r.store.size, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
  // (d) The same unencodable unicast on a fragmenting profile:
  // dropped before any fragment, never a partial burst.
  {
    const { node: r, frames: out } = capturingNode({ maxFrameBytes: 200 });
    const p = signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: true,
      ephemeral_pubkey: "!!",
      nonce: "!!",
      ciphertext: "!!",
      x: new CborFloat(Infinity),
    });
    assert.equal(r.receive(infinityFrame(p)), "dropped");
    assert.equal(out.length, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
});

check("a relay re-encoding past the receiver cap is never emitted", () => {
  const sender = new MeshNode({ name: "wide sender" });
  const elsewhere = new MeshNode({ name: "elsewhere" });
  // Compact raw-UTF-8 JSON inside the cap (about 400,000 bytes);
  // the canonical spelling escapes every non-ASCII character to
  // six bytes and crosses 1,000,000. Counted bytes are the oracle.
  const text = "é".repeat(200_000);
  {
    const p = signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: true,
      ephemeral_pubkey: "!!",
      nonce: "!!",
      ciphertext: text,
    });
    const frame = Buffer.from(JSON.stringify(p.toDict()), "utf8");
    assert.ok(frame.length <= 1_000_000);
    assert.ok(Buffer.byteLength(p.toJson()) > 1_000_000);
    const { node: r, frames: out } = capturingNode();
    // Once: "relayed", a 1,200,593-byte frame counted reached by a
    // peer whose receiver cap drops it unread.
    assert.equal(r.receive(frame), "dropped");
    assert.equal(out.length, 0);
    assert.equal(r.store.size, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
  {
    // A broadcast copy was honestly delivered here — the frame
    // that arrived was inside the cap — and only its onward copy
    // is dropped, counted, never emitted.
    const p = signedHostile(sender, "BROADCAST", "*", { text });
    const frame = Buffer.from(JSON.stringify(p.toDict()), "utf8");
    assert.ok(frame.length <= 1_000_000);
    const { node: r, frames: out } = capturingNode();
    assert.equal(r.receive(frame), "delivered");
    assert.equal(r.inbox.length, 1);
    assert.equal(out.length, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
});

check("a pre-cap queue drops the undeliverable and keeps its neighbors", () => {
  const sender = new MeshNode({ name: "old sender" });
  const elsewhere = new MeshNode({ name: "elsewhere" });
  const dir = mkdtempSync(join(tmpdir(), "rmp-js-precap-"));
  const nowSeconds = Date.now() / 1000;
  const writeQueue = (name, entries) => {
    const path = join(dir, name);
    const obj = {};
    for (const [p, at] of entries)
      obj[`${p.origin}:${p.packet_id}`] = {
        destination: p.destination,
        packet: p.toDict(),
        stored_at: at,
        attempts: 0,
      };
    writeFileSync(path, canonicalJson(obj, true));
    return path;
  };
  const text = (body) =>
    signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: false,
      text: body,
    });
  const valid = text("valid neighbor");
  const big = text("x".repeat(1_100_000));
  assert.ok(big.toCbor().length > 1_000_000);

  // Oversized newest, a byte budget it alone exceeds: kept, it
  // was the protected entry and evicted the valid neighbor. Now
  // the valid packet survives, the drop counts as undeliverable (not
  // an eviction), and the file is written back without it.
  const path = writeQueue("q.json", [
    [valid, nowSeconds - 10],
    [big, nowSeconds - 5],
  ]);
  const store = new PacketStore({ path, maxBytes: 500_000 });
  assert.equal(store.size, 1);
  assert.equal(store.contains(valid.packet_id, sender.nodeId), true);
  assert.equal(store.contains(big.packet_id, sender.nodeId), false);
  assert.equal(store.undeliverableDropped, 1);
  assert.equal(store.evicted, 0);
  // Reload: it does not come back, and is not counted again.
  const reloaded = new PacketStore({ path, maxBytes: 500_000 });
  assert.equal(reloaded.size, 1);
  assert.equal(reloaded.undeliverableDropped, 0);
  // Retry through a node: only the valid packet goes out, once;
  // repeated sweeps transmit and report nothing more.
  const node = new MeshNode({ store: reloaded });
  const lens = [];
  node.transmit = (f) => (lens.push(f.length), 1);
  assert.deepEqual(node.retryPending(), [valid.packet_id]);
  assert.deepEqual(node.retryPending(), []);
  assert.equal(lens.length, 1);
  assert.ok(lens[0] <= 1_000_000);

  // The exact edge, by counted CBOR bytes: exactly 1,000,000 is
  // deliverable and kept, one byte past is dropped.
  const overhead = text("").toCbor().length;
  // A text header grows with the text; size from a large probe.
  const probe = text("x".repeat(900_000));
  const wideOverhead = probe.toCbor().length - 900_000;
  assert.ok(wideOverhead >= overhead);
  const exact = text("x".repeat(1_000_000 - wideOverhead));
  const past = text("x".repeat(1_000_001 - wideOverhead));
  assert.equal(exact.toCbor().length, 1_000_000);
  assert.equal(past.toCbor().length, 1_000_001);
  const edge = new PacketStore({
    path: writeQueue("edge.json", [
      [exact, nowSeconds - 10],
      [past, nowSeconds - 5],
    ]),
  });
  assert.equal(edge.contains(exact.packet_id, sender.nodeId), true);
  assert.equal(edge.contains(past.packet_id, sender.nodeId), false);
  assert.equal(edge.undeliverableDropped, 1);

  // Not the fragmented cap: a 20,000-byte general packet (past
  // 15,104) loads and sends whole, and a packet whose CBOR fits
  // while its canonical JSON escapes past the cap is kept too.
  const mid = text("x".repeat(20_000));
  const accented = text("é".repeat(300_000));
  assert.ok(mid.toCbor().length > MAX_FRAGMENTED_PACKET_BYTES);
  assert.ok(accented.toCbor().length <= 1_000_000);
  assert.ok(Buffer.byteLength(accented.toJson()) > 1_000_000);
  const kept = new PacketStore({
    path: writeQueue("kept.json", [
      [mid, nowSeconds - 10],
      [accented, nowSeconds - 5],
    ]),
  });
  assert.equal(kept.size, 2);
  assert.equal(kept.undeliverableDropped, 0);

  // A queue that never went through a load (handed to the store
  // directly): the first retry removes the undeliverable counted,
  // transmits nothing, reports nothing sent, and stays removed.
  const direct = new MeshNode();
  direct.store.add(big);
  direct.store.add(valid);
  const out = [];
  direct.transmit = (f) => (out.push(f.length), 1);
  assert.deepEqual(direct.retryPending(), [valid.packet_id]);
  assert.equal(direct.undeliverableDropped, 1);
  assert.equal(direct.store.size, 0);
  assert.deepEqual(direct.retryPending(), []);
  assert.equal(out.length, 1);
  assert.ok(out[0] <= 1_000_000);
});


// -- faithful spellings: a lossy re-encode is no spelling ------------
// Encoding can succeed and still produce a frame no receiver can
// accept: the per-type CBOR forms drop a newer sender's payload
// extra field, fill defaults a bare payload omitted, respell the
// timestamp through integer microseconds and turn a lone
// surrogate into U+FFFD -- all signed content. A relay emitting
// that frame counted a neighbor reached and the packet relayed
// while every receiver dropped it as invalid, out of
// store-and-forward too (measured Dec/2026, simulation: each
// shape below relayed to an empty inbox). Transmission now uses
// only a spelling proved faithful by round trip (encodePacket in
// rmp.mjs). The oracle is the signature itself -- the delivered
// packet's canonical signing bytes equal the signed packet's,
// and it verifies -- plus counted bytes against the declared
// caps, never the codec's own say-so. Simulation only.

check("lossy-CBOR packets relay intact in JSON, never as dead frames", () => {
  const sender = new MeshNode({ name: "newer sender" });
  // [name, type, payload for the destination, timestamp]
  const shapes = [
    ["extra TEXT field", "TEXT", { encrypted: false, text: "hi", future: 1 }],
    ["bare TEXT payload", "TEXT", { text: "hi" }],
    ["Z timestamp", "TEXT", { encrypted: false, text: "hi" }, "2026-12-07T12:00:00Z"],
    ["millisecond timestamp", "TEXT", { encrypted: false, text: "hi" }, "2026-12-07T12:00:00.123+00:00"],
    ["zero-fraction timestamp", "TEXT", { encrypted: false, text: "hi" }, "2026-12-07T12:00:00.000000+00:00"],
    ["+00 timestamp", "TEXT", { encrypted: false, text: "hi" }, "2026-12-07T12:00:00+00"],
    ["seven-digit fraction", "TEXT", { encrypted: false, text: "hi" }, "2026-12-07T12:00:00.1234567+00:00"],
    ["lone surrogate", "TEXT", { encrypted: false, text: "lone \ud800 x" }],
    ["extra LOCATION field", "LOCATION", { latitude: 1, longitude: 2, future: "x" }],
  ];
  for (const [name, type, payload, timestamp] of shapes) {
    const dest = new MeshNode();
    const relay = new MeshNode();
    linkNodes(relay, dest);
    const p = signedHostile(sender, type, dest.nodeId, payload, timestamp);
    // The shape really is the trap: its CBOR form either does not
    // exist or decodes to a packet whose signature verifies
    // nowhere. (Judged by the signature, not by a shape list.)
    let cbor = null;
    try {
      cbor = p.toCbor();
    } catch {}
    if (cbor !== null)
      assert.equal(Packet.fromBytes(cbor).verify(), false, name);
    assert.equal(relay.receive(Buffer.from(p.toJson(), "utf8")), "relayed", name);
    assert.equal(dest.inbox.length, 1, name);
    assert.equal(dest.inbox[0].packet.verify(), true, name);
    assert.ok(
      dest.inbox[0].packet.signingBytes().equals(p.signingBytes()),
      name,
    );
    assert.equal(relay.store.size, 0, name);
    assert.equal(relay.undeliverableDropped, 0, name);
  }
  // Broadcasts the same way: delivered here AND intact downstream.
  for (const [type, payload] of [
    ["SOS", { text: "s", future: 1 }],
    ["BROADCAST", { text: "b", category: "c", official: false, future: 1 }],
  ]) {
    const dest = new MeshNode();
    const relay = new MeshNode();
    linkNodes(relay, dest);
    const p = signedHostile(sender, type, "*", payload);
    assert.equal(Packet.fromBytes(p.toCbor()).verify(), false, type);
    assert.equal(relay.receive(Buffer.from(p.toJson(), "utf8")), "relayed", type);
    assert.equal(relay.inbox.length, 1, type);
    assert.equal(dest.inbox.length, 1, type);
    assert.ok(dest.inbox[0].packet.signingBytes().equals(p.signingBytes()), type);
  }
});

check("no faithful spelling in the cap: dropped counted; too big for the profile: queued", () => {
  const sender = new MeshNode({ name: "hostile sender" });
  const elsewhere = new MeshNode({ name: "elsewhere" });
  // (a) Infinity extra field with a neighbor in range: CBOR is
  // lossy, JSON does not exist. Once: "relayed", one dead frame
  // counted reached. Now nothing goes out and the drop counts.
  {
    const { node: r, frames: out } = capturingNode();
    const p = signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: false,
      text: "hi",
      x: new CborFloat(Infinity),
    });
    assert.equal(r.receive(infinityFrame(p)), "dropped");
    assert.equal(out.length, 0);
    assert.equal(r.store.size, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
  // (b) Lossy CBOR inside the cap, faithful JSON past it, by
  // counted bytes: the compact raw-UTF-8 frame that arrived was
  // inside 1,000,000, its CBOR form is too -- and verifies
  // nowhere -- while the canonical JSON that carries the extra
  // field escapes past the cap. Undeliverable, not relayed.
  const accented = "é".repeat(300_000);
  {
    const p = signedHostile(sender, "TEXT", elsewhere.nodeId, {
      encrypted: false,
      text: accented,
      future: 1,
    });
    const frame = Buffer.from(JSON.stringify(p.toDict()), "utf8");
    assert.ok(frame.length <= 1_000_000);
    assert.ok(p.toCbor().length <= 1_000_000);
    assert.equal(Packet.fromBytes(p.toCbor()).verify(), false);
    assert.ok(Buffer.byteLength(p.toJson()) > 1_000_000);
    const { node: r, frames: out } = capturingNode();
    assert.equal(r.receive(frame), "dropped");
    assert.equal(out.length, 0);
    assert.equal(r.store.size, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
  // (c) The same shape as a broadcast was honestly delivered
  // here -- the frame that arrived was inside the cap -- and only
  // its onward copy is dropped, counted, never emitted.
  {
    const p = signedHostile(sender, "BROADCAST", "*", {
      text: accented,
      category: "c",
      official: false,
      future: 1,
    });
    const frame = Buffer.from(JSON.stringify(p.toDict()), "utf8");
    assert.ok(frame.length <= 1_000_000);
    const { node: r, frames: out } = capturingNode();
    assert.equal(r.receive(frame), "delivered");
    assert.equal(r.inbox.length, 1);
    assert.equal(out.length, 0);
    assert.equal(r.undeliverableDropped, 1);
  }
  // (d) A faithful spelling exists but this profile cannot carry
  // it: JSON past the 15,104-byte fragmented bound on a 200-byte
  // profile queues honestly (not dropped, not counted), and the
  // retry delivers it intact once a large-frame profile is the
  // one wired in.
  {
    const dest = new MeshNode();
    const r = new MeshNode({ maxFrameBytes: 200 });
    const out = [];
    r.transmit = (f) => (out.push(f), 1);
    const p = signedHostile(sender, "TEXT", dest.nodeId, {
      encrypted: false,
      text: "x".repeat(20_000),
      future: 1,
    });
    assert.ok(Buffer.byteLength(p.toJson()) > MAX_FRAGMENTED_PACKET_BYTES);
    assert.ok(Buffer.byteLength(p.toJson()) <= 1_000_000);
    assert.equal(r.receive(Buffer.from(p.toJson(), "utf8")), "stored");
    assert.equal(out.length, 0); // never a partial burst
    assert.equal(r.undeliverableDropped, 0);
    r.maxFrameBytes = null;
    linkNodes(r, dest);
    assert.deepEqual(r.retryPending(), [p.packet_id]);
    assert.equal(dest.inbox.length, 1);
    assert.ok(dest.inbox[0].packet.signingBytes().equals(p.signingBytes()));
    assert.equal(dest.inbox[0].packet.verify(), true);
  }
});

await checkAsync("relay repair fragments the faithful JSON, not a lossy twin", async () => {
  // The repair line of the CBOR check above, with a hand-built
  // packet whose CBOR form drops a signed extra field: the
  // reliable send, the relay and the downstream repair must all
  // fragment the JSON spelling, or the destination rejects the
  // reassembly whole and the lost fragment is never repaired.
  let dropped = false;
  const { a, d, relayed } = relayRepairLine((fragment) => {
    if (fragment.index === 2 && !dropped) {
      dropped = true;
      return true;
    }
    return false;
  });
  const p = signedHostile(a, "TEXT", d.nodeId, {
    encrypted: false,
    text: LONG_TEXT,
    future: 1,
  });
  assert.equal(Packet.fromBytes(p.toCbor()).verify(), false);
  const result = await a.sendReliable(p, { ackWaitMs: 0 });
  assert.equal(dropped, true, "the downstream loss really happened");
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 2);
  assert.equal(d.inbox.length, 1);
  assert.equal(d.inbox[0].text, LONG_TEXT);
  assert.ok(d.inbox[0].packet.signingBytes().equals(p.signingBytes()));
  // What crossed the relay really was JSON, fragment 2 twice
  // (the lost original plus exactly one repair), the rest once.
  const first = relayed.find((fragment) => fragment.index === 0);
  assert.equal(first.chunk[0], 0x7b); // "{"
  for (let index = 0; index < relayed[0].total; index++)
    assert.equal(
      relayed.filter((fragment) => fragment.index === index).length,
      index === 2 ? 2 : 1,
      `relay transmissions of fragment ${index}`,
    );
});

await checkAsync("hand-built reliable: no spelling refused plainly, nothing tracked", async () => {
  const dest = new MeshNode();
  const { node: a, frames } = capturingNode({ maxFrameBytes: 200 });
  const long = { encrypted: false, text: "x".repeat(600) };
  // A free-form packet_id no decoder's ttl_proof check accepts:
  // once seven dead fragments tracked, then stored. Now a clear
  // error before anything is sent, tracked, marked or stored.
  const genuine = signedHostile(a, "TEXT", dest.nodeId, long);
  const free = new Packet({ ...genuine, packet_id: "not-a-real-id" });
  free.signature = cryptoSign(null, free.signingBytes(), a._signingPrivateKey);
  await assert.rejects(
    () => a.sendReliable(free, { ackWaitMs: 0 }),
    /no wire spelling that carries it whole/,
  );
  // A non-finite extra field: lossy CBOR, no JSON, same refusal.
  const infinite = signedHostile(a, "TEXT", dest.nodeId, {
    ...long,
    x: new CborFloat(Infinity),
  });
  await assert.rejects(
    () => a.sendReliable(infinite, { ackWaitMs: 0 }),
    /no wire spelling that carries it whole/,
  );
  assert.equal(frames.length, 0);
  assert.equal(a._ackTracker.size, 0);
  assert.equal(a.store.size, 0);
  // A free-form destination still has a faithful JSON spelling,
  // but no fragment header can name it: best-effort, queued
  // honestly on the fragmenting profile (never truncated-hex
  // fragment headers counted reached), whole on a large frame.
  const elsewhere = signedHostile(a, "TEXT", "somewhere-else", long);
  const result = await a.sendReliable(elsewhere, { ackWaitMs: 0 });
  assert.match(result.note, /not canonical hex/);
  assert.equal(frames.length, 0);
  assert.equal(a.store.size, 1);
  a.maxFrameBytes = null;
  assert.deepEqual(a.retryPending(), [elsewhere.packet_id]);
  assert.equal(frames.length, 1);
  assert.equal(Packet.fromBytes(frames[0]).verify(), true);
  assert.ok(
    Packet.fromBytes(frames[0]).signingBytes().equals(elsewhere.signingBytes()),
  );
  // Originated, the same trap in miniature: a lone surrogate
  // delivers exactly as typed (JSON), and a text of them answers
  // to its faithful JSON size -- past the cap refused, where the
  // lossy CBOR measure once admitted it.
  const { node: b } = capturingNode();
  const c = new MeshNode();
  linkNodes(b, c);
  b.sendText(c.nodeId, "lone \ud800 x");
  assert.equal(c.inbox.length, 1);
  assert.equal(c.inbox[0].text, "lone \ud800 x");
  assert.throws(
    () => b.sendText(c.nodeId, "\ud800".repeat(200_000)),
    /over the 1000000-byte limit/,
  );
});

await checkAsync("a lossy-CBOR packet crosses TCP intact", async () => {
  // TCP sends whatever frame the node hands its transmit
  // callback, so the faithful spelling is the node's job there
  // too: an extra-field packet relayed over a real loopback
  // socket arrives verifiable, not counted reached and dropped.
  const sender = new MeshNode();
  const relay = new MeshNode();
  const dest = new MeshNode();
  const relayLink = new TcpNodeLink(relay);
  const destLink = new TcpNodeLink(dest);
  try {
    await destLink.listen(0);
    relayLink.addPeer(destLink.port, dest.nodeId);
    const p = signedHostile(sender, "TEXT", dest.nodeId, {
      encrypted: false,
      text: "over tcp",
      future: 1,
    });
    assert.equal(Packet.fromBytes(p.toCbor()).verify(), false);
    assert.equal(relay.receive(Buffer.from(p.toJson(), "utf8")), "relayed");
    await relayLink.settled();
    for (let i = 0; i < 200 && dest.inbox.length === 0; i++)
      await new Promise((resolve) => setTimeout(resolve, 5));
    assert.equal(dest.inbox.length, 1);
    assert.equal(dest.inbox[0].text, "over tcp");
    assert.ok(dest.inbox[0].packet.signingBytes().equals(p.signingBytes()));
  } finally {
    await relayLink.stop();
    await destLink.stop();
  }
});

check("a pre-cap queue is judged by the faithful spelling", () => {
  const sender = new MeshNode({ name: "old sender" });
  const elsewhere = new MeshNode({ name: "elsewhere" });
  const dir = mkdtempSync(join(tmpdir(), "rmp-js-faithful-"));
  const nowSeconds = Date.now() / 1000;
  const writeQueue = (name, entries) => {
    const path = join(dir, name);
    const obj = {};
    for (const [p, at] of entries)
      obj[`${p.origin}:${p.packet_id}`] = {
        destination: p.destination,
        packet: p.toDict(),
        stored_at: at,
        attempts: 0,
      };
    writeFileSync(path, canonicalJson(obj, true));
    return path;
  };
  const valid = signedHostile(sender, "TEXT", elsewhere.nodeId, {
    encrypted: false,
    text: "valid neighbor",
  });
  // Lossy CBOR inside the cap, faithful JSON past it (counted
  // bytes below): undeliverable, however compact the dead frame.
  const lossy = signedHostile(sender, "TEXT", elsewhere.nodeId, {
    encrypted: false,
    text: "é".repeat(300_000),
    future: 1,
  });
  // The converse: JSON past the cap, CBOR carrying it whole
  // inside it -- exactly what the send caps admit, and kept.
  const cborFits = signedHostile(sender, "TEXT", elsewhere.nodeId, {
    encrypted: false,
    text: "é".repeat(300_000),
  });
  // Few bytes, past the 1,024-entry wire cap in either encoding:
  // no receiver's decoder accepts it, so the queue must not.
  const manyEntries = signedHostile(sender, "ACK", elsewhere.nodeId, {
    x: new Array(1_100).fill(0),
  });
  assert.ok(lossy.toCbor().length <= 1_000_000);
  assert.equal(Packet.fromBytes(lossy.toCbor()).verify(), false);
  assert.ok(Buffer.byteLength(lossy.toJson()) > 1_000_000);
  assert.ok(cborFits.toCbor().length <= 1_000_000);
  assert.equal(Packet.fromBytes(cborFits.toCbor()).verify(), true);
  assert.ok(Buffer.byteLength(cborFits.toJson()) > 1_000_000);
  assert.throws(() => Packet.fromBytes(manyEntries.toCbor()));
  assert.throws(() => Packet.fromBytes(Buffer.from(manyEntries.toJson(), "utf8")));

  const path = writeQueue("q.json", [
    [valid, nowSeconds - 30],
    [cborFits, nowSeconds - 20],
    [lossy, nowSeconds - 10], // newest but one: protected, once
    [manyEntries, nowSeconds - 5],
  ]);
  const store = new PacketStore({ path });
  assert.equal(store.size, 2);
  assert.equal(store.contains(valid.packet_id, sender.nodeId), true);
  assert.equal(store.contains(cborFits.packet_id, sender.nodeId), true);
  assert.equal(store.contains(lossy.packet_id, sender.nodeId), false);
  assert.equal(store.contains(manyEntries.packet_id, sender.nodeId), false);
  assert.equal(store.undeliverableDropped, 2);
  assert.equal(store.evicted, 0);
  const reloaded = new PacketStore({ path });
  assert.equal(reloaded.size, 2);
  assert.equal(reloaded.undeliverableDropped, 0);

  // A queue that never went through a load: the first retry
  // removes the lossy-oversized packet counted, transmits
  // nothing for it, and its valid neighbor still goes out.
  const direct = new MeshNode();
  direct.store.add(lossy);
  direct.store.add(valid);
  const out = [];
  direct.transmit = (f) => (out.push(Buffer.from(f)), 1);
  assert.deepEqual(direct.retryPending(), [valid.packet_id]);
  assert.equal(direct.undeliverableDropped, 1);
  assert.equal(direct.store.size, 0);
  assert.equal(out.length, 1);
  assert.equal(Packet.fromBytes(out[0]).verify(), true);
});

console.log(`\n${checks} checks passed`);
