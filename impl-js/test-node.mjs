// Node-behavior suite for the JavaScript implementation
// (impl-js/node.mjs): beacons and neighbor discovery, automatic
// E2EE, controlled-flooding relay, deduplication, TTL handling,
// forged/replayed frame rejection, SOS broadcast, fragment
// reassembly on receive, rate limiting, inbox/queue caps and
// store-and-forward — all in simulation over the in-memory link
// helper, no radio involved. Cross-implementation exchange with
// the Python reference lives in tests/test_js_interop.py.
//
// Run: node impl-js/test-node.mjs   (exit code 0 = all checks passed)

import assert from "node:assert/strict";

import { MeshNode, linkNodes } from "./node.mjs";
import { Packet, encodeCbor, encodeFragment } from "./rmp.mjs";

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

// The same signed packet at a different TTL (TTL is outside the
// signature, so relays — and these tests — can rewrite it).
function withTtl(frame, ttl) {
  const packet = Packet.fromBytes(frame);
  return new Packet({ ...packet, ttl }).toCbor();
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
  // A signed frame type this node does not handle is dropped, not relayed.
  const ackFrame = encodeCbor(new Map([[1, "RMP-ACK"]]));
  assert.equal(b.receive(ackFrame), "dropped");
  assert.equal(b.inbox.length, 0);
  assert.equal(out.length, 0); // no reply to any of it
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

console.log(`\n${checks} checks passed`);
