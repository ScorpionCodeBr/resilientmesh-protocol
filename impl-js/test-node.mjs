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
import {
  Packet,
  decodeAck,
  decodeFragment,
  decodeRevocation,
  decodeRotation,
  encodeCbor,
  encodeFragment,
  encodeRevocation,
  encodeRotation,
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
  // A malformed ACK is invalid; a signed frame type this node does
  // not handle is dropped, not relayed.
  const ackFrame = encodeCbor(new Map([[1, "RMP-ACK"]]));
  assert.equal(b.receive(ackFrame), "invalid");
  const routeFrame = encodeCbor(new Map([[1, "RMP-ROUTE"]]));
  assert.equal(b.receive(routeFrame), "dropped");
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
  void bOut;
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
  const { node: a, frames } = capturingNode({ name: "A" });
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

console.log(`\n${checks} checks passed`);
