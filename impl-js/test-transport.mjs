// Transport suite for the JavaScript implementation
// (impl-js/transport.mjs): the emulated medium (profiles, range,
// size cap, offline, per-pair loss, delivery records, rotation
// re-keying) and real loopback TCP between two JavaScript nodes
// (beacons, automatic E2EE, dead-peer queueing and recovery).
// The medium is simulation; the TCP exchange is real sockets on
// 127.0.0.1. Neither is a radio. Cross-implementation TCP with
// the Python reference lives in tests/test_js_interop.py.
//
// Run: node impl-js/test-transport.mjs   (exit 0 = all checks passed)

import assert from "node:assert/strict";
import { connect } from "node:net";

import { MeshNode } from "./node.mjs";
import {
  BLE,
  LORA,
  LOOPBACK,
  LoopbackTcpTransport,
  MAX_TCP_CONNECTIONS,
  MAX_TCP_FRAME_BYTES,
  SimulatedMedium,
  TCP_FRAME_DEADLINE_MS,
  TCP_STALL_TIMEOUT_MS,
  TcpNodeLink,
  WIFI_DIRECT,
  profileByName,
} from "./transport.mjs";

let checks = 0;
async function check(name, fn) {
  await fn();
  checks++;
  console.log(`ok ${checks} - ${name}`);
}

const LOSSLESS_BLE = { ...BLE, lossRate: 0 };

async function waitFor(condition, message) {
  const deadline = Date.now() + 5_000;
  while (!condition()) {
    assert.ok(Date.now() < deadline, message);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

// A raw client socket, for speaking (or mis-speaking) the framing
// by hand: drip-feeding bytes, oversized headers.
function rawClient(port) {
  const socket = connect({ host: "127.0.0.1", port });
  socket.on("error", () => {});
  const closed = new Promise((resolve) => socket.once("close", resolve));
  const connected = new Promise((resolve) => socket.once("connect", resolve));
  return { socket, closed, connected };
}

function headerFor(length) {
  const header = Buffer.alloc(4);
  header.writeUInt32BE(length, 0);
  return header;
}

await check("profiles match SPEC section 6 and resolve by name", () => {
  assert.equal(WIFI_DIRECT.rangeMeters, 100);
  assert.equal(BLE.maxPayloadBytes, 512);
  assert.equal(LORA.rangeMeters, 3000);
  assert.equal(LORA.maxPayloadBytes, 200);
  assert.equal(LOOPBACK.lossRate, 0);
  assert.equal(profileByName("ble"), BLE);
  assert.equal(profileByName("nope"), null);
});

await check("medium: range, size, offline and loss are recorded honestly", () => {
  const medium = new SimulatedMedium({ seed: 7 });
  medium.register("a", 0, 0);
  medium.register("near", 10, 0);
  medium.register("far", 500, 0);
  assert.deepEqual(medium.neighborsOf("a", BLE), ["near"]);
  // In range and small enough: reached (lossless profile).
  assert.deepEqual([...medium.transmit("a", LOSSLESS_BLE, Buffer.from("hi"), "p1")], ["near"]);
  // Too large for BLE's 512-byte cap: nobody, with the reason recorded.
  assert.equal(medium.transmit("a", LOSSLESS_BLE, Buffer.alloc(600), "p2").size, 0);
  // Offline nodes receive nothing.
  medium.setOnline("near", false);
  assert.equal(medium.transmit("a", LOSSLESS_BLE, Buffer.from("hi"), "p3").size, 0);
  medium.setOnline("near", true);
  // A per-pair loss of 1.0 always loses; clearing it restores delivery.
  medium.setLinkLoss("a", "near", 1.0);
  assert.equal(medium.transmit("a", LOSSLESS_BLE, Buffer.from("hi"), "p4").size, 0);
  assert.throws(() => medium.setLinkLoss("a", "near", 1.5), RangeError);
  medium.setLinkLoss("a", "near", 0);
  assert.equal(medium.transmit("a", LOSSLESS_BLE, Buffer.from("hi"), "p5").size, 1);
  const reasons = medium.deliveries.filter((d) => !d.delivered).map((d) => d.reason);
  assert.ok(reasons.includes("out of range"));
  assert.ok(reasons.includes("packet too large for the transport"));
  assert.ok(reasons.includes("node offline"));
  assert.ok(reasons.includes("lost (simulated loss)"));
  assert.deepEqual(medium.pathFor("p1"), [
    { fromNode: "a", toNode: "near", transport: "ble" },
  ]);
  // Directed form reaches only its target.
  assert.deepEqual(
    [...medium.transmitTo("a", WIFI_DIRECT, Buffer.from("hi"), "far", "p6")],
    [], // 500 m is out of Wi-Fi Direct range; loss never gets a say
  );
  assert.equal(medium.transmitTo("a", LOSSLESS_BLE, Buffer.from("hi"), "near", "p7").size, 1);
});

await check("medium: same seed reproduces the same loss draw", () => {
  const run = () => {
    const medium = new SimulatedMedium({ seed: 42 });
    medium.register("a", 0, 0);
    medium.register("b", 10, 0);
    let reached = 0;
    for (let i = 0; i < 200; i++)
      reached += medium.transmit("a", BLE, Buffer.from("x")).size;
    return reached;
  };
  assert.equal(run(), run());
  const reached = run();
  assert.ok(reached > 150 && reached < 200, `BLE 5% loss over 200: ${reached}`);
});

await check("attached nodes: beacons and encrypted text cross the emulated BLE medium", () => {
  const medium = new SimulatedMedium({ seed: 1 });
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const c = new MeshNode({ name: "C" });
  medium.attach(a, LOSSLESS_BLE, 0, 0);
  medium.attach(b, LOSSLESS_BLE, 20, 0);
  medium.attach(c, LOSSLESS_BLE, 200, 0); // out of BLE range of both
  a.sendBeacon();
  b.sendBeacon();
  assert.deepEqual([...a.neighbors.keys()], [b.nodeId]);
  assert.deepEqual([...b.neighbors.keys()], [a.nodeId]);
  const packet = a.sendText(b.nodeId, "hello over emulated BLE");
  assert.equal(packet.payload.encrypted, true);
  assert.equal(b.inbox.at(-1).text, "hello over emulated BLE");
  assert.equal(c.inbox.length, 0);
  // A send nobody can hear is queued, not believed delivered; when
  // the isolated node walks into range and hears a new neighbor,
  // the queue retries and lands.
  const d = new MeshNode({ name: "D" });
  medium.attach(d, LOSSLESS_BLE, 500, 0);
  const queued = d.sendText(a.nodeId, "queued until in range", {
    recipientEncKey: a.encryptionPubkey,
  });
  assert.equal(d.pending.length, 1);
  assert.equal(a.inbox.length, 0);
  medium.setPosition(d.nodeId, 15, 0);
  a.sendBeacon(); // new neighbor at D -> retryPending
  assert.equal(d.pending.length, 0);
  assert.equal(a.inbox.at(-1).text, "queued until in range");
  assert.equal(a.inbox.at(-1).packet.packet_id, queued.packet_id);
});

await check("attached node keeps working across key rotation", () => {
  const medium = new SimulatedMedium({ seed: 2 });
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  medium.attach(a, LOSSLESS_BLE, 0, 0);
  medium.attach(b, LOSSLESS_BLE, 10, 0);
  a.sendBeacon();
  b.sendBeacon();
  const oldId = a.nodeId;
  a.rotateIdentity();
  assert.notEqual(a.nodeId, oldId);
  // B followed the rotation announcement through the medium...
  assert.equal(b.resolve(oldId), a.nodeId);
  // ...and A still transmits under its new address (the medium
  // re-keyed the registration instead of stranding it).
  a.sendBeacon();
  assert.ok(b.neighbors.has(a.nodeId));
  const packet = b.sendText(oldId, "to the retired address");
  assert.equal(packet.payload.encrypted, true);
  assert.equal(a.inbox.at(-1).text, "to the retired address");
});

await check("loopback TCP: two JS nodes beacon, learn keys and exchange encrypted text", async () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const linkA = new TcpNodeLink(a);
  const linkB = new TcpNodeLink(b);
  try {
    const portA = await linkA.listen(0);
    const portB = await linkB.listen(0);
    assert.ok(portA > 0 && portB > 0 && portA !== portB);
    linkA.addPeer(portB, b.nodeId);
    linkB.addPeer(portA, a.nodeId);
    a.sendBeacon();
    b.sendBeacon();
    await linkA.settled();
    await linkB.settled();
    // Delivery is asynchronous; wait for both neighbor tables.
    const deadline = Date.now() + 5_000;
    while (a.neighbors.size === 0 || b.neighbors.size === 0) {
      assert.ok(Date.now() < deadline, "beacons never crossed TCP");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.ok(a.knownEncryptionKey(b.nodeId).equals(b.encryptionPubkey));
    assert.ok(b.knownEncryptionKey(a.nodeId).equals(a.encryptionPubkey));
    const packet = a.sendText(b.nodeId, "hello over real loopback TCP");
    assert.equal(packet.payload.encrypted, true);
    await linkA.settled();
    while (b.inbox.length === 0) {
      assert.ok(Date.now() < deadline, "text never crossed TCP");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(b.inbox.at(-1).text, "hello over real loopback TCP");
    // Directed send to a labelled peer, and to an unknown id.
    assert.equal(await linkA.sendTo(b.nodeId, Buffer.from("not a frame")), true);
    assert.equal(await linkA.sendTo("0".repeat(64), Buffer.from("x")), false);
  } finally {
    await linkA.stop();
    await linkB.stop();
  }
});

await check("loopback TCP: dead peer queues instead of believing, recovery retries", async () => {
  const a = new MeshNode({ name: "A" });
  const b = new MeshNode({ name: "B" });
  const linkA = new TcpNodeLink(a);
  const linkB = new TcpNodeLink(b);
  try {
    const portB = await linkB.listen(0);
    await linkB.stop(); // B is down; its port now refuses
    linkA.addPeer(portB, b.nodeId);
    // First send still counts the peer (not known down yet)...
    a.sendText(b.nodeId, "first", { recipientEncKey: b.encryptionPubkey });
    await linkA.settled();
    assert.equal(linkA.sendFailures, 1);
    // ...the next one knows the peer is down, so the node queues.
    a.sendText(b.nodeId, "queued while B is down", {
      recipientEncKey: b.encryptionPubkey,
    });
    await linkA.settled();
    assert.equal(a.pending.length, 1);
    assert.equal(b.inbox.length, 0);
    // B comes back on the same port; the next transmission probes
    // it, succeeds, and the queued packet is retried automatically.
    await linkB.listen(portB);
    a.sendBeacon();
    await linkA.settled();
    const deadline = Date.now() + 5_000;
    while (b.inbox.length < 1) {
      assert.ok(Date.now() < deadline, "queued packet never retried");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(a.pending.length, 0);
    assert.equal(b.inbox.at(-1).text, "queued while B is down");
  } finally {
    await linkA.stop();
    await linkB.stop();
  }
});

await check("loopback TCP: giant frames and non-loopback peers are refused", async () => {
  const received = [];
  const transport = new LoopbackTcpTransport((frame) => received.push(frame), {
    maxFrameBytes: 16,
  });
  try {
    const port = await transport.start();
    assert.equal(await LoopbackTcpTransport.send(port, Buffer.from("small")), true);
    assert.equal(await LoopbackTcpTransport.send(port, Buffer.alloc(100)), true);
    await new Promise((resolve) => setTimeout(resolve, 50));
    // The oversized frame was dropped at the cap; only "small" arrived.
    assert.deepEqual(received.map((f) => f.toString()), ["small"]);
    assert.throws(
      () => LoopbackTcpTransport.send(port, Buffer.from("x"), { host: "192.0.2.1" }),
      RangeError,
    );
  } finally {
    await transport.stop();
  }
});

await check("loopback TCP: frame cap, connection cap and timeout constants", () => {
  assert.equal(MAX_TCP_FRAME_BYTES, 1_000_000);
  assert.equal(MAX_TCP_CONNECTIONS, 64);
  assert.equal(TCP_STALL_TIMEOUT_MS, 5_000);
  assert.equal(TCP_FRAME_DEADLINE_MS, 30_000);
});

await check("loopback TCP: invalid frameDeadlineMs is rejected", () => {
  for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY])
    assert.throws(
      () => new LoopbackTcpTransport(() => {}, { frameDeadlineMs: bad }),
      RangeError,
      `frameDeadlineMs=${bad}`,
    );
  assert.throws(
    () => new LoopbackTcpTransport(() => {}, { frameDeadlineMs: "30000" }),
    TypeError,
  );
});

await check("loopback TCP: a byte drip cannot outlive the frame deadline", async () => {
  const received = [];
  const transport = new LoopbackTcpTransport((frame) => received.push(frame), {
    stallTimeoutMs: 500, // the drip below never stalls this long
    frameDeadlineMs: 350,
  });
  try {
    const port = await transport.start();
    const { socket, closed, connected } = rawClient(port);
    const started = Date.now();
    await connected;
    socket.write(headerFor(100)); // a 100-byte frame that never completes
    const drip = setInterval(() => socket.write(Buffer.from("x")), 100);
    try {
      await Promise.race([
        closed,
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error("drip connection never dropped")), 5_000),
        ),
      ]);
    } finally {
      clearInterval(drip);
      socket.destroy();
    }
    const elapsed = Date.now() - started;
    // Dropped around the 350 ms deadline despite activity every
    // 100 ms — the stall timeout (500 ms) alone would never fire.
    assert.ok(elapsed >= 300, `dropped too early: ${elapsed} ms`);
    assert.ok(elapsed < 2_000, `dropped too late: ${elapsed} ms`);
    assert.equal(received.length, 0);
    // The server is unharmed: a well-behaved frame still lands.
    assert.equal(await LoopbackTcpTransport.send(port, Buffer.from("after")), true);
    await waitFor(() => received.length === 1, "good frame never arrived");
    assert.equal(received[0].toString(), "after");
  } finally {
    await transport.stop();
  }
});

await check("loopback TCP: a header over the 1 MB cap destroys the connection", async () => {
  const received = [];
  const transport = new LoopbackTcpTransport((frame) => received.push(frame));
  try {
    const port = await transport.start();
    const { socket, closed, connected } = rawClient(port);
    await connected;
    socket.write(headerFor(1_000_001));
    await Promise.race([
      closed,
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("oversized connection never dropped")), 5_000),
      ),
    ]);
    socket.destroy();
    assert.equal(received.length, 0);
  } finally {
    await transport.stop();
  }
});

await check("loopback TCP: an exactly-1 MB frame is delivered intact", async () => {
  const received = [];
  const transport = new LoopbackTcpTransport((frame) => received.push(frame));
  try {
    const port = await transport.start();
    const frame = Buffer.alloc(1_000_000);
    for (let i = 0; i < frame.length; i++) frame[i] = i % 251;
    assert.equal(await LoopbackTcpTransport.send(port, frame), true);
    await waitFor(() => received.length === 1, "1 MB frame never arrived");
    assert.equal(received[0].length, 1_000_000);
    assert.ok(received[0].equals(frame), "1 MB frame arrived corrupted");
  } finally {
    await transport.stop();
  }
});

await check("transport errors bound an untrusted token at 64 characters", async () => {
  // Short values spelled exactly as always; past 64 characters
  // the token keeps its first 64 and names the true total. The
  // profile token is its whole JSON spelling, quotes included:
  // {"name":" plus 100 letters plus "} is 111 characters, of
  // which the first 64 are the 9-character opening and 55 letters.
  const medium = new SimulatedMedium();
  assert.throws(() => medium.setLinkLoss("a", "b", 1.5), {
    message: "loss rate must be between 0 and 1, got 1.5",
  });
  assert.throws(() => medium.setLinkLoss("a", "b", "l".repeat(70)), {
    message:
      "loss rate must be between 0 and 1, got " +
      "l".repeat(64) +
      "... (70 characters total)",
  });
  assert.throws(() => medium.neighborsOf("a", { name: "p".repeat(100) }), {
    message:
      'invalid transport profile: {"name":"' +
      "p".repeat(55) +
      "... (111 characters total)",
  });
  assert.throws(
    () => LoopbackTcpTransport.send(1, Buffer.from("x"), { host: "192.0.2.1" }),
    { message: "loopback transport refuses non-loopback host: 192.0.2.1" },
  );
  assert.throws(
    () =>
      LoopbackTcpTransport.send(1, Buffer.from("x"), { host: "h".repeat(70) }),
    {
      message:
        "loopback transport refuses non-loopback host: " +
        "h".repeat(64) +
        "... (70 characters total)",
    },
  );
});

await check("loopback TCP: a cap-sized packet crosses in CBOR, never lost as oversized JSON", async () => {
  // The node encodes before the transport sees a frame, and
  // encodePacket is CBOR-first for every canonical packet, so a
  // packet at exactly the 1,000,000-byte CBOR send cap (whose JSON
  // spelling is past the TCP frame cap) must cross real loopback
  // TCP whole -- the JavaScript half of the Python reference's
  // TCP CBOR fallback, proved here rather than assumed.
  const now = () => 1_700_000_000_000;
  const b = new MeshNode({ name: "B", now });
  const probe = new MeshNode({ name: "probe", now });
  probe.transmit = () => 1;
  const overhead =
    probe.sendText(b.nodeId, "x".repeat(900_000)).toCbor().length - 900_000;
  const exactText = "x".repeat(1_000_000 - overhead);
  const a = new MeshNode({ name: "A", now });
  const linkA = new TcpNodeLink(a);
  const linkB = new TcpNodeLink(b);
  try {
    await linkA.listen(0);
    const portB = await linkB.listen(0);
    linkA.addPeer(portB, b.nodeId);
    const packet = a.sendText(b.nodeId, exactText);
    assert.equal(packet.toCbor().length, 1_000_000);
    assert.ok(
      Buffer.byteLength(packet.toJson(), "utf8") > 1_000_000,
      "JSON spelling must be past the frame cap for this check to mean anything",
    );
    await linkA.settled();
    await waitFor(() => b.inbox.length === 1, "cap-sized packet never crossed TCP");
    assert.equal(b.inbox[0].text, exactText);
    assert.equal(a.pending.length, 0);
  } finally {
    await linkA.stop();
    await linkB.stop();
  }
});

console.log(`\n${checks} transport checks passed`);
