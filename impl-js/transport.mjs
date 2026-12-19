// ResilientMesh Protocol (RMP) — JavaScript transports (SPEC
// section 6), mirroring rmp/transports.py and impl-rs/src/
// transport.rs. Two kinds, kept honestly apart:
//
// * SimulatedMedium is an EMULATION of a radio medium — positions,
//   range, latency, loss and online/offline state drawn from the
//   same profiles as the Python reference. It never touches a
//   radio; a delivery here is simulation, not a field result. The
//   random draw is a seeded mulberry32, deterministic per seed like
//   Python's, but the sequence is not Python's (or Rust's) — the
//   same seed reproduces a JavaScript run, not a Python one.
// * LoopbackTcpTransport is REAL: a TCP server on 127.0.0.1
//   speaking the Python framing (4-byte big-endian length + frame,
//   one connection per send), so a JavaScript node and a Python
//   node on the same computer exchange frames over real sockets.
//   TcpNodeLink wires it to a MeshNode. Loopback only — this binds
//   no external interface, refuses non-loopback peers, and is not
//   a radio.
//
// Hardening, matching the Rust transport where the Python
// reference is silent: a received TCP frame is capped at
// MAX_TCP_FRAME_BYTES (the largest legitimate packet; control
// frames are far smaller), at most MAX_TCP_CONNECTIONS
// connections are handled at once, a connection that stalls
// mid-frame is dropped after a timeout, and each frame must
// complete within TCP_FRAME_DEADLINE_MS of the previous one (or
// of connecting) no matter how steadily its bytes drip in — a
// slowloris drip resets the stall timeout but never the
// deadline. The simulated medium's
// delivery log is unbounded, as in Python: it is a test
// instrument, not network-facing.
//
// Node.js standard library only, like the wire layer and the node.

import { connect, createServer } from "node:net";

import { boundedErrorToken } from "./rmp.mjs";

// Characteristics of a transmission medium (SPEC section 6). The
// values are realistic approximations of each technology, not lab
// measurements — they exist so the emulation behaves plausibly
// (BLE short and slow, LoRa long and slow).
function profile(name, rangeMeters, latencyMinS, latencyMaxS, lossRate, maxPayloadBytes) {
  return Object.freeze({
    name,
    rangeMeters,
    latencyMinS,
    latencyMaxS,
    lossRate,
    maxPayloadBytes,
  });
}

export const WIFI_DIRECT = profile("wifi-direct", 100.0, 0.01, 0.05, 0.01, 1_000_000);
export const BLE = profile("ble", 30.0, 0.05, 0.30, 0.05, 512);
export const LORA = profile("lora", 3000.0, 0.5, 2.0, 0.10, 200);
export const LOOPBACK = profile("loopback", Infinity, 0.0, 0.0, 0.0, 1_000_000);

export const PROFILES = Object.freeze({
  "wifi-direct": WIFI_DIRECT,
  ble: BLE,
  lora: LORA,
  loopback: LOOPBACK,
});

// The built-in profile with this name, or null.
export function profileByName(name) {
  return PROFILES[name] ?? null;
}

function checkProfile(p) {
  if (
    !p || typeof p.name !== "string" ||
    !(p.rangeMeters > 0) ||
    !(p.latencyMinS >= 0) || !(p.latencyMaxS >= p.latencyMinS) ||
    !(p.lossRate >= 0 && p.lossRate <= 1) ||
    !Number.isInteger(p.maxPayloadBytes) || p.maxPayloadBytes < 1
  )
    throw new TypeError(
      `invalid transport profile: ${boundedErrorToken(JSON.stringify(p))}`,
    );
  return p;
}

function asFrame(frame) {
  if (frame instanceof Uint8Array) return Buffer.from(frame);
  throw new TypeError("frame must be a Uint8Array");
}

// Deterministic mulberry32 — the emulation's dice. A fixed seed
// reproduces a run exactly, which is what the tests need; this is
// not cryptography and never feeds a key.
function mulberry32(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296; // uniform in [0, 1)
  };
}

// The emulated environment: positions, range, latency, loss and
// online/offline state. Each node registers with a position (x, y)
// in meters; a transmission reaches every registered node within
// the profile's range, subject to size, online state and the loss
// draw. Every delivery and loss is recorded in `deliveries`, so a
// test or demo can reconstruct the path a packet took (pathFor).
// Emulation from the profile parameters, never a radio measurement.
export class SimulatedMedium {
  constructor({ seed = null } = {}) {
    this._random = mulberry32(
      seed === null ? (Math.random() * 0xffffffff) >>> 0 : seed,
    );
    this._nodes = new Map(); // nodeId -> {node|null, x, y, online}
    this.deliveries = []; // {packetId, fromNode, toNode, transport, latencyS, delivered, reason}
    // Per-pair loss rates, keyed by the sorted pair: a link that
    // is bad in one direction is bad in both (interference and
    // obstruction do not care which way the frame travels).
    this._linkLoss = new Map();
  }

  // Make the link between nodes a and b lose frames at lossRate
  // (0.0 to 1.0), overriding the profile's loss rate for that pair
  // only. Simulation only: model a bad link and measure whether
  // routing avoids it. Pass 0.0 to restore the profile's rate.
  setLinkLoss(a, b, lossRate) {
    if (!(lossRate >= 0 && lossRate <= 1))
      throw new RangeError(
        `loss rate must be between 0 and 1, got ${boundedErrorToken(lossRate)}`,
      );
    const key = [a, b].sort().join("\n");
    if (lossRate === 0) this._linkLoss.delete(key);
    else this._linkLoss.set(key, lossRate);
  }

  _lossRateFor(senderId, otherId, p) {
    return this._linkLoss.get([senderId, otherId].sort().join("\n")) ?? p.lossRate;
  }

  // Place a node on the map at (x, y) meters, online. Accepts a
  // MeshNode (frames are delivered into its receive()) or a bare
  // node_id string (medium math only: reached counts and records,
  // nothing delivered). Registering the same id again moves it
  // and marks it online, as in Python.
  register(nodeOrId, x = 0.0, y = 0.0) {
    const node = typeof nodeOrId === "string" ? null : nodeOrId;
    const nodeId = node ? node.nodeId : nodeOrId;
    if (typeof nodeId !== "string" || nodeId === "")
      throw new TypeError("register needs a node or a non-empty node_id");
    this._nodes.set(nodeId, { node, x, y, online: true });
    return nodeId;
  }

  // Register a MeshNode and wire its transmit callbacks to this
  // medium on the given profile, so sendText/sendBeacon/relays go
  // through the emulation and the reached count is the medium's:
  // transmit broadcasts, transmitTo sends directed to one named
  // neighbor (routed unicast, SPEC section 4.7, and routed ACKs,
  // section 6.6 — deliveries name the sending neighbor to the
  // receiver, which is what ACK breadcrumbs record), and the frame's
  // packetId rides into the delivery records, so pathFor can
  // reconstruct a packet's path. The closure follows the node
  // object, so a key rotation (which changes nodeId) re-keys the
  // registration instead of stranding the node under its retired
  // address. Setting node.transmit manually afterwards replaces
  // the broadcast half of the wiring (replace transmitTo too, or
  // routed sends still follow the medium).
  attach(node, p, x = 0.0, y = 0.0) {
    checkProfile(p);
    this.register(node, x, y);
    node.transmit = (frame, meta) =>
      this.transmit(node, p, frame, meta?.packetId ?? null).size;
    node.transmitTo = (frame, targetNodeId, meta) =>
      this.transmitTo(node, p, frame, targetNodeId, meta?.packetId ?? null)
        .size;
    return node;
  }

  // Move a node (emulates physical displacement).
  setPosition(nodeId, x, y) {
    const entry = this._nodes.get(nodeId);
    if (!entry) return false;
    entry.x = x;
    entry.y = y;
    return true;
  }

  // Move a registration to a new address (key rotation): the node
  // keeps its position and online state under the new id.
  reidentify(oldNodeId, newNodeId) {
    const entry = this._nodes.get(oldNodeId);
    if (!entry) return false;
    this._nodes.delete(oldNodeId);
    this._nodes.set(newNodeId, entry);
    return true;
  }

  // Switch a node on/off (emulates running out of battery or signal).
  setOnline(nodeId, online) {
    const entry = this._nodes.get(nodeId);
    if (!entry) return false;
    entry.online = Boolean(online);
    return true;
  }

  isOnline(nodeId) {
    return this._nodes.get(nodeId)?.online === true;
  }

  // Node ids within reach of this node on this profile (online or not).
  neighborsOf(nodeId, p) {
    checkProfile(p);
    const me = this._nodes.get(nodeId);
    if (!me) return [];
    const out = [];
    for (const [otherId, other] of this._nodes) {
      if (otherId === nodeId) continue;
      if (Math.hypot(other.x - me.x, other.y - me.y) <= p.rangeMeters)
        out.push(otherId);
    }
    return out;
  }

  _senderEntry(sender) {
    // A node object whose id rotated since registration: find its
    // entry by identity and re-key it under the current address.
    if (typeof sender !== "string") {
      const direct = this._nodes.get(sender.nodeId);
      if (direct && direct.node === sender) return [sender.nodeId, direct];
      for (const [nodeId, entry] of this._nodes) {
        if (entry.node === sender) {
          this._nodes.delete(nodeId);
          this._nodes.set(sender.nodeId, entry);
          return [sender.nodeId, entry];
        }
      }
      return [sender.nodeId, null];
    }
    return [sender, this._nodes.get(sender) ?? null];
  }

  _attempt(senderId, me, otherId, other, p, frame, packetId) {
    const latencyS = p.latencyMinS + this._random() * (p.latencyMaxS - p.latencyMinS);
    const record = (delivered, reason = "") =>
      this.deliveries.push({
        packetId, fromNode: senderId, toNode: otherId,
        transport: p.name, latencyS, delivered, reason,
      });
    if (Math.hypot(other.x - me.x, other.y - me.y) > p.rangeMeters) {
      record(false, "out of range");
      return null;
    }
    if (frame.length > p.maxPayloadBytes) {
      record(false, "packet too large for the transport");
      return null;
    }
    if (!other.online) {
      record(false, "node offline");
      return null;
    }
    if (this._random() < this._lossRateFor(senderId, otherId, p)) {
      record(false, "lost (simulated loss)");
      return null;
    }
    record(true);
    return other;
  }

  // Transmit `frame` from `sender` (a MeshNode or node_id) on this
  // profile. Returns the Set of node_ids that RECEIVED it, so the
  // caller knows whether anyone was reached or the packet needs
  // store-and-forward. Deliveries into registered nodes happen
  // after every outcome is decided, so a receiver transmitting
  // back during reception cannot disturb this transmission.
  transmit(sender, p, frame, packetId = null) {
    checkProfile(p);
    const data = asFrame(frame);
    const [senderId, me] = this._senderEntry(sender);
    const reached = new Set();
    if (!me) return reached;
    const deliveries = [];
    for (const [otherId, other] of this._nodes) {
      if (otherId === senderId) continue;
      if (this._attempt(senderId, me, otherId, other, p, data, packetId)) {
        reached.add(otherId);
        if (other.node) deliveries.push(other.node);
      }
    }
    for (const node of deliveries) node.receive(data, senderId);
    return reached;
  }

  // The directed form of transmit: one target only, the same
  // checks. Returns {targetId} when the target received the frame,
  // an empty Set otherwise (out of range, offline, too large, or
  // lost — the caller falls back to flooding).
  transmitTo(sender, p, frame, targetId, packetId = null) {
    checkProfile(p);
    const data = asFrame(frame);
    const [senderId, me] = this._senderEntry(sender);
    const target = this._nodes.get(targetId);
    if (!me || !target || targetId === senderId) return new Set();
    if (!this._attempt(senderId, me, targetId, target, p, data, packetId))
      return new Set();
    if (target.node) target.node.receive(data, senderId);
    return new Set([targetId]);
  }

  // The path a packet took: [{fromNode, toNode, transport}], only
  // with deliveries that actually happened.
  pathFor(packetId) {
    return this.deliveries
      .filter((rec) => rec.packetId === packetId && rec.delivered)
      .map(({ fromNode, toNode, transport }) => ({ fromNode, toNode, transport }));
  }
}

// ---------------------------------------------------------------------
// LoopbackTcpTransport: REAL transport over localhost
// ---------------------------------------------------------------------

// Equals MAX_PACKET_BYTES: no legitimate frame exceeds it.
export const MAX_TCP_FRAME_BYTES = 1_000_000;
export const MAX_TCP_CONNECTIONS = 64;
export const TCP_STALL_TIMEOUT_MS = 5_000;
// Absolute deadline to complete the current frame (header +
// body), regardless of drip activity; restarts after each
// complete frame, so an idle connection also dies within it.
export const TCP_FRAME_DEADLINE_MS = 30_000;

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

// A real TCP server on 127.0.0.1:port. Each message is a frame:
// 4 bytes (length, big-endian) + the frame bytes. There is no
// persistent connection: each send opens a connection, sends the
// frame and closes — simple and sufficient, and the Python
// framing, so the two implementations talk over real sockets.
export class LoopbackTcpTransport {
  constructor(onReceive, {
    port = 0,
    maxFrameBytes = MAX_TCP_FRAME_BYTES,
    maxConnections = MAX_TCP_CONNECTIONS,
    stallTimeoutMs = TCP_STALL_TIMEOUT_MS,
    frameDeadlineMs = TCP_FRAME_DEADLINE_MS,
  } = {}) {
    if (typeof onReceive !== "function")
      throw new TypeError("onReceive must be a function");
    if (typeof frameDeadlineMs !== "number")
      throw new TypeError("frameDeadlineMs must be a number");
    if (!Number.isFinite(frameDeadlineMs) || frameDeadlineMs <= 0)
      throw new RangeError(
        `frameDeadlineMs must be positive and finite, got ${frameDeadlineMs}`,
      );
    this._onReceive = onReceive;
    this.port = port;
    this._maxFrameBytes = maxFrameBytes;
    this._maxConnections = maxConnections;
    this._stallTimeoutMs = stallTimeoutMs;
    this._frameDeadlineMs = frameDeadlineMs;
    this._server = null;
    this._sockets = new Set();
  }

  // Port the server is actually listening on (useful when port 0
  // was requested and the system picked a free one).
  get actualPort() {
    return this._server?.address()?.port ?? this.port;
  }

  // Open the server and start accepting connections. Resolves to
  // the actual port.
  start() {
    if (this._server) return Promise.resolve(this.actualPort);
    this._server = createServer((socket) => this._handle(socket));
    return new Promise((resolve, reject) => {
      this._server.once("error", reject);
      this._server.listen(this.port, "127.0.0.1", () => {
        this._server.removeListener("error", reject);
        resolve(this.actualPort);
      });
    });
  }

  // Stop the server and drop any connection still open.
  stop() {
    const server = this._server;
    this._server = null;
    for (const socket of this._sockets) socket.destroy();
    this._sockets.clear();
    if (!server) return Promise.resolve();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  _handle(socket) {
    if (this._sockets.size >= this._maxConnections) {
      socket.destroy();
      return;
    }
    this._sockets.add(socket);
    socket.setTimeout(this._stallTimeoutMs, () => socket.destroy());
    // Absolute per-frame deadline: armed at accept, restarted
    // after each complete frame. Drip activity does not extend
    // it, unlike the stall timeout above.
    let deadlineTimer = null;
    const armDeadline = () => {
      clearTimeout(deadlineTimer);
      deadlineTimer = setTimeout(() => socket.destroy(), this._frameDeadlineMs);
      deadlineTimer.unref();
    };
    armDeadline();
    // Chunk list + total length, concatenated only once a full
    // header/frame is in hand: re-concatenating on every chunk
    // is quadratic under a 1-byte drip. `head` indexes the first
    // unconsumed chunk so consuming never shifts the list.
    let chunks = [];
    let head = 0;
    let buffered = 0;
    let wanted = null; // frame size once the header is in
    const compact = () => {
      if (head === chunks.length) {
        chunks = [];
        head = 0;
      } else if (head > 1024 && head * 2 >= chunks.length) {
        chunks = chunks.slice(head);
        head = 0;
      }
    };
    // Remove and return the first n buffered bytes (n <= buffered).
    const take = (n) => {
      if (n === 0) return Buffer.alloc(0);
      const first = chunks[head];
      buffered -= n;
      if (first.length >= n) {
        if (first.length === n) head++;
        else chunks[head] = first.subarray(n);
        compact();
        return first.subarray(0, n);
      }
      const parts = [];
      let collected = 0;
      while (collected < n) {
        const chunk = chunks[head++];
        parts.push(chunk);
        collected += chunk.length;
      }
      const joined = Buffer.concat(parts, collected);
      if (collected > n) chunks[--head] = joined.subarray(n);
      compact();
      return joined.subarray(0, n);
    };
    socket.on("data", (chunk) => {
      chunks.push(chunk);
      buffered += chunk.length;
      for (;;) {
        if (wanted === null) {
          if (buffered < 4) return;
          wanted = take(4).readUInt32BE(0);
          // Sanity cap: never accept a giant frame.
          if (wanted > this._maxFrameBytes) {
            socket.destroy();
            return;
          }
        }
        if (buffered < wanted) return;
        const frame = Buffer.from(take(wanted));
        wanted = null;
        try {
          this._onReceive(frame, "loopback-tcp");
        } catch {
          // A receiver that throws must not kill the server; the
          // frame is dropped, as a radio frame would be.
        }
        armDeadline(); // the next frame gets a fresh deadline
      }
    });
    socket.on("error", () => {});
    socket.on("close", () => {
      clearTimeout(deadlineTimer);
      this._sockets.delete(socket);
    });
  }

  // Send one frame to a loopback peer. Resolves true when the
  // peer accepted the bytes, false on any socket failure. A
  // non-loopback host is refused outright: this transport is
  // same-computer only and must never become a network sender by
  // accident.
  static send(port, frame, { host = "127.0.0.1", timeoutMs = 5_000 } = {}) {
    if (!LOOPBACK_HOSTS.has(host))
      throw new RangeError(
        `loopback transport refuses non-loopback host: ${boundedErrorToken(host)}`,
      );
    const data = asFrame(frame);
    const header = Buffer.alloc(4);
    header.writeUInt32BE(data.length, 0);
    return new Promise((resolve) => {
      const socket = connect({ host, port });
      let done = false;
      const finish = (ok) => {
        if (done) return;
        done = true;
        socket.destroy();
        resolve(ok);
      };
      socket.setTimeout(timeoutMs, () => finish(false));
      socket.on("error", () => finish(false));
      socket.on("connect", () => {
        socket.end(Buffer.concat([header, data]), () => finish(true));
      });
    });
  }
}

// Wire a MeshNode to loopback TCP: received frames go into
// node.receive(), and node.transmit broadcasts to every configured
// peer. Routed unicast does not send directed here — a TCP send is
// asynchronous, so its failure cannot be reported synchronously
// for the flood fallback, and the Python reference broadcasts
// packets to its TCP peers the same way; route advertisements
// still cross (they are broadcasts), so the table is learned even
// though sends flood. sendTo below is the directed primitive for
// callers that can await it. The node's transmit contract is
// synchronous (return how many neighbors were reached) while a
// TCP send is not, so the count is the peers not currently known
// down; a failed send
// marks its peer down (later transmissions report it unreached,
// so the node queues instead of believing a dead peer), still
// probes it, and a probe that succeeds marks it up and retries
// the node's queued packets. `settled()` resolves when every
// in-flight send has finished — for tests and shutdown, not for
// the protocol. An incoming connection cannot name its node_id
// (ephemeral port, SPEC section 6.4), so peers are configured by
// port, optionally labelled with the node_id they are expected
// to be for directed sends.
export class TcpNodeLink {
  constructor(node) {
    this.node = node;
    this._peers = new Map(); // port -> {nodeId|null, down}
    this._inFlight = new Set();
    this._statuses = [];
    this.sendFailures = 0;
    this._transport = new LoopbackTcpTransport((frame) => {
      this._statuses.push(this.node.receive(frame));
    });
    node.transmit = (frame) => this._broadcast(frame);
    node.transmitTo = null; // broadcast-only, see the class comment
  }

  get port() {
    return this._transport.actualPort;
  }

  // Start listening (port 0 = system picks). Resolves to the port.
  listen(port = 0) {
    this._transport.port = port;
    return this._transport.start();
  }

  addPeer(port, nodeId = null) {
    if (!this._peers.has(port)) this._peers.set(port, { nodeId, down: false });
    else if (nodeId) this._peers.get(port).nodeId = nodeId;
  }

  removePeer(port) {
    return this._peers.delete(port);
  }

  _sendToPeer(port, peer, frame) {
    const attempt = LoopbackTcpTransport.send(port, frame).then((ok) => {
      if (ok) {
        if (peer.down) {
          peer.down = false;
          // The peer is back: queued packets get their retry now
          // instead of waiting for a beacon that may not come.
          this.node.retryPending();
        }
      } else {
        peer.down = true;
        this.sendFailures += 1;
      }
      return ok;
    });
    this._inFlight.add(attempt);
    attempt.finally(() => this._inFlight.delete(attempt));
    return attempt;
  }

  _broadcast(frame) {
    let reached = 0;
    for (const [port, peer] of this._peers) {
      if (!peer.down) reached += 1;
      this._sendToPeer(port, peer, frame);
    }
    return reached;
  }

  // Directed send to the peer labelled with this node_id.
  // Resolves false when no such peer is configured or the send
  // failed (the caller falls back to flooding).
  async sendTo(nodeId, frame) {
    for (const [port, peer] of this._peers)
      if (peer.nodeId === nodeId) return this._sendToPeer(port, peer, frame);
    return false;
  }

  // Receive statuses since the last drain, oldest first.
  drainStatuses() {
    const statuses = this._statuses;
    this._statuses = [];
    return statuses;
  }

  // Resolve when every in-flight send has finished.
  async settled() {
    while (this._inFlight.size > 0)
      await Promise.allSettled([...this._inFlight]);
  }

  async stop() {
    await this.settled();
    await this._transport.stop();
  }
}
