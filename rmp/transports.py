"""RMP v0.1 transports (SPEC, section 6).

A transport is "the radio" packets travel on. v0.1 defines a single
abstraction — `TransportProfile` — and three SIMULATED implementations
plus one REAL one:

SIMULATED (do not use a real radio; they exist to test the protocol):
* Simulated Wi-Fi Direct — medium range, fast, large packets.
* Simulated BLE — short range (~30 m), slow, packets up to 512 bytes.
* Simulated LoRa — long range (km), very slow, packets up to 200 bytes.

REAL:
* LoopbackTCP — real TCP over localhost (127.0.0.1). Two nodes running
  on the same computer (or in different terminals) exchange real
  messages over sockets. It is the real transport of v0.1.

Real radio transports (real BLE and Wi-Fi Direct, on an Android phone)
are v0.6 work (see ROADMAP.md). Nothing here pretends they already
exist: the simulated medium makes the range, latency and loss of each
technology explicit, so protocol tests are honest.

Since v0.2, packets sent over simulated LoRa are encoded as CBOR
(see `rmp/codec.py`) — the JSON packet does not fit a 200-byte LoRa
frame, the CBOR one does. A CBOR packet that still does not fit is
split into fragments (see `rmp/fragment.py`) and reassembled by the
receiver. The other transports keep JSON.
"""

from __future__ import annotations

import math
import random
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

from rmp.node_lock import NodeLock

# ---------------------------------------------------------------------------
# Transport profiles (characteristics of each "radio")
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TransportProfile:
    """Characteristics of a transmission medium."""

    name: str
    range_meters: float       # maximum range in meters
    latency_min_s: float      # smallest simulated latency (seconds)
    latency_max_s: float      # largest simulated latency (seconds)
    loss_rate: float          # fraction of packets lost (0.0 to 1.0)
    max_payload_bytes: int    # largest packet accepted (LoRa is very limited)

    def sample_latency(self, rng: random.Random) -> float:
        """Draw a latency within this transport's range."""
        return rng.uniform(self.latency_min_s, self.latency_max_s)


# Profiles used by v0.1. The values are realistic approximations of each
# technology, not lab measurements — they exist so the simulator behaves
# plausibly (BLE short and slow, LoRa long and slow).
WIFI_DIRECT = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.01, latency_max_s=0.05,
    loss_rate=0.01, max_payload_bytes=1_000_000,
)
BLE = TransportProfile(
    name="ble", range_meters=30.0,
    latency_min_s=0.05, latency_max_s=0.30,
    loss_rate=0.05, max_payload_bytes=512,
)
LORA = TransportProfile(
    name="lora", range_meters=3000.0,
    latency_min_s=0.5, latency_max_s=2.0,
    loss_rate=0.10, max_payload_bytes=200,
)
LOOPBACK = TransportProfile(
    name="loopback", range_meters=float("inf"),
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)

PROFILES = {"wifi-direct": WIFI_DIRECT, "ble": BLE, "lora": LORA, "loopback": LOOPBACK}


# ---------------------------------------------------------------------------
# Simulated medium: the "world" where nodes are and radios reach (or not)
# ---------------------------------------------------------------------------

@dataclass
class DeliveryRecord:
    """A delivery record, for debugging and for the demo to show the path."""

    packet_id: str
    from_node: str
    to_node: str
    transport: str
    latency_s: float
    delivered: bool
    reason: str = ""  # e.g. "out of range", "lost", "too large for LoRa"


class SimulatedMedium:
    """The simulated environment: positions, range, latency, loss and on/offline.

    Each node registers with a position (x, y) in meters. When a node
    transmits, the medium delivers the packet to all nodes within that
    transport's range — with the latency and loss drawn at random. Nodes
    marked offline receive nothing (and, when they come back, the
    store-and-forward tries again).

    `seed` makes the simulation deterministic (same seed, same result),
    which is essential for the tests. `real_time=True` makes the demo
    actually wait for the simulated latency (capped at 0.3 s per hop, so
    the demo does not get slow).
    """

    def __init__(self, seed: int | None = None, real_time: bool = False):
        self._rng = random.Random(seed)
        self.real_time = real_time
        self._nodes: dict[str, dict] = {}  # node_id -> {"node", "x", "y", "online"}
        self.deliveries: list[DeliveryRecord] = []
        self._lock = threading.Lock()
        # The one lock every node on this medium shares (see
        # Node._lock). Delivery here is synchronous — transmit calls
        # the neighbor's receive on the sender's thread, while the
        # sender holds its node lock — so a lock per node let two
        # threads beaconing or relaying to each other wait forever
        # for each other's lock. One medium is one simulated
        # airspace: its cascades serialize on this re-entrant lock
        # exactly as they already did on one thread, and no second
        # lock exists to form the cycle. The medium's own _lock above
        # stays separate and is never held across a delivery, so it
        # cannot join a cycle either. Simulation only: the TCP path
        # emits to a socket and needs none of this. Application
        # callbacks are the one thing that never runs under it: a
        # delivery defers its callback on this lock, and the
        # outermost release drains it (see rmp/node_lock.py), so a
        # stuck callback cannot freeze the airspace.
        self.node_lock = NodeLock()
        # Per-pair loss rates, as {frozenset({a, b}): rate}: a link
        # that is bad in one direction is bad in both (interference
        # and obstruction do not care which way the frame travels).
        # Simulation only — the real world has no such knob — so the
        # link-quality measurement (``rmp/presence.py``) can be tested
        # against a link that is measurably worse than the rest.
        self._link_loss: dict[frozenset, float] = {}

    def set_link_loss(self, a: str, b: str, loss_rate: float) -> None:
        """Make the link between nodes `a` and `b` lose frames at
        `loss_rate` (0.0 to 1.0), overriding the profile's loss rate
        for that pair only. Simulation only: use it to model a bad
        link (interference, obstruction) and measure whether routing
        avoids it. Pass 0.0 to restore the profile's loss rate."""
        if not 0.0 <= loss_rate <= 1.0:
            raise ValueError(f"loss rate must be between 0 and 1, got {loss_rate!r}")
        with self._lock:
            if loss_rate == 0.0:
                self._link_loss.pop(frozenset((a, b)), None)
            else:
                self._link_loss[frozenset((a, b))] = loss_rate

    def _loss_rate_for(self, sender_id: str, other_id: str, profile: TransportProfile) -> float:
        """The loss rate for one pair: the per-pair rate when set,
        the profile's rate otherwise."""
        return self._link_loss.get(frozenset((sender_id, other_id)), profile.loss_rate)

    # -- registration ----------------------------------------------------------

    def register(self, node, x: float = 0.0, y: float = 0.0) -> None:
        """Place a node on the map, at position (x, y) in meters, online."""
        with self._lock:
            self._nodes[node.node_id] = {"node": node, "x": x, "y": y, "online": True}

    def set_position(self, node_id: str, x: float, y: float) -> None:
        """Move a node (simulates physical displacement)."""
        with self._lock:
            if node_id in self._nodes:
                self._nodes[node_id]["x"] = x
                self._nodes[node_id]["y"] = y

    def reidentify(self, old_node_id: str, new_node_id: str) -> None:
        """Move a node's registration to a new address (key rotation,
        v0.7 — see ``rmp/rotation.py``): the node keeps its position
        and online state, but the medium knows it under the new id.
        Without this, the rotated node would transmit under an id the
        medium never registered, and nothing would be delivered."""
        with self._lock:
            entry = self._nodes.pop(old_node_id, None)
            if entry is not None:
                self._nodes[new_node_id] = entry

    def set_online(self, node_id: str, online: bool) -> None:
        """Switch a node on/off (simulates running out of battery or signal)."""
        with self._lock:
            if node_id in self._nodes:
                self._nodes[node_id]["online"] = online

    def is_online(self, node_id: str) -> bool:
        with self._lock:
            entry = self._nodes.get(node_id)
            return bool(entry and entry["online"])

    def neighbors_of(self, node_id: str, profile: TransportProfile) -> list[str]:
        """Nodes within reach of this node on this transport (online or not)."""
        with self._lock:
            me = self._nodes.get(node_id)
            if not me:
                return []
            out = []
            for other_id, other in self._nodes.items():
                if other_id == node_id:
                    continue
                dist = math.hypot(other["x"] - me["x"], other["y"] - me["y"])
                if dist <= profile.range_meters:
                    out.append(other_id)
            return out

    # -- transmission -------------------------------------------------------

    def transmit(
        self, sender_id: str, profile: TransportProfile, data: bytes, packet_id: str
    ) -> set[str]:
        """Transmit `data` from node `sender_id` on this transport.

        Returns the set of node_ids that RECEIVED the packet (so the
        router knows whether the destination was reached or whether it
        needs to store it for later). Each delivery (or loss) is recorded
        in `self.deliveries`, so the demo can reconstruct the path.
        """
        with self._lock:
            me = self._nodes.get(sender_id)
            if not me:
                return set()
            targets = [
                (other_id, other)
                for other_id, other in self._nodes.items()
                if other_id != sender_id
            ]
            reached: set[str] = set()
            # Latency of each delivery in THIS transmission (used for
            # the real-time pause below). It used to be rebuilt by
            # scanning the whole delivery log on every transmit — an
            # O(n^2) scan that the routed mode's thousands of small
            # transmissions made unusably slow (v0.7 fix: the log is
            # append-only history, and a sleep only ever needs this
            # transmission's latencies).
            latencies: dict[str, float] = {}
            for other_id, other in targets:
                dist = math.hypot(other["x"] - me["x"], other["y"] - me["y"])
                latency = profile.sample_latency(self._rng)
                if dist > profile.range_meters:
                    self._record(packet_id, sender_id, other_id, profile.name,
                                latency, False, "out of range")
                    continue
                if len(data) > profile.max_payload_bytes:
                    self._record(packet_id, sender_id, other_id, profile.name,
                                latency, False, "packet too large for the transport")
                    continue
                if not other["online"]:
                    self._record(packet_id, sender_id, other_id, profile.name,
                                latency, False, "node offline")
                    continue
                if self._rng.random() < self._loss_rate_for(sender_id, other_id, profile):
                    self._record(packet_id, sender_id, other_id, profile.name,
                                latency, False, "lost (simulated loss)")
                    continue
                reached.add(other_id)
                latencies[other_id] = latency
                self._record(packet_id, sender_id, other_id, profile.name,
                            latency, True)
            # Deliver outside the lock: avoids deadlock if the receiver
            # transmits back during reception.
            deliveries = [
                (self._nodes[nid]["node"], data, profile.name, sender_id)
                for nid in reached
            ]
        for node, payload, via, from_id in deliveries:
            if self.real_time:
                time.sleep(min(latencies.get(node.node_id, 0.0), 0.3))
            node.receive(payload, via=via, from_node=from_id)
        return reached

    def transmit_to(
        self, sender_id: str, profile: TransportProfile, data: bytes,
        packet_id: str, target_id: str,
    ) -> set[str]:
        """Transmit `data` from node `sender_id` to ONE node only.

        The directed form of `transmit` (v0.7, distance-vector
        routing): a routed packet goes to its next hop, not to
        everyone in range — the other nodes never hear it, so it
        costs one transmission instead of one per node in range.
        The same checks apply as for a broadcast (range, size,
        online, loss), and the delivery is recorded the same way,
        so `path_for` and the scale simulation see it as one hop.
        Returns `{target_id}` when the target received the frame,
        an empty set otherwise (out of range, offline, too large,
        or lost — the caller falls back to flooding).
        """
        with self._lock:
            me = self._nodes.get(sender_id)
            target = self._nodes.get(target_id)
            if not me or not target:
                return set()
            dist = math.hypot(target["x"] - me["x"], target["y"] - me["y"])
            latency = profile.sample_latency(self._rng)
            if dist > profile.range_meters:
                self._record(packet_id, sender_id, target_id, profile.name,
                            latency, False, "out of range")
                return set()
            if len(data) > profile.max_payload_bytes:
                self._record(packet_id, sender_id, target_id, profile.name,
                            latency, False, "packet too large for the transport")
                return set()
            if not target["online"]:
                self._record(packet_id, sender_id, target_id, profile.name,
                            latency, False, "node offline")
                return set()
            if self._rng.random() < self._loss_rate_for(sender_id, target_id, profile):
                self._record(packet_id, sender_id, target_id, profile.name,
                            latency, False, "lost (simulated loss)")
                return set()
            self._record(packet_id, sender_id, target_id, profile.name,
                        latency, True)
            node = target["node"]
        # Deliver outside the lock: avoids deadlock if the receiver
        # transmits back during reception.
        if self.real_time:
            time.sleep(min(latency, 0.3))
        node.receive(data, via=profile.name, from_node=sender_id)
        return {target_id}

    def _record(self, packet_id, from_node, to_node, transport, latency,
                delivered, reason=""):
        self.deliveries.append(
            DeliveryRecord(packet_id, from_node, to_node, transport,
                           latency, delivered, reason)
        )

    def path_for(self, packet_id: str) -> list[tuple[str, str, str]]:
        """The path a packet took: list of (from, to, transport),
        only with deliveries that actually happened."""
        return [
            (rec.from_node, rec.to_node, rec.transport)
            for rec in self.deliveries
            if rec.packet_id == packet_id and rec.delivered
        ]


# ---------------------------------------------------------------------------
# LoopbackTCP: REAL transport over localhost (two nodes on the same computer)
# ---------------------------------------------------------------------------

# Slowloris defenses for the loopback TCP server, mirrored in the
# JavaScript and Rust implementations (same names, same values): a
# received frame is capped, at most this many connections are handled
# at once, a connection that stalls mid-frame is dropped after this
# long instead of holding its handler thread forever, and a complete
# frame (header + body) must arrive within an absolute deadline from
# accept — the drip defense: trickling one byte at a time, each byte
# inside the stall timeout, still cannot hold a connection slot past
# the deadline. The frame cap equals MAX_PACKET_BYTES (rmp/packet.py):
# no legitimate frame exceeds it (control frames are <= 200 bytes), so
# a larger announced frame is dropped at the header instead of being
# buffered — which also bounds what a drip can make the server hold.
MAX_TCP_FRAME_BYTES = 1_000_000
MAX_TCP_CONNECTIONS = 64
TCP_STALL_TIMEOUT_S = 5.0
TCP_FRAME_DEADLINE_S = 30.0


class LoopbackTCPTransport:
    """A real TCP server on 127.0.0.1:port.

    Each message is a frame: 4 bytes (length, big-endian) + one wire
    frame -- a packet as JSON or, when only CBOR fits the frame cap,
    as CBOR (the node auto-detects the encoding on receipt), or a
    control frame.
    There is no persistent connection: each send opens a connection,
    sends the frame and closes — simple and sufficient for v0.1. The
    receiver calls the node's `on_receive` (on its own thread; the node
    serializes with a lock).

    `max_connections` caps how many connections are handled at once
    (further connections are closed immediately rather than spawning
    unbounded threads), `stall_timeout_s` is how long a connection
    may stall mid-frame before it is dropped, and `frame_deadline_s`
    is the absolute deadline from accept to a complete frame
    (header + body), regardless of drip activity.
    """

    def __init__(
        self,
        port: int,
        on_receive,
        max_connections: int = MAX_TCP_CONNECTIONS,
        stall_timeout_s: float = TCP_STALL_TIMEOUT_S,
        frame_deadline_s: float = TCP_FRAME_DEADLINE_S,
    ):
        if max_connections < 1:
            raise ValueError(
                f"max_connections must be at least 1, got {max_connections!r}"
            )
        if not stall_timeout_s > 0:
            raise ValueError(
                f"stall_timeout_s must be positive, got {stall_timeout_s!r}"
            )
        if not frame_deadline_s > 0:
            raise ValueError(
                f"frame_deadline_s must be positive, got {frame_deadline_s!r}"
            )
        self.port = port
        self.max_connections = max_connections
        self.stall_timeout_s = stall_timeout_s
        self.frame_deadline_s = frame_deadline_s
        self._on_receive = on_receive
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._active_connections = 0
        self._active_lock = threading.Lock()

    @property
    def actual_port(self) -> int:
        """Port the server is actually listening on (useful when port 0
        is requested and the system picks a free one)."""
        if self._server is not None:
            return self._server.getsockname()[1]
        return self.port

    def start(self) -> None:
        """Open the server and start accepting connections in the background."""
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", self.port))
        self._server.listen(16)
        self._server.settimeout(0.5)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the server."""
        self._stop.set()
        if self._server:
            self._server.close()
        if self._thread:
            self._thread.join(timeout=2)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._active_lock:
                over_cap = self._active_connections >= self.max_connections
                if not over_cap:
                    self._active_connections += 1
            if over_cap:
                # Over the cap: close immediately instead of spawning
                # a thread for it (slowloris defense).
                conn.close()
                continue
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            # A connection that stalls mid-frame is dropped when the
            # recv times out instead of holding this thread — and its
            # connection slot — forever; the absolute frame deadline
            # also drops a drip connection that keeps trickling bytes
            # inside the stall timeout but never completes the frame.
            deadline = time.monotonic() + self.frame_deadline_s
            header = self._recv_exact(conn, 4, deadline, self.stall_timeout_s)
            if not header:
                return
            size = struct.unpack(">I", header)[0]
            if size > MAX_TCP_FRAME_BYTES:  # sanity check: never accept a giant frame
                return
            data = self._recv_exact(conn, size, deadline, self.stall_timeout_s)
            if data:
                self._on_receive(data, via="loopback-tcp")
        except OSError:
            pass
        finally:
            conn.close()
            with self._active_lock:
                self._active_connections -= 1

    @staticmethod
    def _recv_exact(
        conn: socket.socket, n: int, deadline: float, stall_timeout_s: float
    ) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return b""
            conn.settimeout(min(stall_timeout_s, remaining))
            try:
                chunk = conn.recv(n - len(buf))
            except socket.timeout:
                return b""
            if not chunk:
                return b""
            buf += chunk
        return bytes(buf)

    @staticmethod
    def send(host: str, port: int, data: bytes, timeout: float = 5.0) -> bool:
        """Send a frame to a peer. Returns True if the peer accepted the bytes."""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.sendall(struct.pack(">I", len(data)) + data)
            return True
        except OSError:
            return False
