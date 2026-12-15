"""Live cross-implementation exchange: Python nodes <-> Rust node.

The conformance vectors (tests/test_vectors.py, impl-rs/tests/
vectors.rs) prove the Rust implementation reads and writes the same
frame bytes. This suite proves the next step, mirroring
tests/test_js_interop.py: a Rust node (impl-rs/src/node.rs, driven
through impl-rs/src/bin/interop-harness.rs over stdin/stdout JSON
lines with hex frames) joins a simulated mesh with Python reference
nodes — beacons are exchanged and learned, an encrypted text
crosses Python -> Rust relay -> Python and is decrypted at the far
end, a Rust-originated encrypted text is decrypted by Python, a
Rust SOS is delivered to Python nodes, and distance-vector routes
converge both ways (Python advertisements teach the Rust node,
Rust advertisements teach Python, triggered updates propagate),
with routed unicast going directed to the next hop instead of
flooding, and a long text crossing reliably in both directions
(fragments one way, signed bitmap ACKs back, delivery reported
by the sender's tracker).

Simulation only: frames are handed between processes by this test,
no radio is involved. Skipped when Cargo is not installed; the
harness binary is built once per test session when it is.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

import pytest

from rmp.ack import decode_ack, is_ack
from rmp.fragment import decode_fragment, is_fragment
from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType
from rmp.routing import decode_route_update
from rmp.transports import SimulatedMedium, TransportProfile

# Lossless Wi-Fi, as in tests/conftest.py, so the Python nodes'
# advertisements and directed sends are deterministic.
WIFI_LOSSLESS = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)

IMPL_RS = Path(__file__).resolve().parent.parent / "impl-rs"


def _cargo() -> str | None:
    found = shutil.which("cargo")
    if found:
        return found
    # rustup installs Cargo here without always putting it on PATH.
    candidate = Path.home() / ".cargo" / "bin" / "cargo"
    return str(candidate) if candidate.is_file() else None


pytestmark = pytest.mark.skipif(
    _cargo() is None, reason="Cargo is not installed"
)


@lru_cache(maxsize=1)
def harness_binary() -> Path:
    cargo = _cargo()
    assert cargo is not None  # guarded by pytestmark
    subprocess.run(
        [cargo, "build", "--bin", "interop-harness"],
        cwd=IMPL_RS,
        check=True,
        capture_output=True,
        text=True,
        timeout=600,
    )
    binary = IMPL_RS / "target" / "debug" / "interop-harness"
    assert binary.is_file(), f"harness binary missing after build: {binary}"
    return binary


class RsNode:
    """The Rust node in its harness process, one JSON line per
    command. Every response carries the node's snapshot and the
    frames it transmitted while handling the command."""

    def __init__(self, name: str = "B"):
        self._proc = subprocess.Popen(
            [str(harness_binary()), name],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        info = self.command({"cmd": "info"})
        self.node_id = info["node_id"]
        self.encryption_pubkey = bytes.fromhex(info["encryption_pubkey"])

    def command(self, payload: dict) -> dict:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise AssertionError("Rust harness closed stdout unexpectedly")
        response = json.loads(line)
        assert "error" not in response, response
        return response

    def receive(self, frame: bytes, from_node: str | None = None) -> dict:
        payload = {"cmd": "receive", "frame": frame.hex()}
        if from_node is not None:
            payload["from"] = from_node
        return self.command(payload)

    def close(self) -> None:
        try:
            self.command({"cmd": "quit"})
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=5)


@contextmanager
def rs_node(name: str = "B"):
    node = RsNode(name)
    try:
        yield node
    finally:
        node.close()


def exchange_beacons(rs: RsNode, *python_nodes: Node) -> None:
    """Each Python node beacons to the Rust node (which learns it
    and its X25519 key), and the Rust node's beacon is delivered to
    each Python node (which learns the Rust node the same way)."""
    for node in python_nodes:
        response = rs.receive(node.send_beacon().to_bytes())
        assert response["status"] == "beacon"
        assert node.node_id in response["neighbors"]
    rs_beacon = bytes.fromhex(rs.command({"cmd": "beacon"})["outbox"][0])
    for node in python_nodes:
        assert node.receive(rs_beacon) == "beacon"
        assert node.known_encryption_key(rs.node_id) == rs.encryption_pubkey


def test_rs_node_relays_encrypted_text_between_python_nodes():
    """A (Python) -> B (Rust relay) -> C (Python): B floods the
    packet onward without being able to read it, C decrypts it."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with rs_node("B") as b:
        exchange_beacons(b, a, c)

        # A beacon replayed to the Rust node is rejected, not
        # relearned: the fresh frame (counter advanced) is accepted
        # once, the identical frame again is a replay. The wait is
        # SPEC 4.4's 0.5 s minimum gap between accepted beacons from
        # one node, which the Rust node enforces (following the
        # Python reference) and the JavaScript node does not.
        time.sleep(0.6)
        fresh_beacon = a.send_beacon().to_bytes()
        assert b.receive(fresh_beacon)["status"] == "beacon"
        assert b.receive(fresh_beacon)["status"] == "invalid"
        # A and C are not neighbors — B sits between them and beacons
        # are never relayed — so A cannot have learned C's key from a
        # beacon. The explicit out-of-band key encrypts the text, as
        # the Python API allows; B only ever sees the envelope.
        packet = a.send_text(
            c.node_id,
            "secret across implementations",
            encrypt_to=c.identity.encryption_public_key_bytes,
        )
        assert packet.payload["encrypted"] is True

        relayed = b.receive(packet.to_cbor())
        assert relayed["status"] == "relayed"
        assert relayed["inbox"] == []  # not for B, and unreadable to B
        assert len(relayed["outbox"]) == 1
        relay_frame = bytes.fromhex(relayed["outbox"][0])
        assert Packet.from_bytes(relay_frame).ttl == packet.ttl - 1

        assert c.receive(relay_frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
        assert c.decrypt_text(received) == "secret across implementations"


def test_rs_node_originates_encrypted_text_and_sos_for_python():
    """B (Rust) encrypts to A (Python) with the key from A's beacon
    — no explicit key — and A decrypts; B's SOS broadcast is
    delivered to Python nodes; A's auto-encrypted reply is read
    by B."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with rs_node("B") as b:
        exchange_beacons(b, a, c)

        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id, "text": "hi from Rust"}
        )
        assert sent["encrypted"] is True  # learned A's key from its beacon
        frame = bytes.fromhex(sent["outbox"][0])
        assert Packet.from_bytes(frame).payload["encrypted"] is True
        assert a.receive(frame) == "delivered"
        received = next(
            p for p in a.inbox if p.packet_id == sent["packet_id"]
        )
        assert a.decrypt_text(received) == "hi from Rust"

        # Python -> Rust direct, auto-encrypted from the Rust beacon.
        reply = a.send_text(b.node_id, "hi from Python")
        assert reply.payload["encrypted"] is True
        delivered = b.receive(reply.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["text"] == "hi from Python"

        # Rust SOS broadcast: delivered (and relay attempted) at both
        # Python nodes, readable text in their inboxes.
        sos = b.command({"cmd": "send_sos", "text": "SOS from the Rust node"})
        sos_frame = bytes.fromhex(sos["outbox"][0])
        for node in (a, c):
            assert node.receive(sos_frame) == "relayed"
            entry = next(
                p for p in node.inbox if p.packet_id == sos["packet_id"]
            )
            assert entry.type == PacketType.SOS
            assert entry.payload["text"] == "SOS from the Rust node"


class CaptureStub:
    """A stand-in on a Python node's simulated medium that records
    every frame delivered to it. Registered under the Rust node's
    id, it captures what the Python node broadcasts and what it
    sends directed to the Rust next hop; registered under another
    id, it proves a flood would have reached a bystander that a
    directed send does not."""

    def __init__(self, node_id: str):
        self.node_id = node_id
        self.frames: list[bytes] = []

    def receive(self, raw: bytes, via: str = "", from_node: str | None = None):
        self.frames.append(raw)
        return "captured"

    def drain(self) -> list[bytes]:
        frames, self.frames = self.frames, []
        return frames


def test_rs_and_python_route_tables_converge_and_unicast_routes():
    """A (Python) — B (Rust) — C (Python): route advertisements
    converge both ways and unicast then goes directed.

    Each Python node sits on its own simulated medium with a
    capture stub standing in for B (and, on A's medium, a bystander
    D), so A and C never hear each other directly — every route
    they learn to each other comes through B's advertisements, and
    a directed send from A is distinguishable from a flood by D
    hearing nothing."""
    medium_a = SimulatedMedium(seed=1)
    medium_c = SimulatedMedium(seed=2)
    a = Node(Identity.generate("A"), medium=medium_a, profiles=[WIFI_LOSSLESS])
    c = Node(Identity.generate("C"), medium=medium_c, profiles=[WIFI_LOSSLESS])
    with rs_node("B") as b:
        stub_b_on_a = CaptureStub(b.node_id)
        stub_d_on_a = CaptureStub("dd" * 32)
        stub_b_on_c = CaptureStub(b.node_id)
        medium_a.register(stub_b_on_a, 0.0, 0.0)
        medium_a.register(stub_d_on_a, 0.0, 0.0)
        medium_c.register(stub_b_on_c, 0.0, 0.0)
        exchange_beacons(b, a, c)
        stub_b_on_a.drain()
        stub_d_on_a.drain()
        stub_b_on_c.drain()

        def deliver_to_rust(frames: list[bytes]) -> dict:
            response = {}
            for frame in frames:
                response = b.receive(frame)
                assert response["status"] == "route-update"
            return response

        # C advertises its own route; the Rust node learns it
        # direct and triggered-advertises the new route at once.
        assert c.advertise_routes() == 1
        response = deliver_to_rust(stub_b_on_c.drain())
        routes = {r["destination"]: r for r in response["routes"]}
        assert routes[c.node_id]["next_hop"] == c.node_id
        assert routes[c.node_id]["metric"] == 256
        assert len(response["outbox"]) == 1  # triggered update
        triggered = bytes.fromhex(response["outbox"][0])
        assert decode_route_update(triggered).entries == ((c.node_id, 256, 1),)
        # A learns C via B from that triggered update alone.
        assert a.receive(triggered) == "route-update"
        route = a.routes.lookup(c.node_id)
        assert route is not None
        assert (route.next_hop, route.metric) == (b.node_id, 512)
        stub_b_on_a.drain()  # A's own triggered update, not delivered
        stub_d_on_a.drain()

        # Symmetric: A advertises, Rust learns A, C learns A via B
        # from the Rust node's triggered update.
        assert a.advertise_routes() == 1
        response = deliver_to_rust(stub_b_on_a.drain())
        routes = {r["destination"]: r for r in response["routes"]}
        assert routes[a.node_id]["next_hop"] == a.node_id
        assert routes[a.node_id]["metric"] == 256
        assert len(response["outbox"]) == 1
        triggered = bytes.fromhex(response["outbox"][0])
        assert c.receive(triggered) == "route-update"
        route = c.routes.lookup(a.node_id)
        assert route is not None
        assert (route.next_hop, route.metric) == (b.node_id, 512)
        stub_b_on_c.drain()

        # The Rust node's full advertisement (own route plus A and
        # C: three entries, two LoRa-sized frames) teaches both
        # Python nodes the direct route to B.
        advertised = b.command({"cmd": "advertise_routes"})
        assert advertised["frames"] == 2
        for frame_hex in advertised["outbox"]:
            frame = bytes.fromhex(frame_hex)
            assert len(frame) <= 200
            assert len(decode_route_update(frame).entries) <= 2
            assert a.receive(frame) == "route-update"
            assert c.receive(frame) == "route-update"
        for node, other in ((a, c), (c, a)):
            direct = node.routes.lookup(b.node_id)
            assert direct is not None
            assert (direct.next_hop, direct.metric) == (b.node_id, 256)
            indirect = node.routes.lookup(other.node_id)
            assert indirect is not None
            assert (indirect.next_hop, indirect.metric) == (b.node_id, 512)
        stub_b_on_a.drain()
        stub_d_on_a.drain()
        stub_b_on_c.drain()

        # Rust-originated unicast to C goes directed to the next
        # hop (C itself), not flooded; C decrypts it.
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id, "text": "routed from Rust"}
        )
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == c.node_id
        frame = bytes.fromhex(sent["directed_outbox"][0]["frame"])
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == sent["packet_id"])
        assert c.decrypt_text(received) == "routed from Rust"

        # A -> C unicast is directed to B only: the bystander D on
        # A's medium hears nothing, where a flood would reach it.
        packet = a.send_text(
            c.node_id,
            "routed across implementations",
            encrypt_to=c.identity.encryption_public_key_bytes,
        )
        captured = stub_b_on_a.drain()
        assert len(captured) == 1
        assert stub_d_on_a.drain() == []
        # The Rust relay forwards it directed to C, not flooded.
        relayed = b.receive(captured[0])
        assert relayed["status"] == "relayed"
        assert relayed["outbox"] == []
        assert len(relayed["directed_outbox"]) == 1
        assert relayed["directed_outbox"][0]["target"] == c.node_id
        frame = bytes.fromhex(relayed["directed_outbox"][0]["frame"])
        assert Packet.from_bytes(frame).ttl == packet.ttl - 1
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
        assert c.decrypt_text(received) == "routed across implementations"


# Lossless LoRa, as in tests/test_ack.py: 200-byte frames, so a
# long text must fragment and its ACKs must fit the same frame.
LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)

TEXT_500 = "Emergency: we are stranded at the central square. " * 10


class BridgeStub(CaptureStub):
    """A capture stub that can also bridge synchronously to the
    Rust node: in bridge mode every frame the Python node sends
    directed/broadcast to the Rust node's id is handed to the
    harness at once, and the Rust node's ACK frames are handed
    straight back to the Python node — so the Python reliable
    sender's tracker sees the ACKs during its own transmission,
    exactly as it would with a Python destination on the medium.
    In capture mode it only records, for the driver to deliver."""

    def __init__(self, node_id: str, rs: RsNode, python_node: Node):
        super().__init__(node_id)
        self.rs = rs
        self.python_node = python_node
        self.bridge = False
        self.bridged_acks: list[bytes] = []

    def receive(self, raw: bytes, via: str = "", from_node: str | None = None):
        if not self.bridge:
            return super().receive(raw, via=via, from_node=from_node)
        response = self.rs.receive(raw, from_node=from_node)
        ack_frames = [bytes.fromhex(frame) for frame in response["outbox"]]
        ack_frames += [
            bytes.fromhex(entry["frame"])
            for entry in response["directed_outbox"]
        ]
        for ack in ack_frames:
            assert is_ack(ack)
            self.bridged_acks.append(ack)
            assert self.python_node.receive(ack, from_node=self.rs.node_id) == "ack"
        return "bridged"


def test_rs_reliable_long_text_both_directions():
    """A (Python, LoRa profile) <-> B (Rust): a 500-character text
    crosses reliably each way in simulation — fragments of at
    most 200 bytes, signed bitmap ACKs back, and the sender
    reporting delivery only on the destination's complete ACK.
    Rust -> Python is driven frame by frame (the Rust reliable
    send is non-blocking: first round, then poll_reliable);
    Python -> Rust runs through the bridge stub so the Python
    tracker's synchronous ACK flow is the real one."""
    medium = SimulatedMedium(seed=7)
    a = Node(Identity.generate("A"), medium=medium, profiles=[LORA_LOSSLESS])
    with rs_node("B") as b:
        stub = BridgeStub(b.node_id, b, a)
        medium.register(stub, 0.0, 0.0)
        exchange_beacons(b, a)
        stub.drain()

        # Rust -> Python: fragments out, Python's signed ACKs back,
        # Rust reports delivered on poll.
        sent = b.command(
            {
                "cmd": "send_text_reliable",
                "destination": a.node_id,
                "text": TEXT_500,
                "ack_wait_ms": 0,
            }
        )
        assert sent["encrypted"] is True  # learned A's key from its beacon
        assert sent["delivered"] is False  # pending until ACKs arrive
        assert sent["attempts"] == 1
        fragments = [bytes.fromhex(frame) for frame in sent["outbox"]]
        fragments += [
            bytes.fromhex(entry["frame"]) for entry in sent["directed_outbox"]
        ]
        total = len(fragments)
        assert total > 1
        assert sent["missing"] == list(range(total))
        for index, frame in enumerate(fragments):
            assert len(frame) <= 200
            assert is_fragment(frame)
            fragment = decode_fragment(frame)
            assert fragment.packet_id == sent["packet_id"]
            assert (fragment.index, fragment.total) == (index, total)
            assert fragment.destination == a.node_id
            assert fragment.ttl == 5
        statuses = [
            a.receive(frame, from_node=b.node_id) for frame in fragments
        ]
        assert statuses[-1] == "delivered"
        received = next(p for p in a.inbox if p.packet_id == sent["packet_id"])
        assert a.decrypt_text(received) == TEXT_500
        # Python ACKed directed to the Rust node (the stub captured
        # them on the medium): partials, then one complete ACK
        # signed by A.
        ack_frames = stub.drain()
        assert len(ack_frames) == total
        assert all(is_ack(frame) and len(frame) <= 200 for frame in ack_frames)
        complete = decode_ack(ack_frames[-1])
        assert complete.is_complete()
        assert complete.verify(a.node_id)
        for ack in ack_frames:
            response = b.receive(ack, from_node=a.node_id)
            assert response["status"] == "ack"
            assert response["outbox"] == []  # origin stops its ACKs
            assert response["directed_outbox"] == []
        polled = b.command(
            {"cmd": "poll_reliable", "packet_id": sent["packet_id"]}
        )
        assert polled["delivered"] is True
        assert polled["attempts"] == 1
        assert polled["fragments_sent"] == total
        assert polled["missing"] == []
        assert polled["stored"] is False

        # Python -> Rust: the bridge stub hands each fragment to
        # the Rust node and its signed ACKs straight back, so the
        # Python tracker completes in one attempt.
        stub.bridge = True
        packet, result = a.send_text_reliable(
            b.node_id, TEXT_500, ack_wait_s=0.01
        )
        assert result.delivered is True
        assert result.attempts == 1
        assert result.missing == []
        assert stub.bridged_acks
        assert decode_ack(stub.bridged_acks[-1]).is_complete()
        assert decode_ack(stub.bridged_acks[-1]).verify(b.node_id)
        info = b.command({"cmd": "info"})
        entry = next(
            e for e in info["inbox"] if e["packet_id"] == packet.packet_id
        )
        assert entry["text"] == TEXT_500
