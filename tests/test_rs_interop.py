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
flooding, a long text crossing reliably in both directions
(fragments one way, signed bitmap ACKs back, delivery reported
by the sender's tracker), and key rotation and revocation
crossing both ways (the Rust node rotates and Python follows it
to the new address and encryption key, a packet to the retired
address still delivered through the alias; a Python node rotates
and revokes and the Rust node follows, forwards the flooded
frames, and drops the revoked origin's packets; official
revocations signed by each implementation are applied by the
other under its trust list), and persistence files crossing both
ways (a Python-written identity PEM and store JSON load in the
Rust node and its retry delivers the queued packet; a
Rust-written identity and store, attempt count included, load in
Python and deliver).

Simulation only, with one exception: the last test exchanges frames
with the Rust node over real loopback TCP sockets (still no radio).
Skipped when Cargo is not installed; the harness binary is built
once per test session when it is.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from contextlib import contextmanager
from dataclasses import replace
from functools import lru_cache
from pathlib import Path

import pytest

from rmp import crypto
from rmp.ack import decode_ack, is_ack
from rmp.broadcast import OfficialChannel
from rmp.fragment import decode_fragment, is_fragment
from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType
from rmp.presence import Beacon
from rmp.rotation import (
    Revocation,
    RotationAnnouncement,
    is_revocation,
    is_rotation,
)
from rmp.routing import decode_route_update
from rmp.store import PacketStore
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

    def __init__(self, name: str = "B", identity_path=None, store_path=None):
        self._proc = subprocess.Popen(
            [str(harness_binary()), name,
             str(identity_path) if identity_path else "-",
             str(store_path) if store_path else "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        info = self.command({"cmd": "info"})
        self.node_id = info["node_id"]
        self.signing_pubkey = bytes.fromhex(info["signing_pubkey"])
        self.encryption_pubkey = bytes.fromhex(info["encryption_pubkey"])

    def command(self, payload: dict, allow_error: bool = False) -> dict:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise AssertionError("Rust harness closed stdout unexpectedly")
        response = json.loads(line)
        if not allow_error:
            assert "error" not in response, response
        # The snapshot always names the current identity, so a
        # rotation is followed from the response alone.
        self.node_id = response["node_id"]
        self.signing_pubkey = bytes.fromhex(response["signing_pubkey"])
        self.encryption_pubkey = bytes.fromhex(response["encryption_pubkey"])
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
def rs_node(name: str = "B", identity_path=None, store_path=None):
    node = RsNode(name, identity_path=identity_path, store_path=store_path)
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


def test_rs_rotation_python_follows_and_alias_delivers():
    """B (Rust) rotates its identity: A (Python) verifies the
    announcement, resolves the retired address to the new one,
    learns the new encryption key from the announcement itself,
    and its next encrypted text — addressed to the OLD id — is
    re-addressed and decrypted by B under the new key. A stale
    packet still carrying the old destination is delivered
    through B's alias, and B's beacon counter restarts at 1."""
    a = Node(Identity.generate("A"))
    with rs_node("B") as b:
        exchange_beacons(b, a)
        old_b = b.node_id
        assert a.known_encryption_key(old_b) == b.encryption_pubkey

        rotated = b.command({"cmd": "rotate_identity"})
        assert rotated["old_node_id"] == old_b
        assert rotated["new_node_id"] == b.node_id != old_b
        assert rotated["old_node_ids"] == [old_b]
        assert len(rotated["outbox"]) == 1
        frame = bytes.fromhex(rotated["outbox"][0])
        assert len(frame) <= 200  # fits a LoRa frame
        assert is_rotation(frame)
        announcement = RotationAnnouncement.from_bytes(frame)
        assert announcement.verify()  # signed with the OLD key
        assert announcement.old_node_id == old_b
        assert announcement.new_node_id == b.node_id
        assert announcement.new_enc_pubkey == b.encryption_pubkey

        assert a.receive(frame) == "rotation"
        assert a.resolve(old_b) == b.node_id
        assert a.known_encryption_key(old_b) is None
        assert a.known_encryption_key(b.node_id) == b.encryption_pubkey

        # Addressed to the retired id, delivered to the new one,
        # encrypted to the new key learned from the announcement.
        packet = a.send_text(old_b, "still you, under the new key?")
        assert packet.destination == b.node_id
        assert packet.payload["encrypted"] is True
        delivered = b.receive(packet.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["destination"] == b.node_id
        assert delivered["inbox"][-1]["text"] == "still you, under the new key?"

        # A packet built before the rotation, still carrying the
        # old destination, arrives through the alias.
        stale = Packet(
            type=PacketType.TEXT,
            origin=a.node_id,
            origin_pubkey=a.identity.public_key_bytes,
            destination=old_b,
            payload={"encrypted": False, "text": "old address, still you?"},
        )
        stale.sign(a.identity.sign)
        delivered = b.receive(stale.to_bytes())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["destination"] == old_b
        assert delivered["inbox"][-1]["text"] == "old address, still you?"

        # The new identity beacons like a restarted node
        # (counter 1) and A learns it as a neighbor.
        beacon_frame = bytes.fromhex(b.command({"cmd": "beacon"})["outbox"][0])
        assert Beacon.from_bytes(beacon_frame).counter == 1
        assert a.receive(beacon_frame) == "beacon"
        assert b.node_id in a.neighbors

        # B still encrypts to A with the key learned before it
        # rotated, now signing as the new identity.
        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id, "text": "still me"}
        )
        assert sent["encrypted"] is True
        frame = bytes.fromhex(sent["outbox"][0])
        assert Packet.from_bytes(frame).origin == b.node_id
        assert a.receive(frame) == "delivered"
        received = next(p for p in a.inbox if p.packet_id == sent["packet_id"])
        assert a.decrypt_text(received) == "still me"


def test_python_rotation_and_revocation_rust_follows_and_drops():
    """A (Python) rotates: B (Rust) verifies, resolves the old
    address, floods the announcement onward to C (Python), and
    its next encrypted text — addressed to A's OLD id — reaches
    A under the new key. Then A revokes itself: B forwards the
    revocation, drops A's later packets (new and retired origin
    alike) and ignores its beacons. A forged and an untrusted
    revocation of C do not block C's genuine one at B."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with rs_node("B") as b:
        exchange_beacons(b, a, c)
        old_a_identity = a.identity
        old_a = a.node_id

        announcement = a.rotate_identity()  # no medium: frame by hand
        assert a.node_id != old_a
        received = b.receive(announcement.to_bytes())
        assert received["status"] == "rotation"
        # Flooded onward once, TTL decremented, signature intact.
        assert len(received["outbox"]) == 1
        forwarded = bytes.fromhex(received["outbox"][0])
        assert is_rotation(forwarded)
        forwarded_announcement = RotationAnnouncement.from_bytes(forwarded)
        assert forwarded_announcement.ttl == announcement.ttl - 1
        assert forwarded_announcement.verify()
        assert c.receive(forwarded) == "rotation"
        assert c.resolve(old_a) == a.node_id
        resolved = b.command({"cmd": "resolve", "node_id": old_a})
        assert resolved["resolved"] == a.node_id
        assert resolved["revoked"] is False

        # Addressed to A's retired id, re-addressed to the new
        # one and encrypted to the new key from the announcement.
        sent = b.command(
            {
                "cmd": "send_text",
                "destination": old_a,
                "text": "followed you to the new key",
            }
        )
        assert sent["encrypted"] is True
        frame = bytes.fromhex(
            (sent["outbox"] or [sent["directed_outbox"][0]["frame"]])[0]
        )
        assert Packet.from_bytes(frame).destination == a.node_id
        assert a.receive(frame) == "delivered"
        received_packet = next(
            p for p in a.inbox if p.packet_id == sent["packet_id"]
        )
        assert a.decrypt_text(received_packet) == "followed you to the new key"

        # A revokes itself; B forwards the revocation to C and
        # drops A locally.
        revocation = a.revoke_self("compromised")
        received = b.receive(revocation.to_bytes())
        assert received["status"] == "revocation"
        assert len(received["outbox"]) == 1
        forwarded = bytes.fromhex(received["outbox"][0])
        assert is_revocation(forwarded)
        assert Revocation.from_bytes(forwarded).ttl == revocation.ttl - 1
        assert c.receive(forwarded) == "revocation"
        assert c.key_registry.is_revoked(a.node_id)
        for node_id in (a.node_id, old_a):
            resolved = b.command({"cmd": "resolve", "node_id": node_id})
            assert resolved["revoked"] is True
        assert a.node_id not in received["neighbors"]

        # Packets from the revoked origin — the new key and the
        # retired one, which resolves into it — are dropped
        # before routing, and its beacons are ignored.
        inbox_before = len(received["inbox"])
        for identity in (a.identity, old_a_identity):
            packet = Packet(
                type=PacketType.TEXT,
                origin=identity.node_id,
                origin_pubkey=identity.public_key_bytes,
                destination=b.node_id,
                payload={"encrypted": False, "text": "I am still here"},
            )
            packet.sign(identity.sign)
            dropped = b.receive(packet.to_bytes())
            assert dropped["status"] == "revoked"
            assert len(dropped["inbox"]) == inbox_before
            assert dropped["outbox"] == []
        beacon = Beacon.create(a.identity, 99)
        ignored = b.receive(beacon.to_bytes())
        assert ignored["status"] == "beacon"
        assert a.node_id not in ignored["neighbors"]

        # Forged and untrusted revocations of C must not block
        # C's genuine self-revocation at B.
        genuine = Revocation.create(c.identity, c.identity.public_key_bytes)
        forged = replace(genuine, signature=b"\x00" * 64)
        stranger = Identity.generate("S")
        untrusted = Revocation.create(stranger, c.identity.public_key_bytes)
        for frame in (forged.to_bytes(), untrusted.to_bytes()):
            received = b.receive(frame)
            assert received["status"] == "revocation"
            assert received["outbox"] == []  # rejected frames do not flood
        assert b.command({"cmd": "resolve", "node_id": c.node_id})["revoked"] is False
        packet = c.send_text(b.node_id, "before my revocation")
        assert b.receive(packet.to_cbor())["status"] == "delivered"
        received = b.receive(genuine.to_bytes())
        assert received["status"] == "revocation"
        assert len(received["outbox"]) == 1  # the genuine one floods
        packet = Packet(
            type=PacketType.TEXT,
            origin=c.node_id,
            origin_pubkey=c.identity.public_key_bytes,
            destination=b.node_id,
            payload={"encrypted": False, "text": "after my revocation"},
        )
        packet.sign(c.identity.sign)
        assert b.receive(packet.to_bytes())["status"] == "revoked"


def test_official_revocation_crosses_between_python_and_rust():
    """Official revocations signed by each implementation are
    applied by the other under its trust list: a Python official
    key revokes A and B (Rust, trusting it) drops A's packets;
    the Rust node, trusted as an official key by C (Python),
    revokes D and C drops D's packets. The Rust node then
    revokes itself and refuses to send."""
    official = OfficialChannel.generate("Civil Defense")
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    d = Node(Identity.generate("D"))
    with rs_node("B") as b:
        exchange_beacons(b, a, c, d)
        trusted = b.command(
            {"cmd": "trust_official", "pubkey": official.public_key_bytes.hex()}
        )
        assert trusted["trusted_official_keys"] == [
            official.public_key_bytes.hex()
        ]
        # A's packet is delivered before the revocation.
        packet = a.send_text(b.node_id, "before the official revocation")
        assert b.receive(packet.to_cbor())["status"] == "delivered"

        revocation = Revocation.create(
            official.identity, a.identity.public_key_bytes, reason="abuse"
        )
        received = b.receive(revocation.to_bytes())
        assert received["status"] == "revocation"
        assert len(received["outbox"]) == 1  # flooded onward
        assert a.node_id not in received["neighbors"]
        packet = Packet(
            type=PacketType.TEXT,
            origin=a.node_id,
            origin_pubkey=a.identity.public_key_bytes,
            destination=b.node_id,
            payload={"encrypted": False, "text": "after the revocation"},
        )
        packet.sign(a.identity.sign)
        assert b.receive(packet.to_bytes())["status"] == "revoked"

        # The other direction: C trusts the Rust node's key as
        # official, the Rust node revokes D, C applies it.
        c.trusted_official_keys.add(b.signing_pubkey)
        packet = d.send_text(c.node_id, "before the Rust revocation")
        assert c.receive(packet.to_bytes()) == "delivered"
        revoked = b.command(
            {
                "cmd": "revoke_other",
                "pubkey": d.identity.public_key_bytes.hex(),
                "reason": "abuse",
            }
        )
        assert revoked["revoked_node_id"] == d.node_id
        assert len(revoked["outbox"]) == 1
        frame = bytes.fromhex(revoked["outbox"][0])
        assert is_revocation(frame)
        assert Revocation.from_bytes(frame).verify(
            trusted_official_keys={b.signing_pubkey}
        )
        assert c.receive(frame) == "revocation"
        assert c.key_registry.is_revoked(d.node_id)
        packet = Packet(
            type=PacketType.TEXT,
            origin=d.node_id,
            origin_pubkey=d.identity.public_key_bytes,
            destination=c.node_id,
            payload={"encrypted": False, "text": "after the Rust revocation"},
        )
        packet.sign(d.identity.sign)
        assert c.receive(packet.to_bytes()) == "revoked"

        # The Rust node revokes itself: the frame verifies as a
        # self-revocation at C, and B refuses to send afterwards.
        revoked = b.command({"cmd": "revoke_self", "reason": "compromised"})
        assert revoked["revoked_self"] is True
        frame = bytes.fromhex(revoked["outbox"][0])
        assert Revocation.from_bytes(frame).verify()
        assert c.receive(frame) == "revocation"
        assert c.key_registry.is_revoked(b.node_id)
        refused = b.command(
            {"cmd": "send_text", "destination": c.node_id, "text": "after"},
            allow_error=True,
        )
        assert "revoked" in refused["error"]
        refused = b.command({"cmd": "rotate_identity"}, allow_error=True)
        assert "revoked" in refused["error"]


def test_rs_and_python_talk_over_real_loopback_tcp():
    """The Rust transport (impl-rs/src/transport.rs) is real TCP on
    127.0.0.1 with the Python framing (SPEC 6.1): beacons cross in
    both directions, each side learns the other's X25519 key, and
    an encrypted text crosses each way over sockets — no frame is
    handed between processes by this test. (This exposed a real
    gap: Python used to drop non-packet frames arriving over TCP
    and never sent beacons/ACKs there, so TCP-only nodes could
    not discover keys; both sides now carry every frame type.)"""
    a = Node(Identity.generate("A"))
    with rs_node("B") as b:
        listening = b.command({"cmd": "tcp_listen"})
        rust_port = listening["tcp_port"]
        assert rust_port > 0
        a.start_tcp(0)
        try:
            python_port = a._tcp.actual_port
            a.add_tcp_peer("127.0.0.1", rust_port)
            b.command(
                {"cmd": "tcp_add_peer", "port": python_port, "node_id": a.node_id}
            )

            # Rust beacon -> Python over a real socket: A learns B
            # and its encryption key.
            b.command({"cmd": "beacon"})
            deadline = time.time() + 5
            while a.known_encryption_key(b.node_id) is None:
                assert time.time() < deadline, "Python never learned the Rust beacon"
                time.sleep(0.02)
            assert a.known_encryption_key(b.node_id) == b.encryption_pubkey

            # Python beacon -> Rust over a real socket.
            a.send_beacon()
            polled = b.command({"cmd": "tcp_poll", "wait_ms": 5000})
            assert polled["tcp_statuses"] == ["beacon"]
            assert a.node_id in polled["neighbors"]

            # Encrypted text Python -> Rust over TCP.
            packet = a.send_text(b.node_id, "python to rust over tcp")
            assert packet.payload["encrypted"] is True
            polled = b.command({"cmd": "tcp_poll", "wait_ms": 5000})
            assert polled["tcp_statuses"] == ["delivered"]
            assert polled["inbox"][-1]["text"] == "python to rust over tcp"

            # Encrypted text Rust -> Python over TCP.
            sent = b.command(
                {
                    "cmd": "send_text",
                    "destination": a.node_id,
                    "text": "rust to python over tcp",
                }
            )
            assert sent["encrypted"] is True
            deadline = time.time() + 5
            while not a.inbox:
                assert time.time() < deadline, "Python never received the Rust text"
                time.sleep(0.02)
            assert a.decrypt_text(a.inbox[-1]) == "rust to python over tcp"
        finally:
            a.stop_tcp()


def test_rs_node_loads_python_identity_and_store_files(tmp_path):
    """Persistence files cross implementations: an identity PEM and
    a store JSON written by Python load in the Rust node — same
    node_id, same X25519 key, queued packet retried and delivered
    to a Python node, store file emptied by the delivery."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    b_identity = Identity.generate("B")
    identity_path = tmp_path / "identity.pem"
    store_path = tmp_path / "store.json"
    b_identity.save(identity_path)
    packet = a.send_text(c.node_id, "stored by Python, delivered by Rust",
                         encrypt_to=c.identity.encryption_public_key_bytes)
    PacketStore(path=store_path).add(packet)
    with rs_node("B", identity_path=identity_path,
                 store_path=store_path) as b:
        assert b.node_id == b_identity.node_id
        assert b.encryption_pubkey == b_identity.encryption_public_key_bytes
        assert b.command({"cmd": "info"})["pending"] == 1
        retried = b.command({"cmd": "retry_pending"})
        assert retried["sent"] == [packet.packet_id]
        assert retried["pending"] == 0
        assert len(retried["outbox"]) == 1
        frame = bytes.fromhex(retried["outbox"][0])
        # A relay copy: one hop spent on the retry.
        assert Packet.from_bytes(frame).ttl == packet.ttl - 1
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
        assert c.decrypt_text(received) == "stored by Python, delivered by Rust"
    assert PacketStore(path=store_path).all_pending() == []
    assert json.loads(store_path.read_text(encoding="utf-8")) == {}


def test_python_loads_rs_identity_and_store_files(tmp_path):
    """The other direction: the Rust node generates and saves its
    identity, queues a packet with nobody in range and counts a
    failed retry attempt; Python then loads both files — same
    node_id and key, the packet pending with attempts == 1, its
    signature verifying, delivered to its Python destination."""
    c = Node(Identity.generate("C"))
    identity_path = tmp_path / "identity.pem"
    store_path = tmp_path / "store.json"
    with rs_node("B", identity_path=identity_path,
                 store_path=store_path) as b:
        rs_node_id = b.node_id
        rs_encryption_pubkey = b.encryption_pubkey
        b.command({"cmd": "set_transmit", "reached": 0})
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "stored by Rust, delivered by Python",
             "recipient_enc_key":
                 c.identity.encryption_public_key_bytes.hex()}
        )
        assert sent["outbox"] == []
        assert sent["pending"] == 1
        retried = b.command({"cmd": "retry_pending"})
        assert retried["sent"] == []  # still nobody in range
        assert retried["pending"] == 1
    identity = Identity.load(identity_path)
    assert identity.node_id == rs_node_id
    assert identity.encryption_public_key_bytes == rs_encryption_pubkey
    on_disk = json.loads(store_path.read_text(encoding="utf-8"))
    entry = on_disk[f"{rs_node_id}:{sent['packet_id']}"]
    assert entry["destination"] == c.node_id
    assert entry["attempts"] == 1
    pending = PacketStore(path=store_path).pending_for(c.node_id)
    assert [p.packet_id for p in pending] == [sent["packet_id"]]
    assert pending[0].verify(crypto.verify_signature)
    assert c.receive(pending[0].to_cbor()) == "delivered"
    received = next(p for p in c.inbox if p.packet_id == sent["packet_id"])
    assert c.decrypt_text(received) == "stored by Rust, delivered by Python"


def test_payment_intent_crosses_between_rust_and_python():
    """Signed payment intent (SPEC section 8) both ways: the Rust
    node's intent is delivered at Python only because its own
    signature verifies there, Python's intent likewise at Rust, and
    a forged intent claiming the Rust node promised to pay is
    dropped and counted at Rust, never shown. Simulation only."""
    from rmp.payment import PaymentIntent

    a = Node(Identity.generate("A"))
    mallory = Node(Identity.generate("Mallory"))
    with rs_node("B") as b:
        exchange_beacons(b, a)

        sent = b.command(
            {"cmd": "send_payment", "destination": a.node_id,
             "amount": 1500, "currency": "BRL", "memo": "bread and milk"}
        )
        frame = bytes.fromhex(sent["outbox"][0])
        assert a.receive(frame) == "delivered"
        received = next(
            p for p in a.inbox if p.packet_id == sent["packet_id"]
        )
        intent = PaymentIntent.from_packet(received)
        assert intent.payer == b.node_id
        assert intent.payee == a.node_id
        assert intent.amount == 1500
        assert intent.verify(received.origin_pubkey) is True
        assert a.payment_dropped == 0

        reply = a.send_payment_intent(b.node_id, 2500, "BRL", "help")
        delivered = b.receive(reply.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["type"] == "PAYMENT_INTENT"
        assert delivered["payment_dropped"] == 0

        forged_intent = dict(reply.payload["intent"])
        forged_intent["payer"] = b.node_id
        forged_intent["payee"] = b.node_id
        forged_intent["amount"] = 999999
        forged = Packet(
            type=PacketType.PAYMENT_INTENT,
            origin=mallory.node_id,
            origin_pubkey=mallory.identity.public_key_bytes,
            destination=b.node_id,
            payload={"intent": forged_intent},
        )
        forged.sign(mallory.identity.sign)
        dropped = b.receive(forged.to_cbor())
        assert dropped["payment_dropped"] == 1
        assert all(
            entry["packet_id"] != forged.packet_id
            for entry in dropped["inbox"]
        )
