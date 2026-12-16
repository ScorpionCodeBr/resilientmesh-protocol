"""Live cross-implementation exchange: Python nodes <-> JavaScript node.

The conformance vectors (tests/test_vectors.py, impl-js/test.mjs)
prove the JavaScript implementation reads and writes the same frame
bytes. This suite proves the next step: a JavaScript node
(impl-js/node.mjs, driven through impl-js/interop-harness.mjs over
stdin/stdout JSON lines with hex frames) joins a simulated mesh with
Python reference nodes — beacons are exchanged and learned, an
encrypted text crosses Python -> JS relay -> Python and is decrypted
at the far end, a JS-originated encrypted text is decrypted by
Python, a JS SOS is delivered to Python nodes, and distance-vector
route advertisements converge both ways so unicast then goes
directed to the next hop instead of flooding.

Simulation only: frames are handed between processes by this test
(the loopback-TCP test excepted), no radio is involved. Skipped
when Node.js is not installed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from rmp import crypto
from rmp.ack import decode_ack
from rmp.fragment import fragment_bytes
from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType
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

HARNESS = (
    Path(__file__).resolve().parent.parent
    / "impl-js"
    / "interop-harness.mjs"
)

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="Node.js is not installed"
)


class JsNode:
    """The JavaScript node in its harness process, one JSON line
    per command. Every response carries the node's snapshot and the
    frames it transmitted while handling the command."""

    def __init__(self, name: str = "B", identity_path=None, store_path=None):
        self._proc = subprocess.Popen(
            ["node", str(HARNESS), name,
             str(identity_path) if identity_path else "-",
             str(store_path) if store_path else "-"],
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
            raise AssertionError("JS harness closed stdout unexpectedly")
        response = json.loads(line)
        assert "error" not in response, response
        return response

    def receive(self, frame: bytes, from_node: str | None = None) -> dict:
        payload = {"cmd": "receive", "frame": frame.hex()}
        if from_node is not None:
            payload["from_node"] = from_node
        return self.command(payload)

    def close(self) -> None:
        try:
            self.command({"cmd": "quit"})
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=5)


@contextmanager
def js_node(name: str = "B", identity_path=None, store_path=None):
    node = JsNode(name, identity_path=identity_path, store_path=store_path)
    try:
        yield node
    finally:
        node.close()


def exchange_beacons(js: JsNode, *python_nodes: Node) -> None:
    """Each Python node beacons to the JS node (which learns it and
    its X25519 key), and the JS node's beacon is delivered to each
    Python node (which learns the JS node the same way)."""
    for node in python_nodes:
        response = js.receive(node.send_beacon().to_bytes())
        assert response["status"] == "beacon"
        assert node.node_id in response["neighbors"]
    js_beacon = bytes.fromhex(js.command({"cmd": "beacon"})["outbox"][0])
    for node in python_nodes:
        assert node.receive(js_beacon) == "beacon"
        assert node.known_encryption_key(js.node_id) == js.encryption_pubkey


def test_js_node_relays_encrypted_text_between_python_nodes():
    """A (Python) -> B (JavaScript relay) -> C (Python): B floods the
    packet onward without being able to read it, C decrypts it."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with js_node("B") as b:
        exchange_beacons(b, a, c)

        # A beacon replayed to the JS node is rejected, not relearned:
        # the fresh frame (counter advanced) is accepted once, the
        # identical frame again is a replay. Wait past the JS node's
        # 0.5 s minimum accepted-beacon gap (SPEC 4.4) since A's
        # beacon in exchange_beacons, or the fresh frame would be
        # rate-limited instead of accepted.
        time.sleep(0.55)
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


def test_js_node_originates_encrypted_text_and_sos_for_python():
    """B (JavaScript) encrypts to A (Python) with the key from A's
    beacon — no explicit key — and A decrypts; B's SOS broadcast is
    delivered to Python nodes; A's auto-encrypted reply is read by B."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with js_node("B") as b:
        exchange_beacons(b, a, c)

        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id, "text": "hi from JS"}
        )
        assert sent["encrypted"] is True  # learned A's key from its beacon
        frame = bytes.fromhex(sent["outbox"][0])
        assert Packet.from_bytes(frame).payload["encrypted"] is True
        assert a.receive(frame) == "delivered"
        received = next(
            p for p in a.inbox if p.packet_id == sent["packet_id"]
        )
        assert a.decrypt_text(received) == "hi from JS"

        # Python -> JS direct, auto-encrypted from the JS beacon.
        reply = a.send_text(b.node_id, "hi from Python")
        assert reply.payload["encrypted"] is True
        delivered = b.receive(reply.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["text"] == "hi from Python"

        # JS SOS broadcast: delivered (and relay attempted) at both
        # Python nodes, readable text in their inboxes.
        sos = b.command({"cmd": "send_sos", "text": "SOS from the JS node"})
        sos_frame = bytes.fromhex(sos["outbox"][0])
        for node in (a, c):
            assert node.receive(sos_frame) == "relayed"
            entry = next(
                p for p in node.inbox if p.packet_id == sos["packet_id"]
            )
            assert entry.type == PacketType.SOS
            assert entry.payload["text"] == "SOS from the JS node"


def test_js_and_python_follow_each_others_rotation_and_revocation():
    """Key rotation/revocation (SPEC 4.6) across implementations:
    the JS node rotates and Python follows it to the new address and
    key; Python rotates and the JS node follows back; then each
    side's revocation makes the other drop the dead origin.
    Simulation only, like the rest of this suite."""
    a = Node(Identity.generate("A"))
    with js_node("B") as b:
        exchange_beacons(b, a)
        old_js_id = b.node_id

        # JS rotates: Python applies the announcement, resolves the
        # old address to the new one, and encrypts to the new key
        # carried by the announcement — no new beacon needed.
        rotated = b.command({"cmd": "rotate"})
        assert rotated["status"] == "rotated"
        assert rotated["node_id"] != old_js_id
        assert a.receive(bytes.fromhex(rotated["outbox"][0])) == "rotation"
        assert a.resolve(old_js_id) == rotated["node_id"]
        packet = a.send_text(old_js_id, "after your rotation")
        assert packet.destination == rotated["node_id"]
        assert packet.payload["encrypted"] is True
        delivered = b.receive(packet.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["text"] == "after your rotation"
        b.node_id = rotated["node_id"]
        b.encryption_pubkey = bytes.fromhex(rotated["encryption_pubkey"])

        # Python rotates: the JS node follows and its next text,
        # addressed to the retired Python address, arrives encrypted
        # at the new one.
        old_a_id = a.node_id
        announcement = a.rotate_identity()
        assert b.receive(announcement.to_bytes())["status"] == "rotation"
        sent = b.command(
            {"cmd": "send_text", "destination": old_a_id,
             "text": "after your rotation"}
        )
        assert sent["encrypted"] is True
        frame = Packet.from_bytes(bytes.fromhex(sent["outbox"][0]))
        assert frame.destination == a.node_id
        assert a.receive(frame.to_cbor()) == "delivered"
        received = next(p for p in a.inbox if p.packet_id == sent["packet_id"])
        assert a.decrypt_text(received) == "after your rotation"

        # JS revokes itself: Python drops a packet the JS node sent
        # before revoking, once the revocation has arrived.
        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id, "text": "last words"}
        )
        last_frame = bytes.fromhex(sent["outbox"][0])
        revoked = b.command({"cmd": "revoke_self"})
        assert a.receive(bytes.fromhex(revoked["outbox"][0])) == "revocation"
        assert a.receive(last_frame) == "revoked"

        # Python revokes itself: the JS node drops its earlier packet
        # the same way.
        last_packet = a.send_text(b.node_id, "last words from Python")
        revocation = a.revoke_self()
        assert b.receive(revocation.to_bytes())["status"] == "revocation"
        assert b.receive(last_packet.to_cbor())["status"] == "revoked"


def test_js_node_fragments_and_acks_with_python():
    """Fragmentation + bitmap ACKs (SPEC 6.5-6.6) across
    implementations, in simulation: Python fragments a long text to
    the JS node, which reassembles, delivers, and answers signed
    partial/complete ACKs Python verifies against the JS node's id,
    directed back to the neighbor that delivered each fragment
    (routed ACKs) instead of flooded; then the JS node, capped at
    LoRa-sized frames, fragments a long text back and Python
    reassembles and delivers it."""
    a = Node(Identity.generate("A"))
    long_text = "resilient mesh " * 40
    with js_node("B") as b:
        exchange_beacons(b, a)
        packet = a.send_text(b.node_id, long_text)
        fragments = fragment_bytes(
            packet.to_cbor(),
            packet.packet_id,
            destination=b.node_id,
            ttl=packet.ttl,
        )
        assert len(fragments) > 2
        assert all(len(fragment) <= 200 for fragment in fragments)
        acks = []
        for fragment in fragments:
            response = b.receive(fragment, from_node=a.node_id)
            # Routed ACKs: each ACK goes directed to A, the
            # neighbor that delivered the fragment, never flooded.
            assert response["outbox"] == []
            assert all(
                entry["target"] == a.node_id
                for entry in response["directed_outbox"]
            )
            acks.extend(
                bytes.fromhex(entry["frame"])
                for entry in response["directed_outbox"]
            )
        assert response["status"] == "delivered"
        assert response["inbox"][-1]["text"] == long_text
        decoded = [decode_ack(frame) for frame in acks]
        assert decoded, "JS destination sent no ACKs"
        assert all(ack.verify(b.node_id) for ack in decoded)
        assert decoded[0].received == frozenset({0})  # partial first
        assert decoded[-1].is_complete()  # complete only after delivery
        # The genuine complete ACK ends at the Python origin.
        assert a.receive(acks[-1]) == "ack"

        # JS -> Python: cap the JS node's frames at 200 bytes, so its
        # long text crosses as fragments Python reassembles.
        b.command({"cmd": "set_max_frame", "bytes": 200})
        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id, "text": long_text}
        )
        frames = [bytes.fromhex(frame) for frame in sent["outbox"]]
        assert len(frames) > 2
        assert all(len(frame) <= 200 for frame in frames)
        statuses = [a.receive(frame) for frame in frames]
        assert statuses[-1] == "delivered"
        received = next(p for p in a.inbox if p.packet_id == sent["packet_id"])
        assert a.decrypt_text(received) == long_text


def test_js_and_python_talk_over_real_loopback_tcp():
    """The JavaScript transport (impl-js/transport.mjs) is real TCP
    on 127.0.0.1 with the Python framing (SPEC 6.1): beacons cross
    in both directions, each side learns the other's X25519 key,
    and an encrypted text crosses each way over sockets — no frame
    is handed between processes by this test. Same-computer TCP,
    still no radio."""
    import time

    a = Node(Identity.generate("A"))
    with js_node("B") as b:
        js_port = b.command({"cmd": "tcp_listen"})["tcp_port"]
        assert js_port > 0
        a.start_tcp(0)
        try:
            python_port = a._tcp.actual_port
            a.add_tcp_peer("127.0.0.1", js_port)
            b.command(
                {"cmd": "tcp_add_peer", "port": python_port, "node_id": a.node_id}
            )

            # JS beacon -> Python over a real socket: A learns B and
            # its encryption key.
            b.command({"cmd": "beacon"})
            deadline = time.time() + 5
            while a.known_encryption_key(b.node_id) is None:
                assert time.time() < deadline, "Python never learned the JS beacon"
                time.sleep(0.02)
            assert a.known_encryption_key(b.node_id) == b.encryption_pubkey

            # Python beacon -> JS over a real socket.
            a.send_beacon()
            polled = b.command({"cmd": "tcp_poll", "wait_ms": 500})
            assert polled["tcp_statuses"] == ["beacon"]
            assert a.node_id in polled["neighbors"]

            # Encrypted text Python -> JS over TCP.
            packet = a.send_text(b.node_id, "python to js over tcp")
            assert packet.payload["encrypted"] is True
            polled = b.command({"cmd": "tcp_poll", "wait_ms": 500})
            assert polled["tcp_statuses"] == ["delivered"]
            assert polled["inbox"][-1]["text"] == "python to js over tcp"

            # Encrypted text JS -> Python over TCP.
            sent = b.command(
                {
                    "cmd": "send_text",
                    "destination": a.node_id,
                    "text": "js to python over tcp",
                }
            )
            assert sent["encrypted"] is True
            deadline = time.time() + 5
            while not a.inbox:
                assert time.time() < deadline, "Python never received the JS text"
                time.sleep(0.02)
            assert a.decrypt_text(a.inbox[-1]) == "js to python over tcp"
        finally:
            a.stop_tcp()


class CaptureStub:
    """A stand-in on a Python node's simulated medium that records
    every frame delivered to it. Registered under the JavaScript
    node's id, it captures what the Python node broadcasts and what
    it sends directed to the JS next hop; registered under another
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


def test_js_and_python_route_tables_converge_and_unicast_routes():
    """A (Python) — B (JavaScript) — C (Python): distance-vector
    route advertisements (SPEC section 4.7) converge both ways and
    unicast then goes directed to the next hop, in simulation.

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
    with js_node("B") as b:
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

        def deliver_to_js(frames: list[bytes]) -> dict:
            response = {}
            for frame in frames:
                response = b.receive(frame)
                assert response["status"] == "route-update"
            return response

        # C advertises its own route; the JS node learns it direct
        # and triggered-advertises the new route at once.
        assert c.advertise_routes() == 1
        response = deliver_to_js(stub_b_on_c.drain())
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

        # Symmetric: A advertises, JS learns A, C learns A via B
        # from the JS node's triggered update.
        assert a.advertise_routes() == 1
        response = deliver_to_js(stub_b_on_a.drain())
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

        # The JS node's full advertisement (own route plus A and C:
        # three entries, two LoRa-sized frames) teaches both Python
        # nodes the direct route to B.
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

        # JS-originated unicast to C goes directed to the next hop
        # (C itself), not flooded; C decrypts it.
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "routed from JS"}
        )
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == c.node_id
        frame = bytes.fromhex(sent["directed_outbox"][0]["frame"])
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == sent["packet_id"])
        assert c.decrypt_text(received) == "routed from JS"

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
        # The JS relay forwards it directed to C, not flooded.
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


def test_js_node_loads_python_identity_and_store_files(tmp_path):
    """Persistence files cross implementations: an identity PEM and
    a store JSON written by Python load in the JS node — same
    node_id, same X25519 key, queued packet retried and delivered
    to a Python node, store file emptied by the delivery."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    b_identity = Identity.generate("B")
    identity_path = tmp_path / "identity.pem"
    store_path = tmp_path / "store.json"
    b_identity.save(identity_path)
    packet = a.send_text(c.node_id, "stored by Python, delivered by JS")
    PacketStore(path=store_path).add(packet)
    with js_node("B", identity_path=identity_path,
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
        assert c.decrypt_text(received) == "stored by Python, delivered by JS"
    assert PacketStore(path=store_path).all_pending() == []
    assert json.loads(store_path.read_text(encoding="utf-8")) == {}


def test_python_loads_js_identity_and_store_files(tmp_path):
    """The other direction: the JS node generates and saves its
    identity, queues a packet with nobody in range and counts a
    failed retry attempt; Python then loads both files — same
    node_id and key, the packet pending with attempts == 1, its
    signature verifying, delivered to its Python destination."""
    c = Node(Identity.generate("C"))
    identity_path = tmp_path / "identity.pem"
    store_path = tmp_path / "store.json"
    with js_node("B", identity_path=identity_path,
                 store_path=store_path) as b:
        js_node_id = b.node_id
        js_encryption_pubkey = b.encryption_pubkey
        b.command({"cmd": "set_transmit", "reached": 0})
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "stored by JS, delivered by Python"}
        )
        assert sent["outbox"] == []
        assert sent["pending"] == 1
        retried = b.command({"cmd": "retry_pending"})
        assert retried["sent"] == []  # still nobody in range
        assert retried["pending"] == 1
    identity = Identity.load(identity_path)
    assert identity.node_id == js_node_id
    assert identity.encryption_public_key_bytes == js_encryption_pubkey
    on_disk = json.loads(store_path.read_text(encoding="utf-8"))
    entry = on_disk[f"{js_node_id}:{sent['packet_id']}"]
    assert entry["destination"] == c.node_id
    assert entry["attempts"] == 1
    pending = PacketStore(path=store_path).pending_for(c.node_id)
    assert [p.packet_id for p in pending] == [sent["packet_id"]]
    assert pending[0].verify(crypto.verify_signature)
    assert c.receive(pending[0].to_cbor()) == "delivered"
    received = next(p for p in c.inbox if p.packet_id == sent["packet_id"])
    assert c.decrypt_text(received) == "stored by JS, delivered by Python"


def test_payment_intent_crosses_between_js_and_python():
    """Signed payment intent (SPEC section 8) both ways: the JS
    node's intent is delivered at Python only because its own
    signature verifies there, Python's intent likewise at JS, and
    a forged intent claiming the JS node promised to pay is dropped
    and counted at JS, never shown. Simulation only."""
    from rmp.payment import PaymentIntent

    a = Node(Identity.generate("A"))
    mallory = Node(Identity.generate("Mallory"))
    with js_node("B") as b:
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
