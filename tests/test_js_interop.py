"""Live cross-implementation exchange: Python nodes <-> JavaScript node.

The conformance vectors (tests/test_vectors.py, impl-js/test.mjs)
prove the JavaScript implementation reads and writes the same frame
bytes. This suite proves the next step: a JavaScript node
(impl-js/node.mjs, driven through impl-js/interop-harness.mjs over
stdin/stdout JSON lines with hex frames) joins a simulated mesh with
Python reference nodes — beacons are exchanged and learned, an
encrypted text crosses Python -> JS relay -> Python and is decrypted
at the far end, a JS-originated encrypted text is decrypted by
Python, and a JS SOS is delivered to Python nodes.

Simulation only: frames are handed between processes by this test,
no radio is involved. Skipped when Node.js is not installed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path

import pytest

from rmp.ack import decode_ack
from rmp.fragment import fragment_bytes
from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType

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

    def __init__(self, name: str = "B"):
        self._proc = subprocess.Popen(
            ["node", str(HARNESS), name],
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

    def receive(self, frame: bytes) -> dict:
        return self.command({"cmd": "receive", "frame": frame.hex()})

    def close(self) -> None:
        try:
            self.command({"cmd": "quit"})
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=5)


@contextmanager
def js_node(name: str = "B"):
    node = JsNode(name)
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
        # identical frame again is a replay.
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
    partial/complete ACKs Python verifies against the JS node's id;
    then the JS node, capped at LoRa-sized frames, fragments a long
    text back and Python reassembles and delivers it."""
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
            response = b.receive(fragment)
            acks.extend(bytes.fromhex(frame) for frame in response["outbox"])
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
