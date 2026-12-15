"""Live cross-implementation exchange: Python nodes <-> Rust node.

The conformance vectors (tests/test_vectors.py, impl-rs/tests/
vectors.rs) prove the Rust implementation reads and writes the same
frame bytes. This suite proves the next step, mirroring
tests/test_js_interop.py: a Rust node (impl-rs/src/node.rs, driven
through impl-rs/src/bin/interop-harness.rs over stdin/stdout JSON
lines with hex frames) joins a simulated mesh with Python reference
nodes — beacons are exchanged and learned, an encrypted text
crosses Python -> Rust relay -> Python and is decrypted at the far
end, a Rust-originated encrypted text is decrypted by Python, and a
Rust SOS is delivered to Python nodes.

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

from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType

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
