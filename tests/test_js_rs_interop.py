"""Live cross-implementation exchange: JavaScript nodes <-> Rust node.

The conformance vectors prove the JavaScript and Rust
implementations read and write the same frame bytes, and
tests/test_js_interop.py / tests/test_rs_interop.py prove each of
them live against the Python reference. This suite closes the
remaining pair: JavaScript nodes (impl-js/node.mjs, driven through
impl-js/interop-harness.mjs) and a Rust node (impl-rs/src/node.rs,
driven through impl-rs/src/bin/interop-harness.rs) exchange real
frames with each other — no Python node takes part in the mesh.
Both harnesses speak the same driver protocol (stdin/stdout JSON
lines, frames as hex, every response a node snapshot plus the
frames transmitted while handling the command), so one driver
class below serves both; the single divergence it absorbs is the
receive command's delivering-neighbor field name ("from_node" in
the JavaScript harness, "from" in the Rust harness).

Proven here, in a simulated line JS — Rust — JS and in direct
JS <-> Rust exchange: beacons are learned both ways (neighbor
lists, and encryption keys proven by auto-encrypted texts each
way), an encrypted text crosses JS -> Rust relay -> JS and is
decrypted only at the far end (the relay's inbox stays empty and
the plaintext never appears in the frame), a Rust-originated
encrypted text is decrypted by JS, SOS broadcasts are delivered
in both directions and across the relay, duplicate copies are
dropped at the destination and at the relay, and distance-vector
route advertisements converge through the Rust node so unicast
then goes directed to the next hop instead of flooding.

Simulation only: frames are handed between processes by this
test, no radio is involved. Skipped when Node.js or Cargo is not
installed; the Rust harness binary is built once per test session
when Cargo is present.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from contextlib import ExitStack, contextmanager
from functools import lru_cache
from pathlib import Path

import pytest

from rmp.packet import Packet
from rmp.routing import decode_route_update

ROOT = Path(__file__).resolve().parent.parent
JS_HARNESS = ROOT / "impl-js" / "interop-harness.mjs"
IMPL_RS = ROOT / "impl-rs"


def _cargo() -> str | None:
    found = shutil.which("cargo")
    if found:
        return found
    # rustup installs Cargo here without always putting it on PATH.
    candidate = Path.home() / ".cargo" / "bin" / "cargo"
    return str(candidate) if candidate.is_file() else None


pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or _cargo() is None,
    reason="Node.js or Cargo is not installed",
)


@lru_cache(maxsize=1)
def rust_harness_binary() -> Path:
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


class HarnessNode:
    """One node in its harness process, whichever implementation.

    Both harnesses answer every command with the same snapshot
    shape (node_id, signing/encryption pubkeys, neighbors, routes,
    inbox, pending, outbox, directed_outbox), so the driver is
    shared; ``from_field`` is the one protocol divergence: the
    JavaScript harness names the delivering neighbor "from_node",
    the Rust harness names it "from".
    """

    def __init__(self, argv: list[str], from_field: str, label: str):
        self.label = label
        self._from_field = from_field
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        info = self.command({"cmd": "info"})
        self.node_id = info["node_id"]
        self.signing_pubkey = bytes.fromhex(info["signing_pubkey"])
        self.encryption_pubkey = bytes.fromhex(info["encryption_pubkey"])

    def command(self, payload: dict) -> dict:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise AssertionError(
                f"{self.label} harness closed stdout unexpectedly"
            )
        response = json.loads(line)
        assert "error" not in response, response
        # The snapshot always names the current identity.
        self.node_id = response["node_id"]
        self.signing_pubkey = bytes.fromhex(response["signing_pubkey"])
        self.encryption_pubkey = bytes.fromhex(response["encryption_pubkey"])
        return response

    def receive(self, frame: bytes, from_node: str | None = None) -> dict:
        payload = {"cmd": "receive", "frame": frame.hex()}
        if from_node is not None:
            payload[self._from_field] = from_node
        return self.command(payload)

    def beacon_frame(self) -> bytes:
        response = self.command({"cmd": "beacon"})
        assert len(response["outbox"]) == 1, response
        return bytes.fromhex(response["outbox"][0])

    def close(self) -> None:
        try:
            self.command({"cmd": "quit"})
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=5)


@contextmanager
def js_node(name: str):
    node = HarnessNode(
        ["node", str(JS_HARNESS), name, "-", "-"],
        from_field="from_node",
        label="JavaScript",
    )
    try:
        yield node
    finally:
        node.close()


@contextmanager
def rust_node(name: str):
    node = HarnessNode(
        [str(rust_harness_binary()), name, "-", "-"],
        from_field="from",
        label="Rust",
    )
    try:
        yield node
    finally:
        node.close()


def exchange_beacons(left: HarnessNode, right: HarnessNode) -> None:
    """Each side beacons to the other; each must learn the other
    as a neighbor (the encryption key each beacon carries is
    proven separately, by the auto-encrypted sends that follow
    without any explicit key)."""
    response = right.receive(left.beacon_frame(), from_node=left.node_id)
    assert response["status"] == "beacon"
    assert left.node_id in response["neighbors"]
    response = left.receive(right.beacon_frame(), from_node=right.node_id)
    assert response["status"] == "beacon"
    assert right.node_id in response["neighbors"]


def inbox_entry(response: dict, packet_id: str) -> dict:
    return next(
        entry for entry in response["inbox"]
        if entry["packet_id"] == packet_id
    )


def routes_by_destination(response: dict) -> dict:
    return {route["destination"]: route for route in response["routes"]}


def test_js_and_rust_beacons_encrypted_text_sos_and_duplicates():
    """Direct JS <-> Rust: beacons learned both ways, encrypted
    text each way auto-encrypted from the beacon-learned key (no
    explicit key is ever passed), SOS delivered each way, and a
    duplicate copy of a delivered packet dropped at both ends."""
    with ExitStack() as stack:
        js = stack.enter_context(js_node("A"))
        rust = stack.enter_context(rust_node("B"))
        exchange_beacons(js, rust)

        # JS -> Rust, encrypted with the key from the Rust beacon.
        sent = js.command(
            {"cmd": "send_text", "destination": rust.node_id,
             "text": "hi from JavaScript"}
        )
        assert sent["encrypted"] is True
        frame = bytes.fromhex(sent["outbox"][0])
        assert Packet.from_bytes(frame).payload["encrypted"] is True
        assert b"hi from JavaScript" not in frame
        delivered = rust.receive(frame, from_node=js.node_id)
        assert delivered["status"] == "delivered"
        entry = inbox_entry(delivered, sent["packet_id"])
        assert entry["origin"] == js.node_id
        assert entry["text"] == "hi from JavaScript"

        # The identical copy again is a duplicate: dropped, not
        # delivered twice, and not relayed onward.
        duplicate = rust.receive(frame, from_node=js.node_id)
        assert duplicate["status"] == "duplicate"
        assert duplicate["outbox"] == []
        assert duplicate["directed_outbox"] == []
        assert len(
            [e for e in duplicate["inbox"]
             if e["packet_id"] == sent["packet_id"]]
        ) == 1

        # Rust -> JS, encrypted with the key from the JS beacon;
        # the JS node decrypts a Rust-originated text.
        sent = rust.command(
            {"cmd": "send_text", "destination": js.node_id,
             "text": "hi from Rust"}
        )
        assert sent["encrypted"] is True
        frame = bytes.fromhex(sent["outbox"][0])
        assert Packet.from_bytes(frame).payload["encrypted"] is True
        assert b"hi from Rust" not in frame
        delivered = js.receive(frame, from_node=rust.node_id)
        assert delivered["status"] == "delivered"
        entry = inbox_entry(delivered, sent["packet_id"])
        assert entry["origin"] == rust.node_id
        assert entry["text"] == "hi from Rust"
        duplicate = js.receive(frame, from_node=rust.node_id)
        assert duplicate["status"] == "duplicate"
        assert duplicate["outbox"] == []
        assert len(
            [e for e in duplicate["inbox"]
             if e["packet_id"] == sent["packet_id"]]
        ) == 1

        # SOS broadcast each way: delivered to the other node's
        # inbox with readable text (status "relayed": delivered
        # and relay attempted, as in the Python suites).
        sos = js.command({"cmd": "send_sos", "text": "SOS from JavaScript"})
        sos_frame = bytes.fromhex(sos["outbox"][0])
        received = rust.receive(sos_frame, from_node=js.node_id)
        assert received["status"] == "relayed"
        entry = inbox_entry(received, sos["packet_id"])
        assert entry["type"] == "SOS"
        assert entry["text"] == "SOS from JavaScript"

        sos = rust.command({"cmd": "send_sos", "text": "SOS from Rust"})
        sos_frame = bytes.fromhex(sos["outbox"][0])
        received = js.receive(sos_frame, from_node=rust.node_id)
        assert received["status"] == "relayed"
        entry = inbox_entry(received, sos["packet_id"])
        assert entry["type"] == "SOS"
        assert entry["text"] == "SOS from Rust"
        # A duplicate SOS copy is dropped the same way.
        duplicate = js.receive(sos_frame, from_node=rust.node_id)
        assert duplicate["status"] == "duplicate"
        assert len(
            [e for e in duplicate["inbox"]
             if e["packet_id"] == sos["packet_id"]]
        ) == 1


def test_js_text_relays_through_rust_to_js_unread_by_relay():
    """Simulated line A (JS) — B (Rust relay) — C (JS): A and C
    never beacon to each other, so A's text to C is encrypted to
    C's key passed out of band; B floods it onward with one TTL
    spent, cannot read it (empty inbox, no plaintext in the
    frame), and C decrypts it. The reverse direction and an SOS
    across the relay behave the same."""
    with ExitStack() as stack:
        a = stack.enter_context(js_node("A"))
        b = stack.enter_context(rust_node("B"))
        c = stack.enter_context(js_node("C"))
        exchange_beacons(a, b)
        exchange_beacons(c, b)
        # A and C are not neighbors: beacons are never relayed.
        assert c.node_id not in a.command({"cmd": "info"})["neighbors"]
        assert a.node_id not in c.command({"cmd": "info"})["neighbors"]

        sent = a.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "secret across the Rust relay",
             "recipient_enc_key": c.encryption_pubkey.hex()}
        )
        assert sent["encrypted"] is True
        frame = bytes.fromhex(sent["outbox"][0])
        assert b"secret across the Rust relay" not in frame

        relayed = b.receive(frame, from_node=a.node_id)
        assert relayed["status"] == "relayed"
        assert relayed["inbox"] == []  # not for B, and unreadable to B
        assert len(relayed["outbox"]) == 1
        assert relayed["directed_outbox"] == []  # no routes yet: flood
        relay_frame = bytes.fromhex(relayed["outbox"][0])
        assert Packet.from_bytes(relay_frame).ttl == (
            Packet.from_bytes(frame).ttl - 1
        )
        assert b"secret across the Rust relay" not in relay_frame

        delivered = c.receive(relay_frame, from_node=b.node_id)
        assert delivered["status"] == "delivered"
        entry = inbox_entry(delivered, sent["packet_id"])
        assert entry["origin"] == a.node_id
        assert entry["text"] == "secret across the Rust relay"

        # Duplicates are dropped at the destination and at the
        # relay alike: neither copy is delivered or forwarded
        # a second time.
        duplicate = c.receive(relay_frame, from_node=b.node_id)
        assert duplicate["status"] == "duplicate"
        assert len(
            [e for e in duplicate["inbox"]
             if e["packet_id"] == sent["packet_id"]]
        ) == 1
        duplicate = b.receive(frame, from_node=a.node_id)
        assert duplicate["status"] == "duplicate"
        assert duplicate["outbox"] == []
        assert duplicate["directed_outbox"] == []

        # Reverse: C -> B -> A, same unreadable relaying.
        sent = c.command(
            {"cmd": "send_text", "destination": a.node_id,
             "text": "reply across the Rust relay",
             "recipient_enc_key": a.encryption_pubkey.hex()}
        )
        assert sent["encrypted"] is True
        relayed = b.receive(
            bytes.fromhex(sent["outbox"][0]), from_node=c.node_id
        )
        assert relayed["status"] == "relayed"
        assert all(
            entry["packet_id"] != sent["packet_id"]
            for entry in relayed["inbox"]
        )
        delivered = a.receive(
            bytes.fromhex(relayed["outbox"][0]), from_node=b.node_id
        )
        assert delivered["status"] == "delivered"
        assert inbox_entry(delivered, sent["packet_id"])["text"] == (
            "reply across the Rust relay"
        )

        # An SOS from A is delivered at the Rust relay and, from
        # the relay's flooded copy, at C.
        sos = a.command({"cmd": "send_sos", "text": "SOS across the relay"})
        relayed = b.receive(
            bytes.fromhex(sos["outbox"][0]), from_node=a.node_id
        )
        assert relayed["status"] == "relayed"
        assert inbox_entry(relayed, sos["packet_id"])["text"] == (
            "SOS across the relay"
        )
        assert len(relayed["outbox"]) == 1
        received = c.receive(
            bytes.fromhex(relayed["outbox"][0]), from_node=b.node_id
        )
        assert received["status"] == "relayed"
        entry = inbox_entry(received, sos["packet_id"])
        assert entry["type"] == "SOS"
        assert entry["text"] == "SOS across the relay"


def test_js_and_rust_route_tables_converge_and_unicast_routes():
    """Simulated line A (JS) — B (Rust) — C (JS): distance-vector
    route advertisements (SPEC section 4.7) converge through B —
    each JS endpoint learns the other via B at metric 512 from
    B's triggered updates alone, B learns both direct at 256,
    and B's full advertisement teaches both endpoints the direct
    route to B. Unicast then goes directed to the next hop
    instead of flooding, in both directions and from B itself."""
    with ExitStack() as stack:
        a = stack.enter_context(js_node("A"))
        b = stack.enter_context(rust_node("B"))
        c = stack.enter_context(js_node("C"))
        exchange_beacons(a, b)
        exchange_beacons(c, b)

        # C advertises its own route; the Rust node learns it
        # direct and triggered-advertises the new route at once.
        advertised = c.command({"cmd": "advertise_routes"})
        assert advertised["frames"] == len(advertised["outbox"]) == 1
        response = b.receive(
            bytes.fromhex(advertised["outbox"][0]), from_node=c.node_id
        )
        assert response["status"] == "route-update"
        routes = routes_by_destination(response)
        assert routes[c.node_id]["next_hop"] == c.node_id
        assert routes[c.node_id]["metric"] == 256
        assert len(response["outbox"]) == 1  # triggered update
        triggered = bytes.fromhex(response["outbox"][0])
        assert decode_route_update(triggered).entries == (
            (c.node_id, 256, 1),
        )
        # A learns C via B from that triggered update alone.
        response = a.receive(triggered, from_node=b.node_id)
        assert response["status"] == "route-update"
        routes = routes_by_destination(response)
        assert routes[c.node_id]["next_hop"] == b.node_id
        assert routes[c.node_id]["metric"] == 512

        # Symmetric: A advertises, Rust learns A, C learns A via
        # B from the Rust node's triggered update.
        advertised = a.command({"cmd": "advertise_routes"})
        assert advertised["frames"] == len(advertised["outbox"]) == 1
        response = b.receive(
            bytes.fromhex(advertised["outbox"][0]), from_node=a.node_id
        )
        assert response["status"] == "route-update"
        routes = routes_by_destination(response)
        assert routes[a.node_id]["next_hop"] == a.node_id
        assert routes[a.node_id]["metric"] == 256
        assert routes[c.node_id]["next_hop"] == c.node_id
        assert len(response["outbox"]) == 1
        triggered = bytes.fromhex(response["outbox"][0])
        assert decode_route_update(triggered).entries == (
            (a.node_id, 256, 1),
        )
        response = c.receive(triggered, from_node=b.node_id)
        assert response["status"] == "route-update"
        routes = routes_by_destination(response)
        assert routes[a.node_id]["next_hop"] == b.node_id
        assert routes[a.node_id]["metric"] == 512

        # The Rust node's full advertisement (own route plus A
        # and C: three entries, two LoRa-sized frames) teaches
        # both JS endpoints the direct route to B, and the
        # indirect routes survive it.
        advertised = b.command({"cmd": "advertise_routes"})
        assert advertised["frames"] == len(advertised["outbox"]) == 2
        for frame_hex in advertised["outbox"]:
            frame = bytes.fromhex(frame_hex)
            assert len(frame) <= 200
            assert len(decode_route_update(frame).entries) <= 2
            assert a.receive(frame, from_node=b.node_id)["status"] == (
                "route-update"
            )
            assert c.receive(frame, from_node=b.node_id)["status"] == (
                "route-update"
            )
        for endpoint, other in ((a, c), (c, a)):
            routes = routes_by_destination(
                endpoint.command({"cmd": "info"})
            )
            assert routes[b.node_id]["next_hop"] == b.node_id
            assert routes[b.node_id]["metric"] == 256
            assert routes[other.node_id]["next_hop"] == b.node_id
            assert routes[other.node_id]["metric"] == 512
        routes = routes_by_destination(b.command({"cmd": "info"}))
        for endpoint in (a, c):
            assert routes[endpoint.node_id]["next_hop"] == endpoint.node_id
            assert routes[endpoint.node_id]["metric"] == 256

        # A -> C unicast is directed to B only, not flooded; the
        # Rust relay forwards it directed to C, not flooded; C
        # decrypts it. (A never learned C's key from a beacon —
        # they are not neighbors — so the key is passed out of
        # band, as the harness allows.)
        sent = a.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "routed from JS through Rust",
             "recipient_enc_key": c.encryption_pubkey.hex()}
        )
        assert sent["encrypted"] is True
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == b.node_id
        frame = bytes.fromhex(sent["directed_outbox"][0]["frame"])
        relayed = b.receive(frame, from_node=a.node_id)
        assert relayed["status"] == "relayed"
        assert relayed["outbox"] == []
        assert len(relayed["directed_outbox"]) == 1
        assert relayed["directed_outbox"][0]["target"] == c.node_id
        relay_frame = bytes.fromhex(relayed["directed_outbox"][0]["frame"])
        assert Packet.from_bytes(relay_frame).ttl == (
            Packet.from_bytes(frame).ttl - 1
        )
        delivered = c.receive(relay_frame, from_node=b.node_id)
        assert delivered["status"] == "delivered"
        assert inbox_entry(delivered, sent["packet_id"])["text"] == (
            "routed from JS through Rust"
        )

        # C -> A directed unicast, symmetric.
        sent = c.command(
            {"cmd": "send_text", "destination": a.node_id,
             "text": "routed back through Rust",
             "recipient_enc_key": a.encryption_pubkey.hex()}
        )
        assert sent["encrypted"] is True
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == b.node_id
        relayed = b.receive(
            bytes.fromhex(sent["directed_outbox"][0]["frame"]),
            from_node=c.node_id,
        )
        assert relayed["status"] == "relayed"
        assert relayed["outbox"] == []
        assert len(relayed["directed_outbox"]) == 1
        assert relayed["directed_outbox"][0]["target"] == a.node_id
        delivered = a.receive(
            bytes.fromhex(relayed["directed_outbox"][0]["frame"]),
            from_node=b.node_id,
        )
        assert delivered["status"] == "delivered"
        assert inbox_entry(delivered, sent["packet_id"])["text"] == (
            "routed back through Rust"
        )

        # Rust-originated unicast to C goes directed to the next
        # hop (C itself), encrypted with the beacon-learned key,
        # and the JS node decrypts it.
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "routed from Rust"}
        )
        assert sent["encrypted"] is True
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == c.node_id
        delivered = c.receive(
            bytes.fromhex(sent["directed_outbox"][0]["frame"]),
            from_node=b.node_id,
        )
        assert delivered["status"] == "delivered"
        assert inbox_entry(delivered, sent["packet_id"])["text"] == (
            "routed from Rust"
        )
