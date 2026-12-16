"""Live cross-implementation exchange: Kotlin <-> JavaScript/Rust.

The conformance vectors prove the Kotlin, JavaScript and Rust
implementations read and write the same frame bytes, and the
other live suites prove Python<->JavaScript, Python<->Rust,
JavaScript<->Rust and Python<->Kotlin. This suite closes the
last two pairs — Kotlin<->JavaScript and Kotlin<->Rust — so all
six pairs of the four implementations have exchanged real frames
live, with no Python node taking part in the mesh. The Kotlin
node (android/core, driven through the interop harness in
android/core/src/interop/) and the JavaScript/Rust nodes
(impl-js/interop-harness.mjs, impl-rs/src/bin/interop-harness.rs)
all speak the same driver protocol (stdin/stdout JSON lines,
frames as hex, every response a node snapshot plus the frames
transmitted while handling the command), so the drivers from
tests/test_kt_interop.py and tests/test_js_rs_interop.py are
reused as they are.

Proven here for each pair, in direct exchange and in a simulated
line endpoint — Kotlin — endpoint: beacons are learned both ways
(neighbor lists, and encryption keys proven by auto-encrypted
texts each way with no explicit key ever passed), an encrypted
text is decrypted only at its destination (the plaintext never
appears in the frame, and the Kotlin relay's inbox stays empty
for a text crossing it), SOS broadcasts are delivered in both
directions, duplicate copies are dropped, and distance-vector
route advertisements converge through the Kotlin node so unicast
then goes directed to the next hop instead of flooding.

Simulation only: frames are handed between processes by this
test, no radio is involved, and the Kotlin side's capture
transport is not a radio either. Skipped cleanly when Node.js or
Cargo is not installed, or when no java / kotlin-stdlib can be
found for the Kotlin harness (the same skip logic as
tests/test_kt_interop.py, reused through kt_launch_command()).
"""

from __future__ import annotations

import shutil
from contextlib import ExitStack

import pytest

from rmp.packet import Packet
from rmp.routing import decode_route_update
from tests.test_js_rs_interop import (
    HarnessNode,
    _cargo,
    inbox_entry,
    js_node,
    routes_by_destination,
    rust_node,
)
from tests.test_kt_interop import KtNode, kt_launch_command, kt_node

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or _cargo() is None,
    reason="Node.js or Cargo is not installed",
)


@pytest.fixture(scope="session")
def kt_launch() -> list[str]:
    return kt_launch_command()


def beacon_frame(node) -> bytes:
    """One beacon frame from either driver: HarnessNode has the
    method, KtNode answers the same command with the frame in its
    outbox."""
    if isinstance(node, HarnessNode):
        return node.beacon_frame()
    response = node.command({"cmd": "beacon"})
    assert len(response["outbox"]) == 1, response
    return bytes.fromhex(response["outbox"][0])


def exchange_beacons(left, right) -> None:
    """Each side beacons to the other; each must learn the other
    as a neighbor (the encryption key each beacon carries is
    proven separately, by the auto-encrypted sends that follow
    without any explicit key)."""
    response = right.receive(beacon_frame(left), from_node=left.node_id)
    assert response["status"] == "beacon"
    assert left.node_id in response["neighbors"]
    response = left.receive(beacon_frame(right), from_node=right.node_id)
    assert response["status"] == "beacon"
    assert right.node_id in response["neighbors"]


def _send_encrypted_and_prove(sender, receiver, text: str) -> None:
    """sender -> receiver direct: auto-encrypted from the
    beacon-learned key (no explicit key is passed), plaintext
    absent from the frame, decrypted only in receiver's inbox,
    and the identical copy again dropped as a duplicate."""
    sent = sender.command(
        {"cmd": "send_text", "destination": receiver.node_id,
         "text": text}
    )
    assert sent["encrypted"] is True
    frame = bytes.fromhex(sent["outbox"][0])
    assert Packet.from_bytes(frame).payload["encrypted"] is True
    assert text.encode() not in frame
    delivered = receiver.receive(frame, from_node=sender.node_id)
    assert delivered["status"] == "delivered"
    entry = inbox_entry(delivered, sent["packet_id"])
    assert entry["origin"] == sender.node_id
    assert entry["destination"] == receiver.node_id
    assert entry["text"] == text

    duplicate = receiver.receive(frame, from_node=sender.node_id)
    assert duplicate["status"] == "duplicate"
    assert duplicate["outbox"] == []
    assert duplicate["directed_outbox"] == []
    assert len(
        [e for e in duplicate["inbox"]
         if e["packet_id"] == sent["packet_id"]]
    ) == 1


def _send_sos_and_prove(sender, receiver, text: str) -> None:
    """sender's SOS broadcast is delivered to receiver's inbox
    with readable text (status "relayed": delivered and relay
    attempted, as in the other suites), and a duplicate copy is
    dropped."""
    sos = sender.command({"cmd": "send_sos", "text": text})
    frame = bytes.fromhex(sos["outbox"][0])
    received = receiver.receive(frame, from_node=sender.node_id)
    assert received["status"] == "relayed"
    entry = inbox_entry(received, sos["packet_id"])
    assert entry["type"] == "SOS"
    assert entry["origin"] == sender.node_id
    assert entry["text"] == text

    duplicate = receiver.receive(frame, from_node=sender.node_id)
    assert duplicate["status"] == "duplicate"
    assert len(
        [e for e in duplicate["inbox"]
         if e["packet_id"] == sos["packet_id"]]
    ) == 1


def _direct_pair(kt_launch, endpoint_factory, endpoint_label: str):
    """Direct Kotlin <-> endpoint: beacons learned both ways,
    encrypted text each way auto-encrypted from the
    beacon-learned key, SOS delivered each way, duplicates
    dropped at both ends."""
    with ExitStack() as stack:
        kt = stack.enter_context(kt_node(kt_launch, "K"))
        other = stack.enter_context(endpoint_factory("A"))
        exchange_beacons(kt, other)

        _send_encrypted_and_prove(
            kt, other, f"hi from Kotlin to {endpoint_label}")
        _send_encrypted_and_prove(
            other, kt, f"hi from {endpoint_label} to Kotlin")
        _send_sos_and_prove(kt, other, "SOS from the Kotlin node")
        _send_sos_and_prove(
            other, kt, f"SOS from the {endpoint_label} node")


def test_kt_and_js_beacons_encrypted_text_sos_and_duplicates(kt_launch):
    _direct_pair(kt_launch, js_node, "JavaScript")


def test_kt_and_rust_beacons_encrypted_text_sos_and_duplicates(kt_launch):
    _direct_pair(kt_launch, rust_node, "Rust")


def _route_line_through_kt(kt_launch, endpoint_factory,
                           endpoint_label: str):
    """Simulated line A (endpoint) — B (Kotlin) — C (endpoint):
    distance-vector route advertisements (SPEC section 4.7)
    converge through B — each endpoint learns the other via B at
    metric 512 from B's triggered updates alone, B learns both
    direct at 256, and B's full advertisement teaches both
    endpoints the direct route to B. Unicast then goes directed
    to the next hop instead of flooding, in both directions and
    from B itself, and B cannot read the text it relays."""
    with ExitStack() as stack:
        a = stack.enter_context(endpoint_factory("A"))
        b = stack.enter_context(kt_node(kt_launch, "B"))
        c = stack.enter_context(endpoint_factory("C"))
        exchange_beacons(a, b)
        exchange_beacons(c, b)
        # A and C are not neighbors: beacons are never relayed, so
        # every route they learn to each other comes through B.
        assert c.node_id not in a.command({"cmd": "info"})["neighbors"]
        assert a.node_id not in c.command({"cmd": "info"})["neighbors"]

        # C advertises its own route; the Kotlin node learns it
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

        # Symmetric: A advertises, Kotlin learns A, C learns A via
        # B from the Kotlin node's triggered update.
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

        # The Kotlin node's full advertisement (own route plus A
        # and C: three entries, two LoRa-sized frames) teaches
        # both endpoints the direct route to B, and the indirect
        # routes survive it.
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
        # Kotlin relay forwards it directed to C, not flooded,
        # without being able to read it; C decrypts it. (A never
        # learned C's key from a beacon — they are not neighbors
        # — so the key is passed out of band, as the harnesses
        # allow.)
        text = f"routed from {endpoint_label} through Kotlin"
        sent = a.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": text,
             "recipient_enc_key": c.encryption_pubkey.hex()}
        )
        assert sent["encrypted"] is True
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == b.node_id
        frame = bytes.fromhex(sent["directed_outbox"][0]["frame"])
        assert text.encode() not in frame
        relayed = b.receive(frame, from_node=a.node_id)
        assert relayed["status"] == "relayed"
        assert relayed["inbox"] == []  # not for B, unreadable to B
        assert relayed["outbox"] == []
        assert len(relayed["directed_outbox"]) == 1
        assert relayed["directed_outbox"][0]["target"] == c.node_id
        relay_frame = bytes.fromhex(relayed["directed_outbox"][0]["frame"])
        assert Packet.from_bytes(relay_frame).ttl == (
            Packet.from_bytes(frame).ttl - 1
        )
        assert text.encode() not in relay_frame
        delivered = c.receive(relay_frame, from_node=b.node_id)
        assert delivered["status"] == "delivered"
        entry = inbox_entry(delivered, sent["packet_id"])
        assert entry["origin"] == a.node_id
        assert entry["text"] == text

        # C -> A directed unicast, symmetric.
        text = f"routed back through Kotlin to {endpoint_label}"
        sent = c.command(
            {"cmd": "send_text", "destination": a.node_id,
             "text": text,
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
        assert all(
            entry["packet_id"] != sent["packet_id"]
            for entry in relayed["inbox"]
        )
        assert relayed["outbox"] == []
        assert len(relayed["directed_outbox"]) == 1
        assert relayed["directed_outbox"][0]["target"] == a.node_id
        delivered = a.receive(
            bytes.fromhex(relayed["directed_outbox"][0]["frame"]),
            from_node=b.node_id,
        )
        assert delivered["status"] == "delivered"
        assert inbox_entry(delivered, sent["packet_id"])["text"] == text

        # Kotlin-originated unicast to C goes directed to the next
        # hop (C itself), encrypted with the beacon-learned key,
        # and the endpoint decrypts it.
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "routed from Kotlin"}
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
            "routed from Kotlin"
        )


def test_js_route_tables_converge_through_kt_and_unicast_routes(kt_launch):
    _route_line_through_kt(kt_launch, js_node, "JavaScript")


def test_rust_route_tables_converge_through_kt_and_unicast_routes(kt_launch):
    _route_line_through_kt(kt_launch, rust_node, "Rust")
