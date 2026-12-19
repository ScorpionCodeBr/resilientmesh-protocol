"""Relay re-encode spellings and queues written before the send caps.

A relay encoding failure that RAISES was already handled here (the
profile is skipped, the packet queued; see
tests/test_payload_schema.py). What was not handled is an encoding
that succeeds and no receiver can accept, measured before this fix
(simulation, a LoRa relay in front of the destination): a payload
extra field from a newer sender, a bare ``{"text": ...}`` payload,
and ``Z`` / ``+00`` / millisecond timestamp spellings -- all
schema-valid, all properly signed -- transcoded JSON -> CBOR
lossily, the link layer reported the destination reached, the
destination dropped the frame whose signature no longer verified,
and nothing was left queued. A non-finite float did the same
through the JSON ``Infinity`` literal. The oracle below is never
the encoder agreeing with itself: it is the destination's inbox,
the queue's contents, and counted bytes against the 1,000,000-byte
receiver cap.

The queue half: a store file written before the send-size caps can
hold a packet no receiver could ever accept. Before this fix it
loaded, re-encoded megabytes and rewrote the whole queue file on
every retry sweep until expiry, and over a transport profile wider
than the receiver cap it counted as delivered and was deleted
without arriving. It is now dropped at load, counted, with its
valid neighbors -- including a packet past the cap as JSON but
within it as CBOR, and one too big for the fragmented LoRa path,
which is a path cap, not a packet cap -- untouched and usable.

Simulated medium throughout, except the one real loopback TCP
crossing; no radio claim.
"""

from __future__ import annotations

import json
import time

import pytest

from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import (
    MAX_PACKET_BYTES,
    Packet,
    PacketType,
    cbor_wire_bytes,
    has_wire_spelling,
    json_wire_bytes,
)
from rmp.payment import PaymentQueue, create_intent
from rmp.store import PacketStore
from rmp.transports import SimulatedMedium, TransportProfile
from tests.conftest import WIFI_LOSSLESS, make_node

SENDER = Identity.generate("sender")

LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=3000.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)
# A profile claiming far more than any receiver accepts: the shape
# that turned an oversized retry into a false delivery.
WIDE = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=10_000_000,
)


def _signed(destination, payload, pkt_type=PacketType.TEXT,
            identity=SENDER, **overrides):
    return Packet(
        type=pkt_type,
        origin=identity.node_id,
        origin_pubkey=identity.public_key_bytes,
        destination=destination,
        payload=payload,
        **overrides,
    ).sign(identity.sign)


def _pair(profiles):
    medium = SimulatedMedium(seed=1)
    relay = make_node("relay", medium=medium, profiles=profiles)
    destination = make_node("destination", medium=medium, profiles=profiles)
    medium.set_position(relay.node_id, 0, 0)
    medium.set_position(destination.node_id, 60, 0)
    return medium, relay, destination


def _frames_for(medium, packet_id):
    return [r for r in medium.deliveries if r.packet_id == packet_id]


# -- the spellings themselves -----------------------------------------------


def test_spellings_are_the_encodings_when_faithful_and_none_when_not():
    honest = _signed("0" * 64, {"encrypted": False, "text": "hello"})
    assert json_wire_bytes(honest) == honest.to_bytes()
    assert cbor_wire_bytes(honest) == honest.to_cbor()
    assert has_wire_spelling(honest)

    lossy = _signed(
        "0" * 64, {"encrypted": False, "text": "hi"},
        timestamp="2026-01-01T12:00:00Z",
    )
    assert cbor_wire_bytes(lossy) is None  # encodes fine, verifies nowhere
    assert json_wire_bytes(lossy) == lossy.to_bytes()
    assert has_wire_spelling(lossy)

    non_finite = _signed("0" * 64, {"x": float("inf")}, PacketType.ACK)
    assert b"Infinity" in non_finite.to_bytes()  # what used to be emitted
    assert json_wire_bytes(non_finite) is None
    assert cbor_wire_bytes(non_finite) == non_finite.to_cbor()

    giant = _signed("0" * 64, {"encrypted": False, "text": "a" * 1_200_000})
    assert len(giant.to_bytes()) > MAX_PACKET_BYTES  # counted
    assert len(giant.to_cbor()) > MAX_PACKET_BYTES
    assert json_wire_bytes(giant) is None
    assert cbor_wire_bytes(giant) is None
    assert not has_wire_spelling(giant)


# -- relay re-encode ---------------------------------------------------------


@pytest.mark.parametrize(
    "payload,overrides",
    [
        ({"encrypted": False, "text": "hi", "future_field": "x"}, {}),
        ({"text": "hi"}, {}),  # the bare payload the schema tolerates
        ({"encrypted": False, "text": "hi"},
         {"timestamp": "2026-01-01T12:00:00Z"}),
        ({"encrypted": False, "text": "hi"},
         {"timestamp": "2026-01-01T12:00:00+00"}),
        ({"encrypted": False, "text": "hi"},
         {"timestamp": "2026-01-01T12:00:00.123+00:00"}),
    ],
)
def test_lossy_cbor_transcode_queues_instead_of_counting_reached(
    payload, overrides,
):
    """Each shape used to return "relayed" to an empty inbox with
    nothing queued. Now no frame is emitted on LoRa, nobody counts
    as reached, the packet is queued whole, and the next packet
    relays exactly as before."""
    medium, relay, destination = _pair([LORA_LOSSLESS])
    packet = _signed(destination.node_id, payload, **overrides)
    assert relay.receive(packet.to_bytes()) == "stored"
    assert destination.inbox == []
    assert _frames_for(medium, packet.packet_id) == []  # nothing emitted
    assert [e.packet.packet_id for e in relay.pending] == [packet.packet_id]

    after = _signed(destination.node_id, {"encrypted": False, "text": "after"})
    assert relay.receive(after.to_bytes()) == "relayed"
    assert [p.packet_id for p in destination.inbox] == [after.packet_id]


def test_queued_unspellable_packet_leaves_when_a_carrying_radio_appears():
    """Why queued, not discarded: the packet LoRa cannot spell is
    ordinary JSON, and a Wi-Fi profile (or a TCP peer) appearing
    later delivers it intact."""
    _medium, relay, destination = _pair([LORA_LOSSLESS])
    packet = _signed(
        destination.node_id, {"encrypted": False, "text": "hi"},
        timestamp="2026-01-01T12:00:00Z",
    )
    assert relay.receive(packet.to_bytes()) == "stored"
    relay.profiles.append(WIFI_LOSSLESS)
    destination.profiles.append(WIFI_LOSSLESS)
    assert relay.retry_pending() == {
        destination.node_id: [packet.packet_id]
    }
    assert [p.payload["text"] for p in destination.inbox] == ["hi"]
    assert destination.inbox[0].signature == packet.signature
    assert len(relay.store) == 0


def test_non_finite_float_relays_as_cbor_not_as_a_json_literal():
    medium, relay, destination = _pair([WIFI_LOSSLESS])
    packet = _signed(destination.node_id, {"x": float("inf")}, PacketType.ACK)
    assert relay.receive(packet.to_cbor()) == "relayed"
    assert [p.packet_id for p in destination.inbox] == [packet.packet_id]
    assert destination.inbox[0].payload == {"x": float("inf")}
    assert len(relay.store) == 0


def test_non_string_dict_keys_still_verify_downstream_as_json():
    """The one JSON coercion, pinned: a CBOR dict-as-is payload with
    integer keys spells its keys as strings, which is what the
    canonical signing form already did, so the destination accepts
    it -- the reason JSON needs no round-trip check."""
    _medium, relay, destination = _pair([WIFI_LOSSLESS])
    packet = _signed(destination.node_id, {1: "a", 2: "b"}, PacketType.ACK)
    assert relay.receive(packet.to_cbor()) == "relayed"
    assert [p.packet_id for p in destination.inbox] == [packet.packet_id]


def test_packet_too_big_to_fragment_queues_whole_and_rides_wifi_later():
    """20,000 bytes of text on a LoRa-only relay: fragmentation
    refuses past 15,104, no partial fragment set is emitted, the
    packet queues whole (the cap judges the path, not the packet)
    and a later Wi-Fi retry delivers it."""
    medium, relay, destination = _pair([LORA_LOSSLESS])
    packet = _signed(
        destination.node_id, {"encrypted": False, "text": "a" * 20_000}
    )
    assert len(packet.to_cbor()) > 15_104  # counted
    assert relay.receive(packet.to_bytes()) == "stored"
    assert _frames_for(medium, packet.packet_id) == []
    relay.profiles.append(WIFI_LOSSLESS)
    destination.profiles.append(WIFI_LOSSLESS)
    assert relay.retry_pending() == {destination.node_id: [packet.packet_id]}
    assert destination.inbox[0].payload["text"] == "a" * 20_000


def test_honest_fragmented_relay_is_unchanged():
    _medium, relay, destination = _pair([LORA_LOSSLESS])
    packet = _signed(
        destination.node_id, {"encrypted": False, "text": "b" * 1_000}
    )
    assert relay.receive(packet.to_bytes()) == "relayed"
    assert destination.inbox[0].payload["text"] == "b" * 1_000
    assert len(relay.store) == 0


def test_packet_with_no_spelling_this_node_can_produce_is_dropped_counted():
    """A compact-JSON frame just inside the receiver cap whose
    re-encoded JSON is past it and whose CBOR is lossy (a ``Z``
    timestamp): nothing can carry it onward, so it is dropped
    counted instead of queued for retries that can never send it,
    and the node handles the next packet."""
    probe = _signed(
        "0" * 64, {"encrypted": False, "text": ""},
        timestamp="2026-01-01T12:00:00Z",
    )
    # Calibrate by counted bytes: re-encoded JSON ten bytes past
    # the cap, the compact frame that arrives still inside it.
    text = "a" * (MAX_PACKET_BYTES + 10 - len(probe.to_bytes()))
    _medium, relay, destination = _pair([WIFI_LOSSLESS])
    packet = _signed(
        destination.node_id, {"encrypted": False, "text": text},
        timestamp="2026-01-01T12:00:00Z",
    )
    compact = json.dumps(
        packet.to_dict(), sort_keys=True, separators=(",", ":")
    ).encode()
    assert len(packet.to_bytes()) > MAX_PACKET_BYTES
    assert len(compact) <= MAX_PACKET_BYTES
    assert relay.receive(compact) == "dropped"
    assert destination.inbox == []
    assert len(relay.store) == 0
    assert relay.store.undeliverable_dropped == 1

    after = _signed(destination.node_id, {"encrypted": False, "text": "after"})
    assert relay.receive(after.to_bytes()) == "relayed"
    assert [p.packet_id for p in destination.inbox] == [after.packet_id]


def test_real_tcp_carries_cbor_when_json_has_no_spelling():
    """Real loopback sockets: a non-finite payload has no JSON
    spelling, so TCP carries its CBOR and the destination really
    receives it -- never a socket write of an ``Infinity`` literal
    counting the peer reached."""
    a = Node(Identity.generate("A"))
    b = Node(Identity.generate("B"))
    try:
        a.start_tcp(0)
        b.start_tcp(0)
        a.add_tcp_peer("127.0.0.1", b._tcp.actual_port)
        b.add_tcp_peer("127.0.0.1", a._tcp.actual_port)
        hello = b.send_text(a.node_id, "hi A")
        deadline = time.time() + 5
        while time.time() < deadline and not a.inbox:
            time.sleep(0.02)
        assert a.inbox and a.inbox[0].packet_id == hello.packet_id

        packet = _signed(b.node_id, {"x": float("inf")}, PacketType.ACK)
        assert a._transmit(packet) == {b.node_id}
        deadline = time.time() + 5
        while time.time() < deadline and not any(
            p.packet_id == packet.packet_id for p in b.inbox
        ):
            time.sleep(0.02)
        received = [p for p in b.inbox if p.packet_id == packet.packet_id]
        assert received and received[0].payload == {"x": float("inf")}
    finally:
        a.stop_tcp()
        b.stop_tcp()


# -- queues written before the caps ------------------------------------------


def _queue_file(path, packets):
    entries = {}
    for index, packet in enumerate(packets):
        entries[f"{packet.origin}:{packet.packet_id}"] = {
            "destination": packet.destination,
            "packet": packet.to_dict(),
            "stored_at": time.time() - 100 + index,
            "attempts": 3,
        }
    path.write_text(json.dumps(entries), encoding="utf-8")


def test_pre_cap_queue_drops_the_undeliverable_and_keeps_its_neighbors(
    tmp_path,
):
    _medium, node, destination = _pair([WIFI_LOSSLESS])
    own = node.identity
    giant = _signed(
        destination.node_id, {"encrypted": False, "text": "a" * 1_200_000},
        identity=own,
    )
    # Past the cap as JSON, lossy as CBOR: also undeliverable.
    lossy = _signed(
        destination.node_id, {"encrypted": False, "text": "c" * 999_800},
        identity=own, timestamp="2026-01-01T12:00:00Z",
    )
    # Past the cap as JSON, within it as CBOR: exactly what the send
    # caps admit, and it must survive.
    edge = _signed(
        destination.node_id, {"encrypted": False, "text": "b" * 999_700},
        identity=own,
    )
    valid = _signed(
        destination.node_id, {"encrypted": False, "text": "valid"},
        identity=own,
    )
    assert len(giant.to_cbor()) > MAX_PACKET_BYTES  # counted, not assumed
    assert len(lossy.to_bytes()) > MAX_PACKET_BYTES
    assert len(lossy.to_cbor()) <= MAX_PACKET_BYTES
    assert len(edge.to_bytes()) > MAX_PACKET_BYTES
    assert len(edge.to_cbor()) <= MAX_PACKET_BYTES

    path = tmp_path / "queue.json"
    _queue_file(path, [giant, valid, lossy, edge])
    store = PacketStore(path)
    assert store.undeliverable_dropped == 2
    assert store.evicted == 0  # not an eviction to make room
    assert [p.packet_id for p in store.all_pending()] == [
        valid.packet_id, edge.packet_id,
    ]

    node.store = store
    node.router.store = store
    delivered = node.retry_pending()
    assert sorted(delivered[destination.node_id]) == sorted(
        [valid.packet_id, edge.packet_id]
    )
    assert {p.packet_id for p in destination.inbox} == {
        valid.packet_id, edge.packet_id,
    }
    # Repeated retries and a reload: the dropped packets never
    # come back, and nothing is delivered twice.
    assert node.retry_pending() == {}
    reloaded = PacketStore(path)
    assert len(reloaded) == 0
    assert reloaded.undeliverable_dropped == 0


def test_store_add_refuses_the_undeliverable_and_a_wide_profile_never_lies():
    _medium, node, destination = _pair([WIDE])
    giant = _signed(
        destination.node_id, {"encrypted": False, "text": "a" * 1_200_000},
        identity=node.identity,
    )
    assert node.store.add(giant) is False
    assert node.store.undeliverable_dropped == 1
    assert len(node.store) == 0
    # Even presented straight to the transmit path, a profile wider
    # than the receiver cap emits nothing and reaches nobody.
    assert node._transmit(giant) == set()
    assert destination.inbox == []
    assert node.retry_pending() == {}


def test_payment_queue_keeps_a_large_signed_promise_whole(tmp_path):
    """The settlement queue transmits nothing -- it is exported --
    and its design is the packet store's opposite on purpose:
    trimming it would destroy the evidence of who promised what.
    A legacy intent far past any packet cap therefore loads whole
    beside its neighbor; no retry path exists to loop or to count
    it reached."""
    payer = Identity.generate("payer")
    payee = Identity.generate("payee")
    ordinary = create_intent(payer, payee.node_id, 1500, memo="bread")
    large = create_intent(payer, payee.node_id, 2000, memo="x")
    large.memo = "m" * 1_200_000  # a file from before the memo bound
    large.signature = None
    large.sign(payer)
    path = tmp_path / "payments.json"
    path.write_text(
        json.dumps([large.to_dict(), ordinary.to_dict()]), encoding="utf-8"
    )
    queue = PaymentQueue(path)
    assert len(queue) == 2
    exported = {i["intent_id"]: i for i in queue.export()}
    assert exported[large.intent_id]["memo"] == "m" * 1_200_000
    assert exported[ordinary.intent_id]["memo"] == "bread"
