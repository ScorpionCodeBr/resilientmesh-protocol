"""Payload schema and canonical-field validation on receive (F1/F2).

A valid signature proves who signed a packet, not that its fields
mean anything: before this gate, a signed packet with a malformed
payload or non-canonical id/timestamp/destination was delivered,
relayed, stored and remembered by deduplication like a genuine
message. Every malformed packet below is properly signed by its
origin — the signature is not what rejects it.
"""

import math

import pytest

from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from rmp.payment import create_intent
from rmp.transports import LORA, SimulatedMedium
from tests.conftest import make_chain, make_node

SENDER = Identity.generate("sender")


def _signed(pkt_type, destination, payload, **overrides):
    packet = Packet(
        type=pkt_type,
        origin=overrides.pop("origin", SENDER.node_id),
        origin_pubkey=SENDER.public_key_bytes,
        destination=destination,
        payload=payload,
        **overrides,
    )
    return packet.sign(SENDER.sign)


def _receiver():
    return Node(Identity.generate("receiver"))


def _assert_invalid(packet, receiver=None):
    receiver = receiver if receiver is not None else _receiver()
    assert receiver.receive(packet.to_bytes()) == "invalid"
    assert receiver.inbox == []
    assert len(receiver.store) == 0
    # Not remembered: it cannot poison a later genuine packet
    # reusing its id.
    assert receiver.router.seen_count() == 0
    return receiver


# -- TEXT -----------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"text": 123},
        {"text": None},
        {"encrypted": False},
        {"encrypted": False, "text": 123},
        {"encrypted": "yes", "text": "hi"},
        {"encrypted": 1, "text": "hi"},
        # Envelope without the encrypted flag, and plaintext mixed
        # with envelope fields: ambiguous, not one or the other.
        {"ephemeral_pubkey": "AA==", "nonce": "AA==", "ciphertext": "AA=="},
        {"text": "hi", "ciphertext": "AA=="},
        # Encrypted but missing / mistyped envelope fields, or
        # carrying plaintext alongside the envelope.
        {"encrypted": True},
        {"encrypted": True, "ephemeral_pubkey": "AA==", "nonce": "AA=="},
        {
            "encrypted": True,
            "ephemeral_pubkey": 7,
            "nonce": "AA==",
            "ciphertext": "AA==",
        },
        {
            "encrypted": True,
            "text": "hi",
            "ephemeral_pubkey": "AA==",
            "nonce": "AA==",
            "ciphertext": "AA==",
        },
    ],
)
def test_malformed_text_payload_is_invalid(payload):
    receiver = _receiver()
    packet = _signed(PacketType.TEXT, receiver.node_id, payload)
    _assert_invalid(packet, receiver)


@pytest.mark.parametrize(
    "payload",
    [
        {"text": "hi"},  # bare form older senders use
        {"encrypted": False, "text": "hi"},
        {
            "encrypted": True,
            "ephemeral_pubkey": "AA==",
            "nonce": "AA==",
            "ciphertext": "AA==",
        },
    ],
)
def test_well_formed_text_payload_is_delivered(payload):
    receiver = _receiver()
    packet = _signed(PacketType.TEXT, receiver.node_id, payload)
    assert receiver.receive(packet.to_bytes()) == "delivered"
    assert [p.packet_id for p in receiver.inbox] == [packet.packet_id]


# -- SOS / LOCATION / BROADCAST --------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"text": 123},
        {"text": "help", "latitude": -16.68},  # one coordinate only
        {"text": "help", "longitude": -49.25},
        {"text": "help", "latitude": 90.1, "longitude": 0.0},
        {"text": "help", "latitude": 0.0, "longitude": -180.1},
        {"text": "help", "latitude": "north", "longitude": 0.0},
        {"text": "help", "latitude": True, "longitude": 0.0},
        {"text": "help", "latitude": 10**400, "longitude": 0.0},
    ],
)
def test_malformed_sos_payload_is_invalid(payload):
    packet = _signed(PacketType.SOS, BROADCAST_DESTINATION, payload)
    _assert_invalid(packet)


@pytest.mark.parametrize(
    "payload",
    [
        {"text": "help"},
        {"text": "help", "latitude": -16.68, "longitude": -49.25},
        {"text": "help", "latitude": 90, "longitude": -180},
    ],
)
def test_well_formed_sos_payload_is_delivered(payload):
    receiver = _receiver()
    packet = _signed(PacketType.SOS, BROADCAST_DESTINATION, payload)
    assert receiver.receive(packet.to_bytes()) == "relayed"
    assert [p.packet_id for p in receiver.inbox] == [packet.packet_id]


def test_sos_with_nan_coordinate_over_cbor_is_invalid():
    # NaN has no JSON spelling, but CBOR carries it as a float.
    packet = _signed(
        PacketType.SOS,
        BROADCAST_DESTINATION,
        {"text": "help", "latitude": math.nan, "longitude": 0.0},
    )
    receiver = _receiver()
    assert receiver.receive(packet.to_cbor()) == "invalid"
    assert receiver.inbox == []
    assert receiver.router.seen_count() == 0


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"latitude": -16.68},
        {"longitude": -49.25},
        {"latitude": -90.1, "longitude": 0.0},
        {"latitude": 0.0, "longitude": 180.1},
        {"latitude": None, "longitude": 0.0},
        {"latitude": 0.0, "longitude": False},
        {"latitude": 0.0, "longitude": 0.0, "note": 123},
        {"latitude": 0.0, "longitude": 0.0, "note": None},
    ],
)
def test_malformed_location_payload_is_invalid(payload):
    receiver = _receiver()
    packet = _signed(PacketType.LOCATION, receiver.node_id, payload)
    _assert_invalid(packet, receiver)


@pytest.mark.parametrize(
    "payload",
    [
        {"latitude": -16.68, "longitude": -49.25},
        {"latitude": 0, "longitude": 0, "note": ""},
        {"latitude": 90.0, "longitude": 180.0, "note": "here"},
    ],
)
def test_well_formed_location_payload_is_delivered(payload):
    receiver = _receiver()
    packet = _signed(PacketType.LOCATION, receiver.node_id, payload)
    assert receiver.receive(packet.to_bytes()) == "delivered"
    assert [p.packet_id for p in receiver.inbox] == [packet.packet_id]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"text": 123},
        {"text": "alert", "official": "yes"},
        {"text": "alert", "official": 1},
        {"text": "alert", "official": None},
    ],
)
def test_malformed_broadcast_payload_is_invalid(payload):
    packet = _signed(PacketType.BROADCAST, BROADCAST_DESTINATION, payload)
    _assert_invalid(packet)


@pytest.mark.parametrize(
    "payload",
    [
        {"text": "alert"},
        {"text": "alert", "category": "info", "official": False},
    ],
)
def test_well_formed_broadcast_payload_is_delivered(payload):
    receiver = _receiver()
    packet = _signed(PacketType.BROADCAST, BROADCAST_DESTINATION, payload)
    assert receiver.receive(packet.to_bytes()) == "relayed"
    assert [p.packet_id for p in receiver.inbox] == [packet.packet_id]


# -- PAYMENT_INTENT ---------------------------------------------------------


def _intent(**overrides):
    intent = {
        "intent_id": "ab" * 16,
        "payer": SENDER.node_id,
        "payee": "cd" * 32,
        "amount": 1500,
        "currency": "BRL",
        "memo": "bread",
        "created_at": 1_700_000_000.0,
        "expires_at": 4_000_000_000.0,
        "signature": "AA==",
    }
    intent.update(overrides)
    return intent


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"intent": "pay me"},
        {"intent": _intent(amount=0)},
        {"intent": _intent(amount=-1)},
        {"intent": _intent(amount=10**15 + 1)},
        {"intent": _intent(amount=True)},
        {"intent": _intent(amount=15.0)},
        {"intent": _intent(amount="1500")},
        {"intent": _intent(currency="brl")},
        {"intent": _intent(currency="BR")},
        {"intent": _intent(currency="BRLBRLBRL")},
        {"intent": _intent(currency=123)},
        {"intent": _intent(memo="x" * 1001)},
        # 501 two-byte characters: over the byte bound, not the
        # character count.
        {"intent": _intent(memo="é" * 501)},
        {"intent": _intent(memo=123)},
    ],
)
def test_malformed_payment_payload_is_invalid(payload):
    receiver = _receiver()
    packet = _signed(PacketType.PAYMENT_INTENT, receiver.node_id, payload)
    _assert_invalid(packet, receiver)


def test_payment_at_creation_bounds_is_delivered():
    receiver = _receiver()
    intent = create_intent(
        SENDER, receiver.node_id, 10**15, currency="ABC12345", memo="é" * 500
    )
    packet = _signed(
        PacketType.PAYMENT_INTENT,
        receiver.node_id,
        {"intent": intent.to_dict()},
    )
    assert receiver.receive(packet.to_bytes()) == "delivered"
    assert [p.packet_id for p in receiver.inbox] == [packet.packet_id]
    assert receiver.payment_dropped == 0


# -- canonical fields and type/destination consistency ----------------------


@pytest.mark.parametrize(
    "overrides",
    [
        # A non-canonical id is kept only with an explicit proof
        # beside it (an id alone is a placeholder sign() replaces
        # with a fresh commitment — see rmp/packet.py).
        {"packet_id": "AB" * 16, "ttl_proof": bytes(16)},  # uppercase
        {"packet_id": "ab" * 15, "ttl_proof": bytes(16)},  # too short
        {"packet_id": "ab" * 17, "ttl_proof": bytes(16)},  # too long
        {"packet_id": "zz" * 16, "ttl_proof": bytes(16)},  # not hex
        {"packet_id": "", "ttl_proof": bytes(16)},
        {"origin": SENDER.node_id.upper()},
        {"origin": "ab" * 31},
        {"timestamp": "not a timestamp"},
        {"timestamp": "2026-12-07"},  # date only
        {"timestamp": "2026-12-07T12:00:00"},  # naive, not UTC
        {"timestamp": "2026-12-07T12:00:00-03:00"},  # not UTC
        {"timestamp": "2026-02-30T12:00:00+00:00"},  # no such day
        {"timestamp": "2026-12-07 12:00:00+00:00"},  # space separator
    ],
)
def test_non_canonical_packet_fields_are_invalid(overrides):
    receiver = _receiver()
    packet = _signed(
        PacketType.TEXT, receiver.node_id, {"text": "hi"}, **overrides
    )
    _assert_invalid(packet, receiver)


@pytest.mark.parametrize(
    "destination",
    ["AB" * 32, "ab" * 31, "not-a-node-id", ""],
)
def test_non_canonical_destination_is_invalid(destination):
    packet = _signed(PacketType.TEXT, destination, {"text": "hi"})
    _assert_invalid(packet)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-07T12:00:00+00:00",
        "2026-12-07T12:00:00.123456+00:00",
        "2026-12-07T12:00:00Z",
        "2026-12-07T12:00:00.123Z",  # JavaScript's spelling
    ],
)
def test_canonical_utc_timestamps_are_delivered(timestamp):
    receiver = _receiver()
    packet = _signed(
        PacketType.TEXT,
        receiver.node_id,
        {"text": "hi"},
        timestamp=timestamp,
    )
    assert receiver.receive(packet.to_bytes()) == "delivered"


@pytest.mark.parametrize(
    "pkt_type,payload",
    [
        (PacketType.SOS, {"text": "help"}),
        (PacketType.BROADCAST, {"text": "alert"}),
    ],
)
def test_broadcast_types_must_not_be_unicast(pkt_type, payload):
    receiver = _receiver()
    packet = _signed(pkt_type, receiver.node_id, payload)
    _assert_invalid(packet, receiver)


@pytest.mark.parametrize(
    "pkt_type,payload",
    [
        (PacketType.TEXT, {"text": "hi"}),
        (PacketType.LOCATION, {"latitude": 0.0, "longitude": 0.0}),
        (PacketType.PAYMENT_INTENT, {"intent": _intent()}),
    ],
)
def test_unicast_types_must_not_be_broadcast(pkt_type, payload):
    packet = _signed(pkt_type, BROADCAST_DESTINATION, payload)
    _assert_invalid(packet)


def test_malformed_packet_is_not_relayed_or_stored():
    _medium, _a, b, c = make_chain()
    packet = _signed(PacketType.TEXT, c.node_id, {"text": 123})
    assert b.receive(packet.to_bytes()) == "invalid"
    assert c.inbox == []
    assert len(b.store) == 0
    assert b.router.seen_count() == 0


def test_malformed_packet_does_not_poison_dedup():
    receiver = _receiver()
    malformed = _signed(PacketType.TEXT, receiver.node_id, {"text": 123})
    genuine = _signed(
        PacketType.TEXT,
        receiver.node_id,
        {"text": "hi"},
        packet_id=malformed.packet_id,
        ttl_proof=malformed.ttl_proof,
        timestamp=malformed.timestamp,
    )
    assert receiver.receive(malformed.to_bytes()) == "invalid"
    assert receiver.receive(genuine.to_bytes()) == "delivered"
    assert [p.payload["text"] for p in receiver.inbox] == ["hi"]


def test_non_canonical_packet_does_not_poison_dedup():
    receiver = _receiver()
    malformed = _signed(
        PacketType.TEXT,
        receiver.node_id,
        {"text": "hi"},
        timestamp="2026-12-07T12:00:00-03:00",
    )
    genuine = _signed(
        PacketType.TEXT,
        receiver.node_id,
        {"text": "hi"},
        packet_id=malformed.packet_id,
        ttl_proof=malformed.ttl_proof,
    )
    assert receiver.receive(malformed.to_bytes()) == "invalid"
    assert receiver.receive(genuine.to_bytes()) == "delivered"


# -- on_message isolation ---------------------------------------------------


def test_on_message_exception_does_not_abort_relay():
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)

    def exploding(_packet):
        raise RuntimeError("application bug")

    b = make_node("B", medium=medium, on_message=exploding)
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    packet = a.send_sos("help")
    # Delivered at B (inbox kept) and still relayed on to C.
    assert [p.packet_id for p in b.inbox] == [packet.packet_id]
    assert [p.packet_id for p in c.inbox] == [packet.packet_id]


def test_on_message_exception_does_not_poison_delivery():
    receiver = _receiver()

    def exploding(_packet):
        raise RuntimeError("application bug")

    receiver.on_message = exploding
    packet = _signed(PacketType.TEXT, receiver.node_id, {"text": "hi"})
    assert receiver.receive(packet.to_bytes()) == "delivered"
    assert [p.packet_id for p in receiver.inbox] == [packet.packet_id]
    # The packet really was delivered, so a copy is a duplicate —
    # not a second delivery attempt that raises again.
    assert receiver.receive(packet.to_bytes()) == "duplicate"
    assert len(receiver.inbox) == 1


# -- transcode failure ------------------------------------------------------


def test_untranscodable_packet_is_stored_not_raised():
    """An encrypted envelope whose fields are strings (schema-valid)
    but not base64 cannot transcode JSON -> CBOR for LoRa. The
    relay must not raise out of receive(): nobody is reached on
    that profile, so the router stores the packet honestly."""
    medium = SimulatedMedium(seed=1)
    relay = make_node("relay", medium=medium, profiles=[LORA])
    destination = make_node("destination", medium=medium, profiles=[LORA])
    medium.set_position(relay.node_id, 0, 0)
    medium.set_position(destination.node_id, 60, 0)
    packet = _signed(
        PacketType.TEXT,
        destination.node_id,
        {
            "encrypted": True,
            "ephemeral_pubkey": "not base64!",
            "nonce": "not base64!",
            "ciphertext": "not base64!",
        },
    )
    assert relay.receive(packet.to_bytes()) == "stored"
    assert destination.inbox == []
    assert [entry.packet.packet_id for entry in relay.pending] == [
        packet.packet_id
    ]
    # A retry hits the same transcode failure and still must not
    # raise; the packet stays queued.
    assert relay.retry_pending() == {}
    assert len(relay.store) == 1


def test_untranscodable_packet_still_relays_as_json_where_it_fits():
    _medium, _a, b, c = make_chain()
    packet = _signed(
        PacketType.TEXT,
        c.node_id,
        {
            "encrypted": True,
            "ephemeral_pubkey": "not base64!",
            "nonce": "not base64!",
            "ciphertext": "not base64!",
        },
    )
    # Wi-Fi carries the JSON form, so no transcode is needed and
    # the packet relays exactly as before.
    assert b.receive(packet.to_bytes()) == "relayed"
    assert [p.packet_id for p in c.inbox] == [packet.packet_id]
