"""Hand-built reliable sends fragment a faithful spelling, or refuse.

`send_reliable` used to encode CBOR directly. Measured before this
fix (simulation, lossless LoRa, destination in range): a signed
packet carrying a payload extra field fragmented its lossy CBOR
form -- 3 attempts, 57 fragments, an empty inbox, and the packet
queued for a retry of the same impossibility -- while its JSON form
carries the signature whole. A junk-base64 envelope raised the
base64 decoder's own error, a free-form packet_id or destination
raised a hex error out of the fragment encoder, a packet whose
proof does not authenticate its TTL burned 3 attempts and queued,
and a large broadcast was tracked for ACKs nobody sends, then
queued although it had already been delivered.

The rule now, mirroring the Rust node where the paths are
equivalent: the spelling judged and fragmented is the faithful one
(CBOR when it carries the packet whole, JSON when CBOR would drop
or re-spell signed content), the fragmentation cap judges that
spelling, a packet no spelling carries whole is refused before
anything is tracked, marked, stored or transmitted, and a
broadcast or a non-canonical address goes best-effort at the
receiver's bound instead of into fragment headers that cannot
spell it. The oracle is never the encoder agreeing with itself: it
is the destination's inbox, the signature verifying there, counted
bytes against the caps, and the frames the medium actually carried.

Simulated medium throughout; no radio claim.
"""

from __future__ import annotations

import pytest

from rmp import crypto
from rmp.fragment import MAX_FRAGMENTED_PACKET_BYTES, fragment_bytes
from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import (
    MAX_PACKET_BYTES,
    Packet,
    PacketType,
    canonical_bytes,
    cbor_wire_bytes,
    json_wire_bytes,
)
from rmp.transports import SimulatedMedium, TransportProfile
from tests.conftest import WIFI_LOSSLESS, make_node

LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=3000.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)

# A fixed canonical timestamp, so encoded sizes below are exact
# functions of the payload (a clock timestamp's fractional digits
# are not) and CBOR's only loss is the one under test.
TIMESTAMP = "2026-01-01T12:00:00.123456+00:00"


def _pair(profiles=(LORA_LOSSLESS,)):
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=list(profiles))
    b = make_node("B", medium=medium, profiles=list(profiles))
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    return medium, a, b


def _signed(a, destination, payload, pkt_type=PacketType.TEXT, **overrides):
    overrides.setdefault("timestamp", TIMESTAMP)
    return Packet(
        type=pkt_type,
        origin=a.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=destination,
        payload=payload,
        **overrides,
    ).sign(a.identity.sign)


def _lossy(a, destination, chars):
    """A signed TEXT packet CBOR cannot spell faithfully: the extra
    field is signed content the per-type CBOR shape drops."""
    return _signed(
        a, destination,
        {"encrypted": False, "text": "x" * chars, "future_field": 123},
    )


def _capture(medium):
    """Every frame the medium is asked to carry, as (profile, data)."""
    frames = []
    transmit, transmit_to = medium.transmit, medium.transmit_to

    def record(sender_id, profile, data, packet_id):
        frames.append((profile.name, data))
        return transmit(sender_id, profile, data, packet_id)

    def record_to(sender_id, profile, data, packet_id, target):
        frames.append((profile.name, data))
        return transmit_to(sender_id, profile, data, packet_id, target)

    medium.transmit, medium.transmit_to = record, record_to
    return frames


def _assert_untouched(medium, a, b):
    assert medium.deliveries == []
    assert len(a.store) == 0
    assert a._sent_packet_ids == {}
    assert a._ack_tracker._states == {}
    assert a.router.seen_count() == 0
    assert b.inbox == []


def test_lossy_cbor_packet_fragments_its_json_spelling_and_delivers():
    medium, a, b = _pair()
    packet = _lossy(a, b.node_id, 2000)
    assert cbor_wire_bytes(packet) is None  # encodes, verifies nowhere
    spelling = packet.to_bytes()
    expected = len(fragment_bytes(
        spelling, packet.packet_id, 200,
        destination=b.node_id, ttl=packet.ttl,
    ))
    result = a.send_reliable(packet, ack_wait_s=0)
    assert result.delivered and result.attempts == 1
    assert result.fragments_sent == expected
    assert len(b.inbox) == 1
    received = b.inbox[0]
    assert received.verify(crypto.verify_signature)
    assert canonical_bytes(received.fields_for_signing()) == canonical_bytes(
        packet.fields_for_signing()
    )
    assert received.payload["future_field"] == 123
    assert len(a.store) == 0


def test_small_lossy_packet_is_not_judged_by_its_lossy_frame():
    # The lossy CBOR fits one LoRa frame, so the old path called it
    # best-effort, emitted nothing LoRa could spell, and queued it.
    # The faithful JSON needs fragments, so it takes the reliable
    # path and arrives.
    _medium, a, b = _pair()
    packet = _lossy(a, b.node_id, 2)
    assert len(packet.to_cbor()) <= 200 < len(packet.to_bytes())
    result = a.send_reliable(packet, ack_wait_s=0)
    assert result.delivered and result.attempts == 1
    assert [p.payload["future_field"] for p in b.inbox] == [123]


def test_fragmentation_cap_judges_the_faithful_spelling():
    # The trap in the boundary: the lossy CBOR is within the cap and
    # the faithful JSON is past it. Refused with the faithful size
    # and the cap named -- never fragmented dead at the lossy size.
    medium, a, b = _pair()
    packet = _lossy(a, b.node_id, 14900)
    assert len(packet.to_cbor()) <= MAX_FRAGMENTED_PACKET_BYTES
    assert len(packet.to_bytes()) > MAX_FRAGMENTED_PACKET_BYTES
    with pytest.raises(ValueError) as refused:
        a.send_reliable(packet, ack_wait_s=0)
    message = str(refused.value)
    assert str(len(packet.to_bytes())) in message
    assert str(MAX_FRAGMENTED_PACKET_BYTES) in message
    _assert_untouched(medium, a, b)


def test_faithful_spelling_exactly_at_the_fragmentation_cap_delivers():
    _medium, a, b = _pair()
    overhead = len(_lossy(a, b.node_id, 0).to_bytes())
    packet = _lossy(a, b.node_id, MAX_FRAGMENTED_PACKET_BYTES - overhead)
    assert len(packet.to_bytes()) == MAX_FRAGMENTED_PACKET_BYTES
    result = a.send_reliable(packet, ack_wait_s=0)
    assert result.delivered and result.attempts == 1
    assert result.fragments_sent == 128
    assert len(b.inbox) == 1
    assert b.inbox[0].verify(crypto.verify_signature)
    assert b.inbox[0].payload["future_field"] == 123


def test_packet_no_spelling_carries_is_refused_without_side_effects():
    def raw_bytes(a, b):
        # A byte string in the payload: JSON cannot write it, and
        # the CBOR TEXT shape drops it, so neither spelling carries
        # the packet as handed over. (The old path fragmented the
        # dropped-field form and reported a different packet
        # delivered.)
        packet = _signed(a, b.node_id, {"encrypted": False, "text": "x" * 2000})
        packet.payload = dict(packet.payload, raw=b"\x01\x02\x03")
        return packet

    def free_form_id(a, b):
        # No decoder accepts an id that is not the hash-chain
        # commitment, however the packet is spelled.
        packet = _signed(a, b.node_id, {"encrypted": False, "text": "x" * 2000})
        packet.packet_id = "not-canonical-hex"
        return packet

    def broken_proof(a, b):
        packet = _signed(a, b.node_id, {"encrypted": False, "text": "x" * 2000})
        packet.ttl_proof = bytes(16)
        return packet

    for build in (raw_bytes, free_form_id, broken_proof):
        medium, a, b = _pair()
        packet = build(a, b)
        assert json_wire_bytes(packet) is None
        assert cbor_wire_bytes(packet) is None
        with pytest.raises(ValueError, match="no wire spelling"):
            a.send_reliable(packet, ack_wait_s=0)
        _assert_untouched(medium, a, b)


def test_free_form_destination_goes_best_effort_as_json():
    # A destination no fragment header can spell still has a
    # faithful JSON spelling: best-effort at the receiver's bound,
    # 20,000 bytes included -- the fragmentation cap is not its
    # cap, and no hex error escapes. The frame Wi-Fi carries is the
    # JSON spelling byte for byte; whether any node accepts the
    # address is the receiver's schema gate, not this send's claim.
    medium, a, b = _pair(profiles=(LORA_LOSSLESS, WIFI_LOSSLESS))
    frames = _capture(medium)
    packet = _signed(a, "somewhere", {"encrypted": False, "text": "x" * 20000})
    assert len(packet.to_bytes()) > MAX_FRAGMENTED_PACKET_BYTES
    result = a.send_reliable(packet, ack_wait_s=0)
    assert not result.delivered and result.attempts == 0
    assert "canonical" in result.note and "best-effort" in result.note
    assert [data for name, data in frames if name == "wifi-direct"] == [
        packet.to_bytes()
    ]
    assert b.inbox == []  # the schema gate drops the address, honestly


def test_broadcast_is_best_effort_never_tracked_for_acks():
    medium, a, b = _pair()
    packet = _signed(
        a, "*", {"text": "x" * 2000, "category": "info", "official": False},
        PacketType.BROADCAST,
    )
    result = a.send_reliable(packet, ack_wait_s=0)
    assert not result.delivered and result.attempts == 0
    assert "broadcast" in result.note and "best-effort" in result.note
    # Delivered by the ordinary fragmented transmit, once, and not
    # queued after the fact for want of an ACK nobody sends.
    assert [p.packet_id for p in b.inbox] == [packet.packet_id]
    assert len(a.store) == 0

    # Past the fragmentation cap a broadcast is still not refused
    # by it: LoRa cannot carry it today, so it queues whole at the
    # receiver's bound, like any unreachable send.
    medium, a, b = _pair()
    large = _signed(
        a, "*", {"text": "x" * 20000, "category": "info", "official": False},
        PacketType.BROADCAST,
    )
    assert MAX_FRAGMENTED_PACKET_BYTES < len(large.to_cbor()) <= MAX_PACKET_BYTES
    result = a.send_reliable(large, ack_wait_s=0)
    assert "best-effort" in result.note
    assert len(a.store) == 1 and b.inbox == []


def test_cbor_only_and_json_only_packets_each_fragment_what_carries_them():
    # A non-finite float has no JSON spelling; a junk-base64
    # envelope has no CBOR one. Each fragments the spelling that
    # exists instead of raising the other encoder's error.
    _medium, a, b = _pair()
    non_finite = _signed(
        a, b.node_id, {"x": float("inf"), "pad": "x" * 2000}, PacketType.ACK,
    )
    assert json_wire_bytes(non_finite) is None
    result = a.send_reliable(non_finite, ack_wait_s=0)
    assert result.delivered and result.attempts == 1
    assert b.inbox[0].payload["x"] == float("inf")
    assert b.inbox[0].verify(crypto.verify_signature)

    _medium, a, b = _pair()
    junk = _signed(a, b.node_id, {
        "encrypted": True, "ephemeral_pubkey": "!!",
        "nonce": "!!", "ciphertext": "!" * 2000,
    })
    assert cbor_wire_bytes(junk) is None
    result = a.send_reliable(junk, ack_wait_s=0)
    assert result.delivered and result.attempts == 1
    assert b.inbox[0].payload["ciphertext"] == "!" * 2000
    assert b.inbox[0].verify(crypto.verify_signature)


def test_oversized_faithful_spelling_names_its_size_and_the_cap():
    # Best-effort, the lossy CBOR is within the receiver cap and the
    # faithful JSON past it: the refusal names the faithful size,
    # not a missing spelling and not the lossy size.
    alone = Node(Identity.generate("A"))
    packet = _signed(alone, "0" * 64, {
        "encrypted": False, "text": "x" * 999000, "future_field": "y" * 5000,
    })
    assert len(packet.to_cbor()) <= MAX_PACKET_BYTES < len(packet.to_bytes())
    with pytest.raises(ValueError) as refused:
        alone.send_reliable(packet, ack_wait_s=0)
    message = str(refused.value)
    assert str(len(packet.to_bytes())) in message
    assert str(MAX_PACKET_BYTES) in message
    assert len(alone.store) == 0 and alone._sent_packet_ids == {}


def test_honest_packet_still_fragments_cbor_unchanged():
    _medium, a, b = _pair()
    packet = _signed(a, b.node_id, {"encrypted": False, "text": "x" * 2000})
    expected = len(fragment_bytes(
        packet.to_cbor(), packet.packet_id, 200,
        destination=b.node_id, ttl=packet.ttl,
    ))
    result = a.send_reliable(packet, ack_wait_s=0)
    assert result.delivered and result.attempts == 1
    assert result.fragments_sent == expected
    assert len(b.inbox) == 1 and b.inbox[0].verify(crypto.verify_signature)


def test_originated_packets_are_cbor_faithful_by_construction():
    # The other direct-CBOR door, `_create_packet`'s size measure,
    # needs no spelling choice: every packet the send APIs build --
    # canonical ids, the clock's own timestamp, the per-type payload
    # shapes -- is carried whole by the CBOR it measures.
    _medium, a, b = _pair(profiles=(WIFI_LOSSLESS,))
    packets = [
        a.send_text(b.node_id, "hello"),
        a.send_location(b.node_id, -15.79, -47.88, note="here"),
        a.send_sos("help"),
        a.send_broadcast("notice"),
    ]
    for packet in packets:
        assert cbor_wire_bytes(packet) == packet.to_cbor()
