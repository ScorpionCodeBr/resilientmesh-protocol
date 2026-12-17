"""Tests for fragmentation with reassembly (rmp/fragment.py, SPEC 6.5).

The point: a 500-character text is 694 bytes as CBOR — it does not fit
a 200-byte LoRa frame. Split it into fragments, send them, put them
back together, and the original signed packet must arrive intact.
"""

import random

import cbor2
import pytest

from rmp import crypto
from rmp.codec import decode_packet
from rmp.fragment import (
    MAX_FRAGMENT_BYTES,
    Fragment,
    FragmentReassembler,
    decode_fragment,
    encode_fragment,
    fragment_bytes,
    is_fragment,
    needs_fragmentation,
)
from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.transports import SimulatedMedium, TransportProfile
from tests.conftest import make_node

# A LoRa-like profile with no loss, so the end-to-end tests are
# deterministic (loss itself is covered in test_transports.py).
LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)


def _signed_long_packet(text_len=500, destination=None):
    """A signed TEXT packet with a long text; returns (identity, packet, cbor)."""
    ident = Identity.generate("sender")
    dest = destination if destination is not None else Identity.generate("dest").node_id
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"encrypted": False, "text": "x" * text_len},
    )
    pkt.sign(ident.sign)
    return ident, pkt, pkt.to_cbor()


# ---------------------------------------------------------------------------
# Splitting and reassembly (pure fragment API)
# ---------------------------------------------------------------------------

def test_fragmentacao_texto_500_caracteres():
    """A 500-character text (694 bytes as CBOR) splits and reassembles exactly."""
    _ident, pkt, cbor = _signed_long_packet(500)
    assert len(cbor) == 694  # the measurement that motivated fragmentation
    assert needs_fragmentation(cbor)
    frags = fragment_bytes(cbor, pkt.packet_id, ttl=pkt.ttl)
    assert len(frags) == 6  # 694 bytes / 118 bytes per fragment (v0.4)
    assert all(len(f) <= MAX_FRAGMENT_BYTES for f in frags)
    assert all(is_fragment(f) for f in frags)
    assert not is_fragment(cbor)  # a whole packet is not a fragment

    reassembler = FragmentReassembler()
    for frag in frags[:-1]:
        assert reassembler.add(frag) is None  # incomplete
    rebuilt = reassembler.add(frags[-1])
    assert rebuilt == cbor
    # The rebuilt packet decodes and its signature still verifies:
    # the signature covers the whole packet, never the fragments.
    restored = decode_packet(rebuilt)
    assert restored.payload["text"] == "x" * 500
    assert restored.verify(crypto.verify_signature)


def test_fragmentos_fora_de_ordem_remontam():
    """Fragments arriving in any order still reassemble."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    shuffled = list(reversed(frags))
    random.Random(42).shuffle(shuffled)
    reassembler = FragmentReassembler()
    for frag in shuffled[:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.add(shuffled[-1]) == cbor


def test_fragmento_duplicado_nao_quebra_remontagem():
    """A duplicated fragment is ignored; the packet still completes."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    reassembler = FragmentReassembler()
    for frag in frags[:-1]:
        assert reassembler.add(frag) is None
        assert reassembler.add(frag) is None  # duplicate, still incomplete
    assert reassembler.add(frags[-1]) == cbor
    assert reassembler.pending_count() == 0  # completed, state freed


def test_fragmento_corrompido_e_descartado():
    """A fragment with a flipped byte fails the CRC and is discarded.

    The reassembly stays incomplete until the good copy of that
    fragment arrives — corruption never poisons the rebuilt packet.
    """
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    # Corrupt the data chunk of fragment 2: flip a byte inside the
    # chunk *in the encoded bytes* (the CRC stays as originally
    # computed, so it no longer matches the chunk). Re-encoding would
    # just recompute a valid CRC, so the corruption must happen on
    # the wire bytes — exactly like a bad radio frame.
    good = decode_fragment(frags[2])
    encoded = bytearray(frags[2])
    at = bytes(encoded).find(good.data)  # the chunk travels raw in CBOR
    assert at > 0
    encoded[at] ^= 0xFF
    corrupt = bytes(encoded)
    with pytest.raises(ValueError):
        decode_fragment(corrupt)  # CRC mismatch

    reassembler = FragmentReassembler()
    for frag in frags[:2]:
        assert reassembler.add(frag) is None
    assert reassembler.add(corrupt) is None  # corrupt: discarded
    for frag in frags[3:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.pending_count() == 1  # still waiting for fragment 2
    assert reassembler.add(frags[2]) is None  # good copy arrives...
    assert reassembler.add(frags[-1]) == cbor  # ...and the last one completes it


def test_fragmento_com_indice_invalido_rejeitado():
    """A fragment claiming an impossible index/total is rejected."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    good = decode_fragment(frags[0])
    # Same chunk, forged header: index 99 of 5.
    forged = encode_fragment(
        Fragment(good.packet_id, 99, 5, good.data)
    )
    with pytest.raises(ValueError):
        decode_fragment(forged)
    reassembler = FragmentReassembler()
    assert reassembler.add(forged) is None
    assert reassembler.pending_count() == 0


# ---------------------------------------------------------------------------
# Expiry and DoS limits
# ---------------------------------------------------------------------------

class FakeClock:
    """A clock the test moves forward by hand (no sleeping)."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_remontagem_incompleta_expira():
    """An incomplete reassembly is discarded after the timeout."""
    clock = FakeClock()
    reassembler = FragmentReassembler(timeout_seconds=60.0, clock=clock)
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    assert reassembler.add(frags[0]) is None
    assert reassembler.pending_count() == 1
    clock.now += 61.0
    assert reassembler.expire() == 1
    assert reassembler.pending_count() == 0
    # After expiry, the late fragments start a fresh reassembly — they
    # do not resurrect the expired one.
    assert reassembler.add(frags[1]) is None
    assert reassembler.pending_count() == 1
    # And a fragment arriving after expiry of its siblings is dropped
    # lazily on the next add, without any explicit expire() call.
    clock.now += 61.0
    assert reassembler.add(frags[2]) is None
    assert reassembler.pending_count() == 1  # only the new fragment's set


def test_limite_de_tamanho_total():
    """A packet whose fragments would exceed the memory budget is rejected."""
    reassembler = FragmentReassembler(max_total_bytes=300)
    _ident, pkt, cbor = _signed_long_packet(500)  # 694 bytes, 6 fragments
    frags = fragment_bytes(cbor, pkt.packet_id)
    assert reassembler.add(frags[0]) is None
    assert reassembler.add(frags[1]) is None  # 300 bytes held now
    assert reassembler.add(frags[2]) is None  # over budget: ignored
    assert reassembler.pending_count() == 1  # the partial is kept, not completed


def test_limite_de_remontagens_simultaneas():
    """When the reassembler is full, a new packet evicts the
    least-progress partial (here a tie at one chunk each, so the
    oldest) instead of being ignored: fragments are
    unauthenticated, so junk first fragments must not hold every
    slot for the whole timeout."""
    reassembler = FragmentReassembler(max_concurrent=2)
    packets = [_signed_long_packet(500) for _ in range(3)]
    frags_list = [fragment_bytes(cbor, pkt.packet_id) for _i, pkt, cbor in packets]
    assert reassembler.add(frags_list[0][0]) is None
    assert reassembler.add(frags_list[1][0]) is None
    assert reassembler.pending_count() == 2
    # Full: the third packet's first fragment evicts the oldest
    # one-chunk partial (the first packet) and takes its slot.
    assert reassembler.add(frags_list[2][0]) is None
    assert reassembler.pending_count() == 2
    assert reassembler.snapshot(packets[0][1].packet_id) is None
    assert reassembler.snapshot(packets[1][1].packet_id) == (
        6, frozenset({0}))
    assert reassembler.snapshot(packets[2][1].packet_id) == (
        6, frozenset({0}))
    # Finishing the second packet frees a slot, and the evicted
    # first packet can start over when a copy of its fragment
    # arrives again.
    for frag in frags_list[1][1:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.add(frags_list[1][-1]) == packets[1][2]
    assert reassembler.pending_count() == 1
    assert reassembler.add(frags_list[0][0]) is None
    assert reassembler.pending_count() == 2
    assert reassembler.snapshot(packets[0][1].packet_id) == (
        6, frozenset({0}))


def test_reassembly_slot_eviction_under_first_fragment_flood():
    """Slot exhaustion: junk first fragments cannot block a
    legitimate packet for the whole timeout.

    Fragments are unauthenticated, so under the old refuse-when-
    full policy ``max_concurrent`` junk first fragments blocked
    every legitimate fragmented packet until they expired,
    repeatably. Now a fragment that needs a new partial evicts
    the least-progress partial instead.
    """
    def frag(packet_id, index, total, data):
        return encode_fragment(
            Fragment(packet_id, index, total, data, ttl=5))

    # (a) The table is full of one-chunk junk partials, and a
    # legitimate three-fragment packet still completes.
    reassembler = FragmentReassembler(max_concurrent=3)
    junk_ids = ["a1" * 16, "a2" * 16, "a3" * 16]
    for junk_id in junk_ids:
        assert reassembler.add(frag(junk_id, 0, 4, b"junk")) is None
    assert reassembler.pending_count() == 3
    legit_id = "b1" * 16
    assert reassembler.add(frag(legit_id, 0, 3, b"hello ")) is None
    # The oldest junk partial was evicted to make room; the cap
    # still holds.
    assert reassembler.pending_count() == 3
    assert reassembler.snapshot(junk_ids[0], ttl=5, total=4) is None
    assert reassembler.snapshot(legit_id, ttl=5, total=3) == (
        3, frozenset({0}))
    assert reassembler.add(frag(legit_id, 1, 3, b"mesh ")) is None
    assert reassembler.add(frag(legit_id, 2, 3, b"world!")) == (
        b"hello mesh world!")
    assert reassembler.pending_count() == 2  # the two junk partials left

    # (b) A partial holding more chunks is not the victim while a
    # one-chunk partial exists — even when it is the oldest — and
    # it later completes.
    reassembler = FragmentReassembler(max_concurrent=2)
    advanced_id, junk_id, newcomer_id = "c1" * 16, "c2" * 16, "c3" * 16
    assert reassembler.add(frag(advanced_id, 0, 3, b"adv-0")) is None
    assert reassembler.add(frag(advanced_id, 1, 3, b"adv-1")) is None
    assert reassembler.add(frag(junk_id, 0, 3, b"junk!")) is None
    assert reassembler.pending_count() == 2
    assert reassembler.add(frag(newcomer_id, 0, 2, b"new-0")) is None
    assert reassembler.pending_count() == 2
    assert reassembler.snapshot(junk_id, ttl=5, total=3) is None
    assert reassembler.snapshot(advanced_id, ttl=5, total=3) == (
        3, frozenset({0, 1}))
    assert reassembler.snapshot(newcomer_id, ttl=5, total=2) == (
        2, frozenset({0}))
    assert reassembler.add(frag(advanced_id, 2, 3, b"adv-2")) == (
        b"adv-0adv-1adv-2")
    assert reassembler.pending_count() == 1

    # (c) A tie in chunks held evicts the oldest partial; a tie in
    # age as well evicts the earliest inserted.
    clock = FakeClock()
    reassembler = FragmentReassembler(max_concurrent=2, clock=clock)
    old_id, young_id, new_id = "d1" * 16, "d2" * 16, "d3" * 16
    assert reassembler.add(frag(old_id, 0, 2, b"old")) is None
    clock.now += 10.0
    assert reassembler.add(frag(young_id, 0, 2, b"young")) is None
    assert reassembler.add(frag(new_id, 0, 2, b"new")) is None
    assert reassembler.snapshot(old_id, ttl=5, total=2) is None
    assert reassembler.snapshot(young_id, ttl=5, total=2) == (
        2, frozenset({0}))
    assert reassembler.snapshot(new_id, ttl=5, total=2) == (
        2, frozenset({0}))

    clock = FakeClock()  # never moved: both partials share an age
    reassembler = FragmentReassembler(max_concurrent=2, clock=clock)
    first_id, second_id, third_id = "e1" * 16, "e2" * 16, "e3" * 16
    assert reassembler.add(frag(first_id, 0, 2, b"first")) is None
    assert reassembler.add(frag(second_id, 0, 2, b"second")) is None
    assert reassembler.add(frag(third_id, 0, 2, b"third")) is None
    assert reassembler.snapshot(first_id, ttl=5, total=2) is None
    assert reassembler.snapshot(second_id, ttl=5, total=2) == (
        2, frozenset({0}))
    assert reassembler.snapshot(third_id, ttl=5, total=2) == (
        2, frozenset({0}))

    # (d) A byte-budget refusal of a new fragment creates no
    # partial and evicts none — with a full table and without.
    reassembler = FragmentReassembler(
        max_concurrent=2, max_total_bytes=10)
    junk_a, junk_b, big_id = "f1" * 16, "f2" * 16, "f3" * 16
    assert reassembler.add(frag(junk_a, 0, 2, b"12345")) is None
    assert reassembler.add(frag(junk_b, 0, 2, b"67890")) is None
    assert reassembler.pending_count() == 2  # 10 of 10 budget bytes held
    # Evicting junk_a would free 5 bytes, but the 6-byte chunk
    # still does not fit (10 - 5 + 6 = 11 > 10): refused, and
    # nothing was evicted or created.
    assert reassembler.add(frag(big_id, 0, 2, b"123456")) is None
    assert reassembler.pending_count() == 2
    assert reassembler.snapshot(big_id, ttl=5, total=2) is None
    assert reassembler.snapshot(junk_a, ttl=5, total=2) == (
        2, frozenset({0}))
    assert reassembler.snapshot(junk_b, ttl=5, total=2) == (
        2, frozenset({0}))
    # A 5-byte first fragment does fit after eviction
    # (10 - 5 + 5 = 10), so the refusal left no poison behind.
    assert reassembler.add(frag(big_id, 0, 2, b"12345")) is None
    assert reassembler.pending_count() == 2
    assert reassembler.snapshot(junk_a, ttl=5, total=2) is None
    assert reassembler.snapshot(big_id, ttl=5, total=2) == (
        2, frozenset({0}))

    # Not full: an over-budget first fragment must not leave an
    # empty partial occupying a slot.
    reassembler = FragmentReassembler(
        max_concurrent=4, max_total_bytes=4)
    assert reassembler.add(frag("f4" * 16, 0, 2, b"12345")) is None
    assert reassembler.pending_count() == 0
    assert reassembler.snapshot("f4" * 16, ttl=5, total=2) is None

    # An existing partial refused by the byte budget stays intact.
    reassembler = FragmentReassembler(max_total_bytes=9)
    kept_id = "f5" * 16
    assert reassembler.add(frag(kept_id, 0, 2, b"12345")) is None
    assert reassembler.add(frag(kept_id, 1, 2, b"67890")) is None
    assert reassembler.pending_count() == 1
    assert reassembler.snapshot(kept_id, ttl=5, total=2) == (
        2, frozenset({0}))

    # A zero cap holds nothing: refused, and nothing is created.
    reassembler = FragmentReassembler(max_concurrent=0)
    assert reassembler.add(frag("f6" * 16, 0, 2, b"chunk")) is None
    assert reassembler.pending_count() == 0
    assert reassembler.snapshot("f6" * 16, ttl=5, total=2) is None


# ---------------------------------------------------------------------------
# End-to-end over simulated LoRa
# ---------------------------------------------------------------------------

def _lora_nodes():
    """Two nodes 50 m apart, LoRa only (lossless, 200-byte frames)."""
    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


def test_texto_longo_atravessa_lora_fragmentado():
    """A 500-character text reaches the other node over simulated LoRa.

    Every frame on the wire is at most 200 bytes, the receiver gets
    the full text, and the signature verifies (the router would have
    discarded a forged or corrupted packet).
    """
    medium, a, b = _lora_nodes()
    text = "Emergency: we are stranded at the central square. " * 10
    assert len(text) == 500  # 50 chars x 10, plain ASCII like "x" * 500
    pkt = a.send_text(b.node_id, text)
    assert len(pkt.to_cbor()) == 694
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text
    assert received[0].verify(crypto.verify_signature)
    # Proof the wire only carried small frames: every LoRa delivery
    # for this packet was a fragment of at most 200 bytes — the medium
    # itself rejects larger frames, so delivery proves fragmentation.
    assert medium.deliveries  # the medium recorded the transmissions


def test_texto_muito_longo_5000_caracteres():
    """A 5,000-character text (5,194 bytes as CBOR, 45 fragments) also crosses LoRa."""
    _medium, a, b = _lora_nodes()
    text = "z" * 5000
    pkt = a.send_text(b.node_id, text)
    assert len(pkt.to_cbor()) == 5194
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text


def test_texto_curto_nao_fragmenta():
    """A short text over LoRa still travels as one packet, unfragmented."""
    _medium, a, b = _lora_nodes()
    pkt = a.send_text(b.node_id, "hi")
    assert not needs_fragmentation(pkt.to_cbor())
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == "hi"


def test_texto_longo_multihop_lora():
    """A long text crosses LoRa multi-hop: A -> B -> C, via fragments."""
    medium = SimulatedMedium(seed=5)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    # LoRa range here is 100 m (lossless profile), so A cannot reach C
    # directly — the fragments must hop through B, reassembling at each hop.
    text = "y" * 500
    pkt = a.send_text(c.node_id, text)
    received = [p for p in c.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text
    assert received[0].verify(crypto.verify_signature)
    assert not any(
        rec.from_node == a.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    ), "A must not deliver directly to C (out of range)"


def test_sos_longo_em_broadcast_lora():
    """A long SOS broadcast over LoRa reaches every node, reassembled."""
    _medium, a, b = _lora_nodes()
    text = "EMERGENCY " * 50  # 500 chars
    pkt = a.send_sos(text)
    assert len([p for p in a.inbox if p.packet_id == pkt.packet_id]) == 0  # own SOS not delivered to self
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text
    assert received[0].type == PacketType.SOS


def test_remontagem_incompleta_nao_entrega():
    """While a fragment is missing, nothing is delivered to the router."""
    _medium, a, b = _lora_nodes()
    _ident, pkt, cbor = _signed_long_packet(500, destination=b.node_id)
    frags = fragment_bytes(cbor, pkt.packet_id, ttl=pkt.ttl)
    # Feed all fragments except one directly to B's receive path.
    for frag in frags[:-1]:
        assert b.receive(frag, via="lora", from_node=a.node_id) == "fragment"
    assert b.inbox == []
    assert b.receive(frags[-1], via="lora", from_node=a.node_id) == "delivered"
    assert len(b.inbox) == 1


# ---------------------------------------------------------------------------
# Fragment versioning (v0.8, SPEC 6.5): the TTL-mixing fix
# ---------------------------------------------------------------------------

def _two_versions(text_len=500):
    """The same packet as two TTL versions (TTL 5 and TTL 4).

    The TTL and its hash-chain proof are not signed, so the two CBOR
    encodings differ in the TTL byte and the 16 proof bytes — the
    same packet on the wire in two versions, exactly what a flood
    produces (originator's TTL-5 version, a relay's TTL-4 version).
    Returns ``(packet_id, cbor_ttl5, cbor_ttl4, ttl_byte_offset)``.
    """
    ident = Identity.generate("sender")
    dest = Identity.generate("dest").node_id
    pkt5 = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"encrypted": False, "text": "x" * text_len},
        ttl=5,
    )
    pkt5.sign(ident.sign)
    pkt4 = pkt5.forwarded()  # one relay hop: TTL 4, proof advanced
    cbor5, cbor4 = pkt5.to_cbor(), pkt4.to_cbor()
    assert len(cbor5) == len(cbor4)
    diff = [i for i in range(len(cbor5)) if cbor5[i] != cbor4[i]]
    # The first differing byte is the TTL; the rest are the proof
    # bytes at the end of the frame (key 10, the last entry).
    assert diff and diff[0] < len(cbor5) - 16, diff
    assert all(i >= len(cbor5) - 16 for i in diff[1:]), diff
    return pkt5.packet_id, cbor5, cbor4, diff[0]


def test_fragment_carries_ttl_version():
    """fragment_bytes(ttl=...) writes key 8; decode reads it back."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id, ttl=4)
    assert len(frags) == 6
    assert all(len(f) <= MAX_FRAGMENT_BYTES for f in frags)
    for i, frag in enumerate(frags):
        decoded = decode_fragment(frag)
        assert decoded.ttl == 4
        assert decoded.index == i
        assert decoded.total == 6
    # The TTL rides in the CBOR map as key 8 (visible on the wire).
    assert cbor2.loads(frags[0])[8] == 4
    # Without a TTL the fragment is legacy: no key 8, ttl is None.
    legacy = fragment_bytes(cbor, pkt.packet_id)
    assert decode_fragment(legacy[0]).ttl is None
    assert 8 not in cbor2.loads(legacy[0])


def test_fragment_ttl_out_of_range_rejected():
    """A fragment claiming TTL 6 (or -1) is rejected at decode."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    good = decode_fragment(frags[0])
    for bad_ttl in (6, 99, -1):
        forged = encode_fragment(
            Fragment(good.packet_id, 0, 6, good.data, ttl=bad_ttl)
        )
        with pytest.raises(ValueError):
            decode_fragment(forged)
    reassembler = FragmentReassembler()
    assert reassembler.add(
        encode_fragment(Fragment(good.packet_id, 0, 6, good.data, ttl=99))
    ) is None
    assert reassembler.pending_count() == 0


def test_versions_do_not_mix():
    """Fragments of two TTL versions reassemble separately — never mixed.

    The pre-v0.8 bug: the reassembler collected by packet_id only,
    so the TTL chunk of one version could land in the other's
    reassembly and the rebuilt packet's TTL was arbitrary. Now each
    version completes on its own bytes. The distinguishing check is
    the pending count: after version 4 completes, version 5 is
    still open (a mixing reassembler would have consumed it).
    """
    packet_id, cbor5, cbor4, ttl_byte = _two_versions()
    frags5 = fragment_bytes(cbor5, packet_id, ttl=5)
    frags4 = fragment_bytes(cbor4, packet_id, ttl=4)
    assert len(frags5) == len(frags4) == 6
    ttl_chunk = ttl_byte // 118  # the fragment holding the TTL byte
    reassembler = FragmentReassembler()
    # Interleave the versions, fragment by fragment — the flood's
    # order — but hold back the TTL chunk of each version.
    for i in range(6):
        if i != ttl_chunk:
            assert reassembler.add(frags5[i]) is None
            assert reassembler.add(frags4[i]) is None
    assert reassembler.pending_count() == 2
    # Version 4's TTL chunk completes version 4 — with TTL 4 — and
    # leaves version 5 open. (A mixing reassembler would have
    # completed the packet here and freed everything.)
    assert reassembler.add(frags4[ttl_chunk]) == cbor4
    assert reassembler.pending_count() == 1
    # Version 5's own TTL chunk completes version 5 — with TTL 5.
    assert reassembler.add(frags5[ttl_chunk]) == cbor5
    assert reassembler.pending_count() == 0


def test_versions_complete_independently():
    """Each TTL version completes with exactly its own bytes."""
    packet_id, cbor5, cbor4, _ttl_byte = _two_versions()
    frags5 = fragment_bytes(cbor5, packet_id, ttl=5)
    frags4 = fragment_bytes(cbor4, packet_id, ttl=4)
    reassembler = FragmentReassembler()
    # Feed all of version 5 first, then all of version 4.
    for frag in frags5[:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.add(frags5[-1]) == cbor5
    for frag in frags4[:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.add(frags4[-1]) == cbor4
    assert reassembler.pending_count() == 0


def test_legacy_fragments_never_mix_with_versioned():
    """Fragments without key 8 reassemble apart from versioned ones."""
    packet_id, cbor5, cbor4, _ttl_byte = _two_versions()
    legacy = fragment_bytes(cbor5, packet_id)  # ttl=None
    versioned = fragment_bytes(cbor4, packet_id, ttl=4)
    reassembler = FragmentReassembler()
    for frag in legacy[:-1]:
        assert reassembler.add(frag) is None
    for frag in versioned[:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.pending_count() == 2
    assert reassembler.add(legacy[-1]) == cbor5
    assert reassembler.pending_count() == 1
    assert reassembler.add(versioned[-1]) == cbor4
    assert reassembler.pending_count() == 0


def test_snapshot_picks_version_and_best():
    """snapshot(packet_id, ttl=...) picks one version; without a TTL
    it picks the best — most fragments, ties toward the highest TTL."""
    packet_id, cbor5, cbor4, _ttl_byte = _two_versions()
    frags5 = fragment_bytes(cbor5, packet_id, ttl=5)
    frags4 = fragment_bytes(cbor4, packet_id, ttl=4)
    reassembler = FragmentReassembler()
    assert reassembler.snapshot(packet_id) is None
    reassembler.add(frags5[0])
    reassembler.add(frags5[1])
    reassembler.add(frags4[0])
    # Best version is 5 (2 fragments vs 1); each version snapshots alone.
    assert reassembler.snapshot(packet_id) == (6, frozenset({0, 1}))
    assert reassembler.snapshot(packet_id, ttl=5) == (6, frozenset({0, 1}))
    assert reassembler.snapshot(packet_id, ttl=4) == (6, frozenset({0}))
    assert reassembler.snapshot(packet_id, ttl=3) is None
    # Tie at 2 fragments each: the higher TTL (5) wins.
    reassembler.add(frags4[1])
    assert reassembler.snapshot(packet_id) == (6, frozenset({0, 1}))
    assert reassembler.snapshot(packet_id, ttl=4) == (6, frozenset({0, 1}))


def test_dead_version_does_not_poison_live_version():
    """A TTL-0 completion must not block a later live version.

    With versioning the lowest version usually completes first (it
    has the most copies in flight), so the destination often
    reassembles the dead TTL-0 copy before any live one. Before
    this fix the dead completion was remembered as "already have
    it", and every fragment of every live version was answered
    with a full ACK instead of reassembled — the message was never
    delivered even though live versions kept arriving.
    """
    _medium, a, b = _lora_nodes()
    text = "x" * 500
    _ident, pkt, _cbor5 = _signed_long_packet(500, destination=b.node_id)
    # The same packet as a dead TTL-0 version and as a live TTL-4
    # version (what relays five and one hops out would forward: same
    # packet_id and signature, proof advanced per hop).
    pkt0 = pkt
    for _ in range(5):
        pkt0 = pkt0.forwarded()
    pkt4 = pkt.forwarded()
    cbor0, cbor4 = pkt0.to_cbor(), pkt4.to_cbor()
    dead = fragment_bytes(cbor0, pkt.packet_id, ttl=0)
    live = fragment_bytes(cbor4, pkt.packet_id, ttl=4)
    # The dead version arrives first, complete: nothing is delivered.
    for frag in dead:
        b.receive(frag, via="lora", from_node=a.node_id)
    assert b.inbox == []
    assert all(key[0] != pkt.packet_id for key in b._completed_fragments)
    # The live version still delivers, exactly once.
    for frag in live[:-1]:
        assert b.receive(frag, via="lora", from_node=a.node_id) == "fragment"
    assert b.receive(live[-1], via="lora", from_node=a.node_id) == "delivered"
    assert len(b.inbox) == 1
    assert b.inbox[0].payload["text"] == text


def test_conflicting_total_gets_its_own_partial():
    """A fragment claiming a different total does not poison the
    genuine partial: partials are keyed by (packet_id, TTL, total),
    so the genuine version still completes."""
    packet_id, cbor5, _cbor4, _ttl_byte = _two_versions()
    genuine = fragment_bytes(cbor5, packet_id, ttl=5)
    forged = encode_fragment(Fragment(packet_id, 0, 128, b"X" * 10, None, 5))
    reassembler = FragmentReassembler()
    assert reassembler.add(forged) is None
    for frag in genuine[:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.snapshot(packet_id, ttl=5, total=6) == (
        6, frozenset(range(5)))
    assert reassembler.add(genuine[-1]) == cbor5


def test_same_id_different_destinations_never_mix():
    """Two packets reusing one id for different destinations keep
    separate partials: an id is only unique per origin, so at a relay
    the second packet's fragments are not duplicates of the first
    packet's. Keyed without the destination, the interleaved
    fragments swallowed each other (first writer per index) and
    only one packet ever completed -- the other was lost at the
    relay, and a destination could snapshot (and partial-ACK) a
    bitmap lent by a same-id packet addressed elsewhere."""
    packet_id = "ab" * 16
    dest_one, dest_two = "11" * 32, "22" * 32
    data_one, data_two = b"A" * 300, b"B" * 300
    frags_one = fragment_bytes(
        data_one, packet_id, destination=dest_one, ttl=5)
    frags_two = fragment_bytes(
        data_two, packet_id, destination=dest_two, ttl=5)
    assert len(frags_one) == len(frags_two) == 3
    reassembler = FragmentReassembler()
    # Interleave: fragment 0 of each, then check each destination's
    # snapshot describes only its own partial.
    assert reassembler.add(frags_one[0]) is None
    assert reassembler.add(frags_two[0]) is None
    assert reassembler.pending_count() == 2
    assert reassembler.snapshot(
        packet_id, ttl=5, total=3, destination=dest_one
    ) == (3, frozenset({0}))
    assert reassembler.snapshot(
        packet_id, ttl=5, total=3, destination=dest_two
    ) == (3, frozenset({0}))
    # A broadcast (no destination) partial is its own, too.
    assert reassembler.snapshot(packet_id, ttl=5, total=3) is None
    completed = []
    for one, two in zip(frags_one[1:], frags_two[1:]):
        completed.append(reassembler.add(one))
        completed.append(reassembler.add(two))
    assert completed == [None, None, data_one, data_two]
    assert reassembler.pending_count() == 0


def test_fragment_coerced_field_types_rejected():
    """Index/total/CRC are CBOR integers, never coerced (SPEC 2.2).

    They once went through int(), so "0", 0.9 and true decoded here
    to the fragment the sender meant while the Android decoder
    requires a CBOR integer and dropped the same bytes. The
    optional keys are exact too: a null destination/TTL is not a
    second spelling of absent.
    """
    import zlib

    from rmp.fragment import FRAGMENT_MARKER

    chunk = b"hello"
    crc = zlib.crc32(chunk) & 0xFFFFFFFF
    base = {1: FRAGMENT_MARKER, 2: bytes(16), 3: 0, 4: 1, 5: chunk, 6: crc}
    assert decode_fragment(cbor2.dumps(base)).index == 0
    for key, bad in [
        (3, "0"), (3, 0.9), (3, False),
        (4, "1"), (4, 1.9), (4, True),
        (6, str(crc)), (6, float(crc)),
        (7, "x"), (7, None), (8, None), (8, "5"),
    ]:
        forged = dict(base)
        forged[key] = bad
        with pytest.raises(ValueError):
            decode_fragment(cbor2.dumps(forged))


def test_fragment_header_ttl_mismatch_is_invalid():
    """A complete reassembly whose fragment header TTL differs from
    the packet's TTL is invalid — the header is never rewritten in
    transit, so a mismatch is a relabeled/mixed version. Same terms
    as a poisoned reassembly: no delivery, relay, store or
    breadcrumb, and the genuine version behind it still delivers."""
    _medium, a, b = _lora_nodes()
    _ident, pkt, cbor = _signed_long_packet(500, destination=b.node_id)
    # Genuine TTL-5 packet bytes carried in fragments claiming TTL 4.
    relabeled = fragment_bytes(
        cbor, pkt.packet_id, destination=b.node_id, ttl=4
    )
    results = [
        b.receive(frag, via="lora", from_node=a.node_id)
        for frag in relabeled
    ]
    assert results[-1] == "invalid"
    assert b.inbox == []
    assert len(b.store) == 0
    assert b.router.seen_count() == 0
    assert all(key[0] != pkt.packet_id for key in b._completed_fragments)
    # The genuine version (header TTL == packet TTL) still delivers.
    genuine = fragment_bytes(
        cbor, pkt.packet_id, destination=b.node_id, ttl=pkt.ttl
    )
    for frag in genuine[:-1]:
        assert b.receive(frag, via="lora", from_node=a.node_id) == "fragment"
    assert b.receive(genuine[-1], via="lora", from_node=a.node_id) == "delivered"
    assert len(b.inbox) == 1
