"""Tests for ACK and retransmission of lost fragments (rmp/ack.py,
SPEC 6.6).

The point: with ~10% frame loss on simulated LoRa, a 6-fragment
message loses at least one fragment ~47% of the time. Before v0.4
that meant a lost message. Now the receiver ACKs the fragments it
holds (bitmap ACK) and the sender resends only the missing ones.
"""

import pytest

from rmp.ack import (
    DEFAULT_MAX_ATTEMPTS,
    Ack,
    AckTracker,
    bitmap_from_indices,
    decode_ack,
    encode_ack,
    indices_from_bitmap,
    is_ack,
)
from rmp.fragment import MAX_FRAGMENT_BYTES, is_fragment
from rmp.packet import PacketType
from rmp.transports import SimulatedMedium, TransportProfile
from tests.conftest import make_node

# LoRa-like profiles. The real LORA profile loses 10% of frames; the
# lossless one makes the no-loss tests deterministic.
LORA_LOSSY = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.10, max_payload_bytes=200,
)
LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)
LORA_ALWAYS_LOST = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=1.0, max_payload_bytes=200,
)

TEXT_500 = "Emergency: we are stranded at the central square. " * 10


def _lora_nodes(seed=3, profile=LORA_LOSSLESS):
    """Two nodes 50 m apart, LoRa only. Returns (medium, a, b)."""
    medium = SimulatedMedium(seed=seed)
    a = make_node("A", medium=medium, profiles=[profile])
    b = make_node("B", medium=medium, profiles=[profile])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


class DroppingMedium(SimulatedMedium):
    """A medium that drops chosen transmissions once, deterministically.

    `drop_fragment_index`: the first transmission of that fragment
    index is dropped (for every target). `drop_first_acks`: the first
    that many ACK transmissions are dropped. Everything else behaves
    like the wrapped profile (loss comes from the profile).
    """

    def __init__(self, *args, drop_fragment_index=None, drop_first_acks=0, **kwargs):
        super().__init__(*args, **kwargs)
        self.drop_fragment_index = drop_fragment_index
        self.drop_first_acks = drop_first_acks
        self._fragment_dropped = False
        self._acks_dropped = 0

    def transmit(self, sender_id, profile, data, packet_id):
        from rmp.fragment import decode_fragment

        drop = False
        if is_fragment(data) and self.drop_fragment_index is not None:
            if not self._fragment_dropped:
                try:
                    if decode_fragment(data).index == self.drop_fragment_index:
                        drop = True
                        self._fragment_dropped = True
                except ValueError:
                    pass
        elif is_ack(data) and self._acks_dropped < self.drop_first_acks:
            drop = True
            self._acks_dropped += 1
        if drop:
            # Total loss for this transmission, on every target.
            lost = TransportProfile(
                name=profile.name, range_meters=profile.range_meters,
                latency_min_s=profile.latency_min_s,
                latency_max_s=profile.latency_max_s,
                loss_rate=1.0, max_payload_bytes=profile.max_payload_bytes,
            )
            return super().transmit(sender_id, lost, data, packet_id)
        return super().transmit(sender_id, profile, data, packet_id)

    def transmit_to(self, sender_id, profile, data, packet_id, target_id):
        """Directed transmissions drop the same way: routed ACKs
        travel by unicast (v0.7), so dropping ACKs only in
        `transmit` would let them through and break the tests that
        rely on ACK loss (see `test_ack_perdido_nao_quebra_entrega`)."""
        from rmp.fragment import decode_fragment

        drop = False
        if is_fragment(data) and self.drop_fragment_index is not None:
            if not self._fragment_dropped:
                try:
                    if decode_fragment(data).index == self.drop_fragment_index:
                        drop = True
                        self._fragment_dropped = True
                except ValueError:
                    pass
        elif is_ack(data) and self._acks_dropped < self.drop_first_acks:
            drop = True
            self._acks_dropped += 1
        if drop:
            lost = TransportProfile(
                name=profile.name, range_meters=profile.range_meters,
                latency_min_s=profile.latency_min_s,
                latency_max_s=profile.latency_max_s,
                loss_rate=1.0, max_payload_bytes=profile.max_payload_bytes,
            )
            return super().transmit_to(
                sender_id, lost, data, packet_id, target_id
            )
        return super().transmit_to(
            sender_id, profile, data, packet_id, target_id
        )


# ---------------------------------------------------------------------------
# Bitmap and ACK frame (pure unit tests)
# ---------------------------------------------------------------------------

def test_bitmap_round_trip():
    """Bitmaps encode and decode exactly, including edge cases."""
    assert bitmap_from_indices(set(), 6) == b"\x00"
    assert bitmap_from_indices({0, 2, 5}, 6) == bytes([0b00100101])
    assert indices_from_bitmap(bytes([0b00100101]), 6) == {0, 2, 5}
    assert indices_from_bitmap(bitmap_from_indices(set(range(128)), 128), 128) == set(range(128))
    assert len(bitmap_from_indices(set(range(128)), 128)) == 16  # 128 fragments -> 16 bytes


def test_bitmap_rejects_bad_input():
    """Out-of-range indices and malformed bitmaps are rejected."""
    with pytest.raises(ValueError):
        bitmap_from_indices({6}, 6)  # index 6 of 6 does not exist
    with pytest.raises(ValueError):
        bitmap_from_indices({0}, 0)  # no fragments at all
    with pytest.raises(ValueError):
        indices_from_bitmap(b"\x00\x00", 6)  # 2 bytes for 6 fragments
    with pytest.raises(ValueError):
        indices_from_bitmap(bytes([0b11000000]), 6)  # bits set past fragment 5


def test_ack_frame_round_trip_and_size():
    """A signed ACK frame encodes, decodes, and fits a LoRa frame —
    even for the maximum 128 fragments."""
    from rmp.identity import Identity

    signer = Identity.generate("B")
    ack = Ack("ab" * 16, 128, frozenset(range(128))).sign(
        signer.sign, signer.public_key_bytes
    )
    raw = encode_ack(ack)
    assert len(raw) <= MAX_FRAGMENT_BYTES
    assert len(raw) == 153  # measured: marker + ids + 16-byte bitmap + 32-byte signer key + 64-byte signature
    assert is_ack(raw)
    assert decode_ack(raw) == ack
    assert ack.verify(signer.node_id)
    assert ack.is_complete()
    assert ack.missing() == []

    partial = Ack("ab" * 16, 6, frozenset({0, 1, 3, 4})).sign(
        signer.sign, signer.public_key_bytes
    )
    assert len(encode_ack(partial)) <= MAX_FRAGMENT_BYTES
    assert not partial.is_complete()
    assert partial.missing() == [2, 5]
    assert decode_ack(encode_ack(partial)) == partial
    # A forwarded ACK keeps its signature (the TTL is not covered).
    assert partial.forwarded().signature == partial.signature
    assert partial.forwarded().verify(signer.node_id)


def test_ack_must_be_signed():
    """An unsigned ACK never goes on the wire and never decodes.

    v0.7: ACKs are always signed. Encoding an unsigned ACK raises,
    and a frame without the signer key / signature is rejected by
    the decoder — an old-style unsigned ACK dies at the first hop.
    """
    import cbor2

    unsigned = Ack("ab" * 16, 6, frozenset({0, 1}))
    with pytest.raises(ValueError):
        encode_ack(unsigned)
    assert not unsigned.verify("ab" * 16)
    old_style = cbor2.dumps(
        {
            1: "RMP-ACK",
            2: bytes.fromhex("ab" * 16),
            3: 6,
            4: bytes([0b00000011]),
            5: 5,
        }
    )
    with pytest.raises(ValueError):
        decode_ack(old_style)


def test_ack_signature_binds_to_destination_and_bitmap():
    """The signature proves the ACK came from the destination, for
    this packet and this bitmap — nothing else verifies."""
    from rmp.identity import Identity

    dest = Identity.generate("B")
    attacker = Identity.generate("M")
    ack = Ack("ab" * 16, 6, frozenset({0, 1})).sign(
        dest.sign, dest.public_key_bytes
    )
    assert ack.verify(dest.node_id)
    # Signed by the wrong node: the key does not hash to the destination.
    forged = Ack("ab" * 16, 6, frozenset(range(6))).sign(
        attacker.sign, attacker.public_key_bytes
    )
    assert not forged.verify(dest.node_id)
    # Same signer, but the bitmap was tampered with after signing.
    tampered = Ack(
        "ab" * 16, 6, frozenset(range(6)),
        signer_pubkey=ack.signer_pubkey, signature=ack.signature,
    )
    assert not tampered.verify(dest.node_id)
    # Same signer and bitmap, but a different packet: no.
    other_packet = Ack(
        "cd" * 16, 6, frozenset({0, 1}),
        signer_pubkey=ack.signer_pubkey, signature=ack.signature,
    )
    assert not other_packet.verify(dest.node_id)


def test_ack_frame_rejects_bad_input():
    """A malformed ACK is rejected, never trusted."""
    from dataclasses import replace

    from rmp.identity import Identity

    signer = Identity.generate("B")
    ack = Ack("ab" * 16, 6, frozenset({0, 1})).sign(
        signer.sign, signer.public_key_bytes
    )
    # A TTL outside 0..5 is rejected at decode time.
    bad_ttl = replace(ack, ttl=99).sign(signer.sign, signer.public_key_bytes)
    with pytest.raises(ValueError):
        decode_ack(encode_ack(bad_ttl))
    # A signature truncated to fewer than 64 bytes is rejected.
    import cbor2

    raw_map = cbor2.loads(encode_ack(ack))
    raw_map[7] = raw_map[7][:32]
    with pytest.raises(ValueError):
        decode_ack(cbor2.dumps(raw_map))
    assert not is_ack(b"not cbor at all\xff\xfe")
    assert not is_ack(b'{"type": "TEXT"}')  # a JSON packet is not an ACK
    # A fragment is not an ACK either.
    from rmp.fragment import encode_fragment, Fragment

    frag = encode_fragment(Fragment("ab" * 16, 0, 2, b"data"))
    assert is_fragment(frag)
    assert not is_ack(frag)


def test_ack_tracker():
    """The sender-side tracker records genuine ACKs and reports what
    is missing — and rejects anything that is not signed by the
    destination."""
    from rmp.identity import Identity

    dest = Identity.generate("B")
    attacker = Identity.generate("M")

    def signed(packet_id, total, received, signer=dest):
        return Ack(packet_id, total, frozenset(received)).sign(
            signer.sign, signer.public_key_bytes
        )

    tracker = AckTracker()
    tracker.expect("aa" * 16, 4, dest.node_id)
    assert tracker.destination("aa" * 16) == dest.node_id
    assert tracker.missing("aa" * 16) == [0, 1, 2, 3]
    assert not tracker.is_complete("aa" * 16)
    assert tracker.record(signed("aa" * 16, 4, {0, 2}))
    assert tracker.missing("aa" * 16) == [1, 3]
    assert tracker.record(signed("aa" * 16, 4, {1, 3}))
    # Union of partials covering every index is NOT delivery: the
    # destination only sends a single complete ACK after the
    # reassembled packet verifies (fragments are unauthenticated).
    assert not tracker.is_complete("aa" * 16)
    assert tracker.missing("aa" * 16) == []
    # An empty-bitmap reset from the destination (poisoned
    # reassembly discarded) clears every confirmation.
    assert tracker.record(signed("aa" * 16, 4, set()))
    assert tracker.missing("aa" * 16) == [0, 1, 2, 3]
    assert not tracker.is_complete("aa" * 16)
    # A reset signed by anyone else is ignored like any forgery.
    assert tracker.record(signed("aa" * 16, 4, {0, 1}))
    assert not tracker.record(signed("aa" * 16, 4, set(), signer=attacker))
    assert tracker.missing("aa" * 16) == [2, 3]
    # Only a single complete ACK completes the tracker.
    assert tracker.record(signed("aa" * 16, 4, {0, 1, 2, 3}))
    assert tracker.is_complete("aa" * 16)
    assert tracker.missing("aa" * 16) == []
    # An ACK for a packet nobody is tracking is ignored.
    assert not tracker.record(signed("bb" * 16, 4, {0}))
    # An ACK with a wrong fragment count is ignored.
    assert not tracker.record(signed("aa" * 16, 9, {0}))
    # An ACK signed by someone other than the destination is ignored.
    assert not tracker.record(signed("aa" * 16, 4, {0}, signer=attacker))
    # An unsigned ACK is ignored.
    assert not tracker.record(Ack("aa" * 16, 4, frozenset({0})))
    # A tracker entry without a destination accepts nothing (fail-closed).
    tracker2 = AckTracker()
    tracker2.expect("cc" * 16, 4)
    assert not tracker2.record(signed("cc" * 16, 4, {0, 1, 2, 3}))
    tracker.forget("aa" * 16)
    assert tracker.missing("aa" * 16) == []


# ---------------------------------------------------------------------------
# End-to-end over simulated LoRa
# ---------------------------------------------------------------------------

def test_entrega_sem_perda_funciona():
    """Without loss, a reliable send arrives in one attempt, and the
    ACKs never pollute the inbox (ACKs are frames, not packets)."""
    assert len(TEXT_500) == 500
    _medium, a, b = _lora_nodes(profile=LORA_LOSSLESS)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 1
    assert result.fragments_sent == 6  # 694 bytes as CBOR / 118 per fragment
    assert result.missing == []
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    assert len(b.inbox) == 1  # no ACK in the inbox


def test_fragmento_perdido_e_reenviado():
    """One lost fragment is resent — and only that one.

    The medium drops fragment 2 on its first transmission. The
    receiver ACKs the other five, the sender resends only fragment 2,
    and the message arrives complete in 2 attempts (7 fragments sent
    in total, not 12).
    """
    medium = DroppingMedium(seed=3, drop_fragment_index=2)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 2
    assert result.fragments_sent == 7  # 6 first + only fragment 2 resent
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500


def test_ack_perdido_nao_quebra_entrega():
    """A lost ACK does not break delivery.

    All ACKs of the first round are dropped (5 partial ACKs, one per
    fragment received, plus the full ACK on completion = 6), so the
    sender hears nothing and resends every fragment. The receiver
    already has the whole message: it answers each duplicate fragment
    with a full ACK, the sender stops, and the message is delivered
    exactly once (the router's deduplication discards the reassembled
    duplicate).

    The budget is 12, not 6: a routed ACK is dropped twice — once as
    the unicast to the sender, and once as the flood fallback that
    follows a failed unicast (see `Node._send_ack`) — so each of the
    6 first-round ACKs consumes two credits.
    """
    medium = DroppingMedium(seed=3, drop_first_acks=12)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 2
    assert result.fragments_sent == 12  # 6 + 6 resent (no ACK arrived)
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500


def test_limite_de_tentativas_respeitado():
    """When nothing gets through, the sender gives up after 3 attempts
    and says so — with the missing fragments listed and the packet
    kept in store-and-forward for a later retry."""
    _medium, a, b = _lora_nodes(profile=LORA_ALWAYS_LOST)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert not result.delivered
    assert result.attempts == DEFAULT_MAX_ATTEMPTS == 3
    assert result.fragments_sent == 18  # 6 fragments x 3 attempts
    assert result.missing == [0, 1, 2, 3, 4, 5]
    assert result.stored  # kept for a later retry_pending()
    assert pkt.packet_id in a.store
    assert b.inbox == []


def test_mensagem_500_caracteres_com_perda_10_porcento():
    """A 500-character text over lossy LoRa (10% frame loss) arrives
    complete with retransmission — measured over 10 seeds, against
    the same seeds sent best-effort (no retransmission) for comparison.
    """
    trials = list(range(10))
    reliable_ok = 0
    best_effort_ok = 0
    for seed in trials:
        # Reliable arm.
        medium, a, b = _lora_nodes(seed=seed, profile=LORA_LOSSY)
        pkt, result = a.send_text_reliable(
            b.node_id, TEXT_500, max_attempts=4, ack_wait_s=0.01
        )
        if result.delivered and any(
            p.packet_id == pkt.packet_id for p in b.inbox
        ):
            reliable_ok += 1
        # Best-effort arm, same seed: one transmission, no ACK, no resend.
        medium, a, b = _lora_nodes(seed=seed, profile=LORA_LOSSY)
        pkt2 = a.send_text(b.node_id, TEXT_500)
        if any(p.packet_id == pkt2.packet_id for p in b.inbox):
            best_effort_ok += 1
    # Measured with this code: reliable 10/10, best-effort 6/10. The
    # assertion leaves margin (8/10) so a future RNG change does not
    # turn the test into a coin flip — the gap is what matters.
    assert reliable_ok >= 8, f"reliable delivered only {reliable_ok}/10"
    assert reliable_ok > best_effort_ok, (
        f"retransmission did not help: reliable {reliable_ok}/10, "
        f"best-effort {best_effort_ok}/10"
    )


def test_texto_longo_multihop_lora_com_perda():
    """A long text crosses LoRa multi-hop with loss: A -> B -> C.

    Fragments hop through B (reassembled and re-fragmented at each
    hop) and the ACKs route back from C through B to A along the
    fragments' return path (breadcrumbs, v0.7). The range is
    100 m and the nodes are 60 m apart, so A cannot reach C directly.
    """
    medium = SimulatedMedium(seed=11)
    lora = LORA_LOSSY
    a = make_node("A", medium=medium, profiles=[lora])
    b = make_node("B", medium=medium, profiles=[lora])
    c = make_node("C", medium=medium, profiles=[lora])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    pkt, result = a.send_text_reliable(
        c.node_id, TEXT_500, max_attempts=4, ack_wait_s=0.01
    )
    assert result.delivered
    received = [p for p in c.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    assert not any(
        rec.from_node == a.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    ), "A must not deliver directly to C (out of range)"


def test_pacote_curto_e_broadcast_sem_retransmissao():
    """Small packets and broadcasts keep the best-effort path: they
    are sent once, unfragmented, and the result says delivery is
    unknown (there is nothing to retransmit)."""
    _medium, a, b = _lora_nodes(profile=LORA_LOSSLESS)
    pkt, result = a.send_text_reliable(b.node_id, "hi", ack_wait_s=0.01)
    assert not result.delivered  # unknown, not failed
    assert result.attempts == 0
    assert result.fragments_sent == 0
    assert "best-effort" in result.note
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == "hi"


def test_ack_forjado_nao_confirma_entrega():
    """A forged ACK cannot fake delivery — not even one signed by an
    attacker, and not even when the real receiver is silent.

    The attacker (a third node on the same medium) injects a "complete"
    ACK for A's packet, signed with the attacker's own key. A drops
    it: the key does not hash to B's node_id. With total loss, the
    send still fails after 3 attempts — the forgery changed nothing,
    and no fake delivery was ever reported.
    """
    from rmp.identity import Identity

    medium, a, b = _lora_nodes(profile=LORA_ALWAYS_LOST)
    attacker = make_node("M", medium=medium, profiles=[LORA_ALWAYS_LOST])
    medium.set_position(attacker.node_id, 25, 0)
    # Attacker forges a "complete" ACK for a packet A has not sent yet.
    forged = Ack("ff" * 16, 6, frozenset(range(6))).sign(
        attacker.identity.sign, attacker.identity.public_key_bytes
    )
    assert not a._ack_tracker.record(forged)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    # Now the forgery targets the real packet: injected straight into
    # A's receive path while B stays silent.
    forged_real = Ack(pkt.packet_id, 6, frozenset(range(6))).sign(
        attacker.identity.sign, attacker.identity.public_key_bytes
    )
    assert a.receive(encode_ack(forged_real)) == "ack"
    assert not a._ack_tracker.is_complete(pkt.packet_id)
    assert not result.delivered
    assert result.attempts == 3


def test_ack_forjado_nao_bloqueia_ack_genuino():
    """A forged ACK does not block the genuine one.

    While A is waiting for ACKs for a packet to B, the attacker
    injects a forged "complete" ACK with the same bitmap the genuine
    ACK will carry. The tracker rejects it (the signer is not B),
    and A relays it like any ACK for another destination — from
    here, a forgery targeting A's packet and a genuine ACK for
    another origin's packet reusing the id are indistinguishable,
    and eating the second would strand that sender. Relay
    deduplication is per signer, so the forgery is remembered only
    under the attacker's key and cannot block the genuine ACK,
    which is still accepted afterwards.
    """
    medium, a, b = _lora_nodes(profile=LORA_LOSSLESS)
    attacker = make_node("M", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(attacker.node_id, 25, 0)
    packet_id = "aa" * 16
    a._ack_tracker.expect(packet_id, 6, b.node_id)
    forged = Ack(packet_id, 6, frozenset(range(6))).sign(
        attacker.identity.sign, attacker.identity.public_key_bytes
    )
    assert a.receive(encode_ack(forged)) == "ack"
    assert not a._ack_tracker.is_complete(packet_id)
    # The forgery is remembered only under the attacker's signer
    # key: the genuine ACK with the same bitmap is a different
    # deduplication entry, not a duplicate.
    assert (packet_id, 6, forged.bitmap(), forged.signer_pubkey) in a._seen_acks
    genuine = Ack(packet_id, 6, frozenset(range(6))).sign(
        b.identity.sign, b.identity.public_key_bytes
    )
    assert a.receive(encode_ack(genuine)) == "ack"
    assert a._ack_tracker.is_complete(packet_id)


def test_ack_forjado_no_relay_nao_bloqueia_ack_genuino():
    """A forged ACK injected mid-path cannot eat the genuine ACK at
    a relay.

    The relay does not know the destination, so it cannot verify the
    ACK against it — but remembering under (packet_id, bitmap) alone
    let a forgery with the genuine bitmap poison the relay's seen
    set: the genuine ACK then read as a duplicate and was dropped
    here, and the sender reported failure for a delivered message.
    The relay now verifies the signature against the signer key in
    the frame and deduplicates per signer: a copy carrying the
    destination's public key with a garbage signature is dropped
    unremembered, an own-key forgery is a different entry from the
    genuine ACK, and a genuine duplicate still deduplicates.
    """
    from rmp.identity import Identity

    relay = make_node("R")
    dest = Identity.generate("B")
    attacker = Identity.generate("M")
    packet_id = "aa" * 16
    genuine = Ack(packet_id, 6, frozenset(range(6))).sign(
        dest.sign, dest.public_key_bytes
    )
    # Copy of the destination's public key, garbage signature.
    copied = Ack(
        packet_id, 6, frozenset(range(6)),
        signer_pubkey=dest.public_key_bytes, signature=b"\x00" * 64,
    )
    assert not copied.verify_signer()
    assert relay.receive(encode_ack(copied)) == "ack"
    assert relay._seen_acks == {}
    # Forgery signed with the attacker's own key, genuine bitmap.
    forged = Ack(packet_id, 6, frozenset(range(6))).sign(
        attacker.sign, attacker.public_key_bytes
    )
    assert forged.verify_signer()
    assert relay.receive(encode_ack(forged)) == "ack"
    # The genuine ACK is not a duplicate of the forgery.
    assert relay.receive(encode_ack(genuine)) == "ack"
    assert (packet_id, 6, genuine.bitmap(), dest.public_key_bytes) in relay._seen_acks
    # A genuine duplicate still deduplicates: no second entry.
    assert relay.receive(encode_ack(genuine)) == "ack"
    assert len(relay._seen_acks) == 2


# ---------------------------------------------------------------------------
# Routed ACKs (v0.7): breadcrumbs carry ACKs back along the fragments'
# return path instead of flooding them
# ---------------------------------------------------------------------------

def _track_ack_methods(medium):
    """Count ACK transmissions by method: (unicast, broadcast).

    The medium's `transmit` is a flood and `transmit_to` a directed
    transmission — counting ACK frames per method shows whether ACKs
    rode the return path or flooded.
    """
    counts = {"unicast": 0, "broadcast": 0}
    orig_transmit = medium.transmit
    orig_transmit_to = medium.transmit_to

    def transmit(sender_id, profile, data, packet_id):
        reached = orig_transmit(sender_id, profile, data, packet_id)
        if is_ack(data):
            counts["broadcast"] += len(reached)
        return reached

    def transmit_to(sender_id, profile, data, packet_id, target_id):
        reached = orig_transmit_to(
            sender_id, profile, data, packet_id, target_id
        )
        if is_ack(data):
            counts["unicast"] += len(reached)
        return reached

    medium.transmit = transmit
    medium.transmit_to = transmit_to
    return counts


def test_ack_routed_back_along_return_path():
    """ACKs ride the fragments' return path instead of flooding.

    A -> B -> C over LoRa (60 m apart, 100 m range, so A cannot
    reach C directly). The fragments flood — no routes converge here,
    so this tests the breadcrumb mechanism on its own, not the route
    table. B records a breadcrumb (the packet came from A) when it
    first hears a fragment; C unicasts each ACK to B, and B unicasts
    it on to A. One ACK per fragment (5 partial + 1 complete), each
    travelling 2 hops: 12 unicast ACK transmissions, 0 broadcast.
    Before routed ACKs, the same 6 ACKs flooded the whole
    neighborhood — 6 broadcasts reaching 2 nodes each, plus the
    relays' re-broadcasts.
    """
    medium = SimulatedMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    counts = _track_ack_methods(medium)
    pkt, result = a.send_text_reliable(
        c.node_id, TEXT_500, ack_wait_s=0.01
    )
    assert result.delivered
    assert result.attempts == 1
    assert result.fragments_sent == 6
    received = [p for p in c.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    # The breadcrumb chain formed: B heard the packet from A.
    assert b._ack_breadcrumbs.get((pkt.packet_id, c.node_id)) == a.node_id
    # 6 ACKs (one per fragment) x 2 hops, all unicast, none flooded.
    assert counts["unicast"] == 12, f"ACK methods: {counts}"
    assert counts["broadcast"] == 0, f"ACK methods: {counts}"


def test_ack_without_breadcrumb_falls_back_to_flood():
    """An ACK for a packet the relay never saw floods, as before.

    B never received a fragment of the packet, so it has no
    breadcrumb for it — when an ACK for that packet arrives, B
    forwards it by broadcast. A missing breadcrumb can only cost
    airtime, never delivery: the ACK still travels, just the old way.
    """
    medium = SimulatedMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    counts = _track_ack_methods(medium)
    # C signs an ACK for a packet B never heard of; inject it at B.
    ack = Ack("dd" * 16, 6, frozenset({0, 1})).sign(
        c.identity.sign, c.identity.public_key_bytes
    )
    assert b.receive(encode_ack(ack)) == "ack"
    assert ("dd" * 16, c.node_id) not in b._ack_breadcrumbs
    assert counts["broadcast"] >= 1  # B flooded it onward
    assert counts["unicast"] == 0


def test_ack_breadcrumb_next_hop_offline_falls_back_to_flood():
    """A dead breadcrumb neighbor falls back to flooding.

    B's breadcrumb for the packet points at A, but A goes offline
    before the ACK arrives: the unicast reaches nobody, so B floods
    the ACK instead — the origin hears it when it comes back, and
    nothing is lost but airtime.
    """
    medium = SimulatedMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    # B relayed a fragment from A once, so it has the breadcrumb —
    # then A goes offline.
    b._remember_breadcrumb("ee" * 16, c.node_id, a.node_id)
    medium.set_online(a.node_id, False)
    counts = _track_ack_methods(medium)
    ack = Ack("ee" * 16, 6, frozenset({0, 1})).sign(
        c.identity.sign, c.identity.public_key_bytes
    )
    assert b.receive(encode_ack(ack)) == "ack"
    assert counts["unicast"] == 0  # the unicast reached nobody
    assert counts["broadcast"] >= 1  # so B flooded the ACK instead


def test_ack_breadcrumb_table_is_bounded():
    """The breadcrumb table evicts its oldest entries when full
    (256): a flood of fragments for distinct packets cannot grow a
    node's memory without limit — the same bound pattern as the
    flood-deduplication tables."""
    from rmp.node import MAX_ACK_BREADCRUMBS

    _medium, a, _b = _lora_nodes(profile=LORA_LOSSLESS)
    for i in range(MAX_ACK_BREADCRUMBS + 10):
        a._remember_breadcrumb(f"{i:032x}", "ee" * 16, "ff" * 16)
    assert len(a._ack_breadcrumbs) == MAX_ACK_BREADCRUMBS
    # The oldest entries are gone; the newest are kept.
    assert (f"{0:032x}", "ee" * 16) not in a._ack_breadcrumbs
    assert (f"{9:032x}", "ee" * 16) not in a._ack_breadcrumbs
    assert (f"{MAX_ACK_BREADCRUMBS + 9:032x}", "ee" * 16) in a._ack_breadcrumbs
    # First receipt wins: re-remembering a packet that is still in
    # the table does not move it to another neighbor.
    a._remember_breadcrumb(f"{200:032x}", "ee" * 16, "aa" * 16)
    assert a._ack_breadcrumbs[(f"{200:032x}", "ee" * 16)] == "ff" * 16
    # The same id addressed elsewhere is a different packet with
    # its own return path, not a duplicate of the first.
    a._remember_breadcrumb(f"{200:032x}", "dd" * 16, "aa" * 16)
    assert a._ack_breadcrumbs[(f"{200:032x}", "dd" * 16)] == "aa" * 16


def test_forged_fragment_cannot_poison_ack_breadcrumb():
    """A breadcrumb is recorded only for a verified packet.

    Fragments are unauthenticated (CRC32 only) and the packet_id
    travels in cleartext, so an attacker who learned the id could
    race one forged fragment naming it to a relay before the
    genuine fragments arrived. The relay recorded its ACK return
    path from that first fragment — first receipt wins — so every
    genuine ACK was unicast to the attacker, who was reachable, so
    the flood fallback never fired and the ACK died there. The
    message was delivered and the sender still reported failure
    after every retransmission drew the same misrouted ACK. Now
    the breadcrumb is recorded only when a reassembled packet
    verifies, from the neighbor that delivered the completing
    fragment; a forged fragment records nothing.
    """
    from rmp.fragment import Fragment, encode_fragment

    medium = SimulatedMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    d = make_node("D", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    # D is in range of the relay B only, so an ACK unicast to D
    # reaches it and never falls back to flooding.
    medium.set_position(d.node_id, 60, 90)
    packet = a._create_packet(
        PacketType.TEXT, c.node_id, {"encrypted": False, "text": TEXT_500}
    )
    forged = encode_fragment(
        Fragment(
            packet.packet_id, 0, 6, b"x" * 10,
            destination=c.node_id, ttl=5,
        )
    )
    assert b.receive(forged, from_node=d.node_id) == "fragment"
    # The forged fragment taught B no return path.
    assert (packet.packet_id, c.node_id) not in b._ack_breadcrumbs
    result = a.send_reliable(packet, ack_wait_s=0.01)
    # The forged fragment still poisons B's first reassembly (the
    # reset/retransmission machinery answers that), so delivery
    # takes a second round — but the ACKs now return via A, the
    # neighbor that delivered the verified packet's fragments.
    assert result.delivered
    assert result.attempts == 2
    received = [p for p in c.inbox if p.packet_id == packet.packet_id]
    assert len(received) == 1
    assert b._ack_breadcrumbs.get((packet.packet_id, c.node_id)) == a.node_id


def test_origin_stops_ack_of_best_effort_packet():
    """The origin stops ACKs for its own best-effort packets too.

    A sends the long text best-effort (no tracker entry — the
    reliable sender is the only one that tracks). The destination
    still ACKs each fragment it holds, and the ACKs route back along
    the breadcrumbs to A. A is their final recipient: it must not
    forward them onward like a relay. Before this fix, A re-flooded
    every ACK it received for its own best-effort packets — the ACK
    had already arrived, and the flood only cost airtime.
    """
    medium = SimulatedMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    counts = _track_ack_methods(medium)
    pkt = a.send_text(c.node_id, TEXT_500)
    received = [p for p in c.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    # A originated the packet, so its ACKs end there.
    assert pkt.packet_id in a._sent_packet_ids
    assert pkt.packet_id not in a._ack_tracker
    # 6 ACKs (one per fragment) x 2 hops, all unicast, none flooded —
    # in particular, A broadcast none of them onward.
    assert counts["unicast"] == 12, f"ACK methods: {counts}"
    assert counts["broadcast"] == 0, f"ACK methods: {counts}"

def test_ack_for_other_destination_is_relayed_not_eaten():
    """An ACK ends only at the origin of the packet it answers.

    A packet_id is only unique per origin, but the sent/tracker
    tables keyed on the id alone: a node that had sent (best-effort)
    or was tracking a packet with id X ate every ACK naming X —
    including the genuine ACK, signed by a different destination,
    for another origin's packet reusing X. That sender then
    reported failure for a delivered message. Now an ACK the
    tracker rejects, or whose signer is not a destination this
    node sent X to, falls through to the relay path.
    """
    for tracked in (False, True):
        medium = SimulatedMedium(seed=11)
        a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
        b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
        c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
        d = make_node("D", medium=medium, profiles=[LORA_LOSSLESS])
        for node, x in ((a, 0), (b, 60), (c, 120), (d, 180)):
            medium.set_position(node.node_id, x, 0)
        packet_id = "ab" * 16
        # A sent packet X to D (best-effort, or still tracking it);
        # C's ACK answers another origin's packet X addressed to C.
        a._note_sent(packet_id, d.node_id)
        if tracked:
            a._ack_tracker.expect(packet_id, 6, d.node_id)
        counts = _track_ack_methods(medium)
        ack = Ack(packet_id, 6, frozenset(range(6))).sign(
            c.identity.sign, c.identity.public_key_bytes
        )
        assert a.receive(encode_ack(ack)) == "ack"
        # Relayed onward (B heard it), not eaten at A, and A's own
        # tracker was not completed by another packet's ACK.
        assert counts["broadcast"] >= 1, f"tracked={tracked}: {counts}"
        if tracked:
            assert not a._ack_tracker.is_complete(packet_id)
        # An ACK signed by D, the destination A actually sent X
        # to, still ends at A.
        counts = _track_ack_methods(medium)
        own = Ack(packet_id, 6, frozenset(range(6))).sign(
            d.identity.sign, d.identity.public_key_bytes
        )
        assert a.receive(encode_ack(own)) == "ack"
        assert counts == {"unicast": 0, "broadcast": 0}
        if tracked:
            assert a._ack_tracker.is_complete(packet_id)


def test_completed_id_does_not_swallow_fragment_for_other_destination():
    """A completed packet id answers only fragments addressed here.

    B completed packet X addressed to B. A fragment of a different
    packet reusing X, addressed to C, then arrived at B to be
    relayed — but the completed table keyed on the id alone, so B
    signed a complete ACK it had no right to sign and swallowed
    every fragment: the packet was never reassembled or relayed.
    Now the fragment enters reassembly like any other relayed
    fragment, and no ACK is signed by B for it.
    """
    from rmp.fragment import Fragment, encode_fragment

    medium = SimulatedMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    packet_id = "ab" * 16
    b._remember_completed(packet_id, 6, (b"hello",) + (b"",) * 5)
    counts = _track_ack_methods(medium)
    fragment = encode_fragment(
        Fragment(packet_id, 0, 6, b"hello", destination=c.node_id, ttl=5)
    )
    assert b.receive(fragment, from_node=a.node_id) == "fragment"
    # Held for reassembly/relay, and B signed no ACK for C's packet.
    assert b._reassembler.pending_count() == 1
    assert counts == {"unicast": 0, "broadcast": 0}
    # A duplicate fragment of the packet B actually completed,
    # addressed to B, still draws the full ACK.
    fragment = encode_fragment(
        Fragment(packet_id, 0, 6, b"hello", destination=b.node_id, ttl=5)
    )
    assert b.receive(fragment, from_node=a.node_id) == "fragment"
    assert counts["unicast"] + counts["broadcast"] >= 1


def test_completed_id_does_not_swallow_other_origins_packet_here():
    """A completed id answers only duplicates of the completed packet.

    A completed packet X addressed to D. C then sent D a different
    packet reusing X (an id is only unique per origin): with the
    same fragment count, D answered every fragment from its
    completed table and C reported delivery of a message D never
    received; with a different count, D answered with the completed
    packet's total, C's tracker ignored those ACKs, and C reported
    failure for a reachable destination. The completed entry now
    holds the chunk hashes, so C's fragments reassemble and deliver
    like any other packet — and a genuine duplicate of A's packet
    still draws the full ACK afterwards.
    """
    from rmp.packet import Packet

    for text2 in (TEXT_500.replace("Emergency", "Bravo    "), "Bravo " * 200):
        medium = SimulatedMedium(seed=11)
        a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
        c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
        d = make_node("D", medium=medium, profiles=[LORA_LOSSLESS])
        for node, x in ((a, 0), (d, 60), (c, 120)):
            medium.set_position(node.node_id, x, 0)
        packet_id = "ab" * 16

        def packet_from(node, text):
            packet = Packet(
                type=PacketType.TEXT,
                origin=node.node_id,
                origin_pubkey=node.identity.public_key_bytes,
                destination=d.node_id,
                payload={"encrypted": False, "text": text},
                packet_id=packet_id,
            )
            return packet.sign(node.identity.sign)

        first = packet_from(a, TEXT_500)
        assert a.send_reliable(first, ack_wait_s=0).delivered
        assert [p.payload["text"] for p in d.inbox] == [TEXT_500]
        # C's different packet reusing the id delivers for real.
        second = packet_from(c, text2)
        assert c.send_reliable(second, ack_wait_s=0).delivered
        assert [p.payload["text"] for p in d.inbox] == [TEXT_500, text2]
        # A genuine duplicate resend of A's packet (its complete ACK
        # was "lost") is still confirmed, and delivered exactly once.
        assert a.send_reliable(first, ack_wait_s=0).delivered
        assert [p.payload["text"] for p in d.inbox] == [TEXT_500, text2]


# ---------------------------------------------------------------------------
# Adversarial: forged fragments (unauthenticated, CRC32 only)
# ---------------------------------------------------------------------------

class ForgingMedium(SimulatedMedium):
    """Injects one forged fragment into the destination just before
    the genuine fragment 0 is transmitted. `mode="slot"`: same
    index/total/TTL/destination, wrong bytes (valid CRC) -- wins the
    reassembly slot. `mode="total"`: claims 128 fragments, trying to
    make the genuine version uncompletable."""

    def __init__(self, *args, dest_node=None, mode="slot", **kwargs):
        super().__init__(*args, **kwargs)
        self.dest_node = dest_node
        self.mode = mode
        self.injected = False

    def _maybe_inject(self, data):
        from rmp.fragment import Fragment, decode_fragment, encode_fragment

        if self.injected or not is_fragment(data):
            return
        frag = decode_fragment(data)
        if frag.index != 0:
            return
        if self.mode == "slot":
            forged = Fragment(frag.packet_id, 0, frag.total,
                              b"X" * len(frag.data),
                              frag.destination, frag.ttl)
        else:
            forged = Fragment(frag.packet_id, 0, 128, b"X" * 10,
                              frag.destination, frag.ttl)
        self.injected = True
        self.dest_node.receive(encode_fragment(forged), from_node="attacker")

    def transmit(self, sender_id, profile, data, packet_id):
        self._maybe_inject(data)
        return super().transmit(sender_id, profile, data, packet_id)

    def transmit_to(self, sender_id, profile, data, packet_id, target_id):
        self._maybe_inject(data)
        return super().transmit_to(sender_id, profile, data, packet_id, target_id)


def _forging_nodes(mode):
    medium = ForgingMedium(seed=3, mode=mode)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.dest_node = b
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


def test_forged_fragment_cannot_fake_delivery():
    """One forged fragment must not produce a false "delivered".

    Before the fix the destination ACKed the poisoned reassembly
    complete before verifying its signature, then dropped it: the
    sender reported success, the inbox stayed empty. Now the
    destination verifies first, answers with a signed empty-bitmap
    reset, and the sender retransmits everything -- delivery is
    real, in 2 attempts."""
    _medium, a, b = _forging_nodes("slot")
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert result.delivered
    assert len(received) == 1  # delivered means delivered
    assert received[0].payload["text"] == TEXT_500
    assert result.attempts == 2
    assert result.fragments_sent == 12  # 6 poisoned + 6 retransmitted


class LostResetMedium(ForgingMedium):
    """`ForgingMedium` plus one lost frame: every empty-bitmap reset
    ACK is dropped on the air when `drop_reset` is set -- the unicast
    and the flood fallback that follows it, so one reset counts
    twice. Everything else, partial and complete ACKs included,
    travels normally."""

    def __init__(self, *args, drop_reset=True, **kwargs):
        super().__init__(*args, **kwargs)
        self.drop_reset = drop_reset
        self.resets_dropped = 0

    def _is_lost_reset(self, data):
        if not self.drop_reset or not is_ack(data):
            return False
        try:
            ack = decode_ack(data)
        except ValueError:
            return False
        if ack.received:
            return False
        self.resets_dropped += 1
        return True

    def transmit(self, sender_id, profile, data, packet_id):
        if self._is_lost_reset(data):
            return set()
        return super().transmit(sender_id, profile, data, packet_id)

    def transmit_to(self, sender_id, profile, data, packet_id, target_id):
        if self._is_lost_reset(data):
            return set()
        return super().transmit_to(
            sender_id, profile, data, packet_id, target_id
        )


def _lost_reset_nodes(drop_reset):
    medium = LostResetMedium(seed=3, mode="slot", drop_reset=drop_reset)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.dest_node = b
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


def test_lost_reset_ack_union_of_partials_retransmits_all():
    """A lost reset ACK is harmless (SPEC 6.6): stale confirmations
    are cleared locally and every fragment is retransmitted.

    The forged fragment 0 poisons B's reassembly, B discards it and
    answers with the empty-bitmap reset -- and that reset is lost on
    the air. A still believes fragments 0-4 are held, resends only
    fragment 5, and B, now holding just that one, partial-ACKs {5}:
    the union of the partials covers every index, with no complete
    ACK and nothing delivered. The sender used to stop there ("if
    not missing: break") with budget unused, then claim it had used
    every attempt with 0 fragments unconfirmed. Now an empty missing
    list without a complete ACK means the confirmations are stale:
    they are cleared, as the lost reset would have, all fragments go
    out again within the same budget, and delivery still counts only
    on the single complete ACK that follows.
    """
    medium, a, b = _lost_reset_nodes(drop_reset=True)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert medium.resets_dropped == 2  # the reset: unicast + flood
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert result.delivered
    assert len(received) == 1  # actually in the inbox, not just claimed
    assert received[0].payload["text"] == TEXT_500
    assert result.attempts == 3
    # 6 poisoned + fragment 5 alone + all 6 again after the local clear.
    assert result.fragments_sent == 13

    # Control: the same poisoning with the reset delivered needs no
    # local clear -- the reset itself triggers the full resend.
    medium, a, b = _lost_reset_nodes(drop_reset=False)
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert medium.resets_dropped == 0
    assert result.delivered
    assert len([p for p in b.inbox if p.packet_id == pkt.packet_id]) == 1
    assert result.attempts == 2
    assert result.fragments_sent == 12

    # Budget spent exactly when the union closes: giving up is honest
    # about the attempts used and never reads as success.
    _medium, a, b = _lost_reset_nodes(drop_reset=True)
    _pkt, result = a.send_text_reliable(
        b.node_id, TEXT_500, max_attempts=2, ack_wait_s=0.01
    )
    assert not result.delivered
    assert result.attempts == 2
    assert result.missing == []
    assert result.note == (
        "gave up after 2 attempts; every fragment was confirmed held "
        "but no complete ACK arrived"
    )
    assert result.stored  # kept for a later retry, not silently lost
    assert b.inbox == []


def test_forged_total_cannot_block_genuine_version():
    """A forged first fragment claiming total=128 lands in its own
    partial (keyed by total) and cannot make the genuine 6-fragment
    version uncompletable."""
    _medium, a, b = _forging_nodes("total")
    pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert result.delivered
    assert len(received) == 1
    assert received[0].payload["text"] == TEXT_500
    assert result.attempts == 1


def test_ack_coerced_field_types_rejected():
    """Total/TTL are CBOR integers, never coerced (SPEC 2.2).

    They once went through int(), so a signed ACK carrying total
    "2" or 2.9 (or ttl "5", 5.9, true) decoded here to the signed
    values and verified, while the Android decoder requires a CBOR
    integer and dropped the same bytes.
    """
    import cbor2

    from rmp.identity import Identity

    signer = Identity.generate("B")
    ack = Ack("ab" * 16, 2, frozenset({0, 1}), ttl=5).sign(
        signer.sign, signer.public_key_bytes
    )
    raw_map = cbor2.loads(encode_ack(ack))
    assert decode_ack(encode_ack(ack)).verify(signer.node_id)
    for key, bad in [(3, "2"), (3, 2.9), (5, "5"), (5, 5.9), (5, True)]:
        forged = dict(raw_map)
        forged[key] = bad
        with pytest.raises(ValueError):
            decode_ack(cbor2.dumps(forged))


def test_last_ack_sent_capped_and_cleared_on_completion():
    """The partial-ACK bitmap table was unbounded: an entry was
    dropped only on a reset ACK, so every fragmented packet
    addressed here — completed or never completed (its reassembly
    expires after 60 s, the bitmap entry did not) — left one entry
    behind for the whole run. Now completion drops the entry and
    incomplete packets are capped oldest-first."""
    from rmp.fragment import Fragment, encode_fragment
    from rmp.node import MAX_LAST_ACK_SENT

    assert MAX_LAST_ACK_SENT == 256
    _medium, a, b = _lora_nodes()
    # A completed fragmented packet leaves no entry behind.
    _pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert b._last_ack_sent == {}
    # Incomplete packets are capped: oldest evicted, newest kept.
    capped = make_node("C", max_last_ack_sent=3)
    for i in range(5):
        capped.receive(
            encode_fragment(
                Fragment(
                    f"{i:032x}", 0, 2, b"data",
                    destination=capped.node_id,
                )
            )
        )
    assert list(capped._last_ack_sent) == [(f"{i:032x}", 2) for i in (2, 3, 4)]
    with pytest.raises(ValueError):
        make_node("D", max_last_ack_sent=0)


def test_dedup_remember_caps_are_constructor_options():
    """The six dedup/remember tables were hardcoded in every node;
    they are now validated constructor options with the same
    defaults, readable on the node (mirrors the camelCase options
    in the JavaScript/Kotlin nodes and the Rust NodeOptions)."""
    defaults = make_node("defaults")
    assert defaults.max_completed_fragments == 256
    assert defaults.max_seen_rotations == 256
    assert defaults.max_seen_revocations == 256
    assert defaults.max_ack_breadcrumbs == 256
    assert defaults.max_sent_packets == 1_000
    assert defaults.max_seen_acks == 1_000
    for name in (
        "max_completed_fragments",
        "max_seen_rotations",
        "max_seen_revocations",
        "max_ack_breadcrumbs",
        "max_sent_packets",
        "max_seen_acks",
    ):
        for bad in (0, -1):
            with pytest.raises(ValueError, match=f"{name} must be >= 1"):
                make_node("bad", **{name: bad})
    capped = make_node(
        "capped",
        max_completed_fragments=11,
        max_seen_rotations=12,
        max_seen_revocations=13,
        max_ack_breadcrumbs=14,
        max_sent_packets=2,
        max_seen_acks=16,
    )
    assert capped.max_completed_fragments == 11
    assert capped.max_seen_rotations == 12
    assert capped.max_seen_revocations == 13
    assert capped.max_ack_breadcrumbs == 14
    assert capped.max_sent_packets == 2
    assert capped.max_seen_acks == 16
    # The sent-packets cap is enforced oldest-first via send_text.
    sent = [capped.send_text("ee" * 32, f"msg {i}") for i in range(3)]
    assert list(capped._sent_packet_ids) == [p.packet_id for p in sent[1:]]


def test_rate_limited_completion_is_not_acked_as_delivered():
    """A verified packet the router drops must not draw a complete ACK.

    The destination reassembled and verified the packet, then the
    per-origin rate limiter (SPEC 4.5) dropped it — but the complete
    ACK was sent before routing, so the sender reported delivery for
    a message that never reached the inbox, and the remembered
    completion answered every retransmission the same way. Now the
    packet is routed first: only a delivered (or duplicate) packet
    is confirmed; a dropped one draws the empty-bitmap reset, so the
    sender retransmits, gives up honestly, and stores the packet.
    """
    from rmp.limits import RateLimiter

    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node(
        "B",
        medium=medium,
        profiles=[LORA_LOSSLESS],
        rate_limiter=RateLimiter(max_packets=1, window_s=60, block_s=60),
    )
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    _pkt, result = a.send_text_reliable(b.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert len(b.inbox) == 1
    # Second reliable message crosses B's budget for A's origin.
    pkt2, result2 = a.send_text_reliable(
        b.node_id, TEXT_500 + " again", ack_wait_s=0.01
    )
    assert not result2.delivered
    assert result2.attempts == DEFAULT_MAX_ATTEMPTS
    assert result2.stored  # kept for a later retry, not silently lost
    assert pkt2.packet_id in a.store
    assert len(b.inbox) == 1  # never delivered, and never claimed to be
    assert all(key[0] != pkt2.packet_id for key in b._completed_fragments)


def test_spent_ttl_ack_copy_does_not_block_the_healthy_forward():
    """A genuine ACK whose TTL is spent (<= 1) is not forwarded and
    NOT remembered as seen. The TTL is unsigned -- forwarders
    decrease it in transit -- so anyone who hears a genuine ACK can
    re-emit the exact signed fields at TTL 1, and a long honest
    path delivers such a copy too. Remembering it used to poison
    the relay's seen set with a frame it never emitted: the later
    healthy-TTL exact copy read as a duplicate and was never
    forwarded, so the sender never learned of a delivery that had
    happened -- and, sharper, a spent copy of the empty-bitmap
    reset (a poisoned reassembly discarded at the destination)
    suppressed the healthy reset, so the sender kept its stale
    confirmations and never retransmitted everything. That second
    case is where delivery itself is at stake, and both are pinned
    here. An ACK actually forwarded is still seen, so the flood
    stays exactly once; the relay's budget covers exactly the two
    healthy forwards, so any budget charge for a spent copy would
    suppress one of them. Oracles are the relay's actual emissions
    and the sender's observable tracker state (the missing list is
    what its next retransmission round resends). Simulation only.
    """
    from dataclasses import replace

    from rmp.identity import Identity

    class CountingMedium(SimulatedMedium):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.emissions = []

        def transmit(self, sender_id, profile, data, packet_id):
            self.emissions.append((sender_id, data))
            return super().transmit(sender_id, profile, data, packet_id)

        def transmit_to(self, sender_id, profile, data, packet_id, target_id):
            self.emissions.append((sender_id, data))
            return super().transmit_to(
                sender_id, profile, data, packet_id, target_id
            )

    medium = CountingMedium(seed=11)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    # The relay originated and tracks neither packet, so the ACKs
    # below take the relay path, never the final-recipient one.
    relay = make_node(
        "R", medium=medium, profiles=[LORA_LOSSLESS],
        control_frame_budget=2,
    )
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(relay.node_id, 60, 0)
    # The destination signed the ACKs elsewhere; the copies are
    # injected at the relay, as an eavesdropper's re-emission and a
    # later honest arrival would reach it.
    dest = Identity.generate("C")

    def acks_by_relay():
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == relay.node_id and is_ack(raw)
        )

    # Complete ACK: the deflated exact copy arrives first.
    packet_id = "aa" * 16
    a._ack_tracker.expect(packet_id, 6, dest.node_id)
    genuine = Ack(packet_id, 6, frozenset(range(6))).sign(
        dest.sign, dest.public_key_bytes
    )
    for spent_ttl in (1, 0):
        spent = replace(genuine, ttl=spent_ttl)
        assert spent.verify_signer()  # the exact signed fields
        assert relay.receive(encode_ack(spent)) == "ack"
        assert acks_by_relay() == 0
        assert not a._ack_tracker.is_complete(packet_id)
    # The healthy-TTL exact copy still forwards, exactly once, and
    # the sender confirms delivery.
    assert relay.receive(encode_ack(genuine)) == "ack"
    assert acks_by_relay() == 1
    assert a._ack_tracker.is_complete(packet_id)
    assert a._ack_tracker.missing(packet_id) == []
    assert relay.receive(encode_ack(genuine)) == "ack"
    assert acks_by_relay() == 1  # forwarded is seen: no second flood

    # Reset ACK (empty bitmap): the sender holds stale confirmations
    # for fragments the destination has since discarded.
    reset_id = "bb" * 16
    a._ack_tracker.expect(reset_id, 6, dest.node_id)
    partial = Ack(reset_id, 6, frozenset({0, 1, 2, 3, 4})).sign(
        dest.sign, dest.public_key_bytes
    )
    assert a.receive(encode_ack(partial)) == "ack"
    assert a._ack_tracker.missing(reset_id) == [5]
    reset = Ack(reset_id, 6, frozenset()).sign(
        dest.sign, dest.public_key_bytes
    )
    assert relay.receive(encode_ack(replace(reset, ttl=1))) == "ack"
    assert acks_by_relay() == 1
    assert a._ack_tracker.missing(reset_id) == [5]
    # The healthy reset still forwards: every confirmation clears,
    # so the sender's next round retransmits everything.
    assert relay.receive(encode_ack(reset)) == "ack"
    assert acks_by_relay() == 2
    assert not a._ack_tracker.is_complete(reset_id)
    assert a._ack_tracker.missing(reset_id) == [0, 1, 2, 3, 4, 5]
    assert relay.receive(encode_ack(reset)) == "ack"
    assert acks_by_relay() == 2


# ---------------------------------------------------------------------------
# Relay fragment repair (SPEC 6.6): a fragment lost DOWNSTREAM of a relay.
#
# The relay's partial is deleted at completion and the sender resends only
# the fragments the signed partial ACK says are missing, so before the
# repair cache the relay could never reassemble again and the message was
# unrecoverable however many rounds the sender spent. The cache keeps the
# verified packet, bounded; the signed ACK is the evidence of what the
# destination lacks; the sender's resend is the timing.
# ---------------------------------------------------------------------------


class _RelayLossMedium(SimulatedMedium):
    """Drops chosen (sender, fragment index) transmissions a set number
    of times, and logs every fragment transmission (sender, index, ttl,
    raw bytes) so tests can count emissions and replay genuine frames."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.drops = {}  # (sender_id, index) -> drops remaining
        self.fragment_log = []

    def _should_drop(self, sender_id, data):
        from rmp.fragment import decode_fragment

        if not is_fragment(data):
            return False
        fragment = decode_fragment(data)
        self.fragment_log.append(
            (sender_id, fragment.index, fragment.ttl, data)
        )
        key = (sender_id, fragment.index)
        if self.drops.get(key, 0) > 0:
            self.drops[key] -= 1
            return True
        return False

    def _lost(self, profile):
        return TransportProfile(
            name=profile.name, range_meters=profile.range_meters,
            latency_min_s=0.0, latency_max_s=0.0,
            loss_rate=1.0, max_payload_bytes=profile.max_payload_bytes,
        )

    def transmit(self, sender_id, profile, data, packet_id):
        if self._should_drop(sender_id, data):
            return super().transmit(
                sender_id, self._lost(profile), data, packet_id
            )
        return super().transmit(sender_id, profile, data, packet_id)

    def transmit_to(self, sender_id, profile, data, packet_id, target_id):
        if self._should_drop(sender_id, data):
            return super().transmit_to(
                sender_id, self._lost(profile), data, packet_id, target_id
            )
        return super().transmit_to(
            sender_id, profile, data, packet_id, target_id
        )

    def fragment_tx(self, sender_id, index):
        return sum(
            1 for s, i, _ttl, _raw in self.fragment_log
            if s == sender_id and i == index
        )

    def raw_fragment(self, sender_id, index):
        return next(
            raw for s, i, _ttl, raw in self.fragment_log
            if s == sender_id and i == index
        )


def _relay_line(relays=1, relay_kwargs=None):
    """Sender - relay(s) - destination on simulated LoRa, 80 m apart
    (range 100 m): only neighbors hear each other. Simulation only."""
    medium = _RelayLossMedium(seed=3)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    nodes = [a]
    for i in range(relays):
        nodes.append(make_node(
            f"R{i}", medium=medium, profiles=[LORA_LOSSLESS],
            **(relay_kwargs or {}),
        ))
    d = make_node("D", medium=medium, profiles=[LORA_LOSSLESS])
    nodes.append(d)
    for i, node in enumerate(nodes):
        medium.set_position(node.node_id, 80 * i, 0)
    return medium, nodes


def test_relay_repairs_fragment_lost_downstream():
    """One fragment lost only on the relay-to-destination link: the
    signed partial ACK tells the relay what the destination lacks, the
    sender's resend of just that fragment draws the cached downstream
    twin, and the message delivers on round two. Before the repair
    cache this was unrecoverable (3 attempts, destination empty)."""
    medium, (a, r, d) = _relay_line()
    medium.drops[(r.node_id, 2)] = 1
    _pkt, result = a.send_text_reliable(d.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 2
    assert len(d.inbox) == 1
    # Exactly one repair: the relay sent fragment 2 twice in all
    # (the lost original and the repair), every other fragment once.
    assert medium.fragment_tx(r.node_id, 2) == 2
    for index in (0, 1, 3, 4, 5):
        assert medium.fragment_tx(r.node_id, index) == 1


def test_relay_repair_chains_across_two_relays():
    """Loss on the last link of A-R1-R2-D: both relays heard the signed
    partial ACK on its way back, so the sender's one resend is repaired
    hop by hop and the message delivers."""
    medium, (a, r1, r2, d) = _relay_line(relays=2)
    medium.drops[(r2.node_id, 2)] = 1
    _pkt, result = a.send_text_reliable(d.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    assert result.attempts == 2
    assert len(d.inbox) == 1
    assert medium.fragment_tx(r2.node_id, 2) == 2


def test_relay_repair_needs_signed_evidence():
    """Lossless delivery, then a replayed genuine upstream fragment:
    the complete ACK cleared the evidence, so the duplicate draws no
    downstream re-emission. Duplicate copies are normal in a flood;
    re-emitting on each would multiply traffic for nothing."""
    medium, (a, r, d) = _relay_line()
    _pkt, result = a.send_text_reliable(d.node_id, TEXT_500, ack_wait_s=0.01)
    assert result.delivered
    before = list(medium.fragment_log)
    r.receive(medium.raw_fragment(a.node_id, 2), from_node=a.node_id)
    assert medium.fragment_log == before


def test_relay_repair_forged_chunk_draws_nothing():
    """After a downstream loss, a same-header fragment with different
    chunk bytes (valid CRC) draws no repair and does not evict the
    cache: the genuine resend right after it still repairs and
    delivers. Repair bytes come from the verified cache, never the air."""
    from dataclasses import replace as dc_replace

    from rmp.fragment import decode_fragment, encode_fragment

    medium, (a, r, d) = _relay_line()
    medium.drops[(r.node_id, 2)] = 1
    _pkt, result = a.send_text_reliable(
        d.node_id, TEXT_500, max_attempts=1, ack_wait_s=0.01
    )
    assert not result.delivered and len(d.inbox) == 0
    genuine = decode_fragment(medium.raw_fragment(a.node_id, 2))
    forged = encode_fragment(
        dc_replace(genuine, data=b"x" * len(genuine.data))
    )
    before = list(medium.fragment_log)
    r.receive(forged, from_node=a.node_id)
    assert medium.fragment_log == before  # nothing emitted
    assert len(d.inbox) == 0
    r.receive(medium.raw_fragment(a.node_id, 2), from_node=a.node_id)
    assert len(d.inbox) == 1  # the genuine resend repaired it


def test_relay_repair_cap_per_fragment():
    """The downstream twin keeps being lost and the sender keeps
    resending: the relay repairs at most 4 times per fragment, so a
    replayed fragment cannot turn the relay into an amplifier."""
    medium, (a, r, d) = _relay_line()
    medium.drops[(r.node_id, 2)] = 99
    _pkt, result = a.send_text_reliable(
        d.node_id, TEXT_500, max_attempts=8, ack_wait_s=0.001
    )
    assert not result.delivered and len(d.inbox) == 0
    # The lost original plus exactly 4 repairs, however often the
    # sender resent (7 resend rounds).
    assert medium.fragment_tx(r.node_id, 2) == 5


def test_relay_repair_cache_expires():
    """Past the cache lifetime (120 s) a late resend draws nothing:
    the entry is gone and the fragment is ordinary traffic again.
    An honest bound, pinned."""
    from rmp.presence import NeighborTable
    from tests.test_limits import FakeClock

    clock = FakeClock()
    medium, (a, r, d) = _relay_line(
        relay_kwargs={"presence": NeighborTable(clock=clock)}
    )
    medium.drops[(r.node_id, 2)] = 1
    _pkt, result = a.send_text_reliable(
        d.node_id, TEXT_500, max_attempts=1, ack_wait_s=0.01
    )
    assert not result.delivered
    clock.advance(121.0)
    before = list(medium.fragment_log)
    r.receive(medium.raw_fragment(a.node_id, 2), from_node=a.node_id)
    assert medium.fragment_log == before
    assert len(d.inbox) == 0
