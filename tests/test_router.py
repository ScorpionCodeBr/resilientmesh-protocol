"""Router tests: dedup, TTL, signature and multi-hop (rmp/router.py)."""

import pytest

from rmp import crypto
from rmp.identity import Identity
from rmp.packet import (
    BROADCAST_DESTINATION,
    Packet,
    PacketType,
    ttl_chain_step,
    ttl_proof_valid,
)
from tests.conftest import make_chain, make_node


def _packet_from(ident, dest, text="hi", pkt_type=PacketType.TEXT, ttl=5):
    pkt = Packet(
        type=pkt_type,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": text},
        ttl=ttl,
    )
    pkt.sign(ident.sign)
    return pkt


def test_dedup_mesmo_pacote_duas_vezes():
    """The same packet received twice is only processed once."""
    _m, a, b, _c = make_chain()
    pkt = _packet_from(a.identity, b.node_id)
    assert b.receive(pkt.to_bytes()) == "delivered"
    assert b.receive(pkt.to_bytes()) == "duplicate"
    assert len([p for p in b.inbox if p.packet_id == pkt.packet_id]) == 1


def test_ttl_zero_nao_retransmite():
    """A packet with TTL 0 that is not for me is dropped, not relayed."""
    _m, a, b, c = make_chain()
    pkt = _packet_from(a.identity, c.node_id, ttl=0)
    assert b.receive(pkt.to_bytes()) == "dropped"
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_ttl_zero_nao_envenena_copia_viva():
    """A dead (TTL 0) copy must not poison a later live copy.

    In a flooding mesh a node can hear a packet first via a long detour
    (TTL already spent) and only later via the short path. The dead copy
    is dropped without being remembered, so the live copy is still
    processed. Found by the scale simulation (docs/ROUTING_AT_SCALE.md):
    before this fix, pairs 1 hop apart were randomly lost.
    """
    _m, a, b, _c = make_chain()
    # One packet, two versions: the live TTL-5 original and the dead
    # TTL-0 copy five relays later (same id, signature and commitment;
    # the proof advanced one step per hop).
    live = _packet_from(a.identity, b.node_id, ttl=5)
    dead = live
    for _ in range(5):
        dead = dead.forwarded()
    assert dead.ttl == 0
    assert b.receive(dead.to_bytes()) == "dropped"
    assert b.router.seen_count() == 0  # the dead copy was not remembered
    assert live.signature == dead.signature  # TTL is outside the signature
    assert b.receive(live.to_bytes()) == "delivered"
    assert any(p.packet_id == dead.packet_id for p in b.inbox)
    assert b.router.seen_count() == 1


def test_melhor_ttl_retransmite_de_novo():
    """A better-TTL copy is relayed again; the app still gets it once.

    B first hears a packet via a long detour (TTL 1 left) and relays a
    dead copy; C drops it and D never sees it. When the same packet
    arrives at B with TTL 5 left, B relays it again and D receives it.
    Without this, a branch of the flood dies early and nodes behind it
    lose the packet (found by the scale simulation).
    """
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    c = make_node("C", medium=medium)
    d = make_node("D", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    medium.set_position(d.node_id, 180, 0)

    # One packet, two versions: the live TTL-5 original and the stale
    # TTL-1 copy four relays later.
    live = _packet_from(a.identity, d.node_id, ttl=5)
    stale = live
    for _ in range(4):
        stale = stale.forwarded()
    assert stale.ttl == 1
    # B relays a dead copy (TTL 0) and stores the packet: D was not
    # reached by anyone, so the router keeps it for later.
    assert b.receive(stale.to_bytes()) == "stored"
    assert not any(p.packet_id == stale.packet_id for p in d.inbox)
    # B relays the live copy (TTL 4) and stores it again (D is still
    # not in B's range); C relays onward and D receives it — once.
    assert b.receive(live.to_bytes()) == "stored"
    assert len([p for p in d.inbox if p.packet_id == stale.packet_id]) == 1
    assert b.router.seen_count() == 1  # one packet, processed twice


def test_ttl_maior_que_maximo_rejeitado():
    """A TTL inflated above the maximum is a sign of a forged packet: dropped."""
    _m, a, b, _c = make_chain()
    pkt = _packet_from(a.identity, b.node_id, ttl=99)
    assert b.receive(pkt.to_bytes()) == "invalid"


def test_assinatura_invalida_rejeitada():
    """A packet with an invalid signature is neither delivered nor relayed."""
    _m, a, b, c = make_chain()
    pkt = _packet_from(a.identity, c.node_id)
    pkt.payload["text"] = "forged on the way"
    assert b.receive(pkt.to_bytes()) == "invalid"
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_pacote_invalido_nao_envenena_copia_valida():
    """A forged copy must not poison the genuine packet.

    The router only remembers packets it actually processes, so a
    corrupted copy arriving first (same packet_id, broken signature)
    does not make the genuine copy look like a duplicate.
    """
    _m, a, b, _c = make_chain()
    genuine = _packet_from(a.identity, b.node_id)
    forged = _packet_from(a.identity, b.node_id)
    forged.packet_id = genuine.packet_id
    forged.ttl_proof = genuine.ttl_proof
    forged.timestamp = genuine.timestamp
    forged.sign(a.identity.sign)
    forged.payload["text"] = "tampered after signing"
    assert b.receive(forged.to_bytes()) == "invalid"
    assert b.router.seen_count() == 0  # the forged copy was not remembered
    assert b.receive(genuine.to_bytes()) == "delivered"
    assert any(p.packet_id == genuine.packet_id for p in b.inbox)


def test_origem_falsa_rejeitada():
    """A packet whose origin doesn't match the public key is a forgery."""
    _m, a, b, _c = make_chain()
    outra = Identity.generate("forger")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=a.identity.node_id,  # claims to be A...
        origin_pubkey=outra.public_key_bytes,  # ...but with someone else's key
        destination=b.node_id,
        payload={"text": "I'm A, trust me"},
    )
    pkt.sign(outra.sign)
    assert b.receive(pkt.to_bytes()) == "invalid"


def test_multi_hop_a_chega_a_c_via_b():
    """A cannot reach C; the message reaches C because B relays it."""
    medium, a, b, c = make_chain()
    pkt = a.send_text(c.node_id, "hi C")
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    # B relayed to C (there is a B -> C delivery record)...
    assert any(
        rec.from_node == b.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    )
    # ...and A never delivered directly to C.
    assert not any(
        rec.from_node == a.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    )


def test_broadcast_sos_chega_a_todos():
    """An SOS broadcast is delivered to every node in the mesh."""
    _m, a, b, c = make_chain()
    pkt = a.send_sos("help")
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_pacote_para_mim_nao_retransmitido():
    """A packet that reached its destination doesn't travel on (no pointless flooding)."""
    medium, a, b, c = make_chain()
    pkt = a.send_text(b.node_id, "only for B")
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_loop_nao_inunda_para_sempre():
    """In a mesh with a cycle (A-B-C-A), the packet dies by dedup/TTL:
    each node processes each packet at most once."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    c = make_node("C", medium=medium)
    # Triangle: all within range of each other (30 m, range 100 m).
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 30, 0)
    medium.set_position(c.node_id, 15, 26)
    pkt = a.send_text(c.node_id, "hi")
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    # Each node saw the packet at most once (dedup worked).
    assert a.router.seen_count() == 1
    assert b.router.seen_count() == 1
    assert c.router.seen_count() == 1


def test_ttl_limita_saltos():
    """With TTL 1, the packet makes only one hop: B processes it (and relays with
    TTL 0), but C never receives it — the packet dies from exhausted TTL."""
    medium, a, b, c = make_chain()
    pkt = Packet(
        type=PacketType.TEXT,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=c.node_id,
        payload={"text": "short"},
        ttl=1,
    )
    pkt.sign(a.identity.sign)
    a.router.mark_seen(pkt.packet_id)
    a._transmit(pkt)
    assert b.router.seen_count() == 1  # B saw it and tried to relay
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_packet_id_reused_by_another_origin_is_not_a_duplicate():
    """A packet_id is only unique per origin: deduplication keyed on
    the id alone let any node that learned a packet's id (it travels
    in cleartext) race a validly signed packet of its own reusing
    that id ahead of the genuine one — the genuine packet then read
    as a duplicate and was neither delivered nor relayed. The key
    is (packet_id, origin), so both packets are processed, while a
    true copy of either still deduplicates."""
    _m, a, b, _c = make_chain()
    attacker = Identity.generate("attacker")
    genuine = _packet_from(a.identity, BROADCAST_DESTINATION, text="real SOS",
                           pkt_type=PacketType.SOS)
    reused = _packet_from(attacker, BROADCAST_DESTINATION, text="fake",
                          pkt_type=PacketType.SOS)
    reused.packet_id = genuine.packet_id
    # The id and proof travel in cleartext, so the attacker copies
    # both; the chain authenticates the TTL, not the origin.
    reused.ttl_proof = genuine.ttl_proof
    reused.sign(attacker.sign)
    assert b.receive(reused.to_bytes()) == "relayed"
    assert b.receive(genuine.to_bytes()) == "relayed"
    assert [p.payload["text"] for p in b.inbox] == ["fake", "real SOS"]
    assert b.router.seen_count() == 2
    # A true copy of the genuine packet still deduplicates.
    assert b.receive(genuine.to_bytes()) == "duplicate"
    assert len(b.inbox) == 2


def test_inflated_ttl_copy_is_invalid_and_genuine_relays():
    """A captured copy cannot inflate its TTL (hash-chain proof).

    The genuine packet is captured at TTL 2 and replayed claiming
    TTL 5 with the TTL-2 proof — the only proof the capturer has,
    since the earlier chain values were never disclosed. The inflated
    copy is "invalid" before dedup/delivery/relay/store/neighbor
    learning/rate budget, and is not remembered: the genuine TTL-2
    copy arriving afterwards still relays, spending one hop to TTL 1
    with the proof advanced by one step."""
    _m, a, b, c = make_chain()
    origin = _packet_from(a.identity, c.node_id, ttl=5)
    captured = origin.forwarded().forwarded().forwarded()
    assert captured.ttl == 2
    inflated = Packet(
        type=captured.type,
        origin=captured.origin,
        origin_pubkey=captured.origin_pubkey,
        destination=captured.destination,
        payload=captured.payload,
        ttl=5,
        packet_id=captured.packet_id,
        timestamp=captured.timestamp,
        signature=captured.signature,
        ttl_proof=captured.ttl_proof,
    )
    stranger = "f" * 64
    assert b.receive(inflated.to_bytes(), from_node=stranger) == "invalid"
    assert b.router.seen_count() == 0  # not remembered: no dedup poison
    assert c.inbox == []  # not relayed
    assert len(b.store) == 0  # not stored
    assert stranger not in b.neighbors  # sender not learned
    assert b.router.rate_limiter.packets_in_window(a.identity.node_id) == 0
    # The genuine copy still relays: B spends one hop (TTL 2 -> 1)
    # and advances the proof by exactly one chain step.
    assert b.receive(captured.to_bytes(), from_node=a.node_id) == "relayed"
    received = [p for p in c.inbox if p.packet_id == captured.packet_id]
    assert len(received) == 1
    assert received[0].ttl == 1
    assert received[0].ttl_proof == ttl_chain_step(captured.ttl_proof)
    assert ttl_proof_valid(
        received[0].packet_id, received[0].ttl, received[0].ttl_proof
    )
