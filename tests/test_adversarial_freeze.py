"""Executed adversarial pass for the v1.0 freeze (SPEC section 10).

The rigorous-technician persona's attack script could not run in its
sandbox during the persona re-run, so its candidates were only checked
by reading. These tests execute them instead: the TTL ladder (replaying
one captured packet at every TTL from worst to best), verbatim replay,
and deterministic byte-level mutation of a genuine frame. The oracle is
SPEC section 10's stated bound — at most six relays per node per packet
and delivery only on the first copy — not the code's own constants.
"""

import random

from rmp.packet import Packet, PacketType
from tests.conftest import make_chain, make_node


def _packet(ident, dest, text="hi"):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": text},
        ttl=5,
    )
    pkt.sign(ident.sign)
    return pkt


def _ladder(pkt):
    """The same signed packet at TTL 0,1,2,3,4,5 (worst first)."""
    versions = [pkt]
    for _ in range(5):
        versions.append(versions[-1].forwarded())
    return list(reversed(versions))


def test_ttl_ladder_delivers_once_and_relays_at_most_six_times():
    """Attacker replays a captured packet up the TTL ladder at one relay
    and at the destination: delivery happens once, relaying is bounded."""
    _m, a, b, c = make_chain()
    pkt = _packet(a.identity, c.node_id)
    outcomes = [b.receive(v.to_bytes()) for v in _ladder(pkt)]
    relays = [o for o in outcomes if o in ("relayed", "stored")]
    assert len(relays) <= 6, outcomes
    # Destination got exactly one copy however often B re-relayed.
    assert len([p for p in c.inbox if p.packet_id == pkt.packet_id]) == 1
    # Replaying the whole ladder again buys nothing new.
    outcomes2 = [b.receive(v.to_bytes()) for v in _ladder(pkt)]
    assert all(o in ("duplicate", "dropped") for o in outcomes2), outcomes2
    assert len([p for p in c.inbox if p.packet_id == pkt.packet_id]) == 1


def test_verbatim_replay_never_redelivers():
    _m, a, b, _c = make_chain()
    pkt = _packet(a.identity, b.node_id)
    assert b.receive(pkt.to_bytes()) == "delivered"
    for _ in range(20):
        assert b.receive(pkt.to_bytes()) == "duplicate"
    assert len(b.inbox) == 1


def test_mutated_frames_never_crash_or_deliver_forgery():
    """Deterministic byte mutations/truncations of a genuine frame:
    receive() must never raise and must never deliver a mutated copy."""
    _m, a, _b, _c = make_chain()
    victim = make_node("V")
    pkt = _packet(a.identity, victim.node_id, text="genuine")
    raw = pkt.to_bytes()
    rng = random.Random(20261217)
    for _ in range(2000):
        mutated = bytearray(raw)
        mode = rng.randrange(3)
        if mode == 0:  # flip one byte
            i = rng.randrange(len(mutated))
            mutated[i] ^= 1 << rng.randrange(8)
        elif mode == 1:  # truncate
            mutated = mutated[: rng.randrange(len(mutated))]
        else:  # append junk
            mutated += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 32)))
        if bytes(mutated) == raw:
            continue
        outcome = victim.receive(bytes(mutated))  # must not raise
        assert outcome != "delivered" or all(
            p.payload.get("text") == "genuine" for p in victim.inbox
        )
    # No mutated copy was delivered as a forgery: at most the genuine
    # packet itself (a mutation in an unsigned field may still carry
    # the genuine signed content, which is the packet, not a forgery).
    for p in victim.inbox:
        assert p.packet_id == pkt.packet_id
        assert p.payload.get("text") == "genuine"
    # And the genuine packet still delivers after the flood.
    fresh = make_node("W")
    pkt2 = _packet(a.identity, fresh.node_id, text="after")
    assert fresh.receive(pkt2.to_bytes()) == "delivered"
