"""Rate limiting tests: per-node DoS defense (rmp/limits.py, SPEC 4.5)."""

import pytest

from rmp.identity import Identity
from rmp.limits import RateLimiter
from rmp.packet import Packet, PacketType
from tests.conftest import make_chain, make_node


class FakeClock:
    """Controllable monotonic clock for the limiter."""

    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _packet_from(ident, dest, text="hi"):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": text},
    )
    pkt.sign(ident.sign)
    return pkt


# -- unit tests: the limiter itself --------------------------------------


def test_under_budget_is_ok():
    """Packets inside the budget are accepted and counted."""
    limiter = RateLimiter(max_packets=3, window_s=60, block_s=60)
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "ok"
    assert limiter.packets_in_window("alice") == 3


def test_crossing_budget_blocks_the_origin():
    """The packet that crosses the budget is refused, and the origin
    stays blocked until the cooldown ends."""
    clock = FakeClock()
    limiter = RateLimiter(max_packets=3, window_s=60, block_s=60, clock=clock)
    for _ in range(3):
        assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "rate-limited"
    assert limiter.is_blocked("alice")
    assert limiter.check("alice") == "blocked"
    assert limiter.check("alice") == "blocked"


def test_block_expires_and_budget_is_fresh():
    """After the block ends, the origin can send again — and the
    packets it sent while blocked did not count against the new
    budget. (The block here outlasts the window, so the old arrivals
    have also slid out when the block ends.)"""
    clock = FakeClock()
    limiter = RateLimiter(max_packets=2, window_s=60, block_s=70, clock=clock)
    limiter.check("alice")
    limiter.check("alice")
    assert limiter.check("alice") == "rate-limited"
    limiter.check("alice")  # blocked: must not count
    limiter.check("alice")  # blocked: must not count
    clock.advance(71)
    assert not limiter.is_blocked("alice")
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "rate-limited"


def test_block_shorter_than_window_reblocks():
    """When the block (30 s) ends before the window (60 s) slides,
    the old arrivals still count — so the next packet is refused
    again and the origin is blocked once more. A short block does
    not erase a budget that is still spent."""
    clock = FakeClock()
    limiter = RateLimiter(max_packets=2, window_s=60, block_s=30, clock=clock)
    limiter.check("alice")
    limiter.check("alice")
    assert limiter.check("alice") == "rate-limited"
    clock.advance(31)
    assert not limiter.is_blocked("alice")
    assert limiter.check("alice") == "rate-limited"
    assert limiter.is_blocked("alice")
    clock.advance(61)  # window has now slid past the original arrivals
    assert limiter.check("alice") == "ok"


def test_window_slides_old_packets_fall_out():
    """Packets older than the window stop counting, so a node sending
    steadily below the rate is never blocked."""
    clock = FakeClock()
    limiter = RateLimiter(max_packets=2, window_s=10, block_s=60, clock=clock)
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "ok"
    clock.advance(11)  # both packets are now outside the window
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "rate-limited"


def test_limits_are_per_origin():
    """One flooding node does not punish a different, quiet node."""
    limiter = RateLimiter(max_packets=1, window_s=60, block_s=60)
    assert limiter.check("alice") == "ok"
    assert limiter.check("alice") == "rate-limited"
    assert limiter.check("bob") == "ok"
    assert limiter.is_blocked("alice")
    assert not limiter.is_blocked("bob")


def test_tracked_senders_are_bounded():
    """The limiter forgets the least recently active origin when
    full, so a flood of fake identities cannot grow memory without
    limit."""
    limiter = RateLimiter(
        max_packets=10, window_s=60, block_s=60, max_tracked_senders=2
    )
    limiter.check("alice")
    limiter.check("bob")
    assert len(limiter) == 2
    limiter.check("carol")
    assert len(limiter) == 2
    # Alice was forgotten: her count starts over.
    assert limiter.packets_in_window("alice") == 0


def test_sybil_flood_cannot_evict_a_blocked_flooder():
    """Eviction used to take the earliest-tracked origin whatever it
    was doing, so a few one-packet fake identities evicted a flooder
    inside its block and erased the block — a fresh budget for the
    price of a few Sybils. A blocked origin is now evicted only when
    every tracked origin is blocked."""
    clock = FakeClock()
    limiter = RateLimiter(
        max_packets=2, window_s=60, block_s=300,
        max_tracked_senders=3, clock=clock,
    )
    assert limiter.check("flooder") == "ok"
    assert limiter.check("flooder") == "ok"
    assert limiter.check("flooder") == "rate-limited"
    for i in range(10):
        clock.advance(1)
        assert limiter.check(f"sybil-{i}") == "ok"
    assert limiter.is_blocked("flooder")
    assert limiter.check("flooder") == "blocked"
    assert len(limiter) == 3


def test_active_sender_is_not_evicted_before_an_idle_one():
    """An origin still sending keeps its spent budget: eviction
    forgets the least recently active origin, not the one whose
    first packet arrived earliest."""
    clock = FakeClock()
    limiter = RateLimiter(
        max_packets=10, window_s=60, block_s=60,
        max_tracked_senders=2, clock=clock,
    )
    limiter.check("alice")
    limiter.check("bob")
    for _ in range(5):
        clock.advance(1)
        limiter.check("alice")
    limiter.check("carol")  # evicts bob (idle), not alice (active)
    assert limiter.packets_in_window("alice") == 6
    assert limiter.packets_in_window("bob") == 0


def test_querying_an_untracked_origin_evicts_nobody():
    """packets_in_window is a query: asking about an origin the
    limiter does not track must not create an entry — creating one
    evicted a tracked origin (and its block) just for looking."""
    limiter = RateLimiter(
        max_packets=1, window_s=60, block_s=60, max_tracked_senders=1
    )
    limiter.check("alice")
    assert limiter.check("alice") == "rate-limited"
    assert limiter.packets_in_window("mallory") == 0
    assert limiter.is_blocked("alice")
    assert len(limiter) == 1


def test_invalid_parameters_rejected():
    """A limiter that allows zero packets, or a non-positive window,
    makes no sense — fail loudly at construction."""
    with pytest.raises(ValueError):
        RateLimiter(max_packets=0)
    with pytest.raises(ValueError):
        RateLimiter(window_s=0)
    with pytest.raises(ValueError):
        RateLimiter(block_s=-1)
    with pytest.raises(ValueError):
        RateLimiter(max_tracked_senders=0)


# -- integration tests: the router enforces the limit ---------------------


def test_router_rate_limits_a_flooding_origin():
    """After its budget, a flooding origin's packets are dropped by
    the router — not delivered, not relayed — and a legitimate
    origin still gets through."""
    clock = FakeClock()
    _m, a, b, c = make_chain()
    limiter = RateLimiter(max_packets=3, window_s=60, block_s=60, clock=clock)
    b.router.rate_limiter = limiter
    for i in range(3):
        pkt = _packet_from(a.identity, b.node_id, text=f"msg {i}")
        assert b.receive(pkt.to_bytes()) == "delivered"
    pkt = _packet_from(a.identity, b.node_id, text="msg 3")
    assert b.receive(pkt.to_bytes()) == "rate_limited"
    assert b.receive(_packet_from(a.identity, b.node_id, text="msg 4").to_bytes()) == "rate_limited"
    # C is a different origin: still welcome.
    assert b.receive(_packet_from(c.identity, b.node_id, text="hello").to_bytes()) == "delivered"
    # After the block, A is usable again.
    clock.advance(61)
    assert b.receive(_packet_from(a.identity, b.node_id, text="back").to_bytes()) == "delivered"


def test_invalid_packets_do_not_consume_the_budget():
    """Forged or tampered packets fail verification before the
    limiter, so an attacker cannot burn a victim's budget with
    packets signed by someone else — and a victim's own budget is
    only spent by its own valid packets."""
    _m, a, b, _c = make_chain()
    limiter = RateLimiter(max_packets=2, window_s=60, block_s=60)
    b.router.rate_limiter = limiter
    for _ in range(5):  # forged: tampered after signing
        pkt = _packet_from(a.identity, b.node_id)
        pkt.payload["text"] = "forged on the way"
        assert b.receive(pkt.to_bytes()) == "invalid"
    assert limiter.packets_in_window(a.node_id) == 0
    assert b.receive(_packet_from(a.identity, b.node_id).to_bytes()) == "delivered"
    assert b.receive(_packet_from(a.identity, b.node_id).to_bytes()) == "delivered"
    assert b.receive(_packet_from(a.identity, b.node_id).to_bytes()) == "rate_limited"


def test_flood_through_the_mesh_only_first_packets_arrive():
    """End to end: A floods C through B. B relays the first packets
    inside the budget and drops the rest, so C receives only a few —
    the mesh does not carry the flood any further."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium)
    # B allows 3 packets per minute from one origin.
    b = make_node(
        "B",
        medium=medium,
        rate_limiter=RateLimiter(max_packets=3, window_s=60, block_s=60),
    )
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    for i in range(8):
        a.send_text(c.node_id, f"flood {i}")
    received = [p for p in c.inbox if p.origin == a.node_id]
    assert len(received) == 3
    assert b.router.rate_limiter.is_blocked(a.node_id)
    # A legitimate message from B itself still reaches C.
    b.send_text(c.node_id, "real message from B")
    assert any(
        p.origin == b.node_id and p.payload.get("text") == "real message from B"
        for p in c.inbox
    )
