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


def test_control_frame_budget_caps_ack_generation_and_rotation_forwarding():
    """The global control-frame budget caps what an attacker can
    make this node emit: with a budget of 2, two distinct
    fragments addressed here draw two partial ACKs and a third
    draws none; a valid rotation arriving while the budget is
    spent still applies locally but is not forwarded, and a
    duplicate copy forwards once the window slides (the
    suppressed partial ACK likewise re-draws on a duplicate
    fragment, so suppression left no blocking state). Emissions
    are counted on the medium, frame by frame."""
    from rmp.ack import is_ack
    from rmp.fragment import Fragment, encode_fragment
    from rmp.presence import NeighborTable
    from rmp.rotation import RotationAnnouncement, is_rotation
    from rmp.transports import SimulatedMedium

    class CountingMedium(SimulatedMedium):
        """Records every frame each node puts on the medium."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.emissions = []  # (sender_id, raw frame)

        def transmit(self, sender_id, profile, data, packet_id):
            self.emissions.append((sender_id, data))
            return super().transmit(sender_id, profile, data, packet_id)

        def transmit_to(self, sender_id, profile, data, packet_id, target_id):
            self.emissions.append((sender_id, data))
            return super().transmit_to(
                sender_id, profile, data, packet_id, target_id
            )

    clock = FakeClock()
    medium = CountingMedium(seed=5)
    a = make_node("A", medium=medium)
    b = make_node(
        "B",
        medium=medium,
        presence=NeighborTable(clock=clock),
        control_frame_budget=2,
        control_frame_window_s=60.0,
    )
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)

    def emitted_by_b(predicate):
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == b.node_id and predicate(raw)
        )

    # Three distinct incomplete packets addressed to B: each
    # fragment would legitimately draw a partial ACK, but the
    # budget allows only two emissions in the window.
    fragments = [
        encode_fragment(
            Fragment(
                packet_id=f"{i:032x}",
                index=0,
                total=2,
                data=b"chunk",
                destination=b.node_id,
                ttl=5,
            )
        )
        for i in (1, 2, 3)
    ]
    for raw in fragments:
        assert b.receive(raw, from_node=a.node_id) == "fragment"
    assert emitted_by_b(is_ack) == 2

    # A valid rotation arrives while the budget is spent: it
    # applies locally (B resolves the old address) but B does
    # not forward it, so C — out of A's range, reachable only
    # through B — does not learn it.
    old = Identity.generate("D")
    new = Identity.generate("D")
    announcement = RotationAnnouncement.create(old, new)
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert b.resolve(old.node_id) == new.node_id
    assert emitted_by_b(is_rotation) == 0
    assert c.resolve(old.node_id) == old.node_id

    # Once the window slides, the suppressed work retries: the
    # third fragment re-draws its partial ACK (suppression did
    # not mark the bitmap as ACKed), and a duplicate copy of the
    # rotation — a registry duplicate B never marked seen — is
    # forwarded, so C learns it.
    clock.advance(61)
    assert b.receive(fragments[2], from_node=a.node_id) == "fragment"
    assert emitted_by_b(is_ack) == 3
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert emitted_by_b(is_rotation) == 1
    assert c.resolve(old.node_id) == new.node_id

    # Option validation, and the defaults a node gets when the
    # options are not passed.
    with pytest.raises(ValueError):
        make_node("X", control_frame_budget=0)
    with pytest.raises(ValueError):
        make_node("X", control_frame_window_s=0)
    default = make_node("X")
    assert default.control_frame_budget == 256
    assert default.control_frame_window_s == 60.0


def test_suppressed_rotation_retry_rejects_forged_and_conflicting_copies():
    """The budget-suppressed rotation forwarding retry must not
    become a hole: after the window slides, a forged copy naming
    the recorded old/new pair and a conflicting genuine rotation
    for the same old key are both refused forwarding (the
    registry answers "duplicate" before verifying, and first
    valid wins), and neither blocks the genuine copy, which
    then forwards exactly once."""
    from rmp.fragment import Fragment, encode_fragment
    from rmp.presence import NeighborTable
    from rmp.rotation import RotationAnnouncement, is_rotation
    from rmp.transports import SimulatedMedium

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

    clock = FakeClock()
    medium = CountingMedium(seed=5)
    a = make_node("A", medium=medium)
    b = make_node(
        "B",
        medium=medium,
        presence=NeighborTable(clock=clock),
        control_frame_budget=1,
        control_frame_window_s=60.0,
    )
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)

    def rotations_by_b():
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == b.node_id and is_rotation(raw)
        )

    # Spend the single budget unit on a partial ACK, then the
    # genuine rotation applies locally but cannot forward.
    fragment = encode_fragment(
        Fragment(
            packet_id=f"{1:032x}",
            index=0,
            total=2,
            data=b"chunk",
            destination=b.node_id,
            ttl=5,
        )
    )
    assert b.receive(fragment, from_node=a.node_id) == "fragment"
    old = Identity.generate("D")
    new = Identity.generate("D")
    announcement = RotationAnnouncement.create(old, new)
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert b.resolve(old.node_id) == new.node_id
    assert rotations_by_b() == 0

    clock.advance(61)
    forged = RotationAnnouncement(
        old_pubkey=announcement.old_pubkey,
        new_pubkey=announcement.new_pubkey,
        new_enc_pubkey=announcement.new_enc_pubkey,
        timestamp_us=announcement.timestamp_us,
        ttl=announcement.ttl,
        signature=b"\x00" * 64,
    )
    assert b.receive(forged.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 0
    conflicting = RotationAnnouncement.create(old, Identity.generate("D"))
    assert b.receive(conflicting.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 0
    assert b.resolve(old.node_id) == new.node_id

    # The genuine copy still retries and forwards exactly once.
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 1
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 1


def test_same_pair_rotation_with_other_encryption_key_is_never_flooded():
    """First valid wins pins the SIGNED FIELDS, not just the
    (old, new) pair (SPEC section 4.6). A thief holding the old
    key can sign a second, perfectly valid rotation naming the
    same old and new Ed25519 keys but the THIEF's X25519 key.
    When the genuine forwarding was budget-suppressed (applied
    locally, not in the seen set), that second frame read as a
    verified duplicate and the relay flooded it: downstream
    nodes that never saw the genuine frame applied the thief's
    encryption key, and the mesh diverged on which key encrypts
    to the rotated node. Now only an exact copy of the recorded
    signed fields retries the forwarding; the same-pair conflict
    is neither flooded nor remembered, so the genuine copy still
    forwards exactly once and downstream learns the real key.
    Honest limit, unchanged: a node whose FIRST copy is the
    thief's still applies it -- the stolen-key race is decided
    by arrival order, and the defense is revocation."""
    from rmp.fragment import Fragment, encode_fragment
    from rmp.presence import NeighborTable
    from rmp.rotation import RotationAnnouncement, is_rotation
    from rmp.transports import SimulatedMedium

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

    clock = FakeClock()
    medium = CountingMedium(seed=7)
    a = make_node("A", medium=medium)
    b = make_node(
        "B",
        medium=medium,
        presence=NeighborTable(clock=clock),
        control_frame_budget=1,
        control_frame_window_s=60.0,
    )
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)

    def rotations_by_b():
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == b.node_id and is_rotation(raw)
        )

    fragment = encode_fragment(
        Fragment(
            packet_id=f"{2:032x}",
            index=0,
            total=2,
            data=b"chunk",
            destination=b.node_id,
            ttl=5,
        )
    )
    assert b.receive(fragment, from_node=a.node_id) == "fragment"
    old = Identity.generate("D")
    new = Identity.generate("D")
    thief = Identity.generate("T")
    announcement = RotationAnnouncement.create(old, new)
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 0  # budget-suppressed, applied only

    clock.advance(61)
    # Same old/new Ed25519 pair, the thief's X25519 key, validly
    # signed with the stolen old key.
    unsigned = RotationAnnouncement(
        old_pubkey=announcement.old_pubkey,
        new_pubkey=announcement.new_pubkey,
        new_enc_pubkey=thief.encryption_public_key_bytes,
        timestamp_us=announcement.timestamp_us,
        ttl=announcement.ttl,
    )
    evil = RotationAnnouncement(
        old_pubkey=unsigned.old_pubkey,
        new_pubkey=unsigned.new_pubkey,
        new_enc_pubkey=unsigned.new_enc_pubkey,
        timestamp_us=unsigned.timestamp_us,
        ttl=unsigned.ttl,
        signature=old.sign(unsigned.signing_bytes()),
    )
    assert evil.verify()
    assert b.receive(evil.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 0
    assert c.rotation_for(old.node_id) is None
    assert b.known_encryption_key(new.node_id) == new.encryption_public_key_bytes

    # A re-signed copy of the SAME keys at a different timestamp is
    # a different announcement, not the recorded one: the owner
    # signs once (SPEC section 4.6), so it is not flooded either.
    # This is why the pin is the exact signed fields and not the
    # X25519 key alone.
    unsigned2 = RotationAnnouncement(
        old_pubkey=announcement.old_pubkey,
        new_pubkey=announcement.new_pubkey,
        new_enc_pubkey=announcement.new_enc_pubkey,
        timestamp_us=announcement.timestamp_us + 1_000_000,
        ttl=announcement.ttl,
    )
    resigned = RotationAnnouncement(
        old_pubkey=unsigned2.old_pubkey,
        new_pubkey=unsigned2.new_pubkey,
        new_enc_pubkey=unsigned2.new_enc_pubkey,
        timestamp_us=unsigned2.timestamp_us,
        ttl=unsigned2.ttl,
        signature=old.sign(unsigned2.signing_bytes()),
    )
    assert resigned.verify()
    assert b.receive(resigned.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 0

    # The genuine exact copy still retries and forwards once;
    # downstream learns the real encryption key, not the thief's.
    assert b.receive(announcement.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 1
    assert c.rotation_for(old.node_id) == new.node_id
    assert c.known_encryption_key(new.node_id) == new.encryption_public_key_bytes


def test_different_genuine_revocation_does_not_block_the_recorded_retry():
    """Hidden mirror of the rotation pin (SPEC section 4.6): a
    DIFFERENT genuine revocation of the same key -- the thief who
    stole it can sign one with another reason -- used to be
    remembered in the seen set, so when the recorded revocation's
    forwarding had been budget-suppressed, the genuine copy then
    read as seen and NO revocation ever flooded from this relay:
    downstream kept accepting the stolen key. Now a mismatch is
    neither flooded nor remembered, and the exact recorded copy
    still retries and forwards once."""
    from rmp.presence import NeighborTable
    from rmp.rotation import (
        Revocation,
        RotationAnnouncement,
        is_revocation,
    )
    from rmp.transports import SimulatedMedium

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

    clock = FakeClock()
    medium = CountingMedium(seed=9)
    a = make_node("A", medium=medium)
    b = make_node(
        "B",
        medium=medium,
        presence=NeighborTable(clock=clock),
        control_frame_budget=1,
        control_frame_window_s=60.0,
    )
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)

    def revocations_by_b():
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == b.node_id and is_revocation(raw)
        )

    # Spend the single budget unit forwarding an unrelated rotation.
    spent = RotationAnnouncement.create(
        Identity.generate("X"), Identity.generate("X2")
    )
    assert b.receive(spent.to_bytes(), from_node=a.node_id) == "rotation"
    victim = Identity.generate("V")
    genuine = Revocation.create(victim, victim.public_key_bytes, "compromised")
    assert b.receive(genuine.to_bytes(), from_node=a.node_id) == "revocation"
    assert b.key_registry.is_revoked(victim.node_id)
    assert revocations_by_b() == 0  # budget-suppressed

    clock.advance(61)
    # Same stolen key, another reason: perfectly genuine, different
    # signed fields.
    variant = Revocation.create(victim, victim.public_key_bytes, "lost")
    assert variant.verify()
    assert b.receive(variant.to_bytes(), from_node=a.node_id) == "revocation"
    assert revocations_by_b() == 0  # never flooded
    assert not c.key_registry.is_revoked(victim.node_id)

    # The recorded exact copy still retries: downstream learns the
    # revocation.
    assert b.receive(genuine.to_bytes(), from_node=a.node_id) == "revocation"
    assert revocations_by_b() == 1
    assert c.key_registry.is_revoked(victim.node_id)


def test_spent_ttl_rotation_copy_does_not_block_the_healthy_flood():
    """A copy whose TTL is spent (<= 1) applies locally but is NOT
    remembered as seen (SPEC section 4.6). The TTL is unsigned --
    forwarders decrease it in transit -- so anyone who hears the
    genuine announcement can re-emit the exact signed fields at
    TTL 1, and a long path delivers such a copy honestly too.
    Remembering it used to poison the seen set with a frame this
    node never emitted: the later healthy-TTL exact copy read as
    a duplicate and never flooded, so downstream kept encrypting
    to the retired key. Both orders are pinned here: a spent copy
    arriving after a budget-suppressed forwarding, and a spent
    copy as the very first arrival. A frame actually forwarded
    is still seen, so the flood stays exactly once. The price of
    forgetting is small: a repeated spent copy reads as a registry
    duplicate and is matched against the recorded signed fields,
    with no emission and no budget charge. Oracles are this
    relay's actual emissions and the downstream node's registry.
    Simulation only."""
    from dataclasses import replace

    from rmp.presence import NeighborTable
    from rmp.rotation import RotationAnnouncement, is_rotation
    from rmp.transports import SimulatedMedium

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

    clock = FakeClock()
    medium = CountingMedium(seed=11)
    a = make_node("A", medium=medium)
    b = make_node(
        "B",
        medium=medium,
        presence=NeighborTable(clock=clock),
        control_frame_budget=1,
        control_frame_window_s=60.0,
    )
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)

    def rotations_by_b():
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == b.node_id and is_rotation(raw)
        )

    # Spend the single budget unit forwarding an unrelated rotation.
    spent = RotationAnnouncement.create(
        Identity.generate("X"), Identity.generate("X2")
    )
    assert b.receive(spent.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 1
    old = Identity.generate("D")
    new = Identity.generate("D")
    genuine = RotationAnnouncement.create(old, new)
    assert b.receive(genuine.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 1  # budget-suppressed, applied only

    clock.advance(61)
    # The exact signed fields at a spent TTL: nothing to flood, and
    # it must not stand in for the forwarding that never happened.
    assert (
        b.receive(replace(genuine, ttl=1).to_bytes(), from_node=a.node_id)
        == "rotation"
    )
    assert rotations_by_b() == 1
    assert c.rotation_for(old.node_id) is None
    # The healthy-TTL exact copy still floods, exactly once.
    assert b.receive(genuine.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 2
    assert c.rotation_for(old.node_id) == new.node_id
    assert c.known_encryption_key(new.node_id) == new.encryption_public_key_bytes

    # First arrival spent: the rotation applies here, and a later
    # healthy copy still carries it downstream.
    clock.advance(61)
    old2 = Identity.generate("E")
    new2 = Identity.generate("E")
    genuine2 = RotationAnnouncement.create(old2, new2)
    assert (
        b.receive(replace(genuine2, ttl=1).to_bytes(), from_node=a.node_id)
        == "rotation"
    )
    assert b.rotation_for(old2.node_id) == new2.node_id
    assert rotations_by_b() == 2
    assert c.rotation_for(old2.node_id) is None
    assert b.receive(genuine2.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 3
    assert c.rotation_for(old2.node_id) == new2.node_id

    # Actually forwarded is still seen: with a fresh budget, another
    # healthy copy draws no second flood.
    clock.advance(61)
    assert b.receive(genuine2.to_bytes(), from_node=a.node_id) == "rotation"
    assert rotations_by_b() == 3


def test_spent_ttl_revocation_copy_does_not_block_the_healthy_flood():
    """The revocation mirror of the spent-TTL rotation rule (SPEC
    section 4.6), and the sharper one: the TTL is unsigned, so the
    thief who stole a key can re-emit its genuine revocation at
    TTL 1 ahead of the healthy flood. Remembering that copy used
    to make the healthy exact copy read as seen, so no revocation
    ever flooded from this relay and downstream kept accepting
    the stolen key -- a one-frame suppression of the very defense
    the rotation race relies on. Both orders are pinned: spent
    after a budget-suppressed forwarding, and spent as the first
    arrival; a frame actually forwarded stays seen. Oracles are
    this relay's actual emissions and the downstream registry.
    Simulation only."""
    from dataclasses import replace

    from rmp.presence import NeighborTable
    from rmp.rotation import Revocation, RotationAnnouncement, is_revocation
    from rmp.transports import SimulatedMedium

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

    clock = FakeClock()
    medium = CountingMedium(seed=13)
    a = make_node("A", medium=medium)
    b = make_node(
        "B",
        medium=medium,
        presence=NeighborTable(clock=clock),
        control_frame_budget=1,
        control_frame_window_s=60.0,
    )
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)

    def revocations_by_b():
        return sum(
            1
            for sender, raw in medium.emissions
            if sender == b.node_id and is_revocation(raw)
        )

    # Spend the single budget unit forwarding an unrelated rotation.
    spent = RotationAnnouncement.create(
        Identity.generate("X"), Identity.generate("X2")
    )
    assert b.receive(spent.to_bytes(), from_node=a.node_id) == "rotation"
    victim = Identity.generate("V")
    genuine = Revocation.create(victim, victim.public_key_bytes, "compromised")
    assert b.receive(genuine.to_bytes(), from_node=a.node_id) == "revocation"
    assert b.key_registry.is_revoked(victim.node_id)
    assert revocations_by_b() == 0  # budget-suppressed

    clock.advance(61)
    assert (
        b.receive(replace(genuine, ttl=1).to_bytes(), from_node=a.node_id)
        == "revocation"
    )
    assert revocations_by_b() == 0
    assert not c.key_registry.is_revoked(victim.node_id)
    assert b.receive(genuine.to_bytes(), from_node=a.node_id) == "revocation"
    assert revocations_by_b() == 1
    assert c.key_registry.is_revoked(victim.node_id)

    # First arrival spent: applied here, still carried downstream
    # by a later healthy copy.
    clock.advance(61)
    victim2 = Identity.generate("W")
    genuine2 = Revocation.create(victim2, victim2.public_key_bytes, "lost")
    assert (
        b.receive(replace(genuine2, ttl=1).to_bytes(), from_node=a.node_id)
        == "revocation"
    )
    assert b.key_registry.is_revoked(victim2.node_id)
    assert revocations_by_b() == 1
    assert not c.key_registry.is_revoked(victim2.node_id)
    assert b.receive(genuine2.to_bytes(), from_node=a.node_id) == "revocation"
    assert revocations_by_b() == 2
    assert c.key_registry.is_revoked(victim2.node_id)

    # Actually forwarded is still seen, fresh budget or not.
    clock.advance(61)
    assert b.receive(genuine2.to_bytes(), from_node=a.node_id) == "revocation"
    assert revocations_by_b() == 2


def test_control_frames_over_200_bytes_or_extra_keys_rejected():
    """SPEC 6.3: every control frame fits one 200-byte LoRa frame
    and carries exactly the encoder's keys — no extra fields, even
    on a genuinely signed frame, and nothing oversized, however
    valid the signature inside it is. Dispatch (`is_*`) refuses
    oversized frames without decoding them, so large junk reaches
    only the packet decoder in `Node.receive`. Oracles are the
    literal 200-byte cap and literal key sets from the SPEC, not
    the implementation's constants or formulas."""
    import cbor2

    from rmp.ack import Ack, decode_ack, encode_ack, is_ack
    from rmp.fragment import Fragment, decode_fragment, encode_fragment, is_fragment
    from rmp.presence import Beacon, is_beacon
    from rmp.rotation import (
        Revocation,
        RotationAnnouncement,
        is_revocation,
        is_rotation,
    )
    from rmp.routing import (
        RouteUpdate,
        decode_route_update,
        encode_route_update,
        is_route_update,
    )

    alice = Identity.generate("alice")
    bob = Identity.generate("bob")

    def with_extra_key(raw, value):
        frame = cbor2.loads(raw)
        frame[99] = value
        return cbor2.dumps(frame, canonical=True)

    # Genuinely signed originals (fragment is unsigned by design).
    beacon = Beacon.create(alice, 1, name="alice")
    assert beacon.verify()
    ack = Ack(packet_id="ab" * 16, total=2, received=frozenset({0, 1})).sign(
        alice.sign, alice.public_key_bytes
    )
    assert ack.verify(alice.node_id)
    rotation = RotationAnnouncement.create(alice, bob)
    assert rotation.verify()
    revocation = Revocation.create(alice, alice.public_key_bytes, reason="lost")
    assert revocation.verify()
    route = RouteUpdate(
        signer_pubkey=alice.public_key_bytes,
        entries=((alice.node_id, 0, 1),),
    ).sign(alice.sign, alice.public_key_bytes)
    assert route.verify(alice.node_id)
    fragment = Fragment(
        packet_id="cd" * 16,
        index=0,
        total=2,
        data=b"chunk",
        destination=bob.node_id,
        ttl=5,
    )

    cases = [
        (beacon.to_bytes(), Beacon.from_bytes, is_beacon),
        (encode_ack(ack), decode_ack, is_ack),
        (rotation.to_bytes(), RotationAnnouncement.from_bytes, is_rotation),
        (revocation.to_bytes(), Revocation.from_bytes, is_revocation),
        (encode_route_update(route), decode_route_update, is_route_update),
        (encode_fragment(fragment), decode_fragment, is_fragment),
    ]
    for raw, decode, is_frame in cases:
        assert len(raw) <= 200
        decode(raw)  # the genuine frame is accepted
        assert is_frame(raw)
        # Extra key, still within the byte cap: rejected for the
        # key alone (rotation is exactly 197 bytes, so this
        # variant lands exactly on 200).
        small_extra = with_extra_key(raw, 0)
        assert len(small_extra) <= 200
        with pytest.raises(ValueError):
            decode(small_extra)
        # Extra key with a large value: oversized, rejected, and
        # dispatch refuses it without decoding.
        oversized = with_extra_key(raw, "x" * 200)
        assert len(oversized) > 200
        with pytest.raises(ValueError):
            decode(oversized)
        assert not is_frame(oversized)

    # A boolean key is not key 1, even though True == 1 in Python.
    bool_key = cbor2.loads(beacon.to_bytes())
    bool_key[True] = bool_key.pop(1)
    with pytest.raises(ValueError):
        Beacon.from_bytes(cbor2.dumps(bool_key, canonical=True))

    # Fragment keys 7/8 are the only optional ones: a legacy
    # fragment without them still decodes.
    legacy = decode_fragment(
        encode_fragment(Fragment(packet_id="cd" * 16, index=0, total=1, data=b"x"))
    )
    assert legacy.destination is None and legacy.ttl is None

    # Node level: an extra-key or oversized beacon teaches no
    # neighbor; the genuine beacon (same counter) still does.
    peer = make_node("peer")
    stranger = Identity.generate("stranger")
    genuine = Beacon.create(stranger, 1, name="stranger").to_bytes()
    peer.receive(with_extra_key(genuine, 0), from_node=stranger.node_id)
    assert stranger.node_id not in peer.neighbors
    assert stranger.node_id not in peer.presence
    assert peer.receive(with_extra_key(genuine, "x" * 200)) == "invalid"
    assert stranger.node_id not in peer.neighbors
    assert stranger.node_id not in peer.presence
    assert peer.receive(genuine, from_node=stranger.node_id) == "beacon"
    assert stranger.node_id in peer.neighbors

    # A packet over 200 bytes is still a packet, not junk: the
    # cheap dispatch must not swallow it.
    long_packet = _packet_from(alice, peer.node_id, text="x" * 500)
    assert len(long_packet.to_bytes()) > 200
    assert peer.receive(long_packet.to_bytes(), from_node=alice.node_id) == "delivered"

    # Sender side: a 32-character multibyte name/reason must be
    # shortened by whole characters so the emitted frame fits,
    # and a peer accepts the result.
    loud = make_node("\U0001f600" * 32)
    sent = loud.send_beacon()
    assert len(sent.to_bytes()) <= 200
    assert sent.name == "\U0001f600" * len(sent.name)
    assert 0 < len(sent.name) < 32
    assert peer.receive(sent.to_bytes(), from_node=loud.node_id) == "beacon"
    assert loud.node_id in peer.neighbors
    long_reason = Revocation.create(
        alice, alice.public_key_bytes, reason="\U0001f600" * 32
    )
    assert len(long_reason.to_bytes()) <= 200
    assert Revocation.from_bytes(long_reason.to_bytes()).verify()

    # Sender side, routes: a pair of entries with wide seqnos
    # encodes past 200 bytes, so the node splits it into single-
    # entry frames peers accept instead of emitting a rejected one.
    sent_frames = []
    loud._broadcast_raw = lambda raw, label: sent_frames.append(raw)
    frames = loud._advertise_entries(
        [(alice.node_id, 4096, 2**31 - 1), (bob.node_id, 4096, 2**31 - 1)]
    )
    assert frames == 2
    assert all(len(raw) <= 200 for raw in sent_frames)
    assert all(len(decode_route_update(raw).entries) == 1 for raw in sent_frames)


def test_better_ttl_control_copy_re_floods_past_a_deflated_forward():
    """Control-frame deduplication remembers the best TTL forwarded
    at, not just the frame (SPEC sections 4.6 and 6.6). The TTL is
    unsigned, so anyone who heard a genuine rotation, revocation or
    ACK can re-emit the exact signed fields at TTL 2 -- and a long
    honest detour delivers such a copy first too. The relay
    forwards it at TTL 1, and remembering the frame flat used to
    make the later healthy TTL-5 exact copy read as a duplicate:
    nodes beyond the next hop never learned the rotation, kept
    accepting the revoked key, or never confirmed the delivery.
    The spent-TTL rule closed TTL 1 and below; this is the same
    deflation one step up, and the router's better-TTL packet
    exception is the fix: a strictly healthier exact copy floods
    again, budget-charged, while an equal or worse copy stays a
    duplicate and a budget-suppressed healthier copy leaves the
    stored best unchanged so a later copy retries. Oracles are the
    relay's actual emissions and the far node's observable state.
    Simulation only."""
    from dataclasses import replace

    from rmp.ack import Ack, decode_ack, encode_ack, is_ack
    from rmp.presence import NeighborTable
    from rmp.rotation import (
        Revocation,
        RotationAnnouncement,
        is_revocation,
        is_rotation,
    )
    from rmp.transports import SimulatedMedium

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

    medium = CountingMedium(seed=17)
    relay = make_node("R", medium=medium)
    near = make_node("N", medium=medium)
    far = make_node("F", medium=medium)
    for node, x in ((relay, 0), (near, 60), (far, 120)):
        medium.set_position(node.node_id, x, 0)

    def by_relay(predicate):
        return [
            raw for sender, raw in medium.emissions
            if sender == relay.node_id and predicate(raw)
        ]

    # Revocation: deflated first reaches only the next hop.
    victim = Identity.generate("V")
    revocation = Revocation.create(
        victim, victim.public_key_bytes, "compromised"
    )
    assert relay.receive(replace(revocation, ttl=2).to_bytes()) == "revocation"
    assert len(by_relay(is_revocation)) == 1
    assert near.key_registry.is_revoked(victim.node_id)
    assert not far.key_registry.is_revoked(victim.node_id)
    # The healthy exact copy floods again, all the way.
    assert relay.receive(revocation.to_bytes()) == "revocation"
    assert len(by_relay(is_revocation)) == 2
    assert far.key_registry.is_revoked(victim.node_id)
    # Equal and worse copies stay duplicates.
    assert relay.receive(revocation.to_bytes()) == "revocation"
    assert relay.receive(replace(revocation, ttl=3).to_bytes()) == "revocation"
    assert len(by_relay(is_revocation)) == 2

    # Rotation: same shape, far node learns the new address.
    old = Identity.generate("O")
    new = Identity.generate("O2")
    rotation = RotationAnnouncement.create(old, new)
    assert relay.receive(replace(rotation, ttl=2).to_bytes()) == "rotation"
    assert len(by_relay(is_rotation)) == 1
    assert far.key_registry.rotation_for(old.node_id) is None
    assert relay.receive(rotation.to_bytes()) == "rotation"
    assert len(by_relay(is_rotation)) == 2
    assert far.key_registry.rotation_for(old.node_id) == new.node_id
    assert relay.receive(rotation.to_bytes()) == "rotation"
    assert len(by_relay(is_rotation)) == 2

    # ACK: the far sender confirms only once the healthy copy floods.
    dest = Identity.generate("C")
    packet_id = "aa" * 16
    far._ack_tracker.expect(packet_id, 6, dest.node_id)
    ack = Ack(packet_id, 6, frozenset(range(6))).sign(
        dest.sign, dest.public_key_bytes
    )
    assert relay.receive(encode_ack(replace(ack, ttl=2))) == "ack"
    assert [decode_ack(raw).ttl for raw in by_relay(is_ack)] == [1]
    assert not far._ack_tracker.is_complete(packet_id)
    assert relay.receive(encode_ack(ack)) == "ack"
    assert [decode_ack(raw).ttl for raw in by_relay(is_ack)] == [1, 4]
    assert far._ack_tracker.is_complete(packet_id)
    assert relay.receive(encode_ack(ack)) == "ack"
    assert len(by_relay(is_ack)) == 2

    # A budget-suppressed healthier copy does not raise the stored
    # best: once the window slides, the same copy still floods.
    clock = FakeClock()
    medium2 = CountingMedium(seed=19)
    tight = make_node(
        "T",
        medium=medium2,
        presence=NeighborTable(clock=clock),
        control_frame_budget=1,
        control_frame_window_s=60.0,
    )
    beyond = make_node("B", medium=medium2)
    medium2.set_position(tight.node_id, 0, 0)
    medium2.set_position(beyond.node_id, 60, 0)
    victim2 = Identity.generate("W")
    revocation2 = Revocation.create(victim2, victim2.public_key_bytes, "lost")
    assert tight.receive(replace(revocation2, ttl=2).to_bytes()) == "revocation"
    sent = lambda: sum(  # noqa: E731
        1 for sender, raw in medium2.emissions
        if sender == tight.node_id and is_revocation(raw)
    )
    assert sent() == 1  # the single budget unit is spent
    assert tight.receive(revocation2.to_bytes()) == "revocation"
    assert sent() == 1  # healthier, but budget-suppressed
    clock.advance(61)
    assert tight.receive(revocation2.to_bytes()) == "revocation"
    assert sent() == 2  # the stored best never rose, so it retries


def test_same_bitmap_ack_for_another_total_does_not_block_the_genuine_forward():
    """The signed total is part of the ACK deduplication key (SPEC
    section 6.6), not just the bitmap bytes. A bitmap is
    ceil(total/8) bytes, so 0x1F is fragments 0-4 of 8 and also the
    complete ACK of a 5-fragment packet. Fragments are
    unauthenticated and the id and destination travel in cleartext,
    so anyone could feed the destination forged fragments at total
    8 under the victim packet's id and be handed a genuinely signed
    partial ACK carrying exactly the genuine complete ACK's bitmap
    bytes; relayed first at full TTL, it used to make the genuine
    ACK read as a duplicate at every TTL, and the sender never
    confirmed a delivered message. The empty reset bitmap collided
    the same way, leaving stale confirmations trusted. Oracles are
    the relay's actual emissions and the far sender's tracker.
    Simulation only."""
    from rmp.ack import Ack, decode_ack, encode_ack, is_ack
    from rmp.transports import SimulatedMedium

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

    medium = CountingMedium(seed=23)
    relay = make_node("R", medium=medium)
    near = make_node("N", medium=medium)
    far = make_node("F", medium=medium)
    for node, x in ((relay, 0), (near, 60), (far, 120)):
        medium.set_position(node.node_id, x, 0)

    def relay_acks(packet_id):
        return [
            decode_ack(raw)
            for sender, raw in medium.emissions
            if sender == relay.node_id
            and is_ack(raw)
            and decode_ack(raw).packet_id == packet_id
        ]

    dest = Identity.generate("C")

    def signed(packet_id, total, received):
        return encode_ack(
            Ack(packet_id, total, frozenset(received)).sign(
                dest.sign, dest.public_key_bytes
            )
        )

    # Complete ACK: the total-8 partial with the same bitmap byte
    # floods first at full TTL; the genuine total-5 complete ACK
    # must still forward and confirm the delivery.
    packet_id = "aa" * 16
    far._ack_tracker.expect(packet_id, 5, dest.node_id)
    assert relay.receive(signed(packet_id, 8, range(5))) == "ack"
    assert [(a.total, a.ttl) for a in relay_acks(packet_id)] == [(8, 4)]
    assert not far._ack_tracker.is_complete(packet_id)
    assert relay.receive(signed(packet_id, 5, range(5))) == "ack"
    assert [(a.total, a.ttl) for a in relay_acks(packet_id)] == [
        (8, 4),
        (5, 4),
    ]
    assert far._ack_tracker.is_complete(packet_id)
    # The exact genuine frame still deduplicates.
    assert relay.receive(signed(packet_id, 5, range(5))) == "ack"
    assert len(relay_acks(packet_id)) == 2

    # Reset mirror: an empty total-8 bitmap must not eat the
    # genuine empty total-5 reset behind it -- the sender's stale
    # confirmations have to clear so it retransmits everything.
    other_id = "bb" * 16
    far._ack_tracker.expect(other_id, 5, dest.node_id)
    assert far.receive(signed(other_id, 5, {0, 1})) == "ack"
    assert far._ack_tracker.received(other_id) == {0, 1}
    assert relay.receive(signed(other_id, 8, ())) == "ack"
    assert far._ack_tracker.received(other_id) == {0, 1}
    assert relay.receive(signed(other_id, 5, ())) == "ack"
    assert [(a.total, a.ttl) for a in relay_acks(other_id)] == [
        (8, 4),
        (5, 4),
    ]
    assert far._ack_tracker.received(other_id) == set()
