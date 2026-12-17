"""Tests for v0.5 presence beacons and automatic E2EE key exchange
(SPEC, section 4.4 and 5.3).

A beacon is a signed "I'm here" frame: neighbors discover each other
without manual setup, learn each other's X25519 key from the beacon,
and the first message to a newly discovered neighbor is already
encrypted. The tests prove the discovery, the expiry, the forgery and
replay rejection, the rate limit, and the automatic encryption — and
that the manual out-of-band key still works exactly as before.
"""

from __future__ import annotations

import dataclasses
import time

import pytest

from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import (
    DEFAULT_BEACON_INTERVAL_S,
    DEFAULT_MISSED_INTERVALS,
    MAX_BEACON_BYTES,
    Beacon,
    NeighborTable,
    is_beacon,
)
from tests.conftest import make_chain, make_node


class FakeClock:
    """A monotonic clock tests can move forward without sleeping."""

    def __init__(self, now: float = 1000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _small_table(clock: FakeClock, **kwargs) -> NeighborTable:
    """A neighbor table with a short expiry, so tests do not wait 90 s."""
    return NeighborTable(
        beacon_interval_s=10.0, missed_intervals=3, clock=clock, **kwargs
    )


# ---------------------------------------------------------------------------
# The beacon frame itself
# ---------------------------------------------------------------------------

def test_beacon_round_trip_and_verify():
    alice = Identity.generate("Ana")
    beacon = Beacon.create(alice, counter=1)
    raw = beacon.to_bytes()
    assert is_beacon(raw)
    assert len(raw) < MAX_BEACON_BYTES  # fits a LoRa frame
    decoded = Beacon.from_bytes(raw)
    assert decoded == beacon
    assert decoded.verify()
    assert decoded.node_id == alice.node_id
    assert decoded.encryption_pubkey == alice.encryption_public_key_bytes
    assert decoded.name == "Ana"
    assert decoded.counter == 1


def test_beacon_long_name_still_fits_lora():
    # A 32-character name is the longest a beacon carries — and the
    # frame must still fit a 200-byte LoRa frame.
    alice = Identity.generate("A" * 100)
    beacon = Beacon.create(alice, counter=1)
    assert len(beacon.name) == 32
    assert len(beacon.to_bytes()) < MAX_BEACON_BYTES


def test_beacon_tampered_name_fails_verification():
    alice = Identity.generate("Ana")
    beacon = Beacon.create(alice, counter=1)
    forged = dataclasses.replace(beacon, name="Evil")
    assert not forged.verify()
    assert forged.to_bytes() != beacon.to_bytes()


def test_beacon_from_other_key_is_not_this_node():
    # A beacon signed by Bob can never claim to be Ana: the node_id is
    # the hash of the signing key, so it always matches the signer.
    ana = Identity.generate("Ana")
    bob = Identity.generate("Bob")
    beacon = Beacon.create(bob, counter=1)
    assert beacon.node_id == bob.node_id
    assert beacon.node_id != ana.node_id
    assert beacon.verify()  # genuine — as Bob, not as Ana


def test_is_beacon_rejects_packets_and_garbage():
    alice = Identity.generate("Ana")
    node = make_node("A")
    packet = node.send_text(node.node_id, "hi")
    assert not is_beacon(packet.to_bytes())
    assert not is_beacon(packet.to_cbor())
    assert not is_beacon(b"")
    assert not is_beacon(b"not a beacon at all")
    assert not is_beacon(b'{"version": 1}')


# ---------------------------------------------------------------------------
# Discovery: beacons are heard only in direct radio range
# ---------------------------------------------------------------------------

def test_beacon_discovery():
    _medium, a, b, c = make_chain()
    a.send_beacon()
    b.send_beacon()
    c.send_beacon()
    # B is in range of both A and C: it discovered both.
    assert a.node_id in b.presence
    assert c.node_id in b.presence
    assert b.presence.get(a.node_id).name == "A"
    assert b.presence.get(a.node_id).encryption_pubkey == (
        a.identity.encryption_public_key_bytes
    )
    assert a.node_id in b.neighbors
    assert c.node_id in b.neighbors
    # A discovered B — but NOT C: beacons are never relayed, so
    # presence means direct radio range only.
    assert b.node_id in a.presence
    assert c.node_id not in a.presence
    assert c.node_id not in a.neighbors
    # Same for C: it knows B, not A.
    assert b.node_id in c.presence
    assert a.node_id not in c.presence


def test_beacon_received_returns_beacon():
    _medium, a, b, _c = make_chain()
    raw = Beacon.create(a.identity, counter=1).to_bytes()
    assert b.receive(raw, via="wifi-direct", from_node=a.node_id) == "beacon"
    assert a.node_id in b.presence


# ---------------------------------------------------------------------------
# Link quality: beacon reception measures the link (v0.7, ETX-like)
# ---------------------------------------------------------------------------

def _beacon_table(clock: FakeClock) -> NeighborTable:
    """A neighbor table that never rate-limits, so a test can send
    many beacons on the fake clock without advancing it."""
    return NeighborTable(clock=clock, min_beacon_gap_s=0.0)


def test_link_quality_perfect_link_is_one():
    clock = FakeClock()
    table = _beacon_table(clock)
    alice = Identity.generate("Ana")
    for counter in range(1, 6):
        assert table.update(Beacon.create(alice, counter=counter)) == "accepted"
    assert table.link_quality(alice.node_id) == 1.0


def test_link_quality_counts_missed_beacons():
    clock = FakeClock()
    table = _beacon_table(clock)
    alice = Identity.generate("Ana")
    # Beacons 1, 2, then 5: beacons 3 and 4 were lost on the link.
    for counter in (1, 2, 5):
        assert table.update(Beacon.create(alice, counter=counter)) == "accepted"
    assert table.link_quality(alice.node_id) == pytest.approx(3 / 5)


def test_link_quality_window_forgets_old_misses():
    clock = FakeClock()
    table = _beacon_table(clock)
    alice = Identity.generate("Ana")
    # A bad start: beacons 1, 2, then 5 (3 of 5 received).
    for counter in (1, 2, 5):
        assert table.update(Beacon.create(alice, counter=counter)) == "accepted"
    assert table.link_quality(alice.node_id) == pytest.approx(3 / 5)
    # Sixteen more beacons, all received: the window (16 expected
    # beacons) now holds only received ones — the old misses fell off.
    for counter in range(6, 22):
        assert table.update(Beacon.create(alice, counter=counter)) == "accepted"
    assert table.link_quality(alice.node_id) == 1.0


def test_link_quality_unknown_neighbor_is_none():
    clock = FakeClock()
    table = _beacon_table(clock)
    assert table.link_quality("nobody") is None


def test_link_quality_survives_replay_rejection():
    # A replayed beacon (counter not larger) changes nothing — not
    # the counter, not the reception window.
    clock = FakeClock()
    table = _beacon_table(clock)
    alice = Identity.generate("Ana")
    for counter in (1, 2, 5):
        assert table.update(Beacon.create(alice, counter=counter)) == "accepted"
    assert table.update(Beacon.create(alice, counter=5)) == "replay"
    assert table.link_quality(alice.node_id) == pytest.approx(3 / 5)


# ---------------------------------------------------------------------------
# Expiry: silence removes the neighbor (and its key)
# ---------------------------------------------------------------------------

def test_beacon_expiry_after_silence():
    clock = FakeClock()
    _medium, a, b, _c = make_chain()
    # Give B a table with a short expiry, driven by the fake clock.
    b.presence = NeighborTable(
        beacon_interval_s=10.0, missed_intervals=3, clock=clock
    )
    a.send_beacon()
    assert a.node_id in b.presence
    assert b.known_encryption_key(a.node_id) is not None
    # Two intervals of silence: still listed (expiry is 3 intervals).
    clock.advance(20.0)
    assert b.prune_neighbors() == []
    assert a.node_id in b.presence
    # Past the third interval: gone — from the table, from the plain
    # neighbor set, and the learned key is gone with it.
    clock.advance(11.0)
    assert b.prune_neighbors() == [a.node_id]
    assert a.node_id not in b.presence
    assert a.node_id not in b.neighbors
    assert b.known_encryption_key(a.node_id) is None


def test_neighbor_infos_snapshot_and_query_prunes_expired():
    """`neighbor_infos` mirrors the Rust node's `neighbors`: live
    beacon neighbors sorted by node_id, snapshot copies, expired
    pruned by the query itself. `known_encryption_key` prunes too,
    as in the JavaScript and Rust nodes — a gone neighbor's key is
    forgotten even when no beacon round pruned it yet."""
    clock = FakeClock()
    _medium, a, b, c = make_chain()
    b.presence = NeighborTable(
        beacon_interval_s=10.0, missed_intervals=3, clock=clock
    )
    a.send_beacon()
    c.send_beacon()
    infos = b.neighbor_infos()
    assert [info.node_id for info in infos] == sorted(
        [a.node_id, c.node_id])
    assert {info.name for info in infos} == {a.identity.name, c.identity.name}
    # Snapshot copies: mutating an entry does not touch the table.
    infos[0].name = "forged"
    infos[0].reception.clear()
    fresh = b.neighbor_infos()
    assert all(info.name != "forged" for info in fresh)
    assert all(len(info.reception) == 1 for info in fresh)
    # Past expiry, the queries themselves prune: no explicit
    # prune_neighbors call, yet neither neighbor is listed as
    # current and the learned key is already forgotten.
    clock.advance(31.0)
    assert b.known_encryption_key(a.node_id) is None
    assert b.neighbor_infos() == []
    assert a.node_id not in b.neighbors


def test_heard_neighbors_query_lists_only_packet_heard_and_prunes():
    """`heard_neighbors` mirrors the JavaScript/Rust query: ids heard
    from directly by packet alone, sorted, expired pruned by the
    query itself. A beacon neighbor is not listed (it is in
    `neighbor_infos`), and an accepted beacon moves a heard sender
    out of the list. The plain `neighbors` set mixes both kinds."""
    clock = FakeClock()
    a = make_node("A")
    c = make_node("C")
    b = make_node(
        "B", presence=NeighborTable(
            beacon_interval_s=10.0, missed_intervals=3, clock=clock
        )
    )
    packet = a.send_text(b.node_id, "hi, no beacon")
    b.receive(packet.to_bytes(), from_node=a.node_id)
    packet_c = c.send_text(b.node_id, "hi too")
    b.receive(packet_c.to_bytes(), from_node=c.node_id)
    assert b.heard_neighbors() == sorted([a.node_id, c.node_id])
    assert b.neighbor_infos() == []
    # Snapshot: mutating the list does not touch the table.
    heard = b.heard_neighbors()
    heard.clear()
    assert b.heard_neighbors() == sorted([a.node_id, c.node_id])
    # An accepted beacon takes over a's entry: a leaves the heard
    # list and appears in neighbor_infos instead.
    b.receive(a.send_beacon().to_bytes(), from_node=a.node_id)
    assert b.heard_neighbors() == [c.node_id]
    assert [info.node_id for info in b.neighbor_infos()] == [a.node_id]
    # Past expiry the query itself prunes: no explicit
    # prune_neighbors call, yet nobody is listed as current.
    clock.advance(31.0)
    assert b.heard_neighbors() == []
    assert c.node_id not in b.neighbors


def test_packet_heard_neighbor_expires_by_silence():
    """A neighbor learned from a packet alone (no beacon) used to
    stay "current" forever: it was in neither the presence table
    nor any expiry, so the queued-send retry kept treating a
    long-gone peer as in range. It now expires on the same silence
    horizon as a beacon neighbor, and speaking again re-teaches it."""
    clock = FakeClock()
    a = make_node("A")
    b = make_node(
        "B", presence=NeighborTable(
            beacon_interval_s=10.0, missed_intervals=3, clock=clock
        )
    )
    packet = a.send_text(b.node_id, "hi, no beacon")
    b.receive(packet.to_bytes(), from_node=a.node_id)
    assert a.node_id in b.neighbors
    assert a.node_id not in b.presence
    clock.advance(20.0)
    assert b.prune_neighbors() == []
    assert a.node_id in b.neighbors
    clock.advance(11.0)
    assert b.prune_neighbors() == [a.node_id]
    assert a.node_id not in b.neighbors
    # Speaking again re-teaches it, with a fresh silence horizon.
    b.receive(packet.to_bytes(), from_node=a.node_id)
    assert a.node_id in b.neighbors
    clock.advance(20.0)
    assert b.prune_neighbors() == []
    assert a.node_id in b.neighbors


def test_packet_heard_neighbors_are_capped_oldest_silent_first():
    """Distinct packet senders with no beacons grew the neighbor
    set without bound (many fake identities, one valid packet
    each). Past the cap the longest-silent sender is forgotten;
    a sender that speaks again refreshes its place."""
    clock = FakeClock()
    a = make_node("A")
    b = make_node(
        "B",
        presence=NeighborTable(
            beacon_interval_s=10.0, missed_intervals=3, clock=clock
        ),
        max_heard_neighbors=3,
    )
    packet = a.send_text(b.node_id, "hi")
    senders = [f"{i:064x}" for i in range(5)]
    for sender in senders:
        b.receive(packet.to_bytes(), from_node=sender)
    assert b.neighbors == set(senders[2:])
    # The oldest survivor speaks again: it becomes the newest, so
    # the next new sender forgets the now-oldest instead of it.
    b.receive(packet.to_bytes(), from_node=senders[2])
    extra = f"{99:064x}"
    b.receive(packet.to_bytes(), from_node=extra)
    assert b.neighbors == {senders[2], senders[4], extra}
    with pytest.raises(ValueError):
        make_node("C", max_heard_neighbors=0)


def test_node_is_never_its_own_neighbor():
    """A relayed copy of this node's own packet, or an echoed copy
    of its own beacon, must not list it as its own neighbor."""
    _medium, a, _b, _c = make_chain()
    packet = a.send_text(a.node_id, "to myself")
    a.receive(packet.to_bytes(), from_node=a.node_id)
    assert a.node_id not in a.neighbors
    beacon = a.send_beacon()
    a.receive(beacon.to_bytes())
    assert a.node_id not in a.neighbors
    assert a.node_id not in a.presence


def test_expired_neighbor_message_goes_plaintext():
    clock = FakeClock()
    _medium, a, b, _c = make_chain()
    b.presence = NeighborTable(
        beacon_interval_s=10.0, missed_intervals=3, clock=clock
    )
    a.send_beacon()
    # While A is still listed, B encrypts to it automatically.
    packet = b.send_text(a.node_id, "secret while known")
    assert packet.payload.get("encrypted") is True
    clock.advance(31.0)
    b.prune_neighbors()
    # Once A expired, the key is gone and the message goes plaintext.
    packet2 = b.send_text(a.node_id, "still plaintext")
    assert packet2.payload.get("encrypted") is False


def test_counter_restart_with_newer_timestamp_accepted_immediately():
    # A node that restarts resets its counter to 1 (STOP/START in
    # the field test does exactly this). The signed timestamp is
    # newer than the last accepted beacon's, so the restarted node
    # is recognized at once instead of reading as a replay until
    # the old entry expires (up to 90 s of stale-then-gone neighbor).
    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    t0 = int(time.time() * 1_000_000)
    assert (
        table.update(Beacon.create(alice, counter=40, timestamp_us=t0))
        == "accepted"
    )
    clock.advance(1.0)
    restarted = Beacon.create(alice, counter=1, timestamp_us=t0 + 60_000_000)
    assert table.update(restarted) == "accepted"
    assert table.get(alice.node_id).counter == 1
    # The new incarnation then counts up normally.
    clock.advance(1.0)
    assert (
        table.update(
            Beacon.create(alice, counter=2, timestamp_us=t0 + 90_000_000)
        )
        == "accepted"
    )
    # And a beacon from the OLD incarnation is still a replay: its
    # timestamp is older than the last accepted one, even though
    # its counter is larger.
    clock.advance(1.0)
    assert (
        table.update(Beacon.create(alice, counter=41, timestamp_us=t0))
        == "replay"  # signed before the last accepted beacon
    )
    clock.advance(1.0)
    assert (
        table.update(Beacon.create(alice, counter=1, timestamp_us=t0))
        == "replay"
    )


def test_counter_restart_with_older_timestamp_waits_for_expiry():
    # A restart whose clock also went backwards cannot be told from
    # a replay — its beacons wait for the old entry to expire, as
    # before (at most one expiry period).
    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    t0 = int(time.time() * 1_000_000)
    assert (
        table.update(Beacon.create(alice, counter=5, timestamp_us=t0))
        == "accepted"
    )
    clock.advance(1.0)
    old_clock = Beacon.create(alice, counter=1, timestamp_us=t0 - 60_000_000)
    assert table.update(old_clock) == "replay"
    clock.advance(31.0)
    table.prune()
    assert table.update(old_clock) == "accepted"


def test_counter_restart_resets_link_quality_window():
    # The old incarnation's missed beacons say nothing about the
    # link after a restart: the reception window starts fresh.
    clock = FakeClock()
    table = _beacon_table(clock)
    alice = Identity.generate("Ana")
    t0 = int(time.time() * 1_000_000)
    for counter in (1, 2, 5):
        assert (
            table.update(
                Beacon.create(alice, counter=counter, timestamp_us=t0)
            )
            == "accepted"
        )
    assert table.link_quality(alice.node_id) == pytest.approx(3 / 5)
    clock.advance(1.0)
    assert (
        table.update(
            Beacon.create(alice, counter=1, timestamp_us=t0 + 60_000_000)
        )
        == "accepted"
    )
    assert table.link_quality(alice.node_id) == 1.0


# ---------------------------------------------------------------------------
# Forgery and replay
# ---------------------------------------------------------------------------

def test_forged_beacon_rejected():
    _medium, a, b, _c = make_chain()
    beacon = Beacon.create(a.identity, counter=1)
    forged = dataclasses.replace(beacon, name="Evil")
    b.receive(forged.to_bytes(), via="wifi-direct", from_node=a.node_id)
    assert a.node_id not in b.presence
    assert a.node_id not in b.neighbors


def test_forged_beacon_rejected_by_table():
    alice = Identity.generate("Ana")
    table = NeighborTable()
    forged = dataclasses.replace(Beacon.create(alice, counter=1), counter=2)
    assert table.update(forged) == "bad-signature"
    assert alice.node_id not in table


def test_replay_rejected():
    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    first = Beacon.create(alice, counter=1)
    assert table.update(first) == "accepted"
    clock.advance(1.0)
    # The exact same beacon again: a replay, not a refresh.
    assert table.update(first) == "replay"
    clock.advance(1.0)
    second = Beacon.create(alice, counter=2)
    assert table.update(second) == "accepted"
    clock.advance(1.0)
    # And the old one, after a newer one: still a replay.
    assert table.update(first) == "replay"
    assert table.get(alice.node_id).counter == 2


def test_captured_frames_from_two_incarnations_cannot_ping_pong():
    # Two captured signed frames of the same node: the old
    # incarnation's counter 100 signed 120 s ago, and the restarted
    # incarnation's counter 1 signed 60 s ago. Alternating them used
    # to keep a ghost neighbor alive far beyond the 90 s expiry: the
    # old frame won on its larger counter (its older timestamp was
    # ignored), then the new frame won back as a "restart" (lower
    # counter, newer timestamp), each refreshing last-seen. A beacon
    # signed before the last accepted one is now a replay whatever
    # its counter says. Times and counters here are literal: the
    # oracle is the scenario, not the code's own formula.
    clock = FakeClock()  # monotonic 1000.0
    table = NeighborTable(clock=clock)  # default expiry: 90 s
    alice = Identity.generate("Ana")
    now_us = int(time.time() * 1_000_000)
    old = Beacon.create(alice, counter=100, timestamp_us=now_us - 120_000_000)
    new = Beacon.create(alice, counter=1, timestamp_us=now_us - 60_000_000)
    assert table.update(new) == "accepted"
    clock.advance(30.0)
    assert table.update(old) == "replay"  # larger counter, older signature
    assert table.get(alice.node_id).counter == 1
    assert table.get(alice.node_id).last_seen == 1000.0  # not refreshed
    clock.advance(30.0)
    assert table.update(new) == "replay"  # no ping-pong back either
    assert table.get(alice.node_id).last_seen == 1000.0
    # 91 s of real silence since the only accepted beacon: gone,
    # although captured frames kept arriving in between.
    clock.advance(31.0)
    assert table.prune() == [alice.node_id]
    assert alice.node_id not in table

    # Control: an equal timestamp is not an older one — a growing
    # counter signed in the same microsecond is still accepted.
    clock = FakeClock()
    table = NeighborTable(clock=clock)
    assert (
        table.update(Beacon.create(alice, counter=1, timestamp_us=now_us - 60_000_000))
        == "accepted"
    )
    clock.advance(1.0)
    assert (
        table.update(Beacon.create(alice, counter=2, timestamp_us=now_us - 60_000_000))
        == "accepted"
    )
    assert table.get(alice.node_id).counter == 2

    # Control: a genuine restart (lower counter, newer timestamp)
    # is still accepted once, a later genuine beacon still counts
    # up from it, and the rejected old frame in between advanced
    # neither last-seen nor the rate limiter — the genuine beacon
    # arriving right after the replay is accepted, not rate-limited.
    clock = FakeClock()
    table = NeighborTable(clock=clock)
    assert table.update(old) == "accepted"
    clock.advance(1.0)
    assert table.update(new) == "accepted"  # the restart itself
    clock.advance(1.0)
    assert table.update(old) == "replay"
    later = Beacon.create(alice, counter=2, timestamp_us=now_us - 30_000_000)
    assert table.update(later) == "accepted"
    assert table.get(alice.node_id).counter == 2


def test_replay_at_node_level():
    _medium, a, b, _c = make_chain()
    raw = Beacon.create(a.identity, counter=1).to_bytes()
    b.receive(raw, via="wifi-direct", from_node=a.node_id)
    b.receive(raw, via="wifi-direct", from_node=a.node_id)
    assert len(b.presence) == 1
    assert b.presence.get(a.node_id).counter == 1


def test_future_timestamp_rejected():
    import time as _time

    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    far_future = int((_time.time() + 3600) * 1_000_000)
    beacon = Beacon.create(alice, counter=1, timestamp_us=far_future)
    assert table.update(beacon) == "future-timestamp"
    assert alice.node_id not in table


def test_future_beacon_sets_clock_warning_until_accepted():
    # A phone whose clock is an hour ahead never appears as a
    # neighbor here, while this phone appears normally on it:
    # discovery looks one-way with no radio cause. The rejection
    # must name the clock skew (last_beacon_warning) instead of
    # staying silent, and clear once that neighbor's beacon is
    # accepted again (the clock was fixed).
    node = Node(
        Identity.generate("here"),
        presence=NeighborTable(min_beacon_gap_s=0),
    )
    ahead = Identity.generate("ahead")
    future = Beacon.create(
        ahead, counter=1,
        timestamp_us=int((time.time() + 3600) * 1_000_000),
    )
    assert node.receive(future.to_bytes()) == "beacon"
    assert ahead.node_id not in node.presence
    assert "60 minutes ahead" in node.last_beacon_warning
    assert "automatic date and time" in node.last_beacon_warning
    # Clock fixed: the next beacon is accepted and clears it.
    fixed = Beacon.create(ahead, counter=2)
    assert node.receive(fixed.to_bytes()) == "beacon"
    assert ahead.node_id in node.presence
    assert node.last_beacon_warning == ""


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

def test_beacon_rate_limit():
    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    assert table.update(Beacon.create(alice, counter=1)) == "accepted"
    # A new beacon 0.1 s later: dropped before verification.
    clock.advance(0.1)
    assert table.update(Beacon.create(alice, counter=2)) == "rate-limited"
    assert table.get(alice.node_id).counter == 1
    # After the gap, the same beacon is accepted.
    clock.advance(0.5)
    assert table.update(Beacon.create(alice, counter=2)) == "accepted"
    assert table.get(alice.node_id).counter == 2


def test_forged_beacons_cannot_rate_limit_the_genuine_neighbor():
    """The rate-limiter clock only advances on an ACCEPTED beacon.

    It used to timestamp every frame before verification, keyed by
    the unauthenticated node_id in the frame — so a flood of forged
    beacons naming a victim (its public key is public) kept renewing
    the victim's rate-limit window and every genuine beacon landed
    inside it, suppressing discovery for as long as the flood lasted.
    Forged and replayed frames must change nothing."""
    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    assert table.update(Beacon.create(alice, counter=1)) == "accepted"
    genuine = Beacon.create(alice, counter=2)
    forged = dataclasses.replace(genuine, name="Mallory")
    # A forged flood naming Alice, faster than the 0.5 s gap: the
    # first forgery after the gap is verified and rejected, the
    # rest must not renew her window either.
    for _ in range(5):
        clock.advance(0.4)
        assert table.update(forged) in ("rate-limited", "bad-signature")
    # 2.0 s after the accepted beacon the genuine one is accepted,
    # although a forgery arrived 0.4 s ago.
    assert table.update(genuine) == "accepted"
    assert table.get(alice.node_id).counter == 2
    # A replay of the accepted beacon does not renew the window
    # either: the next genuine beacon only waits out the gap from
    # the accepted one, not from the replay.
    clock.advance(0.4)
    assert table.update(genuine) == "rate-limited"
    clock.advance(0.2)
    assert table.update(genuine) == "replay"
    assert table.update(Beacon.create(alice, counter=3)) == "accepted"


def test_beacon_rate_limit_at_node_level():
    _medium, a, b, _c = make_chain()
    a.send_beacon()  # counter 1: accepted by B
    a.send_beacon()  # counter 2, immediately after: rate-limited by B
    assert b.presence.get(a.node_id).counter == 1
    assert len(b.presence) == 1


def test_neighbor_table_max_size():
    clock = FakeClock()
    table = NeighborTable(
        beacon_interval_s=10.0, missed_intervals=3,
        max_neighbors=1, clock=clock,
    )
    first = Identity.generate("One")
    second = Identity.generate("Two")
    assert table.update(Beacon.create(first, counter=1)) == "accepted"
    clock.advance(1.0)
    assert table.update(Beacon.create(second, counter=1)) == "table-full"
    assert len(table) == 1


# ---------------------------------------------------------------------------
# Automatic E2EE: the first message to a discovered neighbor is encrypted
# ---------------------------------------------------------------------------

def test_auto_e2ee_after_discovery():
    _medium, a, b, c = make_chain()
    a.send_beacon()
    b.send_beacon()
    # A learned B's X25519 key from the beacon — no manual step.
    assert a.known_encryption_key(b.node_id) == (
        b.identity.encryption_public_key_bytes
    )
    packet = a.send_text(b.node_id, "meet at the shelter, bring water")
    assert packet.payload.get("encrypted") is True
    assert "text" not in packet.payload  # ciphertext only, no plaintext
    received = next(p for p in b.inbox if p.packet_id == packet.packet_id)
    assert b.decrypt_text(received) == "meet at the shelter, bring water"
    # A unicast to B is not relayed on to C at all — C never even sees
    # it. And a node that DOES handle an encrypted packet (as a relay
    # for a message to someone else) cannot read it: decryption with
    # the wrong key fails.
    assert not any(p.packet_id == packet.packet_id for p in c.inbox)
    to_c = a.send_text(
        c.node_id, "for C only",
        encrypt_to=c.identity.encryption_public_key_bytes,
    )
    assert to_c.payload.get("encrypted") is True
    with pytest.raises(Exception):
        b.decrypt_text(to_c)  # B relayed it, but cannot read it


def test_auto_e2ee_only_for_discovered_neighbors():
    _medium, a, b, c = make_chain()
    # No beacons: A knows nobody's key, so the message is plaintext
    # (signed, but readable) — exactly the v0.1 behavior.
    packet = a.send_text(c.node_id, "plaintext, no key known")
    assert packet.payload.get("encrypted") is False
    assert packet.payload.get("text") == "plaintext, no key known"


def test_manual_key_still_works():
    # The out-of-band key (v0.1) still works exactly as before, and it
    # wins over a beacon-learned key when both exist.
    _medium, a, b, _c = make_chain()
    packet = a.send_text(
        b.node_id, "manual key", encrypt_to=b.identity.encryption_public_key_bytes
    )
    assert packet.payload.get("encrypted") is True
    received = next(p for p in b.inbox if p.packet_id == packet.packet_id)
    assert b.decrypt_text(received) == "manual key"


def test_beacon_discovery_triggers_retry_of_stored_packet():
    # A sends to C while C is offline; B stores it. When C's beacon
    # arrives, B retries the stored packet — discovery wakes delivery.
    medium, a, b, c = make_chain()
    medium.set_online(c.node_id, False)
    packet = a.send_text(c.node_id, "waiting for you")
    assert packet.packet_id in b.store
    medium.set_online(c.node_id, True)
    c.send_beacon()
    assert any(p.packet_id == packet.packet_id for p in c.inbox)


# ---------------------------------------------------------------------------
# Background beaconing
# ---------------------------------------------------------------------------

def test_start_beaconing_discovers_neighbor():
    _medium, a, b, _c = make_chain()
    a.start_beaconing(interval_s=0.05)
    try:
        deadline = time.time() + 2.0
        while a.node_id not in b.presence and time.time() < deadline:
            time.sleep(0.02)
        assert a.node_id in b.presence
    finally:
        a.stop_beaconing()
    # Starting twice is a no-op (still one thread, no error).
    a.start_beaconing(interval_s=0.05)
    a.start_beaconing(interval_s=0.05)
    a.stop_beaconing()


def test_start_beaconing_announces_immediately_not_after_one_interval():
    # The first beacon must go out at start, not after one interval:
    # with the default 30 s interval a freshly started node used to be
    # undiscoverable for the first 30 s, and a radio link that formed
    # just after a scheduled beacon waited another whole interval.
    _medium, a, b, _c = make_chain()
    a.start_beaconing(interval_s=60)
    try:
        deadline = time.time() + 2.0
        while a.node_id not in b.presence and time.time() < deadline:
            time.sleep(0.02)
        assert a.node_id in b.presence
    finally:
        a.stop_beaconing()


def test_node_without_medium_beacon_is_harmless():
    # A node with no radio attached can still "send" a beacon: it goes
    # nowhere, but nothing crashes and the counter advances.
    node = Node(Identity.generate("Solo"))
    beacon = node.send_beacon()
    assert beacon.counter == 1
    assert beacon.verify()
    assert node.send_beacon().counter == 2


def test_beacon_rejects_trailing_bytes_and_indefinite_lengths():
    # Same frame rule as packets (SPEC section 2.2): a signed beacon
    # with junk appended, or rewritten as an indefinite-length map,
    # used to decode and verify here while Android rejected it.
    import cbor2

    beacon = Beacon.create(Identity.generate("A"), counter=1)
    raw = beacon.to_bytes()
    with pytest.raises(ValueError):
        Beacon.from_bytes(raw + b"\x00")
    assert not is_beacon(raw + b"\x00")
    data = cbor2.loads(raw)
    entries = b"".join(cbor2.dumps(k) + cbor2.dumps(v) for k, v in data.items())
    with pytest.raises(ValueError):
        Beacon.from_bytes(b"\xbf" + entries + b"\xff")


def test_stale_timestamp_rejected_and_changes_nothing():
    # Presence means now: a beacon signed an hour ago proves
    # nothing about who is in range now, so it is rejected as
    # stale — no neighbor entry, and the rate-limiter clock does
    # not advance either (the fresh beacon right after, inside the
    # minimum gap, is accepted instead of rate-limited).
    clock = FakeClock()
    table = _small_table(clock)
    alice = Identity.generate("Ana")
    stale = Beacon.create(
        alice, counter=1,
        timestamp_us=int((time.time() - 3600) * 1_000_000),
    )
    assert table.update(stale) == "stale-timestamp"
    assert alice.node_id not in table
    assert len(table) == 0
    fresh = Beacon.create(alice, counter=2)
    assert table.update(fresh) == "accepted"
    assert table.get(alice.node_id).counter == 2


def test_beacon_past_bound_299s_accepted_301s_stale():
    # The bound is 300 s: 299 s old is inside the clock-skew
    # allowance and accepted; 301 s old is beyond it and stale.
    # Offsets are literal microseconds from one captured now.
    alice = Identity.generate("Ana")
    now_us = int(time.time() * 1_000_000)
    inside_table = _small_table(FakeClock())
    inside = Beacon.create(
        alice, counter=1, timestamp_us=now_us - 299_000_000
    )
    assert inside_table.update(inside) == "accepted"
    assert alice.node_id in inside_table
    beyond_table = _small_table(FakeClock())
    beyond = Beacon.create(
        alice, counter=1, timestamp_us=now_us - 301_000_000
    )
    assert beyond_table.update(beyond) == "stale-timestamp"
    assert alice.node_id not in beyond_table


def test_stale_beacon_at_node_level_silent_no_neighbor_no_warning():
    # At the node, a stale beacon is a silent drop like a replay:
    # no neighbor, no learned key, and no clock warning (an old
    # frame is exactly what a replay looks like, so it must not
    # accuse the neighbor's clock). A fresh beacon after it is
    # accepted normally.
    node = Node(
        Identity.generate("here"),
        presence=NeighborTable(min_beacon_gap_s=0),
    )
    behind = Identity.generate("behind")
    stale = Beacon.create(
        behind, counter=1,
        timestamp_us=int((time.time() - 3600) * 1_000_000),
    )
    assert node.receive(stale.to_bytes()) == "beacon"
    assert behind.node_id not in node.presence
    assert behind.node_id not in node.neighbors
    assert node.known_encryption_key(behind.node_id) is None
    assert node.last_beacon_warning == ""
    fresh = Beacon.create(behind, counter=2)
    assert node.receive(fresh.to_bytes()) == "beacon"
    assert behind.node_id in node.presence
    assert node.last_beacon_warning == ""
