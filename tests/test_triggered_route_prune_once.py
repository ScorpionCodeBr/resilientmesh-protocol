"""A triggered route advertisement prunes its destination map once,
not once per entry (response-speed round, Dec/2026).

The per-destination cap check used to rebuild the whole
destination-times map on every call, and one triggered advertisement
calls it for every entry at the filter and again per chunk. Both
factors sit inside the declared caps at once: neighbor expiry can
retract a full 1,024-route table in one advertisement, and 256
budgeted two-entry frames can record 512 destinations -- measured
in simulation at roughly 415 ms of CPU for an advertisement the
spent budget then suppressed whole, against roughly 44 ms with an
empty map (shared machine, indicative). The whole map is now pruned
once at the start of a triggered advertisement; the per-destination
check prunes only the destination it judges.

Oracles, none of them the code under test: the old whole-map rule
restated independently below and driven step by step beside the
node (same verdicts), a counting map proving one whole-map walk per
advertisement however many entries it carries, and the node's
actual emissions. Simulation only -- no radio claim.
"""

from __future__ import annotations

import hashlib
import random

from rmp.node import MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION, Node
from rmp.identity import Identity
from rmp.presence import NeighborTable
from rmp.routing import INFINITY_METRIC, decode_route_update


def _dest(i: int) -> str:
    return hashlib.sha256(f"dest-{i}".encode()).hexdigest()


def _node(clock_cell: list[float]) -> Node:
    return Node(
        Identity.generate("prune-once"),
        presence=NeighborTable(clock=lambda: clock_cell[0]),
    )


def test_destination_verdicts_match_the_old_whole_map_rule():
    """Step the node and an independent restatement of the old rule
    (rebuild the whole map, then count) through the same timeline of
    emissions, queries and clock moves: every verdict is the same,
    at the cap, past it, and as the window slides over old times."""
    clock = [1_000.0]
    node = _node(clock)
    window = node.control_frame_window_s
    oracle: dict[str, list[float]] = {}

    def old_allowed(destination: str) -> bool:
        cutoff = clock[0] - window
        kept_map = {
            dest: kept
            for dest, times in oracle.items()
            if (kept := [t for t in times if t > cutoff])
        }
        oracle.clear()
        oracle.update(kept_map)
        return (
            len(oracle.get(destination, ()))
            < MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION
        )

    rng = random.Random(20261218)
    destinations = [_dest(i) for i in range(12)]
    for _ in range(600):
        clock[0] += rng.choice([0.0, 0.0, 1.0, 7.0, 31.0, 61.0])
        destination = rng.choice(destinations)
        if rng.random() < 0.45:
            # An emission was recorded for it, exactly as a granted
            # triggered frame records its destinations.
            node._triggered_route_destination_times.setdefault(
                destination, []
            ).append(clock[0])
            oracle.setdefault(destination, []).append(clock[0])
        assert node._triggered_route_destination_allowed(
            destination
        ) == old_allowed(destination)
    # The cap itself, on a fresh destination: four inside the window
    # refuse, and the same four refuse nothing once they expire.
    capped = _dest(999)
    for _ in range(MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION):
        node._triggered_route_destination_times.setdefault(capped, []).append(
            clock[0]
        )
    assert not node._triggered_route_destination_allowed(capped)
    clock[0] += window + 1.0
    assert node._triggered_route_destination_allowed(capped)
    assert capped not in node._triggered_route_destination_times


def test_one_advertisement_walks_the_whole_map_once():
    """Structural, not a timing guess: however many entries a
    triggered advertisement carries, the destination map is walked
    whole exactly once. The old check walked it per entry at the
    filter and again per chunk."""
    clock = [1_000.0]
    node = _node(clock)

    class CountingMap(dict):
        walks = 0

        def items(self):
            CountingMap.walks += 1
            return super().items()

    node._triggered_route_destination_times = CountingMap(
        {_dest(i): [clock[0]] * 4 for i in range(512)}
    )
    # The aggregate budget is spent, so every frame is suppressed
    # and nothing is broadcast; the filter and the per-chunk
    # re-checks still run for all 1,024 entries.
    node._triggered_route_frame_times = [clock[0]] * node.triggered_route_budget
    entries = [
        (hashlib.sha256(f"entry-{i}".encode()).hexdigest(), INFINITY_METRIC, 1)
        for i in range(1_024)
    ]
    assert node._advertise_entries(entries, triggered=True) == 0
    assert CountingMap.walks == 1


def test_advertisement_prunes_expired_and_still_caps_live_destinations():
    """Emissions are the oracle: an expired unqueried destination
    leaves the map at the start of the next triggered advertisement
    (the bound the old per-entry rebuild kept), a destination at the
    cap inside the window is still filtered out, and a free one
    still goes out and is recorded."""
    clock = [1_000.0]
    node = _node(clock)
    expired, capped, free = _dest(1), _dest(2), _dest(3)
    node._triggered_route_destination_times = {
        expired: [clock[0] - node.control_frame_window_s - 1.0] * 4,
        capped: [clock[0]] * MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION,
    }
    sent = []
    node._broadcast_raw = lambda raw, label: sent.append(raw)
    frames = node._advertise_entries(
        [(capped, INFINITY_METRIC, 1), (free, INFINITY_METRIC, 1)],
        triggered=True,
    )
    assert frames == 1
    assert [e[0] for e in decode_route_update(sent[0]).entries] == [free]
    assert expired not in node._triggered_route_destination_times
    assert len(node._triggered_route_destination_times[capped]) == (
        MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION
    )
    assert node._triggered_route_destination_times[free] == [clock[0]]
    # A periodic (untriggered) advertisement is exempt as before:
    # it neither prunes nor records, and the capped destination
    # rides it.
    sent.clear()
    assert node._advertise_entries([(capped, 256, 1)]) == 1
    assert [e[0] for e in decode_route_update(sent[0]).entries] == [capped]
    assert len(node._triggered_route_destination_times[capped]) == (
        MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION
    )
