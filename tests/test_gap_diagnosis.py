"""Tests for the gap diagnosis (scripts/diagnose_gap.py).

The v0.7 churn measurement left one open item: a message sent the
moment the busiest relay dies can be lost even though a live path
within TTL exists (18/19 within TTL at N=50 — the one loss is seed
23). These tests pin the diagnosis down.

Two findings, tested separately:

* **The mechanism is TTL exhaustion at the fallback** — a routed
  leg spends hops walking toward the dead relay, the flood fallback
  at its neighbor carries only the TTL that remains, and when the
  shortest live detour from there is longer than that, the copy
  reaches the destination with TTL 0 and the router drops it at the
  doorstep. That is tested deterministically on a hand-built 8-node
  topology that forces the geometry
  (``test_gap_mechanism_on_fixed_topology``).
* **The loss itself is intermittent** — on the N=50 seed-23 grid it
  happened in about half the runs with the same seed, before the
  v0.8 fix (see below). The cause is structural: at the node where
  the live detour diverges from the pre-kill route, the via-victim
  route and the detour tie exactly (both are 5 hops from the
  origin), and the route table (``rmp/routing.py``) keeps the
  first-arrived of two equal-metric routes. Arrival order varies
  per process — the simulated medium delivers a broadcast in set
  order (``rmp/transports.py``: ``reached`` is a set), and set order
  is hash-randomized — so in the runs where the origin's route
  avoids the victim the pair delivers, and where it goes via the
  victim it is lost, always by the same mechanism.

History: v0.8 closed the gap by restarting the fallback TTL to
DEFAULT_TTL — rewinding the hop budget. The TTL hash chain removed
that option for everyone, honest relay and attacker alike: the
earlier chain values that would prove a higher TTL were never
disclosed. The fallback now floods with the TTL that remains, so
the pair delivers only when the detour fits in it: on the fixed
topology the 3-hop routed leg leaves TTL 2 against a 3-hop detour
and the packet is lost one hop short, and the N=50 seed-23 grid
probe is 4/5 or 5/5 within TTL depending on which side of the
hash-randomized tie a process lands on, any loss mechanism
"ttl-exhausted".
That is the honest bound of a 5-hop budget, not a bug to paper
over; pairs whose detour fits (the route-avoids-victim side of the
tie, the smaller grids) still deliver.
"""

from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import NeighborTable
from rmp.routing import RouteTable
from rmp.transports import SimulatedMedium
from scripts.diagnose_gap import (
    GapTracer,
    _analyze_pair,
    _fallback_of,
    _shortest_live_path,
    diagnose_gap,
)
from scripts.measure_churn import (
    WIFI,
    FakeClock,
    converge,
    live_adj,
    route_path,
)
from scripts.scale_sim import bfs_distance, neighbor_map


def _build_fixed_topology():
    """Eight nodes placed so the gap loss is forced, not emergent:

    SRC - R1 - R2 - F - VIC - DST   (the 5-hop route, via the victim)
                  |           (the live detour is 5 hops too)
                  A - B -----/      SRC -> R1 -> R2 -> A -> B -> DST

    Coordinates (Wi-Fi range 100 m): the chain is 60 m per hop;
    A (170, 80) and B (260, 80) sit off the chain so that F cannot
    reach B directly (113 m) and A cannot reach DST directly
    (153 m) — the detour from F is exactly 3 hops (F -> A -> B ->
    DST), while the routed leg to F is 3 hops, so 3 + 3 = 6 > TTL 5:
    the copy runs out at B, one hop short of DST. At R2 the two 3-hop routes
    to DST tie (via F or via A) — the tie is resolved by
    advertisement order, F before A in creation order, so R2 routes
    via F deterministically (see the module docstring). A's own
    route to DST ties too (via VIC or via B, both 2 hops) — either
    way the copy still runs out one hop short.
    """
    clock = FakeClock()
    medium = SimulatedMedium(seed=23)
    positions = {
        "src": (0.0, 0.0),
        "r1": (60.0, 0.0),
        "r2": (120.0, 0.0),
        "f": (180.0, 0.0),
        "vic": (240.0, 0.0),
        "dst": (300.0, 0.0),
        "a": (170.0, 80.0),
        "b": (260.0, 80.0),
    }
    nodes = {}
    for name, (px, py) in positions.items():
        identity = Identity.generate(name)
        node = Node(
            identity,
            medium=medium,
            profiles=[WIFI],
            presence=NeighborTable(clock=clock, min_beacon_gap_s=0.0),
            route_table=RouteTable(identity.node_id, clock=clock),
        )
        medium.set_position(node.node_id, px, py)
        nodes[name] = node
    return clock, medium, nodes


def _run_fixed_scenario(want_via_victim: bool, max_tries: int = 12) -> dict:
    """Build the fixed topology until the pre-kill route resolves
    the wanted way, then kill the victim and send with tracing.

    The route tie at R2 (via F or via A, both 3 hops) is resolved
    by advertisement arrival order, which varies per process (the
    medium delivers a broadcast in set order — see the module
    docstring), so a single build resolves either way. Each build
    is ~0.2 s, so retrying is cheap; the mechanism assertions below
    only run on a build that resolved the wanted way.
    Returns the ``_analyze_pair`` diagnosis for the pair."""
    for _ in range(max_tries):
        clock, medium, nodes = _build_fixed_topology()
        node_list = list(nodes.values())
        adj = neighbor_map(medium, node_list)
        live = {node.node_id for node in node_list}
        src, dst, vic = nodes["src"], nodes["dst"], nodes["vic"]
        converge(medium, node_list, adj, live, clock)
        path = route_path(node_list, src.node_id, dst.node_id)
        assert path is not None and len(path) - 1 == 5
        if (vic.node_id in path[1:]) != want_via_victim:
            continue
        live.discard(vic.node_id)
        adj_live = live_adj(adj, live)
        assert bfs_distance(adj_live, src.node_id, dst.node_id) == 5
        medium.set_online(vic.node_id, False)
        medium.deliveries.clear()
        pair = {
            "src": src.node_id,
            "dst": dst.node_id,
            "live_dist": 5,
            "pre_kill_route": path,
            "route_via_victim": want_via_victim,
            "within_ttl": True,
        }
        with GapTracer(medium, node_list) as tracer:
            packet = src.send_text(dst.node_id, "churn probe")
            pair["packet_id"] = packet.packet_id
            pair["delivered"] = any(
                p.packet_id == packet.packet_id for p in dst.inbox
            )
        return _analyze_pair(pair, tracer, adj_live)
    raise AssertionError(
        f"route never resolved {'via' if want_via_victim else 'around'}"
        f" the victim in {max_tries} builds"
    )


def test_gap_mechanism_on_fixed_topology():
    """The honest arithmetic, deterministically: the routed leg
    spends 3 of the 5 TTL hops walking to the dead relay's neighbor,
    the flood fallback there carries the 2 hops that remain (the
    hash chain cannot be rewound to 5), and the 3-hop live detour
    does not fit — the copy ends at TTL 1 one hop short of the
    destination and is not transmitted further. Delivery only happens when the
    detour fits in the remaining TTL (see
    test_gap_delivery_when_route_avoids_victim)."""
    analysis = _run_fixed_scenario(want_via_victim=True)
    assert analysis["delivered"] is False
    assert analysis["mechanism"] == "ttl-exhausted"
    assert analysis["routed_hops"] == 3
    # The fallback tuple is (node, target, ttl_at_flood): the flood
    # carries the 2 hops that were left, not a restarted TTL 5.
    assert analysis["fallback"] is not None
    assert analysis["fallback"][2] == 2


def test_fallback_node_does_not_reflood_its_own_flood():
    """The fallback node floods exactly once, at the TTL that
    remains. Its own flood comes back through neighbors with at most
    that TTL, so dedup reads the returning copies as duplicates —
    no extra record is needed now that the fallback cannot raise
    the TTL above what the node itself processed."""
    analysis = _run_fixed_scenario(want_via_victim=True)
    assert analysis["delivered"] is False  # detour does not fit (above)
    fallback_node = analysis["fallback"][0]
    floods_from_fallback = [
        entry
        for entry in analysis["journey"]
        if entry[0] == "flood" and entry[1] == fallback_node
    ]
    assert len(floods_from_fallback) == 1
    assert floods_from_fallback[0][4] == 2


def test_gap_delivery_when_route_avoids_victim():
    """The other side of the tie: when the pre-kill route avoids
    the victim, the same pair delivers over the live 5-hop path —
    the kill costs nothing, because the packet never walks toward
    the dead relay."""
    analysis = _run_fixed_scenario(want_via_victim=False)
    assert analysis["delivered"] is True
    assert analysis["fallback"] is None
    assert analysis["routed_hops"] == 5
    assert analysis["tx"] == 5


def test_gap_is_bounded_by_remaining_ttl_on_the_grid():
    """On the N=50 seed-23 grid the loss was intermittent (about half
    the runs with the same seed — equal-cost routes tie-break by
    arrival order, see the module docstring): in the runs where the
    route went via the victim the pair was lost by TTL exhaustion.
    The v0.8 TTL restart hid that by rewinding the budget; with the
    hash chain the fallback floods at the remaining TTL. The tie
    itself is still resolved by hash-randomized arrival order, so a
    given process measures 4/5 (route via the victim) or 5/5 (route
    avoids it) — observed both ways on the same code, Dec/2026, after
    the exact-4 assertion this test used to carry failed on a 5/5
    process. What is invariant, and what this pins: at most the one
    diagnosed pair is lost, and when it is lost the mechanism is TTL
    exhaustion, fallback flood at TTL 2 against a longer detour.
    The loss itself is proven deterministically on the fixed
    topology above, where the tie is forced."""
    result = diagnose_gap(50, 23)
    assert result["gap_within_ttl"] == 5
    assert result["gap_delivered_within_ttl"] in (4, 5)
    assert len(result["lost_within_ttl"]) == (
        5 - result["gap_delivered_within_ttl"]
    )
    for lost in result["lost_within_ttl"]:
        assert lost["mechanism"] == "ttl-exhausted"
        assert lost["fallback"][2] == 2


def test_gap_delivery_is_complete_elsewhere():
    """Everywhere else the traced probe delivers within TTL — the
    loss is specific to N=50 seed 23, not a general gap failure.
    (Matches the measurement: 24/24 at N=25, 18/19 at N=50.)"""
    for n, seed in ((25, 11), (50, 11)):
        result = diagnose_gap(n, seed)
        assert result["lost_within_ttl"] == []
        assert (
            result["gap_delivered_within_ttl"]
            == result["gap_within_ttl"]
        )


def test_diagnosis_is_deterministic():
    """Same seed, same diagnosis: the delivery counts and the loss
    list do not change between runs at N=25."""
    first = diagnose_gap(25, 11)
    second = diagnose_gap(25, 11)
    assert (
        first["gap_delivered_within_ttl"]
        == second["gap_delivered_within_ttl"]
        == first["gap_within_ttl"]
        == second["gap_within_ttl"]
    )
    assert first["lost_within_ttl"] == second["lost_within_ttl"] == []


def test_fallback_of_finds_the_first_failed_directed_send():
    """The fallback point is the first directed send that reached
    nobody, and the flood that followed it from the same node —
    in start order, so a nested retransmission cannot be mistaken
    for the fallback."""
    txs = [
        (1, "directed", "a", "b", {"b"}, 5),
        (2, "directed", "b", "c", {"c"}, 4),
        (3, "directed", "c", "v", set(), 3),
        (4, "flood", "c", None, {"d", "e"}, 2),
        (5, "directed", "d", "c", {"c"}, 1),
    ]
    assert _fallback_of(txs) == ("c", "v", 2)
    # No failed directed send: no fallback (routed all the way).
    assert _fallback_of(txs[:2]) is None
    # A failed directed send with no flood after it: the node and
    # target are still reported, with no flood TTL.
    assert _fallback_of(txs[:3]) == ("c", "v", None)


def test_shortest_live_path():
    """BFS parent walk on the live graph (used for the detour)."""
    adj = {
        "a": {"b", "c"},
        "b": {"a", "d"},
        "c": {"a", "d"},
        "d": {"b", "c", "e"},
        "e": {"d"},
    }
    assert _shortest_live_path(adj, "a", "e") in (
        ["a", "b", "d", "e"],
        ["a", "c", "d", "e"],
    )
    assert _shortest_live_path(adj, "a", "a") == ["a"]
    assert _shortest_live_path(adj, "a", "zzz") is None
