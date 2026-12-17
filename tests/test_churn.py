"""Tests for convergence under churn (scripts/measure_churn.py).

The v0.7 scale simulation was a static grid: all nodes online, no
one joins or leaves. These tests pin the churn behavior down: a
relay dies and the mesh must notice, retract, and route around the
hole — and a newcomer must join the routing. In the gap the flood
fallback covers the pairs whose live detour fits in the TTL that
remains (the hash chain cannot rewind the budget; at these sizes
the detours fit, at N=50 seed 23 one does not — see
tests/test_gap_diagnosis.py).
"""

from collections import deque

from scripts.measure_churn import (
    FakeClock,
    build_churn_network,
    converge,
    do_round,
    live_adj,
    pick_victim,
    run_churn,
    run_reach,
    send_pairs,
)
from scripts.scale_sim import bfs_distance, neighbor_map
import random


def test_convergence_reaches_optimal_in_about_diameter_rounds():
    """Reachability converges in 1 round (triggered updates); the
    metrics take about one round per hop of diameter to settle —
    not the 3 rounds the scale simulation used."""
    for n, seed in ((10, 11), (25, 11)):
        clock = FakeClock()
        medium, nodes = build_churn_network(n, seed, clock)
        adj = neighbor_map(medium, nodes)
        live = {node.node_id for node in nodes}
        diam = max(
            bfs_distance(adj, a, b)
            for a in live for b in live if a != b
        )
        result = converge(medium, nodes, adj, live, clock)
        assert result["rounds_to_reachable"] == 1
        assert result["rounds_to_optimal"] <= diam + 1
        assert result["rounds_to_optimal"] >= 2
        assert result["rounds_to_ttl_settled"] <= 5 + 1


def test_kill_relay_is_detected_and_routed_around():
    """Killing the busiest relay: it is detected (presence expiry),
    no live route goes via it afterwards, every live pair is
    routable again with optimal metrics, and delivery within TTL
    is complete after reconvergence."""
    result = run_churn(25, seed=11)
    # Detection is neighbor expiry: 90 s of silence = 3 beacon
    # intervals, pruned on the next round — 4 rounds (120 s).
    assert result["detect_rounds"] == 4
    assert result["reconverge_rounds_to_reachable"] <= 5
    assert result["reconverge_rounds_to_optimal"] <= 12
    assert result["after_delivered_within_ttl"] == result["after_within_ttl"]
    assert result["after_tx_per_delivered"] == result["after_oracle_hops"]


def test_gap_delivery_survives_the_kill():
    """Messages sent the moment the relay dies still arrive when the
    detour fits: the directed send to the dead next hop fails and
    the packet falls back to flooding at the TTL that remains.
    Delivery within TTL is complete in the gap at this size;
    the cost never drops below the route's (a flood instead of a
    route) — it can tie the oracle when the routed leg already
    covered the mesh and the flood adds no extra transmissions
    (duplicate suppression), so the bound is ``>=``, not ``>``:
    with the strict form the test failed intermittently
    (``2.625 > 2.625``) whenever the flood wasted nothing."""
    result = run_churn(25, seed=11)
    assert result["gap_delivered_within_ttl"] == result["gap_within_ttl"]
    # A flood can never beat the shortest path: every delivered
    # packet traverses at least its BFS distance in transmissions
    # (see send_pairs). It can tie the oracle — see the docstring —
    # so this is >=, not >.
    assert result["gap_tx_per_delivered"] >= result["gap_oracle_hops"]


def test_newcomer_joins_the_routing():
    """A node added at the edge routes both ways within a few
    rounds, and delivery including the newcomer is complete."""
    result = run_churn(25, seed=23)
    assert result["join_rounds"] <= 5
    assert result["join_delivered_within_ttl"] == result["join_within_ttl"]


def test_ttl5_delivery_is_complete_once_routes_settle():
    """With TTL-relevant routes settled, every within-TTL pair is
    delivered at the oracle cost — at 25 and 50 nodes. Overall
    delivery is lower only because some pairs are more than 5 hops
    apart (the topological ceiling, not a routing failure)."""
    for n, seed in ((25, 11), (50, 23)):
        result = run_reach(n, seed)
        assert result["delivered_within_ttl"] == result["within_ttl"]
        assert result["mean_tx_per_delivered"] == result["mean_oracle_hops"]
        assert result["rounds_to_ttl_settled"] <= 6


def test_churn_measurement_is_deterministic():
    """Same seed, same outcomes: delivery is complete in the gap and
    after reconvergence on every run. The timing (rounds, control
    frames) is NOT asserted exactly: node identities are random per
    run and competing route updates can arrive in a different order,
    so a route settles a round sooner or later (see the script
    docstring) — the tables average 3 seeds for that reason."""
    for _ in range(2):
        result = run_churn(10, seed=11)
        assert result["gap_delivered_within_ttl"] == result["gap_within_ttl"]
        assert result["after_delivered_within_ttl"] == result["after_within_ttl"]
        assert result["detect_rounds"] == 4
        assert 1 <= result["reconverge_rounds_to_optimal"] <= 12
        assert 1 <= result["join_rounds"] <= 5


def test_reach_measurement_is_deterministic():
    """Same seed, same outcomes for the reach measurement: delivery
    within TTL is complete at the oracle cost on every run (timing
    within bounds, not exact — see the test above)."""
    for _ in range(2):
        result = run_reach(25, seed=11)
        assert result["delivered_within_ttl"] == result["within_ttl"]
        assert result["mean_tx_per_delivered"] == result["mean_oracle_hops"]
        assert 2 <= result["rounds_to_ttl_settled"] <= 6


def _shortest_path(adj, order, src, dst):
    """One shortest path (BFS, canonical neighbor order — the same
    walk ``pick_victim`` uses, so the result is deterministic)."""
    prev = {src: None}
    queue = deque([src])
    while queue and dst not in prev:
        cur = queue.popleft()
        for nb in sorted(adj[cur], key=lambda nid: order[nid]):
            if nb not in prev:
                prev[nb] = cur
                queue.append(nb)
    if dst not in prev:
        return None
    path = [dst]
    while path[-1] != src:
        path.append(prev[path[-1]])
    return list(reversed(path))


def test_victim_is_a_real_relay():
    """The victim picked is on shortest paths: killing it must
    hurt at least one probe pair's route (otherwise the test would
    prove nothing about routing around a hole).

    Measured against the BFS oracle, not the live route tables:
    among equal-cost paths the tables may pick any next hop, and
    which one they pick depends on update arrival order (hash
    randomization), so counting live-table paths through the victim
    was nondeterministic — it passed under PYTHONHASHSEED 0 and 1
    and failed under 2 (2026-12-10). The live tables' behavior is
    covered by test_kill_relay_is_detected_and_routed_around.
    """
    clock = FakeClock()
    medium, nodes = build_churn_network(25, 11, clock)
    adj = neighbor_map(medium, nodes)
    live = {node.node_id for node in nodes}
    converge(medium, nodes, adj, live, clock)
    victim = pick_victim(nodes, adj)
    order = {node.node_id: i for i, node in enumerate(nodes)}
    rng = random.Random(11 * 1000 + 7)
    ids = [node.node_id for node in nodes]
    pairs = [tuple(rng.sample(ids, 2)) for _ in range(8)]
    via = sum(
        1
        for src, dst in pairs
        if (path := _shortest_path(adj, order, src, dst)) is not None
        and victim in path[1:]
    )
    assert via >= 1


def test_live_adj_excludes_the_dead_relay():
    """The live-subgraph oracle never routes through a dead node:
    after a kill, no shortest path in it mentions the victim."""
    clock = FakeClock()
    medium, nodes = build_churn_network(25, 11, clock)
    adj = neighbor_map(medium, nodes)
    victim = pick_victim(nodes, adj)
    live = {node.node_id for node in nodes} - {victim}
    adj_live = live_adj(adj, live)
    assert victim not in adj_live
    assert all(victim not in nbs for nbs in adj_live.values())
    # ... and the live subgraph stays connected.
    ids = list(live)
    assert all(
        bfs_distance(adj_live, a, b) is not None
        for a in ids for b in ids if a != b
    )
