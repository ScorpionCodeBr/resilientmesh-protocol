"""Tests for the scale simulation (scripts/scale_sim.py) and for the
flooding behavior it measures (rmp/router.py).

The key regression: before the v0.7 TTL fix, a packet could be lost
even 1 hop from its source — a node that first heard it via a long
detour (TTL spent) remembered the dead copy and discarded the live
one as a duplicate. The scale simulation found it; these tests pin
the fixed behavior down.
"""

from scripts.measure_routed_fragments import run_size as run_fragment_size
from scripts.scale_sim import (
    SEEDS,
    bfs_distance,
    build_network,
    converge_routes,
    neighbor_map,
    run_size,
)


def test_build_network_is_connected():
    """The jittered grid stays connected at every size we simulate."""
    for n in (10, 25, 50):
        _medium, nodes = build_network(n, seed=11)
        adj = neighbor_map(_medium, nodes)
        ids = [node.node_id for node in nodes]
        for other in ids[1:]:
            assert bfs_distance(adj, ids[0], other) is not None


def test_routing_converges():
    """After beaconing + advertising, every node routes to every other."""
    for n in (10, 25):
        medium, nodes = build_network(n, seed=11)
        converge_routes(medium, nodes)
        ids = [node.node_id for node in nodes]
        for node in nodes:
            for other in ids:
                if other != node.node_id:
                    assert node.routes.lookup(other) is not None


def test_routed_cost_is_the_shortest_path():
    """A routed message costs the shortest path — not the flood.

    The scale simulation's whole point: routing must bring the cost
    down to the oracle (BFS hops), where flooding costs 5-25x that.
    """
    for n in (10, 25):
        for seed in (11, 23):
            result = run_size(n, seed=seed, routed=True)
            assert result["delivered"] > 0
            assert result["mean_tx_per_delivered"] == result["mean_oracle_hops"]
            flooded = run_size(n, seed=seed, routed=False)
            assert (
                result["mean_tx_per_delivered"]
                < flooded["mean_tx_per_delivered"]
            )


def test_routed_delivery_within_ttl_is_complete():
    """Routing keeps the 100% delivery within TTL 5 (same as flooding)."""
    for n in (10, 25):
        result = run_size(n, seed=11, routed=True)
        assert result["delivery_rate_within_ttl"] == 1.0


def test_routed_sim_is_deterministic():
    """Same seed, same numbers — the routed simulation is reproducible."""
    assert run_size(10, seed=11, routed=True) == run_size(10, seed=11, routed=True)


def test_routing_control_traffic_is_bounded():
    """Convergence costs a bounded number of small frames — it must
    not grow like the flood it replaces. At N=25, ~1,400 frames
    converge the mesh (each ~192 bytes); the flood it replaces would
    cost 24 transmissions per message, forever."""
    result = run_size(25, seed=11, routed=True)
    assert result["control_frames"] < 5_000
    # ... and the control traffic is a one-off: it does not grow with
    # the number of messages sent after convergence.
    assert result["control_frames"] < 250 * result["sent"]


def test_scale_sim_is_deterministic():
    """Same seed, same numbers — the simulation must be reproducible."""
    assert run_size(25, seed=11) == run_size(25, seed=11)


def test_delivery_within_ttl_is_complete():
    """Every pair within TTL 5 is delivered (the TTL-poisoning fix).

    Before the fix this failed randomly: pairs 1 hop apart were lost
    when a dead copy arrived first. Flooding with TTL 5 has no excuse
    to lose a pair 5 hops or fewer away on a lossless medium.
    """
    for n in (10, 50):
        for seed in (11, 23):
            result = run_size(n, seed=seed)
            assert result["delivery_rate_within_ttl"] == 1.0


def test_flooding_cost_grows_with_network_size():
    """One message costs more transmissions in a bigger mesh.

    Flooding relays through the whole 5-hop neighborhood, which grows
    with N; a routed message would cost only the path length.
    """
    small = run_size(10, seed=11)
    big = run_size(50, seed=11)
    assert big["mean_tx_per_sent"] > small["mean_tx_per_sent"]
    assert small["mean_tx_per_sent"] > small["mean_oracle_hops"]


def test_flooding_costs_more_than_shortest_path():
    """Flooding retransmits far more than the shortest path needs."""
    result = run_size(25, seed=23)
    assert result["delivered"] > 0
    assert result["mean_tx_per_delivered"] > result["mean_oracle_hops"]


def test_flooded_fragments_delivery_within_ttl_is_complete():
    """Flooded long texts within TTL 5 are all delivered (v0.8 fix).

    Before fragment versioning the flood lost 2–3 of the 18
    within-TTL pairs at 50 nodes: a reassembler mixed fragments of
    different TTL versions of the same packet, and a branch that
    reassembled a TTL-0 or TTL-1 mix died early. With each fragment
    carrying its version's TTL, the mix cannot happen, and a flooded
    500-character text reaches every pair within TTL 5 on a lossless
    medium — the same guarantee short packets already had.
    """
    for seed in SEEDS:
        result = run_fragment_size(50, seed=seed, routed=False)
        assert result["within_ttl"] > 0
        assert result["delivered_within_ttl"] == result["within_ttl"], (
            f"seed {seed}: flooded fragments lost "
            f"{result['within_ttl'] - result['delivered_within_ttl']} "
            f"of {result['within_ttl']} within-TTL pairs"
        )
