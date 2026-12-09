"""RMP convergence under churn + TTL-5 reach in larger networks.

Companion to ``scripts/scale_sim.py`` — same jittered grid, same
lossless Wi-Fi Direct, same seeds — but for the two v0.7 open items
``docs/ROUTING_AT_SCALE.md`` left unmeasured:

* **Churn.** The scale simulation is a static grid: all nodes online,
  no one joins or leaves. A real emergency mesh is not static —
  phones run out of battery, walk away, come back. This script kills
  the mesh's busiest relay mid-run and adds a new node at the edge,
  and measures, in advertisement rounds (one round = one 30 s beacon
  interval, the protocol's own clock — see ``rmp/routing.py``):
  how long the dead relay takes to be noticed (neighbor expiry is
  90 s of silence), how many rounds and control frames reconvergence
  costs, and whether messages sent *during* the gap still arrive
  (the flood fallback) and how much they cost.
* **TTL-5 reach.** Routing fixes cost, not reach: a pair more than 5
  hops apart is still undeliverable. The earlier measurement found
  delivery within TTL 5 is 100% at 10–100 nodes but 6/7 at 200 —
  because after 3 convergence rounds a 4-hop pair's route still
  advertised 6 hops. This script converges until every route a
  within-TTL pair needs is optimal (a route to a destination *d*
  hops away settles in about *d* rounds — one hop per periodic
  round, see SPEC section 4.7), and measures whether TTL-5 delivery
  is then complete at 25, 50, 100 and 200 nodes, and what fraction
  of random pairs is within 5 hops at all (the topological ceiling
  no routing can lift).

Method notes (read before quoting the numbers):

* Time is a shared fake clock (see ``tests/test_routing.py``): every
  node in a run shares one ``FakeClock``, advanced 30 s per round,
  so neighbor expiry (90 s) and route expiry (90 s) behave exactly
  as they would in real time, without waiting. Beacons are sent
  every round, so the detection delay below is in real beacon
  intervals, not in simulation artifacts.
* Control frames are counted as distinct ``route:`` packet_ids in
  the medium's delivery log since the phase started. The log is
  cleared between phases (see ``_reset_log``): at N=200 one round
  of full-table advertisements is ~20,000 frames, and the log
  records one row per node per frame — keeping it would exhaust
  memory before the measurement finished. Clearing only drops
  history, never protocol state.
* The N=200 rows are the expensive ones (a full-table round there
  is ~20,000 small frames); ``run_all`` runs each (size, seed) in
  its own process for N=200, the same precaution the scale
  simulation took.
* Determinism: the same seed gives the same topology and the same
  delivery outcomes. The *timing* (rounds to settle, control-frame
  counts) varies by ±1 round between runs with the same seed: node
  identities are random per run, and the order in which competing
  route updates arrive depends on them — so a route can settle one
  round sooner or later. The tables therefore average 3 seeds, and
  the tests assert the outcomes exactly and the timings within
  bounds, not exact timing equality.

Usage:
    python scripts/measure_churn.py            # churn (25, 50) + reach (25..200)
    python scripts/measure_churn.py --quick    # churn (25) + reach (25, 50), 1 seed
"""

from __future__ import annotations

import argparse
import math
import random
import statistics
import subprocess
import sys
from collections import deque
from pathlib import Path

# Allows running as `python scripts/measure_churn.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import NeighborTable
from rmp.routing import LINK_COST, RouteTable
from rmp.transports import SimulatedMedium, TransportProfile
from scripts.scale_sim import (
    SEEDS,
    bfs_distance,
    neighbor_map,
    transmissions_for,
)

# Lossless Wi-Fi Direct (same profile as the tests and the scale
# simulation): this measures routing convergence, not loss.
WIFI = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)

#: Seconds per advertisement round: one beacon interval (SPEC 4.4/4.7).
ROUND_S = 30.0

#: Most rounds any convergence phase may take (a diameter of ~20 hops
#: settles in ~20 rounds; 40 is a generous cap — hitting it means the
#: mesh did not converge, and the run fails loudly instead of looping).
MAX_ROUNDS = 40

#: Random pairs sent per probe round (same as the scale simulation).
PAIRS_PER_RUN = 8

CHURN_SIZES = (25, 50)
REACH_SIZES = (25, 50, 100, 200)


class FakeClock:
    """A controllable monotonic clock (seconds)."""

    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def build_churn_network(
    n: int, seed: int, clock: FakeClock
) -> tuple[SimulatedMedium, list[Node]]:
    """N nodes on a jittered grid (same layout as ``scale_sim``),
    all sharing one fake clock so expiry behaves in real time."""
    rng = random.Random(seed)
    cols = math.ceil(math.sqrt(n))
    medium = SimulatedMedium(seed=seed)
    nodes: list[Node] = []
    for i in range(n):
        identity = Identity.generate(f"n{i}")
        node = Node(
            identity,
            medium=medium,
            profiles=[WIFI],
            presence=NeighborTable(clock=clock, min_beacon_gap_s=0.0),
            route_table=RouteTable(identity.node_id, clock=clock),
        )
        col, row = i % cols, i // cols
        x = col * 60.0 + rng.uniform(-15.0, 15.0)
        y = row * 60.0 + rng.uniform(-15.0, 15.0)
        medium.set_position(node.node_id, x, y)
        nodes.append(node)
    return medium, nodes


def live_adj(adj: dict[str, set[str]], live: set[str]) -> dict[str, set[str]]:
    """The adjacency of the live subgraph only: a dead relay is not
    a hop. The BFS oracle must be computed on this after a kill —
    a shortest path through a dead node is not a route any live node
    can take, so demanding its metric would make reconvergence
    unachievable by construction."""
    return {
        nid: {nb for nb in neighbors if nb in live}
        for nid, neighbors in adj.items()
        if nid in live
    }


def diameter(adj: dict[str, set[str]]) -> int:
    """The network diameter in hops (BFS over all pairs)."""
    ids = list(adj)
    return max(
        bfs_distance(adj, a, b)
        for a in ids
        for b in ids
        if a != b
    )


def _all_pairs_routable(nodes: list[Node], live: set[str]) -> bool:
    """Every live node routes to every other live node."""
    return all(
        node.routes.lookup(other.node_id) is not None
        for node in nodes
        if node.node_id in live
        for other in nodes
        if other.node_id in live and other is not node
    )


def _routes_optimal(
    nodes: list[Node], adj: dict[str, set[str]], live: set[str],
    max_hops: int | None = None,
) -> bool:
    """Every live route's metric equals the shortest path (256/hop).

    With `max_hops`, only destinations within that many hops are
    checked — the routes a TTL-5 delivery actually needs. A route
    to a destination *d* hops away settles in about *d* rounds, so
    checking only TTL-relevant routes is what makes a 200-node run
    affordable: far destinations may still be settling while every
    deliverable pair already routes optimally.
    """
    by_id = {node.node_id: node for node in nodes}
    for src in live:
        for dst in live:
            if src == dst:
                continue
            dist = bfs_distance(adj, src, dst)
            if dist is None:
                return False
            if max_hops is not None and dist > max_hops:
                continue
            route = by_id[src].routes.lookup(dst)
            if route is None or route.metric != LINK_COST * dist:
                return False
    return True


def _route_frames(medium: SimulatedMedium, since: int) -> int:
    """Route-update frames sent since delivery-log index `since`:
    distinct ``route:`` packet_ids (one frame, one id)."""
    return len({
        rec.packet_id
        for rec in medium.deliveries[since:]
        if rec.packet_id.startswith("route:")
    })


def _reset_log(medium: SimulatedMedium) -> int:
    """Drop the delivery log (history only — no protocol state) and
    return the new log index (0). At N=200 one round is ~20,000
    frames × 200 log rows per frame; without this the log exhausts
    memory before the measurement finishes."""
    medium.deliveries.clear()
    return 0


def do_round(
    medium: SimulatedMedium, nodes: list[Node], live: set[str],
    clock: FakeClock,
) -> int:
    """One advertisement round: 30 s pass, every live node beacons
    (which prunes silent neighbors and retracts their routes) and
    then advertises its routes. Returns the route-update frames sent
    in this round."""
    mark = len(medium.deliveries)
    clock.advance(ROUND_S)
    for node in nodes:
        if node.node_id in live:
            node.send_beacon()
    for node in nodes:
        if node.node_id in live:
            node.advertise_routes()
    frames = _route_frames(medium, mark)
    # Drop the log each round: at N=200 one round is ~20,000 frames
    # x ~200 log rows per frame, and the log is history only — the
    # count above is all the measurement needs from it. Without this
    # the log grows to gigabytes over a convergence (OOM at N=200).
    medium.deliveries.clear()
    return frames


def converge(
    medium: SimulatedMedium, nodes: list[Node], adj: dict[str, set[str]],
    live: set[str], clock: FakeClock, max_hops: int | None = None,
    stop_when_ttl_settled: bool = False,
) -> dict:
    """Advertise rounds until every live pair is routable and every
    route that matters is optimal (see ``_routes_optimal``).
    Returns the rounds each milestone took and the control frames
    spent. Raises AssertionError when a milestone is not reached in
    MAX_ROUNDS — a mesh that does not converge is a finding, not a
    slow run.

    With `stop_when_ttl_settled` (and `max_hops` set), the loop stops
    as soon as the TTL-relevant routes are optimal — the far routes
    may still be settling, and `rounds_to_optimal` is then None.
    That is the affordable form for large networks: a 200-node mesh
    needs ~15 rounds for its farthest routes, but only ~5 for the
    routes a TTL-5 delivery uses."""
    rounds_to_reachable = None
    rounds_to_optimal = None
    rounds_to_ttl_settled = None
    control_frames = 0
    for rnd in range(1, MAX_ROUNDS + 1):
        control_frames += do_round(medium, nodes, live, clock)
        if rounds_to_reachable is None and _all_pairs_routable(nodes, live):
            rounds_to_reachable = rnd
        if rounds_to_ttl_settled is None and _routes_optimal(
            nodes, adj, live, max_hops=5
        ):
            rounds_to_ttl_settled = rnd
        if rounds_to_optimal is None and _routes_optimal(nodes, adj, live):
            rounds_to_optimal = rnd
        if stop_when_ttl_settled:
            if (
                rounds_to_reachable is not None
                and rounds_to_ttl_settled is not None
            ):
                break
        elif rounds_to_reachable is not None and rounds_to_optimal is not None:
            break
    if rounds_to_reachable is None:
        raise AssertionError("routes did not become reachable")
    if not stop_when_ttl_settled and rounds_to_optimal is None:
        raise AssertionError("route metrics did not settle to optimal")
    return {
        "rounds_to_reachable": rounds_to_reachable,
        "rounds_to_optimal": rounds_to_optimal,
        "rounds_to_ttl_settled": rounds_to_ttl_settled,
        "control_frames": control_frames,
    }


def route_path(
    nodes: list[Node], src_id: str, dst_id: str
) -> list[str] | None:
    """The route a packet from `src_id` to `dst_id` would take, by
    following next hops (None when no route, or a loop / dead end).
    Used to find pairs whose path goes through a given relay."""
    by_id = {node.node_id: node for node in nodes}
    path = [src_id]
    cur = src_id
    for _ in range(12):  # TTL 5 + slack: a real path is never this long
        if cur == dst_id:
            return path
        route = by_id[cur].routes.lookup(dst_id)
        if route is None:
            return None
        cur = route.next_hop
        if cur in path:
            return None  # loop: not a usable route
        path.append(cur)
    return None


def pick_victim(nodes: list[Node], adj: dict[str, set[str]]) -> str:
    """The busiest relay: the node on the most shortest paths
    (betweenness over all ordered pairs). Killing a leaf would
    prove nothing; killing this node is the worst realistic case —
    the mesh must route around the hole it leaves."""
    ids = [node.node_id for node in nodes]
    betweenness = {nid: 0 for nid in ids}
    # Canonical order for tie-breaking: the nodes' creation order
    # (their grid position), NOT the node_ids — the ids are random
    # per run, so sorting neighbors by id would pick a different
    # shortest path (and a different victim) on identical runs.
    order = {node.node_id: i for i, node in enumerate(nodes)}
    for src in ids:
        for dst in ids:
            if src == dst:
                continue
            # One shortest path (BFS parent walk): count the relays.
            prev = {src: None}
            queue = deque([src])
            while queue and dst not in prev:
                cur = queue.popleft()
                for nb in sorted(adj[cur], key=lambda nid: order[nid]):
                    if nb not in prev:
                        prev[nb] = cur
                        queue.append(nb)
            if dst not in prev:
                continue
            cur = prev[dst]
            while cur is not None and cur != src:
                betweenness[cur] += 1
                cur = prev[cur]
    return max(betweenness, key=lambda nid: betweenness[nid])


def send_pairs(
    medium: SimulatedMedium, nodes: list[Node], adj: dict[str, set[str]],
    rng: random.Random, count: int = PAIRS_PER_RUN,
    ids: list[str] | None = None,
) -> dict:
    """Send `count` random pairs through the real stack and measure
    delivery (overall and within TTL 5) and cost per delivered
    message, against the BFS oracle. `ids` restricts the endpoints
    (after a kill, only live nodes may send or receive — a dead node
    must not appear as an endpoint)."""
    if ids is None:
        ids = [node.node_id for node in nodes]
    by_id = {node.node_id: node for node in nodes}
    sent = delivered = 0
    within_ttl = delivered_within_ttl = 0
    tx_per_delivered: list[int] = []
    oracle_per_delivered: list[int] = []
    for _ in range(count):
        src, dst = rng.sample(ids, 2)
        dist = bfs_distance(adj, src, dst)
        assert dist is not None, "jittered grid must stay connected"
        packet = by_id[src].send_text(dst, "churn probe")
        tx = transmissions_for(medium, packet.packet_id)
        got_it = any(p.packet_id == packet.packet_id for p in by_id[dst].inbox)
        sent += 1
        if dist <= 5:
            within_ttl += 1
            if got_it:
                delivered_within_ttl += 1
        if got_it:
            delivered += 1
            tx_per_delivered.append(tx)
            oracle_per_delivered.append(dist)
    return {
        "sent": sent,
        "delivered": delivered,
        "within_ttl": within_ttl,
        "delivered_within_ttl": delivered_within_ttl,
        "delivery_rate_within_ttl": (
            delivered_within_ttl / within_ttl if within_ttl else 1.0
        ),
        "mean_tx_per_delivered": (
            statistics.fmean(tx_per_delivered) if tx_per_delivered else 0.0
        ),
        "mean_oracle_hops": (
            statistics.fmean(oracle_per_delivered) if oracle_per_delivered else 0.0
        ),
    }


def run_churn(n: int, seed: int) -> dict:
    """One network, one seed: converge, kill the busiest relay,
    measure the gap and the reconvergence, then add a node at the
    edge and measure the join. Returns the measured aggregates."""
    clock = FakeClock()
    medium, nodes = build_churn_network(n, seed, clock)
    adj = neighbor_map(medium, nodes)
    live = {node.node_id for node in nodes}
    net_diameter = diameter(adj)

    # Phase 0 — converge from scratch.
    converged = converge(medium, nodes, adj, live, clock)
    _reset_log(medium)

    # Phase 1 — kill the busiest relay.
    victim = pick_victim(nodes, adj)
    by_id = {node.node_id: node for node in nodes}
    # Pairs whose pre-kill route went through the victim: the ones
    # the kill hurts most (counted before the kill, routes are live).
    rng = random.Random(seed * 1000 + 7)
    ids = [node.node_id for node in nodes]
    probe_pairs = [tuple(rng.sample(ids, 2)) for _ in range(PAIRS_PER_RUN)]
    via_victim = sum(
        1
        for src, dst in probe_pairs
        if (path := route_path(nodes, src, dst)) is not None
        and victim in path[1:]
    )
    medium.set_online(victim, False)
    live.discard(victim)
    # The oracle after a kill is the live subgraph: paths through
    # the dead relay are not routes anyone can take (see live_adj).
    adj_live = live_adj(adj, live)
    live_ids = [node.node_id for node in nodes if node.node_id in live]
    # Gap probe: messages sent the moment the relay dies, before
    # anyone notices — the flood fallback is all that can save them.
    gap_rng = random.Random(seed * 1000 + 99)
    gap = send_pairs(medium, nodes, adj_live, gap_rng, ids=live_ids)
    # Reconvergence: rounds until the victim is gone from every
    # presence table and no route goes via it (detection), then
    # until every live pair is routable again and optimal.
    mark = _reset_log(medium)
    rounds_to_detect = None
    rounds_to_reachable = None
    rounds_to_optimal = None
    reconverge_frames = 0
    for rnd in range(1, MAX_ROUNDS + 1):
        reconverge_frames += do_round(medium, nodes, live, clock)
        if rounds_to_detect is None and not any(
            victim in node.presence
            or any(
                r.next_hop == victim
                for r in node.routes.all_routes()
            )
            for node in nodes
            if node.node_id in live
        ):
            rounds_to_detect = rnd
        if rounds_to_reachable is None and _all_pairs_routable(nodes, live):
            rounds_to_reachable = rnd
        if rounds_to_optimal is None and _routes_optimal(nodes, adj_live, live):
            rounds_to_optimal = rnd
        if (
            rounds_to_detect is not None
            and rounds_to_reachable is not None
            and rounds_to_optimal is not None
        ):
            break
    if rounds_to_detect is None:
        raise AssertionError("dead relay was never detected")
    if rounds_to_reachable is None:
        raise AssertionError("mesh did not become reachable after the kill")
    if rounds_to_optimal is None:
        raise AssertionError("metrics did not re-settle after the kill")
    _reset_log(medium)
    after_rng = random.Random(seed * 1000 + 123)
    after = send_pairs(medium, nodes, adj_live, after_rng, ids=live_ids)

    # Phase 2 — a new node joins at the east edge.
    cols = math.ceil(math.sqrt(n))
    rows = math.ceil(n / cols)
    identity = Identity.generate("newcomer")
    newcomer = Node(
        identity,
        medium=medium,
        profiles=[WIFI],
        presence=NeighborTable(clock=clock, min_beacon_gap_s=0.0),
        route_table=RouteTable(identity.node_id, clock=clock),
    )
    medium.set_position(
        newcomer.node_id, cols * 60.0, (rows // 2) * 60.0
    )
    nodes.append(newcomer)
    adj = neighbor_map(medium, nodes)
    live.add(newcomer.node_id)
    adj_live = live_adj(adj, live)
    live_ids = [node.node_id for node in nodes if node.node_id in live]
    mark = _reset_log(medium)
    rounds_to_join = None
    join_frames = 0
    for rnd in range(1, MAX_ROUNDS + 1):
        join_frames += do_round(medium, nodes, live, clock)
        if _all_pairs_routable(nodes, live) and _routes_optimal(
            nodes, adj_live, live
        ):
            rounds_to_join = rnd
            break
    if rounds_to_join is None:
        raise AssertionError("newcomer never joined the routing")
    join_delivery = send_pairs(
        medium, nodes, adj_live, random.Random(seed * 1000 + 321),
        ids=live_ids,
    )

    return {
        "n": n,
        "seed": seed,
        "diameter": net_diameter,
        "converge_rounds_to_reachable": converged["rounds_to_reachable"],
        "converge_rounds_to_optimal": converged["rounds_to_optimal"],
        "converge_rounds_to_ttl_settled": converged["rounds_to_ttl_settled"],
        "converge_control_frames": converged["control_frames"],
        "victim_probe_pairs_via_victim": via_victim,
        "gap_delivered": gap["delivered"],
        "gap_sent": gap["sent"],
        "gap_within_ttl": gap["within_ttl"],
        "gap_delivered_within_ttl": gap["delivered_within_ttl"],
        "gap_tx_per_delivered": gap["mean_tx_per_delivered"],
        "gap_oracle_hops": gap["mean_oracle_hops"],
        "detect_rounds": rounds_to_detect,
        "reconverge_rounds_to_reachable": rounds_to_reachable,
        "reconverge_rounds_to_optimal": rounds_to_optimal,
        "reconverge_control_frames": reconverge_frames,
        "after_delivered": after["delivered"],
        "after_sent": after["sent"],
        "after_within_ttl": after["within_ttl"],
        "after_delivered_within_ttl": after["delivered_within_ttl"],
        "after_tx_per_delivered": after["mean_tx_per_delivered"],
        "after_oracle_hops": after["mean_oracle_hops"],
        "join_rounds": rounds_to_join,
        "join_control_frames": join_frames,
        "join_delivered_within_ttl": join_delivery["delivered_within_ttl"],
        "join_within_ttl": join_delivery["within_ttl"],
    }


def run_reach(n: int, seed: int) -> dict:
    """One network, one seed: converge until the TTL-relevant routes
    are optimal, then measure TTL-5 delivery and the topological
    ceiling (the fraction of random pairs within 5 hops at all)."""
    clock = FakeClock()
    medium, nodes = build_churn_network(n, seed, clock)
    adj = neighbor_map(medium, nodes)
    live = {node.node_id for node in nodes}
    net_diameter = diameter(adj)
    # Topological ceiling: 400 random pairs, BFS distance only — no
    # protocol involved, so this is the reach no routing can lift.
    rng = random.Random(seed * 1000 + 5)
    ids = [node.node_id for node in nodes]
    topo_within = 0
    for _ in range(400):
        a, b = rng.sample(ids, 2)
        dist = bfs_distance(adj, a, b)
        if dist is not None and dist <= 5:
            topo_within += 1
    converged = converge(
        medium, nodes, adj, live, clock,
        max_hops=5, stop_when_ttl_settled=True,
    )
    _reset_log(medium)
    probes = send_pairs(
        medium, nodes, adj, random.Random(seed * 1000 + 7)
    )
    return {
        "n": n,
        "seed": seed,
        "diameter": net_diameter,
        "topo_pairs_within_ttl": topo_within,
        "topo_pairs_sampled": 400,
        "rounds_to_reachable": converged["rounds_to_reachable"],
        "rounds_to_ttl_settled": converged["rounds_to_ttl_settled"],
        "control_frames": converged["control_frames"],
        "sent": probes["sent"],
        "delivered": probes["delivered"],
        "within_ttl": probes["within_ttl"],
        "delivered_within_ttl": probes["delivered_within_ttl"],
        "delivery_rate_within_ttl": probes["delivery_rate_within_ttl"],
        "mean_tx_per_delivered": probes["mean_tx_per_delivered"],
        "mean_oracle_hops": probes["mean_oracle_hops"],
    }


def _run_reach_subprocess(n: int, seed: int) -> dict:
    """Run one (size, seed) reach measurement in its own process
    (memory: a full-table round at N=200 is ~20,000 frames; the
    delivery log alone would exhaust the VM if several sizes shared
    one process — see ``_reset_log``)."""
    out = subprocess.run(
        [
            sys.executable, "-c",
            "import json, sys; sys.path.insert(0, '.');"
            "from scripts.measure_churn import run_reach;"
            f"print(json.dumps(run_reach({n}, {seed})))",
        ],
        cwd=str(Path(__file__).resolve().parent.parent),
        capture_output=True, text=True, check=True,
    )
    import json as _json
    return _json.loads(out.stdout.strip().splitlines()[-1])


def run_all(churn_sizes=CHURN_SIZES, reach_sizes=REACH_SIZES, seeds=SEEDS) -> dict:
    """Churn at the small sizes, reach at all sizes (N=200 in
    subprocesses). Returns {"churn": [...], "reach": [...]} with one
    row per size (averaged over the seeds where an average makes
    sense; counts are summed)."""
    churn_rows = []
    for n in churn_sizes:
        runs = [run_churn(n, seed) for seed in seeds]
        churn_rows.append(_average_churn(n, runs))
        print(f"[progress] churn N={n} done", flush=True)
    reach_rows = []
    for n in reach_sizes:
        if n >= 200:
            runs = [_run_reach_subprocess(n, seed) for seed in seeds]
        else:
            runs = [run_reach(n, seed) for seed in seeds]
        reach_rows.append(_average_reach(n, runs))
        print(f"[progress] reach N={n} done", flush=True)
    return {"churn": churn_rows, "reach": reach_rows}


def _average_churn(n: int, runs: list[dict]) -> dict:
    return {
        "n": n,
        "diameter": statistics.fmean(r["diameter"] for r in runs),
        "converge_rounds_to_reachable": statistics.fmean(
            r["converge_rounds_to_reachable"] for r in runs
        ),
        "converge_rounds_to_optimal": statistics.fmean(
            r["converge_rounds_to_optimal"] for r in runs
        ),
        "converge_rounds_to_ttl_settled": statistics.fmean(
            r["converge_rounds_to_ttl_settled"] for r in runs
        ),
        "converge_control_frames": statistics.fmean(
            r["converge_control_frames"] for r in runs
        ),
        "gap_delivered": sum(r["gap_delivered"] for r in runs),
        "gap_sent": sum(r["gap_sent"] for r in runs),
        "gap_delivered_within_ttl": sum(
            r["gap_delivered_within_ttl"] for r in runs
        ),
        "gap_within_ttl": sum(r["gap_within_ttl"] for r in runs),
        "gap_tx_per_delivered": statistics.fmean(
            r["gap_tx_per_delivered"] for r in runs if r["gap_delivered"]
        ),
        "gap_oracle_hops": statistics.fmean(
            r["gap_oracle_hops"] for r in runs if r["gap_delivered"]
        ),
        "detect_rounds": statistics.fmean(r["detect_rounds"] for r in runs),
        "reconverge_rounds_to_reachable": statistics.fmean(
            r["reconverge_rounds_to_reachable"] for r in runs
        ),
        "reconverge_rounds_to_optimal": statistics.fmean(
            r["reconverge_rounds_to_optimal"] for r in runs
        ),
        "reconverge_control_frames": statistics.fmean(
            r["reconverge_control_frames"] for r in runs
        ),
        "after_delivered_within_ttl": sum(
            r["after_delivered_within_ttl"] for r in runs
        ),
        "after_within_ttl": sum(r["after_within_ttl"] for r in runs),
        "after_tx_per_delivered": statistics.fmean(
            r["after_tx_per_delivered"] for r in runs if r["after_delivered"]
        ),
        "after_oracle_hops": statistics.fmean(
            r["after_oracle_hops"] for r in runs if r["after_delivered"]
        ),
        "join_rounds": statistics.fmean(r["join_rounds"] for r in runs),
        "join_control_frames": statistics.fmean(
            r["join_control_frames"] for r in runs
        ),
        "join_delivered_within_ttl": sum(
            r["join_delivered_within_ttl"] for r in runs
        ),
        "join_within_ttl": sum(r["join_within_ttl"] for r in runs),
    }


def _average_reach(n: int, runs: list[dict]) -> dict:
    delivered_runs = [r for r in runs if r["delivered"] > 0]
    return {
        "n": n,
        "diameter": statistics.fmean(r["diameter"] for r in runs),
        "topo_within_ttl_rate": statistics.fmean(
            r["topo_pairs_within_ttl"] / r["topo_pairs_sampled"] for r in runs
        ),
        "rounds_to_reachable": statistics.fmean(
            r["rounds_to_reachable"] for r in runs
        ),
        "rounds_to_ttl_settled": statistics.fmean(
            r["rounds_to_ttl_settled"] for r in runs
        ),
        "control_frames": statistics.fmean(r["control_frames"] for r in runs),
        "sent": sum(r["sent"] for r in runs),
        "delivered": sum(r["delivered"] for r in runs),
        "within_ttl": sum(r["within_ttl"] for r in runs),
        "delivered_within_ttl": sum(r["delivered_within_ttl"] for r in runs),
        "delivery_rate_within_ttl": (
            sum(r["delivered_within_ttl"] for r in runs)
            / sum(r["within_ttl"] for r in runs)
            if sum(r["within_ttl"] for r in runs) else 1.0
        ),
        "mean_tx_per_delivered": statistics.fmean(
            r["mean_tx_per_delivered"] for r in delivered_runs
        ) if delivered_runs else 0.0,
        "mean_oracle_hops": statistics.fmean(
            r["mean_oracle_hops"] for r in delivered_runs
        ) if delivered_runs else 0.0,
    }


def _print_churn_table(rows: list[dict]) -> None:
    print("Convergence under churn — kill the busiest relay, add a node")
    print("Jittered grid, ~8 neighbors/node, lossless Wi-Fi Direct, TTL 5.")
    print("One round = one 30 s beacon interval. Each row averages 3 seeds.")
    print()
    print(
        f"{'nodes':>6} {'diam':>5} {'conv':>5} {'opt':>4} "
        f"{'gap deliv':>10} {'gap tx':>7} {'detect':>7} "
        f"{'reconv':>7} {'after':>10} {'join':>5}"
    )
    for r in rows:
        print(
            f"{r['n']:>6} {r['diameter']:>5.1f} "
            f"{r['converge_rounds_to_reachable']:>5.1f} "
            f"{r['converge_rounds_to_optimal']:>4.1f} "
            f"{r['gap_delivered_within_ttl']}/{r['gap_within_ttl']:<8} "
            f"{r['gap_tx_per_delivered']:>7.1f} "
            f"{r['detect_rounds']:>7.1f} "
            f"{r['reconverge_rounds_to_optimal']:>7.1f} "
            f"{r['after_delivered_within_ttl']}/{r['after_within_ttl']:<8} "
            f"{r['join_rounds']:>5.1f}"
        )
    print()
    print("Reading: 'conv'/'opt' are rounds to reachability / to optimal")
    print("metrics from scratch; 'gap deliv' is within-TTL delivery of")
    print("messages sent the moment the relay dies (flood fallback);")
    print("'detect' is rounds until no live node mentions the dead")
    print("relay; 'reconv' is rounds until metrics are optimal again;")
    print("'after' is within-TTL delivery after reconvergence; 'join'")
    print("is rounds until a newcomer at the edge routes both ways.")
    print()


def _print_reach_table(rows: list[dict]) -> None:
    print("TTL-5 reach — settled routes (TTL-relevant routes optimal)")
    print("Same grid, same seeds. 'topo' is the fraction of random")
    print("pairs within 5 hops at all (BFS): the ceiling no routing")
    print("can lift. 'ttl-settled' is rounds until every route a")
    print("within-TTL pair needs is optimal.")
    print()
    print(
        f"{'nodes':>6} {'diam':>5} {'topo<=5':>8} {'reach':>6} "
        f"{'ttl-settled':>11} {'delivered':>10} {'deliv<=TTL':>10} "
        f"{'tx/deliv':>9} {'oracle':>7}"
    )
    for r in rows:
        print(
            f"{r['n']:>6} {r['diameter']:>5.1f} "
            f"{r['topo_within_ttl_rate']:>7.0%} "
            f"{r['rounds_to_reachable']:>6.1f} "
            f"{r['rounds_to_ttl_settled']:>11.1f} "
            f"{r['delivered']}/{r['sent']:<8} "
            f"{r['delivery_rate_within_ttl']:>9.0%} "
            f"{r['mean_tx_per_delivered']:>9.1f} "
            f"{r['mean_oracle_hops']:>7.1f}"
        )
    print()
    print("Reading: overall delivery falls as the mesh grows because")
    print("random pairs end up more than 5 hops apart (the 'topo'")
    print("column) — routing cannot fix that. Within TTL 5, delivery")
    print("is complete once the TTL-relevant routes have settled; the")
    print("earlier 6/7 at N=200 was unsettled metrics, not TTL.")
    print("See docs/ROUTING_AT_SCALE.md for the full evaluation.")
    print()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true",
                        help="churn (25) + reach (25, 50), 1 seed")
    args = parser.parse_args()
    if args.quick:
        results = run_all(
            churn_sizes=(25,), reach_sizes=(25, 50), seeds=(11,),
        )
    else:
        results = run_all()
    print("RMP convergence under churn + TTL-5 reach (v0.7)")
    print()
    _print_churn_table(results["churn"])
    _print_reach_table(results["reach"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
