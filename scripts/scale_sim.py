"""RMP scale simulation: what does controlled flooding cost as the mesh grows?

This is the v0.7 "routing at scale" evaluation (see ROADMAP.md and
docs/ROUTING_AT_SCALE.md). It answers one question with measured numbers,
using the real protocol code — not a model of it:

    For a mesh of N nodes, how many radio transmissions does one
    unicast message cost under controlled flooding, and how does that
    compare with the cheapest possible routing (the shortest path)?

Method (deterministic, seeded):
* Nodes sit on a jittered grid (60 m spacing, +/-15 m jitter) with a
  100 m Wi-Fi Direct range, so every node has ~8 neighbors and the
  graph is always connected; the area grows with N, so the density
  stays constant — the honest way to scale a mesh.
* The profile is lossless Wi-Fi Direct on purpose: this measures
  routing overhead, not loss (loss is covered by the v0.4 tests).
* Each run sends one short text between random node pairs through the
  real Node/Router/SimulatedMedium stack (signatures verified,
  deduplication, TTL 5 — the protocol's real limits apply).
* The "routed" column is the shortest path (BFS) on the same topology:
  the lower bound any routing protocol could achieve. A real protocol
  also pays control traffic (hellos, route updates), which the oracle
  omits — so the oracle understates a real protocol's cost and the
  gap below is the *maximum* saving routing could offer.
* Routed mode (v0.7): nodes first beacon and exchange signed route
  updates until every node routes to every other node (Babel-inspired
  distance-vector, SPEC section 4.7), then the same pairs are sent.
  Route-update frames are counted separately as control traffic, so
  the saving is net of what routing itself costs to converge. Beacons
  are NOT counted: they already existed in v0.5 and both modes pay
  them.

Usage:
    python scripts/scale_sim.py
"""

from __future__ import annotations

import math
import random
import statistics
import sys
from collections import deque
from pathlib import Path

# Allows running as `python scripts/scale_sim.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.identity import Identity
from rmp.node import Node
from rmp.transports import SimulatedMedium, TransportProfile

# Lossless Wi-Fi Direct (same profile as the tests): routing overhead
# only, no loss noise.
WIFI = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)

SPACING_M = 60.0      # grid spacing; 100 m range => ~8 neighbors per node
JITTER_M = 15.0       # random displacement, keeps the grid connected
PAIRS_PER_RUN = 8     # random source/destination pairs per (size, seed)
SEEDS = (11, 23, 37)
SIZES = (10, 25, 50, 100, 200)


def build_network(n: int, seed: int) -> tuple[SimulatedMedium, list[Node]]:
    """N nodes on a jittered grid, all online, density held constant.

    Grid spacing 60 m with +/-15 m jitter: orthogonal neighbors are at
    most 90 m apart (always in range), diagonals at most ~106 m (usually
    in range), so the graph is connected and each node sees ~8 neighbors.
    """
    rng = random.Random(seed)
    cols = math.ceil(math.sqrt(n))
    medium = SimulatedMedium(seed=seed)
    nodes: list[Node] = []
    for i in range(n):
        node = Node(Identity.generate(f"n{i}"), medium=medium, profiles=[WIFI])
        col, row = i % cols, i // cols
        x = col * SPACING_M + rng.uniform(-JITTER_M, JITTER_M)
        y = row * SPACING_M + rng.uniform(-JITTER_M, JITTER_M)
        medium.set_position(node.node_id, x, y)
        nodes.append(node)
    return medium, nodes


def neighbor_map(medium: SimulatedMedium, nodes: list[Node]) -> dict[str, set[str]]:
    """Adjacency of the radio graph: who is within range of whom."""
    return {
        node.node_id: set(medium.neighbors_of(node.node_id, WIFI))
        for node in nodes
    }


def bfs_distance(adj: dict[str, set[str]], src: str, dst: str) -> int | None:
    """Shortest path in hops between two nodes (None if disconnected)."""
    if src == dst:
        return 0
    seen = {src}
    queue = deque([(src, 0)])
    while queue:
        cur, dist = queue.popleft()
        for nb in adj[cur]:
            if nb == dst:
                return dist + 1
            if nb not in seen:
                seen.add(nb)
                queue.append((nb, dist + 1))
    return None


def transmissions_for(medium: SimulatedMedium, packet_id: str) -> int:
    """How many times the medium transmitted this packet.

    Each transmit() call records one row per node in range, all sharing
    the same sender, so the distinct senders are the transmissions.
    """
    return len({
        rec.from_node for rec in medium.deliveries
        if rec.packet_id == packet_id
    })


def converge_routes(medium: SimulatedMedium, nodes: list[Node]) -> dict:
    """Beacon and exchange route updates until every node routes to
    every other node. Returns the rounds used and the control
    traffic: how many route-update frames were sent while converging
    (each frame is one transmission; a frame reaches all neighbors
    at once, like a beacon).

    Three full rounds: the first converges reachability (triggered
    updates propagate new routes at once), the next two let metrics
    settle — a pure metric refinement rides the periodic
    advertisement, not a triggered update (see ``rmp/node.py``), so
    it takes a couple of rounds for every route to reach its
    shortest-path metric. The assertion proves convergence instead
    of assuming it.
    """
    for node in nodes:
        node.send_beacon()
    rounds = 0
    for round_no in range(1, 4):
        rounds = round_no
        for node in nodes:
            node.advertise_routes()
    if not all(
        node.routes.lookup(other.node_id) is not None
        for node in nodes
        for other in nodes
        if other is not node
    ):
        raise AssertionError("routes did not converge in 3 rounds")
    control_frames = len({
        rec.packet_id for rec in medium.deliveries
        if rec.packet_id.startswith("route:")
    })
    return {"rounds": rounds, "control_frames": control_frames}


def run_size(n: int, seed: int, routed: bool = False) -> dict:
    """One network of N nodes, one seed: send PAIRS_PER_RUN messages.

    With `routed`, nodes first converge their route tables (see
    `converge_routes`) and messages then travel by next hop instead
    of flooding. Returns the measured aggregates for this (N, seed)
    pair.
    """
    medium, nodes = build_network(n, seed)
    adj = neighbor_map(medium, nodes)
    rng = random.Random(seed * 1000 + 7)
    ids = [node.node_id for node in nodes]
    by_id = {node.node_id: node for node in nodes}
    degrees = [len(adj[nid]) for nid in ids]

    control_frames = 0
    convergence_rounds = 0
    if routed:
        converged = converge_routes(medium, nodes)
        control_frames = converged["control_frames"]
        convergence_rounds = converged["rounds"]

    sent = delivered = 0
    tx_per_sent: list[int] = []
    tx_per_delivered: list[int] = []
    oracle_per_delivered: list[int] = []
    bytes_per_delivered: list[int] = []
    delivered_within_ttl = within_ttl = 0
    for _ in range(PAIRS_PER_RUN):
        src, dst = rng.sample(ids, 2)
        dist = bfs_distance(adj, src, dst)
        assert dist is not None, "jittered grid must stay connected"
        packet = by_id[src].send_text(dst, "scale test")
        tx = transmissions_for(medium, packet.packet_id)
        got_it = any(p.packet_id == packet.packet_id for p in by_id[dst].inbox)
        sent += 1
        tx_per_sent.append(tx)
        if dist <= 5:  # DEFAULT_TTL: pairs farther apart cannot be reached
            within_ttl += 1
            if got_it:
                delivered_within_ttl += 1
        if got_it:
            delivered += 1
            tx_per_delivered.append(tx)
            oracle_per_delivered.append(dist)
            # Airtime: every transmission carries the whole packet.
            bytes_per_delivered.append(tx * len(packet.to_bytes()))

    return {
        "n": n,
        "seed": seed,
        "routed": routed,
        "mean_degree": statistics.fmean(degrees),
        "sent": sent,
        "delivered": delivered,
        "delivery_rate": delivered / sent,
        "delivery_rate_within_ttl": (
            delivered_within_ttl / within_ttl if within_ttl else 0.0
        ),
        "pairs_within_ttl": within_ttl,
        "mean_tx_per_sent": statistics.fmean(tx_per_sent),
        "mean_tx_per_delivered": (
            statistics.fmean(tx_per_delivered) if tx_per_delivered else 0.0
        ),
        "mean_oracle_hops": (
            statistics.fmean(oracle_per_delivered) if oracle_per_delivered else 0.0
        ),
        "mean_bytes_per_delivered": (
            statistics.fmean(bytes_per_delivered) if bytes_per_delivered else 0.0
        ),
        "control_frames": control_frames,
        "convergence_rounds": convergence_rounds,
    }


def run_all(sizes=SIZES, seeds=SEEDS, routed_modes=(False, True)) -> dict:
    """Average each size over the seeds (one row per size), for each
    mode (flooding and routed). Returns {"flood": [...], "routed": [...]}."""
    out = {}
    for routed in routed_modes:
        rows = []
        for n in sizes:
            runs = [run_size(n, seed, routed=routed) for seed in seeds]
            # Per-delivered averages only make sense for runs that
            # delivered at least one message: a seed whose random
            # pairs all lie beyond TTL 5 reports 0.0 for them (an
            # empty average, not a cost of zero), and including it
            # would drag the row down. At N=200, seed 11 delivered
            # 0/8 — all 8 pairs were more than 5 hops apart. The
            # same holds for the within-TTL delivery rate: it is the
            # aggregate (delivered within TTL / pairs within TTL),
            # not the mean of per-seed rates — a seed with no pairs
            # within TTL reports 0.0 for an empty denominator, which
            # would read as a delivery failure.
            delivered_runs = [r for r in runs if r["delivered"] > 0]
            pairs_within_ttl = sum(r["pairs_within_ttl"] for r in runs)
            rows.append({
                "n": n,
                "routed": routed,
                "mean_degree": statistics.fmean(r["mean_degree"] for r in runs),
                "sent": sum(r["sent"] for r in runs),
                "delivered": sum(r["delivered"] for r in runs),
                "delivery_rate": statistics.fmean(r["delivery_rate"] for r in runs),
                "delivery_rate_within_ttl": (
                    sum(
                        r["delivery_rate_within_ttl"] * r["pairs_within_ttl"]
                        for r in runs
                    ) / pairs_within_ttl if pairs_within_ttl else 0.0
                ),
                "pairs_within_ttl": pairs_within_ttl,
                "mean_tx_per_sent": statistics.fmean(r["mean_tx_per_sent"] for r in runs),
                "mean_tx_per_delivered": statistics.fmean(
                    r["mean_tx_per_delivered"] for r in delivered_runs
                ) if delivered_runs else 0.0,
                "mean_oracle_hops": statistics.fmean(
                    r["mean_oracle_hops"] for r in delivered_runs
                ) if delivered_runs else 0.0,
                "mean_bytes_per_delivered": statistics.fmean(
                    r["mean_bytes_per_delivered"] for r in delivered_runs
                ) if delivered_runs else 0.0,
                "control_frames": statistics.fmean(r["control_frames"] for r in runs),
                "convergence_rounds": max(r["convergence_rounds"] for r in runs),
            })
        out["routed" if routed else "flood"] = rows
    return out


def _print_table(title: str, rows: list[dict]) -> None:
    print(title)
    print(
        f"{'nodes':>6} {'degree':>6} {'delivered':>10} "
        f"{'deliv<=TTL':>10} {'tx/msg':>7} {'tx/deliv':>8} "
        f"{'oracle':>6} {'ratio':>7} {'bytes/deliv':>11}"
    )
    for r in rows:
        ratio = (
            r["mean_tx_per_delivered"] / r["mean_oracle_hops"]
            if r["mean_oracle_hops"] else 0.0
        )
        print(
            f"{r['n']:>6} {r['mean_degree']:>6.1f} "
            f"{r['delivered']}/{r['sent']:<8} "
            f"{r['delivery_rate_within_ttl']:>9.0%} "
            f"{r['mean_tx_per_sent']:>7.1f} {r['mean_tx_per_delivered']:>8.1f} "
            f"{r['mean_oracle_hops']:>6.1f} {ratio:>6.1f}x "
            f"{r['mean_bytes_per_delivered']:>10.0f} B"
        )
    print()


def main() -> int:
    results = run_all()
    print("RMP routing at scale — controlled flooding vs shortest-path oracle")
    print("Jittered grid, ~8 neighbors/node, lossless Wi-Fi Direct, TTL 5.")
    print("Each row averages 3 seeds x 8 random pairs.")
    print()
    _print_table("Flooding (v0.1-v0.6 behavior):", results["flood"])
    print("Routed (v0.7 distance-vector: beacon + converge, then send):")
    _print_table("", results["routed"])
    print("Control traffic to converge (route-update frames, per network):")
    for r in results["routed"]:
        per_msg = r["control_frames"] / r["sent"] if r["sent"] else 0.0
        print(
            f"  N={r['n']:>3}: {r['control_frames']:>6.0f} frames "
            f"({r['convergence_rounds']} round(s), "
            f"{per_msg:.0f} per message over the {r['sent']} sent here)"
        )
    print()
    print("Reading: flooding delivers every pair within TTL 5, but each")
    print("message is relayed by the whole 5-hop neighborhood (~79")
    print("transmissions per message at N=200), while the shortest path")
    print("needs only a few hops. Routing brings the cost down to the")
    print("shortest path (plus the one-off convergence traffic above).")
    print("See docs/ROUTING_AT_SCALE.md for the full evaluation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
