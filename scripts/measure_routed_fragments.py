"""RMP routed fragments at scale: what does routing fragments cost as the
mesh grows?

Companion to ``scripts/scale_sim.py`` (same jittered grid, same pairs),
but for long texts over LoRa: a 500-character text is 676 bytes as CBOR
in clear (6 fragments) and 7 fragments encrypted — most pairs here
are not direct neighbors, so most texts are 6 fragments, a few are 7.
Two modes:

* flooded — no routes: every fragment is broadcast, and every node
  that reassembles the packet re-broadcasts its fragments;
* routed — routes converged first (Babel-inspired distance-vector,
  SPEC section 4.7): each fragment is unicast to the next hop, and a
  relay reassembles, then re-fragments and routes onward.

Both modes beacon first, so the comparison is about routing only.
(A pair that are direct neighbors also encrypts automatically — 7
fragments instead of 6 — so the oracle uses each packet's own
fragment count; most pairs are not neighbors and stay at 6.)

Fragment and ACK transmissions are counted separately: an ACK answers
a packet, so the simulated medium records it under the packet's id —
counting deliveries by packet_id would mix the two. The counting here
classifies the raw bytes as they are transmitted (see
``rmp/fragment.py`` / ``rmp/ack.py``). ACKs route back along the
fragments' return path in both modes (breadcrumbs, v0.7 — see SPEC
section 6.6), so the script reports them too: the saving below is
for fragments and ACKs together, and the ACK row shows what routing
them saved.

Usage:
    python scripts/measure_routed_fragments.py
"""

from __future__ import annotations

import math
import random
import statistics
import sys
from pathlib import Path

# Allows running as `python scripts/measure_routed_fragments.py` from
# the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.ack import is_ack
from rmp.fragment import fragment_bytes, is_fragment
from rmp.identity import Identity
from rmp.node import Node
from rmp.transports import SimulatedMedium, TransportProfile
from scripts.scale_sim import (
    PAIRS_PER_RUN,
    SEEDS,
    bfs_distance,
    build_network,
    neighbor_map,
)

# Lossless LoRa (200-byte frames): this measures routing overhead, not
# loss (loss is covered by the v0.4 tests and the demo's lossy scenario).
LORA = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)

# The demo's 500-character text: 676 bytes as CBOR in clear (6
# fragments); 7 fragments encrypted, which happens when the pair are
# direct neighbors and automatic E2EE applies (most pairs stay at 6).
LONG_TEXT = (
    "We are stranded at the central square, need water and shelter. "
    * 8
)[:500]

SIZES = (10, 25, 50)


def build_lora_network(n: int, seed: int) -> tuple[SimulatedMedium, list[Node]]:
    """N nodes on a jittered grid (same layout as scale_sim), LoRa only."""
    rng = random.Random(seed)
    cols = math.ceil(math.sqrt(n))
    medium = SimulatedMedium(seed=seed)
    nodes: list[Node] = []
    for i in range(n):
        node = Node(Identity.generate(f"n{i}"), medium=medium, profiles=[LORA])
        col, row = i % cols, i // cols
        x = col * 60.0 + rng.uniform(-15.0, 15.0)
        y = row * 60.0 + rng.uniform(-15.0, 15.0)
        medium.set_position(node.node_id, x, y)
        nodes.append(node)
    return medium, nodes


def track_frames(medium: SimulatedMedium):
    """Record fragment/ACK transmissions per packet_id.

    Returns (fragments, acks): dicts packet_id -> transmission count.
    A transmission is one delivery to one node: a broadcast that
    reaches 4 neighbors counts 4, a unicast counts 1.
    """
    fragments: dict[str, int] = {}
    acks: dict[str, int] = {}
    orig_transmit = medium.transmit
    orig_transmit_to = medium.transmit_to

    def _record(data, packet_id, reached):
        if is_fragment(data):
            fragments[packet_id] = fragments.get(packet_id, 0) + len(reached)
        elif is_ack(data):
            acks[packet_id] = acks.get(packet_id, 0) + len(reached)

    def transmit(sender_id, profile, data, packet_id):
        reached = orig_transmit(sender_id, profile, data, packet_id)
        _record(data, packet_id, reached)
        return reached

    def transmit_to(sender_id, profile, data, packet_id, target_id):
        reached = orig_transmit_to(
            sender_id, profile, data, packet_id, target_id
        )
        _record(data, packet_id, reached)
        return reached

    medium.transmit = transmit
    medium.transmit_to = transmit_to
    return fragments, acks


def converge_routes(medium: SimulatedMedium, nodes: list[Node]) -> None:
    """Beacon and exchange route updates until every node routes to
    every other node (same convergence as scripts/scale_sim.py)."""
    for node in nodes:
        node.send_beacon()
    for _ in range(3):
        for node in nodes:
            node.advertise_routes()
    if not all(
        node.routes.lookup(other.node_id) is not None
        for node in nodes
        for other in nodes
        if other is not node
    ):
        raise AssertionError("routes did not converge in 3 rounds")


def run_size(n: int, seed: int, routed: bool) -> dict:
    """One network of N nodes, one seed: send PAIRS_PER_RUN long texts."""
    medium, nodes = build_lora_network(n, seed)
    fragments, acks = track_frames(medium)
    adj = neighbor_map(medium, nodes)
    rng = random.Random(seed * 1000 + 7)
    ids = [node.node_id for node in nodes]
    by_id = {node.node_id: node for node in nodes}
    if routed:
        converge_routes(medium, nodes)
    else:
        # Beacon, but do not advertise routes: nodes learn each
        # other's encryption keys (a pair that are direct neighbors
        # then encrypts — 7 fragments instead of 6) but nobody has a
        # route, so the fragments flood.
        for node in nodes:
            node.send_beacon()

    sent = delivered = 0
    within_ttl = delivered_within_ttl = 0
    frag_per_delivered: list[int] = []
    ack_per_delivered: list[int] = []
    oracle_per_delivered: list[int] = []
    for _ in range(PAIRS_PER_RUN):
        src, dst = rng.sample(ids, 2)
        dist = bfs_distance(adj, src, dst)
        assert dist is not None, "jittered grid must stay connected"
        packet = by_id[src].send_text(dst, LONG_TEXT)
        n_frags = len(fragment_bytes(packet.to_cbor(), packet.packet_id))
        got_it = any(p.packet_id == packet.packet_id for p in by_id[dst].inbox)
        sent += 1
        if dist <= 5:  # DEFAULT_TTL: pairs farther apart cannot be reached
            within_ttl += 1
            if got_it:
                delivered_within_ttl += 1
        if got_it:
            delivered += 1
            frag_per_delivered.append(fragments.get(packet.packet_id, 0))
            ack_per_delivered.append(acks.get(packet.packet_id, 0))
            oracle_per_delivered.append(dist * n_frags)
    return {
        "n": n,
        "seed": seed,
        "routed": routed,
        "sent": sent,
        "delivered": delivered,
        "delivery_rate": delivered / sent,
        "within_ttl": within_ttl,
        "delivered_within_ttl": delivered_within_ttl,
        "delivery_rate_within_ttl": (
            delivered_within_ttl / within_ttl if within_ttl else 1.0
        ),
        "mean_frag_per_delivered": (
            statistics.fmean(frag_per_delivered) if frag_per_delivered else 0.0
        ),
        "mean_ack_per_delivered": (
            statistics.fmean(ack_per_delivered) if ack_per_delivered else 0.0
        ),
        "mean_oracle_frag": (
            statistics.fmean(oracle_per_delivered) if oracle_per_delivered else 0.0
        ),
    }


def run_all(sizes=SIZES, seeds=SEEDS) -> dict:
    """Average each size over the seeds (one row per size), flooded
    and routed."""
    out = {}
    for routed in (False, True):
        rows = []
        for n in sizes:
            runs = [run_size(n, seed, routed=routed) for seed in seeds]
            delivered_runs = [r for r in runs if r["delivered"] > 0]
            rows.append({
                "n": n,
                "routed": routed,
                "sent": sum(r["sent"] for r in runs),
                "delivered": sum(r["delivered"] for r in runs),
                "delivery_rate": statistics.fmean(
                    r["delivery_rate"] for r in runs
                ),
                "within_ttl": sum(r["within_ttl"] for r in runs),
                "delivered_within_ttl": sum(
                    r["delivered_within_ttl"] for r in runs
                ),
                "mean_frag_per_delivered": statistics.fmean(
                    r["mean_frag_per_delivered"] for r in delivered_runs
                ) if delivered_runs else 0.0,
                "mean_ack_per_delivered": statistics.fmean(
                    r["mean_ack_per_delivered"] for r in delivered_runs
                ) if delivered_runs else 0.0,
                "mean_oracle_frag": statistics.fmean(
                    r["mean_oracle_frag"] for r in delivered_runs
                ) if delivered_runs else 0.0,
            })
        out["routed" if routed else "flood"] = rows
    return out


def _print_table(title: str, rows: list[dict]) -> None:
    print(title)
    print(
        f"{'nodes':>6} {'delivered':>10} {'frag/msg':>9} "
        f"{'oracle':>7} {'ratio':>6} {'ack/msg':>8}"
    )
    for r in rows:
        ratio = (
            r["mean_frag_per_delivered"] / r["mean_oracle_frag"]
            if r["mean_oracle_frag"] else 0.0
        )
        print(
            f"{r['n']:>6} {r['delivered']}/{r['sent']:<8} "
            f"{r['mean_frag_per_delivered']:>8.1f} "
            f"{r['mean_oracle_frag']:>7.1f} {ratio:>5.1f}x "
            f"{r['mean_ack_per_delivered']:>8.1f}"
        )
    print()


def main() -> int:
    results = run_all()
    print("RMP routed fragments over LoRa — 500-character text (6 fragments, 7 when encrypted)")
    print("Jittered grid, ~8 neighbors/node, lossless LoRa, TTL 5.")
    print("Each row averages 3 seeds x 8 random pairs.")
    print()
    _print_table("Flooded fragments (v0.8: fragment versioning):", results["flood"])
    _print_table("Routed fragments (v0.7, unchanged in v0.8):", results["routed"])
    print("Reading: 'frag/msg' is fragment transmissions per delivered")
    print("message; 'oracle' is fragments x the shortest path (the")
    print("lower bound — one unicast per fragment per hop). Routed")
    print("fragments cost the oracle; flooded fragments cost one")
    print("broadcast per fragment per node that reassembles the packet.")
    print("'ack/msg' is ACK transmissions per delivered message: ACKs")
    print("route back along the fragments' return path in both modes")
    print("(breadcrumbs, v0.7), so a routed long message now costs one")
    print("transmission per ACK per hop — the same as its fragments.")
    print("See docs/ROUTING_AT_SCALE.md for the full evaluation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
