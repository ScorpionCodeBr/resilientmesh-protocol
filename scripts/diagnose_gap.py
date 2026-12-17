"""Diagnose the one lost message in the churn gap probe (v0.7 open item).

The question
-------------
``scripts/measure_churn.py`` kills the mesh's busiest relay and sends
messages the moment it dies, before anyone notices. The flood fallback
is supposed to save them — and mostly did: 24/24 within TTL at 25
nodes, 18/19 at 50. The one loss (N=50, seed 23: live distance 5,
pre-kill route 5 hops via the victim; the flood fallback ran, 11
transmissions, and the packet never arrived) was a real gap with no
diagnosed mechanism — ``docs/ROUTING_AT_SCALE.md`` left it open.

This script reproduces that loss deterministically and traces the
packet hop by hop, so the mechanism can be named instead of guessed:
for every node the packet reaches it records the TTL it arrived with
and the router's decision (``relayed`` / ``duplicate`` / ``dropped`` /
``stored`` / ``delivered``), and for every transmission whether it
was a directed send to a next hop or a flood, and what it reached.
The analysis then answers, for the lost pair:

* which node the routed leg died at (the neighbor whose next hop was
  the dead relay — the flood fallback point),
* how much TTL the packet still had when it flooded there,
* how far the destination was from that node on the live graph
  (BFS, dead relay excluded), and whether any node on a live detour
  dropped the packet for another reason (duplicate, TTL-0, rate
  limit) instead of relaying it.

History: v0.8 made the flood fallback restart the TTL to
DEFAULT_TTL, which closed this gap (5/5 within TTL) — by rewinding
the hop budget. The TTL hash chain removed that option: the earlier
chain values that would prove a higher TTL were never disclosed, so
neither an attacker nor an honest fallback can rewind a packet. The
fallback now floods with the TTL that remains, and delivery happens
only when the live detour fits in it. The diagnosed pair is lost
again, honestly: the gap probe is 4/5 within TTL at N=50 seed 23,
the one loss mechanism "ttl-exhausted" with the fallback flooding
at TTL 2 against a 3-hop detour (see ``tests/test_gap_diagnosis.py``).
This script is the regression check for that arithmetic.

Method notes (read before quoting the numbers):

* The scenario is rebuilt exactly as ``run_churn`` builds it —
  same grid, same seeds, same convergence — and the eight gap pairs
  are drawn with the same RNG (``seed * 1000 + 99``) over the same
  live ids, so the probe is bit-identical to the measurement's: the
  same pair fails here as there. The only difference is that the
  pairs are drawn (and their pre-kill routes snapshotted) *before*
  the kill — drawing pairs and reading route tables consumes no
  simulation randomness, so the probe itself is unchanged.
* The diagnosis stops at the gap probe: reconvergence and the join
  are not re-run (they do not touch the gap), which keeps one
  (size, seed) run to the convergence cost only.
* Tracing is monkeypatching, not protocol code: the tracer wraps
  ``Node.receive`` and the medium's ``transmit`` / ``transmit_to``
  for the probe only, records, and restores them. Nothing in
  ``rmp/`` changes for this diagnosis — the point is to observe the
  protocol as it is, not to fix it speculatively.
* The tracer records every packet during the probe (no id filter):
  during the gap probe the only traffic is the eight probe packets
  themselves — no beacons, no route updates, no retries — so there
  is nothing else to filter out.

Usage:
    python scripts/diagnose_gap.py            # N=50 seed 23 + N=25 table
    python scripts/diagnose_gap.py --quick    # N=50 seed 23 only
    python scripts/diagnose_gap.py --all      # N=25, 50 x seeds 11, 23, 37
"""

from __future__ import annotations

import argparse
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

# Allows running as `python scripts/diagnose_gap.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.packet import Packet
from scripts.measure_churn import (
    FakeClock,
    build_churn_network,
    converge,
    live_adj,
    pick_victim,
    route_path,
)
from scripts.scale_sim import SEEDS, bfs_distance, neighbor_map

#: Gap sizes/seeds to tabulate (same seeds as the churn measurement).
DIAGNOSE_SIZES = (25, 50)


class GapTracer:
    """Trace one gap probe: every reception and every transmission
    of every packet sent during the probe, then restore the wrapped
    methods.

    Records, per packet_id:

    * ``receptions``: (seq, node_id, ttl_in, decision, from_node) —
      the router's verdict at each node the packet reached. ``seq``
      is a global sequence number assigned when the frame *arrives*
      (before the node processes it): transmissions nest — a relay
      forwards while its own reception is still being processed —
      so recording after processing would order children before
      their parents. ``decision`` is what ``Node.receive`` returned
      (``"relayed"``, ``"delivered"``, ``"duplicate"``, ``"dropped"``,
      ``"stored"``, ``"rate_limited"``, ...).
    * ``transmissions``: (seq, kind, from_node, target_or_None,
      reached, ttl) — ``"directed"`` for a ``transmit_to`` (one
      next hop) and ``"flood"`` for a ``transmit`` (everyone in
      range). ``seq`` is assigned when the transmission *starts*,
      for the same nesting reason; ``reached`` is filled in when it
      returns. ``ttl`` is the TTL of the packet as transmitted.
    """

    def __init__(self, medium, nodes):
        self.medium = medium
        self.nodes = nodes
        self.receptions: dict[str, list[tuple]] = defaultdict(list)
        self.transmissions: dict[str, list[tuple]] = defaultdict(list)
        self._seq = 0
        self._orig_receive: dict[str, object] = {}
        self._orig_transmit = medium.transmit
        self._orig_transmit_to = medium.transmit_to

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def __enter__(self):
        for node in self.nodes:
            orig = node.receive
            self._orig_receive[node.node_id] = orig

            def make_traced(node=node, orig=orig):
                def traced(raw, via="", from_node=None):
                    try:
                        pkt = Packet.from_bytes(raw)
                    except ValueError:
                        return orig(raw, via=via, from_node=from_node)
                    seq = self._next_seq()
                    event = [seq, node.node_id, pkt.ttl, None, from_node]
                    self.receptions[pkt.packet_id].append(event)
                    result = orig(raw, via=via, from_node=from_node)
                    event[3] = result
                    return result

                return traced

            node.receive = make_traced()

        def traced_transmit(sender_id, profile, data, packet_id):
            seq = self._next_seq()
            event = [seq, "flood", sender_id, None, None, self._ttl_of(data)]
            self.transmissions[packet_id].append(event)
            reached = self._orig_transmit(
                sender_id, profile, data, packet_id
            )
            event[4] = set(reached)
            return reached

        def traced_transmit_to(sender_id, profile, data, packet_id, target_id):
            seq = self._next_seq()
            event = [
                seq, "directed", sender_id, target_id, None,
                self._ttl_of(data),
            ]
            self.transmissions[packet_id].append(event)
            reached = self._orig_transmit_to(
                sender_id, profile, data, packet_id, target_id
            )
            event[4] = set(reached)
            return reached

        self.medium.transmit = traced_transmit
        self.medium.transmit_to = traced_transmit_to
        return self

    def __exit__(self, *exc):
        for node in self.nodes:
            node.receive = self._orig_receive[node.node_id]
        self.medium.transmit = self._orig_transmit
        self.medium.transmit_to = self._orig_transmit_to
        return False

    @staticmethod
    def _ttl_of(raw: bytes) -> int | None:
        """The TTL of a transmitted packet (None for non-packet frames)."""
        try:
            return Packet.from_bytes(raw).ttl
        except ValueError:
            return None


def _fallback_of(transmissions: list[tuple]) -> tuple | None:
    """The flood fallback point: the first directed send that reached
    nobody, and the flood that followed it from the same node.

    Returns (fallback_node, target, ttl_at_flood) or None when the
    packet never fell back (it routed all the way, or had no route
    and flooded from the start). Transmissions are in start order
    (see ``GapTracer``), so the first failed directed send is the
    first fallback chronologically."""
    for i, (_, kind, sender, target, reached, ttl) in enumerate(transmissions):
        if kind == "directed" and not reached:
            for _, kind2, sender2, _, _, ttl2 in transmissions[i + 1:]:
                if kind2 == "flood" and sender2 == sender:
                    return (sender, target, ttl2)
            return (sender, target, None)
    return None


def _shortest_live_path(
    adj: dict[str, set[str]], src: str, dst: str
) -> list[str] | None:
    """One shortest path on the live graph (BFS parent walk), or
    None when unreachable."""
    from collections import deque

    prev = {src: None}
    queue = deque([src])
    while queue and dst not in prev:
        cur = queue.popleft()
        for nb in sorted(adj[cur]):
            if nb not in prev:
                prev[nb] = cur
                queue.append(nb)
    if dst not in prev:
        return None
    path = [dst]
    while path[-1] != src:
        path.append(prev[path[-1]])
    return list(reversed(path))


def _analyze_pair(
    pair: dict, tracer: GapTracer, adj_live: dict[str, set[str]]
) -> dict:
    """The diagnosis for one gap pair: what happened to its packet,
    and — when it was lost — why, as far as the trace shows."""
    pid = pair["packet_id"]
    txs = sorted(tracer.transmissions[pid], key=lambda e: e[0])
    recs = sorted(tracer.receptions[pid], key=lambda e: e[0])
    decisions = Counter(decision for _, _, _, decision, _ in recs)
    fallback = _fallback_of(txs)
    # The routed leg: directed sends that reached their next hop
    # before the fallback (each is one hop of the pre-kill route).
    fallback_idx = next(
        (
            i
            for i, (_, kind, _, _, reached, _) in enumerate(txs)
            if kind == "directed" and not reached
        ),
        None,
    )
    routed_hops = (
        sum(
            1
            for _, kind, _, _, reached, _ in txs[:fallback_idx]
            if kind == "directed" and reached
        )
        if fallback_idx is not None
        else sum(
            1 for _, kind, _, _, reached, _ in txs
            if kind == "directed" and reached
        )
    )
    # The flood frontier: nodes the flood reached *after* the
    # fallback started (the union of the flood transmissions'
    # reached sets). Nodes on the routed leg received the packet
    # before the fallback and are not the flood's doing.
    flood_reached: set[str] = set()
    if fallback_idx is not None:
        for _, kind, _, _, reached, _ in txs[fallback_idx + 1:]:
            if kind == "flood":
                flood_reached |= reached
    # Bounces: directed sends to a node that had already received
    # the packet — the copy goes back to where it came from (or to
    # a node that already forwarded it) and dies there as a
    # duplicate. Each bounce burns one TTL hop without progress.
    seen_receivers: set[str] = set()
    bounces = []
    for _, kind, sender, target, reached, ttl in txs:
        if kind == "directed" and target in seen_receivers:
            bounces.append((sender, target, ttl))
        if reached:
            seen_receivers |= reached
    analysis: dict = {
        **pair,
        "tx": len(txs),
        "decisions": dict(decisions),
        "fallback": fallback,
        "routed_hops": routed_hops,
        "bounces": bounces,
        "journey": [
            (kind, sender, target, len(reached or ()), ttl)
            for _, kind, sender, target, reached, ttl in txs
        ],
    }
    if pair["delivered"] or fallback is None:
        return analysis
    # Lost, after a fallback: the flood started at `fallback` with
    # `ttl_at_flood` hops left. A flood copy that leaves the fallback
    # node with TTL t reaches nodes at most t hops away (a copy
    # arrives with TTL >= 1, so distance <= t). The loss is TTL
    # exhaustion when the destination sits further than that.
    fallback_node, target, ttl_at_flood = fallback
    live_dist_from_fallback = bfs_distance(
        adj_live, fallback_node, pair["dst"]
    )
    frontier_dists = [
        bfs_distance(adj_live, fallback_node, node)
        for node in flood_reached
    ]
    frontier_dists = [d for d in frontier_dists if d is not None]
    frontier_dist = max(frontier_dists, default=0)
    # How far from the origin the packet ever got (any copy), against
    # the live distance it needed to cover.
    all_receivers = {node for _, node, _, _, _ in recs}
    origin_dists = [
        bfs_distance(adj_live, pair["src"], node)
        for node in all_receivers
    ]
    origin_dists = [d for d in origin_dists if d is not None]
    frontier_from_origin = max(origin_dists, default=0)
    # The live detour, hop by hop: for each node on one shortest
    # live path from the origin, did it receive a copy, with what
    # TTL, what did its router decide, and did it flood onward or
    # only send directed (back toward the dead relay)?
    first_reception: dict[str, tuple] = {}
    for _, node, ttl_in, decision, _ in recs:
        first_reception.setdefault(node, (ttl_in, decision))
    detour_path = _shortest_live_path(adj_live, pair["src"], pair["dst"])
    detour: list[dict] = []
    for node in detour_path or []:
        outgoing = [
            (kind, tgt, ttl)
            for _, kind, sender, tgt, reached, ttl in txs
            if sender == node
        ]
        detour.append(
            {
                "node": node,
                "received": first_reception.get(node),
                "outgoing": outgoing,
                "flooded_onward": any(
                    kind == "flood" for kind, _, _ in outgoing
                ),
            }
        )
    # Did any node the flood reached drop the packet for a reason
    # other than TTL — i.e. could the flood have reached the
    # destination if that drop had not happened? A "duplicate" on a
    # flood node means it already relayed the packet at a higher
    # TTL via the routed leg (it sits on the old path), so the drop
    # is correct behaviour, not a loss; it is reported so the
    # reader can check that, not as a suspect.
    non_ttl_drops = [
        (node, decision)
        for _, node, _, decision, _ in recs
        if node in flood_reached
        and decision in ("duplicate", "rate_limited")
    ]
    ttl0_drops = [
        node for _, node, ttl_in, decision, _ in recs
        if node in flood_reached
        and decision == "dropped" and ttl_in == 0
    ]
    # Mechanism. Pure TTL exhaustion: even a perfect flood from the
    # fallback node could not reach the destination (it sits further
    # than the TTL left). Stale-route funnel: the packet reached a
    # node on a live detour, but that node's route table still
    # pointed at the dead relay, so it unicast the copy back toward
    # the hole (a bounce) instead of flooding onward — the flood
    # never propagated along the detour, and the TTL was spent on
    # hops toward the dead relay instead of toward the destination.
    detour_blocked = any(
        step["received"] is not None and not step["flooded_onward"]
        for step in detour[1:-1]
    ) if detour else False
    if (
        ttl_at_flood is not None
        and live_dist_from_fallback is not None
        and live_dist_from_fallback > ttl_at_flood
    ):
        mechanism = "ttl-exhausted"
    elif detour_blocked and bounces:
        mechanism = "stale-route-funnel"
    else:
        mechanism = "unexplained"
    analysis.update(
        {
            "ttl_at_flood": ttl_at_flood,
            "live_dist_from_fallback": live_dist_from_fallback,
            "frontier_dist": frontier_dist,
            "frontier_from_origin": frontier_from_origin,
            "detour": detour,
            "non_ttl_drops": non_ttl_drops,
            "ttl0_drops": ttl0_drops,
            "mechanism": mechanism,
        }
    )
    return analysis


def diagnose_gap(n: int, seed: int, pairs_per_run: int = 8) -> dict:
    """Reproduce the gap probe at (n, seed) with tracing, and
    diagnose every pair — delivered or lost.

    Returns the scenario (victim, per-pair analyses) and the gap
    delivery counts. The probe is bit-identical to ``run_churn``'s
    gap probe (same grid, same convergence, same RNG draws for the
    pairs); the only difference is that the pairs are drawn — and
    their pre-kill routes snapshotted — before the kill, which
    consumes no simulation randomness."""
    clock = FakeClock()
    medium, nodes = build_churn_network(n, seed, clock)
    adj = neighbor_map(medium, nodes)
    live = {node.node_id for node in nodes}
    by_id = {node.node_id: node for node in nodes}

    converge(medium, nodes, adj, live, clock)

    victim = pick_victim(nodes, adj)
    live.discard(victim)
    adj_live = live_adj(adj, live)
    live_ids = [node.node_id for node in nodes if node.node_id in live]

    # The gap pairs, drawn exactly as the measurement draws them —
    # but before the kill, so each pair's pre-kill route can be
    # snapshotted. Drawing pairs and reading route tables consumes
    # no simulation randomness, so the probe below is identical to
    # the measurement's.
    gap_rng = random.Random(seed * 1000 + 99)
    pairs = []
    for _ in range(pairs_per_run):
        src, dst = gap_rng.sample(live_ids, 2)
        path = route_path(nodes, src, dst)
        pairs.append(
            {
                "src": src,
                "dst": dst,
                "live_dist": bfs_distance(adj_live, src, dst),
                "pre_kill_route": path,
                "route_via_victim": path is not None and victim in path[1:],
                "within_ttl": (
                    (d := bfs_distance(adj_live, src, dst)) is not None
                    and d <= 5
                ),
            }
        )

    medium.set_online(victim, False)
    medium.deliveries.clear()
    with GapTracer(medium, nodes) as tracer:
        for pair in pairs:
            packet = by_id[pair["src"]].send_text(pair["dst"], "churn probe")
            pair["packet_id"] = packet.packet_id
            pair["delivered"] = any(
                p.packet_id == packet.packet_id for p in by_id[pair["dst"]].inbox
            )
    analyses = [_analyze_pair(pair, tracer, adj_live) for pair in pairs]

    within = [a for a in analyses if a["within_ttl"]]
    return {
        "n": n,
        "seed": seed,
        "victim": victim,
        "pairs": analyses,
        "gap_within_ttl": len(within),
        "gap_delivered_within_ttl": sum(
            1 for a in within if a["delivered"]
        ),
        "lost_within_ttl": [a for a in within if not a["delivered"]],
    }


def _print_diagnosis(result: dict) -> None:
    print(f"Gap diagnosis — N={result['n']} seed {result['seed']}")
    print(
        f"gap delivery within TTL: "
        f"{result['gap_delivered_within_ttl']}/{result['gap_within_ttl']}"
    )
    print()
    print(
        f"{'pair':>5} {'live':>5} {'route':>6} {'via':>4} "
        f"{'deliv':>6} {'tx':>4} {'fallback ttl':>13}"
    )
    for i, a in enumerate(result["pairs"]):
        route_len = (
            len(a["pre_kill_route"]) - 1 if a["pre_kill_route"] else None
        )
        fb = a["fallback"]
        fb_ttl = fb[2] if fb else None
        print(
            f"{i:>5} {a['live_dist']:>5} {str(route_len):>6} "
            f"{'Y' if a['route_via_victim'] else '-':>4} "
            f"{'Y' if a['delivered'] else 'LOST':>6} "
            f"{a['tx']:>4} {str(fb_ttl):>13}"
        )
    for a in result["lost_within_ttl"]:
        def label(node: str) -> str:
            if node == a["src"]:
                return "SRC"
            if node == a["dst"]:
                return "DST"
            if node == result["victim"]:
                return "VIC"
            return node[:6]

        print()
        print(f"LOST pair: live distance {a['live_dist']}, pre-kill "
              f"route {len(a['pre_kill_route']) - 1} hops via the victim")
        fb_node, target, ttl_at_flood = a["fallback"]
        print(f"  routed leg took {a['routed_hops']} hops before the "
              f"directed send to the dead relay failed; flood "
              f"started with TTL {ttl_at_flood}")
        print(f"  live distance from the fallback node to the "
              f"destination: {a['live_dist_from_fallback']}")
        print(f"  flood reached {a['frontier_dist']} hops from the "
              f"fallback node, {a['frontier_from_origin']} hops from "
              f"the origin (destination is {a['live_dist']} away)")
        print(f"  router decisions for the packet: {a['decisions']}")
        print(f"  bounces (directed sends to a node that already "
              f"held the packet): "
              f"{[(label(s), label(t), ttl) for s, t, ttl in a['bounces']]}")
        print(f"  non-TTL drops on the frontier: "
              f"{[(label(n), d) for n, d in a['non_ttl_drops']]}")
        print(f"  TTL-0 drops: {[label(n) for n in a['ttl0_drops']]}")
        print(f"  mechanism: {a['mechanism']}")
        print(f"  journey (chronological: kind from -> target, "
              f"reached, ttl):")
        for kind, sender, tgt, n_reached, ttl in a["journey"]:
            tgt_s = f"-> {label(tgt)}" if tgt else f"-> * ({n_reached})"
            print(f"    {kind:>8} {label(sender):>6} {tgt_s:<14} ttl={ttl}")
        print(f"  live detour {label(a['src'])} -> {label(a['dst'])}:")
        for step in a["detour"]:
            recv = step["received"]
            recv_s = (
                f"got ttl={recv[0]} ({recv[1]})" if recv else "never got it"
            )
            out_s = ", ".join(
                f"{k}->{label(t) if t else '*'} ttl={t2}"
                for k, t, t2 in step["outgoing"]
            ) or "sent nothing"
            print(f"    {label(step['node']):>6}: {recv_s}; {out_s}")
    print()


def run_all(sizes=DIAGNOSE_SIZES, seeds=SEEDS) -> dict:
    """Traced gap probe at each (size, seed): the per-pair table
    plus the diagnosis of every lost within-TTL pair."""
    results = []
    for n in sizes:
        for seed in seeds:
            result = diagnose_gap(n, seed)
            results.append(result)
            _print_diagnosis(result)
            print(f"[progress] N={n} seed {seed} done", flush=True)
    lost = [
        (r["n"], r["seed"], a)
        for r in results for a in r["lost_within_ttl"]
    ]
    delivered = sum(r["gap_delivered_within_ttl"] for r in results)
    within = sum(r["gap_within_ttl"] for r in results)
    print(f"Across {len(results)} runs: gap delivery within TTL "
          f"{delivered}/{within}; lost pairs: {len(lost)}")
    for n, seed, a in lost:
        print(f"  N={n} seed {seed}: live {a['live_dist']}, route "
              f"{len(a['pre_kill_route']) - 1} hops via victim, "
              f"flood TTL {a['ttl_at_flood']}, detour "
              f"{a['live_dist_from_fallback']} hops, "
              f"mechanism {a['mechanism']}")
    return {"results": results}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true",
                        help="N=50 seed 23 only (the known loss)")
    parser.add_argument("--all", action="store_true",
                        help="N=25, 50 x seeds 11, 23, 37")
    args = parser.parse_args()
    if args.quick:
        _print_diagnosis(diagnose_gap(50, 23))
    elif args.all:
        run_all()
    else:
        _print_diagnosis(diagnose_gap(50, 23))
        run_all(sizes=(25,), seeds=(11, 23, 37))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
