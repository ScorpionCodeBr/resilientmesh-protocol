"""RMP ETX-like link quality: does routing avoid a lossy link?

Companion to ``scripts/scale_sim.py`` — same deterministic, seeded
simulation, but for one question: when the direct link is bad and a
clean two-hop path exists, does the router choose the clean path?

Scenario (a triangle, all three pairs in range, plus bystanders):
* A -- B and B -- C are clean links;
* A -- C loses 75% of frames (interference, obstruction — set with
  ``SimulatedMedium.set_link_loss``, simulation only);
* six bystander nodes sit in range of A (west of it) but out of
  range of C: they never carry a message to C, but they do relay a
  flood — so a flood costs ~8 transmissions here instead of 2, the
  way it does in a real mesh, where a flood wakes the whole
  neighborhood.

Two modes:
* flat — every link costs 256, as before v0.7's link-quality work:
  the direct link looks cheapest (256 < 512), so A sends straight to
  C; when the frame is lost (3 times in 4) the flood fallback
  rescues the message — at the price of waking every bystander;
* etx — the real measurement: A counts the beacons it receives from
  C (a gap in the strictly increasing beacon counter means beacons
  were lost) and the A-C link costs 256 / ratio, so the direct route
  costs ~1024 against 512 via B, and A routes via B from the start.

Both modes beacon first (16 rounds), so the comparison is about
routing only: the quality is measured before any route is learned,
and routes converge over 3 advertisement rounds, as in the scale
simulation. The flat mode patches ``NeighborTable.link_quality`` to
1.0 — no protocol code changes between the modes.

Usage:
    python scripts/measure_link_quality.py
"""

from __future__ import annotations

import statistics
import sys
from pathlib import Path
from unittest import mock

# Allows running as `python scripts/measure_link_quality.py` from the
# repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import NeighborTable
from rmp.routing import LINK_COST, RouteTable
from rmp.transports import SimulatedMedium, TransportProfile
from scripts.scale_sim import SEEDS, transmissions_for

# Lossless Wi-Fi Direct (same profile as the tests): the only loss in
# this scenario is the one bad link, set per pair below.
WIFI = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)

LOSSY_PAIR_LOSS = 0.75  # the A-C link loses 3 frames in 4
BEACON_ROUNDS = 16      # beacons sent before any route is learned
SETTLE_ROUNDS = 3       # advertisement rounds after convergence
MESSAGES_PER_RUN = 10   # messages sent A -> C per (seed, mode)

# Bystanders: in range of A, out of range of C. They never carry a
# message to C, but they relay a flood — that is what makes a flood
# expensive, as in a real mesh.
BYSTANDERS = (
    (-60, 0), (-60, 30), (-60, -30), (-90, 0), (-90, 30), (-90, -30),
)


def build_network(seed: int) -> tuple[SimulatedMedium, Node, Node, Node, list[Node]]:
    """Triangle A-B-C plus bystanders; the A-C link loses 75%.

    Returns (medium, A, B, C, all nodes)."""
    medium = SimulatedMedium(seed=seed)
    nodes = []
    for name, x, y in (("A", 0, 0), ("B", 0, 60), ("C", 60, 0)):
        identity = Identity.generate(name)
        node = Node(
            identity,
            medium=medium,
            profiles=[WIFI],
            presence=NeighborTable(min_beacon_gap_s=0.0),
            route_table=RouteTable(identity.node_id),
        )
        medium.set_position(node.node_id, x, y)
        nodes.append(node)
    for i, (x, y) in enumerate(BYSTANDERS):
        identity = Identity.generate(f"X{i}")
        node = Node(
            identity,
            medium=medium,
            profiles=[WIFI],
            presence=NeighborTable(min_beacon_gap_s=0.0),
            route_table=RouteTable(identity.node_id),
        )
        medium.set_position(node.node_id, x, y)
        nodes.append(node)
    a, _b, c = nodes[0], nodes[1], nodes[2]
    medium.set_link_loss(a.node_id, c.node_id, LOSSY_PAIR_LOSS)
    return medium, a, nodes[1], c, nodes


def converge(nodes: list[Node]) -> None:
    """Beacon and advertise until every node routes to every other,
    then a few rounds more so the metrics settle (see
    ``scripts/scale_sim.py``: a route learned in the first round can
    still be re-costed once the link quality is known)."""
    for _ in range(BEACON_ROUNDS):
        for node in nodes:
            node.send_beacon()
    for _ in range(SETTLE_ROUNDS + 1):
        for node in nodes:
            node.advertise_routes()
    if not all(
        node.routes.lookup(other.node_id) is not None
        for node in nodes
        for other in nodes
        if other is not node
    ):
        raise AssertionError("routes did not converge")


def run_seed(seed: int, etx: bool) -> dict:
    """One seed, one mode: converge, then send messages A -> C."""
    medium, a, b, c, nodes = build_network(seed)
    if etx:
        converge(nodes)
    else:
        # Flat cost: pretend every link is perfect, as before.
        with mock.patch.object(
            NeighborTable, "link_quality", lambda self, _nid: 1.0
        ):
            converge(nodes)
    quality = a.presence.link_quality(c.node_id)
    route = a.routes.lookup(c.node_id)
    delivered = 0
    tx_per_message: list[int] = []
    for _ in range(MESSAGES_PER_RUN):
        packet = a.send_text(c.node_id, "via the clean path")
        tx_per_message.append(transmissions_for(medium, packet.packet_id))
        if any(p.packet_id == packet.packet_id for p in c.inbox):
            delivered += 1
    return {
        "seed": seed,
        "etx": etx,
        "quality": quality,
        "next_hop": "B" if route is not None and route.next_hop == b.node_id else "C",
        "metric": route.metric if route is not None else None,
        "delivered": delivered,
        "sent": MESSAGES_PER_RUN,
        "mean_tx_per_message": statistics.fmean(tx_per_message),
    }


def main() -> int:
    print("RMP ETX-like link quality — lossy direct link vs clean two-hop path")
    print("Triangle A-B-C, all pairs in range; the A-C link loses 75% of frames;")
    print("six bystanders in range of A relay a flood, as in a real mesh.")
    print(f"Each row is one seed x {MESSAGES_PER_RUN} messages A -> C.")
    print()
    for etx in (False, True):
        title = (
            "ETX (measured link cost: 256 / beacon-reception ratio):"
            if etx
            else "Flat cost (every link 256, as before):"
        )
        print(title)
        print(
            f"{'seed':>5} {'quality':>8} {'next hop':>9} {'metric':>7} "
            f"{'delivered':>10} {'tx/msg':>7}"
        )
        rows = [run_seed(seed, etx) for seed in SEEDS]
        for r in rows:
            quality = f"{r['quality']:.2f}" if r["quality"] is not None else "—"
            print(
                f"{r['seed']:>5} {quality:>8} {r['next_hop']:>9} "
                f"{r['metric']:>7} {r['delivered']:>3}/{r['sent']:<6} "
                f"{r['mean_tx_per_message']:>6.1f}"
            )
        delivered = sum(r["delivered"] for r in rows)
        sent = sum(r["sent"] for r in rows)
        mean_tx = statistics.fmean(r["mean_tx_per_message"] for r in rows)
        print(
            f"  Total: {delivered}/{sent} delivered "
            f"({delivered / sent:.0%}); mean {mean_tx:.1f} transmissions "
            f"per message."
        )
        print()
    print("Reading: delivery is 100% in both modes — the flood fallback")
    print("rescues a lost direct unicast, so ETX does not buy delivery")
    print("here. What it buys is cost: with a flat cost the direct link")
    print("looks cheapest whenever it is known (256 < 512), so messages")
    print("go straight into the 75%-loss link, are lost 3 times in 4,")
    print("and are rescued by a flood that wakes every bystander (~8")
    print("transmissions). With the measured cost the direct route costs")
    print("~1024 (256 / ~0.25) against 512 via B, so every message takes")
    print("the clean two-hop path from the start: 2 transmissions, no")
    print("flood, no waste — 2.4x cheaper overall (4.8 vs 2.0 tx/msg).")
    print("Seed 37 shows the limit: A never received C's route updates")
    print("there (the lossy link ate them), so no direct route existed")
    print("and both modes routed via B — ETX only helps where the bad")
    print("link is actually known.")
    print("See docs/ROUTING_AT_SCALE.md for the full evaluation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
