"""Triggered route updates are budgeted (rmp/node.py, SPEC 4.5/4.7).

A triggered update is not a frame this node originates on its own
decision: a current neighbor alternating one destination between a
finite metric and a retraction, sequence number rising, qualifies
for one every time, and the per-origin packet rate limiter never
sees link frames. Measured in simulation before the budget: 1000
such signed frames drew 1000 triggered emissions at the victim and
1000 more downstream, none charged. The fix is a budget separate
from the control-frame budget (sharing that one would let a route
flip-flop suppress ACKs and rotation/revocation forwarding) plus a
fixed per-destination cap, so one alternating destination cannot
spend the window and starve legitimate updates behind it.

The oracle in every test is real frames counted at transmission on
the simulated medium, filtered by emitter and the route-update
marker — never a budget formula replicated from the code.
Simulation only; no radio claim.
"""

import pytest

from rmp.ack import is_ack
from rmp.fragment import Fragment, encode_fragment
from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import NeighborTable
from rmp.routing import (
    INFINITY_METRIC,
    RouteTable,
    RouteUpdate,
    decode_route_update,
    encode_route_update,
    is_route_update,
)
from rmp.transports import SimulatedMedium
from tests.conftest import WIFI_LOSSLESS


class FakeClock:
    """A controllable monotonic clock (seconds)."""

    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class CountingMedium(SimulatedMedium):
    """Records every frame each node puts on the medium."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.emissions = []  # (sender_id, raw frame)

    def transmit(self, sender_id, profile, data, packet_id):
        self.emissions.append((sender_id, data))
        return super().transmit(sender_id, profile, data, packet_id)

    def transmit_to(self, sender_id, profile, data, packet_id, target_id):
        self.emissions.append((sender_id, data))
        return super().transmit_to(
            sender_id, profile, data, packet_id, target_id
        )


def make_chain(clock, expiry_s=None, **b_options):
    """A (0 m) — B (60 m) — C (120 m), range 100 m, all beaconed.

    A and C are unlinked; B's presence and route tables run on the
    injected `clock`, and `b_options` are B's node options.
    """
    medium = CountingMedium(seed=7)
    a = Node(Identity.generate("A"), medium=medium, profiles=[WIFI_LOSSLESS])
    b_identity = Identity.generate("B")
    b = Node(
        b_identity,
        medium=medium,
        profiles=[WIFI_LOSSLESS],
        presence=NeighborTable(clock=clock, expiry_s=expiry_s),
        route_table=RouteTable(b_identity.node_id, clock=clock),
        **b_options,
    )
    c = Node(Identity.generate("C"), medium=medium, profiles=[WIFI_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    for node in (a, b, c):
        node.send_beacon()
    return medium, a, b, c


def route_frames(medium, node):
    """The route-update frames `node` really put on the medium."""
    return [
        raw for sender, raw in medium.emissions
        if sender == node.node_id and is_route_update(raw)
    ]


def signed_frame(signer, entries):
    """One signed route-update frame from `signer` (a Node)."""
    return encode_route_update(
        RouteUpdate(
            signer_pubkey=signer.identity.public_key_bytes,
            entries=tuple(entries),
        ).sign(signer.identity.sign, signer.identity.public_key_bytes)
    )


def ghost(name):
    return Identity.generate(name).node_id


def test_triggered_route_updates_are_budgeted_per_destination_and_in_aggregate():
    """1000 signed frames from a current neighbor, alternating one
    ghost destination finite/infinite with a rising sequence
    number, draw exactly 4 triggered emissions at the victim and
    at most 4 downstream. The local table still reflects the last
    state, a legitimate new route from another neighbor right
    after the flood is triggered at once (the capped destination
    starved nobody), and a fragment still draws its ACK from a
    control budget of 1 (the budgets are isolated)."""
    clock = FakeClock()
    medium, a, b, c = make_chain(clock, control_frame_budget=1)
    # X: another current neighbor of B, for the legitimate route.
    x = Node(Identity.generate("X"), medium=medium, profiles=[WIFI_LOSSLESS])
    medium.set_position(x.node_id, 60, 50)
    x.send_beacon()
    assert route_frames(medium, b) == []

    d = ghost("D")
    for seqno in range(1, 1001):
        metric = 256 if seqno % 2 else INFINITY_METRIC
        assert b.receive(
            signed_frame(a, [(d, metric, seqno)]), from_node=a.node_id
        ) == "route-update"
    assert len(route_frames(medium, b)) == 4
    assert len(route_frames(medium, c)) <= 4
    # The flood ended on a retraction; one more finite frame is
    # suppressed on the air but applied locally, sequence number
    # and all — only the emission is ever held back.
    assert b.routes.lookup(d) is None
    b.receive(signed_frame(a, [(d, 256, 1001)]), from_node=a.node_id)
    assert len(route_frames(medium, b)) == 4
    route = b.routes.lookup(d)
    assert route is not None and route.seqno == 1001

    # Anti-starvation: another neighbor presents a legitimate new
    # route right after the flood; B triggers it immediately and
    # C, reachable only through B, learns it.
    e = ghost("E")
    b.receive(signed_frame(x, [(e, 256, 1)]), from_node=x.node_id)
    assert len(route_frames(medium, b)) == 5
    assert c.routes.lookup(e) is not None

    # Isolation: B's whole control budget is 1, and the route
    # flood spent none of it — a fragment addressed to B still
    # draws its partial ACK.
    fragment = encode_fragment(
        Fragment(
            packet_id=f"{1:032x}", index=0, total=2, data=b"chunk",
            destination=b.node_id, ttl=5,
        )
    )
    assert b.receive(fragment, from_node=a.node_id) == "fragment"
    assert sum(
        1 for sender, raw in medium.emissions
        if sender == b.node_id and is_ack(raw)
    ) == 1

    # Option validation, and the default a node gets unasked.
    with pytest.raises(ValueError):
        Node(Identity.generate("Y"), triggered_route_budget=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("Y"), triggered_route_budget=True)
    assert Node(Identity.generate("Y")).triggered_route_budget == 256


def test_triggered_route_aggregate_cap_periodic_exempt_and_window_slides():
    """With an aggregate budget of 2, distinct destinations emit 2
    triggered frames and stop; the periodic full-table
    advertisement still emits the whole table with the budget
    spent, and advancing the injected clock past the window frees
    the next triggered update."""
    clock = FakeClock()
    medium, a, b, c = make_chain(clock, triggered_route_budget=2)
    destinations = [ghost(f"D{i}") for i in range(4)]
    for destination in destinations[:3]:
        b.receive(
            signed_frame(a, [(destination, 256, 1)]), from_node=a.node_id
        )
    # Three new routes, two triggered frames: the third was
    # applied locally and suppressed on the air.
    assert len(route_frames(medium, b)) == 2
    assert all(b.routes.lookup(d) is not None for d in destinations[:3])
    assert c.routes.lookup(destinations[2]) is None

    # The periodic advertisement is exempt: own route plus the
    # three learned ones, two entries per frame, go out whole
    # even with the triggered budget spent — and C learns the
    # route suppression held back.
    before = len(route_frames(medium, b))
    assert b.advertise_routes() == 2
    assert len(route_frames(medium, b)) == before + 2
    assert c.routes.lookup(destinations[2]) is not None

    # Past the window (neighbors and routes, at 90 s, still live)
    # the next new route triggers again.
    clock.advance(61)
    before = len(route_frames(medium, b))
    b.receive(
        signed_frame(a, [(destinations[3], 256, 1)]), from_node=a.node_id
    )
    assert len(route_frames(medium, b)) == before + 1
    assert c.routes.lookup(destinations[3]) is not None


def test_suppressed_triggered_frame_counts_for_nobody():
    """A frame the aggregate budget suppresses is recorded for no
    destination: one destination alternating while the budget is
    spent must not spend its per-destination cap in silence, or it
    would still be capped after the aggregate window slides."""
    clock = FakeClock()
    medium, a, b, _c = make_chain(clock, triggered_route_budget=1)
    first, second = ghost("D1"), ghost("D2")
    b.receive(signed_frame(a, [(first, 256, 1)]), from_node=a.node_id)
    assert len(route_frames(medium, b)) == 1

    # Half a window later, budget still spent: six alternations of
    # the second destination, every one suppressed.
    clock.advance(30)
    for seqno in range(1, 7):
        metric = 256 if seqno % 2 else INFINITY_METRIC
        b.receive(
            signed_frame(a, [(second, metric, seqno)]), from_node=a.node_id
        )
    assert len(route_frames(medium, b)) == 1

    # The aggregate emission has left the window; the suppressed
    # attempts are still inside it, so if any had been recorded
    # against the destination its cap would refuse this one.
    clock.advance(31)
    b.receive(signed_frame(a, [(second, 256, 7)]), from_node=a.node_id)
    assert len(route_frames(medium, b)) == 2


def test_capped_destination_is_filtered_without_holding_its_frame_mate():
    """The per-destination filter runs before chunking: a frame
    carrying a capped destination beside a new one draws a
    triggered frame carrying the new one alone."""
    clock = FakeClock()
    medium, a, b, c = make_chain(clock)
    d, e = ghost("D"), ghost("E")
    for seqno in range(1, 5):
        metric = 256 if seqno % 2 else INFINITY_METRIC
        b.receive(signed_frame(a, [(d, metric, seqno)]), from_node=a.node_id)
    assert len(route_frames(medium, b)) == 4

    b.receive(
        signed_frame(a, [(d, 256, 5), (e, 256, 1)]), from_node=a.node_id
    )
    frames = route_frames(medium, b)
    assert len(frames) == 5
    assert [entry[0] for entry in decode_route_update(frames[-1]).entries] == [e]
    # Both were applied locally; only the capped emission was held.
    assert b.routes.lookup(d) is not None
    assert c.routes.lookup(e) is not None


def test_neighbor_expiry_retractions_share_the_triggered_budget():
    """prune_neighbors retractions go through the same triggered
    path: with the budget spent the route is still dropped
    locally, and no retraction frame goes out."""
    clock = FakeClock()
    medium, a, b, _c = make_chain(clock, expiry_s=10.0, triggered_route_budget=1)
    d = ghost("D")
    b.receive(signed_frame(a, [(d, 256, 1)]), from_node=a.node_id)
    assert len(route_frames(medium, b)) == 1
    assert b.routes.lookup(d) is not None

    clock.advance(11)  # A silent past expiry; the window has not slid
    removed = b.prune_neighbors()
    assert a.node_id in removed
    assert b.routes.lookup(d) is None
    assert len(route_frames(medium, b)) == 1
