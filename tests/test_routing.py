"""Tests for Babel-inspired distance-vector routing (rmp/routing.py,
rmp/node.py, rmp/transports.py).

The key behaviors pinned here:
* a route-update frame is signed, fits a LoRa frame with 2 entries,
  and is rejected when tampered with;
* the route table applies Babel's feasibility condition (a newer
  sequence number wins; the same sequence number needs a strictly
  lower metric) and retractions only ever concern the path through
  their sender;
* on a chain A - B - C, routes converge and a message from A to C
  costs exactly 2 transmissions (one per hop) instead of a flood;
* a unicast with no known route — or a dead next hop — falls back
  to flooding, so the message still gets through.
"""

import cbor2
import pytest

from rmp import crypto
from rmp.ack import Ack, encode_ack
from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import Beacon, NeighborTable
from rmp.routing import (
    INFINITY_METRIC,
    LINK_COST,
    MAX_LINK_COST,
    MAX_ROUTES_PER_UPDATE,
    RouteTable,
    RouteUpdate,
    decode_route_update,
    encode_route_update,
    is_route_update,
    link_cost_for_quality,
)
from rmp.ack import is_ack
from rmp.fragment import fragment_bytes, is_fragment
from rmp.transports import SimulatedMedium, TransportProfile
from scripts.scale_sim import transmissions_for
from tests.conftest import WIFI_LOSSLESS

# Lossless LoRa (200-byte frames), so the routed-fragment tests are
# deterministic. Loss itself is tested separately, in test_fragment.py
# and test_ack.py.
LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)

# The demo's 500-character text: 694 bytes as CBOR, 6 fragments.
LONG_TEXT = (
    "We are stranded at the central square, need water and shelter. "
    * 8
)[:500]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class FakeClock:
    """A controllable monotonic clock (seconds)."""

    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_routed_node(name, medium, clock, x=0.0, y=0.0, min_beacon_gap_s=0.5):
    """A node whose presence table and route table share `clock`.

    `min_beacon_gap_s` is 0.5 s by default (the real rate limit); pass
    0.0 when a test sends many beacons on the frozen fake clock, so
    the receiver does not rate-limit them.
    """
    identity = Identity.generate(name)
    node = Node(
        identity,
        medium=medium,
        profiles=[WIFI_LOSSLESS],
        presence=NeighborTable(clock=clock, min_beacon_gap_s=min_beacon_gap_s),
        route_table=RouteTable(identity.node_id, clock=clock),
    )
    medium.set_position(node.node_id, x, y)
    return node


def converge(nodes):
    """Beacon once and advertise until every node routes to every other.

    Triggered updates propagate synchronously, so one round is
    usually enough; the loop is a safety net (and the assertion
    proves convergence instead of assuming it).
    """
    for node in nodes:
        node.send_beacon()
    for _ in range(3):
        for node in nodes:
            node.advertise_routes()
        if all(
            node.routes.lookup(other.node_id) is not None
            for node in nodes
            for other in nodes
            if other is not node
        ):
            return
    raise AssertionError("routes did not converge")


def signed_update(signer, entries):
    """A signed route-update frame from `signer` (an Identity)."""
    update = RouteUpdate(
        signer_pubkey=signer.public_key_bytes,
        entries=tuple(sorted(entries, key=lambda e: e[0])),
    ).sign(signer.sign, signer.public_key_bytes)
    return update


# ---------------------------------------------------------------------------
# The route-update frame
# ---------------------------------------------------------------------------

def test_route_update_round_trip_and_verify():
    alice = Identity.generate("Alice")
    bob = Identity.generate("Bob")
    carol = Identity.generate("Carol")
    update = signed_update(
        alice, [(bob.node_id, 0, 1), (carol.node_id, 256, 3)]
    )
    raw = encode_route_update(update)
    decoded = decode_route_update(raw)
    assert decoded.entries == update.entries
    assert decoded.verify(alice.node_id)
    assert not decoded.verify(bob.node_id)  # signed by Alice, not Bob


def test_route_update_tampered_entry_fails_verify():
    alice = Identity.generate("Alice")
    bob = Identity.generate("Bob")
    update = signed_update(alice, [(bob.node_id, 0, 1)])
    decoded = decode_route_update(encode_route_update(update))
    tampered = RouteUpdate(
        signer_pubkey=decoded.signer_pubkey,
        entries=((bob.node_id, 999, 1),),  # metric changed, same signature
        signature=decoded.signature,
    )
    assert not tampered.verify(alice.node_id)


def test_route_update_frame_fits_lora():
    """2 entries fit a 200-byte LoRa frame; 3 do not — that is why
    the cap is 2 (see rmp/routing.py)."""
    alice = Identity.generate("Alice")
    others = [Identity.generate(f"N{i}") for i in range(3)]
    one = signed_update(alice, [(others[0].node_id, 0, 1)])
    assert len(encode_route_update(one)) == 153
    two = signed_update(
        alice,
        [(others[0].node_id, 0, 1), (others[1].node_id, 256, 1)],
    )
    assert len(encode_route_update(two)) == 192
    assert len(encode_route_update(two)) <= 200
    three = signed_update(
        alice,
        [
            (others[0].node_id, 0, 1),
            (others[1].node_id, 256, 1),
            (others[2].node_id, 512, 1),
        ],
    )
    with pytest.raises(ValueError, match="at most 2"):
        encode_route_update(three)
    assert len(three.to_bytes()) > 200


def test_is_route_update_discrimination():
    alice = Identity.generate("Alice")
    beacon = Beacon.create(alice, 1)
    assert not is_route_update(beacon.to_bytes())
    ack = Ack("aa" * 16, 1, frozenset({0})).sign(
        alice.sign, alice.public_key_bytes
    )
    assert not is_route_update(encode_ack(ack))
    assert not is_route_update(b"not cbor")
    assert not is_route_update(b"{}")
    update = signed_update(alice, [(alice.node_id, 0, 1)])
    assert is_route_update(encode_route_update(update))


def test_decode_rejects_malformed_updates():
    alice = Identity.generate("Alice")
    bob = Identity.generate("Bob")
    good = {
        1: "RMP-ROUTE",
        2: alice.public_key_bytes,
        3: [[bytes.fromhex(bob.node_id), 0, 1]],
        4: b"\x00" * 64,
    }

    def with_change(changes):
        data = dict(good)
        data.update(changes)
        return cbor2.dumps(data)

    assert decode_route_update(with_change({})).entries == (
        (bob.node_id, 0, 1),
    )
    with pytest.raises(ValueError):
        decode_route_update(with_change({1: "RMP-ACK"}))
    with pytest.raises(ValueError):
        decode_route_update(with_change({2: b"short"}))
    with pytest.raises(ValueError):
        decode_route_update(with_change({4: b"short"}))
    with pytest.raises(ValueError):  # metric above infinity
        decode_route_update(with_change({3: [[bytes.fromhex(bob.node_id), 65536, 1]]}))
    with pytest.raises(ValueError):  # seqno 0
        decode_route_update(with_change({3: [[bytes.fromhex(bob.node_id), 0, 0]]}))
    with pytest.raises(ValueError):  # same destination twice
        decode_route_update(
            with_change(
                {3: [
                    [bytes.fromhex(bob.node_id), 0, 1],
                    [bytes.fromhex(bob.node_id), 256, 1],
                ]}
            )
        )
    with pytest.raises(ValueError):  # more entries than fit LoRa
        decode_route_update(
            with_change(
                {3: [
                    [bytes.fromhex(bob.node_id), 0, 1],
                    [bytes.fromhex(alice.node_id), 0, 1],
                    [bytes.fromhex(bob.node_id), 0, 1],
                ]}
            )
        )


# ---------------------------------------------------------------------------
# The route table: feasibility, retraction, expiry
# ---------------------------------------------------------------------------

def test_table_stores_route_with_link_cost():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0) == "accepted"
    route = table.lookup("dest")
    assert route is not None
    assert route.next_hop == "next"
    assert route.metric == LINK_COST  # advertised 0 + one link
    assert route.seqno == 1


# ---------------------------------------------------------------------------
# Link cost: ETX-like, from the measured beacon-reception ratio
# ---------------------------------------------------------------------------

def test_link_cost_for_quality():
    assert link_cost_for_quality(None) == LINK_COST  # unmeasured: assume good
    assert link_cost_for_quality(1.0) == LINK_COST
    assert link_cost_for_quality(0.5) == 2 * LINK_COST
    assert link_cost_for_quality(0.25) == 4 * LINK_COST
    assert link_cost_for_quality(0.1) == 2560  # ceil(256 / 0.1)
    assert link_cost_for_quality(1 / 16) == MAX_LINK_COST  # worst measurable
    assert link_cost_for_quality(0.01) == MAX_LINK_COST  # capped, not infinite
    assert link_cost_for_quality(0.0) == MAX_LINK_COST
    with pytest.raises(ValueError):
        link_cost_for_quality(1.5)
    with pytest.raises(ValueError):
        link_cost_for_quality(-0.1)


def test_table_stores_route_with_measured_link_cost():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0, link_cost=512) == "accepted"
    route = table.lookup("dest")
    assert route.metric == 512  # advertised 0 + the measured link
    assert route.link_cost == 512


def test_table_rejects_bad_link_cost():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0, link_cost=0) == "rejected"
    assert table.update("dest", "next", 1, 0, link_cost=MAX_LINK_COST + 1) == "rejected"
    assert table.update("dest", "next", 1, 0, link_cost=True) == "rejected"
    assert table.lookup("dest") is None


def test_refresh_recosts_route_when_link_degrades():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0, link_cost=LINK_COST) == "accepted"
    assert table.lookup("dest").metric == LINK_COST
    # The same neighbor re-advertises the same destination at the
    # same advertised metric, but this node's link to it degraded:
    # the route is re-costed in place instead of waiting for expiry.
    assert table.update("dest", "next", 1, 0, link_cost=1024) == "refreshed"
    route = table.lookup("dest")
    assert route.metric == 1024
    assert route.link_cost == 1024
    assert route.next_hop == "next"  # re-costed, never re-routed


def test_refresh_recosts_route_when_link_improves():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0, link_cost=1024) == "accepted"
    # The same neighbor re-advertises the same destination at the
    # same advertised metric, but this node's link to it improved:
    # the strictly better metric is accepted (a new best route).
    assert table.update("dest", "next", 1, 0, link_cost=LINK_COST) == "accepted"
    assert table.lookup("dest").metric == LINK_COST
    assert table.lookup("dest").link_cost == LINK_COST


def test_refresh_still_rejects_metric_increase_from_neighbor():
    # A higher metric *advertised by the neighbor* is still rejected,
    # even from the same next hop: counting to infinity stays
    # impossible. Only this node's own link cost may raise a metric.
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0) == "accepted"
    assert table.update("dest", "next", 1, 256) == "rejected"
    assert table.lookup("dest").metric == LINK_COST


def test_refresh_recosting_lets_a_better_path_win():
    # The direct link degrades, so the route through another neighbor
    # — advertised at the same time, at a higher metric — wins.
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "direct", 1, 0, link_cost=LINK_COST) == "accepted"
    assert table.lookup("dest").next_hop == "direct"
    assert table.update("dest", "direct", 1, 0, link_cost=1024) == "refreshed"
    assert table.lookup("dest").metric == 1024
    assert table.update("dest", "relay", 1, 256, link_cost=LINK_COST) == "accepted"
    route = table.lookup("dest")
    assert route.next_hop == "relay"
    assert route.metric == 2 * LINK_COST


def test_table_rejects_self_routes():
    clock = FakeClock()
    alice = Identity.generate("Alice")
    bob = Identity.generate("Bob")
    table = RouteTable(alice.node_id, clock=clock)
    assert table.update(alice.node_id, bob.node_id, 1, 0) == "rejected"
    assert table.update(bob.node_id, alice.node_id, 1, 0) == "rejected"


def test_feasibility_newer_seqno_wins_even_with_worse_metric():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next-a", 1, 0) == "accepted"
    # A newer generation wins even when the path is worse: it is
    # genuinely newer information (the origin re-advertised).
    assert table.update("dest", "next-b", 2, 5000) == "accepted"
    route = table.lookup("dest")
    assert route.next_hop == "next-b"
    assert route.metric == 5000 + LINK_COST


def test_feasibility_same_seqno_lower_metric_wins():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next-a", 1, 512) == "accepted"
    assert table.update("dest", "next-b", 1, 256) == "accepted"
    assert table.lookup("dest").next_hop == "next-b"


def test_feasibility_same_seqno_worse_metric_rejected():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next-a", 1, 0) == "accepted"
    assert table.update("dest", "next-b", 1, 256) == "rejected"
    assert table.lookup("dest").next_hop == "next-a"


def test_feasibility_older_seqno_rejected():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next-a", 5, 0) == "accepted"
    assert table.update("dest", "next-b", 4, 0) == "rejected"
    assert table.lookup("dest").seqno == 5


def test_refresh_extends_expiry_without_changing_route():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 0) == "accepted"
    clock.advance(80)
    assert table.update("dest", "next", 1, 0) == "refreshed"
    clock.advance(80)  # 160 s after the first update, 80 after the refresh
    assert table.lookup("dest") is not None
    clock.advance(20)  # past the refreshed expiry
    assert table.lookup("dest") is None


def test_retraction_removes_and_blocks_stale_then_expires():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 256) == "accepted"
    assert table.update("dest", "next", 1, INFINITY_METRIC) == "retracted"
    assert table.lookup("dest") is None
    # A stale finite advertisement from the same generation must not
    # resurrect the retracted route.
    assert table.update("dest", "next", 1, 0) == "rejected"
    assert table.lookup("dest") is None
    # After the source-table entry expires, the destination is
    # re-learnable from scratch.
    clock.advance(91)
    assert table.update("dest", "next", 1, 0) == "accepted"


def test_retraction_only_concerns_the_path_through_its_sender():
    """A retraction from A must not kill a direct route via C."""
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "c", 1, 0) == "accepted"  # direct, via C
    assert table.update("dest", "a", 1, INFINITY_METRIC) == "rejected"
    assert table.lookup("dest") is not None
    assert table.lookup("dest").next_hop == "c"
    # ... but a retraction from C itself does remove it.
    assert table.update("dest", "c", 1, INFINITY_METRIC) == "retracted"
    assert table.lookup("dest") is None


def test_table_expiry_and_remove_via():
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    table.update("d1", "b", 1, 0)
    table.update("d2", "b", 1, 0)
    table.update("d3", "c", 1, 0)
    removed = table.remove_via("b")
    assert [r.destination for r in removed] == ["d1", "d2"]
    assert table.lookup("d3") is not None
    clock.advance(91)
    assert table.prune()[0].destination == "d3"
    assert len(table) == 0


def test_table_full_ignores_new_destinations():
    clock = FakeClock()
    table = RouteTable("self", clock=clock, max_routes=2)
    assert table.update("d1", "n", 1, 0) == "accepted"
    assert table.update("d2", "n", 1, 0) == "accepted"
    assert table.update("d3", "n", 1, 0) == "rejected"
    # ... but an existing route can still improve.
    assert table.update("d1", "n", 2, 0) == "accepted"


def test_source_table_capped_against_retraction_flood():
    # A retraction for a destination with no route still stored a
    # source-table entry, so one neighbor advertising retractions
    # for ever-new destinations grew it without bound (the route
    # table itself was already capped). Past the cap the oldest
    # entry with no live route is evicted; re-remembering refreshes
    # an entry's place, and an entry backing a live route is never
    # evicted — losing it would let an older generation overwrite
    # that route.
    clock = FakeClock()
    table = RouteTable("self", clock=clock, max_seen_destinations=3)
    for i in range(16):
        assert table.update(f"r{i}", "n", 1, INFINITY_METRIC) == "ignored"
    assert len(table) == 0
    assert list(table._seen_seqno) == ["r13", "r14", "r15"]
    # The newest retraction still blocks a stale finite
    # advertisement from its generation; the evicted oldest no
    # longer does (the documented cost, like expiry).
    assert table.update("r15", "n", 1, 0) == "rejected"
    assert table.update("r0", "n", 1, 0) == "accepted"
    # "r0" is now a live route: a further flood evicts the
    # retraction-only entries around it, never its own.
    for i in range(16, 24):
        assert table.update(f"r{i}", "n", 1, INFINITY_METRIC) == "ignored"
    assert table.seen_seqno("r0") == 1
    assert table.lookup("r0") is not None
    assert len(table._seen_seqno) == 3
    # With every entry backing a live route, a retraction for an
    # unknown destination is ignored and not remembered, and a new
    # finite route is rejected rather than stored unremembered.
    full = RouteTable(
        "self", clock=clock, max_routes=8, max_seen_destinations=2
    )
    assert full.update("d1", "n", 1, 0) == "accepted"
    assert full.update("d2", "n", 1, 0) == "accepted"
    assert full.update("dx", "n", 1, INFINITY_METRIC) == "ignored"
    assert full.seen_seqno("dx") is None
    assert full.update("d3", "n", 1, 0) == "rejected"
    assert full.lookup("d3") is None
    # Retracting a live route still works and keeps its generation.
    assert full.update("d1", "n", 1, INFINITY_METRIC) == "retracted"
    assert full.update("d1", "n", 1, 0) == "rejected"
    with pytest.raises(ValueError):
        RouteTable("self", max_seen_destinations=0)


# ---------------------------------------------------------------------------
# Nodes: convergence, routed forwarding, fallback, retraction
# ---------------------------------------------------------------------------

def test_routes_converge_on_a_chain():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    c = make_routed_node("C", medium, clock, 120, 0)
    converge([a, b, c])
    assert a.routes.lookup(b.node_id).next_hop == b.node_id
    assert a.routes.lookup(b.node_id).metric == LINK_COST
    assert a.routes.lookup(c.node_id).next_hop == b.node_id
    assert a.routes.lookup(c.node_id).metric == 2 * LINK_COST
    assert c.routes.lookup(a.node_id).next_hop == b.node_id
    assert c.routes.lookup(a.node_id).metric == 2 * LINK_COST
    assert b.routes.lookup(a.node_id).metric == LINK_COST
    assert b.routes.lookup(c.node_id).metric == LINK_COST


def test_lossy_direct_link_routes_via_clean_relay():
    """ETX: a lossy direct link costs more than a clean two-hop path.

    Triangle A-B-C, all three pairs in range: A-B and B-C are clean,
    but the A-C link loses 75% of frames. After enough beacons to
    measure the A-C link as lossy, A must route to C via B (2 x 256)
    instead of directly (256 / ~0.25 = ~1024) — and the message must
    arrive, instead of being lost on the shortcut 3 times out of 4.
    """
    medium = SimulatedMedium(seed=2)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0, min_beacon_gap_s=0.0)
    b = make_routed_node("B", medium, clock, 0, 60, min_beacon_gap_s=0.0)
    c = make_routed_node("C", medium, clock, 60, 0, min_beacon_gap_s=0.0)
    medium.set_link_loss(a.node_id, c.node_id, 0.75)
    # Beacon rounds first, so the link quality is measured before any
    # route is learned; then advertise until routes converge — and a
    # few rounds more, so the metrics settle (a route learned in the
    # first round can still be re-costed once the quality is known,
    # exactly as the scale simulation's 3-round convergence does).
    for _ in range(16):
        for node in (a, b, c):
            node.send_beacon()
    converge([a, b, c])
    for _ in range(3):
        for node in (a, b, c):
            node.advertise_routes()
    quality = a.presence.link_quality(c.node_id)
    assert quality is not None and quality < 0.5
    route = a.routes.lookup(c.node_id)
    assert route.next_hop == b.node_id
    assert route.metric == 2 * LINK_COST
    # The message travels the clean path: all 10 arrive.
    delivered = 0
    for _ in range(10):
        packet = a.send_text(c.node_id, "via the clean path")
        if any(p.packet_id == packet.packet_id for p in c.inbox):
            delivered += 1
    assert delivered == 10


def test_routed_message_costs_one_transmission_per_hop():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    c = make_routed_node("C", medium, clock, 120, 0)
    converge([a, b, c])
    packet = a.send_text(c.node_id, "Hi C, routed!")
    assert any(p.packet_id == packet.packet_id for p in c.inbox)
    # Exactly 2 transmissions (A -> B, B -> C): nobody else relayed it.
    assert transmissions_for(medium, packet.packet_id) == 2
    senders = {
        rec.from_node for rec in medium.deliveries
        if rec.packet_id == packet.packet_id
    }
    assert senders == {a.node_id, b.node_id}


def test_unicast_without_route_falls_back_to_flooding():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    c = make_routed_node("C", medium, clock, 120, 0)
    d = make_routed_node("D", medium, clock, 180, 0)
    converge([a, b, c])
    # D never beaconed and never advertised: nobody has a route to it.
    assert a.routes.lookup(d.node_id) is None
    packet = a.send_text(d.node_id, "Hello D, via flood")
    assert any(p.packet_id == packet.packet_id for p in d.inbox)
    # Flooding: B and C both relayed it on the way to D.
    senders = {
        rec.from_node for rec in medium.deliveries
        if rec.packet_id == packet.packet_id
    }
    assert senders == {a.node_id, b.node_id, c.node_id}


def test_routed_packet_stored_when_next_hop_offline():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    c = make_routed_node("C", medium, clock, 120, 0)
    converge([a, b, c])
    medium.set_online(c.node_id, False)
    packet = a.send_text(c.node_id, "C, wait for you!")
    assert not any(p.packet_id == packet.packet_id for p in c.inbox)
    # B received it from A (unicast), could not reach C, flooded as a
    # fallback, and stored it: the packet is not lost.
    assert packet.packet_id in b.store
    medium.set_online(c.node_id, True)
    delivered = b.retry_pending()
    assert packet.packet_id in delivered.get(c.node_id, [])
    assert any(p.packet_id == packet.packet_id for p in c.inbox)


def test_update_from_non_neighbor_is_ignored():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    m = make_routed_node("M", medium, clock, 25, 0)  # in range of A
    converge([a, b])
    ghost = Identity.generate("Ghost").node_id  # a destination A never heard of
    # M never beaconed: A does not know it as a neighbor, so its
    # route update is ignored even though it is signed.
    assert a.receive(
        encode_route_update(signed_update(m.identity, [(ghost, 0, 1)]))
    ) == "route-update"
    assert a.routes.lookup(ghost) is None
    # Once M beacons, the same update is accepted: neighbor trust is
    # the boundary (see rmp/routing.py — a malicious neighbor can lie
    # about routes, like in Babel).
    m.send_beacon()
    assert a.receive(
        encode_route_update(signed_update(m.identity, [(ghost, 0, 1)]))
    ) == "route-update"
    route = a.routes.lookup(ghost)
    assert route is not None and route.next_hop == m.node_id


def test_forged_update_is_ignored():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    m = make_routed_node("M", medium, clock, 25, 0)
    converge([a, b])
    m.send_beacon()
    # M takes B's genuine update, changes the metric, and re-sends it
    # without re-signing: the signature no longer matches, so A keeps
    # its direct route to B untouched.
    genuine = signed_update(b.identity, [(b.node_id, 0, 1)])
    forged = RouteUpdate(
        signer_pubkey=genuine.signer_pubkey,
        entries=((b.node_id, 9999, 1),),
        signature=genuine.signature,
    )
    assert a.receive(encode_route_update(forged)) == "route-update"
    route = a.routes.lookup(b.node_id)
    assert route is not None
    assert route.next_hop == b.node_id and route.metric == LINK_COST
    # ... and signing with the attacker's own key while claiming to be
    # B fails the same way (the key does not hash to B's node_id).
    impersonating = RouteUpdate(
        signer_pubkey=m.identity.public_key_bytes,
        entries=((b.node_id, 0, 1),),
    ).sign(m.identity.sign, m.identity.public_key_bytes)
    assert not impersonating.verify(b.node_id)


def test_broadcast_still_floods_with_routes_known():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    c = make_routed_node("C", medium, clock, 120, 0)
    converge([a, b, c])
    packet = a.send_sos("SOS! Need help.")
    assert any(p.packet_id == packet.packet_id for p in b.inbox)
    assert any(p.packet_id == packet.packet_id for p in c.inbox)


def test_neighbor_loss_retracts_routes_downstream():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    c = make_routed_node("C", medium, clock, 120, 0)
    d = make_routed_node("D", medium, clock, 180, 0)
    converge([a, b, c, d])
    assert a.routes.lookup(d.node_id).next_hop == b.node_id
    assert b.routes.lookup(d.node_id).next_hop == c.node_id
    # D goes silent. A, B and C keep beaconing and advertising (like
    # the real beacon thread does), so only D expires: after 90 s of
    # silence, C prunes it — and retracts D, so B and A drop their
    # routes at once (B's direct route to C itself is untouched: the
    # retraction only concerns the path through C).
    for _ in range(4):
        clock.advance(25)
        for node in (a, b, c):
            node.send_beacon()
            node.advertise_routes()
    assert c.routes.lookup(d.node_id) is None
    assert b.routes.lookup(d.node_id) is None
    assert a.routes.lookup(d.node_id) is None
    assert b.routes.lookup(c.node_id) is not None
    assert b.routes.lookup(c.node_id).next_hop == c.node_id
    # ... and a message to D now floods (no route) instead of dying
    # silently at a dead next hop: D still receives it, through B
    # and C relaying.
    packet = a.send_text(d.node_id, "D, are you there?")
    assert any(p.packet_id == packet.packet_id for p in d.inbox)
    senders = {
        rec.from_node for rec in medium.deliveries
        if rec.packet_id == packet.packet_id
    }
    assert senders == {a.node_id, b.node_id, c.node_id}


def test_revoked_node_cannot_advertise_routes():
    medium = SimulatedMedium(seed=1)
    clock = FakeClock()
    a = make_routed_node("A", medium, clock, 0, 0)
    b = make_routed_node("B", medium, clock, 60, 0)
    converge([a, b])
    b.revoke_self("compromised")
    with pytest.raises(RuntimeError, match="revoked"):
        b.advertise_routes()
    # The revocation flooded to A, which dropped its route to B (a
    # route via the revoked node), so a later update from B is ignored
    # and nothing comes back.
    assert a.routes.lookup(b.node_id) is None
    assert a.receive(
        encode_route_update(signed_update(b.identity, [(b.node_id, 0, 1)]))
    ) == "route-update"
    assert a.routes.lookup(b.node_id) is None


# Routed fragments over LoRa (v0.7)
# ---------------------------------------------------------------------------

def make_routed_lora_node(name, medium, clock, x=0.0, y=0.0):
    """A node on lossless LoRa whose presence and route tables share
    `clock` (like `make_routed_node`, but LoRa, so long texts
    fragment)."""
    identity = Identity.generate(name)
    node = Node(
        identity,
        medium=medium,
        profiles=[LORA_LOSSLESS],
        presence=NeighborTable(clock=clock),
        route_table=RouteTable(identity.node_id, clock=clock),
    )
    medium.set_position(node.node_id, x, y)
    return node


def make_lora_grid(seed: int = 1):
    """Six nodes on LoRa, range 100 m:

        A(0,0) — B(60,0) — C(120,0) — D(180,0)
                  |           |
                  E(60,60) — F(120,60)

    A reaches D in 3 hops (via B, C or via E, F); a broadcast from A
    reaches B *and* E, so a broadcast fragment and a routed fragment
    are distinguishable by who receives them. Returns
    (medium, {"A": node, ...}).
    """
    medium = SimulatedMedium(seed=seed)
    clock = FakeClock()
    nodes = {
        name: make_routed_lora_node(name, medium, clock, x, y)
        for name, (x, y) in {
            "A": (0, 0), "B": (60, 0), "C": (120, 0), "D": (180, 0),
            "E": (60, 60), "F": (120, 60),
        }.items()
    }
    return medium, nodes


def route_steps(nodes, src: str, dst: str) -> list[tuple[str, str]]:
    """The (from, next-hop) steps of `src`'s route to `dst`, by
    following each node's route table. (Which 3-hop path wins — via
    B, C or via E, F — is whatever converged first; the test follows
    the tables instead of assuming one.)"""
    steps = []
    current = nodes[src]
    seen = set()
    while current.node_id != nodes[dst].node_id:
        route = current.routes.lookup(nodes[dst].node_id)
        assert route is not None, f"{src} has no route to {dst}"
        nxt = next(
            node for node in nodes.values()
            if node.node_id == route.next_hop
        )
        steps.append((current.node_id, route.next_hop))
        assert route.next_hop not in seen, "route loops"
        seen.add(route.next_hop)
        current = nxt
    return steps


def track_frames(medium):
    """Record (from, to) of every fragment and ACK transmission on
    `medium`, as they are transmitted. Returns
    ``(fragments, acks)``: two lists of ``(from_node, to_node)``.

    Needed because delivery records cannot tell a fragment from an
    ACK: both are recorded under the original packet_id (an ACK
    answers a packet, so it carries that packet's id — see
    ``rmp/node.py``). A best-effort long text still gets ACKed by
    its destination (the destination ACKs every fragment batch it
    holds, reliable or not — the sender just ignores them without a
    tracker entry), so counting deliveries by packet_id mixes the 18
    fragment transmissions with the 18 routed ACK transmissions on
    this grid. Classifying the raw bytes as they go out keeps the
    two apart.
    """
    fragments: list[tuple[str, str]] = []
    acks: list[tuple[str, str]] = []
    orig_transmit = medium.transmit
    orig_transmit_to = medium.transmit_to

    def _record(data, sender_id, reached):
        for to_node in reached:
            if is_fragment(data):
                fragments.append((sender_id, to_node))
            elif is_ack(data):
                acks.append((sender_id, to_node))

    def transmit(sender_id, profile, data, packet_id):
        reached = orig_transmit(sender_id, profile, data, packet_id)
        _record(data, sender_id, reached)
        return reached

    def transmit_to(sender_id, profile, data, packet_id, target_id):
        reached = orig_transmit_to(
            sender_id, profile, data, packet_id, target_id
        )
        _record(data, sender_id, reached)
        return reached

    medium.transmit = transmit
    medium.transmit_to = transmit_to
    return fragments, acks


def test_routed_fragments_cost_one_transmission_per_fragment_per_hop():
    medium, nodes = make_lora_grid()
    fragments, acks = track_frames(medium)
    converge(list(nodes.values()))
    a, d = nodes["A"], nodes["D"]
    packet = a.send_text(d.node_id, LONG_TEXT)
    n_frags = len(fragment_bytes(packet.to_cbor(), packet.packet_id))
    assert n_frags == 6  # the demo's 500-character text, 694 bytes CBOR
    received = next(
        (p for p in d.inbox if p.packet_id == packet.packet_id), None
    )
    assert received is not None
    assert received.payload.get("text") == LONG_TEXT
    steps = route_steps(nodes, "A", "D")
    assert len(steps) == 3  # A -> D is 3 hops on this grid
    # 6 fragments x 3 hops = 18 transmissions, each one exactly along
    # the route — nobody off the path (the other branch) ever heard a
    # fragment. Flooded, the same message would cost one broadcast per
    # fragment per node that reassembles it.
    assert len(fragments) == n_frags * len(steps)
    assert sorted(fragments) == sorted(steps * n_frags)
    # The ACKs that answer the fragments route back along the
    # fragments' return path (breadcrumbs, v0.7): one ACK per fragment
    # (5 partial + 1 complete), each travelling the 3 hops back to the
    # origin — 18 transmissions, each one exactly along the reverse
    # route. Before routed ACKs they flooded, and cost far more than
    # the fragments; the test pins that the two are counted separately
    # and that the ACKs now cost the same as the fragments.
    return_steps = [(to, frm) for frm, to in reversed(steps)]
    assert len(acks) == n_frags * len(steps)
    assert sorted(acks) == sorted(return_steps * n_frags)


def test_routed_fragments_fall_back_to_flood_when_next_hop_offline():
    medium, nodes = make_lora_grid()
    fragments, _acks = track_frames(medium)
    converge(list(nodes.values()))
    a, d = nodes["A"], nodes["D"]
    next_hop = a.routes.lookup(d.node_id).next_hop
    medium.set_online(next_hop, False)
    packet = a.send_text(d.node_id, LONG_TEXT)
    received = next(
        (p for p in d.inbox if p.packet_id == packet.packet_id), None
    )
    assert received is not None
    assert received.payload.get("text") == LONG_TEXT
    # A's unicast to the dead next hop failed, so the fragments were
    # flooded instead: they reached a neighbor that is NOT on A's
    # routed path — and from there the message still found D.
    others = {
        node.node_id
        for node in nodes.values()
        if node.node_id not in (a.node_id, next_hop)
    }
    assert any(
        from_node == a.node_id and to_node in others
        for from_node, to_node in fragments
    )


def test_routed_fragments_without_route_flood_as_before():
    medium, nodes = make_lora_grid()
    fragments, _acks = track_frames(medium)
    # No beacons, no route updates: nobody has a route to anyone.
    a, d, e = nodes["A"], nodes["D"], nodes["E"]
    assert a.routes.lookup(d.node_id) is None
    packet = a.send_text(d.node_id, LONG_TEXT)
    received = next(
        (p for p in d.inbox if p.packet_id == packet.packet_id), None
    )
    assert received is not None
    assert received.payload.get("text") == LONG_TEXT
    # Flooding: fragments reached E (off the shortest path) and were
    # re-broadcast by every node that reassembled them — far more
    # transmissions than the 6 x 3 routed ones.
    assert any(to_node == e.node_id for _, to_node in fragments)
    assert len(fragments) > 6 * 3


def test_reliable_send_routes_fragments():
    medium, nodes = make_lora_grid()
    fragments, _acks = track_frames(medium)
    converge(list(nodes.values()))
    a, d = nodes["A"], nodes["D"]
    packet, result = a.send_text_reliable(
        d.node_id, LONG_TEXT, max_attempts=3, ack_wait_s=0.01
    )
    assert result.delivered
    assert result.attempts == 1
    assert result.fragments_sent == 6
    received = next(
        (p for p in d.inbox if p.packet_id == packet.packet_id), None
    )
    assert received is not None
    assert received.payload.get("text") == LONG_TEXT
    # A only ever transmits fragments for its own packet (ACKs are
    # recorded, never forwarded, by the originator): a broadcast
    # would have delivered each fragment to both of A's neighbors,
    # a unicast to the next hop only.
    next_hop = a.routes.lookup(d.node_id).next_hop
    from_a = [
        (from_node, to_node)
        for from_node, to_node in fragments
        if from_node == a.node_id
    ]
    assert len(from_a) == 6
    assert all(to_node == next_hop for _, to_node in from_a)

def test_route_metric_never_reaches_infinity_too_far_rejected_etx_crossing_recovers():
    """A stored route metric stays below infinity (65,535), always.

    Decode already rejected an advertised metric above 65,535, but
    the table added the local link cost uncapped: 65,534 + 256 was
    stored as a real route at 65,790, lookup returned it for
    forwarding, and the next re-advertisement chunk carrying it was
    rejected whole by every conforming peer -- taking the innocent
    route in the same chunk with it. An honest node hits the same
    wall without an attacker: 17 hops at the maximum link cost
    already pass infinity. Fixed values below; the oracle is the
    observable outcome and lookup, not the code's own arithmetic.
    """
    clock = FakeClock()
    own, hop, other = "ee" * 32, "22" * 32, "33" * 32
    table = RouteTable(own, clock=clock)

    # Boundary, exactly: 65,534 is a real route, 65,535 is not.
    assert table.update("11" * 32, hop, 1, 65_278, link_cost=256) == "accepted"
    assert table.lookup("11" * 32).metric == 65_534
    assert table.update("44" * 32, hop, 1, 65_279, link_cost=256) == "rejected"
    assert table.lookup("44" * 32) is None
    # The too-far seqno was not remembered: a clean path at the same
    # seqno is accepted at once, not blocked until expiry.
    assert table.update("44" * 32, other, 1, 0, link_cost=256) == "accepted"
    assert table.lookup("44" * 32).metric == 256

    # The poisoned ghost itself: never stored, same seqno still open.
    assert table.update("00" * 32, hop, 1, 65_534, link_cost=256) == "rejected"
    assert table.lookup("00" * 32) is None
    assert table.update("00" * 32, other, 1, 0, link_cost=256) == "accepted"

    # ETX degradation crossing: the neighbor's advertisement is
    # unchanged, only the measured local link got worse. The route
    # drops without locking the generation.
    dest = "55" * 32
    assert table.update(dest, hop, 5, 63_000, link_cost=256) == "accepted"
    assert table.lookup(dest).metric == 63_256
    assert table.update(dest, hop, 5, 63_000, link_cost=4_096) == "unreachable"
    assert table.lookup(dest) is None
    # Older generations stay rejected, and a same-seqno path worse
    # than the dropped route cannot replace it (it may run through
    # this node -- feasibility is not waived by the drop).
    assert table.update(dest, other, 4, 0, link_cost=256) == "rejected"
    assert table.update(dest, other, 5, 65_000, link_cost=256) == "rejected"
    assert table.lookup(dest) is None
    # A strictly better clean path at the same seqno restores it.
    assert table.update(dest, other, 5, 1_000, link_cost=256) == "accepted"
    assert table.lookup(dest).metric == 1_256

    # Or the same link improving again restores the same path, even
    # at a metric above the one it dropped from.
    dest2 = "66" * 32
    assert table.update(dest2, hop, 5, 63_000, link_cost=256) == "accepted"
    assert table.update(dest2, hop, 5, 63_000, link_cost=4_096) == "unreachable"
    assert table.update(dest2, hop, 5, 63_000, link_cost=512) == "accepted"
    assert table.lookup(dest2).metric == 63_512


def test_poisoned_ghost_route_does_not_erase_the_victims_own_advertisement():
    """Node level: a ghost at 65,534 sorted into the victim's first
    re-advertisement chunk used to make every neighbor reject the
    whole frame, so the victim vanished from their route tables.
    Now the ghost is never stored and the victim's own route still
    reaches its neighbor. Simulation only."""
    clock = FakeClock()
    medium = SimulatedMedium(seed=2)
    attacker = make_routed_node("M", medium, clock, x=0.0)
    victim = make_routed_node("A", medium, clock, x=60.0)
    neighbor = make_routed_node("C", medium, clock, x=120.0)
    for node in (attacker, victim, neighbor):
        node.send_beacon()
    ghost = "00" * 32
    frame = RouteUpdate(
        signer_pubkey=attacker.identity.public_key_bytes,
        entries=((ghost, 65_534, 1),),
    ).sign(attacker.identity.sign, attacker.identity.public_key_bytes)
    victim.receive(encode_route_update(frame))
    assert victim.routes.lookup(ghost) is None
    victim.advertise_routes()
    assert neighbor.routes.lookup(victim.node_id) is not None
    assert neighbor.routes.lookup(ghost) is None


def test_replayed_retraction_cannot_keep_a_destination_dead():
    """A retraction is one-shot state, never a refresh (SPEC 4.7).

    Route frames carry no timestamp or nonce, so anyone in range can
    capture an honest neighbor's one-shot retraction and replay the
    exact bytes while the signer remains a neighbor. That used to
    renew the tombstone's 90 s expiry (and its eviction place) every
    time, even with no route left to remove, so one captured frame a
    minute suppressed a live destination's route forever -- the
    legitimate sequence number could never outbid it. Times below
    are literals against the 90 s expiry; the oracle is the
    observable outcome and lookup. Simulation only; no radio.
    """
    clock = FakeClock()
    medium = SimulatedMedium(seed=3)
    # Out of radio range of each other: every frame below is handed
    # over by the test, so the captured bytes are exactly the bytes
    # replayed and nothing else reaches the victim.
    victim = make_routed_node("V", medium, clock, x=0.0)
    relay = make_routed_node("R", medium, clock, x=500.0)
    destination = Identity.generate("D").node_id
    finite = encode_route_update(
        signed_update(relay.identity, [(destination, 256, 1)]))
    retraction = encode_route_update(
        signed_update(relay.identity, [(destination, 65_535, 1)]))

    def beacon():
        # The signer stays an honest current neighbor throughout:
        # that is what makes the captured frame replayable at all.
        victim.receive(relay.send_beacon().to_bytes())

    beacon()
    assert victim.receive(finite) == "route-update"
    assert victim.routes.lookup(destination).next_hop == relay.node_id
    assert victim.routes.lookup(destination).metric == 512
    assert victim.receive(retraction) == "route-update"
    assert victim.routes.lookup(destination) is None
    clock.advance(60)
    beacon()
    victim.receive(retraction)  # the captured bytes, replayed
    # (a) Inside the original 90 s the tombstone still does its job:
    # a same-generation finite advertisement is not resurrected.
    clock.advance(20)  # 80 s after the retraction
    beacon()
    victim.receive(finite)
    assert victim.routes.lookup(destination) is None
    # Past the original expiry the replay bought nothing: the live
    # destination is re-learned. (A replay after this point would
    # remove the live route again, like any retraction from its
    # next hop -- no tombstone is ever held open by replaying into an
    # empty table.)
    clock.advance(15)  # 95 s after the retraction
    beacon()
    victim.receive(finite)
    assert victim.routes.lookup(destination) is not None
    assert victim.routes.lookup(destination).metric == 512

    # (b) A destination never seen: the tombstone is still created
    # (a stale finite copy arriving just after must not resurrect
    # it), but it is born non-renewable.
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 65_535) == "ignored"
    clock.advance(60)
    assert table.update("dest", "next", 1, 65_535) == "ignored"
    clock.advance(20)  # 80 s: still blocked
    assert table.update("dest", "next", 1, 0) == "rejected"
    clock.advance(15)  # 95 s: learnable
    assert table.update("dest", "next", 1, 0) == "accepted"
    assert table.lookup("dest") is not None

    # (c) A strictly higher sequence number is genuinely newer
    # information: it replaces the tombstone and blocks for its own
    # window -- and a replay of that generation renews nothing.
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next", 1, 65_535) == "ignored"
    clock.advance(60)
    assert table.update("dest", "next", 2, 65_535) == "ignored"
    clock.advance(35)  # 95 s after the first, 35 s into the second
    assert table.update("dest", "next", 2, 0) == "rejected"
    assert table.update("dest", "next", 2, 65_535) == "ignored"  # replay
    clock.advance(60)  # 155 s: past the second window (60 + 90)
    assert table.update("dest", "next", 2, 0) == "accepted"
    assert table.lookup("dest") is not None

    # (d) A distance-dropped generation: a same-sequence retraction
    # still locks it (no same-generation recovery after it), but
    # keeps the original expiry instead of extending it.
    clock = FakeClock()
    table = RouteTable("self", clock=clock)
    assert table.update("dest", "next-a", 5, 63_000, link_cost=256) == "accepted"
    assert table.update("dest", "next-a", 5, 63_000, link_cost=4_096) == "unreachable"
    assert table.lookup("dest") is None
    clock.advance(60)
    assert table.update("dest", "next-a", 5, 65_535) == "ignored"
    clock.advance(10)  # 70 s: locked, so even a clean path is refused
    assert table.update("dest", "next-b", 5, 1_000, link_cost=256) == "rejected"
    clock.advance(25)  # 95 s after the drop: the lock expired with it
    assert table.update("dest", "next-b", 5, 1_000, link_cost=256) == "accepted"
    assert table.lookup("dest").metric == 1_256

    # (e) No eviction-place touch either: a replayed tombstone is
    # still the oldest entry, so past the cap it is the one evicted,
    # not a younger tombstone.
    clock = FakeClock()
    table = RouteTable("self", clock=clock, max_seen_destinations=3)
    for dest in ("r0", "r1", "r2"):
        assert table.update(dest, "next", 1, 65_535) == "ignored"
    clock.advance(60)
    assert table.update("r0", "next", 1, 65_535) == "ignored"  # replay
    assert table.update("r3", "next", 1, 65_535) == "ignored"
    # r1 is still remembered; r0, the oldest, was evicted.
    assert table.update("r1", "next", 1, 0) == "rejected"
    assert table.update("r0", "next", 1, 0) == "accepted"
    assert table.lookup("r0") is not None
