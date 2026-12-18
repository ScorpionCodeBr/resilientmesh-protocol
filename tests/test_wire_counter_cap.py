"""Beacon counters and route sequence numbers are positive int32.

The beacon counter and the route seqno used to have no stated upper
bound, so the implementations invented different ranges: one
rejected a frame past 2,147,483,647 whole, the others accepted and
stored it. A route seqno is not origin-authenticated, so one
malicious neighbor could poison an honest relay with a huge-seqno
ghost; the relay then re-advertised it every round in a two-entry
chunk, and every strict neighbor rejected that chunk whole --
taking the innocent co-chunked destination with it until it
expired. The normative range is now 1..2,147,483,647 for both
fields: rejected at decode (whole frame, never clamped), refused
at the table/presence entry points and at creation, the own
beacon counter resets to 1 at the cap (a defined restart), and
the own seqno saturates instead of wrapping.

Every bound below is a fixed literal -- 2147483647, 2147483648,
3000000000 -- never the code's own cap constant read back, and
the oracle is real signed frames plus observable table state.
Frames past the cap are crafted by signing the raw CBOR payload,
because the creation paths now refuse to build them. Simulation
only; no radio claim.
"""

import time
from dataclasses import replace

import cbor2
import pytest

from rmp.identity import Identity
from rmp.node import Node
from rmp.presence import Beacon, NeighborTable
from rmp.routing import (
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


def make_node(name, medium, clock, x=0.0):
    """A node whose presence and route tables share `clock`, with no
    beacon rate-limit gap (the fake clock does not move on its own)."""
    identity = Identity.generate(name)
    node = Node(
        identity,
        medium=medium,
        profiles=[WIFI_LOSSLESS],
        presence=NeighborTable(clock=clock, min_beacon_gap_s=0.0),
        route_table=RouteTable(identity.node_id, clock=clock),
    )
    medium.set_position(node.node_id, x, 0)
    return node


def signed_route_frame(identity, entries):
    """One route frame through the real creation path (in-range only)."""
    return encode_route_update(
        RouteUpdate(
            signer_pubkey=identity.public_key_bytes,
            entries=tuple(entries),
        ).sign(identity.sign, identity.public_key_bytes)
    )


def raw_route_frame(identity, entries):
    """A genuinely signed route frame built from the raw CBOR payload,
    bypassing the creation guard the way a crafted sender would."""
    payload = {
        1: "RMP-ROUTE",
        2: identity.public_key_bytes,
        3: [
            [bytes.fromhex(dest), metric, seqno]
            for dest, metric, seqno in sorted(entries, key=lambda e: e[0])
        ],
    }
    signature = identity.sign(cbor2.dumps(payload, canonical=True))
    return cbor2.dumps({**payload, 4: signature}, canonical=True)


def raw_beacon_frame(identity, counter):
    """A genuinely signed beacon built from the raw CBOR payload,
    bypassing the creation guard the way a crafted sender would."""
    payload = {
        1: "RMP-BEACON",
        2: identity.public_key_bytes,
        3: identity.encryption_public_key_bytes,
        4: counter,
        5: int(time.time() * 1_000_000),
        6: identity.name,
    }
    signature = identity.sign(cbor2.dumps(payload, canonical=True))
    return cbor2.dumps({**payload, 7: signature}, canonical=True)


def test_route_seqno_past_int32_cap_rejected_whole_frame():
    """A seqno of 2147483648 makes the whole signed frame malformed:
    the ghost is not stored and the innocent destination in the same
    frame is not installed from it either (never clamped, never
    partially applied). The next clean frame installs the innocent
    destination, and 2147483647 exactly is accepted and stored."""
    clock = FakeClock()
    medium = SimulatedMedium(seed=11)
    victim = make_node("V", medium, clock, x=0.0)
    neighbor = make_node("B", medium, clock, x=60.0)
    neighbor.send_beacon()  # a real current neighbor first
    assert neighbor.node_id in victim.presence
    ghost = "00" * 32
    innocent = Identity.generate("C").node_id

    poisoned = raw_route_frame(
        neighbor.identity,
        [(ghost, 256, 2147483648), (innocent, 256, 1)],
    )
    assert len(poisoned) <= 200  # a frame a radio could really carry
    victim.receive(poisoned, from_node=neighbor.node_id)
    assert victim.routes.lookup(ghost) is None
    assert victim.routes.lookup(innocent) is None  # whole frame dropped
    assert victim.routes.seen_seqno(ghost) is None  # nothing remembered

    victim.receive(
        signed_route_frame(neighbor.identity, [(innocent, 256, 1)]),
        from_node=neighbor.node_id,
    )
    route = victim.routes.lookup(innocent)
    assert route is not None and route.seqno == 1

    # Boundary twin: the largest legal seqno is a real generation.
    victim.receive(
        signed_route_frame(neighbor.identity, [(ghost, 256, 2147483647)]),
        from_node=neighbor.node_id,
    )
    route = victim.routes.lookup(ghost)
    assert route is not None and route.seqno == 2147483647


def test_beacon_counter_past_int32_cap_rejected_cap_accepted():
    """A signed beacon at counter 2147483648 discovers nobody; the
    same sender at 2147483647 exactly is a neighbor with that
    counter. The rejected frame left no state behind to block it."""
    clock = FakeClock()
    medium = SimulatedMedium(seed=12)
    victim = make_node("V", medium, clock, x=0.0)
    sender = Identity.generate("S")

    victim.receive(raw_beacon_frame(sender, 2147483648))
    assert sender.node_id not in victim.presence
    assert sender.node_id not in victim.neighbors

    victim.receive(Beacon.create(sender, 2147483647).to_bytes())
    info = victim.presence.get(sender.node_id)
    assert info is not None and info.counter == 2147483647


def test_own_beacon_counter_resets_at_cap_peer_accepts_restart():
    """The own counter never passes the cap and never silences the
    node: the beacon after 2147483647 carries counter 1 with a newer
    signed timestamp, the peer accepts it as a restart, and the node
    still advertises routes afterwards."""
    clock = FakeClock()
    medium = SimulatedMedium(seed=13)
    node = make_node("N", medium, clock, x=0.0)
    peer = make_node("P", medium, clock, x=60.0)

    node._beacon_counter = 2147483646  # one beacon below the cap
    first = node.send_beacon()
    assert first.counter == 2147483647
    info = peer.presence.get(node.node_id)
    assert info is not None and info.counter == 2147483647

    time.sleep(0.01)  # the restart needs a strictly newer timestamp
    clock.advance(30.0)
    second = node.send_beacon()
    assert second.counter == 1
    assert second.timestamp_us > first.timestamp_us
    info = peer.presence.get(node.node_id)
    assert info is not None and info.counter == 1  # accepted as restart

    assert node.advertise_routes() >= 1
    assert peer.routes.lookup(node.node_id) is not None


def test_chunk_collateral_poison_never_stored_or_readvertised():
    """The honest-relay divergence, end to end: an attacker poisons
    relay R with a ghost at seqno 3000000000, R never stores it, and
    R's periodic advertisement -- captured from the medium -- carries
    the innocent destination and no ghost, so the victim installs the
    innocent route. Oracle: the victim's lookup and the real frames."""
    clock = FakeClock()
    medium = CountingMedium(seed=14)
    attacker = make_node("M", medium, clock, x=0.0)
    relay = make_node("R", medium, clock, x=60.0)
    victim = make_node("V", medium, clock, x=500.0)  # out of range for now
    attacker.send_beacon()
    relay.send_beacon()
    ghost = "00" * 32
    innocent = Identity.generate("D").node_id

    relay.receive(
        signed_route_frame(attacker.identity, [(innocent, 256, 1)]),
        from_node=attacker.node_id,
    )
    relay.receive(
        raw_route_frame(attacker.identity, [(ghost, 256, 3000000000)]),
        from_node=attacker.node_id,
    )
    assert relay.routes.lookup(innocent) is not None
    assert relay.routes.lookup(ghost) is None
    assert relay.routes.seen_seqno(ghost) is None

    # The victim comes into the relay's range and learns it is there;
    # only the relay's periodic advertisement can teach it routes.
    medium.set_position(victim.node_id, 120, 0)
    relay.send_beacon()
    assert victim.routes.lookup(innocent) is None
    mark = len(medium.emissions)
    relay.advertise_routes()
    frames = [
        raw for sender, raw in medium.emissions[mark:]
        if sender == relay.node_id and is_route_update(raw)
    ]
    assert frames
    advertised = [
        entry for raw in frames for entry in decode_route_update(raw).entries
    ]
    assert any(dest == innocent for dest, _metric, _seqno in advertised)
    assert all(dest != ghost for dest, _metric, _seqno in advertised)
    assert all(seqno != 3000000000 for _dest, _metric, seqno in advertised)
    assert victim.routes.lookup(innocent) is not None
    assert victim.routes.lookup(ghost) is None


def test_creation_refuses_counters_past_the_cap():
    """No creation path builds a frame past the cap -- beacon, route
    signing, or a directly assembled route update on its way to the
    wire -- and a boolean is not a counter either."""
    identity = Identity.generate("S")
    dest = Identity.generate("D").node_id
    assert Beacon.create(identity, 2147483647).counter == 2147483647
    with pytest.raises(ValueError):
        Beacon.create(identity, 2147483648)
    with pytest.raises(ValueError):
        Beacon.create(identity, True)
    with pytest.raises(ValueError):
        RouteUpdate(
            signer_pubkey=identity.public_key_bytes,
            entries=((dest, 256, 2147483648),),
        ).sign(identity.sign, identity.public_key_bytes)
    with pytest.raises(ValueError):
        RouteUpdate(
            signer_pubkey=identity.public_key_bytes,
            entries=((dest, 256, True),),
        ).sign(identity.sign, identity.public_key_bytes)
    with pytest.raises(ValueError):
        encode_route_update(RouteUpdate(
            signer_pubkey=identity.public_key_bytes,
            entries=((dest, 256, 3000000000),),
            signature=b"\x00" * 64,
        ))


def test_table_and_presence_entry_points_refuse_past_the_cap():
    """Defense in depth behind the decoders: a seqno or counter past
    the cap handed straight to the table or the presence table
    changes nothing and is not remembered -- a retraction included,
    so it cannot plant a tombstone either."""
    clock = FakeClock()
    table = RouteTable("ee" * 32, clock=clock)
    assert table.update("11" * 32, "22" * 32, 2147483648, 256) == "rejected"
    assert table.lookup("11" * 32) is None
    assert table.seen_seqno("11" * 32) is None
    assert table.update("11" * 32, "22" * 32, 3000000000, 65_535) == "rejected"
    assert table.seen_seqno("11" * 32) is None
    assert table.update("11" * 32, "22" * 32, 2147483647, 256) == "accepted"
    assert table.lookup("11" * 32).seqno == 2147483647

    sender = Identity.generate("S")
    unsigned = Beacon(
        node_id=sender.node_id,
        signing_pubkey=sender.public_key_bytes,
        encryption_pubkey=sender.encryption_public_key_bytes,
        counter=2147483648,
        timestamp_us=int(time.time() * 1_000_000),
        name="S",
        signature=b"",
    )
    crafted = replace(
        unsigned, signature=sender.sign(unsigned.signing_bytes()))
    assert crafted.verify()  # genuinely signed; only the range is wrong
    presence = NeighborTable(clock=clock, min_beacon_gap_s=0.0)
    assert presence.update(crafted) == "counter-out-of-range"
    assert sender.node_id not in presence


def test_bump_own_seqno_saturates_at_cap_rotation_starts_fresh():
    """The own seqno saturates at 2147483647 rather than wrapping or
    passing the cap; rotating identity is the way to a newer
    generation, and the new identity really starts at 1."""
    table = RouteTable("ee" * 32, clock=FakeClock())
    table.own_seqno = 2147483646
    assert table.bump_own_seqno() == 2147483647
    assert table.bump_own_seqno() == 2147483647
    assert table.own_seqno == 2147483647
    table.reidentify("ff" * 32)
    assert table.own_seqno == 1


def test_etx_gap_at_cap_boundary_stays_clamped():
    """A counter jump from 1 to the cap is a huge gap, not a huge
    window: the link-quality window still covers 16 expected
    beacons, 1 of them received."""
    sender = Identity.generate("S")
    presence = NeighborTable(clock=FakeClock(), min_beacon_gap_s=0.0)
    now_us = int(time.time() * 1_000_000)
    assert presence.update(
        Beacon.create(sender, 1, timestamp_us=now_us)) == "accepted"
    assert presence.update(
        Beacon.create(sender, 2147483647, timestamp_us=now_us + 1000)
    ) == "accepted"
    assert presence.link_quality(sender.node_id) == 1 / 16
