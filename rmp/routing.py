"""Babel-inspired distance-vector routing (SPEC, section 4.7).

v0.7: controlled flooding (``rmp/router.py``) works for a neighborhood,
but the scale evaluation (``docs/ROUTING_AT_SCALE.md``) measured what
it costs as the mesh grows — 9 transmissions per message at 10 nodes,
~79 at 200, 5–25x the shortest path — and recommended a Babel-inspired
distance-vector, which the author approved on 2026-12-08 (BATMAN and OLSR
set aside). This module is that implementation.

How it works, in one paragraph: every node keeps a route table
(destination -> next hop, sequence number, metric) and periodically
advertises it — signed, to direct neighbors only, never forwarded —
together with the signed presence beacons (v0.5) that already prove
who is nearby. A node forwards a unicast packet to the next hop of
its best route instead of flooding it; SOS and broadcasts still flood
by design, and a unicast with no known route (or a dead next hop)
falls back to flooding, so a message still gets through while routes
converge. The scale simulation measures the saving against the same
shortest-path oracle as the flooding evaluation.

Design decisions (read before changing this file):

* **The route update is a link-layer frame, not a packet.** Like the
  ACK (``rmp/ack.py``) and the beacon (``rmp/presence.py``), it is a
  small signed CBOR map of its own: the sender's Ed25519 public key
  (32 bytes) rides in the frame, so a receiver can check that the key
  hashes to the sender's node_id and verify the signature — no prior
  key exchange needed. The signature covers the marker, the signer
  key and the entries. Updates are never forwarded (there is no TTL
  field at all): a node only ever learns routes from a direct
  neighbor, and only from a neighbor it already knows from its
  presence beacons — an update from a stranger is ignored.
* **Metric: one perfect hop costs 256, infinity is 65535.** Babel's
  units, not hop count. The cost of a link is ETX-like: the node
  measures the beacon-reception ratio of each neighbor (a gap in the
  strictly increasing beacon counter means beacons were lost —
  ``rmp/presence.py``, no extra traffic) and the link costs
  ``256 / ratio``, capped at 4096 (a link that delivers 1 beacon in
  16, the worst the window can measure). A lossy direct link can
  therefore cost more than a clean two-hop path, and the route table
  prefers the clean path. A new neighbor is assumed good (ratio 1.0
  after its first beacon) until its beacons prove otherwise. The
  frame and the table never change: the metric already had room for
  a lossy link.
* **Sequence numbers keep it loop-free (Babel's feasibility
  condition).** Each route carries the sequence number of the node
  it leads to. An update is accepted when its sequence number is
  newer than anything seen for that destination, or when the
  sequence number is the same and the metric is strictly lower
  (or equal, from the same next hop — a refresh). Anything else is
  rejected. Because a sequence number only changes when the origin
  restarts or retracts — never periodically — a newer sequence number
  always means genuinely newer information, so metrics can never
  count upward around a loop: a node only ever accepts a strictly
  better metric for the same generation. Stale routes do not need a
  sequence number to die: they expire after 90 s without a refresh
  (three update rounds, the same as neighbor expiry).
* **A refresh may re-cost a route, never re-route it.** When the
  same neighbor re-advertises the same destination at the same
  advertised metric, only this node's measured link cost may have
  moved — so the stored metric is updated to the new link cost in
  place (a degrading link gets more expensive at once instead of
  waiting for the route to expire). The next hop never changes on
  a refresh and the neighbor's advertised metric must be unchanged,
  so a metric increase from a neighbor is still rejected: counting
  to infinity stays impossible. The honest limit is downstream: a
  neighbor that learned this route keeps the old lower metric until
  the route expires or a new sequence number arrives, because it
  rejects a higher metric for the same generation (see SPEC 4.7).
* **Retractions are one-shot, with the route's own sequence number.**
  When a node loses a route — its next hop vanished from the
  neighbor table — it advertises that destination once with metric
  infinity, so downstream nodes drop their copy immediately instead
  of waiting for expiry. A retraction only ever concerns the path
  through its sender: it removes a route only when that route's next
  hop is the sender, so one node's retraction can never kill a
  neighbor's direct route. The retraction reuses the route's
  sequence number, and the source table remembers it: a stale finite
  advertisement for the same destination (same sequence number,
  no route) is rejected. The source-table entry itself expires after
  90 s, so a genuinely live destination is re-learned at most one
  expiry window later — and meanwhile the flood fallback still
  delivers to it. A retraction is one-shot state, never a refresh:
  repeating one for a generation already remembered, with no live
  route left to remove, changes nothing (no expiry renewal, no
  eviction-place touch), so a captured frame replayed while its
  signer stays a neighbor cannot keep a destination dead. There is no periodic sequence-number bump and no
  Babel-style sequence-number request yet (future work, SPEC 4.7).
* **At most 2 routes per update frame.** A frame with 2 entries is
  192 bytes and still fits a 200-byte LoRa frame; 3 entries are 231
  bytes and do not (verified by ``test_route_update_frame_fits_lora``). A full table
  is therefore sent as several small frames, and a triggered update
  (on a route change) carries only the changed entries — usually
  one. This is the honest price of fitting LoRa: on a 200-node mesh
  a full-table round is many small frames, and the scale simulation
  counts them as control traffic instead of hiding them.
* **Triggered updates are damped.** When a route changes, the node
  advertises just the changed entries at once (a triggered update,
  like Babel's) — but only when the route is *new* or was
  *retracted*. A better path to a known destination (a new next hop
  or a lower metric) rides the next periodic advertisement instead:
  during convergence a node can improve the same route many times
  (a long detour, then shorter and shorter paths, each through a
  different neighbor), and advertising every improvement would
  re-flood the mesh for each one — at N=50 that was 41,508 control
  frames to converge, against 5,600 with this rule. Reachability
  still converges in one triggered round; only the metric takes a
  few periodic rounds to settle, and a packet sent in that window
  takes the longer path it already knows (it still arrives if the
  path fits TTL 5).
* **Trust model (honest limit).** A route update is authenticated
  to the *neighbor that sent it*, not to the route's origin: entries
  carry no per-origin signature (one would not fit LoRa). A
  malicious neighbor can therefore lie about routes — advertise a
  low metric to a destination it cannot reach, and blackhole the
  traffic sent to it — exactly as in Babel without extra mechanisms.
  RMP's packets themselves stay end-to-end signed, so a lying
  neighbor can delay or drop a message, never forge or read one
  (unless it is also the destination). See SPEC section 10.
* **Fragmented packets route too.** Routing applies to packets that
  fit in one frame on the transport *and* to fragments: each fragment
  is unicast to the next hop (a relay reassembles, then re-fragments
  and routes onward), with a per-fragment flood fallback when the
  next hop is unreachable. The ACKs that answer fragments route back
  along the fragments' return path (breadcrumbs — see ``rmp/ack.py``
  and SPEC section 6.6): the destination unicasts each ACK to the
  neighbor that delivered the fragment, and each relay forwards it
  to the neighbor it first heard the packet from, with a flood
  fallback when the next hop is unreachable or no breadcrumb exists.
* **TTL still caps the hop count.** A routed packet travels at most
  5 hops (``DEFAULT_TTL``), like a flooded one — routing fixes the
  *cost* of a message, not its *reach*. Pairs more than 5 hops apart
  still cannot be delivered; raising the TTL for routed unicast is
  a separate decision (see ``docs/ROUTING_AT_SCALE.md``).
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass

import cbor2

from rmp import crypto
from rmp.cborframe import (
    MAX_WIRE_COUNTER,
    has_exact_keys,
    loads_frame,
    wire_counter_in_range,
)
from rmp.limits import error_repr
from rmp.presence import LINK_QUALITY_WINDOW

# CBOR map keys of a route-update frame (see the module docstring).
_ROUTE_MARKER = 1
_ROUTE_SIGNER = 2
_ROUTE_ENTRIES = 3
_ROUTE_SIGNATURE = 4

#: Marker that identifies a route-update frame (a packet has the int
#: ``2`` at key 1, a fragment has ``"RMP-FRAG"``, an ACK has
#: ``"RMP-ACK"``, a beacon has ``"RMP-BEACON"`` — an update can never
#: be mistaken for any of them).
ROUTE_MARKER = "RMP-ROUTE"

#: Largest frame a route update may occupy (the LoRa frame size,
#: SPEC 6.3). A frame with MAX_ROUTES_PER_UPDATE entries fits;
#: one more entry does not (verified by the tests).
MAX_ROUTE_UPDATE_BYTES = 200

#: How many routes one update frame carries at most. A frame with 2
#: entries is 192 bytes; with 3 it is 231 and no longer fits LoRa.
MAX_ROUTES_PER_UPDATE = 2

#: Cost of one perfect link, in metric units (Babel's units: a hop
#: over a perfect link costs 256, so a lossy link can later cost
#: more without changing the frame or the table).
LINK_COST = 256

#: Largest cost one link may have: a link that delivers 1 beacon in
#: LINK_QUALITY_WINDOW (the worst the window can measure) costs
#: LINK_COST * LINK_QUALITY_WINDOW — 16 perfect hops for one bad
#: hop. A worse link is unusable, and the neighbor expires on
#: silence anyway (see ``link_cost_for_quality``).
MAX_LINK_COST = LINK_COST * LINK_QUALITY_WINDOW  # 4096


def link_cost_for_quality(reception_ratio: float | None) -> int:
    """The link cost for a measured beacon-reception ratio (ETX-like).

    A perfect link (ratio 1.0) costs LINK_COST (256); a link that
    delivers half its beacons costs twice that, and so on — the cost
    is the expected number of transmissions per successful delivery
    (ETX), in Babel units, rounded up. ``None`` (no beacons measured
    yet — the neighbor is unknown) costs LINK_COST: a new neighbor
    is assumed good until proven otherwise, exactly as Babel assumes
    a new link is good. The cost is capped at MAX_LINK_COST (a
    1-in-16 link). Raises ValueError for a ratio outside [0, 1].
    """
    if reception_ratio is None:
        return LINK_COST
    if not 0.0 <= reception_ratio <= 1.0:
        raise ValueError(
            f"reception ratio must be between 0 and 1, got {reception_ratio!r}"
        )
    if reception_ratio <= 0.0:
        return MAX_LINK_COST
    return min(MAX_LINK_COST, math.ceil(LINK_COST / reception_ratio))

#: Metric that means "no route" — a retraction (Babel's infinity).
INFINITY_METRIC = 65_535

#: Largest metric a real route may have. A finite advertisement
#: whose metric plus the local link cost reaches INFINITY_METRIC
#: is too far to route to: it is rejected unremembered, never
#: stored and never clamped (SPEC section 4.7). Clamping would
#: advertise a metric no path actually has and could close a
#: forwarding loop around the clamped value; storing it above
#: infinity made every conforming peer reject the whole
#: re-advertisement chunk carrying it.
MAX_ROUTE_METRIC = INFINITY_METRIC - 1

#: Default period between full route advertisements (same as the
#: beacon interval: routes are refreshed on the same schedule as
#: presence, so a neighbor and its routes expire together).
DEFAULT_ROUTE_UPDATE_INTERVAL_S = 30.0

#: How long a route lives without a refresh (3 update rounds, the
#: same as neighbor expiry in ``rmp/presence.py``). A route that is
#: not refreshed in this time is removed — and its source-table
#: entry expires with it, so the destination can be re-learned.
DEFAULT_ROUTE_EXPIRY_S = 90.0

#: Largest route table. When full, new destinations are ignored
#: (existing routes are never evicted to make room for a stranger).
DEFAULT_MAX_ROUTES = 1_024

#: Largest source table (the highest sequence number remembered per
#: destination, even after its route is gone — see ``RouteTable``).
#: The route table was capped, but this one was not: a retraction
#: for a destination with no route still stored an entry, so one
#: neighbor advertising retractions for ever-new destinations grew
#: it without bound inside the expiry window (route updates carry
#: no rate limit). Past the cap the oldest entry with no live route
#: is evicted — an entry backing a live route is never evicted, or
#: an older generation could overwrite that route — and a retraction
#: that cannot be remembered is simply ignored. The only cost of an
#: eviction is that a stale finite advertisement for the evicted
#: destination can be learned again, like after its entry expires.
DEFAULT_MAX_SEEN_DESTINATIONS = 1_024


# ---------------------------------------------------------------------------
# Route table
# ---------------------------------------------------------------------------

@dataclass
class Route:
    """One route: how to reach `destination`, and how good the path is."""

    destination: str  # node_id of the destination
    next_hop: str  # node_id of the direct neighbor to send to
    seqno: int  # sequence number of the route's origin (loop freedom)
    metric: int  # cost of the path (LINK_COST per perfect hop)
    expires_at: float  # monotonic time when this route dies without refresh
    # The measured cost of the first hop (this node's link to the
    # next hop, ETX-like — see ``link_cost_for_quality``): a refresh
    # re-costs the route when only this moved (see ``RouteTable.update``).
    link_cost: int = LINK_COST


class RouteTable:
    """The route table: destination -> next hop, sequence number, metric.

    ``own_node_id`` is this node's address: routes to it (via a
    neighbor) are never stored — a node does not route to itself
    through someone else. ``clock`` is the monotonic clock
    (injectable, so tests can control time without sleeping).
    """

    def __init__(
        self,
        own_node_id: str,
        expiry_s: float = DEFAULT_ROUTE_EXPIRY_S,
        max_routes: int = DEFAULT_MAX_ROUTES,
        clock=None,
        max_seen_destinations: int = DEFAULT_MAX_SEEN_DESTINATIONS,
    ):
        if max_seen_destinations < 1:
            raise ValueError(
                "max_seen_destinations must be >= 1, "
                f"got {max_seen_destinations}"
            )
        self.own_node_id = own_node_id
        self.expiry_s = expiry_s
        self.max_routes = max_routes
        self.max_seen_destinations = max_seen_destinations
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        # Addresses that are this node (the current one plus retired
        # ones after key rotations): updates about them are ignored
        # as self-routes, and routes via them are never stored.
        self._self_ids: set[str] = {own_node_id}
        # This node's router sequence number (starts at 1, strictly
        # increasing while the node runs; restarts at 1 if the node
        # restarts — same known limit as the beacon counter, see
        # ``rmp/presence.py``). It only changes when the node
        # retracts or restarts; there is no periodic bump.
        self.own_seqno = 1
        self._routes: dict[str, Route] = {}
        # Highest sequence number ever seen per destination, even
        # after the route is gone (Babel's source table): a stale
        # advertisement for a retracted destination is rejected
        # until this entry expires. Entries expire with the route
        # (``expiry_s`` after the last accepted update), so a live
        # destination is always re-learnable.
        self._seen_seqno: dict[str, int] = {}
        self._seen_expires_at: dict[str, float] = {}
        # Routes dropped because a link-cost refresh carried their
        # metric to infinity: destination -> (stored metric, next
        # hop, advertised metric) at the drop. The generation stays
        # in the source table (older ones stay rejected) but is not
        # locked like a retraction: a strictly better clean path at
        # the same seqno, or the same path once the link improves,
        # restores it. Cleared with the source entry it belongs to.
        self._distance_dropped: dict[str, tuple[int, str, int]] = {}

    # -- own identity -------------------------------------------------------

    def bump_own_seqno(self) -> int:
        """Increment this node's router sequence number and return it.

        Used when the node must override stale information about
        itself (a retraction of its own route). Not called
        periodically: a newer sequence number must always mean
        genuinely newer information, or metrics could count upward
        around a loop (see the module docstring).

        Saturates at MAX_WIRE_COUNTER rather than wrapping or
        passing the wire cap: a node at the cap has no strictly
        greater generation to issue under this identity and must
        rotate identity (``reidentify``) for a newer one.
        """
        with self._lock:
            self.own_seqno = min(MAX_WIRE_COUNTER, self.own_seqno + 1)
            return self.own_seqno

    def reidentify(self, new_node_id: str) -> None:
        """Move this table to a new own address (key rotation, v0.7).

        The old address stays in the self set, so updates about it
        are still ignored as self-routes, and routes via the old
        address are dropped (the medium knows the node under the new
        address now; those routes fall back to flooding until they
        expire — see ``rmp/node.py``).
        """
        with self._lock:
            self._self_ids.add(self.own_node_id)
            self.own_node_id = new_node_id
            # A new identity is a new origin: its sequence number
            # starts at 1, like the beacon counter. Keeping the old
            # value would also defeat the one escape from the wire
            # cap -- a node saturated at MAX_WIRE_COUNTER rotates
            # identity for a newer generation, and must not arrive
            # saturated under the new address too.
            self.own_seqno = 1

    # -- updates ------------------------------------------------------------

    def update(
        self,
        destination: str,
        next_hop: str,
        seqno: int,
        advertised_metric: int,
        now: float | None = None,
        link_cost: int = LINK_COST,
    ) -> str:
        """Apply one advertised route. Returns one of:

        * ``"accepted"`` — a new route, or a strictly better one
          (newer sequence number, or same sequence number with a
          lower metric);
        * ``"refreshed"`` — the same route again (same sequence
          number, same next hop): only the expiry moved — or the
          metric was re-costed because this node's measured link
          cost moved while the neighbor's advertised metric did not
          (see the module docstring);
        * ``"retracted"`` — a retraction (metric infinity) removed
          the route (or confirmed it is gone);
        * ``"rejected"`` — stale, malformed, a route to self, or
          the table is full;
        * ``"ignored"`` — a retraction for a destination with no
          live route: a never-seen or strictly newer generation is
          remembered in the source table (when it has room), while
          a repeat of the remembered generation changes nothing —
          no expiry renewal and no eviction-place touch, only a
          distance-drop marker, if any, is locked (see
          ``_retract_locked``);
        * ``"unreachable"`` — a refresh whose re-costed metric
          reached infinity dropped the route, without locking its
          generation (see ``_distance_dropped``). A finite entry
          that is simply too far (advertised plus link cost at or
          above infinity) is ``"rejected"`` and its seqno is not
          remembered, so a clean path at the same seqno still wins.

        `advertised_metric` is the metric as the neighbor advertised
        it; the stored metric adds this node's measured link cost
        to that neighbor (`link_cost`, ETX-like — see
        ``link_cost_for_quality``; LINK_COST when the link was never
        measured), except for a retraction (infinity stays
        infinity). A route's own sequence number is the origin's,
        not the neighbor's.
        """
        now = self._clock() if now is None else now
        with self._lock:
            if destination in self._self_ids or destination == self.own_node_id:
                return "rejected"  # never route to self via a neighbor
            if next_hop in self._self_ids or next_hop == self.own_node_id:
                return "rejected"  # never route via self
            if not wire_counter_in_range(seqno):
                # Past the int32 cap (or below 1): rejected and not
                # remembered, a retraction included, so it can plant
                # neither a route nor a tombstone. The decoder drops
                # such a frame whole; this is the same bound at the
                # table entry point.
                return "rejected"
            if (
                isinstance(advertised_metric, bool)
                or not isinstance(advertised_metric, int)
                or advertised_metric < 0
                or advertised_metric > INFINITY_METRIC
            ):
                return "rejected"
            if (
                isinstance(link_cost, bool)
                or not isinstance(link_cost, int)
                or link_cost < 1
                or link_cost > MAX_LINK_COST
            ):
                return "rejected"

            # A source-table entry that expired no longer counts: the
            # destination is re-learnable from scratch (its route
            # expired at the same time). Without this, a retraction
            # would block re-learning forever.
            seen_expires = self._seen_expires_at.get(destination)
            if seen_expires is not None and now > seen_expires:
                del self._seen_seqno[destination]
                del self._seen_expires_at[destination]
                self._distance_dropped.pop(destination, None)
            seen = self._seen_seqno.get(destination)
            # A retraction only ever concerns the path through its
            # sender: if this node's route to the destination goes
            # via a different neighbor (or straight to the
            # destination), the retraction is about another path and
            # must not touch it. Without this check, one node's
            # retraction would kill its neighbors' direct routes.
            if advertised_metric == INFINITY_METRIC:
                current = self._routes.get(destination)
                if current is not None and next_hop != current.next_hop:
                    return "rejected"
                if seen is not None and seqno < seen:
                    return "rejected"  # older generation: stale retraction
                return self._retract_locked(destination, seqno, now)
            if seen is not None and seqno < seen:
                return "rejected"  # older generation: stale advertisement
            if seen is not None and seqno == seen:
                current = self._routes.get(destination)
                new_metric = advertised_metric + link_cost
                if current is None:
                    dropped = self._distance_dropped.get(destination)
                    if dropped is None:
                        # The route is gone but the generation is
                        # remembered (a retraction was seen): a finite
                        # advertisement from the same generation is
                        # stale and must not resurrect it.
                        return "rejected"
                    # Dropped for distance, not retracted: the same
                    # generation may return, but feasibility is not
                    # waived. Either a strictly better clean path
                    # than the dropped route (a worse same-seqno path
                    # may run through this node), or the very same
                    # path -- same next hop, same advertised metric
                    # -- once the local link improves enough.
                    if new_metric > MAX_ROUTE_METRIC:
                        return "rejected"
                    old_metric, old_hop, old_advertised = dropped
                    if not (
                        new_metric < old_metric
                        or (next_hop == old_hop
                            and advertised_metric == old_advertised)
                    ):
                        return "rejected"
                    if len(self._routes) >= self.max_routes:
                        return "rejected"  # table full; marker stays
                    return self._store_locked(
                        destination, next_hop, seqno,
                        new_metric, now, link_cost,
                    )
                if new_metric > MAX_ROUTE_METRIC:
                    if (
                        next_hop == current.next_hop
                        and advertised_metric
                        == current.metric - current.link_cost
                    ):
                        # Only the measured local link moved, and it
                        # carried this route to infinity: drop it
                        # rather than store or advertise a metric no
                        # conforming peer accepts. No retraction is
                        # triggered -- downstream copies simply stop
                        # being refreshed -- and the generation stays
                        # open under the recovery rule above.
                        self._distance_dropped[destination] = (
                            current.metric, current.next_hop,
                            advertised_metric,
                        )
                        del self._routes[destination]
                        self._seen_expires_at[destination] = (
                            now + self.expiry_s
                        )
                        return "unreachable"
                    return "rejected"  # too far; route unchanged
                if new_metric < current.metric:
                    return self._store_locked(
                        destination, next_hop, seqno,
                        new_metric, now, link_cost,
                    )
                if next_hop == current.next_hop and (
                    new_metric == current.metric
                    # The neighbor's advertised metric is unchanged
                    # (it equals what this route was stored with) —
                    # only this node's measured link cost moved.
                    or advertised_metric == current.metric - current.link_cost
                ):
                    # A refresh from the same neighbor. The metric is
                    # re-costed in place when only the link cost
                    # moved — a degrading link gets more expensive at
                    # once instead of waiting for the route to
                    # expire. A higher metric advertised by the
                    # neighbor is still rejected below: counting to
                    # infinity stays impossible.
                    current.link_cost = link_cost
                    current.metric = new_metric
                    current.expires_at = now + self.expiry_s
                    # A refresh extends the source entry too: while
                    # the route is live, a stale advertisement from
                    # an older generation must stay rejected.
                    self._seen_expires_at[destination] = now + self.expiry_s
                    return "refreshed"
                return "rejected"
            # Newer generation than anything seen (or the first one):
            # it wins even with a worse metric — it is genuinely
            # newer information. Unless it is too far to route to:
            # then it is rejected WITHOUT remembering its seqno, so
            # a clean path at that same seqno from another neighbor
            # is not blocked until expiry. An older live route stays
            # until it expires on its own.
            if advertised_metric + link_cost > MAX_ROUTE_METRIC:
                return "rejected"
            if destination not in self._routes and len(self._routes) >= self.max_routes:
                return "rejected"  # table full
            return self._store_locked(
                destination, next_hop, seqno,
                advertised_metric + link_cost, now, link_cost,
            )

    def _remember_seen_locked(
        self, destination: str, seqno: int, now: float
    ) -> bool:
        """Remember `destination`'s generation in the source table,
        bounded by ``max_seen_destinations`` (see
        ``DEFAULT_MAX_SEEN_DESTINATIONS``). Re-remembering a known
        destination refreshes its place. Past the cap the oldest
        entry with no live route is evicted; an entry backing a
        live route is never evicted. Returns False when every entry
        backs a live route and this destination cannot be
        remembered at all."""
        self._distance_dropped.pop(destination, None)
        if destination in self._seen_seqno:
            del self._seen_seqno[destination]
            del self._seen_expires_at[destination]
        elif len(self._seen_seqno) >= self.max_seen_destinations:
            for oldest in self._seen_seqno:
                if oldest not in self._routes:
                    del self._seen_seqno[oldest]
                    del self._seen_expires_at[oldest]
                    self._distance_dropped.pop(oldest, None)
                    break
            else:
                return False
        self._seen_seqno[destination] = seqno
        self._seen_expires_at[destination] = now + self.expiry_s
        return True

    def _touch_seen_locked(self, destination: str) -> None:
        """Move a source-table entry to the newest place without
        changing its generation or expiry, so a route removed
        locally (its retraction is about to be advertised) is not
        the first entry a retraction flood evicts."""
        if destination in self._seen_seqno:
            self._seen_seqno[destination] = self._seen_seqno.pop(destination)
            self._seen_expires_at[destination] = (
                self._seen_expires_at.pop(destination)
            )

    def _store_locked(
        self, destination: str, next_hop: str, seqno: int, metric: int, now: float,
        link_cost: int = LINK_COST,
    ) -> str:
        """Store a route (caller holds the lock and checked feasibility)."""
        if not self._remember_seen_locked(destination, seqno, now):
            return "rejected"  # source table full of live routes
        self._routes[destination] = Route(
            destination=destination,
            next_hop=next_hop,
            seqno=seqno,
            metric=metric,
            expires_at=now + self.expiry_s,
            link_cost=link_cost,
        )
        return "accepted"

    def _retract_locked(self, destination: str, seqno: int, now: float) -> str:
        """Apply a retraction (caller holds the lock and checked the
        sequence number): drop the route and remember the generation
        so a stale finite advertisement cannot resurrect it. When
        the source table is full of live routes the generation
        cannot be remembered and the retraction is only ignored —
        storing it anyway is what let retractions for ever-new
        destinations grow the table without bound."""
        removed = self._routes.pop(destination, None) is not None
        if not removed and self._seen_seqno.get(destination) == seqno:
            # One-shot state, never a refresh (SPEC section 4.7):
            # this generation is already remembered and no live
            # route was removed, so a repeat -- a captured frame
            # replayed while its signer stays a neighbor -- renews
            # neither the expiry nor the eviction place. The one
            # exception is a distance-drop marker: the retraction
            # still locks that generation, keeping the original
            # expiry.
            self._distance_dropped.pop(destination, None)
            return "ignored"
        self._remember_seen_locked(destination, seqno, now)
        return "retracted" if removed else "ignored"

    # -- lookups ------------------------------------------------------------

    def lookup(self, destination: str, now: float | None = None) -> Route | None:
        """The route to `destination`, or None when unknown or expired.

        An expired route is removed on lookup, so a later update for
        the same destination is judged against the source table
        (which still remembers the generation until it expires too).
        """
        now = self._clock() if now is None else now
        with self._lock:
            route = self._routes.get(destination)
            if route is None:
                return None
            if now > route.expires_at:
                del self._routes[destination]
                return None
            return route

    def all_routes(self, now: float | None = None) -> list[Route]:
        """All live routes, sorted by destination (so advertisements
        are deterministic). Expired routes are removed first."""
        now = self._clock() if now is None else now
        with self._lock:
            self._prune_locked(now)
            return [self._routes[dest] for dest in sorted(self._routes)]

    def seen_seqno(self, destination: str) -> int | None:
        """The highest sequence number seen for `destination` (None
        when nothing was ever seen, or the entry expired)."""
        with self._lock:
            expires_at = self._seen_expires_at.get(destination)
            if expires_at is not None and self._clock() > expires_at:
                del self._seen_seqno[destination]
                del self._seen_expires_at[destination]
                self._distance_dropped.pop(destination, None)
                return None
            return self._seen_seqno.get(destination)

    # -- removal ------------------------------------------------------------

    def remove(self, destination: str) -> Route | None:
        """Remove one route immediately. Returns the removed route,
        or None when there was none. (The source-table entry stays:
        a retraction must still be honored for it.)"""
        with self._lock:
            removed = self._routes.pop(destination, None)
            if removed is not None:
                self._touch_seen_locked(destination)
            return removed

    def remove_via(self, next_hop: str) -> list[Route]:
        """Remove all routes whose next hop is `next_hop` (a neighbor
        went away). Returns the removed routes, in destination order
        — the caller advertises a retraction for each of them."""
        with self._lock:
            removed = [
                route for route in self._routes.values()
                if route.next_hop == next_hop
            ]
            for route in removed:
                del self._routes[route.destination]
                self._touch_seen_locked(route.destination)
            return sorted(removed, key=lambda r: r.destination)

    def prune(self, now: float | None = None) -> list[Route]:
        """Remove expired routes and expired source-table entries.

        Returns the expired routes (in destination order). The
        caller does NOT advertise retractions for them: expiry is
        lazy and symmetric — every node expires the same route at
        about the same time — so a retraction would add traffic for
        no new information (see ``rmp/node.py``).
        """
        now = self._clock() if now is None else now
        with self._lock:
            return self._prune_locked(now)

    def _prune_locked(self, now: float) -> list[Route]:
        expired = [
            route for route in self._routes.values()
            if now > route.expires_at
        ]
        for route in expired:
            del self._routes[route.destination]
        expired_seen = [
            dest for dest, expires_at in self._seen_expires_at.items()
            if now > expires_at
        ]
        for dest in expired_seen:
            del self._seen_seqno[dest]
            del self._seen_expires_at[dest]
            self._distance_dropped.pop(dest, None)
        return sorted(expired, key=lambda r: r.destination)

    def __len__(self) -> int:
        with self._lock:
            return len(self._routes)


# ---------------------------------------------------------------------------
# Route-update frame: encode / decode / verify
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RouteUpdate:
    """One signed route advertisement from a node to its neighbors.

    `entries` are ``(destination_node_id, metric, seqno)`` triples:
    the metric is the metric the sender advertises for that
    destination (0 for itself), and the seqno is the destination's
    sequence number. The receiver adds its own link cost before
    storing a route (see ``RouteTable.update``).
    """

    signer_pubkey: bytes  # raw Ed25519 public key of the advertiser (32 bytes)
    entries: tuple  # tuple of (destination hex str, metric int, seqno int)
    signature: bytes = b""  # Ed25519 signature over signing_bytes() (64 bytes)

    # -- creation -------------------------------------------------------

    def signing_bytes(self) -> bytes:
        """The bytes the signature covers: the marker, the signer key
        and the entries, as canonical CBOR (deterministic, so any
        implementation computes the same bytes). Entries are sorted
        by destination, so the same table always signs the same
        bytes no matter the order they were given in."""
        ordered = sorted(self.entries, key=lambda e: e[0])
        return cbor2.dumps(
            {
                _ROUTE_MARKER: ROUTE_MARKER,
                _ROUTE_SIGNER: self.signer_pubkey,
                _ROUTE_ENTRIES: [
                    [bytes.fromhex(dest), metric, seqno]
                    for dest, metric, seqno in ordered
                ],
            },
            canonical=True,
        )

    def _check_entry_seqnos(self) -> None:
        """Refuse an entry seqno outside 1..MAX_WIRE_COUNTER: such a
        frame is malformed whole at every conforming peer, innocent
        co-chunked destination included, so it must never be signed
        or encoded here either."""
        for _destination, _metric, seqno in self.entries:
            if not wire_counter_in_range(seqno):
                raise ValueError(
                    f"route entry seqno out of range: {seqno!r}"
                )

    def sign(self, sign_fn, signer_pubkey: bytes) -> "RouteUpdate":
        """Return a copy signed by `sign_fn` (an Ed25519 signing
        function, e.g. `Identity.sign`) with `signer_pubkey` the
        signer's raw 32-byte public key."""
        if len(signer_pubkey) != 32:
            raise ValueError("signer public key must be 32 raw bytes")
        self._check_entry_seqnos()
        return RouteUpdate(
            signer_pubkey=signer_pubkey,
            entries=self.entries,
            signature=sign_fn(self.signing_bytes()),
        )

    def verify(self, sender_node_id: str) -> bool:
        """True when this update genuinely comes from `sender_node_id`.

        Two checks: the signer's public key must hash to the sender's
        node_id (so an attacker signing with their own key cannot
        impersonate a neighbor), and the Ed25519 signature must be
        valid for these fields. Never raises — a bad update is simply
        not trusted."""
        if len(self.signer_pubkey) != 32 or len(self.signature) != 64:
            return False
        if crypto.node_id_from_public_key(self.signer_pubkey) != sender_node_id:
            return False
        try:
            crypto.verify_signature(
                self.signer_pubkey, self.signature, self.signing_bytes()
            )
            return True
        except Exception:
            return False

    # -- encoding -------------------------------------------------------

    def to_bytes(self) -> bytes:
        """Encode the update as CBOR bytes for transmission.

        Refuses an entry seqno outside 1..MAX_WIRE_COUNTER, so an
        update assembled directly instead of through ``sign``
        cannot put a whole-frame-malformed update on the wire."""
        self._check_entry_seqnos()
        ordered = sorted(self.entries, key=lambda e: e[0])
        return cbor2.dumps(
            {
                _ROUTE_MARKER: ROUTE_MARKER,
                _ROUTE_SIGNER: self.signer_pubkey,
                _ROUTE_ENTRIES: [
                    [bytes.fromhex(dest), metric, seqno]
                    for dest, metric, seqno in ordered
                ],
                _ROUTE_SIGNATURE: self.signature,
            },
            canonical=True,
        )


def encode_route_update(update: RouteUpdate) -> bytes:
    """Encode a route update frame as CBOR bytes.

    Raises ValueError for an unsigned update: updates are always
    signed — an unsigned update never goes on the wire, so a
    receiver never has to guess whether to trust one. Also raises
    for more than MAX_ROUTES_PER_UPDATE entries: such a frame would
    not fit a LoRa frame, and the sender must split the table
    instead (see ``Node._advertise_entries``).
    """
    if len(update.signer_pubkey) != 32 or len(update.signature) != 64:
        raise ValueError("route update must be signed before encoding (see RouteUpdate.sign)")
    if len(update.entries) > MAX_ROUTES_PER_UPDATE:
        raise ValueError(
            f"route update has {len(update.entries)} entries, at most "
            f"{MAX_ROUTES_PER_UPDATE} fit a LoRa frame — split the table"
        )
    return update.to_bytes()


def decode_route_update(raw: bytes) -> RouteUpdate:
    """Decode and validate one route-update frame (raises ValueError
    if invalid).

    Validation: CBOR map with the ``"RMP-ROUTE"`` marker, a 32-byte
    signer key, a 64-byte signature, and at most
    MAX_ROUTES_PER_UPDATE entries, each a 32-byte destination with a
    metric in range and a sequence number in 1..MAX_WIRE_COUNTER
    (past the cap the whole frame is malformed, never clamped),
    with no destination twice. This checks structure only — whether the signature is
    *genuine* is decided by `RouteUpdate.verify`, which needs the
    expected sender node_id.
    """
    if len(raw) > MAX_ROUTE_UPDATE_BYTES:
        raise ValueError(
            f"route update frame over {MAX_ROUTE_UPDATE_BYTES} bytes: {len(raw)}"
        )
    try:
        data = loads_frame(raw)
    except Exception as exc:
        raise ValueError(f"route update is not valid CBOR: {exc}") from exc
    if not isinstance(data, dict) or data.get(_ROUTE_MARKER) != ROUTE_MARKER:
        raise ValueError("not a route update")
    if not has_exact_keys(data, range(1, 5)):
        raise ValueError("route update must carry exactly keys 1..4")
    try:
        signer_pubkey = data[_ROUTE_SIGNER]
        entries_raw = data[_ROUTE_ENTRIES]
        signature = data[_ROUTE_SIGNATURE]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"invalid route update: {exc}") from exc
    if not isinstance(signer_pubkey, bytes) or len(signer_pubkey) != 32:
        raise ValueError("route update signer key must be 32 raw bytes")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("route update signature must be 64 raw bytes")
    if not isinstance(entries_raw, list) or len(entries_raw) > MAX_ROUTES_PER_UPDATE:
        raise ValueError(
            f"route update has {len(entries_raw) if isinstance(entries_raw, list) else '?'} "
            f"entries, at most {MAX_ROUTES_PER_UPDATE} allowed"
        )
    entries = []
    seen_dests: set[str] = set()
    for entry in entries_raw:
        if not isinstance(entry, list) or len(entry) != 3:
            raise ValueError("route entry must be [destination, metric, seqno]")
        dest_raw, metric, seqno = entry
        if not isinstance(dest_raw, bytes) or len(dest_raw) != 32:
            raise ValueError("route entry destination must be 32 raw bytes")
        if (
            isinstance(metric, bool)
            or not isinstance(metric, int)
            or metric < 0
            or metric > INFINITY_METRIC
        ):
            raise ValueError(
                f"route entry metric out of range: {error_repr(metric)}"
            )
        if not wire_counter_in_range(seqno):
            raise ValueError(
                f"route entry seqno out of range: {error_repr(seqno)}"
            )
        dest = dest_raw.hex()
        if dest in seen_dests:
            raise ValueError(f"route update lists {dest} twice")
        seen_dests.add(dest)
        entries.append((dest, metric, seqno))
    return RouteUpdate(
        signer_pubkey=signer_pubkey,
        entries=tuple(entries),
        signature=signature,
    )


def is_route_update(raw: bytes) -> bool:
    """True if `raw` looks like a route-update frame (never raises).

    JSON packets start with ``{``; CBOR packets, fragments, ACKs and
    beacons have a different value at key 1. Anything that fails to
    decode as a route update is simply not one.
    """
    if not raw or len(raw) > MAX_ROUTE_UPDATE_BYTES or raw[:1] == b"{":
        return False
    try:
        data = loads_frame(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_ROUTE_MARKER) == ROUTE_MARKER
