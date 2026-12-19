// ResilientMesh Protocol (RMP) — JavaScript distance-vector routing
// (SPEC section 4.7), mirroring rmp/routing.py.
//
// Every node keeps a route table (destination -> next hop, sequence
// number, metric) and periodically advertises it — signed, to direct
// neighbors only, never forwarded — together with the signed
// presence beacons that already prove who is nearby. A node forwards
// a unicast packet to the next hop of its best route instead of
// flooding it; SOS and broadcasts still flood by design, and a
// unicast with no known route (or a dead next hop) falls back to
// flooding, so a message still gets through while routes converge.
// The node wiring lives in node.mjs; this module is the table and
// the frame, exactly as rmp/routing.py is to rmp/node.py.
//
// Design decisions (the Python module's, kept): the route update is
// a link-layer frame, not a packet — the sender's Ed25519 public key
// rides in the frame, so a receiver can check that the key hashes to
// the sender's node_id and verify the signature, with no prior key
// exchange. Updates are never forwarded (there is no TTL field): a
// node only ever learns routes from a direct neighbor it already
// knows from its presence beacons — an update from a stranger is
// ignored (node.mjs enforces that boundary). One perfect hop costs
// 256 (Babel's units); a link costs 256 / beacon-reception-ratio,
// capped at 4096, so a lossy direct link can cost more than a clean
// two-hop path. Sequence numbers keep it loop-free (Babel's
// feasibility condition): an update is accepted when its sequence
// number is newer than anything seen for that destination, or the
// same with a strictly lower metric (or equal, from the same next
// hop — a refresh). A refresh may re-cost a route when only this
// node's measured link cost moved, never re-route it, so metrics
// can never count upward around a loop. Retractions are one-shot
// with the route's own sequence number and only ever concern the
// path through their sender. At most 2 routes per frame, so a frame
// fits a 200-byte LoRa frame; a full table is several small frames.
// Triggered updates are damped in node.mjs (only NEW routes and
// retractions). Trust model (honest limit): an update is
// authenticated to the neighbor that sent it, not to the route's
// origin — a malicious neighbor can lie about routes and blackhole
// traffic, exactly as in Babel; packets stay end-to-end signed, so
// it can delay or drop a message, never forge or read one.
//
// Times here are milliseconds on the node's clock (node.mjs uses
// Date.now()-shaped clocks), where rmp/routing.py uses seconds on a
// monotonic clock; the durations are the same (90 s expiry).
//
// Node.js standard library only, like the wire layer and the node.

import {
  MAX_CONTROL_FRAME_BYTES,
  MAX_WIRE_COUNTER,
  boundedErrorToken,
  decodeCbor,
  decodeRouteUpdate,
  encodeRouteUpdate,
  nodeIdFromPublicKey,
  routeUpdateSigningBytes,
  verifySignature,
} from "./rmp.mjs";

// The frame's wire form (strict decode, signed-only encode, sorted
// entries) lives in the wire layer, rmp.mjs, with every other
// signed frame; re-exported here so routing callers have one home.
export { decodeRouteUpdate, encodeRouteUpdate, routeUpdateSigningBytes };

// Marker that identifies a route-update frame (a packet has the int
// 2 at key 1, a fragment has "RMP-FRAG", an ACK has "RMP-ACK", a
// beacon has "RMP-BEACON" — an update can never be mistaken for any
// of them).
export const ROUTE_MARKER = "RMP-ROUTE";

// Largest frame a route update may occupy (the LoRa frame size,
// SPEC 6.3). A frame with MAX_ROUTES_PER_UPDATE entries fits; one
// more entry does not.
export const MAX_ROUTE_UPDATE_BYTES = MAX_CONTROL_FRAME_BYTES;

// How many routes one update frame carries at most. A frame with 2
// entries is 192 bytes; with 3 it is 231 and no longer fits LoRa.
export const MAX_ROUTES_PER_UPDATE = 2;

// Cost of one perfect link, in metric units (Babel's units: a hop
// over a perfect link costs 256, so a lossy link can later cost
// more without changing the frame or the table).
export const LINK_COST = 256;

// How many expected beacons the link-quality window covers
// (rmp/presence.py LINK_QUALITY_WINDOW): a node that received 1 of
// the last 16 expected beacons measures a reception ratio of 1/16 —
// the worst the window can report.
export const LINK_QUALITY_WINDOW = 16;

// Largest cost one link may have: a link that delivers 1 beacon in
// LINK_QUALITY_WINDOW (the worst the window can measure) costs
// LINK_COST * LINK_QUALITY_WINDOW — 16 perfect hops for one bad
// hop. A worse link is unusable, and the neighbor expires on
// silence anyway (see linkCostForQuality).
export const MAX_LINK_COST = LINK_COST * LINK_QUALITY_WINDOW; // 4096

// The link cost for a measured beacon-reception ratio (ETX-like).
// A perfect link (ratio 1.0) costs LINK_COST (256); a link that
// delivers half its beacons costs twice that, and so on — the cost
// is the expected number of transmissions per successful delivery
// (ETX), in Babel units, rounded up. null (no beacons measured yet
// — the neighbor is unknown) costs LINK_COST: a new neighbor is
// assumed good until proven otherwise, exactly as Babel assumes a
// new link is good. The cost is capped at MAX_LINK_COST (a 1-in-16
// link). Throws RangeError for a ratio outside [0, 1].
export function linkCostForQuality(receptionRatio) {
  if (receptionRatio === null || receptionRatio === undefined)
    return LINK_COST;
  if (!(receptionRatio >= 0 && receptionRatio <= 1))
    throw new RangeError(
      `reception ratio must be between 0 and 1, got ${boundedErrorToken(receptionRatio)}`,
    );
  if (receptionRatio <= 0) return MAX_LINK_COST;
  return Math.min(MAX_LINK_COST, Math.ceil(LINK_COST / receptionRatio));
}

// Metric that means "no route" — a retraction (Babel's infinity).
export const INFINITY_METRIC = 65_535;

// Largest metric a real route may have (anything at or above this
// is a retraction, not a route).
export const MAX_ROUTE_METRIC = INFINITY_METRIC - 1;

// Default period between full route advertisements (same as the
// beacon interval: routes are refreshed on the same schedule as
// presence, so a neighbor and its routes expire together).
export const DEFAULT_ROUTE_UPDATE_INTERVAL_MS = 30_000;

// How long a route lives without a refresh (3 update rounds, the
// same as neighbor expiry). A route that is not refreshed in this
// time is removed — and its source-table entry expires with it, so
// the destination can be re-learned.
export const DEFAULT_ROUTE_EXPIRY_MS = 90_000;

// Largest route table. When full, new destinations are ignored
// (existing routes are never evicted to make room for a stranger).
export const DEFAULT_MAX_ROUTES = 1_024;

// Largest source table (the highest sequence number remembered per
// destination, even after its route is gone — see RouteTable).
// Past the cap the oldest entry with no live route is evicted — an
// entry backing a live route is never evicted, or an older
// generation could overwrite that route — and a retraction that
// cannot be remembered is simply ignored. The only cost of an
// eviction is that a stale finite advertisement for the evicted
// destination can be learned again, like after its entry expires.
export const DEFAULT_MAX_SEEN_DESTINATIONS = 1_024;

// ---------------------------------------------------------------------------
// Route table
//
// One route is a plain object: {destination, nextHop, seqno, metric,
// expiresAtMs, linkCost} — node_id hex strings, the origin's
// sequence number, the path cost (LINK_COST per perfect hop), the
// node-clock time the route dies without refresh, and the measured
// cost of the first hop (this node's link to the next hop,
// ETX-like): a refresh re-costs the route when only this moved.

export class RouteTable {
  // ownNodeId is this node's address: routes to it (via a neighbor)
  // are never stored — a node does not route to itself through
  // someone else. now is the node's clock in milliseconds
  // (injectable, so tests can control time without sleeping).
  constructor(
    ownNodeId,
    {
      expiryMs = DEFAULT_ROUTE_EXPIRY_MS,
      maxRoutes = DEFAULT_MAX_ROUTES,
      maxSeenDestinations = DEFAULT_MAX_SEEN_DESTINATIONS,
      now = () => Date.now(),
    } = {},
  ) {
    if (!Number.isInteger(maxSeenDestinations) || maxSeenDestinations < 1)
      throw new RangeError(
        `maxSeenDestinations must be >= 1, got ${boundedErrorToken(maxSeenDestinations)}`,
      );
    this.ownNodeId = ownNodeId;
    this.expiryMs = expiryMs;
    this.maxRoutes = maxRoutes;
    this.maxSeenDestinations = maxSeenDestinations;
    this._now = now;
    // Addresses that are this node (the current one plus retired
    // ones after key rotations): updates about them are ignored as
    // self-routes, and routes via them are never stored.
    this._selfIds = new Set([ownNodeId]);
    // This node's router sequence number (starts at 1, strictly
    // increasing while the node runs; restarts at 1 if the node
    // restarts — same known limit as the beacon counter). It only
    // changes when the node retracts or restarts; there is no
    // periodic bump.
    this.ownSeqno = 1;
    this._routes = new Map(); // destination -> route
    // Highest sequence number ever seen per destination, even after
    // the route is gone (Babel's source table): a stale
    // advertisement for a retracted destination is rejected until
    // this entry expires. Entries expire with the route (expiryMs
    // after the last accepted update), so a live destination is
    // always re-learnable. Map order is oldest first, which the
    // cap eviction below reads.
    this._seenSeqno = new Map();
    this._seenExpiresAtMs = new Map();
    // Routes dropped because a refresh re-costed them to infinity
    // or past it (see update()): destination -> {metric, nextHop,
    // advertisedMetric}, the dropped route's stored metric (its
    // feasibility distance), the neighbor it went through, and the
    // metric that neighbor had advertised. The generation stays in
    // the source table, so without this record no same-generation
    // advertisement could ever be judged against the dropped route
    // — the destination would stay unrouted until expiry even with
    // a clean path on offer. A record lives only as long as its
    // source-table entry: storing a route, a retraction, expiry
    // and eviction all clear it.
    this._distanceDropped = new Map();
  }

  // -- own identity -------------------------------------------------------

  // Increment this node's router sequence number and return it.
  // Used when the node must override stale information about itself
  // (a retraction of its own route). Not called periodically: a
  // newer sequence number must always mean genuinely newer
  // information, or metrics could count upward around a loop. It
  // saturates at MAX_WIRE_COUNTER rather than wrapping or passing
  // the cap every peer enforces: a node at the cap must rotate
  // identity to issue a newer generation, and the new address
  // starts at 1 (reidentify below).
  bumpOwnSeqno() {
    if (this.ownSeqno < MAX_WIRE_COUNTER) this.ownSeqno += 1;
    return this.ownSeqno;
  }

  // Move this table to a new own address (key rotation, SPEC 4.6).
  // The old address stays in the self set, so updates about it are
  // still ignored as self-routes. The own sequence number restarts
  // at 1, like the beacon counter: a sequence number is per origin,
  // peers remember nothing about the new address, and carrying the
  // old value over would leave a node that rotated at the cap
  // already capped under its new identity.
  reidentify(newNodeId) {
    this._selfIds.add(this.ownNodeId);
    this.ownNodeId = newNodeId;
    this.ownSeqno = 1;
  }

  // -- updates ------------------------------------------------------------

  // Apply one advertised route. Returns one of:
  //   "accepted"  — a new route, or a strictly better one (newer
  //                 sequence number, or same sequence number with
  //                 a lower metric);
  //   "refreshed" — the same route again (same sequence number,
  //                 same next hop): only the expiry moved — or the
  //                 metric was re-costed because this node's
  //                 measured link cost moved while the neighbor's
  //                 advertised metric did not;
  //   "retracted" — a retraction (metric infinity) removed the
  //                 route (or confirmed it is gone);
  //   "rejected"  — stale, malformed, a route to self, too far
  //                 (below), or the table is full;
  //   "ignored"   — a retraction for a destination with no live
  //                 route: a never-seen or strictly newer
  //                 generation is remembered (when the source
  //                 table has room), while a repeat of the
  //                 remembered generation changes nothing — no
  //                 expiry renewal, no eviction-place touch, only
  //                 a distance-drop marker, if any, is locked;
  //   "unreachable" — a refresh re-costed the live route to
  //                 infinity or past it (below), so the route was
  //                 dropped. No retraction is triggered: callers
  //                 only act on "accepted" and "retracted", and the
  //                 next periodic advertisement simply omits it.
  // advertisedMetric is the metric as the neighbor advertised it;
  // the stored metric adds this node's measured link cost to that
  // neighbor (options.linkCost, ETX-like; LINK_COST when the link
  // was never measured), except for a retraction (infinity stays
  // infinity). A route's own sequence number is the origin's, not
  // the neighbor's.
  //
  // A finite advertisement whose total (advertised + link cost)
  // reaches INFINITY_METRIC is never stored: 65534 is the largest
  // real route, and a route stored at or past infinity could not
  // even be re-advertised — peers refuse the whole frame. Such an
  // entry is "rejected" and unremembered (its sequence number is
  // not recorded, an existing route or dropped-route record is
  // untouched), so a clean advertisement of the same or a newer
  // generation can still win later; a newer generation that is
  // only too far leaves the older live route standing until it
  // expires. The one exception is a refresh of the live route
  // itself — same sequence number, same next hop, the neighbor's
  // advertised metric unchanged, only this node's measured link
  // cost degraded across infinity: that path is genuinely gone,
  // so the route is dropped ("unreachable"), its generation stays
  // remembered, and the dropped route is recorded so the same
  // generation can recover through a strictly better path from
  // any neighbor, or through the same neighbor at the same
  // advertised metric once the link improves enough.
  update(destination, nextHop, seqno, advertisedMetric, options = {}) {
    const nowMs = options.nowMs ?? this._now();
    const linkCost = options.linkCost ?? LINK_COST;
    if (this._selfIds.has(destination) || destination === this.ownNodeId)
      return "rejected"; // never route to self via a neighbor
    if (this._selfIds.has(nextHop) || nextHop === this.ownNodeId)
      return "rejected"; // never route via self
    // The wire cap again at the table door (defense in depth: the
    // decoder already refused a past-cap frame whole): a seqno
    // outside 1..MAX_WIRE_COUNTER is rejected unremembered, so a
    // clean generation for the same destination can still win.
    if (
      !Number.isInteger(seqno) ||
      seqno < 1 ||
      seqno > MAX_WIRE_COUNTER
    )
      return "rejected";
    if (
      !Number.isInteger(advertisedMetric) ||
      advertisedMetric < 0 ||
      advertisedMetric > INFINITY_METRIC
    )
      return "rejected";
    if (
      !Number.isInteger(linkCost) ||
      linkCost < 1 ||
      linkCost > MAX_LINK_COST
    )
      return "rejected";

    // A source-table entry that expired no longer counts: the
    // destination is re-learnable from scratch (its route expired
    // at the same time). Without this, a retraction would block
    // re-learning forever.
    const seenExpires = this._seenExpiresAtMs.get(destination);
    if (seenExpires !== undefined && nowMs > seenExpires) {
      this._seenSeqno.delete(destination);
      this._seenExpiresAtMs.delete(destination);
      this._distanceDropped.delete(destination);
    }
    const seen = this._seenSeqno.get(destination);
    // A retraction only ever concerns the path through its sender:
    // if this node's route to the destination goes via a different
    // neighbor (or straight to the destination), the retraction is
    // about another path and must not touch it. Without this check,
    // one node's retraction would kill its neighbors' direct
    // routes.
    if (advertisedMetric === INFINITY_METRIC) {
      const current = this._routes.get(destination);
      if (current && nextHop !== current.nextHop) return "rejected";
      if (seen !== undefined && seqno < seen)
        return "rejected"; // older generation: stale retraction
      return this._retract(destination, seqno, nowMs);
    }
    if (seen !== undefined && seqno < seen)
      return "rejected"; // older generation: stale advertisement
    const newMetric = advertisedMetric + linkCost;
    if (seen !== undefined && seqno === seen) {
      const current = this._routes.get(destination);
      if (!current) {
        const dropped = this._distanceDropped.get(destination);
        if (!dropped) {
          // The route is gone but the generation is remembered (a
          // retraction was seen): a finite advertisement from the
          // same generation is stale and must not resurrect it.
          return "rejected";
        }
        // The route was dropped when its link degraded across
        // infinity. The same generation recovers only through a
        // path strictly better than the dropped route's metric
        // (its feasibility distance, from any neighbor), or
        // through the same neighbor at the same advertised metric
        // once the link has improved enough to come back below
        // infinity — anything else could count upward around a
        // loop. A too-far entry, a path that qualifies neither
        // way, and a full table are all rejected with the record
        // left standing for a later advertisement.
        if (newMetric >= INFINITY_METRIC) return "rejected";
        if (
          newMetric >= dropped.metric &&
          !(
            nextHop === dropped.nextHop &&
            advertisedMetric === dropped.advertisedMetric
          )
        )
          return "rejected";
        if (this._routes.size >= this.maxRoutes)
          return "rejected"; // table full
        return this._store(
          destination, nextHop, seqno, newMetric, nowMs, linkCost,
        );
      }
      if (newMetric >= INFINITY_METRIC) {
        if (
          nextHop !== current.nextHop ||
          advertisedMetric !== current.metric - current.linkCost
        )
          return "rejected"; // too far, and not this route's refresh
        // A refresh of the live route whose measured link cost
        // degraded across infinity: the neighbor advertised the
        // same metric the route was stored with, so this path is
        // genuinely gone. Drop the route instead of storing an
        // impossible metric, keep the generation remembered (its
        // expiry extended, as a refresh extends it), and record
        // the dropped route so the same generation can recover
        // above. No retraction is triggered.
        this._routes.delete(destination);
        this._distanceDropped.set(destination, {
          metric: current.metric,
          nextHop: current.nextHop,
          advertisedMetric,
        });
        this._seenExpiresAtMs.set(destination, nowMs + this.expiryMs);
        return "unreachable";
      }
      if (newMetric < current.metric)
        return this._store(
          destination, nextHop, seqno, newMetric, nowMs, linkCost,
        );
      if (
        nextHop === current.nextHop &&
        (newMetric === current.metric ||
          // The neighbor's advertised metric is unchanged (it
          // equals what this route was stored with) — only this
          // node's measured link cost moved.
          advertisedMetric === current.metric - current.linkCost)
      ) {
        // A refresh from the same neighbor. The metric is re-costed
        // in place when only the link cost moved — a degrading link
        // gets more expensive at once instead of waiting for the
        // route to expire. A higher metric advertised by the
        // neighbor is still rejected below: counting to infinity
        // stays impossible.
        current.linkCost = linkCost;
        current.metric = newMetric;
        current.expiresAtMs = nowMs + this.expiryMs;
        // A refresh extends the source entry too: while the route
        // is live, a stale advertisement from an older generation
        // must stay rejected.
        this._seenExpiresAtMs.set(destination, nowMs + this.expiryMs);
        return "refreshed";
      }
      return "rejected";
    }
    // Newer generation than anything seen (or the first one): it
    // wins even with a worse metric — it is genuinely newer
    // information. Too far is the exception: a total at or past
    // infinity is rejected unremembered, leaving any older live
    // route (or dropped-route record) standing, so a clean
    // advertisement of this generation can still win later.
    if (newMetric >= INFINITY_METRIC) return "rejected";
    if (!this._routes.has(destination) && this._routes.size >= this.maxRoutes)
      return "rejected"; // table full
    return this._store(
      destination, nextHop, seqno, newMetric, nowMs, linkCost,
    );
  }

  // Remember destination's generation in the source table, bounded
  // by maxSeenDestinations. Re-remembering a known destination
  // refreshes its place. Past the cap the oldest entry with no live
  // route is evicted; an entry backing a live route is never
  // evicted. Returns false when every entry backs a live route and
  // this destination cannot be remembered at all. Remembering a
  // generation — a store or a retraction — also clears any
  // dropped-route record for the destination, and evicting an
  // entry clears its record: a record never outlives the
  // source-table entry it belongs to.
  _rememberSeen(destination, seqno, nowMs) {
    if (this._seenSeqno.has(destination)) {
      this._seenSeqno.delete(destination);
      this._seenExpiresAtMs.delete(destination);
    } else if (this._seenSeqno.size >= this.maxSeenDestinations) {
      let evicted = false;
      for (const oldest of this._seenSeqno.keys()) {
        if (!this._routes.has(oldest)) {
          this._seenSeqno.delete(oldest);
          this._seenExpiresAtMs.delete(oldest);
          this._distanceDropped.delete(oldest);
          evicted = true;
          break;
        }
      }
      if (!evicted) return false;
    }
    this._distanceDropped.delete(destination);
    this._seenSeqno.set(destination, seqno);
    this._seenExpiresAtMs.set(destination, nowMs + this.expiryMs);
    return true;
  }

  // Move a source-table entry to the newest place without changing
  // its generation or expiry, so a route removed locally (its
  // retraction is about to be advertised) is not the first entry a
  // retraction flood evicts.
  _touchSeen(destination) {
    if (!this._seenSeqno.has(destination)) return;
    const seqno = this._seenSeqno.get(destination);
    const expiresAtMs = this._seenExpiresAtMs.get(destination);
    this._seenSeqno.delete(destination);
    this._seenExpiresAtMs.delete(destination);
    this._seenSeqno.set(destination, seqno);
    this._seenExpiresAtMs.set(destination, expiresAtMs);
  }

  // Store a route (feasibility already checked by update()).
  _store(destination, nextHop, seqno, metric, nowMs, linkCost = LINK_COST) {
    if (!this._rememberSeen(destination, seqno, nowMs))
      return "rejected"; // source table full of live routes
    this._routes.set(destination, {
      destination,
      nextHop,
      seqno,
      metric,
      expiresAtMs: nowMs + this.expiryMs,
      linkCost,
    });
    return "accepted";
  }

  // Apply a retraction (sequence number already checked): drop the
  // route and remember the generation so a stale finite
  // advertisement cannot resurrect it. When the source table is
  // full of live routes the generation cannot be remembered and the
  // retraction is only ignored — storing it anyway is what let
  // retractions for ever-new destinations grow the table without
  // bound.
  _retract(destination, seqno, nowMs) {
    const removed = this._routes.delete(destination);
    if (!removed && this._seenSeqno.get(destination) === seqno) {
      // One-shot state, never a refresh (SPEC section 4.7): this
      // generation is already remembered and no live route was
      // removed, so a repeat -- a captured frame replayed while
      // its signer stays a neighbor -- renews neither the expiry
      // nor the eviction place. The one exception is a
      // distance-drop marker: the retraction still locks that
      // generation, keeping the original expiry.
      this._distanceDropped.delete(destination);
      return "ignored";
    }
    this._rememberSeen(destination, seqno, nowMs);
    return removed ? "retracted" : "ignored";
  }

  // -- lookups ------------------------------------------------------------

  // The route to destination, or null when unknown or expired. An
  // expired route is removed on lookup, so a later update for the
  // same destination is judged against the source table (which
  // still remembers the generation until it expires too).
  lookup(destination, nowMs = this._now()) {
    const route = this._routes.get(destination);
    if (!route) return null;
    if (nowMs > route.expiresAtMs) {
      this._routes.delete(destination);
      return null;
    }
    return route;
  }

  // All live routes, sorted by destination (so advertisements are
  // deterministic). Expired routes are removed first.
  allRoutes(nowMs = this._now()) {
    this._prune(nowMs);
    return [...this._routes.keys()]
      .sort()
      .map((destination) => this._routes.get(destination));
  }

  // The highest sequence number seen for destination (null when
  // nothing was ever seen, or the entry expired).
  seenSeqno(destination) {
    const expiresAtMs = this._seenExpiresAtMs.get(destination);
    if (expiresAtMs !== undefined && this._now() > expiresAtMs) {
      this._seenSeqno.delete(destination);
      this._seenExpiresAtMs.delete(destination);
      this._distanceDropped.delete(destination);
      return null;
    }
    return this._seenSeqno.get(destination) ?? null;
  }

  // -- removal ------------------------------------------------------------

  // Remove one route immediately. Returns the removed route, or
  // null when there was none. (The source-table entry stays: a
  // retraction must still be honored for it.)
  remove(destination) {
    const removed = this._routes.get(destination) ?? null;
    if (removed) {
      this._routes.delete(destination);
      this._touchSeen(destination);
    }
    return removed;
  }

  // Remove all routes whose next hop is nextHop (a neighbor went
  // away). Returns the removed routes, in destination order — the
  // caller advertises a retraction for each of them.
  removeVia(nextHop) {
    const removed = [...this._routes.values()]
      .filter((route) => route.nextHop === nextHop)
      .sort((a, b) => (a.destination < b.destination ? -1 : 1));
    for (const route of removed) {
      this._routes.delete(route.destination);
      this._touchSeen(route.destination);
    }
    return removed;
  }

  // Remove expired routes and expired source-table entries.
  // Returns the expired routes (in destination order). The caller
  // does NOT advertise retractions for them: expiry is lazy and
  // symmetric — every node expires the same route at about the same
  // time — so a retraction would add traffic for no new information
  // (see node.mjs).
  prune(nowMs = this._now()) {
    return this._prune(nowMs);
  }

  _prune(nowMs) {
    const expired = [...this._routes.values()]
      .filter((route) => nowMs > route.expiresAtMs)
      .sort((a, b) => (a.destination < b.destination ? -1 : 1));
    for (const route of expired) this._routes.delete(route.destination);
    for (const [destination, expiresAtMs] of this._seenExpiresAtMs) {
      if (nowMs > expiresAtMs) {
        this._seenSeqno.delete(destination);
        this._seenExpiresAtMs.delete(destination);
        this._distanceDropped.delete(destination);
      }
    }
    return expired;
  }

  get size() {
    return this._routes.size;
  }
}

// ---------------------------------------------------------------------------
// Route-update frame: encode / decode / verify
//
// CBOR map: {1: "RMP-ROUTE", 2: advertiser Ed25519 public key (32
// raw bytes), 3: entries [[destination node_id (32 raw bytes),
// metric, seqno], ...], 4: Ed25519 signature (64 bytes) over the
// canonical CBOR of keys 1-3}. Entries are sorted by destination in
// the signing bytes and on the wire, so the same table always signs
// and encodes the same bytes no matter the order they were given
// in. An entry is {destination, metric, seqno} with destination the
// node_id hex string, as in the rest of the JavaScript node.

// Build a signed route update: signFn signs the signing bytes (an
// Ed25519 signing function over a Buffer). Returns the update
// object encodeRouteUpdate takes.
export function signRouteUpdate(entries, signerPubkey, signFn) {
  if (signerPubkey?.length !== 32)
    throw new TypeError("signer public key must be 32 raw bytes");
  const signer = Buffer.from(signerPubkey);
  return {
    signer_pubkey: signer,
    entries: [...entries],
    signature: signFn(routeUpdateSigningBytes(signer, entries)),
  };
}

// True when this update genuinely comes from senderNodeId. Two
// checks: the signer's public key must hash to the sender's
// node_id (so an attacker signing with their own key cannot
// impersonate a neighbor), and the Ed25519 signature must be valid
// for these fields. Never throws — a bad update is simply not
// trusted.
export function verifyRouteUpdate(update, senderNodeId) {
  if (update.signer_pubkey?.length !== 32 || update.signature?.length !== 64)
    return false;
  if (nodeIdFromPublicKey(update.signer_pubkey) !== senderNodeId)
    return false;
  try {
    return verifySignature(
      update.signer_pubkey,
      routeUpdateSigningBytes(update.signer_pubkey, update.entries),
      update.signature,
    );
  } catch {
    return false;
  }
}

// True if raw looks like a route-update frame (never throws). JSON
// packets start with "{"; CBOR packets, fragments, ACKs and beacons
// have a different value at key 1. Anything that fails to decode as
// a route update is simply not one. A frame over the 200-byte
// control-frame limit (SPEC 6.3) is not one either, and is refused
// without decoding it.
export function isRouteUpdate(raw) {
  if (!raw || raw.length === 0 || raw.length > MAX_CONTROL_FRAME_BYTES)
    return false;
  if (raw[0] === 0x7b) return false;
  try {
    const data = decodeCbor(raw);
    return data instanceof Map && data.get(1) === ROUTE_MARKER;
  } catch {
    return false;
  }
}
