package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// Babel-inspired distance-vector routing (SPEC, section 4.7).
//
// v0.7: controlled flooding (the `Router` below) works for a
// neighborhood, but the scale evaluation (`docs/ROUTING_AT_SCALE.md`)
// measured what it costs as the mesh grows — 9 transmissions per
// message at 10 nodes, ~79 at 200, 5-25x the shortest path — and
// recommended a Babel-inspired distance-vector, approved by the
// author on 2026-12-08 (BATMAN and OLSR set aside). This file is the Kotlin
// port of `rmp/routing.py`: same frame format (byte-identical, see
// the cross-language vectors), same table rules.
//
// How it works, in one paragraph: every node keeps a route table
// (destination -> next hop, sequence number, metric) and periodically
// advertises it — signed, to direct neighbors only, never forwarded
// — together with the signed presence beacons (v0.5) that already
// prove who is nearby. A node forwards a unicast packet to the next
// hop of its best route instead of flooding it; SOS and broadcasts
// still flood by design, and a unicast with no known route (or a
// dead next hop) falls back to flooding, so a message still gets
// through while routes converge.
//
// Design decisions (read before changing this file — same as the
// Python reference):
// * The route update is a link-layer frame, not a packet: a small
//   signed CBOR map of its own, about 192 bytes with 2 entries, so
//   it fits a 200-byte LoRa frame. The sender's Ed25519 public key
//   (32 bytes) rides in the frame, so a receiver can check that the
//   key hashes to the sender's node_id and verify the signature.
//   Updates are never forwarded (there is no TTL field at all).
// * Metric: one perfect hop costs 256, infinity is 65535 (Babel's
//   units: a lossy link can later cost more than a clean one). The
//   cost of a link is ETX-like: the node measures the
//   beacon-reception ratio of each neighbor (a gap in the strictly
//   increasing beacon counter means beacons were lost — `Presence.kt`,
//   no extra traffic) and the link costs 256 / ratio, capped at 4096
//   (a link that delivers 1 beacon in 16, the worst the window can
//   measure). A new neighbor is assumed good (ratio 1.0 after its
//   first beacon) until its beacons prove otherwise. The frame and
//   the table never change: the metric already had room for a lossy
//   link.
// * Sequence numbers keep it loop-free (Babel's feasibility
//   condition): an update is accepted when its sequence number is
//   newer than anything seen for that destination, or when the
//   sequence number is the same and the metric is strictly lower
//   (or equal, from the same next hop — a refresh). A sequence
//   number only changes when the origin restarts or retracts —
//   never periodically — so metrics can never count upward around a
//   loop. Stale routes expire after 90 s without a refresh.
// * Retractions are one-shot, with the route's own sequence number,
//   and only ever concern the path through their sender: a
//   retraction removes a route only when that route's next hop is
//   the sender, so one node's retraction can never kill a
//   neighbor's direct route. The source table remembers the
//   generation, so a stale finite advertisement cannot resurrect
//   the route; the entry itself expires after 90 s, so a live
//   destination is re-learned at most one expiry window later. A
//   retraction is one-shot state, never a refresh: repeating one
//   for a generation already remembered, with no live route left
//   to remove, changes nothing (no expiry renewal, no
//   eviction-place touch), so a captured frame replayed while its
//   signer stays a neighbor cannot keep a destination dead.
// * A refresh may re-cost a route, never re-route it. When the same
//   neighbor re-advertises the same destination at the same
//   advertised metric, only this node's measured link cost may have
//   moved — so the stored metric is updated to the new link cost in
//   place (a degrading link gets more expensive at once instead of
//   waiting for the route to expire). The next hop never changes on
//   a refresh and the neighbor's advertised metric must be unchanged,
//   so a metric increase from a neighbor is still rejected: counting
//   to infinity stays impossible. The honest limit is downstream: a
//   neighbor that learned this route keeps the old lower metric until
//   the route expires or a new sequence number arrives, because it
//   rejects a higher metric for the same generation (see SPEC 4.7).
// * Triggered updates are damped: a node advertises changed entries
//   at once only when the route is NEW or was RETRACTED. A better
//   path to a known destination rides the next periodic
//   advertisement instead — advertising every improvement would
//   re-flood the mesh for each one (at N=50, 41,508 control frames
//   to converge, against 5,600 with this rule, measured in the
//   Python reference).
// * Trust model (honest limit): a route update is authenticated to
//   the *neighbor that sent it*, not to the route's origin. A
//   malicious neighbor can lie about routes (blackhole traffic),
//   exactly as in Babel without extra mechanisms. Packets stay
//   end-to-end signed, so a lying neighbor can delay or drop a
//   message, never forge or read one.
// * Fragmented packets still flood, and TTL still caps the hop
//   count at 5 (routing fixes the *cost* of a message, not its
//   *reach*).
// ---------------------------------------------------------------------------

/** Marker that identifies a route-update frame. */
const val ROUTE_MARKER = "RMP-ROUTE"

/** Largest frame a route update may occupy (the LoRa frame size, SPEC 6.3). */
const val MAX_ROUTE_UPDATE_BYTES = 200

/** How many routes one update frame carries at most (2 entries fit LoRa; 3 do not). */
const val MAX_ROUTES_PER_UPDATE = 2

/** Cost of one perfect link, in metric units (Babel's units). */
const val LINK_COST = 256

/**
 * Largest cost one link may have: a link that delivers 1 beacon in
 * [LINK_QUALITY_WINDOW] (the worst the window can measure) costs
 * LINK_COST * LINK_QUALITY_WINDOW — 16 perfect hops for one bad
 * hop. A worse link is unusable, and the neighbor expires on
 * silence anyway (see [linkCostForQuality]).
 */
const val MAX_LINK_COST = LINK_COST * LINK_QUALITY_WINDOW // 4096

/**
 * The link cost for a measured beacon-reception ratio (ETX-like).
 *
 * A perfect link (ratio 1.0) costs LINK_COST (256); a link that
 * delivers half its beacons costs twice that, and so on — the cost
 * is the expected number of transmissions per successful delivery
 * (ETX), in Babel units, rounded up. Null (no beacons measured yet
 * — the neighbor is unknown) costs LINK_COST: a new neighbor is
 * assumed good until proven otherwise, exactly as Babel assumes a
 * new link is good. The cost is capped at MAX_LINK_COST (a 1-in-16
 * link). Throws IllegalArgumentException for a ratio outside [0, 1].
 */
fun linkCostForQuality(receptionRatio: Double?): Int {
    if (receptionRatio == null) return LINK_COST
    require(receptionRatio in 0.0..1.0) {
        "reception ratio must be between 0 and 1, got $receptionRatio"
    }
    if (receptionRatio <= 0.0) return MAX_LINK_COST
    return minOf(MAX_LINK_COST, kotlin.math.ceil(LINK_COST / receptionRatio).toInt())
}

/** Metric that means "no route" — a retraction (Babel's infinity). */
const val INFINITY_METRIC = 65535

/** Largest metric a real route may have. */
const val MAX_ROUTE_METRIC = INFINITY_METRIC - 1

/** Default period between full route advertisements (same as the beacon interval). */
const val DEFAULT_ROUTE_UPDATE_INTERVAL_S = 30.0

/** How long a route lives without a refresh (3 update rounds, same as neighbor expiry). */
const val DEFAULT_ROUTE_EXPIRY_MS = 90_000L

/** Largest route table. When full, new destinations are ignored. */
const val DEFAULT_MAX_ROUTES = 1024

/**
 * Largest source table (the highest sequence number remembered per
 * destination, even after its route is gone). The route table was
 * capped, but this one was not: a retraction for a destination with
 * no route still stored an entry, so one neighbor advertising
 * retractions for ever-new destinations grew it without bound
 * inside the expiry window (route updates carry no rate limit).
 * Past the cap the oldest entry with no live route is evicted — an
 * entry backing a live route is never evicted, or an older
 * generation could overwrite that route — and a retraction that
 * cannot be remembered is simply ignored. The only cost of an
 * eviction is that a stale finite advertisement for the evicted
 * destination can be learned again, like after its entry expires.
 */
const val DEFAULT_MAX_SEEN_DESTINATIONS = 1024

// -- route table ------------------------------------------------------------

/** One route: how to reach `destination`, and how good the path is. */
data class Route(
    /** node_id of the destination. */
    val destination: String,
    /** node_id of the direct neighbor to send to. */
    val nextHop: String,
    /** Sequence number of the route's origin (loop freedom). */
    val seqno: Int,
    /** Cost of the path (LINK_COST per perfect hop). */
    var metric: Int,
    /** Monotonic time (ms) when this route dies without refresh. */
    var expiresAtMs: Long,
    /**
     * The measured cost of the first hop (this node's link to the
     * next hop, ETX-like — see [linkCostForQuality]): a refresh
     * re-costs the route when only this moved (see [RouteTable.update]).
     */
    var linkCost: Int = LINK_COST,
)

/** One entry of a route update: (destination node_id, metric, seqno). */
data class RouteEntry(
    val destination: String,
    val metric: Int,
    val seqno: Int,
)

class RouteTable(
    ownNodeId: String,
    val expiryMs: Long = DEFAULT_ROUTE_EXPIRY_MS,
    val maxRoutes: Int = DEFAULT_MAX_ROUTES,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
    val maxSeenDestinations: Int = DEFAULT_MAX_SEEN_DESTINATIONS,
) {
    var ownNodeId: String = ownNodeId
        private set

    /** This node's router sequence number (starts at 1, at most
     * [MAX_WIRE_COUNTER]; only changes when the node retracts or
     * restarts — never periodically). */
    var ownSeqno: Int = 1
        private set

    private val routes = LinkedHashMap<String, Route>()
    // Highest sequence number ever seen per destination, even after
    // the route is gone (Babel's source table). Insertion-ordered:
    // past the cap the oldest entry with no live route is evicted
    // (see DEFAULT_MAX_SEEN_DESTINATIONS).
    private val seenSeqno = LinkedHashMap<String, Int>()
    private val seenExpiresAtMs = LinkedHashMap<String, Long>()

    /**
     * A route dropped because a refresh re-costed it to infinity or
     * beyond (see [update]): the old stored metric is the feasibility
     * distance a same-generation recovery must strictly beat, unless
     * the same neighbor re-advertises the same advertised metric over
     * a link that improved enough. Cleared when a route is stored,
     * on a retraction, and when the source-table entry expires or is
     * evicted.
     */
    private data class DistanceDropped(
        val metric: Int,
        val nextHop: String,
        val advertisedMetric: Int,
    )

    private val distanceDropped = HashMap<String, DistanceDropped>()
    // Addresses that are this node (the current one plus retired
    // ones after key rotations).
    private val selfIds = HashSet<String>()

    init {
        require(maxSeenDestinations >= 1) {
            "maxSeenDestinations must be >= 1, got $maxSeenDestinations"
        }
        selfIds.add(ownNodeId)
    }

    /**
     * Increment this node's router sequence number and return it,
     * saturating at [MAX_WIRE_COUNTER]: past the cap there is no
     * newer generation to issue, and wrapping negative would
     * advertise a sequence number every peer rejects whole-frame,
     * innocent co-chunked routes included. A node at the cap must
     * rotate its identity to issue a newer generation -- the new
     * address is a new destination, and [reidentify] starts its
     * generation at 1 again. (Unreachable in practice: the seqno
     * only changes on restart or retraction, never periodically.)
     */
    @Synchronized
    fun bumpOwnSeqno(): Int {
        if (ownSeqno < MAX_WIRE_COUNTER) ownSeqno += 1
        return ownSeqno
    }

    /**
     * Move this table to a new own address (key rotation, v0.7).
     * The own sequence number starts at 1 again, like the beacon
     * counter: the new address is a new destination no peer holds a
     * generation for, and carrying the retired address's value over
     * would leave a node saturated at [MAX_WIRE_COUNTER] saturated
     * under its new identity too -- rotation is the documented way
     * out of the cap (see [bumpOwnSeqno]), so it has to work.
     */
    @Synchronized
    fun reidentify(newNodeId: String) {
        selfIds.add(ownNodeId)
        ownNodeId = newNodeId
        ownSeqno = 1
    }

    /**
     * Apply one advertised route. Returns "accepted" (a new route,
     * or a strictly better one), "refreshed" (the same route again:
     * only the expiry moved — or the metric was re-costed because
     * this node's measured link cost moved while the neighbor's
     * advertised metric did not), "unreachable" (a refresh re-costed
     * the route to infinity or beyond, so it was dropped — no
     * triggered retraction; the generation stays remembered with
     * the dropped route's feasibility distance, so the same
     * generation can still recover through a strictly better path
     * or the same neighbor over an improved link), "retracted" (a
     * retraction removed the route), "rejected" (stale, malformed, a
     * route to self, a finite advertisement whose total reaches
     * infinity, or the table is full), or "ignored" (a retraction
     * for a destination with no live route: a never-seen or
     * strictly newer generation is remembered when the source
     * table has room, while a repeat of the remembered generation
     * changes nothing — no expiry renewal, no eviction-place
     * touch, only a distance-drop marker, if any, is locked). A stored metric never reaches INFINITY_METRIC: a
     * total of 65534 is storable, 65535 is not, and a too-far entry
     * records no sequence number, so a later clean advertisement
     * from the same or a newer generation can still win.
     * `advertisedMetric` is the metric as the neighbor advertised
     * it; the stored metric adds this node's measured link cost to
     * that neighbor (`linkCost`, ETX-like — see
     * [linkCostForQuality]; LINK_COST when the link was never
     * measured), except for a retraction (infinity stays infinity).
     */
    @Synchronized
    fun update(
        destination: String,
        nextHop: String,
        seqno: Int,
        advertisedMetric: Int,
        nowMs: Long? = null,
        linkCost: Int = LINK_COST,
    ): String {
        val now = nowMs ?: clock()
        if (destination in selfIds || destination == ownNodeId) return "rejected"
        if (nextHop in selfIds || nextHop == ownNodeId) return "rejected"
        // Defense in depth (see MAX_WIRE_COUNTER): the wire decoder
        // refuses an out-of-range seqno whole-frame first.
        if (seqno !in 1..MAX_WIRE_COUNTER) return "rejected"
        if (advertisedMetric < 0 || advertisedMetric > INFINITY_METRIC) return "rejected"
        if (linkCost < 1 || linkCost > MAX_LINK_COST) return "rejected"

        // A source-table entry that expired no longer counts: the
        // destination is re-learnable from scratch.
        val seenExpiry = seenExpiresAtMs[destination]
        if (seenExpiry != null && now > seenExpiry) {
            seenSeqno.remove(destination)
            seenExpiresAtMs.remove(destination)
            distanceDropped.remove(destination)
        }
        val seen = seenSeqno[destination]

        // A retraction only ever concerns the path through its
        // sender: if this node's route to the destination goes via
        // a different neighbor, the retraction is about another path
        // and must not touch it.
        if (advertisedMetric == INFINITY_METRIC) {
            val current = routes[destination]
            if (current != null && nextHop != current.nextHop) return "rejected"
            if (seen != null && seqno < seen) return "rejected"
            return retractLocked(destination, seqno, now)
        }
        if (seen != null && seqno < seen) return "rejected"
        val newMetric = advertisedMetric + linkCost
        if (seen != null && seqno == seen) {
            val current = routes[destination]
            if (current == null) {
                // Route gone, generation remembered: stale — unless
                // it was dropped for reaching infinity on a refresh,
                // in which case this generation may still recover:
                // a total strictly better than the dropped route's
                // feasibility distance, from any neighbor, or the
                // same neighbor at the same advertised metric over a
                // link that improved enough to stay below infinity.
                val dropped = distanceDropped[destination] ?: return "rejected"
                if (newMetric >= INFINITY_METRIC) return "rejected"
                if (newMetric >= dropped.metric &&
                    !(nextHop == dropped.nextHop &&
                        advertisedMetric == dropped.advertisedMetric)
                ) {
                    return "rejected"
                }
                if (routes.size >= maxRoutes) return "rejected"
                return storeLocked(destination, nextHop, seqno, newMetric, now, linkCost)
            }
            if (newMetric >= INFINITY_METRIC) {
                // Too far to store, ever. The one case that changes
                // anything is a refresh crossing infinity: the same
                // neighbor, the advertised metric unchanged from
                // what this route was stored with — only this node's
                // measured link cost moved, and the route is no
                // longer reachable through it. Drop the route, keep
                // the generation (extended like a refresh) and the
                // dropped route's feasibility distance, and send no
                // triggered retraction: downstream keeps the old
                // metric until expiry or a new generation, exactly
                // as with any refresh re-costing.
                if (nextHop == current.nextHop &&
                    advertisedMetric == current.metric - current.linkCost
                ) {
                    distanceDropped[destination] = DistanceDropped(
                        metric = current.metric,
                        nextHop = current.nextHop,
                        advertisedMetric = advertisedMetric,
                    )
                    routes.remove(destination)
                    seenExpiresAtMs[destination] = now + expiryMs
                    return "unreachable"
                }
                return "rejected"
            }
            if (newMetric < current.metric) {
                return storeLocked(destination, nextHop, seqno, newMetric, now, linkCost)
            }
            if (nextHop == current.nextHop && (
                newMetric == current.metric
                // The neighbor's advertised metric is unchanged (it
                // equals what this route was stored with) — only
                // this node's measured link cost moved.
                || advertisedMetric == current.metric - current.linkCost
            )) {
                // A refresh from the same neighbor. The metric is
                // re-costed in place when only the link cost moved —
                // a degrading link gets more expensive at once
                // instead of waiting for the route to expire. A
                // higher metric advertised by the neighbor is still
                // rejected below: counting to infinity stays
                // impossible.
                current.linkCost = linkCost
                current.metric = newMetric
                current.expiresAtMs = now + expiryMs
                // A refresh extends the source entry too: while the
                // route is live, a stale advertisement from an older
                // generation must stay rejected.
                seenExpiresAtMs[destination] = now + expiryMs
                return "refreshed"
            }
            return "rejected"
        }
        // Newer generation than anything seen (or the first one): it
        // wins even with a worse metric — genuinely newer information.
        // A total reaching infinity is never stored, though, and
        // records no sequence number and changes no existing route
        // or dropped-route record: an older live route stays until
        // it expires, and a later clean advertisement from the same
        // or a newer generation can still win.
        if (newMetric >= INFINITY_METRIC) return "rejected"
        if (destination !in routes && routes.size >= maxRoutes) return "rejected"
        return storeLocked(destination, nextHop, seqno, newMetric, now, linkCost)
    }

    /**
     * Remember [destination]'s generation in the source table,
     * bounded by [maxSeenDestinations] (see
     * [DEFAULT_MAX_SEEN_DESTINATIONS]). Re-remembering a known
     * destination refreshes its place. Past the cap the oldest
     * entry with no live route is evicted; an entry backing a live
     * route is never evicted. Returns false when every entry backs
     * a live route and this destination cannot be remembered.
     */
    private fun rememberSeenLocked(destination: String, seqno: Int, now: Long): Boolean {
        if (destination in seenSeqno) {
            seenSeqno.remove(destination)
            seenExpiresAtMs.remove(destination)
        } else if (seenSeqno.size >= maxSeenDestinations) {
            val oldest = seenSeqno.keys.firstOrNull { it !in routes }
                ?: return false
            seenSeqno.remove(oldest)
            seenExpiresAtMs.remove(oldest)
            distanceDropped.remove(oldest)
        }
        seenSeqno[destination] = seqno
        seenExpiresAtMs[destination] = now + expiryMs
        return true
    }

    /**
     * Move a source-table entry to the newest place without
     * changing its generation or expiry, so a route removed locally
     * (its retraction is about to be advertised) is not the first
     * entry a retraction flood evicts.
     */
    private fun touchSeenLocked(destination: String) {
        val seqno = seenSeqno.remove(destination) ?: return
        val expiresAt = seenExpiresAtMs.remove(destination)
        seenSeqno[destination] = seqno
        if (expiresAt != null) seenExpiresAtMs[destination] = expiresAt
    }

    private fun storeLocked(
        destination: String, nextHop: String, seqno: Int, metric: Int, now: Long,
        linkCost: Int = LINK_COST,
    ): String {
        if (!rememberSeenLocked(destination, seqno, now)) {
            return "rejected" // source table full of live routes
        }
        routes[destination] = Route(
            destination = destination, nextHop = nextHop, seqno = seqno,
            metric = metric, expiresAtMs = now + expiryMs, linkCost = linkCost,
        )
        distanceDropped.remove(destination)
        return "accepted"
    }

    private fun retractLocked(destination: String, seqno: Int, now: Long): String {
        // Drop the route and remember the generation so a stale
        // finite advertisement cannot resurrect it. When the source
        // table is full of live routes the generation cannot be
        // remembered and the retraction is only ignored — storing
        // it anyway is what let retractions for ever-new
        // destinations grow the table without bound.
        val removed = routes.remove(destination) != null
        // A retraction after a distance drop locks the generation
        // like any other: no same-generation recovery after it.
        distanceDropped.remove(destination)
        if (!removed && seenSeqno[destination] == seqno) {
            // One-shot state, never a refresh (SPEC section 4.7):
            // this generation is already remembered and no live
            // route was removed, so a repeat -- a captured frame
            // replayed while its signer stays a neighbor -- renews
            // neither the expiry nor the eviction place. A
            // distance-drop marker was still locked above, keeping
            // the original expiry.
            return "ignored"
        }
        rememberSeenLocked(destination, seqno, now)
        return if (removed) "retracted" else "ignored"
    }

    /** The route to `destination`, or null when unknown or expired. */
    @Synchronized
    fun lookup(destination: String, nowMs: Long? = null): Route? {
        val now = nowMs ?: clock()
        val route = routes[destination] ?: return null
        if (now > route.expiresAtMs) {
            routes.remove(destination)
            return null
        }
        return route
    }

    /** All live routes, sorted by destination (so advertisements are deterministic). */
    @Synchronized
    fun allRoutes(nowMs: Long? = null): List<Route> {
        prune(nowMs)
        return routes.keys.sorted().mapNotNull { routes[it] }
    }

    /** The highest sequence number seen for `destination` (null when nothing was ever seen, or the entry expired). */
    @Synchronized
    fun seenSeqno(destination: String): Int? {
        val expiresAt = seenExpiresAtMs[destination]
        if (expiresAt != null && clock() > expiresAt) {
            seenSeqno.remove(destination)
            seenExpiresAtMs.remove(destination)
            distanceDropped.remove(destination)
            return null
        }
        return seenSeqno[destination]
    }

    /** Remove one route immediately. Returns the removed route, or null. */
    @Synchronized
    fun remove(destination: String): Route? {
        val removed = routes.remove(destination)
        if (removed != null) touchSeenLocked(destination)
        return removed
    }

    /** Remove all routes whose next hop is `nextHop` (a neighbor went
     * away). Returns the removed routes, in destination order. */
    @Synchronized
    fun removeVia(nextHop: String): List<Route> {
        val removed = routes.values.filter { it.nextHop == nextHop }.sortedBy { it.destination }
        for (route in removed) {
            routes.remove(route.destination)
            touchSeenLocked(route.destination)
        }
        return removed
    }

    /** Remove expired routes and expired source-table entries.
     * Returns the expired routes (in destination order). */
    @Synchronized
    fun prune(nowMs: Long? = null): List<Route> {
        val now = nowMs ?: clock()
        val expired = routes.values.filter { now > it.expiresAtMs }.sortedBy { it.destination }
        for (route in expired) routes.remove(route.destination)
        val expiredSeen = seenExpiresAtMs.filter { now > it.value }.keys.toList()
        for (dest in expiredSeen) {
            seenSeqno.remove(dest)
            seenExpiresAtMs.remove(dest)
            distanceDropped.remove(dest)
        }
        return expired
    }

    @Synchronized
    fun size(): Int = routes.size
}

// -- route-update frame -------------------------------------------------------

/** One signed route advertisement from a node to its neighbors. */
data class RouteUpdate(
    /** Ed25519 public key (32 bytes) of the advertiser. */
    val signerPubkey: ByteArray = ByteArray(0),
    /** (destination node_id, metric, seqno) triples. */
    val entries: List<RouteEntry> = emptyList(),
    /** Ed25519 signature (64 bytes) over [signingBytes]. */
    val signature: ByteArray = ByteArray(0),
) {
    /** The bytes the signature covers: the marker, the signer key
     * and the entries, as canonical CBOR. Entries are sorted by
     * destination, so the same table always signs the same bytes. */
    fun signingBytes(): ByteArray {
        val ordered = entries.sortedBy { it.destination }
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ROUTE_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(signerPubkey),
            CborValue.IntVal(3) to CborValue.Array(
                ordered.map { entry ->
                    CborValue.Array(
                        listOf(
                            CborValue.Bytes(entry.destination.hexToBytes()),
                            CborValue.IntVal(entry.metric.toLong()),
                            CborValue.IntVal(entry.seqno.toLong()),
                        ),
                    )
                },
            ),
        )
        return Cbor.encode(map, canonical = true)
    }

    /** Return a copy signed by `privateKey` (an Ed25519 private key),
     * with `signerPubkey` the signer's raw 32-byte public key. */
    fun sign(privateKey: java.security.PrivateKey, signerPubkey: ByteArray): RouteUpdate {
        require(signerPubkey.size == 32) { "signer public key must be 32 raw bytes" }
        // Sign the copy that carries the key, not this update: the
        // signing bytes include the signer key, so an update built
        // without one was signed over an empty key and verified
        // nowhere -- every in-tree caller happened to preset it.
        val withKey = copy(signerPubkey = signerPubkey)
        return withKey.copy(signature = Crypto.sign(privateKey, withKey.signingBytes()))
    }

    /** True when this update genuinely comes from `senderNodeId`:
     * the signer's public key must hash to the sender's node_id, and
     * the Ed25519 signature must be valid for these fields. Never
     * throws — a bad update is simply not trusted. */
    fun verify(senderNodeId: String): Boolean {
        if (signerPubkey.size != 32 || signature.size != 64) return false
        if (Crypto.nodeIdFromPublicKey(signerPubkey) != senderNodeId) return false
        return Crypto.verifySignatureQuiet(signerPubkey, signature, signingBytes())
    }

    /** Encode the update as CBOR bytes for transmission. */
    fun toBytes(): ByteArray {
        val ordered = entries.sortedBy { it.destination }
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ROUTE_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(signerPubkey),
            CborValue.IntVal(3) to CborValue.Array(
                ordered.map { entry ->
                    CborValue.Array(
                        listOf(
                            CborValue.Bytes(entry.destination.hexToBytes()),
                            CborValue.IntVal(entry.metric.toLong()),
                            CborValue.IntVal(entry.seqno.toLong()),
                        ),
                    )
                },
            ),
            CborValue.IntVal(4) to CborValue.Bytes(signature),
        )
        return Cbor.encode(map, canonical = true)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RouteUpdate) return false
        return signerPubkey.contentEquals(other.signerPubkey) &&
            entries == other.entries &&
            signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var result = signerPubkey.contentHashCode()
        result = 31 * result + entries.hashCode()
        result = 31 * result + signature.contentHashCode()
        return result
    }
}

/** Encode a route-update frame as CBOR bytes. Throws
 * [IllegalArgumentException] for an unsigned update, or for more
 * than MAX_ROUTES_PER_UPDATE entries (such a frame would not fit a
 * LoRa frame — the sender must split the table instead). */
fun encodeRouteUpdate(update: RouteUpdate): ByteArray {
    require(update.signerPubkey.size == 32 && update.signature.size == 64) {
        "route update must be signed before encoding (see RouteUpdate.sign)"
    }
    require(update.entries.all { it.seqno in 1..MAX_WIRE_COUNTER }) {
        "route entry seqno must be in 1..$MAX_WIRE_COUNTER, got " +
            errorToken(update.entries.map { it.seqno }.toString())
    }
    require(update.entries.size <= MAX_ROUTES_PER_UPDATE) {
        "route update has ${update.entries.size} entries, at most " +
            "$MAX_ROUTES_PER_UPDATE fit a LoRa frame — split the table"
    }
    return update.toBytes()
}

/** Decode and validate one route-update frame (raises
 * [IllegalArgumentException] if invalid). This checks structure only
 * — whether the signature is *genuine* is decided by
 * [RouteUpdate.verify], which needs the expected sender node_id. */
fun decodeRouteUpdate(raw: ByteArray): RouteUpdate {
    // Size first (SPEC 6.3): reject before any CBOR decoding.
    if (raw.size > MAX_ROUTE_UPDATE_BYTES) {
        throw IllegalArgumentException(
            "route update frame too large: ${raw.size} bytes, " +
                "at most $MAX_ROUTE_UPDATE_BYTES",
        )
    }
    val data = try {
        Cbor.decode(raw)
    } catch (e: Exception) {
        throw IllegalArgumentException("route update is not valid CBOR: ${e.message}", e)
    }
    if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(ROUTE_MARKER)) {
        throw IllegalArgumentException("not a route update")
    }
    data.requireExactIntKeys("route update", 1..4)
    try {
        val signerPubkey = (data.getInt(2) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("route update signer key must be bytes")
        val entriesRaw = (data.getInt(3) as? CborValue.Array)?.items
            ?: throw IllegalArgumentException("route update entries must be an array")
        val signature = (data.getInt(4) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("route update signature must be bytes")
        if (signerPubkey.size != 32) throw IllegalArgumentException("route update signer key must be 32 raw bytes")
        if (signature.size != 64) throw IllegalArgumentException("route update signature must be 64 raw bytes")
        if (entriesRaw.size > MAX_ROUTES_PER_UPDATE) {
            throw IllegalArgumentException(
                "route update has ${entriesRaw.size} entries, at most $MAX_ROUTES_PER_UPDATE allowed",
            )
        }
        val entries = ArrayList<RouteEntry>()
        val seenDests = HashSet<String>()
        for (item in entriesRaw) {
            val parts = (item as? CborValue.Array)?.items
                ?: throw IllegalArgumentException("route entry must be [destination, metric, seqno]")
            if (parts.size != 3) throw IllegalArgumentException("route entry must be [destination, metric, seqno]")
            val destRaw = (parts[0] as? CborValue.Bytes)?.value
                ?: throw IllegalArgumentException("route entry destination must be bytes")
            val metric = ((parts[1] as? CborValue.IntVal)?.value
                ?: throw IllegalArgumentException("route entry metric must be an int")).toIntExact("route entry metric")
            val seqnoWire = (parts[2] as? CborValue.IntVal)?.value
                ?: throw IllegalArgumentException("route entry seqno must be an int")
            if (destRaw.size != 32) throw IllegalArgumentException("route entry destination must be 32 raw bytes")
            if (metric < 0 || metric > INFINITY_METRIC) throw IllegalArgumentException("route entry metric out of range: $metric")
            // The normative cap (see MAX_WIRE_COUNTER), checked on the
            // wire Long itself and whole-frame, as a metric past
            // infinity already was: past it the frame is malformed in
            // every implementation, never clamped into a generation
            // no origin issued.
            if (seqnoWire < 1 || seqnoWire > MAX_WIRE_COUNTER) throw IllegalArgumentException("route entry seqno out of range: $seqnoWire")
            val seqno = seqnoWire.toIntExact("route entry seqno")
            val dest = destRaw.toHex()
            if (dest in seenDests) throw IllegalArgumentException("route update lists $dest twice")
            seenDests.add(dest)
            entries.add(RouteEntry(dest, metric, seqno))
        }
        return RouteUpdate(signerPubkey = signerPubkey, entries = entries, signature = signature)
    } catch (e: IllegalArgumentException) {
        throw e
    } catch (e: Exception) {
        throw IllegalArgumentException("invalid route update: ${e.message}", e)
    }
}

/** True if `raw` looks like a route-update frame (never raises). */
fun isRouteUpdate(raw: ByteArray): Boolean {
    // Over the control-frame cap: false from the size alone, no
    // CBOR decode (SPEC 6.3; see isAck).
    if (raw.isEmpty() || raw.size > MAX_ROUTE_UPDATE_BYTES || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(ROUTE_MARKER)
    } catch (e: Exception) {
        false
    }
}
