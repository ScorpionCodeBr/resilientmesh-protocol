package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// Per-node rate limiting — the first DoS defense (SPEC, section 4.5).
// Port of `rmp/limits.py`; the two implementations must agree.
//
// A mesh that floods has no server to hide behind: any node can send
// validly signed packets as fast as its radio allows, and every relay
// pays to forward them. The limiter bounds that cost per origin: each
// node may send at most `maxPackets` valid packets per `windowMs`;
// past that, the sender is blocked for `blockMs` and its packets are
// dropped on arrival — no delivery, no relay, no store-and-forward.
//
// This port was missing: the Python reference limited packets since
// v0.7, but the Android core — the code the field-test phones run —
// accepted every valid packet, so one flooding or stuck-retry peer
// could fill the inbox, the store-and-forward queue and every relay
// path without bound (each of those tables is capped, but the intake
// was not). Inference from the code, not a phone measurement.
//
// Design decisions (read before changing this file):
//
// * Only validly signed packets count. The limiter runs after
//   signature verification (see `Router.handle`), because the origin
//   is only trustworthy once the signature checks out — a forged
//   packet claims an origin it does not own. The price is honest and
//   documented: a flood of invalid packets still costs one signature
//   verification each.
// * One limit per origin, not per packet type. An SOS from a node
//   that is flooding counts like any other packet — a flooding node
//   could otherwise drown the mesh in "SOS" frames. The default
//   budget (30 packets/minute) is far above what a human types in an
//   emergency, so a legitimate node never notices it.
// * A block, not just a drop. Dropping one packet over the limit
//   would let a flooder keep the mesh busy at exactly the limit
//   forever. Crossing the limit blocks the origin for `blockMs`, so
//   the attack stops paying off. The block is temporary: a node that
//   misbehaved once (a bug, a stuck retry loop) is usable again
//   after the cooldown, with a fresh window.
// * Bounded memory. At most `maxTrackedSenders` origins are tracked;
//   when the table fills, the least recently active origin that is
//   not currently blocked is forgotten first, so a Sybil flood (many
//   fake identities, one packet each) cannot evict a blocked flooder
//   and erase its block, nor the spent budget of an origin that is
//   still sending. Only when every tracked origin is blocked is the
//   least recently active blocked one forgotten — memory stays
//   bounded either way. A Sybil flood is NOT stopped by this —
//   nothing in v0.7 is; see SPEC section 10.
// * Monotonic clock, injectable for tests — same pattern as
//   `NeighborTable` in `Presence.kt`.
// ---------------------------------------------------------------------------

/** Default budget: how many valid packets one origin may send per window. */
const val DEFAULT_MAX_PACKETS_PER_ORIGIN = 30

/** Default window for that budget (millis). */
const val DEFAULT_RATE_WINDOW_MS = 60_000L

/** Default block after crossing the budget (millis). */
const val DEFAULT_RATE_BLOCK_MS = 300_000L

/**
 * How many distinct origins the limiter tracks. Bounded so a flood
 * from many fake identities cannot grow memory without limit (least
 * recently active unblocked origin forgotten first).
 */
const val DEFAULT_MAX_TRACKED_SENDERS = 1024

/**
 * Per-origin sliding-window rate limiter with a temporary block.
 * [clockMs] is the monotonic clock (injectable, so tests can control
 * time without sleeping).
 */
class RateLimiter(
    val maxPackets: Int = DEFAULT_MAX_PACKETS_PER_ORIGIN,
    val windowMs: Long = DEFAULT_RATE_WINDOW_MS,
    val blockMs: Long = DEFAULT_RATE_BLOCK_MS,
    val maxTrackedSenders: Int = DEFAULT_MAX_TRACKED_SENDERS,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    init {
        require(maxPackets >= 1) { "maxPackets must be >= 1, got $maxPackets" }
        require(windowMs > 0) { "windowMs must be > 0, got $windowMs" }
        require(blockMs >= 0) { "blockMs must be >= 0, got $blockMs" }
        require(maxTrackedSenders >= 1) {
            "maxTrackedSenders must be >= 1, got $maxTrackedSenders"
        }
    }

    // origin -> arrival times (monotonic millis) inside the window,
    // least recently active first (see touchLocked).
    private val arrivals = LinkedHashMap<String, MutableList<Long>>()

    // origin -> monotonic time until which it is blocked.
    private val blockedUntil = HashMap<String, Long>()

    /**
     * Check one packet from [origin]. Returns one of:
     *
     * * "ok" — inside the budget; the packet is counted.
     * * "rate-limited" — the budget was just crossed; the origin is
     *   now blocked for [blockMs].
     * * "blocked" — the origin is still inside a block.
     *
     * A packet that returns anything but "ok" is NOT counted:
     * counting it would extend the attacker's window forever.
     */
    @Synchronized
    fun check(origin: String, now: Long? = null): String {
        val current = now ?: clockMs()
        if (isBlockedLocked(origin, current)) {
            // A blocked origin that keeps trying is still active:
            // refresh its place so a Sybil flood cannot evict it and
            // erase the block (see evictLocked).
            touchLocked(origin)
            return "blocked"
        }
        val window = pruneLocked(origin, current)
        touchLocked(origin)
        if (window.size >= maxPackets) {
            blockedUntil[origin] = current + blockMs
            return "rate-limited"
        }
        window.add(current)
        return "ok"
    }

    /** True when [origin] is currently blocked. */
    @Synchronized
    fun isBlocked(origin: String, now: Long? = null): Boolean =
        isBlockedLocked(origin, now ?: clockMs())

    /** Monotonic time until which [origin] is blocked, or null. */
    @Synchronized
    fun blockedUntilMs(origin: String): Long? = blockedUntil[origin]

    /**
     * How many packets from [origin] are inside the current window.
     * A pure query: asking about an untracked origin must not create
     * an entry for it — creating one could evict a tracked origin
     * (and its block) just because somebody looked.
     */
    @Synchronized
    fun packetsInWindow(origin: String, now: Long? = null): Int {
        if (origin !in arrivals) return 0
        return pruneLocked(origin, now ?: clockMs()).size
    }

    /** How many origins are currently tracked (debugging/tests). */
    @Synchronized
    fun trackedCount(): Int = arrivals.size

    private fun isBlockedLocked(origin: String, now: Long): Boolean {
        val until = blockedUntil[origin] ?: return false
        if (now < until) return true
        blockedUntil.remove(origin)
        return false
    }

    /**
     * Move [origin] to the newest place in the table. The table is
     * insertion-ordered and eviction takes from the front, so an
     * origin that is still sending (or still trying while blocked)
     * must not keep the place of its first packet: with first-seen
     * order, a Sybil flood of one-packet identities evicted the
     * earliest-tracked origin whatever it was doing — including a
     * flooder inside its block, whose block was erased with the
     * entry, and an active sender, whose spent budget reset to zero.
     */
    private fun touchLocked(origin: String) {
        val window = arrivals.remove(origin) ?: return
        arrivals[origin] = window
    }

    /**
     * Forget one tracked origin to make room for a new one. The
     * victim is the least recently active origin that is not
     * currently blocked. A block is the limiter's whole answer to a
     * flooder; letting new identities evict it would hand the
     * flooder a fresh budget for the price of a few fake identities.
     * Only when every tracked origin is blocked is the least
     * recently active of them forgotten, so memory stays bounded
     * either way.
     */
    private fun evictLocked(now: Long) {
        val victim = arrivals.keys.firstOrNull { candidate ->
            val until = blockedUntil[candidate]
            until == null || now >= until
        } ?: arrivals.keys.first()
        arrivals.remove(victim)
        blockedUntil.remove(victim)
    }

    /**
     * Arrivals of [origin] still inside the window (old ones
     * dropped). Creates the entry for a new origin, forgetting one
     * tracked origin when the table is full (see [evictLocked]).
     * The caller refreshes a known origin's place (see
     * [touchLocked]); a mere query does not.
     */
    private fun pruneLocked(origin: String, now: Long): MutableList<Long> {
        val cutoff = now - windowMs
        val window = arrivals[origin]
        if (window == null) {
            if (arrivals.size >= maxTrackedSenders) evictLocked(now)
            val fresh = mutableListOf<Long>()
            arrivals[origin] = fresh
            return fresh
        }
        window.removeAll { it <= cutoff }
        return window
    }
}
