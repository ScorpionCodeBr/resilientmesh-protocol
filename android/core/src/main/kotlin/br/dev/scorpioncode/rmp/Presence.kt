package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// Signed presence beacons and neighbor discovery (SPEC, section 4.4).
//
// A beacon is a signed "I'm here" frame: each node periodically
// announces itself, carrying its X25519 public key, so neighbors
// discover it and can encrypt messages to it with no manual step. A
// beacon is a link-layer frame, not a packet: it is never relayed —
// a beacon only proves the sender is in direct radio range.
//
// The signature covers the fields (keys 1-6) as canonical CBOR, so
// any implementation computes the same bytes. The counter must
// strictly increase per node (replay protection) — with one
// exception: a restarted node resets its counter to 1, and a lower
// counter carrying a newer signed timestamp than the last accepted
// beacon is that restart announcing itself, not a replay (a replay
// carries its original, older timestamp). Rate limiting is measured
// from the last ACCEPTED beacon: a frame arriving less than 0.5 s
// after it is dropped without verifying, and only an accepted
// beacon advances that clock — timestamping every unverified frame
// let a flood of forged beacons naming a victim keep renewing the
// victim's window, so its genuine beacons were rate-limited for as
// long as the flood lasted.
//
// Beacons also measure link quality (v0.7, ETX-like): the counter is
// strictly increasing, so a gap between two accepted beacons means
// beacons were lost on that link. The neighbor table keeps the
// reception of the last LINK_QUALITY_WINDOW expected beacons per
// neighbor (NeighborTable.linkQuality) and the router turns the ratio
// into a link cost (Routing.kt): a link that delivers half its
// beacons costs twice a perfect one. No frame changes: the counter
// was already in the beacon.
// ---------------------------------------------------------------------------

/** Marker that identifies a beacon frame. */
const val BEACON_MARKER = "RMP-BEACON"

/** Largest frame a beacon may occupy (the LoRa frame size, SPEC 6.3). */
const val MAX_BEACON_BYTES = 200

/** Longest readable name carried in a beacon. Longer names are truncated on creation. */
const val MAX_BEACON_NAME_LEN = 32

/** Default beacon period: how often a node announces itself. */
const val DEFAULT_BEACON_INTERVAL_S = 30.0

/** How many beacon intervals of silence before a neighbor is considered gone (default: 3 * 30 s = 90 s). */
const val DEFAULT_MISSED_INTERVALS = 3

/**
 * Default neighbor expiry in millis: silence after which a neighbor
 * is considered gone (3 missed 30 s beacon rounds). The node option
 * `neighborExpiryMs` overrides it directly, as `neighbor_expiry_s` /
 * `neighbor_expiry_ms` do in the Python/Rust nodes.
 */
const val DEFAULT_NEIGHBOR_EXPIRY_MS = 90_000L

/** Largest neighbor table. When full, new nodes are ignored. */
const val DEFAULT_MAX_NEIGHBORS = 256

/** Minimum time between two ACCEPTED beacons from the same node. */
const val DEFAULT_MIN_BEACON_GAP_S = 0.5

/** How far in the future a beacon's timestamp may be (clock-skew guard). */
const val MAX_FUTURE_SKEW_S = 300.0

/**
 * How old a beacon's timestamp may be (freshness guard): a beacon
 * proves its sender is in direct radio range NOW, so a replayed
 * beacon older than this is not credible presence, however valid
 * its signature. Exactly this old is still accepted.
 */
const val MAX_PAST_SKEW_S = 300.0

/** How many distinct senders the rate limiter tracks. */
const val MAX_TRACKED_SENDERS = 1024

/**
 * How many beacons a node was expected to send the link-quality
 * window covers (see [NeighborTable.linkQuality]): a node that
 * received 1 of the last 16 expected beacons measures a reception
 * ratio of 1/16 — the worst the window can report. 16 beacons is 8
 * minutes at the default 30 s interval: long enough to be a real
 * measurement, short enough to notice a link that degrades.
 */
const val LINK_QUALITY_WINDOW = 16

// -- whole-character truncation -------------------------------------------------
//
// A display name / revocation reason is capped in characters AND
// must keep its encoded frame within the 200-byte control-frame cap
// (SPEC 6.3). Counting UTF-16 units (String.take) does neither for
// multibyte text: 32 emoji are 128 UTF-8 bytes and overflow the
// frame, and take() can split a surrogate pair. Truncation therefore
// walks code points and drops whole characters until the frame fits.

/** First [maxCodePoints] whole characters of this string. */
internal fun String.takeCodePoints(maxCodePoints: Int): String {
    var end = 0
    var count = 0
    while (end < length && count < maxCodePoints) {
        end += Character.charCount(codePointAt(end))
        count += 1
    }
    return substring(0, end)
}

/** This string without its last whole character ("" stays ""). */
internal fun String.dropLastCodePoint(): String =
    if (isEmpty()) this else substring(0, length - Character.charCount(codePointBefore(length)))

/**
 * How many whole characters (code points) this string holds — the
 * count the character caps are written in. `length` counts UTF-16
 * units, so an astral character (most emoji) counts twice there:
 * the decoders once used it and rejected a valid 32-character name
 * or reason carrying one emoji, including frames this node's own
 * sender had just emitted, while Python, JavaScript and Rust —
 * which count code points — accepted the same bytes.
 */
internal fun String.codePointLength(): Int = codePointCount(0, length)

// -- beacon frame -------------------------------------------------------------

/** One signed presence announcement from a node. */
data class Beacon(
    /** SHA-256 of the Ed25519 public key, in hex. */
    val nodeId: String,
    /** Raw Ed25519 public key (32 bytes). */
    val signingPubkey: ByteArray,
    /** Raw X25519 public key (32 bytes). */
    val encryptionPubkey: ByteArray,
    /** Strictly increasing per node (starts at 1, at most [MAX_WIRE_COUNTER]). */
    val counter: Int,
    /** Wall-clock time, microseconds since the epoch. */
    val timestampUs: Long,
    /** Readable nickname, display only (at most 32 chars). */
    val name: String,
    /** Ed25519 signature over the fields above (64 bytes). */
    val signature: ByteArray,
) {
    // -- creation -------------------------------------------------------

    /**
     * The bytes the signature covers: the beacon's fields except the
     * signature itself, as canonical CBOR (deterministic, so any
     * implementation computes the same bytes).
     */
    fun signingBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(BEACON_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(signingPubkey),
            CborValue.IntVal(3) to CborValue.Bytes(encryptionPubkey),
            CborValue.IntVal(4) to CborValue.IntVal(counter.toLong()),
            CborValue.IntVal(5) to CborValue.IntVal(timestampUs),
            CborValue.IntVal(6) to CborValue.Text(name),
        )
        return Cbor.encode(map, canonical = true)
    }

    /**
     * True when this beacon is genuine: the node_id matches the
     * signing key, and the signature is valid for these fields.
     */
    fun verify(): Boolean {
        if (Crypto.nodeIdFromPublicKey(signingPubkey) != nodeId) return false
        return Crypto.verifySignatureQuiet(signingPubkey, signature, signingBytes())
    }

    /** Encode the beacon as CBOR bytes for transmission (canonical CBOR). */
    fun toBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(BEACON_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(signingPubkey),
            CborValue.IntVal(3) to CborValue.Bytes(encryptionPubkey),
            CborValue.IntVal(4) to CborValue.IntVal(counter.toLong()),
            CborValue.IntVal(5) to CborValue.IntVal(timestampUs),
            CborValue.IntVal(6) to CborValue.Text(name),
            CborValue.IntVal(7) to CborValue.Bytes(signature),
        )
        return Cbor.encode(map, canonical = true)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Beacon) return false
        return nodeId == other.nodeId &&
            signingPubkey.contentEquals(other.signingPubkey) &&
            encryptionPubkey.contentEquals(other.encryptionPubkey) &&
            counter == other.counter && timestampUs == other.timestampUs &&
            name == other.name && signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var result = nodeId.hashCode()
        result = 31 * result + signingPubkey.contentHashCode()
        result = 31 * result + encryptionPubkey.contentHashCode()
        result = 31 * result + counter
        result = 31 * result + timestampUs.hashCode()
        result = 31 * result + name.hashCode()
        result = 31 * result + signature.contentHashCode()
        return result
    }

    companion object {
        /**
         * Build and sign a beacon for `identity` with this `counter`.
         * `counter` must be larger than the counter of the previous
         * beacon from this node. The name defaults to the identity's
         * name and is truncated to [MAX_BEACON_NAME_LEN] characters —
         * and further, whole characters at a time, until the encoded
         * frame fits [MAX_BEACON_BYTES]: a 32-character name of
         * multibyte characters is far more than 32 bytes, and a sender
         * never emits a control frame over the cap (SPEC 6.3).
         */
        fun create(
            identity: Identity,
            counter: Int,
            timestampUs: Long? = null,
            name: String? = null,
        ): Beacon {
            require(counter in 1..MAX_WIRE_COUNTER) {
                "beacon counter must be in 1..$MAX_WIRE_COUNTER, got $counter"
            }
            val stamp = timestampUs ?: System.currentTimeMillis() * 1000L
            var displayName = (name ?: identity.name).takeCodePoints(MAX_BEACON_NAME_LEN)
            // Fit the encoded frame, not just the character count:
            // measure with a full-size (64-byte) placeholder
            // signature, dropping whole characters until it fits.
            fun frameSize(candidate: String): Int = Beacon(
                nodeId = identity.nodeId,
                signingPubkey = identity.publicKeyBytes,
                encryptionPubkey = identity.encryptionPublicKeyBytes,
                counter = counter,
                timestampUs = stamp,
                name = candidate,
                signature = ByteArray(64),
            ).toBytes().size
            while (displayName.isNotEmpty() && frameSize(displayName) > MAX_BEACON_BYTES) {
                displayName = displayName.dropLastCodePoint()
            }
            val unsigned = Beacon(
                nodeId = identity.nodeId,
                signingPubkey = identity.publicKeyBytes,
                encryptionPubkey = identity.encryptionPublicKeyBytes,
                counter = counter,
                timestampUs = stamp,
                name = displayName,
                signature = ByteArray(0),
            )
            val signature = identity.sign(unsigned.signingBytes())
            return unsigned.copy(signature = signature)
        }

        /**
         * Decode a beacon frame (raises [IllegalArgumentException] if
         * malformed). This checks structure only — call [Beacon.verify]
         * for the signature, so the caller can tell "malformed" from
         * "forged".
         */
        fun fromBytes(raw: ByteArray): Beacon {
            // Size first (SPEC 6.3): reject before any CBOR decoding.
            if (raw.size > MAX_BEACON_BYTES) {
                throw IllegalArgumentException(
                    "beacon frame too large: ${raw.size} bytes, at most $MAX_BEACON_BYTES",
                )
            }
            val data = try {
                Cbor.decode(raw)
            } catch (e: Exception) {
                throw IllegalArgumentException("beacon is not valid CBOR: ${e.message}", e)
            }
            if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(BEACON_MARKER)) {
                throw IllegalArgumentException("not a beacon")
            }
            data.requireExactIntKeys("beacon", 1..7)
            try {
                val signingPubkey = (data.getInt(2) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("beacon signing key must be bytes")
                val encryptionPubkey = (data.getInt(3) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("beacon encryption key must be bytes")
                val counter = (data.getInt(4) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("beacon counter must be an int")
                val timestampUs = (data.getInt(5) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("beacon timestamp must be an int")
                val name = (data.getInt(6) as? CborValue.Text)?.value
                    ?: throw IllegalArgumentException("beacon name must be text")
                val signature = (data.getInt(7) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("beacon signature must be bytes")
                if (signingPubkey.size != 32) throw IllegalArgumentException("beacon signing key must be 32 raw bytes")
                if (encryptionPubkey.size != 32) throw IllegalArgumentException("beacon encryption key must be 32 raw bytes")
                // The normative cap (see MAX_WIRE_COUNTER), checked on
                // the wire Long itself: past it the frame is malformed
                // in every implementation, not merely unrepresentable
                // in this one's Int.
                if (counter < 1 || counter > MAX_WIRE_COUNTER) throw IllegalArgumentException("beacon counter out of range: $counter")
                if (timestampUs <= 0) throw IllegalArgumentException("beacon timestamp out of range: $timestampUs")
                if (name.codePointLength() > MAX_BEACON_NAME_LEN) throw IllegalArgumentException("beacon name must be at most $MAX_BEACON_NAME_LEN characters")
                if (signature.size != 64) throw IllegalArgumentException("beacon signature must be 64 raw bytes")
                return Beacon(
                    nodeId = Crypto.nodeIdFromPublicKey(signingPubkey),
                    signingPubkey = signingPubkey,
                    encryptionPubkey = encryptionPubkey,
                    counter = counter.toIntExact("beacon counter"),
                    timestampUs = timestampUs,
                    name = name,
                    signature = signature,
                )
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid beacon: ${e.message}", e)
            }
        }
    }
}

/** True if `raw` looks like a beacon frame (never raises). */
fun isBeacon(raw: ByteArray): Boolean {
    // Over the control-frame cap: false from the size alone, no
    // CBOR decode (SPEC 6.3; see isAck).
    if (raw.isEmpty() || raw.size > MAX_BEACON_BYTES || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(BEACON_MARKER)
    } catch (e: Exception) {
        false
    }
}

// -- neighbor table -----------------------------------------------------------

/** What a node knows about one neighbor discovered by beacon. */
data class NeighborInfo(
    val nodeId: String,
    /** X25519 key, learned from the beacon. */
    val encryptionPubkey: ByteArray,
    val name: String,
    /** Counter of the newest accepted beacon. */
    val counter: Int,
    /** Wall-clock timestamp of that beacon. */
    val timestampUs: Long,
    /** Monotonic time (millis) of the newest accepted beacon. */
    val lastSeen: Long,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is NeighborInfo) return false
        return nodeId == other.nodeId && encryptionPubkey.contentEquals(other.encryptionPubkey) &&
            name == other.name && counter == other.counter &&
            timestampUs == other.timestampUs && lastSeen == other.lastSeen
    }

    override fun hashCode(): Int {
        var result = nodeId.hashCode()
        result = 31 * result + encryptionPubkey.contentHashCode()
        result = 31 * result + name.hashCode()
        result = 31 * result + counter
        result = 31 * result + timestampUs.hashCode()
        result = 31 * result + lastSeen.hashCode()
        return result
    }
}

/**
 * The neighbor table: nodes in direct radio range, with expiry.
 *
 * A neighbor is added when its first valid beacon arrives and stays
 * listed while its beacons keep arriving. After
 * `beaconIntervalS * missedIntervals` of silence it is removed by
 * [prune] — or after [expiryOverrideMs] of silence when that explicit
 * override is given (the node's `neighborExpiryMs` option; it wins
 * over the interval product, so a deployment can state the horizon
 * directly instead of factoring it into an interval and a miss
 * count). The clock is the monotonic clock in millis (injectable, so
 * tests can control time without sleeping); the wall clock (also
 * injectable) is used only for the future/stale timestamp guards.
 */
class NeighborTable(
    val beaconIntervalS: Double = DEFAULT_BEACON_INTERVAL_S,
    val missedIntervals: Int = DEFAULT_MISSED_INTERVALS,
    val maxNeighbors: Int = DEFAULT_MAX_NEIGHBORS,
    val minBeaconGapS: Double = DEFAULT_MIN_BEACON_GAP_S,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
    private val wallClockMs: () -> Long = { System.currentTimeMillis() },
    private val expiryOverrideMs: Long? = null,
) {
    init {
        require(expiryOverrideMs == null || expiryOverrideMs > 0) {
            "expiryOverrideMs must be > 0, got $expiryOverrideMs"
        }
    }

    /**
     * Silence after which a neighbor is considered gone (millis):
     * the explicit [expiryOverrideMs] when given, else
     * `beaconIntervalS * missedIntervals`.
     */
    val expiryMs: Long
        get() = expiryOverrideMs
            ?: (beaconIntervalS * missedIntervals * 1000).toLong()

    /**
     * The table's monotonic clock in millis (injectable in tests).
     * [MeshNode] timestamps packet-heard neighbors on this same
     * clock, so one prune judges beacon silence and packet silence
     * in the same time base.
     */
    fun now(): Long = clock()

    private val neighbors = LinkedHashMap<String, NeighborInfo>()
    // Arrival time of the last ACCEPTED beacon per sender (for the
    // rate limiter). Only an accepted beacon writes here: a forged,
    // replayed, future-dated, stale or table-full frame must not renew the
    // claimed sender's rate-limit window, or a flood of forgeries
    // naming a victim would suppress its genuine beacons (the
    // node_id in a frame is unauthenticated until the signature
    // verifies).
    private val lastAcceptedAt = LinkedHashMap<String, Long>()
    // Link-quality measurement (v0.7, ETX-like): per neighbor, the
    // reception of the last LINK_QUALITY_WINDOW beacons it was
    // expected to send (true = received, false = missed, oldest
    // first). Kept apart from NeighborInfo, which is the public
    // record of what a node knows about a neighbor.
    private val receptionWindows = HashMap<String, ArrayDeque<Boolean>>()

    @Synchronized
    fun update(beacon: Beacon, now: Long? = null): String {
        // Defense in depth, like the counter below: the wire decoder
        // refuses a name past MAX_BEACON_NAME_LEN code points first,
        // but a directly assembled Beacon must not plant one either
        // -- the table would hold (and hand every neighbor listing)
        // a name no wire frame could carry, of whatever length the
        // caller built. Refused before the rate limiter and the
        // signature check, changing nothing: not the neighbor, not
        // the rate-limiter clock, not the link-quality window. The
        // count is code points, as in the decoder; a UTF-16 length
        // past twice the cap is past it in code points too (at most
        // two units each), so a giant name is refused from its
        // length alone, without scanning it. Exactly the cap is
        // accepted, emoji included.
        if (beacon.name.length > 2 * MAX_BEACON_NAME_LEN ||
            beacon.name.codePointLength() > MAX_BEACON_NAME_LEN
        ) {
            return "name-too-long"
        }
        // Defense in depth (see MAX_WIRE_COUNTER): the wire decoder
        // refuses an out-of-range counter first, but a directly built
        // Beacon must not plant one either -- a negative counter in
        // the table would also break the link-quality gap arithmetic
        // below. Refused before anything is read or written.
        if (beacon.counter !in 1..MAX_WIRE_COUNTER) return "counter-out-of-range"
        val current = now ?: clock()
        // Rate limit first (before the expensive signature check),
        // measured from the last ACCEPTED beacon of the claimed
        // sender. Nothing is written here: writing the arrival time
        // of an unverified frame let a forged-beacon flood naming a
        // victim keep renewing the victim's window, so genuine
        // beacons were rate-limited for as long as the flood lasted.
        val lastAccepted = lastAcceptedAt[beacon.nodeId]
        if (lastAccepted != null && current - lastAccepted < (minBeaconGapS * 1000).toLong()) {
            return "rate-limited"
        }
        if (!beacon.verify()) return "bad-signature"
        // Clock-skew guards, checked only after the signature
        // verifies: a beacon from the far future is not credible,
        // and neither is a stale one — presence is a claim about
        // NOW, so a replayed beacon older than MAX_PAST_SKEW_S
        // must not resurrect its sender as a neighbor (nor advance
        // the rate-limiter clock: only an accepted beacon does).
        // Exactly at either bound is still accepted.
        val wallNowMs = wallClockMs()
        if (beacon.timestampUs > (wallNowMs + (MAX_FUTURE_SKEW_S * 1000).toLong()) * 1000L) {
            return "future-timestamp"
        }
        if (beacon.timestampUs < (wallNowMs - (MAX_PAST_SKEW_S * 1000).toLong()) * 1000L) {
            return "stale-timestamp"
        }
        val existing = neighbors[beacon.nodeId]
        // The signed timestamp never moves backwards for a known
        // neighbor, whatever the counter says. Checking it only on
        // the restart path below left a ping-pong: captured frames
        // from two incarnations — the old counter 100, the
        // post-restart counter 1 signed a minute later — alternated
        // back in, the old one on its higher counter (its older
        // timestamp ignored), the new one as another "restart", and
        // a ghost neighbor lived far past its expiry inside the
        // 300 s skew window. An older signed timestamp than the last
        // accepted beacon's is therefore a replay outright; an equal
        // one is allowed (a coarse wall clock can repeat a stamp on
        // a rising counter). The rejection refreshes nothing — not
        // lastSeen, not the rate-limiter clock. Honest limits: a node
        // whose genuine clock steps backwards waits for its old entry
        // to expire, and a withheld frame delivered once, inside the
        // skew window, to a table that never saw the node is still
        // possible — what ends is keeping the ghost alive.
        if (existing != null && beacon.timestampUs < existing.timestampUs) {
            return "replay"
        }
        // A restarted node resets its counter to 1 (the counter is
        // in memory; the identity persists). Its first beacons
        // would read as replays until the old entry expires — up
        // to 90 s in which the neighbor list shows a stale entry,
        // then drops it, then rediscovers it. The signed timestamp
        // tells a restart from a replay: a beacon with a lower
        // counter but a NEWER timestamp than the last accepted one
        // was signed after it, so it is the same node announcing a
        // new incarnation, not an old frame being replayed (a
        // replay carries its original, older timestamp and is
        // still rejected; the future-timestamp guard above bounds
        // how far ahead a signed timestamp can be). An equal
        // counter is never a restart — the restarted sequence
        // passes below the old counter first.
        val restarted = existing != null &&
            beacon.counter < existing.counter &&
            beacon.timestampUs > existing.timestampUs
        if (existing != null && beacon.counter <= existing.counter && !restarted) {
            return "replay"
        }
        if (existing == null && neighbors.size >= maxNeighbors) {
            pruneLocked(current)
            if (neighbors.size >= maxNeighbors) return "table-full"
        }
        // Link-quality measurement: the counter gap since the last
        // accepted beacon is the beacons this link lost. The window
        // keeps the last LINK_QUALITY_WINDOW expected beacons (missed
        // ones first, then this one received); a huge gap (the
        // neighbor was silent for a long time) only fills the window
        // once — older misses fell off it anyway.
        val reception = receptionWindows.getOrPut(beacon.nodeId) {
            ArrayDeque<Boolean>()
        }
        if (restarted) {
            // The old incarnation's misses say nothing about this
            // link now, so the window starts fresh — and the counter
            // gap across a restart is not a count of lost beacons
            // (it is negative, which repeat() would refuse).
            reception.clear()
        } else if (existing != null) {
            // Long arithmetic, clamped to the window before it is an
            // Int again: a counter at MAX_WIRE_COUNTER after one at 1
            // is a two-billion-beacon gap, and the window only ever
            // keeps its last LINK_QUALITY_WINDOW expected beacons.
            val missed = beacon.counter.toLong() - existing.counter.toLong() - 1L
            repeat(minOf(missed, LINK_QUALITY_WINDOW.toLong()).toInt()) {
                reception.addLast(false)
            }
        }
        reception.addLast(true)
        while (reception.size > LINK_QUALITY_WINDOW) reception.removeFirst()
        // Accepted: this beacon — and only an accepted one — advances
        // the rate-limiter clock. Refreshing moves the entry to the
        // newest place, so the cap forgets the longest-silent sender
        // first.
        lastAcceptedAt.remove(beacon.nodeId)
        lastAcceptedAt[beacon.nodeId] = current
        while (lastAcceptedAt.size > MAX_TRACKED_SENDERS) {
            lastAcceptedAt.remove(lastAcceptedAt.keys.first())
        }
        neighbors[beacon.nodeId] = NeighborInfo(
            nodeId = beacon.nodeId,
            encryptionPubkey = beacon.encryptionPubkey,
            name = beacon.name,
            counter = beacon.counter,
            timestampUs = beacon.timestampUs,
            lastSeen = current,
        )
        return "accepted"
    }

    /** Remove neighbors silent for longer than [expiryMs]. Returns the removed node_ids. */
    @Synchronized
    fun prune(now: Long? = null): List<String> = pruneLocked(now ?: clock())

    /** Remove one neighbor immediately (e.g. its key was revoked — see `Rotation.kt`). Returns true when it was listed. */
    @Synchronized
    fun remove(nodeId: String): Boolean {
        receptionWindows.remove(nodeId)
        return neighbors.remove(nodeId) != null
    }

    private fun pruneLocked(now: Long): List<String> {
        val expired = neighbors.filter { now - it.value.lastSeen > expiryMs }.keys.toList()
        for (nodeId in expired) {
            neighbors.remove(nodeId)
            receptionWindows.remove(nodeId)
        }
        return expired
    }

    /** The neighbor's info, or null when unknown. */
    @Synchronized
    fun get(nodeId: String): NeighborInfo? = neighbors[nodeId]

    /** The neighbor's X25519 public key, or null when unknown. */
    fun encryptionKey(nodeId: String): ByteArray? = get(nodeId)?.encryptionPubkey

    /**
     * The fraction of [nodeId]'s beacons received over the last
     * [LINK_QUALITY_WINDOW] expected beacons (1.0 = every beacon
     * arrived, 0.0625 = 1 of the last 16 did), or null when the
     * neighbor is unknown.
     *
     * This is the ETX-like link-quality measurement (v0.7): the
     * beacon counter is strictly increasing, so a gap between two
     * accepted beacons means beacons were lost on that link — no
     * extra traffic is needed to measure it. A fresh neighbor
     * measures 1.0 (one beacon received, none missed yet): a new
     * link is assumed good until proven otherwise, exactly as Babel
     * assumes. The window starts at the first beacon received, so
     * beacons lost before the neighbor was discovered are invisible
     * and the ratio can overstate a bad link at first; the estimate
     * converges as the window fills, and routes are re-costed on
     * every refresh (see `Routing.kt`), so a route learned too
     * cheaply is corrected within a few advertisement rounds.
     */
    @Synchronized
    fun linkQuality(nodeId: String): Double? {
        val window = receptionWindows[nodeId] ?: return null
        if (window.isEmpty()) return null
        return window.count { it }.toDouble() / window.size
    }

    /** All known neighbors (copy). */
    @Synchronized
    fun all(): List<NeighborInfo> = neighbors.values.toList()

    @Synchronized
    operator fun contains(nodeId: String): Boolean = nodeId in neighbors

    @Synchronized
    fun size(): Int = neighbors.size
}
