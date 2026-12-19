package br.dev.scorpioncode.rmp

import java.util.zip.CRC32

// ---------------------------------------------------------------------------
// RMP fragmentation with reassembly (see docs/SPEC.md, section 6.5).
//
// A fragment is a CBOR map of its own (keys 1-8): marker "RMP-FRAG",
// packet_id (16 raw bytes), index, total, chunk (<=118 bytes), CRC32
// of the chunk (zlib CRC32), destination node_id (32 raw bytes,
// unicast only, omitted for broadcasts), TTL of the packet version
// the fragment belongs to (key 8, v0.8 fragment versioning —
// omitted for legacy fragments). The signature is checked on
// the whole reassembled packet, never on fragments.
// ---------------------------------------------------------------------------

/** Marker that identifies a fragment (a packet has the int `2` here). */
const val FRAGMENT_MARKER = "RMP-FRAG"

/** Largest frame a fragment may occupy (the LoRa frame size, SPEC 6.3). */
const val MAX_FRAGMENT_BYTES = 200

/** Bytes of original packet carried per fragment. */
const val FRAGMENT_PAYLOAD_BYTES = 118

/** Hard cap on fragments per packet (128 x 118 = 15,104 bytes). */
const val MAX_FRAGMENTS_PER_PACKET = 128

/** Largest encoded packet fragmentation can carry at all: every
 * fragment holds at most [FRAGMENT_PAYLOAD_BYTES] bytes of it and a
 * packet may split into at most [MAX_FRAGMENTS_PER_PACKET] of them
 * (128 x 118 = 15,104). [fragmentBytes] refuses more from the size
 * alone, before copying a chunk, and a reliable LoRa send is capped
 * here too, so a sender learns a message can never ride LoRa before
 * anything is signed, stored or marked seen -- never truncated,
 * never accepted and silently dropped. A smaller custom frame may
 * carry less still (the chunk shrinks and the fragment count can
 * refuse inside this cap, exactly as before). */
const val MAX_FRAGMENTED_PACKET_BYTES = MAX_FRAGMENTS_PER_PACKET * FRAGMENT_PAYLOAD_BYTES

/** Hard cap on the total size of one reassembled packet (bytes). */
const val MAX_REASSEMBLED_BYTES = 1_000_000

/** Default limits of the reassembler (see [FragmentReassembler]). */
const val DEFAULT_MAX_CONCURRENT = 16
const val DEFAULT_MAX_TOTAL_BYTES = 1_000_000
const val DEFAULT_TIMEOUT_MS = 60_000L

/** One fragment of a split encoded packet. */
data class Fragment(
    /** Hex (32 chars) of the original packet. */
    val packetId: String,
    /** 0-based position of this fragment. */
    val index: Int,
    /** Total number of fragments of the original packet. */
    val total: Int,
    /** This fragment's chunk of the original encoded packet. */
    val data: ByteArray,
    /** Hex node_id of the destination (v0.4); null for broadcasts. */
    val destination: String? = null,
    /** TTL of the packet version this fragment belongs to (v0.8,
     * fragment versioning); null for legacy fragments. */
    val ttl: Int? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Fragment) return false
        return packetId == other.packetId && index == other.index &&
            total == other.total && data.contentEquals(other.data) &&
            destination == other.destination && ttl == other.ttl
    }

    override fun hashCode(): Int {
        var result = packetId.hashCode()
        result = 31 * result + index
        result = 31 * result + total
        result = 31 * result + data.contentHashCode()
        result = 31 * result + (destination?.hashCode() ?: 0)
        result = 31 * result + (ttl ?: -1)
        return result
    }
}

private fun packetIdToBytes(packetId: String): ByteArray {
    val raw = packetId.hexToBytes()
    if (raw.size != 16) throw IllegalArgumentException("packet_id must be 16 bytes, got ${raw.size}")
    return raw
}

/** CRC32 of `data`, as an unsigned 32-bit value (same as Python `zlib.crc32`). */
fun crc32(data: ByteArray): Long {
    val crc = CRC32()
    crc.update(data)
    return crc.value
}

/** Encode one fragment as CBOR bytes (fits in a LoRa frame). */
fun encodeFragment(fragment: Fragment): ByteArray {
    val entries = ArrayList<Pair<CborValue, CborValue>>()
    entries.add(CborValue.IntVal(1) to CborValue.Text(FRAGMENT_MARKER))
    entries.add(CborValue.IntVal(2) to CborValue.Bytes(packetIdToBytes(fragment.packetId)))
    entries.add(CborValue.IntVal(3) to CborValue.IntVal(fragment.index.toLong()))
    entries.add(CborValue.IntVal(4) to CborValue.IntVal(fragment.total.toLong()))
    entries.add(CborValue.IntVal(5) to CborValue.Bytes(fragment.data))
    entries.add(CborValue.IntVal(6) to CborValue.IntVal(crc32(fragment.data)))
    val destination = fragment.destination
    if (destination != null && destination != BROADCAST_DESTINATION) {
        entries.add(CborValue.IntVal(7) to CborValue.Bytes(destination.hexToBytes()))
    }
    // Fragment versioning (v0.8): the TTL of the packet version
    // this fragment belongs to, so the reassembler only mixes
    // fragments of the same version. Omitted for legacy fragments.
    val ttl = fragment.ttl
    if (ttl != null) {
        entries.add(CborValue.IntVal(8) to CborValue.IntVal(ttl.toLong()))
    }
    return Cbor.encode(CborValue.Map(entries), canonical = true)
}

/**
 * Decode and validate one fragment (raises [IllegalArgumentException]
 * if invalid): CBOR map with the "RMP-FRAG" marker, a 16-byte
 * packet_id, `0 <= index < total`, `1 <= total` within the cap, a
 * chunk no larger than the payload size, and a matching CRC32.
 * Key 8 (TTL, v0.8) is optional: when present it must be within
 * `0..DEFAULT_TTL`; a fragment without it is a legacy fragment
 * (`ttl` is null).
 */
fun decodeFragment(raw: ByteArray): Fragment {
    // Size first (SPEC 6.3): reject before any CBOR decoding.
    if (raw.size > MAX_FRAGMENT_BYTES) {
        throw IllegalArgumentException(
            "fragment frame too large: ${raw.size} bytes, at most $MAX_FRAGMENT_BYTES",
        )
    }
    val data = try {
        Cbor.decode(raw)
    } catch (e: Exception) {
        throw IllegalArgumentException("fragment is not valid CBOR: ${e.message}", e)
    }
    if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(FRAGMENT_MARKER)) {
        throw IllegalArgumentException("not a fragment")
    }
    // Keys 1-6 always, 7 (destination) and 8 (TTL) optional —
    // nothing else (SPEC 6.3).
    data.requireExactIntKeys("fragment", 1..6, optional = 7..8)
    try {
        val packetIdRaw = (data.getInt(2) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("fragment packet_id must be bytes")
        val index = ((data.getInt(3) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing index")).toIntExact("fragment index")
        val total = ((data.getInt(4) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing total")).toIntExact("fragment total")
        val chunk = (data.getInt(5) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("fragment data must be bytes")
        val crc = (data.getInt(6) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing CRC")
        // Optional keys are exact too (SPEC section 2.2): present
        // means the right type. A non-bytes destination (text, an
        // integer, null) once read here as absent — the fragment
        // lost its ACK address and was never ACKed — while the
        // Python reference rejected the same bytes.
        val destinationValue = data.getInt(7)
        val destinationRaw = when {
            destinationValue == null -> null
            destinationValue is CborValue.Bytes -> destinationValue
            else -> throw IllegalArgumentException(
                "fragment destination must be 32 raw bytes",
            )
        }
        val ttlValue = data.getInt(8)
        val ttlRaw = when {
            ttlValue == null -> null
            ttlValue is CborValue.IntVal -> ttlValue.value.toIntExact("fragment TTL")
            else -> throw IllegalArgumentException("fragment TTL must be an integer")
        }
        if (packetIdRaw.size != 16) throw IllegalArgumentException("fragment packet_id must be 16 raw bytes")
        if (destinationRaw != null && destinationRaw.value.size != 32) {
            throw IllegalArgumentException("fragment destination must be 32 raw bytes")
        }
        if (ttlRaw != null && (ttlRaw < 0 || ttlRaw > DEFAULT_TTL)) {
            throw IllegalArgumentException("fragment TTL out of range: $ttlRaw")
        }
        if (total < 1 || total > MAX_FRAGMENTS_PER_PACKET) {
            throw IllegalArgumentException("fragment total out of range: $total")
        }
        if (index < 0 || index >= total) {
            throw IllegalArgumentException("fragment index out of range: $index of $total")
        }
        if (chunk.size > FRAGMENT_PAYLOAD_BYTES) {
            throw IllegalArgumentException("fragment chunk too large: ${chunk.size} bytes")
        }
        if (crc32(chunk) != crc) {
            throw IllegalArgumentException("fragment CRC mismatch: chunk is corrupt")
        }
        return Fragment(
            packetId = packetIdRaw.toHex(),
            index = index,
            total = total,
            data = chunk,
            destination = destinationRaw?.value?.toHex(),
            ttl = ttlRaw,
        )
    } catch (e: IllegalArgumentException) {
        throw e
    } catch (e: Exception) {
        throw IllegalArgumentException("invalid fragment: ${e.message}", e)
    }
}

/** True if `raw` looks like a fragment (never raises). */
fun isFragment(raw: ByteArray): Boolean {
    // Over the control-frame cap: false from the size alone, no
    // CBOR decode (SPEC 6.3; see isAck).
    if (raw.isEmpty() || raw.size > MAX_FRAGMENT_BYTES || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(FRAGMENT_MARKER)
    } catch (e: Exception) {
        false
    }
}

// -- splitting --------------------------------------------------------------

/** True if `data` does not fit in one frame of `maxBytes`. */
fun needsFragmentation(data: ByteArray, maxBytes: Int = MAX_FRAGMENT_BYTES): Boolean =
    data.size > maxBytes

/**
 * Split encoded packet `data` into fragments of at most `maxBytes`.
 * Returns the fragments as encoded CBOR bytes, in order. The chunk
 * size shrinks automatically if a fragment ever comes out too large.
 *
 * `ttl` (v0.8) is the TTL of the packet version being fragmented:
 * it is written into every fragment (key 8), so the reassembler
 * only mixes fragments of the same version. Pass the packet's
 * current TTL — the originator's for a new packet, the decremented
 * TTL for a packet a relay forwards. Omit it only for legacy
 * fragments (or for callers that merely count fragments without
 * transmitting them).
 */
fun fragmentBytes(
    data: ByteArray,
    packetId: String,
    maxBytes: Int = MAX_FRAGMENT_BYTES,
    destination: String? = null,
    ttl: Int? = null,
): List<ByteArray> {
    require(data.isNotEmpty()) { "cannot fragment empty data" }
    // Size first, before any chunk is copied: past the cap no chunk
    // size can help (118 bytes is already the most a fragment
    // carries), and the old order copied the whole packet into
    // chunks -- 20 MB in, 20 MB of chunks held -- only to count them
    // and refuse. Exactly the cap still splits into 128 fragments
    // at the default frame; the refusal set is unchanged, only the
    // moment and the message (size and cap, not a fragment count
    // the caller must convert back).
    if (data.size > MAX_FRAGMENTED_PACKET_BYTES) {
        throw IllegalArgumentException(
            "packet too large to fragment: ${data.size} bytes, at most " +
                "$MAX_FRAGMENTED_PACKET_BYTES bytes " +
                "($MAX_FRAGMENTS_PER_PACKET fragments of $FRAGMENT_PAYLOAD_BYTES bytes)",
        )
    }
    var chunkSize = FRAGMENT_PAYLOAD_BYTES
    while (true) {
        val chunks = ArrayList<ByteArray>()
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + chunkSize, data.size)
            chunks.add(data.copyOfRange(offset, end))
            offset = end
        }
        val total = chunks.size
        if (total > MAX_FRAGMENTS_PER_PACKET) {
            throw IllegalArgumentException(
                "packet needs $total fragments, over the limit of $MAX_FRAGMENTS_PER_PACKET",
            )
        }
        val encoded = chunks.mapIndexed { i, chunk ->
            encodeFragment(Fragment(packetId, i, total, chunk, destination, ttl))
        }
        if (encoded.all { it.size <= maxBytes } || chunkSize <= 16) {
            return encoded
        }
        chunkSize -= 16 // header grew (large index/total); retry smaller
    }
}

// -- reassembly ---------------------------------------------------------------

private class Partial(
    val total: Int,
    val ttl: Int?,
    val receivedAt: Long, // monotonic clock (millis), first fragment
) {
    val chunks = HashMap<Int, ByteArray>()

    fun bytesHeld(): Int = chunks.values.sumOf { it.size }
    fun isComplete(): Boolean = chunks.size == total
}

/**
 * Collects fragments and rebuilds the original encoded packet.
 *
 * Versioning (v0.8): partials are keyed by (packetId, TTL, total,
 * destination), so fragments of different TTL versions of the same
 * packet never mix -- the reassembled packet's TTL is the true
 * hop count -- a forged fragment claiming a different total lands
 * in its own partial instead of blocking the genuine version, and
 * two packets reusing one id for different destinations (an id is
 * only unique per origin, and it travels in cleartext) keep
 * separate partials at a relay instead of swallowing each other's
 * fragments as duplicates and mixing into a packet that fails
 * verification. A
 * packet exists in at most `DEFAULT_TTL + 1` versions on the wire
 * (TTL 5 down to 0), so versioning adds at most 6 partials per
 * packet, all still bounded by the limits below.
 *
 * Limits (all enforced — this is the DoS protection):
 * - `maxConcurrent`: simultaneous incomplete reassemblies. When
 *   full, a fragment of a *new* packet evicts one existing
 *   partial instead of being refused: the victim is the partial
 *   holding the fewest chunks, ties broken toward the oldest
 *   first fragment, then toward the earliest inserted. Fragments
 *   are unauthenticated, so refusing instead would let that many
 *   junk first fragments block every legitimate fragmented
 *   packet until the timeout, repeatably. Eviction is not a
 *   complete defense: a sustained flood still churns slots, and
 *   a newly started partial (one chunk) is itself an eviction
 *   candidate until it gains more chunks. A partial holding
 *   more chunks is protected while any partial holds fewer —
 *   it can only become the victim once every other partial has
 *   caught up with it. An evicted partial is not lost for good
 *   when the sender retransmits reliably or flood copies arrive:
 *   the next copy of one of its fragments re-creates the partial.
 * - `maxTotalBytes`: total bytes held across all incomplete
 *   reassemblies. Fragments that would push the held bytes over the
 *   budget are ignored. For a new packet the budget is checked
 *   against the bytes that would remain after evicting the
 *   victim, and a refusal evicts nothing and creates no partial.
 * - `timeoutMs`: an incomplete reassembly older than this is
 *   discarded (`expire` purges it; `add` purges lazily first).
 *
 * The clock is injectable (`clock` returns monotonic millis) so tests
 * can move time forward without sleeping.
 */
class FragmentReassembler(
    val maxConcurrent: Int = DEFAULT_MAX_CONCURRENT,
    val maxTotalBytes: Int = DEFAULT_MAX_TOTAL_BYTES,
    val timeoutMs: Long = DEFAULT_TIMEOUT_MS,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private data class PartialKey(
        val packetId: String,
        val ttl: Int?,
        val total: Int,
        val destination: String?,
    )

    private val partials = LinkedHashMap<PartialKey, Partial>()

    @Synchronized
    fun add(raw: ByteArray): ByteArray? = addWithChunks(raw)?.first

    /**
     * Like [add], but a completion also returns the chunks it was
     * reassembled from, in index order. The node hashes them into
     * its completed-fragment table, so a late fragment is answered
     * as a duplicate only when its chunk is really a chunk of the
     * packet that completed — a different packet reusing the same
     * packet_id (an id is only unique per origin) carries different
     * chunks and must reassemble, not draw a complete ACK for a
     * delivery that never happened.
     */
    @Synchronized
    fun addWithChunks(raw: ByteArray): Pair<ByteArray, List<ByteArray>>? {
        val fragment = try {
            decodeFragment(raw)
        } catch (e: IllegalArgumentException) {
            return null // not a fragment, or corrupt: ignore
        }
        expireLocked()
        // Versioned reassembly (v0.8): one partial per
        // (packetId, TTL, total, destination) -- versions never
        // mix, a conflicting total cannot block the genuine
        // version, and fragments of a different packet reusing
        // this id for another destination are not duplicates of
        // this packet's fragments.
        val key = PartialKey(
            fragment.packetId, fragment.ttl, fragment.total,
            fragment.destination,
        )
        var partial = partials[key]
        if (partial == null) {
            if (maxConcurrent < 1) return null
            // Slot exhaustion (see the class KDoc): a full table
            // evicts the least-progress partial — fewest chunks
            // held, then oldest first fragment, then earliest
            // inserted (LinkedHashMap order, kept by replacing the
            // victim only on a strictly smaller comparison) —
            // instead of refusing the new packet.
            var victimKey: PartialKey? = null
            var victim: Partial? = null
            if (partials.size >= maxConcurrent) {
                for ((candidateKey, candidate) in partials) {
                    val current = victim
                    if (current == null ||
                        candidate.chunks.size < current.chunks.size ||
                        (candidate.chunks.size == current.chunks.size &&
                            candidate.receivedAt < current.receivedAt)
                    ) {
                        victimKey = candidateKey
                        victim = candidate
                    }
                }
                if (victim == null) return null
            }
            // Byte budget, checked before anything changes: a
            // refusal here evicts nothing and creates no partial
            // (an empty 0-chunk partial would otherwise occupy a
            // slot until the timeout).
            val freedBytes = victim?.bytesHeld() ?: 0
            if (bytesHeldLocked() - freedBytes + fragment.data.size > maxTotalBytes) {
                return null
            }
            if (victimKey != null) partials.remove(victimKey)
            partial = Partial(fragment.total, fragment.ttl, clock())
            partials[key] = partial
        }
        if (fragment.index in partial.chunks) return null // duplicate fragment: harmless, ignore
        if (bytesHeldLocked() + fragment.data.size > maxTotalBytes) return null
        partial.chunks[fragment.index] = fragment.data
        if (!partial.isComplete()) return null
        partials.remove(key)
        val chunks = (0 until partial.total).map { partial.chunks[it]!! }
        val out = ByteArray(chunks.sumOf { it.size })
        var offset = 0
        for (chunk in chunks) {
            chunk.copyInto(out, offset)
            offset += chunk.size
        }
        return out to chunks
    }

    /** Discard incomplete reassemblies older than the timeout. Returns how many were discarded. */
    @Synchronized
    fun expire(now: Long? = null): Int = expireLocked(now)

    private fun expireLocked(now: Long? = null): Int {
        val current = now ?: clock()
        val expired = partials.filter { current - it.value.receivedAt > timeoutMs }.keys.toList()
        for (key in expired) partials.remove(key)
        return expired.size
    }

    /** How many incomplete reassemblies are held right now (one per (packetId, TTL, total, destination)). */
    @Synchronized
    fun pendingCount(): Int = partials.size

    /**
     * What has arrived for one packet: `(total, {indices})`. Used by
     * the ACK sender: the destination reports exactly which fragments
     * it holds. Returns null when nothing has arrived for this packet
     * (or it already completed).
     *
     * With a `ttl`, the snapshot is that version's (v0.8): the
     * caller ACKs the version whose fragment just arrived.
     * `destination` names whose partial it is (null for a
     * broadcast): a destination ACKing its own partial must pass
     * its own id, or a same-id packet addressed elsewhere --
     * relayed through this node -- could lend it a bitmap for
     * fragments it does not hold. Without a `ttl`, the best
     * version's — the most fragments received, ties broken toward
     * the highest TTL.
     */
    @Synchronized
    fun snapshot(
        packetId: String, ttl: Int? = null, total: Int? = null,
        destination: String? = null,
    ): Pair<Int, Set<Int>>? {
        if (ttl != null && total != null) {
            val partial = partials[PartialKey(packetId, ttl, total, destination)]
                ?: return null
            return partial.total to partial.chunks.keys.toSet()
        }
        // Best version: most fragments received, ties broken toward
        // the highest TTL (the version that traveled the fewest
        // hops). A legacy partial (TTL null) ranks below any
        // versioned one.
        val best = partials.entries
            .filter {
                it.key.packetId == packetId && it.key.destination == destination &&
                    (ttl == null || it.key.ttl == ttl)
            }
            .maxWithOrNull(
                compareBy({ it.value.chunks.size }, { it.value.ttl ?: -1 }),
            )
            ?.value ?: return null
        return best.total to best.chunks.keys.toSet()
    }

    private fun bytesHeldLocked(): Int = partials.values.sumOf { it.bytesHeld() }
}
