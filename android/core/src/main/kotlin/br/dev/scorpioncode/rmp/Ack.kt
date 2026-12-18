package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// RMP fragment ACK and retransmission (see docs/SPEC.md, section 6.6).
//
// The ACK is a link-layer frame, not a packet: a signed packet is
// ~175 bytes before any payload, so a signed ACK carrying a bitmap
// would not fit a 200-byte LoRa frame. The ACK is therefore a small
// CBOR map of its own, signed with Ed25519: the destination's public
// key (32 bytes) rides in the frame, so the sender can check that the
// key hashes to the packet's destination node_id and verify the
// signature — no prior key exchange needed, and it works multi-hop.
// A signed ACK is ~153 bytes even for 128 fragments, so it still
// fits a LoRa frame. The signature covers packet_id, total and
// bitmap, but NOT the TTL (forwarders decrease it). A forged ACK can
// no longer make the sender stop retransmitting early: the sender
// only trusts ACKs that verify against the destination (v0.7; before
// that, ACKs were unsigned — see ROADMAP.md).
// ---------------------------------------------------------------------------

/** Marker that identifies an ACK frame. */
const val ACK_MARKER = "RMP-ACK"

/** Largest frame an ACK may occupy (the LoRa frame size, SPEC 6.3). */
const val MAX_ACK_BYTES = 200

/** Hard cap on fragments an ACK can describe (same as fragmentation). */
const val MAX_ACK_FRAGMENTS = 128

/** How many times the sender transmits (first try + resends) before giving up. */
const val DEFAULT_MAX_ATTEMPTS = 3

/** Seconds to wait for ACKs between attempts. */
const val DEFAULT_ACK_WAIT_S = 0.2

/** Maximum hops an ACK travels (same bound as packet TTL). */
const val MAX_ACK_TTL = 5

/** How many packets a node tracks at once (sender side). */
const val MAX_TRACKED_PACKETS = 64

/** How many distinct ACKs a node remembers for flood deduplication. */
const val MAX_SEEN_ACKS = 1000

// -- bitmap -------------------------------------------------------------------

/**
 * Indices of received fragments -> compact bitmap bytes. Bit `i`
 * (least-significant-bit first within each byte) is set when fragment
 * `i` has arrived. `total` decides the length: `ceil(total / 8)` bytes.
 */
fun bitmapFromIndices(indices: Set<Int>, total: Int): ByteArray {
    if (total < 1 || total > MAX_ACK_FRAGMENTS) {
        throw IllegalArgumentException("total out of range: $total")
    }
    val bitmap = ByteArray((total + 7) / 8)
    for (index in indices) {
        if (index < 0 || index >= total) {
            throw IllegalArgumentException("fragment index out of range: $index of $total")
        }
        bitmap[index / 8] = (bitmap[index / 8].toInt() or (1 shl (index % 8))).toByte()
    }
    return bitmap
}

/**
 * Bitmap bytes -> set of received fragment indices. Bits past `total`
 * must be zero — a bitmap claiming fragments that do not exist is
 * malformed and rejected.
 */
fun indicesFromBitmap(bitmap: ByteArray, total: Int): Set<Int> {
    if (total < 1 || total > MAX_ACK_FRAGMENTS) {
        throw IllegalArgumentException("total out of range: $total")
    }
    if (bitmap.size != (total + 7) / 8) {
        throw IllegalArgumentException(
            "bitmap has ${bitmap.size} bytes, expected ${(total + 7) / 8} for $total fragments",
        )
    }
    val received = HashSet<Int>()
    for (index in 0 until total) {
        if (bitmap[index / 8].toInt() and (1 shl (index % 8)) != 0) {
            received.add(index)
        }
    }
    val excessBits = bitmap.size * 8 - total
    if (excessBits > 0 && (bitmap.last().toInt() and 0xFF) ushr (8 - excessBits) != 0) {
        throw IllegalArgumentException("bitmap has bits set past the fragment count")
    }
    return received
}

// -- ACK frame ------------------------------------------------------------------

/** One ACK frame: what the receiver of a fragmented packet holds. */
data class Ack(
    /** Hex (32 chars) of the original packet. */
    val packetId: String,
    /** Total number of fragments of the original packet. */
    val total: Int,
    /** Indices of fragments held by the receiver. */
    val received: Set<Int>,
    /** Remaining hops (decreased on each forward). */
    val ttl: Int = MAX_ACK_TTL,
    /** Ed25519 public key (32 bytes) of the ACK's author — the packet's destination. */
    val signerPubkey: ByteArray = ByteArray(0),
    /** Ed25519 signature (64 bytes) over [signingBytes]. */
    val signature: ByteArray = ByteArray(0),
) {
    /** This ACK's received set as bitmap bytes. */
    fun bitmap(): ByteArray = bitmapFromIndices(received, total)

    /** True when the receiver holds every fragment. */
    fun isComplete(): Boolean = received.size == total

    /** Indices the receiver is still missing, in order. */
    fun missing(): List<Int> = (0 until total).filter { it !in received }

    /** Copy with TTL decreased by 1, ready to forward. The signature
     * is preserved: it does not cover the TTL. */
    fun forwarded(): Ack = copy(ttl = ttl - 1)

    /** The bytes the signature covers: marker, packet_id, total and
     * bitmap, as canonical CBOR. The TTL is NOT covered — forwarders
     * decrease it in transit. */
    fun signingBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(packetId.hexToBytes()),
            CborValue.IntVal(3) to CborValue.IntVal(total.toLong()),
            CborValue.IntVal(4) to CborValue.Bytes(bitmap()),
        )
        return Cbor.encode(map, canonical = true)
    }

    /** Return a copy signed by `privateKey` (an Ed25519 private key),
     * with `signerPubkey` the signer's raw 32-byte public key. */
    fun sign(privateKey: java.security.PrivateKey, signerPubkey: ByteArray): Ack {
        require(signerPubkey.size == 32) { "signer public key must be 32 raw bytes" }
        return copy(
            signerPubkey = signerPubkey,
            signature = Crypto.sign(privateKey, signingBytes()),
        )
    }

    /** True when this ACK genuinely comes from `destinationNodeId`:
     * the signer's public key must hash to the destination's node_id
     * (so an attacker signing with their own key fails), and the
     * Ed25519 signature must be valid for these fields. Never
     * throws — a bad ACK is simply not trusted. */
    fun verify(destinationNodeId: String): Boolean {
        if (signerPubkey.size != 32 || signature.size != 64) return false
        if (Crypto.nodeIdFromPublicKey(signerPubkey) != destinationNodeId) return false
        return Crypto.verifySignatureQuiet(signerPubkey, signature, signingBytes())
    }

    /** True when the signature is valid for the signer key in the
     * frame — whoever that signer is. A relay does not know the
     * packet's destination, so it cannot run [verify] against it;
     * this is the check it CAN run before remembering or forwarding
     * an ACK. It stops the copy-the-destination's-public-key forgery
     * (garbage signature, genuine-looking signer) at the relay; an
     * ACK signed with the attacker's own key passes here but is
     * deduplicated under that key, so it cannot block the genuine
     * ACK (see MeshNode.handleAck), and the origin still drops it.
     * Never throws. */
    fun verifySigner(): Boolean {
        if (signerPubkey.size != 32 || signature.size != 64) return false
        return verify(Crypto.nodeIdFromPublicKey(signerPubkey))
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Ack) return false
        return packetId == other.packetId && total == other.total &&
            received == other.received && ttl == other.ttl &&
            signerPubkey.contentEquals(other.signerPubkey) &&
            signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var result = packetId.hashCode()
        result = 31 * result + total
        result = 31 * result + received.hashCode()
        result = 31 * result + ttl
        result = 31 * result + signerPubkey.contentHashCode()
        result = 31 * result + signature.contentHashCode()
        return result
    }
}

/** Encode an ACK frame as CBOR bytes (fits in a LoRa frame).
 * Throws [IllegalArgumentException] for an unsigned ACK: since v0.7,
 * ACKs are always signed ([Ack.sign]) — an unsigned ACK never goes
 * on the wire. */
fun encodeAck(ack: Ack): ByteArray {
    require(ack.signerPubkey.size == 32 && ack.signature.size == 64) {
        "ACK must be signed before encoding (see Ack.sign)"
    }
    val map = cborMapOf(
        CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
        CborValue.IntVal(2) to CborValue.Bytes(ack.packetId.hexToBytes()),
        CborValue.IntVal(3) to CborValue.IntVal(ack.total.toLong()),
        CborValue.IntVal(4) to CborValue.Bytes(ack.bitmap()),
        CborValue.IntVal(5) to CborValue.IntVal(ack.ttl.toLong()),
        CborValue.IntVal(6) to CborValue.Bytes(ack.signerPubkey),
        CborValue.IntVal(7) to CborValue.Bytes(ack.signature),
    )
    return Cbor.encode(map, canonical = true)
}

/** Decode and validate one ACK frame (raises [IllegalArgumentException] if invalid).
 * This checks structure only — whether the signature is *genuine* is
 * decided by [Ack.verify], which needs the expected destination node_id. */
fun decodeAck(raw: ByteArray): Ack {
    // Size first (SPEC 6.3): an oversized frame is rejected before
    // any CBOR decoding, so junk costs no decode work here.
    if (raw.size > MAX_ACK_BYTES) {
        throw IllegalArgumentException(
            "ACK frame too large: ${raw.size} bytes, at most $MAX_ACK_BYTES",
        )
    }
    val data = try {
        Cbor.decode(raw)
    } catch (e: Exception) {
        throw IllegalArgumentException("ACK is not valid CBOR: ${e.message}", e)
    }
    if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(ACK_MARKER)) {
        throw IllegalArgumentException("not an ACK")
    }
    data.requireExactIntKeys("ACK", 1..7)
    try {
        val packetIdRaw = (data.getInt(2) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("ACK packet_id must be bytes")
        val total = ((data.getInt(3) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing total")).toIntExact("ACK total")
        val bitmap = (data.getInt(4) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("ACK bitmap must be bytes")
        val ttl = ((data.getInt(5) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing ttl")).toIntExact("ACK TTL")
        val signerPubkey = (data.getInt(6) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("ACK signer key must be bytes")
        val signature = (data.getInt(7) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("ACK signature must be bytes")
        if (packetIdRaw.size != 16) throw IllegalArgumentException("ACK packet_id must be 16 raw bytes")
        if (ttl < 0 || ttl > MAX_ACK_TTL) throw IllegalArgumentException("ACK TTL out of range: $ttl")
        if (signerPubkey.size != 32) throw IllegalArgumentException("ACK signer key must be 32 raw bytes")
        if (signature.size != 64) throw IllegalArgumentException("ACK signature must be 64 raw bytes")
        val received = try {
            indicesFromBitmap(bitmap, total)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("invalid ACK bitmap: ${e.message}", e)
        }
        return Ack(
            packetId = packetIdRaw.toHex(), total = total, received = received, ttl = ttl,
            signerPubkey = signerPubkey, signature = signature,
        )
    } catch (e: IllegalArgumentException) {
        throw e
    } catch (e: Exception) {
        throw IllegalArgumentException("invalid ACK: ${e.message}", e)
    }
}

/** True if `raw` looks like an ACK frame (never raises). */
fun isAck(raw: ByteArray): Boolean {
    // Over the control-frame cap it cannot be an ACK: answer from
    // the size alone, without a CBOR decode (SPEC 6.3), so a large
    // junk frame is decoded once — as a packet — not once per
    // control-frame type in the receive dispatch.
    if (raw.isEmpty() || raw.size > MAX_ACK_BYTES || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(ACK_MARKER)
    } catch (e: Exception) {
        false
    }
}

// -- sender side --------------------------------------------------------------

/**
 * The outcome of a reliable send ([MeshNode.sendTextReliable]).
 * `delivered` is true only when the receiver confirmed every
 * fragment. When false, `missing` lists the fragments still
 * unconfirmed after the last attempt, and `stored` says whether the
 * packet was kept in store-and-forward for a later retry.
 */
data class DeliveryResult(
    val packetId: String,
    val delivered: Boolean,
    /** Rounds actually transmitted (1 = first try only). */
    val attempts: Int,
    /** Fragments transmitted across all attempts. */
    val fragmentsSent: Int,
    val missing: List<Int> = emptyList(),
    val stored: Boolean = false,
    val note: String = "",
)

/**
 * Tracks ACKs for packets this node sent reliably. One entry per
 * packet: how many fragments it has, which ones the receiver
 * confirmed, the packet's destination (so ACKs can be authenticated
 * — see [record]), and whether it is complete. Bounded: when full,
 * the oldest entry is dropped.
 */
class AckTracker(private val maxTracked: Int = MAX_TRACKED_PACKETS) {
    private data class State(
        val total: Int,
        val received: MutableSet<Int> = HashSet(),
        val destination: String? = null,
        var complete: Boolean = false,
    )

    private val states = LinkedHashMap<String, State>()

    @Synchronized
    fun expect(packetId: String, total: Int, destination: String? = null) {
        if (packetId !in states && states.size >= maxTracked) {
            val oldest = states.keys.first()
            states.remove(oldest)
        }
        states[packetId] = State(total, destination = destination)
    }

    /** The destination recorded for a tracked packet (null when the
     * packet is not tracked, or no destination was given). */
    @Synchronized
    fun destination(packetId: String): String? = states[packetId]?.destination

    /**
     * Record an ACK. Returns true when it belongs to a packet this
     * node is tracking AND it is genuine: signed by the packet's
     * destination, or by a key that destination verifiably rotated
     * to. [chainIds] names who may answer for a destination (the
     * node's `KeyRegistry.chainIds`: the destination plus its
     * recorded, signature-verified successors); the default trusts
     * the destination alone, so a tracker with no registry behind it
     * behaves exactly as before. The widening is what confirms a
     * packet built for a retired address — built before the sender
     * learned the rotation, completed and signed for by the key the
     * destination holds now (SPEC sections 4.6, 6.6). It grants a
     * stranger nothing: every chain link is signed by the previous
     * key, so only a holder of a chain key can sign, and the
     * signature must still verify under the signer the frame names
     * (see [Ack.verify]). A forged ACK — signed by anyone else,
     * carrying a chain key with a garbage signature, tampered with
     * after signing, or unsigned — is rejected and changes nothing,
     * so it can never fake delivery. An ACK for a packet nobody
     * tracks, or with a wrong total, is ignored as before. A tracker
     * entry without a destination accepts nothing (fail-closed).
     * Revocation is not consulted, as it never was here: an exact ACK
     * from a revoked destination still records, and so does a chain
     * one.
     *
     * Completion needs a single complete ACK: partial bitmaps only
     * say which (unauthenticated) fragment bytes the destination
     * holds, and their union can cover every index while the
     * reassembled packet never verified. An empty bitmap is the
     * destination's reset (poisoned reassembly discarded): every
     * confirmation is cleared and the sender retransmits all.
     */
    @Synchronized
    fun record(ack: Ack, chainIds: (String) -> Set<String> = { setOf(it) }): Boolean {
        val state = states[ack.packetId] ?: return false
        if (ack.total != state.total) return false
        val destination = state.destination ?: return false
        if (ack.signerPubkey.size != 32) return false
        val signerId = Crypto.nodeIdFromPublicKey(ack.signerPubkey)
        if (signerId !in chainIds(destination)) return false
        if (!ack.verify(signerId)) return false
        when {
            ack.received.isEmpty() -> {
                state.received.clear()
                state.complete = false
            }
            ack.isComplete() -> {
                state.received.addAll(0 until state.total)
                state.complete = true
            }
            else -> state.received.addAll(ack.received)
        }
        return true
    }

    /** True only when a single complete ACK arrived -- the
     * destination sends one only after the reassembled packet's
     * signature verifies and the router delivered it. A union of
     * partials is NOT completion. */
    @Synchronized
    fun isComplete(packetId: String): Boolean =
        states[packetId]?.complete ?: false

    /** Forget every fragment confirmation for a tracked packet,
     * as the destination's empty-bitmap reset would. The sender
     * does this locally when partial ACKs have confirmed every
     * index between them but no complete ACK arrived: those
     * confirmations are stale (the destination may have discarded
     * a poisoned reassembly and its reset been lost on the air),
     * so the next round retransmits everything and only fresh
     * ACKs count from there. The complete flag is deliberately
     * left alone: the caller has already checked that no complete
     * ACK arrived, and one racing in now must never be erased.
     * An untracked packet stays untracked. */
    @Synchronized
    fun clearConfirmations(packetId: String) {
        states[packetId]?.received?.clear()
    }

    /** Indices not yet confirmed for the packet (all of them when no ACK has arrived at all). */
    @Synchronized
    fun missing(packetId: String): List<Int> {
        val state = states[packetId] ?: return emptyList()
        return (0 until state.total).filter { it !in state.received }
    }

    /** Indices confirmed so far for the packet (copy). */
    @Synchronized
    fun received(packetId: String): Set<Int> {
        val state = states[packetId] ?: return emptySet()
        return state.received.toSet()
    }

    /** Stop tracking a packet (its send is over). */
    @Synchronized
    fun forget(packetId: String) {
        states.remove(packetId)
    }

    @Synchronized
    operator fun contains(packetId: String): Boolean = packetId in states
}
