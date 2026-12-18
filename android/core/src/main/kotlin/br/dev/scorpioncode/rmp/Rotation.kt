package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// Key rotation and revocation (SPEC, section 4.6).
//
// v0.7: a node's identity is its Ed25519 key, and the `node_id` is the
// hash of that key — so a node cannot "change its key" and stay the
// same address. Two things follow from that, and this file is both:
//
// * **Rotation.** A node that wants a fresh key generates a new key
//   pair and announces "old key X is now key Y", signed with the OLD
//   key. Anyone who sees the announcement can verify it — the old key
//   is public, the signature proves the old owner authorized the
//   move — and from then on the new key is the same node under a new
//   address. The announcement also carries the new X25519 encryption
//   key, so peers encrypt to the new key immediately instead of
//   waiting for the next beacon. Three keys plus a signature is what
//   the frame costs: 197 bytes — it fits a 200-byte LoRa frame, with
//   3 bytes to spare (verified by the tests). That margin is thin on
//   purpose: any future field in the frame must shrink something
//   else first.
// * **Revocation.** A key that must stop working — compromised, lost,
//   or retired — is revoked by a signed statement. Two signers count:
//   the key itself (self-revocation: the owner still holds the key
//   and kills it before an attacker can use it) or a trusted official
//   key (an authority revoking a node or an official key). A
//   revocation is permanent: a revoked `node_id` never comes back,
//   and a rotation announced by a revoked key is refused — revocation
//   cannot be escaped by rotating away from it.
//
// Both are **link-layer frames, not packets** — small CBOR maps of
// their own, like the ACK (`Ack.kt`) and the beacon (`Presence.kt`).
// And unlike beacons, they are **flooded**: a rotation or revocation
// is only useful if the whole mesh learns it, so every node forwards
// a new frame once (deduplicated, TTL 5), like an ACK. A node that
// never hears a rotation keeps using the old address — and that still
// works, because the rotated node keeps its old address as an alias
// (see `MeshNode.rotateIdentity`): packets addressed to the old
// `node_id` are still delivered.
//
// First valid announcement wins. For one old key there is exactly
// one legitimate rotation: the owner signs it once. A second,
// different announcement for the same old key is ignored. Revocation
// is checked before routing: a packet whose origin is revoked is
// dropped on arrival — not delivered, not relayed, not stored.
// `KeyRegistry.revokeLocal` blocks a `node_id` on this node only,
// with no signature and no broadcast — the equivalent of blocking a
// contact. All state is bounded (1,024 rotations, 1,024
// revocations); timestamps are a skew guard, not an expiry.
// ---------------------------------------------------------------------------

/** Marker that identifies a rotation frame. */
const val ROTATION_MARKER = "RMP-ROTATE"

/** Largest frame a rotation announcement may occupy (the LoRa frame size, SPEC 6.3). A rotation is 197 bytes. */
const val MAX_ROTATION_BYTES = 200

/** Marker that identifies a revocation frame. */
const val REVOCATION_MARKER = "RMP-REVOKE"

/** Largest frame a revocation may occupy (the LoRa frame size, SPEC 6.3). A revocation with a short reason is 175 bytes. */
const val MAX_REVOCATION_BYTES = 200

/** Longest revocation reason, in characters. A reason is a short label ("compromised", "lost", "retired") — not a paragraph. */
const val MAX_REASON_LEN = 32

/** How far in the future a rotation/revocation timestamp may be (clock-skew guard, same as beacons). */
const val MAX_KEY_FRAME_FUTURE_SKEW_S = 300L

/** Maximum hops a rotation/revocation frame travels (same bound as packet TTL and ACK TTL). */
const val MAX_KEY_FRAME_TTL = 5

/** How many rotations and revocations the registry keeps. Bounded so a flood of frames cannot grow memory without limit (oldest entry forgotten first). */
const val DEFAULT_MAX_ROTATIONS = 1024
const val DEFAULT_MAX_REVOCATIONS = 1024

/** How many hops of rotation the resolver follows before giving up (a cycle or an absurd chain resolves to the last id reached). */
const val MAX_RESOLVE_HOPS = 16

/** Wall-clock time in microseconds since the epoch. */
fun nowMicros(): Long = System.currentTimeMillis() * 1000L

// -- rotation -------------------------------------------------------------------

/** One signed key rotation, from an old Ed25519 key to a new one. Signed with the OLD key: only the current owner of the identity can announce its move. */
data class RotationAnnouncement(
    /** Raw Ed25519 public key being retired (32 bytes). */
    val oldPubkey: ByteArray,
    /** Raw Ed25519 public key taking over (32 bytes). */
    val newPubkey: ByteArray,
    /** Raw X25519 public key taking over (32 bytes). */
    val newEncPubkey: ByteArray,
    /** Wall-clock time, microseconds since the epoch. */
    val timestampUs: Long,
    /** Remaining hops (decreased on each forward). */
    val ttl: Int = MAX_KEY_FRAME_TTL,
    /** Ed25519 signature by the OLD key (64 bytes). */
    val signature: ByteArray = ByteArray(0),
) {
    /** The node_id being retired (SHA-256 of the old public key). */
    val oldNodeId: String get() = Crypto.nodeIdFromPublicKey(oldPubkey)

    /** The node_id taking over (SHA-256 of the new public key). */
    val newNodeId: String get() = Crypto.nodeIdFromPublicKey(newPubkey)

    /** The bytes the signature covers: marker, all three keys and the timestamp, as canonical CBOR. The TTL is NOT covered — forwarders decrease it in transit. */
    fun signingBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ROTATION_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(oldPubkey),
            CborValue.IntVal(3) to CborValue.Bytes(newPubkey),
            CborValue.IntVal(4) to CborValue.Bytes(newEncPubkey),
            CborValue.IntVal(5) to CborValue.IntVal(timestampUs),
        )
        return Cbor.encode(map, canonical = true)
    }

    /** True when this rotation is genuine: the new key differs from the old one, and the Ed25519 signature (by the OLD key) is valid for these fields. Never throws — a bad rotation is simply not trusted. */
    fun verify(): Boolean {
        if (oldPubkey.size != 32 || newPubkey.size != 32) return false
        if (newEncPubkey.size != 32) return false
        if (signature.size != 64) return false
        if (newPubkey.contentEquals(oldPubkey)) return false
        return Crypto.verifySignatureQuiet(oldPubkey, signature, signingBytes())
    }

    /** Copy with TTL decreased by 1, ready to forward. The signature is preserved: it does not cover the TTL. */
    fun forwarded(): RotationAnnouncement = copy(ttl = ttl - 1)

    /** Encode the rotation as CBOR bytes for transmission. */
    fun toBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ROTATION_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(oldPubkey),
            CborValue.IntVal(3) to CborValue.Bytes(newPubkey),
            CborValue.IntVal(4) to CborValue.Bytes(newEncPubkey),
            CborValue.IntVal(5) to CborValue.IntVal(timestampUs),
            CborValue.IntVal(6) to CborValue.IntVal(ttl.toLong()),
            CborValue.IntVal(7) to CborValue.Bytes(signature),
        )
        return Cbor.encode(map, canonical = true)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RotationAnnouncement) return false
        return oldPubkey.contentEquals(other.oldPubkey) &&
            newPubkey.contentEquals(other.newPubkey) &&
            newEncPubkey.contentEquals(other.newEncPubkey) &&
            timestampUs == other.timestampUs && ttl == other.ttl &&
            signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var result = oldPubkey.contentHashCode()
        result = 31 * result + newPubkey.contentHashCode()
        result = 31 * result + newEncPubkey.contentHashCode()
        result = 31 * result + timestampUs.hashCode()
        result = 31 * result + ttl
        result = 31 * result + signature.contentHashCode()
        return result
    }

    companion object {
        /**
         * Build and sign a rotation from `oldIdentity` to `newIdentity`.
         * `oldIdentity` is the identity being retired (its signing key
         * signs the announcement); `newIdentity` is the replacement
         * (its Ed25519 and X25519 public keys are announced). Rotating
         * to the same key is refused — it is not a rotation.
         */
        fun create(
            oldIdentity: Identity,
            newIdentity: Identity,
            timestampUs: Long? = null,
        ): RotationAnnouncement {
            require(newIdentity.publicKeyBytes.contentEquals(oldIdentity.publicKeyBytes).not()) {
                "rotation to the same key is not a rotation"
            }
            val announcement = RotationAnnouncement(
                oldPubkey = oldIdentity.publicKeyBytes,
                newPubkey = newIdentity.publicKeyBytes,
                newEncPubkey = newIdentity.encryptionPublicKeyBytes,
                timestampUs = timestampUs ?: nowMicros(),
            )
            return announcement.copy(
                signature = oldIdentity.sign(announcement.signingBytes()),
            )
        }

        /** Decode a rotation frame (raises [IllegalArgumentException] if malformed). This checks structure only — call [verify] for the signature. */
        fun fromBytes(raw: ByteArray): RotationAnnouncement {
            // Size first (SPEC 6.3): reject before any CBOR decoding.
            if (raw.size > MAX_ROTATION_BYTES) {
                throw IllegalArgumentException(
                    "rotation frame too large: ${raw.size} bytes, at most $MAX_ROTATION_BYTES",
                )
            }
            val data = try {
                Cbor.decode(raw)
            } catch (e: Exception) {
                throw IllegalArgumentException("rotation is not valid CBOR: ${e.message}", e)
            }
            if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(ROTATION_MARKER)) {
                throw IllegalArgumentException("not a rotation")
            }
            data.requireExactIntKeys("rotation", 1..7)
            try {
                val oldPubkey = (data.getInt(2) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("rotation old key must be bytes")
                val newPubkey = (data.getInt(3) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("rotation new key must be bytes")
                val newEncPubkey = (data.getInt(4) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("rotation new encryption key must be bytes")
                val timestampUs = ((data.getInt(5) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("missing timestamp"))
                val ttl = ((data.getInt(6) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("missing ttl")).toIntExact("key-frame TTL")
                val signature = (data.getInt(7) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("rotation signature must be bytes")
                if (oldPubkey.size != 32) throw IllegalArgumentException("rotation old key must be 32 raw bytes")
                if (newPubkey.size != 32) throw IllegalArgumentException("rotation new key must be 32 raw bytes")
                if (newEncPubkey.size != 32) throw IllegalArgumentException("rotation new encryption key must be 32 raw bytes")
                if (timestampUs <= 0) throw IllegalArgumentException("rotation timestamp out of range: $timestampUs")
                if (ttl < 0 || ttl > MAX_KEY_FRAME_TTL) throw IllegalArgumentException("rotation TTL out of range: $ttl")
                if (signature.size != 64) throw IllegalArgumentException("rotation signature must be 64 raw bytes")
                return RotationAnnouncement(
                    oldPubkey = oldPubkey, newPubkey = newPubkey, newEncPubkey = newEncPubkey,
                    timestampUs = timestampUs, ttl = ttl, signature = signature,
                )
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid rotation: ${e.message}", e)
            }
        }
    }
}

/** True if `raw` looks like a rotation frame (never raises). */
fun isRotation(raw: ByteArray): Boolean {
    // Over the control-frame cap: false from the size alone, no
    // CBOR decode (SPEC 6.3; see isAck).
    if (raw.isEmpty() || raw.size > MAX_ROTATION_BYTES || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(ROTATION_MARKER)
    } catch (e: Exception) {
        false
    }
}

// -- revocation -----------------------------------------------------------------

/** One signed revocation of an Ed25519 key. `revokerPubkey` is the key that signed — either the revoked key itself (self-revocation) or a trusted official key. */
data class Revocation(
    /** Raw Ed25519 public key being revoked (32 bytes). */
    val pubkey: ByteArray,
    /** Who signed: the key itself, or an official key. */
    val revokerPubkey: ByteArray,
    /** Short label, e.g. "compromised" (at most 32 chars). */
    val reason: String,
    /** Wall-clock time, microseconds since the epoch. */
    val timestampUs: Long,
    /** Remaining hops (decreased on each forward). */
    val ttl: Int = MAX_KEY_FRAME_TTL,
    /** Ed25519 signature by the revoker (64 bytes). */
    val signature: ByteArray = ByteArray(0),
) {
    /** The node_id being revoked (SHA-256 of the revoked key). */
    val nodeId: String get() = Crypto.nodeIdFromPublicKey(pubkey)

    /** The bytes the signature covers: marker, revoked key, revoker key, reason and timestamp, as canonical CBOR. The TTL is NOT covered — forwarders decrease it in transit. */
    fun signingBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(REVOCATION_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(pubkey),
            CborValue.IntVal(3) to CborValue.Bytes(revokerPubkey),
            CborValue.IntVal(4) to CborValue.Text(reason),
            CborValue.IntVal(5) to CborValue.IntVal(timestampUs),
        )
        return Cbor.encode(map, canonical = true)
    }

    /**
     * True when this revocation is genuine: the signature is valid
     * under the revoker key, AND the revoker is authorized — either
     * the revoked key itself (self-revocation) or a key on the
     * trusted-official list. A revocation signed by a stranger is not
     * trusted, however valid its signature. Never throws.
     */
    fun verify(trustedOfficialKeys: Set<ByteArray> = emptySet()): Boolean {
        if (pubkey.size != 32 || revokerPubkey.size != 32) return false
        if (signature.size != 64) return false
        val selfSigned = revokerPubkey.contentEquals(pubkey)
        val officiallySigned = trustedOfficialKeys.any { it.contentEquals(revokerPubkey) }
        if (!selfSigned && !officiallySigned) return false
        return Crypto.verifySignatureQuiet(revokerPubkey, signature, signingBytes())
    }

    /** Copy with TTL decreased by 1, ready to forward. The signature is preserved: it does not cover the TTL. */
    fun forwarded(): Revocation = copy(ttl = ttl - 1)

    /** Encode the revocation as CBOR bytes for transmission. */
    fun toBytes(): ByteArray {
        val map = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(REVOCATION_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(pubkey),
            CborValue.IntVal(3) to CborValue.Bytes(revokerPubkey),
            CborValue.IntVal(4) to CborValue.Text(reason),
            CborValue.IntVal(5) to CborValue.IntVal(timestampUs),
            CborValue.IntVal(6) to CborValue.IntVal(ttl.toLong()),
            CborValue.IntVal(7) to CborValue.Bytes(signature),
        )
        return Cbor.encode(map, canonical = true)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Revocation) return false
        return pubkey.contentEquals(other.pubkey) &&
            revokerPubkey.contentEquals(other.revokerPubkey) &&
            reason == other.reason && timestampUs == other.timestampUs &&
            ttl == other.ttl && signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var result = pubkey.contentHashCode()
        result = 31 * result + revokerPubkey.contentHashCode()
        result = 31 * result + reason.hashCode()
        result = 31 * result + timestampUs.hashCode()
        result = 31 * result + ttl
        result = 31 * result + signature.contentHashCode()
        return result
    }

    companion object {
        /**
         * Build and sign a revocation of `revokedPubkey`.
         * `revokerIdentity` is whoever signs: the owner of the revoked
         * key (self-revocation) or an authority (official revocation).
         * The reason is truncated to [MAX_REASON_LEN] characters —
         * and further, whole characters at a time, until the encoded
         * frame fits [MAX_REVOCATION_BYTES], so a multibyte reason
         * never makes the sender emit an over-cap frame (SPEC 6.3).
         */
        fun create(
            revokerIdentity: Identity,
            revokedPubkey: ByteArray,
            reason: String = "compromised",
            timestampUs: Long? = null,
        ): Revocation {
            require(revokedPubkey.size == 32) { "revoked public key must be 32 raw bytes" }
            val stamp = timestampUs ?: nowMicros()
            var label = reason.takeCodePoints(MAX_REASON_LEN)
            // Fit the encoded frame, not just the character count
            // (placeholder 64-byte signature; see Beacon.create).
            fun frameSize(candidate: String): Int = Revocation(
                pubkey = revokedPubkey,
                revokerPubkey = revokerIdentity.publicKeyBytes,
                reason = candidate,
                timestampUs = stamp,
                signature = ByteArray(64),
            ).toBytes().size
            while (label.isNotEmpty() && frameSize(label) > MAX_REVOCATION_BYTES) {
                label = label.dropLastCodePoint()
            }
            val revocation = Revocation(
                pubkey = revokedPubkey,
                revokerPubkey = revokerIdentity.publicKeyBytes,
                reason = label,
                timestampUs = stamp,
            )
            return revocation.copy(
                signature = revokerIdentity.sign(revocation.signingBytes()),
            )
        }

        /** Decode a revocation frame (raises [IllegalArgumentException] if malformed). This checks structure only — call [verify] for the signature. */
        fun fromBytes(raw: ByteArray): Revocation {
            // Size first (SPEC 6.3): reject before any CBOR decoding.
            if (raw.size > MAX_REVOCATION_BYTES) {
                throw IllegalArgumentException(
                    "revocation frame too large: ${raw.size} bytes, at most $MAX_REVOCATION_BYTES",
                )
            }
            val data = try {
                Cbor.decode(raw)
            } catch (e: Exception) {
                throw IllegalArgumentException("revocation is not valid CBOR: ${e.message}", e)
            }
            if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(REVOCATION_MARKER)) {
                throw IllegalArgumentException("not a revocation")
            }
            data.requireExactIntKeys("revocation", 1..7)
            try {
                val pubkey = (data.getInt(2) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("revocation key must be bytes")
                val revokerPubkey = (data.getInt(3) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("revocation revoker key must be bytes")
                val reason = (data.getInt(4) as? CborValue.Text)?.value
                    ?: throw IllegalArgumentException("revocation reason must be text")
                val timestampUs = ((data.getInt(5) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("missing timestamp"))
                val ttl = ((data.getInt(6) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("missing ttl")).toIntExact("key-frame TTL")
                val signature = (data.getInt(7) as? CborValue.Bytes)?.value
                    ?: throw IllegalArgumentException("revocation signature must be bytes")
                if (pubkey.size != 32) throw IllegalArgumentException("revocation key must be 32 raw bytes")
                if (revokerPubkey.size != 32) throw IllegalArgumentException("revocation revoker key must be 32 raw bytes")
                if (reason.codePointLength() > MAX_REASON_LEN) throw IllegalArgumentException("revocation reason must be at most $MAX_REASON_LEN characters")
                if (timestampUs <= 0) throw IllegalArgumentException("revocation timestamp out of range: $timestampUs")
                if (ttl < 0 || ttl > MAX_KEY_FRAME_TTL) throw IllegalArgumentException("revocation TTL out of range: $ttl")
                if (signature.size != 64) throw IllegalArgumentException("revocation signature must be 64 raw bytes")
                return Revocation(
                    pubkey = pubkey, revokerPubkey = revokerPubkey, reason = reason,
                    timestampUs = timestampUs, ttl = ttl, signature = signature,
                )
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid revocation: ${e.message}", e)
            }
        }
    }
}

/** True if `raw` looks like a revocation frame (never raises). */
fun isRevocation(raw: ByteArray): Boolean {
    // Over the control-frame cap: false from the size alone, no
    // CBOR decode (SPEC 6.3; see isAck).
    if (raw.isEmpty() || raw.size > MAX_REVOCATION_BYTES || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(REVOCATION_MARKER)
    } catch (e: Exception) {
        false
    }
}

// -- registry -------------------------------------------------------------------

/**
 * The key registry: rotations and revocations this node has accepted,
 * with the rules for applying new ones. Rotations map an old `node_id`
 * to the new one ([resolve] follows the chain); revocations mark a
 * `node_id` as dead forever. Local blocks ([revokeLocal]) are a third,
 * unsigned kind: this node alone refuses to hear from that id. All
 * three are consulted by [isRevoked]. Thread-safe and bounded.
 */
class KeyRegistry(
    val maxRotations: Int = DEFAULT_MAX_ROTATIONS,
    val maxRevocations: Int = DEFAULT_MAX_REVOCATIONS,
) {
    // old node_id -> the recorded announcement itself (insertion
    // order, for eviction). The whole signed frame is kept, not
    // just the new id: first valid wins must pin the signed
    // fields -- above all the new X25519 key (see MeshNode).
    private val rotations = LinkedHashMap<String, RotationAnnouncement>()

    // revoked node_id -> revocation that killed it
    private val revocations = LinkedHashMap<String, Revocation>()

    // locally blocked node_id -> reason (unsigned, this node only)
    private val localBlocks = LinkedHashMap<String, String>()

    // -- rotations ----------------------------------------------------------

    /**
     * Process a received rotation announcement. Returns "applied",
     * "duplicate" (a rotation for this old key is already known),
     * "bad-signature", "future-timestamp", or "revoked-origin" (the
     * old key is revoked: it cannot rotate).
     */
    @Synchronized
    fun applyRotation(announcement: RotationAnnouncement): String {
        if (announcement.oldNodeId in rotations) return "duplicate"
        if (!announcement.verify()) return "bad-signature"
        if (announcement.timestampUs > (System.currentTimeMillis() + MAX_KEY_FRAME_FUTURE_SKEW_S * 1000L) * 1000L) {
            return "future-timestamp"
        }
        if (isRevokedLocked(announcement.oldNodeId)) return "revoked-origin"
        if (rotations.size >= maxRotations) {
            rotations.remove(rotations.keys.first())
        }
        rotations[announcement.oldNodeId] = announcement
        return "applied"
    }

    /** The node_id `oldNodeId` rotated to, or null when unknown. */
    @Synchronized
    fun rotationFor(oldNodeId: String): String? = rotations[oldNodeId]?.newNodeId

    /** The recorded rotation announcement for `oldNodeId`, or null when unknown -- the signed fields first-valid-wins pinned. */
    @Synchronized
    fun recordedRotation(oldNodeId: String): RotationAnnouncement? = rotations[oldNodeId]

    /**
     * Follow the rotation chain from `nodeId` to the current id.
     * Returns `nodeId` unchanged when no rotation is known. A cycle
     * or a chain longer than [MAX_RESOLVE_HOPS] stops at the last id
     * reached — a rotation chain is short in practice (one hop).
     */
    @Synchronized
    fun resolve(nodeId: String): String {
        val seen = HashSet<String>()
        seen.add(nodeId)
        var current = nodeId
        repeat(MAX_RESOLVE_HOPS) {
            val next = rotations[current]?.newNodeId ?: return current
            if (next in seen) return current
            seen.add(next)
            current = next
        }
        return current
    }

    /**
     * Every id on the recorded rotation chain from `nodeId`: the id
     * itself plus each successor a signature-verified announcement
     * names, in chain order. Same bounds as [resolve] — at most
     * [MAX_RESOLVE_HOPS] hops, and a cycle stops the walk before an
     * id repeats — so the last id here is exactly what [resolve]
     * returns. An id with no known rotation is a chain of one.
     *
     * This is who may answer for `nodeId` (SPEC sections 4.6, 6.6):
     * a packet built for a retired address is confirmed by the key
     * the destination holds when it completes, which can be an
     * intermediate key — the destination rotated again after
     * signing the ACK, and the sender already learned both links —
     * so accepting only [resolve]'s final id would reject that
     * genuine ACK. Every link is signed by the previous key, so the
     * chain grants a stranger nothing: the old key itself could
     * always answer, and a stolen chain key is the declared
     * stolen-key race, whose defense is revocation. Revocation is
     * deliberately not consulted here, as [resolve] does not
     * consult it; callers that refuse dead keys check [isRevoked].
     */
    @Synchronized
    fun chainIds(nodeId: String): Set<String> {
        val chain = LinkedHashSet<String>()
        chain.add(nodeId)
        var current = nodeId
        repeat(MAX_RESOLVE_HOPS) {
            val next = rotations[current]?.newNodeId ?: return chain
            if (next in chain) return chain
            chain.add(next)
            current = next
        }
        return chain
    }

    // -- revocations --------------------------------------------------------

    /**
     * Process a received revocation. Returns "applied", "duplicate"
     * (this key is already revoked), "bad-signature",
     * "future-timestamp", or "untrusted-revoker" (signed by a key
     * that is neither the revoked key nor a trusted official key).
     */
    @Synchronized
    fun applyRevocation(
        revocation: Revocation,
        trustedOfficialKeys: Set<ByteArray> = emptySet(),
    ): String {
        if (revocation.nodeId in revocations) return "duplicate"
        val selfSigned = revocation.revokerPubkey.contentEquals(revocation.pubkey)
        val officiallySigned = trustedOfficialKeys.any { it.contentEquals(revocation.revokerPubkey) }
        if (!selfSigned && !officiallySigned) return "untrusted-revoker"
        if (!revocation.verify(trustedOfficialKeys)) return "bad-signature"
        if (revocation.timestampUs > (System.currentTimeMillis() + MAX_KEY_FRAME_FUTURE_SKEW_S * 1000L) * 1000L) {
            return "future-timestamp"
        }
        if (revocations.size >= maxRevocations) {
            revocations.remove(revocations.keys.first())
        }
        revocations[revocation.nodeId] = revocation
        return "applied"
    }

    /** Block `nodeId` on this node only (no signature, no broadcast). Returns true when newly blocked, false when the id was already blocked or revoked. */
    @Synchronized
    fun revokeLocal(nodeId: String, reason: String = "blocked"): Boolean {
        if (isRevokedLocked(nodeId)) return false
        // Whole characters, like the signed reason: take() counts
        // UTF-16 units and can split a surrogate pair at the cap.
        localBlocks[nodeId] = reason.takeCodePoints(MAX_REASON_LEN)
        return true
    }

    /** The revocation that killed `nodeId`, or null when it is not revoked by a signed revocation (a local block has none). */
    @Synchronized
    fun revocationFor(nodeId: String): Revocation? = revocations[nodeId]

    /** True when `nodeId` is dead here: signed revocation, local block, or it rotated into a revoked id. A revoked id never comes back. */
    @Synchronized
    fun isRevoked(nodeId: String): Boolean = isRevokedLocked(nodeId)

    private fun isRevokedLocked(nodeId: String): Boolean {
        if (nodeId in revocations || nodeId in localBlocks) return true
        // It rotated: the current id is what matters now.
        var resolved = nodeId
        val seen = HashSet<String>()
        seen.add(nodeId)
        for (ignored in 0 until MAX_RESOLVE_HOPS) {
            val next = rotations[resolved]?.newNodeId ?: break
            if (next in seen) break
            seen.add(next)
            resolved = next
        }
        return resolved in revocations || resolved in localBlocks
    }

    /** Rotations + revocations + local blocks recorded. */
    @Synchronized
    fun size(): Int = rotations.size + revocations.size + localBlocks.size
}
