package br.dev.scorpioncode.rmp

import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64

// ---------------------------------------------------------------------------
// RMP packet format (see docs/SPEC.md, section 2).
//
// A packet is the same logical object in two encodings: JSON (v1, the
// original) and CBOR (v2, about half the size; a short text still
// fits a 200-byte LoRa frame, larger packets fragment). The Ed25519
// signature covers the semantic content only —
// type, ids, origin, destination, timestamp, payload — as canonical
// JSON, so the same signature verifies in both encodings and a relay
// can transcode without the sender's private key. TTL, ttl_proof and
// version are NOT signed (the TTL must change at every hop); the TTL
// is authenticated instead by the hash chain below, whose commitment
// is the signed packet_id.
// ---------------------------------------------------------------------------

const val PROTOCOL_VERSION = 1
const val CBOR_VERSION = 2
const val DEFAULT_TTL = 5
const val BROADCAST_DESTINATION = "*"

/**
 * Largest beacon counter and route sequence number the wire carries
 * (SPEC sections 4.4/4.7): both fields are 1..MAX_WIRE_COUNTER,
 * positive int32, in every implementation. The bound used to be
 * accidental -- Kotlin's fields are [Int], so it rejected more,
 * while the other implementations accepted crafted values past it,
 * and an honest node that learned a poisoned route re-advertised a
 * chunk every Kotlin neighbor had to drop whole, innocent
 * co-chunked route included. A value past the cap is malformed at
 * decode (whole frame, never clamped: a clamped counter is a
 * generation no origin issued), refused again at the table and
 * creation entry points, and never produced: an own beacon counter
 * that would pass it resets to 1 (receivers accept a lower counter
 * with a newer signed timestamp as a restart), and an own route
 * sequence number saturates here. No legitimate frame comes near
 * it -- two thousand years of 30 s beacons, and a route seqno that
 * only changes on restart or retraction. The cap is a conformance
 * bound, not authentication: a malicious neighbor can still
 * advertise any generation up to it until expiry (the declared
 * Babel trust model, SPEC 4.7).
 */
const val MAX_WIRE_COUNTER = 2_147_483_647

/** Length of a TTL hash-chain value (seed, proof and packet_id alike). */
const val TTL_PROOF_BYTES = 16

/**
 * One step of the TTL hash chain: the first 16 bytes of SHA-256.
 *
 * The originator picks a random 16-byte seed. The signed packet_id
 * is the commitment `step^6(seed)` (32 hex chars) and the unsigned
 * ttl_proof carried at TTL `t` is `step^(5-t)(seed)`, so a receiver
 * checks `step^(ttl+1)(ttl_proof)` against the packet_id. A relay
 * can only advance the proof one step while spending one hop; it
 * cannot run the chain backwards to inflate the TTL, and nobody
 * can restart a spent hop budget without the originator's seed
 * preimage. At TTL 5 the proof is the seed itself.
 */
fun ttlChainStep(value: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(value).copyOf(TTL_PROOF_BYTES)

/** [ttlChainStep] applied [times] times (a fresh array every call). */
fun ttlChainSteps(value: ByteArray, times: Int): ByteArray {
    var current = value.copyOf()
    repeat(times) { current = ttlChainStep(current) }
    return current
}

/**
 * True when [ttlProof] proves [ttl] against the signed [packetId]
 * commitment: TTL within `0..DEFAULT_TTL`, proof exactly
 * [TTL_PROOF_BYTES] bytes, and `step^(ttl+1)(proof)` equal to the
 * packet_id bytes. A packet_id that is not 32 hex chars proves
 * nothing.
 */
fun ttlProofValid(ttl: Int, ttlProof: ByteArray, packetId: String): Boolean {
    if (ttl !in 0..DEFAULT_TTL) return false
    if (ttlProof.size != TTL_PROOF_BYTES) return false
    // hexToBytes does not reject non-hex characters, so check the
    // spelling first: only 32 hex chars name a commitment.
    if (packetId.length != TTL_PROOF_BYTES * 2 ||
        !packetId.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    ) {
        return false
    }
    val commitment = packetId.hexToBytes()
    return MessageDigest.isEqual(ttlChainSteps(ttlProof, ttl + 1), commitment)
}

/** Receiver cap on one encoded packet frame, in bytes (SPEC 2.2).
 * Aligned with the fragment-reassembly cap ([MAX_REASSEMBLED_BYTES]):
 * a packet that could never arrive fragmented must not arrive whole
 * either, or the reassembly cap is bypassed by unfragmented frames
 * and the packet-count rate limiter becomes a byte flood. Frames
 * over the cap are malformed at the receiver, rejected before
 * parsing or signature verification, in all four implementations. */
const val MAX_PACKET_BYTES = 1_000_000

enum class PacketType(val code: Int, val wireName: String) {
    TEXT(0, "TEXT"),
    LOCATION(1, "LOCATION"),
    SOS(2, "SOS"),
    BROADCAST(3, "BROADCAST"),
    PAYMENT_INTENT(4, "PAYMENT_INTENT"),
    ACK(5, "ACK");

    companion object {
        fun fromWireName(name: String): PacketType =
            entries.firstOrNull { it.wireName == name }
                ?: throw IllegalArgumentException("unknown packet type: ${errorToken(name)}")

        fun fromCode(code: Int): PacketType =
            entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("unknown packet type code: $code")
    }
}

fun ByteArray.toBase64(): String = Base64.getEncoder().encodeToString(this)
fun String.base64ToBytes(): ByteArray {
    // Canonical base64 only, matching the Python reference: junk
    // characters, excess padding and non-zero trailing bits are
    // malformed, never a second spelling of the signed bytes.
    // (Java's decoder already rejects junk; the re-encode check
    // also rejects spellings it would otherwise accept.)
    val decoded = Base64.getDecoder().decode(this)
    if (decoded.toBase64() != this) {
        throw IllegalArgumentException("base64 field is not in canonical form")
    }
    return decoded
}

/** ISO 8601 timestamp in UTC, with microsecond precision, like Python's `datetime.now(timezone.utc).isoformat()`. */
fun nowTimestamp(): String {
    val now = Instant.now()
    val micros = now.epochSecond * 1_000_000L + now.nano / 1000
    return microsToTimestamp(micros)
}

/** ISO 8601 timestamp -> integer microseconds since the Unix epoch. */
fun timestampToMicros(isoTimestamp: String): Long {
    val parsed = OffsetDateTime.parse(isoTimestamp)
    return parsed.toEpochSecond() * 1_000_000L + parsed.nano / 1000
}

/** Integer microseconds since the Unix epoch -> ISO 8601 timestamp. */
fun microsToTimestamp(micros: Long): String {
    val seconds = Math.floorDiv(micros, 1_000_000L)
    val microsPart = Math.floorMod(micros, 1_000_000L)
    val dateTime = OffsetDateTime.ofInstant(Instant.ofEpochSecond(seconds, microsPart * 1000), ZoneOffset.UTC)
    val base = dateTime.format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss"))
    return if (microsPart == 0L) "$base+00:00" else base + "." + microsPart.toString().padStart(6, '0') + "+00:00"
}

/**
 * An RMP packet. Treat as immutable in practice: to relay, create a
 * copy with a smaller TTL ([forwarded]), never edit the received packet.
 *
 * Origination: with neither [packetId] nor [ttlProof] given, a fresh
 * random 16-byte seed is drawn before signing — the packet_id is its
 * hash-chain commitment `step^6(seed)` and [ttlProof] is
 * `step^(5-ttl)(seed)` (the seed itself at the default TTL 5), so the
 * signature covers the commitment. With only [ttlProof] given, the
 * packet_id is derived from it at this TTL. With only [packetId]
 * given, no proof can be derived for it — the packet carries a zero
 * proof and does not verify; that form exists for malformed-packet
 * tests and decoders that supply both fields. Decoders always pass
 * both, exactly as they arrived on the wire.
 */
class RmpPacket(
    val type: PacketType,
    val origin: String,
    val originPubkey: ByteArray,
    val destination: String,
    val payload: Map<String, JsonValue>,
    val ttl: Int = DEFAULT_TTL,
    packetId: String? = null,
    val timestamp: String = nowTimestamp(),
    val signature: ByteArray? = null,
    ttlProof: ByteArray? = null,
) {
    /** The signed hash-chain commitment: `step^6(seed)`, 32 hex chars. */
    val packetId: String

    /** Unsigned TTL proof for this hop: `step^(5-ttl)(seed)`, 16 bytes. */
    val ttlProof: ByteArray

    init {
        when {
            packetId != null && ttlProof != null -> {
                this.packetId = packetId
                this.ttlProof = ttlProof.copyOf()
            }
            ttlProof != null -> {
                this.ttlProof = ttlProof.copyOf()
                this.packetId = if (ttl in 0..DEFAULT_TTL) {
                    ttlChainSteps(this.ttlProof, ttl + 1).toHex()
                } else {
                    // No commitment exists for an out-of-range TTL;
                    // derive the full-chain value so the packet is
                    // still well-formed enough to be rejected as
                    // invalid, never to verify.
                    ttlChainSteps(this.ttlProof, DEFAULT_TTL + 1).toHex()
                }
            }
            packetId != null -> {
                this.packetId = packetId
                this.ttlProof = ByteArray(TTL_PROOF_BYTES)
            }
            else -> {
                val seed = ByteArray(TTL_PROOF_BYTES).also {
                    SecureRandom().nextBytes(it)
                }
                this.packetId = ttlChainSteps(seed, DEFAULT_TTL + 1).toHex()
                this.ttlProof = if (ttl in 0..DEFAULT_TTL) {
                    ttlChainSteps(seed, DEFAULT_TTL - ttl)
                } else {
                    seed
                }
            }
        }
    }
    // -- construction ------------------------------------------------------

    /** All fields that go into the signature (everything except it, the TTL and the ttl_proof; the packet_id commitment is signed). */
    fun fieldsForSigning(): Map<String, JsonValue> {
        val fields = LinkedHashMap<String, JsonValue>()
        fields["type"] = type.wireName
        fields["packet_id"] = packetId
        fields["origin"] = origin
        fields["origin_pubkey"] = originPubkey.toBase64()
        fields["destination"] = destination
        fields["timestamp"] = timestamp
        fields["payload"] = payload
        return fields
    }

    /** The exact bytes the signature covers: canonical JSON of [fieldsForSigning]. */
    fun canonicalSigningBytes(): ByteArray =
        CanonicalJson.dumps(fieldsForSigning()).toByteArray(Charsets.UTF_8)

    /** Sign the packet with `signFn` and return a signed copy. */
    fun sign(signFn: (ByteArray) -> ByteArray): RmpPacket =
        copy(signature = signFn(canonicalSigningBytes()))

    /** True when the signature is present and valid for these fields
     * AND the ttl_proof proves this TTL against the signed packet_id
     * commitment. Either half alone is not verification: a genuine
     * signature with an inflated TTL (proof not advanced with it)
     * does not verify. */
    fun verify(): Boolean {
        val sig = signature ?: return false
        if (!ttlProofValid(ttl, ttlProof, packetId)) return false
        // A packet whose signed fields have no canonical JSON
        // spelling verifies as false, never as a throw: CBOR can
        // carry raw bytes inside a dict-as-is payload (the reserved
        // ACK type, an extra PAYMENT_INTENT key), and the signature
        // covers canonical JSON, so no signer could ever have signed
        // those bytes — but spelling them threw straight out of
        // `receive` on a stranger's unsigned frame, before the
        // signature was even judged. Unspellable is unverifiable,
        // the same verdict as a bad signature. `sign` still throws:
        // minting such a packet is the caller's own misuse, not a
        // frame off the air.
        val canonical = try {
            canonicalSigningBytes()
        } catch (e: Exception) {
            return false
        }
        return Crypto.verifySignatureQuiet(originPubkey, sig, canonical)
    }

    /** True when the ttl_proof alone proves this TTL (see [ttlProofValid]). */
    fun ttlProofValid(): Boolean = ttlProofValid(ttl, ttlProof, packetId)

    /** Copy of this packet with the given fields replaced. The proof
     * is copied, never shared: mutating one packet's proof array must
     * not rewrite another's. */
    fun copy(
        type: PacketType = this.type,
        origin: String = this.origin,
        originPubkey: ByteArray = this.originPubkey,
        destination: String = this.destination,
        payload: Map<String, JsonValue> = this.payload,
        ttl: Int = this.ttl,
        packetId: String = this.packetId,
        timestamp: String = this.timestamp,
        signature: ByteArray? = this.signature,
        ttlProof: ByteArray = this.ttlProof,
    ): RmpPacket = RmpPacket(
        type, origin, originPubkey, destination, payload, ttl, packetId,
        timestamp, signature, ttlProof.copyOf(),
    )

    /** Copy ready to relay: TTL decreased by 1 and the proof advanced
     * one chain step (a fresh array), signature kept — neither TTL
     * nor proof is signed, the packet_id commitment is. There is no
     * way to raise the TTL again: that would need a chain preimage. */
    fun forwarded(): RmpPacket =
        copy(ttl = ttl - 1, ttlProof = ttlChainStep(ttlProof))

    // -- JSON (v1) ---------------------------------------------------------

    /** Dictionary ready for JSON (bytes become base64). */
    fun toDict(): Map<String, JsonValue> {
        require(ttlProof.size == TTL_PROOF_BYTES) {
            "packet has no ttl_proof to encode"
        }
        val data = LinkedHashMap<String, JsonValue>(fieldsForSigning())
        data["version"] = PROTOCOL_VERSION
        data["ttl"] = ttl
        data["ttl_proof"] = ttlProof.toBase64()
        data["signature"] = signature?.toBase64()
        return data
    }

    /** Packet serialized for transmission (UTF-8 JSON, version 1). */
    fun toJsonBytes(): ByteArray =
        CanonicalJson.dumpsSpaced(toDict()).toByteArray(Charsets.UTF_8)

    // -- CBOR (v2) ---------------------------------------------------------

    /** Packet serialized as CBOR (version 2, see `rmp/codec.py`). */
    fun toCbor(): ByteArray = PacketCodec.encodePacket(this)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RmpPacket) return false
        return type == other.type && origin == other.origin &&
            originPubkey.contentEquals(other.originPubkey) &&
            destination == other.destination && payload == other.payload &&
            ttl == other.ttl && packetId == other.packetId &&
            ttlProof.contentEquals(other.ttlProof) &&
            timestamp == other.timestamp &&
            (signature == null) == (other.signature == null) &&
            (signature == null || signature.contentEquals(other.signature))
    }

    override fun hashCode(): Int {
        var result = type.hashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + originPubkey.contentHashCode()
        result = 31 * result + destination.hashCode()
        result = 31 * result + payload.hashCode()
        result = 31 * result + ttl
        result = 31 * result + packetId.hashCode()
        result = 31 * result + ttlProof.contentHashCode()
        result = 31 * result + timestamp.hashCode()
        result = 31 * result + (signature?.contentHashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "RmpPacket(type=$type, packetId=$packetId, origin=$origin, destination=$destination, ttl=$ttl)"

    companion object {
        /**
         * Rebuild a packet from the bytes received from the transport.
         * Auto-detects the encoding by the first byte: `{` is JSON
         * (version 1), anything else is CBOR (version 2).
         */
        fun fromBytes(raw: ByteArray): RmpPacket {
            if (raw.isNotEmpty() && raw[0] != '{'.code.toByte()) {
                return fromCbor(raw)
            }
            return fromJsonBytes(raw)
        }

        /** Rebuild a packet from its JSON encoding (version 1). */
        fun fromJsonBytes(raw: ByteArray): RmpPacket {
            val parsed = try {
                JsonParser.parse(
                    raw.toString(Charsets.UTF_8), JsonParser.MAX_PACKET_ENTRIES
                )
            } catch (e: Exception) {
                throw IllegalArgumentException("packet is not valid JSON: ${e.message}", e)
            }
            if (parsed !is Map<*, *>) throw IllegalArgumentException("packet is not a JSON object")
            @Suppress("UNCHECKED_CAST")
            return fromDict(parsed as Map<String, JsonValue>)
        }

        /** Rebuild a packet from its CBOR encoding (version 2). */
        fun fromCbor(raw: ByteArray): RmpPacket = PacketCodec.decodePacket(raw)

        /** Rebuild a packet from a dictionary (raises on a missing field or unknown type). */
        fun fromDict(data: Map<String, JsonValue>): RmpPacket {
            val expected = setOf(
                "version", "type", "packet_id", "origin", "origin_pubkey",
                "destination", "ttl", "ttl_proof", "timestamp", "payload",
                "signature",
            )
            if (data.keys != expected) {
                // JS/Rust require this exact field set. An unknown
                // field or a missing signature is a second spelling
                // of the packet, not an extension this version relays.
                throw IllegalArgumentException("JSON packet fields must match the v1 field set")
            }
            try {
                val version = (data["version"] as? Number)?.toLongExact("version")
                    ?: throw IllegalArgumentException("missing version")
                if (version != PROTOCOL_VERSION.toLong()) {
                    throw IllegalArgumentException("unsupported protocol version: $version")
                }
                val pktType = PacketType.fromWireName(data["type"] as? String ?: throw IllegalArgumentException("missing type"))
                // Field types are exact, never coerced (SPEC section
                // 2.2): a non-string signature is malformed, not an
                // unsigned packet, and "" is a second spelling of
                // the null the encoder writes for unsigned.
                val signature = when (val signatureRaw = data["signature"]) {
                    null -> null
                    is String ->
                        if (signatureRaw.isEmpty()) {
                            throw IllegalArgumentException("signature is not a base64 string or null")
                        } else {
                            signatureRaw.base64ToBytes()
                        }
                    else -> throw IllegalArgumentException("signature is not a base64 string or null")
                }
                // ttl_proof is required, canonical base64 (the
                // re-encode check in base64ToBytes) of exactly 16
                // bytes — a missing, mistyped or wrong-length proof
                // is malformed, never an unproven packet. An old
                // store entry without it is dropped on load by the
                // exact field set above.
                val ttlProof = (data["ttl_proof"] as? String
                    ?: throw IllegalArgumentException("missing ttl_proof")).base64ToBytes()
                if (ttlProof.size != TTL_PROOF_BYTES) {
                    throw IllegalArgumentException("ttl_proof must be $TTL_PROOF_BYTES raw bytes")
                }
                // The proof must authenticate the TTL against the
                // signed packet_id commitment at decode time, like
                // the other implementations: an inflated TTL is
                // malformed on the wire, not a packet to relay.
                val ttl = (data["ttl"] as? Number)?.toIntExact("ttl")
                    ?: throw IllegalArgumentException("missing ttl")
                val packetId = data["packet_id"] as? String
                    ?: throw IllegalArgumentException("missing packet_id")
                if (!ttlProofValid(ttl, ttlProof, packetId)) {
                    throw IllegalArgumentException("ttl_proof does not authenticate the ttl")
                }
                return RmpPacket(
                    type = pktType,
                    origin = data["origin"] as? String ?: throw IllegalArgumentException("missing origin"),
                    originPubkey = (data["origin_pubkey"] as? String ?: throw IllegalArgumentException("missing origin_pubkey")).base64ToBytes(),
                    destination = data["destination"] as? String ?: throw IllegalArgumentException("missing destination"),
                    payload = (data["payload"] as? Map<*, *>)?.let { raw ->
                        @Suppress("UNCHECKED_CAST")
                        LinkedHashMap(raw as Map<String, JsonValue>)
                    } ?: throw IllegalArgumentException("missing payload"),
                    ttl = ttl,
                    packetId = packetId,
                    timestamp = data["timestamp"] as? String ?: throw IllegalArgumentException("missing timestamp"),
                    signature = signature,
                    ttlProof = ttlProof,
                )
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid packet: ${e.message}", e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Faithful wire spellings. Encoding a packet can succeed and still
// produce a frame no receiver can accept, which is worse than an
// exception: the transport reports the destination reached, the
// receiver drops the frame as invalid, and the packet leaves
// store-and-forward without arriving anywhere (measured Dec/2026,
// simulation: each shape below relayed "successfully" to an empty
// inbox, with nothing left queued).
//
// * CBOR is LOSSY for packets the schema gate tolerates. The
//   per-type shapes drop payload extra fields from a newer sender
//   and fill defaults a bare payload omitted (`{"text": ...}` gains
//   `"encrypted": false`, a LOCATION without a note gains one), and
//   the timestamp travels as integer microseconds, so a signed
//   `...Z`, `...+00` or millisecond spelling decodes as `...+00:00`
//   with six digits. The signature covers the original fields, so
//   the transcoded frame fails verification at every receiver. A
//   junk-base64 encrypted envelope at least threw; these did not.
// * JSON has no spelling for a non-finite float, but the encoder
//   writes the `NaN`/`Infinity` literals anyway -- exactly what
//   every receiver here rejects as malformed. A non-finite extra
//   field arrives legitimately (a JSON `1e999`), verifies, and then
//   poisoned its own JSON relay. A hand-built packet whose id is
//   not the hash-chain commitment has no JSON spelling a decoder
//   accepts either: the proof gate is part of decoding.
// * Either encoding past [MAX_PACKET_BYTES] is dropped at the
//   receiver's door, however wide a transport claims to be -- and
//   a re-spelling can grow past it: a literal-UTF-8 JSON packet
//   inside the cap re-spells to ASCII escapes far past it, while
//   its compact CBOR drops the signed extra field.
//
// So a transmission (or a queue) asks for a SPELLING, not an
// encoding: bytes within the receiver cap that decode to the very
// fields the signature covers, or null when this packet has none
// in that encoding. Null is a property of the packet, never an
// exception for the transport callback that delivered it. The
// judge is a round trip, not a hand-kept list of the shapes above
// to drift from the codecs: the decoded packet's canonical signing
// bytes must equal this packet's, with the TTL, its proof and the
// signature carried unchanged. Mirrors `json_wire_bytes` /
// `cbor_wire_bytes` in rmp/packet.py and `faithful_frame` in the
// Rust crate. Both encodings round-trip here, where the Python
// JSON side needs only its refusals: this decoder also gates the
// ttl_proof and the packet entry cap, so a spelling it would
// refuse at the door is no spelling, whatever the encoder wrote.
// ---------------------------------------------------------------------------

/** Whether decoding [raw] gives [packet] back whole: the unsigned
 * fields (TTL, its proof, the signature) exactly, and the signed
 * content as the signing bytes themselves, which is the one
 * comparison the signature cares about -- map construction order
 * and an `Int` a decoder reads back as a `Long` are not signed
 * content, and every signed field is in there. Exact equality
 * answers first, so an ordinary canonical packet pays no
 * signing-form serialization for the proof. */
private fun frameCarriesWhole(packet: RmpPacket, raw: ByteArray): Boolean {
    val decoded = RmpPacket.fromBytes(raw)
    if (decoded == packet) return true
    return decoded.ttl == packet.ttl &&
        decoded.ttlProof.contentEquals(packet.ttlProof) &&
        (decoded.signature == null) == (packet.signature == null) &&
        (packet.signature == null ||
            decoded.signature!!.contentEquals(packet.signature)) &&
        decoded.canonicalSigningBytes().contentEquals(packet.canonicalSigningBytes())
}

private fun faithfulBytes(
    packet: RmpPacket,
    maxBytes: Int? = null,
    encode: () -> ByteArray,
): ByteArray? =
    try {
        // The cap before the round trip: a re-spelling megabytes
        // past it is refused on its length alone, never decoded
        // whole just to be dropped.
        encode()
            .takeIf { maxBytes == null || it.size <= maxBytes }
            ?.takeIf { frameCarriesWhole(packet, it) }
    } catch (e: Exception) {
        // Every refusal the encoders and decoders make is an
        // Exception; an Error is the machine's, not the packet's,
        // and still propagates.
        null
    }

/** [packet] as JSON a receiver can accept, or null: byte-identical
 * to [RmpPacket.toJsonBytes] when it returns bytes, null when that
 * encoding throws, is past [MAX_PACKET_BYTES], or does not decode
 * back to the signed fields (see the block comment above). */
fun jsonWireBytes(packet: RmpPacket): ByteArray? =
    faithfulBytes(packet, MAX_PACKET_BYTES) { packet.toJsonBytes() }

/** [packet] as CBOR a receiver can accept, or null, exactly as
 * [jsonWireBytes] judges the JSON side. The price is one decode
 * (and, off the exact-equality path, two canonical encodings) per
 * CBOR transmission, declared where the numbers are recorded; a
 * packet whose JSON fits its transport never pays it. */
fun cborWireBytes(packet: RmpPacket): ByteArray? =
    faithfulBytes(packet, MAX_PACKET_BYTES) { packet.toCbor() }

/** True when some receiver could accept [packet] in at least one
 * encoding. JSON first, so an ordinary packet never pays a CBOR
 * encode to answer; a packet within the cap only as CBOR --
 * exactly what the send-size caps admit at their boundary -- still
 * answers true, and one with no spelling at all (oversized in
 * both, or oversized as JSON and lossy or unencodable as CBOR) can
 * never be delivered by this node, however long it is queued. */
fun hasWireSpelling(packet: RmpPacket): Boolean =
    jsonWireBytes(packet) != null || cborWireBytes(packet) != null

/** A frame that carries [packet] whole, size not judged: CBOR
 * first, as the compact form, JSON when only it is faithful, null
 * when neither is. The reliable-send gate measures the result
 * against its own cap, so a faithful packet past that cap is
 * refused with its size named, never as a missing spelling
 * (mirrors the Rust `faithful_frame`). */
internal fun faithfulFrame(packet: RmpPacket): ByteArray? =
    faithfulBytes(packet) { packet.toCbor() }
        ?: faithfulBytes(packet) { packet.toJsonBytes() }

// ---------------------------------------------------------------------------
// CBOR packet codec (rmp/codec.py).
// ---------------------------------------------------------------------------

object PacketCodec {
    // CBOR map keys (see the module docstring in codec.py).
    private const val KEY_VERSION = 1L
    private const val KEY_TYPE = 2L
    private const val KEY_PACKET_ID = 3L
    private const val KEY_ORIGIN_PUBKEY = 4L
    private const val KEY_DESTINATION = 5L
    private const val KEY_TTL = 6L
    private const val KEY_TIMESTAMP = 7L
    private const val KEY_PAYLOAD = 8L
    private const val KEY_SIGNATURE = 9L
    private const val KEY_TTL_PROOF = 10L

    // Payload map keys. LOCATION: 1 latitude, 2 longitude, 3 note.
    // SOS with location: 1 text, 2 latitude, 3 longitude.
    // BROADCAST: 1 text, 2 category, 3 official.
    private const val LOC_LATITUDE = 1L
    private const val LOC_LONGITUDE = 2L
    private const val LOC_NOTE = 3L
    private const val SOS_TEXT = 1L
    private const val SOS_LATITUDE = 2L
    private const val SOS_LONGITUDE = 3L
    private const val BC_TEXT = 1L
    private const val BC_CATEGORY = 2L
    private const val BC_OFFICIAL = 3L

    fun isCbor(raw: ByteArray): Boolean = raw.isNotEmpty() && raw[0] != '{'.code.toByte()

    private fun looksLikeHex(value: String): Boolean =
        value.isNotEmpty() && value.length % 2 == 0 &&
            value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    /** A node_id / packet_id as raw bytes when it is hex, else as text. */
    private fun idToCbor(value: String): CborValue =
        if (value == BROADCAST_DESTINATION) CborValue.Text(value)
        else if (looksLikeHex(value)) CborValue.Bytes(value.hexToBytes())
        else CborValue.Text(value)

    private fun idFromCbor(value: CborValue): String =
        when (value) {
            is CborValue.Bytes -> value.value.toHex()
            is CborValue.Text -> value.value
            else -> throw IllegalArgumentException("id must be bytes or text")
        }

    fun encodePacket(packet: RmpPacket): ByteArray {
        require(packet.ttlProof.size == TTL_PROOF_BYTES) {
            "packet has no ttl_proof to encode"
        }
        val map = cborMapOf(
            CborValue.IntVal(KEY_VERSION) to CborValue.IntVal(CBOR_VERSION.toLong()),
            CborValue.IntVal(KEY_TYPE) to CborValue.IntVal(packet.type.code.toLong()),
            CborValue.IntVal(KEY_PACKET_ID) to idToCbor(packet.packetId),
            CborValue.IntVal(KEY_ORIGIN_PUBKEY) to CborValue.Bytes(packet.originPubkey),
            CborValue.IntVal(KEY_DESTINATION) to idToCbor(packet.destination),
            CborValue.IntVal(KEY_TTL) to CborValue.IntVal(packet.ttl.toLong()),
            CborValue.IntVal(KEY_TIMESTAMP) to CborValue.IntVal(timestampToMicros(packet.timestamp)),
            CborValue.IntVal(KEY_PAYLOAD) to encodePayload(packet.type, packet.payload),
            CborValue.IntVal(KEY_SIGNATURE) to (packet.signature?.let { CborValue.Bytes(it) } ?: CborValue.Null),
            CborValue.IntVal(KEY_TTL_PROOF) to CborValue.Bytes(packet.ttlProof),
        )
        // Canonical: wire bytes depend on the logical packet alone,
        // not on the payload map's construction/decode order.
        return Cbor.encode(map, canonical = true)
    }

    fun decodePacket(raw: ByteArray): RmpPacket {
        val data = try {
            Cbor.decode(raw)
        } catch (e: Exception) {
            throw IllegalArgumentException("packet is not valid CBOR: ${e.message}", e)
        }
        if (data !is CborValue.Map) throw IllegalArgumentException("CBOR packet is not a map")
        val keys = data.entries.map { (it.first as? CborValue.IntVal)?.value }.toSet()
        if (keys != (1L..10L).toSet()) {
            // JS/Rust already reject unknown packet keys. Accepting
            // one here would relay a second, unsigned spelling of
            // the packet that those nodes drop (SPEC 2.2). Key 10
            // (ttl_proof) is required like the rest.
            throw IllegalArgumentException("CBOR packet keys must be exactly 1 through 10")
        }
        try {
            val version = (data.getInt(KEY_VERSION) as? CborValue.IntVal)?.value
                ?: throw IllegalArgumentException("missing version")
            if (version != CBOR_VERSION.toLong()) {
                throw IllegalArgumentException("unsupported CBOR packet version: $version")
            }
            val pktType = PacketType.fromCode(
                ((data.getInt(KEY_TYPE) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("missing type")).toIntExact("type"),
            )
            val packetId = idFromCbor(data.getInt(KEY_PACKET_ID) ?: throw IllegalArgumentException("missing packet_id"))
            val originPubkey = (data.getInt(KEY_ORIGIN_PUBKEY) as? CborValue.Bytes)?.value
                ?: throw IllegalArgumentException("origin_pubkey must be bytes")
            if (originPubkey.size != 32) throw IllegalArgumentException("origin_pubkey must be 32 raw bytes")
            val destination = idFromCbor(data.getInt(KEY_DESTINATION) ?: throw IllegalArgumentException("missing destination"))
            val ttl = ((data.getInt(KEY_TTL) as? CborValue.IntVal)?.value
                ?: throw IllegalArgumentException("missing ttl")).toIntExact("ttl")
            val timestamp = microsToTimestamp(
                (data.getInt(KEY_TIMESTAMP) as? CborValue.IntVal)?.value
                    ?: throw IllegalArgumentException("missing timestamp"),
            )
            val payload = decodePayload(pktType, data.getInt(KEY_PAYLOAD) ?: throw IllegalArgumentException("missing payload"))
            // The encoder always writes key 9 (null when unsigned);
            // a missing key is malformed, not a second spelling of
            // unsigned — the Python reference rejects it (SPEC 2.2).
            val signatureRaw = data.getInt(KEY_SIGNATURE)
                ?: throw IllegalArgumentException("missing signature")
            val signature = when (signatureRaw) {
                CborValue.Null -> null
                is CborValue.Bytes -> {
                    if (signatureRaw.value.size != 64) throw IllegalArgumentException("signature must be 64 raw bytes or null")
                    signatureRaw.value
                }
                else -> throw IllegalArgumentException("signature must be 64 raw bytes or null")
            }
            // Key 10 is the ttl_proof: exactly 16 raw bytes, like
            // the JSON spelling. A wrong type or length is
            // malformed, never an unproven packet.
            val ttlProof = (data.getInt(KEY_TTL_PROOF) as? CborValue.Bytes)?.value
                ?: throw IllegalArgumentException("ttl_proof must be bytes")
            if (ttlProof.size != TTL_PROOF_BYTES) {
                throw IllegalArgumentException("ttl_proof must be $TTL_PROOF_BYTES raw bytes")
            }
            // As in JSON: the proof must authenticate the TTL
            // against the packet_id commitment at decode time.
            if (!ttlProofValid(ttl, ttlProof, packetId)) {
                throw IllegalArgumentException("ttl_proof does not authenticate the ttl")
            }
            val origin = Crypto.nodeIdFromPublicKey(originPubkey)
            return RmpPacket(
                type = pktType,
                origin = origin,
                originPubkey = originPubkey,
                destination = destination,
                payload = payload,
                ttl = ttl,
                packetId = packetId,
                timestamp = timestamp,
                signature = signature,
                ttlProof = ttlProof,
            )
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("invalid CBOR packet: ${e.message}", e)
        }
    }

    // -- payloads ----------------------------------------------------------

    private fun encodePayload(type: PacketType, payload: Map<String, JsonValue>): CborValue {
        return when (type) {
            PacketType.TEXT -> {
                if (payload["encrypted"] == true) {
                    CborValue.Array(
                        listOf(
                            CborValue.Bytes((payload["ephemeral_pubkey"] as String).base64ToBytes()),
                            CborValue.Bytes((payload["nonce"] as String).base64ToBytes()),
                            CborValue.Bytes((payload["ciphertext"] as String).base64ToBytes()),
                        ),
                    )
                } else {
                    CborValue.Text(payload["text"] as? String ?: "")
                }
            }
            PacketType.LOCATION -> cborMapOf(
                CborValue.IntVal(LOC_LATITUDE) to jsonToCbor(payload["latitude"]),
                CborValue.IntVal(LOC_LONGITUDE) to jsonToCbor(payload["longitude"]),
                CborValue.IntVal(LOC_NOTE) to CborValue.Text(payload["note"] as? String ?: ""),
            )
            PacketType.SOS -> {
                if (payload.containsKey("latitude") && payload.containsKey("longitude")) {
                    cborMapOf(
                        CborValue.IntVal(SOS_TEXT) to CborValue.Text(payload["text"] as? String ?: ""),
                        CborValue.IntVal(SOS_LATITUDE) to jsonToCbor(payload["latitude"]),
                        CborValue.IntVal(SOS_LONGITUDE) to jsonToCbor(payload["longitude"]),
                    )
                } else {
                    CborValue.Text(payload["text"] as? String ?: "")
                }
            }
            PacketType.BROADCAST -> cborMapOf(
                CborValue.IntVal(BC_TEXT) to CborValue.Text(payload["text"] as? String ?: ""),
                CborValue.IntVal(BC_CATEGORY) to CborValue.Text(payload["category"] as? String ?: "alert"),
                CborValue.IntVal(BC_OFFICIAL) to CborValue.Bool(payload["official"] as? Boolean ?: false),
            )
            // PAYMENT_INTENT, ACK and anything else: the dict as-is.
            else -> jsonToCbor(payload)
        }
    }

    private fun decodePayload(type: PacketType, raw: CborValue): Map<String, JsonValue> {
        return when (type) {
            PacketType.TEXT -> {
                if (raw is CborValue.Array) {
                    // Exactly the three envelope items the encoder
                    // writes; extra items are ignored data, a second
                    // spelling both decoders reject (SPEC 2.2).
                    if (raw.items.size != 3) {
                        throw IllegalArgumentException("encrypted text envelope must have exactly 3 items")
                    }
                    linkedMapOf<String, JsonValue>(
                        "encrypted" to true,
                        "ephemeral_pubkey" to (raw.items[0] as CborValue.Bytes).value.toBase64(),
                        "nonce" to (raw.items[1] as CborValue.Bytes).value.toBase64(),
                        "ciphertext" to (raw.items[2] as CborValue.Bytes).value.toBase64(),
                    )
                } else {
                    linkedMapOf("encrypted" to false, "text" to (raw as CborValue.Text).value)
                }
            }
            PacketType.LOCATION -> {
                val map = raw as CborValue.Map
                linkedMapOf<String, JsonValue>(
                    "latitude" to cborToJson(map.getInt(LOC_LATITUDE)!!),
                    "longitude" to cborToJson(map.getInt(LOC_LONGITUDE)!!),
                    // A missing note defaults to ""; a present
                    // non-text note is malformed, never coerced to
                    // "" (SPEC section 2.2).
                    "note" to when (val note = map.getInt(LOC_NOTE)) {
                        null -> ""
                        is CborValue.Text -> note.value
                        else -> throw IllegalArgumentException("note is not a string")
                    },
                )
            }
            PacketType.SOS -> {
                if (raw is CborValue.Map) {
                    linkedMapOf<String, JsonValue>(
                        "text" to (raw.getInt(SOS_TEXT) as CborValue.Text).value,
                        "latitude" to cborToJson(raw.getInt(SOS_LATITUDE)!!),
                        "longitude" to cborToJson(raw.getInt(SOS_LONGITUDE)!!),
                    )
                } else {
                    linkedMapOf("text" to (raw as CborValue.Text).value)
                }
            }
            PacketType.BROADCAST -> {
                val map = raw as CborValue.Map
                linkedMapOf<String, JsonValue>(
                    "text" to (map.getInt(BC_TEXT) as CborValue.Text).value,
                    "category" to (map.getInt(BC_CATEGORY) as CborValue.Text).value,
                    "official" to (map.getInt(BC_OFFICIAL) as CborValue.Bool).value,
                )
            }
            else -> {
                if (raw is CborValue.Map) {
                    @Suppress("UNCHECKED_CAST")
                    cborToJson(raw) as Map<String, JsonValue>
                } else {
                    throw IllegalArgumentException("unexpected CBOR payload for ${type.wireName}: ${errorToken(raw.toString())}")
                }
            }
        }
    }

    // -- generic JSON <-> CBOR conversion (dict-as-is payloads) ------------

    /** A JSON value as a CBOR value (maps keep insertion order, floats stay float64). */
    fun jsonToCbor(value: JsonValue): CborValue {
        return when (value) {
            null -> CborValue.Null
            is Boolean -> CborValue.Bool(value)
            is Long -> CborValue.IntVal(value)
            is Int -> CborValue.IntVal(value.toLong())
            is Double -> CborValue.FloatVal(value)
            is Float -> CborValue.FloatVal(value.toDouble())
            is String -> CborValue.Text(value)
            is ByteArray -> CborValue.Bytes(value)
            is Map<*, *> -> {
                @Suppress("UNCHECKED_CAST")
                val map = value as Map<String, JsonValue>
                CborValue.Map(map.entries.map { (k, v) -> CborValue.Text(k) to jsonToCbor(v) })
            }
            is List<*> -> CborValue.Array(value.map { jsonToCbor(it) })
            else -> throw IllegalArgumentException("unsupported JSON value: ${value::class}")
        }
    }

    /** A CBOR value as a JSON value (int map keys become their decimal strings). */
    fun cborToJson(value: CborValue): JsonValue {
        return when (value) {
            CborValue.Null -> null
            is CborValue.Bool -> value.value
            is CborValue.IntVal -> value.value
            is CborValue.FloatVal -> value.value
            is CborValue.Bytes -> value.value
            is CborValue.Text -> value.value
            is CborValue.Array -> value.items.map { cborToJson(it) }
            is CborValue.Map -> {
                val map = LinkedHashMap<String, JsonValue>()
                for ((k, v) in value.entries) {
                    val key = when (k) {
                        is CborValue.Text -> k.value
                        is CborValue.IntVal -> k.value.toString()
                        else -> throw IllegalArgumentException("unsupported CBOR map key: ${errorToken(k.toString())}")
                    }
                    map[key] = cborToJson(v)
                }
                map
            }
        }
    }
}
