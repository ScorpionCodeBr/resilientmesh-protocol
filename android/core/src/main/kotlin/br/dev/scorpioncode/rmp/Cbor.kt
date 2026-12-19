package br.dev.scorpioncode.rmp

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import kotlin.math.pow

// ---------------------------------------------------------------------------
// Byte helpers shared by the wire modules.
// ---------------------------------------------------------------------------

/** Most characters of an untrusted token an error message echoes. */
internal const val MAX_ERROR_TOKEN_CHARACTERS = 64

/**
 * An untrusted token as an error message may echo it: whole at
 * [MAX_ERROR_TOKEN_CHARACTERS] characters or fewer, so a short
 * token's message is byte-identical to echoing it raw, and past
 * that the first 64 characters followed by
 * `... (<N> characters total)`. Without this a peer (or a hostile
 * store file) chose the length of the exception message -- a
 * duplicated store key of 2,000,000 characters was retained whole
 * in `PacketStore.lastLoadError`, measured on the JVM -- and every
 * log line and warning built from it paid that length again.
 * Characters are Unicode code points, so a surrogate pair is
 * never split at the boundary. Local paths, numbers and tokens
 * already capped before their message are not routed through
 * here.
 */
internal fun errorToken(token: String): String {
    val total = token.codePointCount(0, token.length)
    if (total <= MAX_ERROR_TOKEN_CHARACTERS) return token
    val end = token.offsetByCodePoints(0, MAX_ERROR_TOKEN_CHARACTERS)
    return token.substring(0, end) + "... ($total characters total)"
}

/** Lowercase hex of these bytes (like Python `bytes.hex()`). */
fun ByteArray.toHex(): String {
    val hex = CharArray(size * 2)
    val digits = "0123456789abcdef"
    for (i in indices) {
        val b = this[i].toInt() and 0xFF
        hex[i * 2] = digits[b ushr 4]
        hex[i * 2 + 1] = digits[b and 0x0F]
    }
    return hex.concatToString()
}

/** Inverse of [ByteArray.toHex]: even-length hex string to raw bytes. */
fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "hex string must have even length" }
    return ByteArray(length / 2) { i ->
        ((Character.digit(this[i * 2], 16) shl 4) + Character.digit(this[i * 2 + 1], 16)).toByte()
    }
}

/** Unsigned lexicographic comparison of two byte arrays. */
internal fun compareBytesUnsigned(a: ByteArray, b: ByteArray): Int {
    val n = minOf(a.size, b.size)
    for (i in 0 until n) {
        val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
        if (d != 0) return d
    }
    return a.size - b.size
}

// ---------------------------------------------------------------------------
// CBOR value model
// ---------------------------------------------------------------------------

/**
 * A decoded CBOR value. Maps keep their entries in wire order, so a
 * decoded packet re-encodes to the exact same bytes.
 */
sealed interface CborValue {
    data object Null : CborValue
    data class Bool(val value: Boolean) : CborValue
    data class IntVal(val value: Long) : CborValue
    data class FloatVal(val value: Double) : CborValue
    data class Bytes(val value: ByteArray) : CborValue {
        override fun equals(other: Any?): Boolean =
            other is Bytes && value.contentEquals(other.value)

        override fun hashCode(): Int = value.contentHashCode()
        override fun toString(): String = "Bytes(${value.toHex()})"
    }

    data class Text(val value: String) : CborValue
    data class Array(val items: List<CborValue>) : CborValue
    data class Map(val entries: List<Pair<CborValue, CborValue>>) : CborValue {
        /** Look up an entry by its key (int keys are compared by value). */
        fun get(key: CborValue): CborValue? =
            entries.firstOrNull { it.first == key }?.second

        fun getInt(key: Long): CborValue? = get(IntVal(key))
    }
}

/** Convenience: build a [CborValue.Map] from ordered key/value pairs. */
fun cborMapOf(vararg entries: Pair<CborValue, CborValue>): CborValue.Map =
    CborValue.Map(entries.toList())

/**
 * This wire integer as an [Int], or malformed input when it does not
 * fit. Frame fields arrive as [Long]s (CBOR) or [Number]s (JSON)
 * and were truncated through `toInt()` before their range checks,
 * so a value past 2^32 aliased a small valid one — a fragment
 * total of 2^32 + 1 passed as 1, a TTL of 2^32 + 5 as 5 — while
 * the Python reference range-checks the unbounded integer and
 * rejects the same frame. Every integer field of every frame
 * decoder goes through here, so out-of-range means rejected,
 * never aliased. Inference from the decoder contracts, not a
 * phone measurement.
 */
internal fun Long.toIntExact(field: String): Int {
    if (this < Int.MIN_VALUE.toLong() || this > Int.MAX_VALUE.toLong()) {
        throw IllegalArgumentException("$field out of range: $this")
    }
    return toInt()
}

/**
 * [toIntExact] for a JSON number: an integer in range, never a
 * float. A float spelling (`"ttl": 5.0`, `"version": 1.0`) is a
 * second spelling of the integer the encoder writes, and field
 * types are exact, never coerced (SPEC section 2.2) — the Python
 * reference rejects it too.
 */
internal fun Number.toIntExact(field: String): Int = when (this) {
    is Double, is Float ->
        throw IllegalArgumentException("$field is not an integer: $this")
    else -> toLong().toIntExact(field)
}

/** This JSON number as a [Long], or malformed input when not an integer. */
internal fun Number.toLongExact(field: String): Long = when (this) {
    is Double, is Float ->
        throw IllegalArgumentException("$field is not an integer: $this")
    else -> toLong()
}

/**
 * Exact key set of a control frame (SPEC section 6.3): the map's
 * keys must be exactly the integer keys the encoder writes —
 * [required], plus any of [optional] — with no extra, missing,
 * duplicated or non-integer key. The signature does not cover an
 * extra key, so tolerating one let a genuinely signed frame carry
 * unsigned padding (and a second spelling of the same frame) that
 * the other implementations reject.
 */
internal fun CborValue.Map.requireExactIntKeys(
    frame: String,
    required: IntRange,
    optional: IntRange? = null,
) {
    val keys = entries.map { entry ->
        (entry.first as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("$frame keys must be integers")
    }
    val allowed = (required.toSet() + (optional?.toSet() ?: emptySet()))
        .map { it.toLong() }.toSet()
    if (keys.size != keys.toSet().size ||
        !keys.containsAll(required.map { it.toLong() }) ||
        !allowed.containsAll(keys)
    ) {
        throw IllegalArgumentException(
            "$frame keys must be exactly $required" +
                (if (optional != null) " plus optional $optional" else "") +
                ", got ${errorToken(keys.toString())}",
        )
    }
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

/**
 * Minimal CBOR encoder, matching what Python `cbor2.dumps` produces:
 *
 * - integers in their shortest form;
 * - floats as float64 in normal mode (that is what `cbor2.dumps`
 *   does), and in the shortest exact form in canonical mode
 *   (float16, then float32, then float64 — what `cbor2.dumps(...,
 *   canonical=True)` does);
 * - maps in the given entry order in normal mode, and sorted in
 *   canonical order (shortest encoded key first, then bytewise) in
 *   canonical mode (RFC 7049 section 3.9).
 */
object Cbor {
    /**
     * Deepest nesting [decode] accepts. Wire frames are untrusted:
     * without a bound, a frame of repeated one-element arrays (a
     * Wi-Fi Direct frame can carry ~1 MB of them) recursed until
     * StackOverflowError — an Error, so the `catch (e: Exception)`
     * guards in every frame parser and `is*` check missed it and
     * the radio callback died. Real RMP frames nest a handful of
     * levels; 64 is generous headroom, not a protocol limit.
     */
    private const val MAX_DECODE_DEPTH = 64

    /**
     * Most container entries one frame may carry in total (SPEC
     * section 2.2): the sum over every map and array in the frame,
     * a map entry counting once, containers nested in keys or
     * values adding their own, strings and scalars not entries.
     * The largest frame any encoder here produces carries 20 (a
     * payment-intent packet), but payload extra fields from a
     * newer sender are tolerated, so this is generous headroom
     * like the depth bound, not a fit. Without it a ~1 MB map of
     * ~200,000 entries was materialized whole before any signature
     * was checked (measured Dec/2026, on the reference machine, not
     * a phone). Each container is charged its declared count at
     * its header, so the frame is refused before the contents that
     * cross the cap are built.
     */
    private const val MAX_FRAME_ENTRIES = 1_024

    fun encode(value: CborValue, canonical: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        writeValue(out, value, canonical)
        return out.toByteArray()
    }

    private fun writeHead(out: ByteArrayOutputStream, major: Int, value: Long) {
        val mt = major shl 5
        when {
            value < 24 -> out.write(mt or value.toInt())
            value <= 0xFF -> {
                out.write(mt or 24)
                out.write(value.toInt())
            }
            value <= 0xFFFF -> {
                out.write(mt or 25)
                out.write((value ushr 8).toInt())
                out.write(value.toInt())
            }
            value <= 0xFFFFFFFFL -> {
                out.write(mt or 26)
                for (shift in 24 downTo 0 step 8) out.write((value ushr shift).toInt())
            }
            else -> {
                out.write(mt or 27)
                for (shift in 56 downTo 0 step 8) out.write((value ushr shift).toInt())
            }
        }
    }

    private fun writeValue(out: ByteArrayOutputStream, value: CborValue, canonical: Boolean) {
        when (value) {
            CborValue.Null -> out.write(0xF6)
            is CborValue.Bool -> out.write(if (value.value) 0xF5 else 0xF4)
            is CborValue.IntVal -> {
                val v = value.value
                if (v >= 0) writeHead(out, 0, v) else writeHead(out, 1, -1 - v)
            }
            is CborValue.FloatVal -> writeFloat(out, value.value, canonical)
            is CborValue.Bytes -> {
                writeHead(out, 2, value.value.size.toLong())
                out.write(value.value)
            }
            is CborValue.Text -> {
                val bytes = value.value.toByteArray(Charsets.UTF_8)
                writeHead(out, 3, bytes.size.toLong())
                out.write(bytes)
            }
            is CborValue.Array -> {
                writeHead(out, 4, value.items.size.toLong())
                for (item in value.items) writeValue(out, item, canonical)
            }
            is CborValue.Map -> {
                writeHead(out, 5, value.entries.size.toLong())
                if (canonical) {
                    // Each key encoded once, then sorted on those
                    // bytes and written from them. The comparator
                    // used to re-encode both keys on every
                    // comparison -- a fresh stream and byte array
                    // per key per comparison, the same key encoded
                    // as many times as the sort touched it, then
                    // encoded once more to write it (measured
                    // Dec/2026 on the JVM, shared loaded machine,
                    // main-thread CPU over repeated runs, simulation
                    // only: a 1,024-entry text-key map -- the frame
                    // entry cap -- encoded canonically in roughly a
                    // third of the CPU, an int-key one in roughly
                    // two thirds, and an ordinary packet, whose maps
                    // are small, some 15-20% less).
                    // The order is the old one exactly -- shortest
                    // encoded key first, then bytewise unsigned,
                    // a stable sort so equal keys keep their given
                    // order -- and the bytes written are the
                    // encoder's own, so the output is unchanged; a
                    // test holds it against the re-encoding
                    // comparator as oracle.
                    val keyed = value.entries
                        .map { (k, v) -> encode(k, canonical = true) to v }
                        .sortedWith(Comparator { a, b ->
                            val byLength = a.first.size - b.first.size
                            if (byLength != 0) {
                                byLength
                            } else {
                                compareBytesUnsigned(a.first, b.first)
                            }
                        })
                    for ((k, v) in keyed) {
                        out.write(k)
                        writeValue(out, v, canonical = true)
                    }
                } else {
                    for ((k, v) in value.entries) {
                        writeValue(out, k, canonical = false)
                        writeValue(out, v, canonical = false)
                    }
                }
            }
        }
    }

    private fun writeFloat(out: ByteArrayOutputStream, value: Double, canonical: Boolean) {
        if (canonical) {
            // Shortest exact form, like cbor2 canonical mode.
            val half = doubleToHalfBits(value)
            if (half != null && halfToDouble(half) == value) {
                out.write(0xF9)
                out.write(half ushr 8)
                out.write(half)
                return
            }
            val f = value.toFloat()
            if (f.toDouble() == value) {
                out.write(0xFA)
                val bits = java.lang.Float.floatToIntBits(f)
                for (shift in 24 downTo 0 step 8) out.write(bits ushr shift)
                return
            }
        }
        out.write(0xFB)
        val bits = java.lang.Double.doubleToLongBits(value)
        for (shift in 56 downTo 0 step 8) out.write((bits ushr shift).toInt())
    }

    // -- float16 ---------------------------------------------------------

    /** Exact half-precision bits for `value`, or null when not exactly representable. */
    fun doubleToHalfBits(value: Double): Int? {
        if (value.isNaN()) return 0x7E00
        if (value.isInfinite()) return if (value > 0) 0x7C00 else 0xFC00
        if (value == 0.0) return if (value < 0.0 || (1.0 / value) == Double.NEGATIVE_INFINITY) 0x8000 else 0x0000
        val bits = java.lang.Double.doubleToLongBits(value)
        val sign = ((bits ushr 63) and 1).toInt()
        var exp = (((bits ushr 52) and 0x7FF).toInt()) - 1023
        var mant = bits and 0xFFFFFFFFFFFFFL
        if (exp > 15) return null // overflows half range
        if (exp < -24) return null // underflows to zero
        if (exp >= -14) {
            // Normal half: the 10-bit mantissa is the TOP 10 bits of
            // the double's 52-bit mantissa; exact only when the low
            // 42 bits are all zero.
            if (mant and 0x3FFFFFFFFFFL != 0L) return null
            val halfExp = exp + 15
            val halfMant = (mant ushr 42).toInt() and 0x3FF
            return (sign shl 15) or (halfExp shl 10) or halfMant
        }
        // Subnormal half: value = m * 2^-24 with m < 1024. The double
        // is (2^52 + mant) * 2^(exp-52), so m = fullMant >> (28-exp);
        // exact only when the dropped bits are all zero.
        val shiftAmount = 28 - exp // 43..52
        val fullMant = mant or (1L shl 52)
        val droppedMask = (1L shl shiftAmount) - 1
        if (fullMant and droppedMask != 0L) return null
        val halfMant = (fullMant ushr shiftAmount).toInt()
        return (sign shl 15) or halfMant
    }

    /** Half-precision bits back to a Double. */
    fun halfToDouble(bits: Int): Double {
        val sign = if (bits and 0x8000 != 0) -1.0 else 1.0
        val exp = (bits ushr 10) and 0x1F
        val frac = bits and 0x3FF
        return when (exp) {
            0 -> sign * frac * 2.0.pow(-24)
            31 -> if (frac == 0) sign * Double.POSITIVE_INFINITY else Double.NaN
            else -> sign * (1.0 + frac / 1024.0) * 2.0.pow(exp - 15)
        }
    }

    // -- decoder ---------------------------------------------------------

    fun decode(raw: ByteArray): CborValue {
        val reader = Reader(raw)
        val value = reader.readValue()
        if (reader.pos != raw.size) {
            throw IllegalArgumentException("trailing bytes after CBOR value")
        }
        return value
    }

    private class Reader(val bytes: ByteArray) {
        var pos = 0
        var entries = 0

        private fun readByte(): Int {
            if (pos >= bytes.size) throw IllegalArgumentException("unexpected end of CBOR data")
            return bytes[pos++].toInt() and 0xFF
        }

        /**
         * A CBOR text string, decoded as strict UTF-8. The lenient
         * `String(bytes, UTF_8)` replaces malformed sequences with
         * U+FFFD, so a text field carrying invalid UTF-8 read as a
         * replacement-character string here — and verified, when
         * the signer had signed that string — while the Python
         * reference rejected the same bytes as malformed. Invalid
         * UTF-8 in a text string is malformed input, never a
         * repaired string.
         */
        private fun decodeTextStrict(bytes: ByteArray): String =
            try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (e: CharacterCodingException) {
                throw IllegalArgumentException("CBOR text is not valid UTF-8", e)
            }

        private fun readBytes(n: Int): ByteArray {
            if (n < 0 || n > bytes.size - pos) {
                throw IllegalArgumentException("unexpected end of CBOR data")
            }
            return bytes.copyOfRange(pos, pos + n).also { pos += n }
        }

        /**
         * A declared length/count, checked against the bytes that
         * actually remain. Wire frames are untrusted: a 5-byte header
         * can declare a two-billion-element array, and trusting it
         * pre-allocated that list — OutOfMemoryError, an Error the
         * frame parsers' `catch (e: Exception)` guards miss, from a
         * frame smaller than a beacon. A length past 2^32 also
         * truncated through `toInt()` and aliased a small valid
         * length. Every element needs at least [bytesPerItem] bytes
         * on the wire (1 for bytes/text/array items, 2 for a map
         * entry), so a count beyond the remaining bytes is malformed
         * before anything is allocated.
         */
        private fun readCount(additional: Int, bytesPerItem: Int): Int {
            val count = readLength(additional)
            if (count > (bytes.size - pos) / bytesPerItem) {
                throw IllegalArgumentException(
                    "CBOR length $count exceeds the remaining data"
                )
            }
            return count.toInt()
        }

        /**
         * A map/array count, charged against [MAX_FRAME_ENTRIES]
         * at the header, before any of its contents decode. The
         * remaining-bytes check in [readCount] runs first, so a
         * declaration the frame cannot even hold is malformed for
         * that reason; either way it is malformed whole, as in the
         * other three decoders.
         */
        private fun readContainerCount(additional: Int, bytesPerItem: Int): Int {
            val count = readCount(additional, bytesPerItem)
            if (count > MAX_FRAME_ENTRIES - entries) {
                throw IllegalArgumentException(
                    "CBOR frame carries more than $MAX_FRAME_ENTRIES container entries"
                )
            }
            entries += count
            return count
        }

        private fun readLength(additional: Int): Long {
            return when {
                additional < 24 -> additional.toLong()
                additional == 24 -> readByte().toLong()
                additional == 25 -> {
                    val b = readBytes(2)
                    ((b[0].toInt() and 0xFF) shl 8 or (b[1].toInt() and 0xFF)).toLong()
                }
                additional == 26 -> {
                    val b = readBytes(4)
                    var v = 0L
                    for (x in b) v = (v shl 8) or (x.toInt() and 0xFF).toLong()
                    v
                }
                additional == 27 -> {
                    val b = readBytes(8)
                    var v = 0L
                    for (x in b) v = (v shl 8) or (x.toInt() and 0xFF).toLong()
                    if (v < 0) throw IllegalArgumentException("CBOR integer overflows Long")
                    v
                }
                else -> throw IllegalArgumentException("indefinite-length CBOR is not supported")
            }
        }

        fun readValue(depth: Int = 0): CborValue {
            if (depth > MAX_DECODE_DEPTH) {
                throw IllegalArgumentException(
                    "CBOR nesting deeper than $MAX_DECODE_DEPTH levels"
                )
            }
            val initial = readByte()
            val major = initial ushr 5
            val additional = initial and 0x1F
            return when (major) {
                0 -> CborValue.IntVal(readLength(additional))
                1 -> {
                    val n = readLength(additional)
                    CborValue.IntVal(-1 - n)
                }
                2 -> CborValue.Bytes(readBytes(readCount(additional, 1)))
                3 -> CborValue.Text(decodeTextStrict(readBytes(readCount(additional, 1))))
                4 -> {
                    val n = readContainerCount(additional, 1)
                    // Grow as elements actually decode, never
                    // pre-allocate the declared count: nested arrays
                    // each declaring ~the whole frame would otherwise
                    // hold one frame-sized list per nesting level.
                    val items = ArrayList<CborValue>()
                    repeat(n) { items.add(readValue(depth + 1)) }
                    CborValue.Array(items)
                }
                5 -> {
                    val n = readContainerCount(additional, 2)
                    val entries = ArrayList<Pair<CborValue, CborValue>>()
                    val seenKeys = HashSet<CborValue>()
                    repeat(n) {
                        val k = readValue(depth + 1)
                        // A repeated key makes the frame ambiguous:
                        // this decoder's lookups take the first entry,
                        // a dict-based decoder (the Python reference)
                        // keeps the last, so the same signed packet
                        // read TTL 5 here and TTL 0 there — one node
                        // relays what the other drops. Reject the
                        // frame instead of picking a side; the Python
                        // reference rejects it too
                        // (allow_duplicate_keys=False).
                        if (!seenKeys.add(k)) {
                            throw IllegalArgumentException("duplicate CBOR map key: ${errorToken(k.toString())}")
                        }
                        val v = readValue(depth + 1)
                        entries.add(k to v)
                    }
                    CborValue.Map(entries)
                }
                // A tag is a second spelling of the item it wraps:
                // ignoring it here meant a tagged TTL, text or
                // signature decoded and verified on this side while
                // the Python reference read a tagged value of a
                // different type and dropped the frame. No RMP frame
                // carries a tag, so a tagged item is malformed.
                6 -> throw IllegalArgumentException("CBOR tags are not supported")
                7 -> when (additional) {
                    20 -> CborValue.Bool(false)
                    21 -> CborValue.Bool(true)
                    22 -> CborValue.Null
                    // 23 is "undefined": it used to read as null, so
                    // an undefined signature key was a second
                    // spelling of unsigned here and a value of a
                    // different type in the Python reference. Only
                    // false/true/null are well-formed simple values.
                    25 -> {
                        val b = readBytes(2)
                        val bits = (b[0].toInt() and 0xFF shl 8) or (b[1].toInt() and 0xFF)
                        CborValue.FloatVal(halfToDouble(bits))
                    }
                    26 -> {
                        val b = readBytes(4)
                        var bits = 0
                        for (x in b) bits = (bits shl 8) or (x.toInt() and 0xFF)
                        CborValue.FloatVal(java.lang.Float.intBitsToFloat(bits).toDouble())
                    }
                    27 -> {
                        val b = readBytes(8)
                        var bits = 0L
                        for (x in b) bits = (bits shl 8) or (x.toInt() and 0xFF).toLong()
                        CborValue.FloatVal(java.lang.Double.longBitsToDouble(bits))
                    }
                    else -> throw IllegalArgumentException("unsupported CBOR simple value: $additional")
                }
                else -> throw IllegalArgumentException("invalid CBOR major type: $major")
            }
        }
    }
}
