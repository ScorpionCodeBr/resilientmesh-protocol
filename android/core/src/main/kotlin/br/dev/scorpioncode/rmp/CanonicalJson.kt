package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// Canonical JSON: exactly what Python produces with
// `json.dumps(fields, sort_keys=True, separators=(",", ":"))`
// (ensure_ascii=True, the default). Packet signatures are computed over
// these bytes, so any difference breaks cross-language verification.
// ---------------------------------------------------------------------------

/** The JSON value model used by packets and test vectors. */
typealias JsonValue = Any?

object CanonicalJson {

    /**
     * Canonical JSON: keys sorted (by Unicode code point), compact
     * separators (`,` and `:`), no spaces, non-ASCII escaped as
     * `\uXXXX` (with surrogate pairs above U+FFFF).
     *
     * Values: null, Boolean, Long/Int, Double/Float (Python repr),
     * String, Map<String, *> (keys sorted), List<*>.
     */
    fun dumps(value: JsonValue): String {
        val out = StringBuilder()
        writeValue(out, value, compact = true)
        return out.toString()
    }

    /**
     * Plain JSON like Python's default `json.dumps(obj, sort_keys=True)`:
     * sorted keys, separators (", ", ": ") — with spaces. That is the
     * JSON v1 packet wire encoding (`Packet.to_bytes` in Python).
     */
    fun dumpsSpaced(value: JsonValue): String {
        val out = StringBuilder()
        writeValue(out, value, compact = false)
        return out.toString()
    }

    private fun writeValue(out: StringBuilder, value: JsonValue, compact: Boolean) {
        when (value) {
            null -> out.append("null")
            is Boolean -> out.append(if (value) "true" else "false")
            is Long -> out.append(value.toString())
            is Int -> out.append(value.toString())
            is Double -> out.append(pythonFloatRepr(value))
            is Float -> out.append(pythonFloatRepr(value.toDouble()))
            is String -> writeString(out, value)
            is ByteArray -> throw IllegalArgumentException("raw bytes have no JSON form")
            is Map<*, *> -> {
                @Suppress("UNCHECKED_CAST")
                val map = value as Map<String, JsonValue>
                val keys = map.keys.sortedWith(::compareCodePoints)
                out.append('{')
                keys.forEachIndexed { i, key ->
                    if (i > 0) out.append(if (compact) "," else ", ")
                    writeString(out, key)
                    out.append(if (compact) ":" else ": ")
                    writeValue(out, map[key], compact)
                }
                out.append('}')
            }
            is List<*> -> {
                out.append('[')
                value.forEachIndexed { i, item ->
                    if (i > 0) out.append(if (compact) "," else ", ")
                    writeValue(out, item, compact)
                }
                out.append(']')
            }
            else -> throw IllegalArgumentException("unsupported JSON value: ${value::class}")
        }
    }

    /** Escape a string exactly like Python's `json.dumps(..., ensure_ascii=True)`. */
    fun writeString(out: StringBuilder, value: String) {
        out.append('"')
        var i = 0
        while (i < value.length) {
            val cp = value.codePointAt(i)
            i += Character.charCount(cp)
            when (cp) {
                '"'.code -> out.append("\\\"")
                '\\'.code -> out.append("\\\\")
                '\n'.code -> out.append("\\n")
                '\r'.code -> out.append("\\r")
                '\t'.code -> out.append("\\t")
                0x08 -> out.append("\\b")
                0x0C -> out.append("\\f")
                else -> {
                    if (cp < 0x20 || cp >= 0x7F) {
                        if (cp > 0xFFFF) {
                            // Surrogate pair, each half as \uXXXX.
                            val high = Character.highSurrogate(cp)
                            val low = Character.lowSurrogate(cp)
                            out.append("\\u").append(high.code.toString(16).padStart(4, '0'))
                            out.append("\\u").append(low.code.toString(16).padStart(4, '0'))
                        } else {
                            out.append("\\u").append(cp.toString(16).padStart(4, '0'))
                        }
                    } else {
                        out.appendCodePoint(cp)
                    }
                }
            }
        }
        out.append('"')
    }

    /**
     * Python `repr(float)`: the shortest decimal that round-trips,
     * fixed notation when -4 <= exponent < 16, scientific otherwise,
     * with a two-digit exponent and no ".0" in the mantissa of the
     * scientific form (`1e+16`, `1.5e-05`, `1000000000000000.0`).
     *
     * The shortest digits are found the way CPython's dtoa does it:
     * round the exact binary value to 1, 2, 3, ... significant digits
     * until the result parses back to the same double. Java's
     * `Double.toString` is NOT used for the digits: it disagrees with
     * CPython in corners (e.g. the smallest subnormal is "4.9E-324"
     * in Java but "5e-324" in Python).
     */
    fun pythonFloatRepr(value: Double): String {
        if (value.isNaN()) return "NaN"
        if (value.isInfinite()) return if (value > 0) "Infinity" else "-Infinity"
        if (value == 0.0) {
            return if (java.lang.Double.doubleToRawLongBits(value) < 0) "-0.0" else "0.0"
        }
        val negative = value < 0.0
        val absValue = kotlin.math.abs(value)
        // Shortest digits that round-trip: try 1..17 significant digits.
        var digits = ""
        var e = 0
        val exact = java.math.BigDecimal(absValue)
        for (precision in 1..17) {
            val rounded = exact.round(
                java.math.MathContext(precision, java.math.RoundingMode.HALF_EVEN),
            ).stripTrailingZeros()
            if (java.lang.Double.parseDouble(rounded.toPlainString()) == absValue) {
                digits = rounded.unscaledValue().toString()
                // value = digits * 10^(-scale); e is the exponent in
                // value = digits[0].digits[1:] * 10^e.
                e = (digits.length - 1) - rounded.scale()
                break
            }
        }
        require(digits.isNotEmpty()) { "no shortest repr found for $value" }
        val body = if (e in -4..15) {
            // Fixed notation.
            when {
                e >= digits.length - 1 -> {
                    digits + "0".repeat(e - digits.length + 1) + ".0"
                }
                e >= 0 -> {
                    digits.substring(0, e + 1) + "." + digits.substring(e + 1)
                }
                else -> "0." + "0".repeat(-e - 1) + digits
            }
        } else {
            // Scientific notation: mantissa without ".0", two-digit exponent.
            val mant = if (digits.length > 1) digits[0] + "." + digits.substring(1) else digits
            val sign = if (e >= 0) "+" else "-"
            val expDigits = kotlin.math.abs(e).toString().padStart(2, '0')
            "$mant" + "e" + sign + expDigits
        }
        return if (negative) "-$body" else body
    }
}

/**
 * Compare two strings by Unicode code point (like Python's string
 * sort), walking both in place. This is the comparator behind
 * every canonical-JSON key sort and the store file's key sort, and
 * it used to materialize both strings' whole code-point arrays on
 * every comparison -- a stream and an int array per key per
 * comparison, for keys that usually differ in their first
 * characters (measured Dec/2026 on the JVM, shared loaded
 * machine, main-thread CPU over repeated runs, simulation
 * only: sorting a full queue's 500 store keys took roughly a
 * quarter of the CPU, and spelling an ordinary packet dict,
 * whose maps are small, roughly a third less).
 * The verdict is the old one exactly, sign and magnitude: the
 * first differing code points' difference, else the code-point
 * counts' difference. `codePointAt` reads an unpaired surrogate
 * as itself, as the code-point stream did, so even ill-formed
 * strings order as before; a test holds this against the array
 * form as oracle.
 */
fun compareCodePoints(a: String, b: String): Int {
    var i = 0
    var j = 0
    while (i < a.length && j < b.length) {
        val ac = a.codePointAt(i)
        val bc = b.codePointAt(j)
        if (ac != bc) return ac - bc
        i += Character.charCount(ac)
        j += Character.charCount(bc)
    }
    // One string is a code-point prefix of the other: the old
    // counts' difference, so count only what remains.
    var rest = 0
    while (i < a.length) {
        i += Character.charCount(a.codePointAt(i))
        rest += 1
    }
    while (j < b.length) {
        j += Character.charCount(b.codePointAt(j))
        rest -= 1
    }
    return rest
}

// ---------------------------------------------------------------------------
// Minimal JSON parser (for JSON v1 packets and test vectors).
// ---------------------------------------------------------------------------

/**
 * A parse aborted at an entry cap ([JsonParser.parseWithEntryCaps]):
 * [topLevel] when the top-level member cap tripped, the total
 * container-entry cap otherwise, [cap] the cap itself. Only that
 * the input carries more than [cap] is known -- the parse stopped
 * at the first entry past it, so no total is claimed. Apart from
 * [IllegalArgumentException] on purpose: over a cap is not
 * malformed, and the one caller treats the two differently.
 */
internal class JsonEntryCapExceeded(val topLevel: Boolean, val cap: Long) :
    Exception(
        if (topLevel) {
            "more than $cap top-level entries, past the $cap-entry top-level load cap"
        } else {
            "more than $cap container entries in total, past the $cap-entry total load cap"
        }
    )

/**
 * A small JSON parser: objects (keys in wire order), arrays, strings
 * (with `\uXXXX` escapes and surrogate pairs), numbers (integer form
 * -> Long, otherwise -> Double), true/false/null. Throws
 * [IllegalArgumentException] on malformed input.
 */
object JsonParser {
    /**
     * Deepest nesting [parse] accepts. JSON packets arrive from
     * untrusted peers: without a bound, a packet whose payload is
     * tens of thousands of nested arrays recursed until
     * StackOverflowError — an Error, so the packet parser's
     * `catch (e: Exception)` missed it and the radio callback
     * died. Real RMP packets nest a handful of levels; 64 is
     * generous headroom, not a protocol limit.
     */
    private const val MAX_PARSE_DEPTH = 64

    /**
     * Most container entries one JSON packet may carry in total
     * (SPEC section 2.2) -- the same 1,024 as the CBOR frame cap,
     * counted the same way: an object member once (key and value
     * together), an array item once, nested containers adding
     * their own, strings and scalars not entries however long.
     * The largest JSON packet any encoder here produces carries
     * 21, but payload extra fields from a newer sender are
     * tolerated, so this is generous headroom. Without it the
     * 1,000,000-byte packet cap still admitted hundreds of
     * thousands of entries, materialized whole before any
     * signature was checked (measured Dec/2026, on the reference
     * machine, not a phone). Wire packet only: the
     * store-and-forward file legitimately holds hundreds of
     * packets, so it parses under its own far larger caps
     * ([parseWithEntryCaps]), never this one.
     */
    const val MAX_PACKET_ENTRIES = 1_024

    fun parse(text: String, maxEntries: Int? = null): JsonValue =
        run(Parser(text, maxEntries))

    /**
     * [parse] with two caps enforced inside the parse, for the
     * store file and nothing else: at most [maxTopLevelMembers]
     * members in a top-level object, and at most
     * [maxTotalEntries] container entries in total -- every
     * object member and array item at every level, the top level
     * included, counted exactly as [MAX_PACKET_ENTRIES] counts.
     * Inside, not after: a cap checked on the finished value
     * would pay the whole hostile parse first, which is the cost
     * being bounded, so the parse aborts at the first entry past
     * a cap, before that entry is built. Entries are charged as
     * encountered, so a repeated key counts toward both caps
     * even though a duplicate within them still rejects the
     * input as malformed, exactly as [parse] always did. Past a
     * cap this throws [JsonEntryCapExceeded], deliberately not
     * the [IllegalArgumentException] malformed input throws: an
     * over-cap file is not known corrupt, and the store refuses
     * it intact instead of quarantining it. Long caps, so a cap
     * derived from a large Int configuration cannot overflow.
     * The wire path never calls this and is unchanged.
     */
    internal fun parseWithEntryCaps(
        text: String,
        maxTopLevelMembers: Long,
        maxTotalEntries: Long,
    ): JsonValue = run(Parser(text, null, maxTopLevelMembers, maxTotalEntries))

    private fun run(parser: Parser): JsonValue {
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (parser.pos != parser.text.length) {
            throw IllegalArgumentException("trailing characters after JSON value")
        }
        return value
    }

    private class Parser(
        val text: String,
        val maxEntries: Int?,
        val maxTopLevelMembers: Long? = null,
        val maxTotalEntries: Long? = null,
    ) {
        var pos = 0
        // Long, like the caps they are held against: the counts
        // themselves can never wrap under a cap.
        var entries = 0L
        var topLevelMembers = 0L

        /** One container entry starting, charged before it is
         * built -- and before its key is even read, so repeated
         * keys count as encountered (see [parseWithEntryCaps]).
         * The top-level cap is judged first when one entry
         * crosses both, so the refusal names the tighter fact. */
        fun chargeEntry(topLevelMember: Boolean = false) {
            if (topLevelMember) {
                topLevelMembers++
                maxTopLevelMembers?.let { cap ->
                    if (topLevelMembers > cap) {
                        throw JsonEntryCapExceeded(topLevel = true, cap = cap)
                    }
                }
            }
            entries++
            maxTotalEntries?.let { cap ->
                if (entries > cap) {
                    throw JsonEntryCapExceeded(topLevel = false, cap = cap)
                }
            }
            if (maxEntries != null && entries > maxEntries) {
                throw IllegalArgumentException(
                    "JSON packet carries more than $maxEntries container entries"
                )
            }
        }

        fun skipWhitespace() {
            while (pos < text.length && text[pos] in " \t\n\r") pos++
        }

        fun parseValue(depth: Int = 0): JsonValue {
            if (depth > MAX_PARSE_DEPTH) {
                throw IllegalArgumentException(
                    "JSON nesting deeper than $MAX_PARSE_DEPTH levels"
                )
            }
            skipWhitespace()
            if (pos >= text.length) throw IllegalArgumentException("unexpected end of JSON input")
            return when (val c = text[pos]) {
                '{' -> parseObject(depth)
                '[' -> parseArray(depth)
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("unexpected character '$c' at $pos")
            }
        }

        private fun parseLiteral(word: String, value: JsonValue): JsonValue {
            if (!text.startsWith(word, pos)) throw IllegalArgumentException("invalid literal at $pos")
            pos += word.length
            return value
        }

        private fun parseObject(depth: Int): LinkedHashMap<String, JsonValue> {
            pos++ // '{'
            val map = LinkedHashMap<String, JsonValue>()
            skipWhitespace()
            if (pos < text.length && text[pos] == '}') {
                pos++
                return map
            }
            while (true) {
                // Depth 0 is the root value alone, so only its
                // members charge the top-level cap.
                chargeEntry(topLevelMember = depth == 0)
                skipWhitespace()
                val key = parseString()
                skipWhitespace()
                if (pos >= text.length || text[pos] != ':') {
                    throw IllegalArgumentException("expected ':' in object at $pos")
                }
                pos++
                val value = parseValue(depth + 1)
                // A repeated key is ambiguous: JSON parsers disagree
                // on whether the first or the last entry wins, so the
                // same signed packet once read TTL 5 under one
                // convention and TTL 0 under the other (TTL is not
                // signed, so the signature verified either way) —
                // the JSON twin of the duplicate CBOR map-key rule
                // (SPEC section 2.2). Rejecting the frame is the only
                // reading every implementation shares, at any
                // nesting level.
                if (map.containsKey(key)) {
                    throw IllegalArgumentException("duplicate JSON key: ${errorToken(key)}")
                }
                map[key] = value
                skipWhitespace()
                when {
                    pos < text.length && text[pos] == ',' -> pos++
                    pos < text.length && text[pos] == '}' -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("expected ',' or '}' in object at $pos")
                }
            }
        }

        private fun parseArray(depth: Int): List<JsonValue> {
            pos++ // '['
            val list = ArrayList<JsonValue>()
            skipWhitespace()
            if (pos < text.length && text[pos] == ']') {
                pos++
                return list
            }
            while (true) {
                chargeEntry()
                list.add(parseValue(depth + 1))
                skipWhitespace()
                when {
                    pos < text.length && text[pos] == ',' -> pos++
                    pos < text.length && text[pos] == ']' -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("expected ',' or ']' in array at $pos")
                }
            }
        }

        private fun parseString(): String {
            if (pos >= text.length || text[pos] != '"') {
                throw IllegalArgumentException("expected string at $pos")
            }
            pos++
            val out = StringBuilder()
            while (pos < text.length) {
                val c = text[pos++]
                when (c) {
                    '"' -> return out.toString()
                    '\\' -> {
                        if (pos >= text.length) break
                        when (val esc = text[pos++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                val cp = readHex4()
                                if (Character.isHighSurrogate(cp.toChar()) &&
                                    pos + 1 < text.length && text[pos] == '\\' && text[pos + 1] == 'u'
                                ) {
                                    pos += 2
                                    val low = readHex4()
                                    out.appendCodePoint(Character.toCodePoint(cp.toChar(), low.toChar()))
                                } else {
                                    out.append(cp.toChar())
                                }
                            }
                            else -> throw IllegalArgumentException("invalid escape '\\$esc' at ${pos - 1}")
                        }
                    }
                    else -> out.append(c)
                }
            }
            throw IllegalArgumentException("unterminated string")
        }

        private fun readHex4(): Int {
            if (pos + 4 > text.length) throw IllegalArgumentException("bad \\u escape")
            val hex = text.substring(pos, pos + 4)
            pos += 4
            return hex.toIntOrNull(16)
                ?: throw IllegalArgumentException("bad \\u escape: $hex")
        }

        private fun parseNumber(): JsonValue {
            val start = pos
            if (pos < text.length && text[pos] == '-') pos++
            while (pos < text.length && text[pos] in '0'..'9') pos++
            var isFloat = false
            if (pos < text.length && text[pos] == '.') {
                isFloat = true
                pos++
                while (pos < text.length && text[pos] in '0'..'9') pos++
            }
            if (pos < text.length && (text[pos] == 'e' || text[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < text.length && (text[pos] == '+' || text[pos] == '-')) pos++
                while (pos < text.length && text[pos] in '0'..'9') pos++
            }
            val raw = text.substring(start, pos)
            if (!isFloat) {
                raw.toLongOrNull()?.let { return it }
            }
            return raw.toDoubleOrNull()
                ?: throw IllegalArgumentException("invalid number: ${errorToken(raw)}")
        }
    }
}
