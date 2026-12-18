package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CanonicalJsonTest {

    @Test
    fun `keys are sorted and separators are compact`() {
        val fields = linkedMapOf<String, JsonValue>(
            "type" to "TEXT",
            "packet_id" to "aa",
            "payload" to linkedMapOf<String, JsonValue>("text" to "hi", "encrypted" to false),
        )
        assertEquals(
            """{"packet_id":"aa","payload":{"encrypted":false,"text":"hi"},"type":"TEXT"}""",
            CanonicalJson.dumps(fields),
        )
    }

    @Test
    fun `spaced form matches python json dumps with default separators`() {
        val fields = linkedMapOf<String, JsonValue>("b" to 1L, "a" to "x")
        assertEquals("""{"a": "x", "b": 1}""", CanonicalJson.dumpsSpaced(fields))
    }

    @Test
    fun `non-ascii is escaped as uXXXX with surrogate pairs`() {
        assertEquals("\"\\u00e9\"", CanonicalJson.dumps("é"))
        assertEquals("\"\\ud83c\\udf89\"", CanonicalJson.dumps("🎉"))
        assertEquals(
            "\"Ol\\u00e1, mundo! \\ud83c\\udf89\"",
            CanonicalJson.dumps("Olá, mundo! 🎉"),
        )
        // DEL (0x7f) is escaped too, like Python ensure_ascii.
        assertEquals("\"\\u007f\"", CanonicalJson.dumps("\u007f"))
    }

    @Test
    fun `control characters and quotes are escaped`() {
        assertEquals("\"a\\nb\\t\\\"c\\\\d\"", CanonicalJson.dumps("a\nb\t\"c\\d"))
        assertEquals("\"\\u0001\\u001f\"", CanonicalJson.dumps("\u0001\u001f"))
        assertEquals("\"\\b\\f\\r\"", CanonicalJson.dumps("\b\u000c\r"))
    }

    @Test
    fun `python float repr matches cpython exactly`() {
        // Values verified against CPython 3.12 json.dumps / repr.
        val cases = mapOf(
            1.0 to "1.0",
            1.5 to "1.5",
            0.1 to "0.1",
            0.0 to "0.0",
            -0.0 to "-0.0",
            100.0 to "100.0",
            123456789.0 to "123456789.0",
            1765123456.789 to "1765123456.789",
            1e15 to "1000000000000000.0",
            1e16 to "1e+16",
            1.5e16 to "1.5e+16",
            1.5e-5 to "1.5e-05",
            0.0001 to "0.0001",
            0.00001 to "1e-05",
            1e-7 to "1e-07",
            123.456 to "123.456",
            -15.7801 to "-15.7801",
            5e-324 to "5e-324",
            1.7976931348623157e308 to "1.7976931348623157e+308",
            2.5 to "2.5",
            1e7 to "10000000.0",
            1796123456.789 to "1796123456.789",
        )
        for ((value, expected) in cases) {
            assertEquals(expected, CanonicalJson.pythonFloatRepr(value), "repr($value)")
            assertEquals(expected, CanonicalJson.dumps(value), "dumps($value)")
        }
        assertEquals("NaN", CanonicalJson.pythonFloatRepr(Double.NaN))
        assertEquals("Infinity", CanonicalJson.pythonFloatRepr(Double.POSITIVE_INFINITY))
        assertEquals("-Infinity", CanonicalJson.pythonFloatRepr(Double.NEGATIVE_INFINITY))
    }

    @Test
    fun `nested values and nulls`() {
        val value = linkedMapOf<String, JsonValue>(
            "a" to listOf(1L, 2.5, null, true, "x"),
            "b" to linkedMapOf<String, JsonValue>("c" to null),
        )
        assertEquals("""{"a":[1,2.5,null,true,"x"],"b":{"c":null}}""", CanonicalJson.dumps(value))
    }

    @Test
    fun `raw bytes have no json form`() {
        assertThrows(IllegalArgumentException::class.java) {
            CanonicalJson.dumps(byteArrayOf(1, 2, 3))
        }
    }

    @Test
    fun `json parser round trips canonical output`() {
        val original = linkedMapOf<String, JsonValue>(
            "type" to "TEXT",
            "payload" to linkedMapOf<String, JsonValue>(
                "text" to "Olá 🎉",
                "latitude" to -15.7801,
                "amount" to 1500L,
                "nothing" to null,
                "tags" to listOf("a", "b"),
            ),
            "timestamp" to "2026-12-07T12:00:00.123456+00:00",
        )
        val text = CanonicalJson.dumps(original)
        val parsed = JsonParser.parse(text)
        assertEquals(original, parsed)
        // The parser keeps int vs float apart.
        val payload = (parsed as Map<*, *>)["payload"] as Map<*, *>
        assertEquals(1500L, payload["amount"])
        assertEquals(-15.7801, payload["latitude"])
    }

    @Test
    fun `json parser handles escapes and surrogate pairs`() {
        val parsed = JsonParser.parse("""{"a": "é🎉\n\t\"x\""}""")
        assertEquals("é🎉\n\t\"x\"", (parsed as Map<*, *>)["a"])
        assertEquals("A", JsonParser.parse("\"\\u0041\""))
    }

    @Test
    fun `json parser rejects malformed input`() {
        assertThrows(IllegalArgumentException::class.java) { JsonParser.parse("{") }
        assertThrows(IllegalArgumentException::class.java) { JsonParser.parse("{\"a\": }") }
        assertThrows(IllegalArgumentException::class.java) { JsonParser.parse("[1, 2") }
        assertThrows(IllegalArgumentException::class.java) { JsonParser.parse("{\"a\": 1} extra") }
        // Nesting deep enough to overflow the stack is malformed
        // input, not a StackOverflowError escaping the packet parser.
        val nested = "{\"x\":" + "[".repeat(10_000) + "]".repeat(10_000) + "}"
        assertThrows(IllegalArgumentException::class.java) { JsonParser.parse(nested) }
    }

    @Test
    fun `json parser rejects duplicate keys instead of picking a side`() {
        // Parsers disagree on first-vs-last wins, so a signed packet
        // with a second "ttl" entry read TTL 5 under one convention
        // and TTL 0 under the other, signature verifying either way
        // (TTL is not signed). Malformed input, like a duplicate
        // CBOR map key — nested objects included.
        assertThrows(IllegalArgumentException::class.java) {
            JsonParser.parse("""{"ttl": 0, "ttl": 5}""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            JsonParser.parse("""{"payload": {"text": "evil", "text": "hi"}}""")
        }
    }

    @Test
    fun `json packet entry cap exact boundary`() {
        // SPEC 2.2: the same 1,024 and counting as the CBOR frame
        // cap -- an object member once, nested containers adding
        // their own, strings not entries however structural-looking.
        // The largest real JSON packet carries 21; without the cap a
        // ~1 MB packet of ~450,000 items was built whole before any
        // signature was checked. Wire packet only: the plain parse
        // stays uncapped, and the store file passes its own far
        // larger caps (StoreEntryCapsTest). The same constructed
        // cases run in Python (tests/test_json_entry_cap.py),
        // JavaScript and Rust.
        val cap = 1_024 // SPEC 2.2, spelled out: the test is the oracle
        fun zeros(n: Int) = "[" + List(n) { "0" }.joinToString(",") + "]"
        fun obj(n: Int) =
            "{" + (0 until n).joinToString(",") { "\"k$it\":0" } + "}"
        val junk = "\"" + ",[{\\\"\\\\,:}]".repeat(10_000) + "\""
        val atCap = listOf(
            zeros(cap),
            obj(cap),
            "[${zeros(511)},${zeros(511)}]", // 2 + 511 + 511
            "{\"a\":${zeros(cap - 1)}}",
            "[" + List(cap) { "[]" }.joinToString(",") + "]",
            "[$junk,\"${"a".repeat(100_000)}\"]",
        )
        for (text in atCap) {
            assertNotNull(JsonParser.parse(text, cap))
        }
        val pastCap = listOf(
            zeros(cap + 1),
            obj(cap + 1),
            "[${zeros(511)},${zeros(512)}]",
            "{\"a\":${zeros(cap)}}",
            "[" + List(cap + 1) { "[]" }.joinToString(",") + "]",
            "[" + List(100) { zeros(100) }.joinToString(",") + "]", // 10,100
        )
        for (text in pastCap) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                JsonParser.parse(text, cap)
            }
            assertTrue(
                error.message!!.contains("1024 container entries"), error.message
            )
        }
        // The wire door itself, and the plain parse uncapped.
        val wire = assertThrows(IllegalArgumentException::class.java) {
            RmpPacket.fromJsonBytes(obj(cap + 1).toByteArray(Charsets.UTF_8))
        }
        assertTrue(
            wire.message!!.contains("1024 container entries"), wire.message
        )
        assertEquals(
            5_000, (JsonParser.parse(obj(5_000)) as Map<*, *>).size
        )
    }

    @Test
    fun `timestamps convert to micros and back`() {
        assertEquals(1_795_996_800_000_000L, timestampToMicros("2026-11-30T00:00:00+00:00"))
        assertEquals("2026-12-07T12:00:00+00:00", microsToTimestamp(timestampToMicros("2026-12-07T12:00:00+00:00")))
        assertEquals(
            "2026-12-07T12:00:00.123456+00:00",
            microsToTimestamp(timestampToMicros("2026-12-07T12:00:00.123456+00:00")),
        )
        // No fractional part when the microsecond is zero (like Python isoformat).
        assertEquals("2026-12-07T12:00:00+00:00", microsToTimestamp(1_796_644_800_000_000L))
    }
}
