package br.dev.scorpioncode.rmp

import java.nio.file.Files
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

// Untrusted tokens in error messages are echoed whole at 64
// characters or fewer -- the message is byte-identical to the raw
// echo -- and past that as the first 64 characters plus
// "... (<N> characters total)". Expected messages below are
// written by hand from that rule (characters are Unicode code
// points), never derived by calling the helper under test.
class ErrorTokenTest {

    private fun messageOf(block: () -> Unit): String =
        assertThrows(IllegalArgumentException::class.java) { block() }.message!!

    @Test
    fun `unknown packet type short token message is unchanged`() {
        assertEquals(
            "unknown packet type: PIGEON",
            messageOf { PacketType.fromWireName("PIGEON") },
        )
    }

    @Test
    fun `unknown packet type at 64 characters is whole and at 65 is truncated`() {
        assertEquals(
            "unknown packet type: " + "X".repeat(64),
            messageOf { PacketType.fromWireName("X".repeat(64)) },
        )
        assertEquals(
            "unknown packet type: " + "X".repeat(64) + "... (65 characters total)",
            messageOf { PacketType.fromWireName("X".repeat(65)) },
        )
    }

    @Test
    fun `unknown packet type long token is truncated with its exact total`() {
        assertEquals(
            "unknown packet type: " + "X".repeat(64) + "... (100000 characters total)",
            messageOf { PacketType.fromWireName("X".repeat(100_000)) },
        )
    }

    @Test
    fun `truncation counts code points and never splits a surrogate pair`() {
        // 63 letters, one astral character (a surrogate pair) and
        // one more letter: 65 code points, and the first 64 end
        // with the whole pair, not half of it.
        val token = "a".repeat(63) + "😀" + "b"
        assertEquals(
            "unknown packet type: " + "a".repeat(63) + "😀... (65 characters total)",
            messageOf { PacketType.fromWireName(token) },
        )
        // 64 astral characters are 64 characters, not 128: whole.
        assertEquals(
            "unknown packet type: " + "😀".repeat(64),
            messageOf { PacketType.fromWireName("😀".repeat(64)) },
        )
    }

    @Test
    fun `duplicate JSON key short unchanged and long truncated`() {
        assertEquals(
            "duplicate JSON key: ttl",
            messageOf { JsonParser.parse("""{"ttl":1,"ttl":2}""") },
        )
        val key = "k".repeat(5_000)
        assertEquals(
            "duplicate JSON key: " + "k".repeat(64) + "... (5000 characters total)",
            messageOf { JsonParser.parse("""{"$key":1,"$key":2}""") },
        )
    }

    @Test
    fun `store retained load error does not retain a long duplicate key`() {
        // The retained-string case: this error lives in
        // lastLoadError for the store's whole life, so a hostile
        // file once chose its length (a 2,000,000-character key
        // was retained whole, measured on the JVM).
        val dir = Files.createTempDirectory("rmp-error-token-store")
        val file = dir.resolve("store.json")
        val key = "k".repeat(5_000)
        Files.writeString(file, """{"$key":1,"$key":2}""")
        val store = PacketStore(path = file)
        assertEquals(
            "duplicate JSON key: " + "k".repeat(64) + "... (5000 characters total)",
            store.lastLoadError,
        )
    }

    @Test
    fun `invalid JSON number long token is truncated`() {
        // A long digit run ending in a bare exponent: the raw
        // token is 101 characters.
        assertEquals(
            "invalid number: " + "1".repeat(64) + "... (101 characters total)",
            messageOf { JsonParser.parse("1".repeat(100) + "e") },
        )
        assertEquals(
            "invalid number: 1e",
            messageOf { JsonParser.parse("1e") },
        )
    }

    @Test
    fun `duplicate CBOR map key long token is truncated`() {
        // The echoed token is the value's spelling,
        // "Text(value=" + 100 letters + ")": 112 characters, of
        // which the first 64 are the 11-character prefix and 53
        // letters.
        val key = CborValue.Text("k".repeat(100))
        val frame = Cbor.encode(
            CborValue.Map(listOf(key to CborValue.Null, key to CborValue.Null)),
        )
        assertEquals(
            "duplicate CBOR map key: Text(value=" + "k".repeat(53) +
                "... (112 characters total)",
            messageOf { Cbor.decode(frame) },
        )
        val short = Cbor.encode(
            CborValue.Map(
                listOf(
                    CborValue.Text("ttl") to CborValue.Null,
                    CborValue.Text("ttl") to CborValue.Null,
                ),
            ),
        )
        assertEquals(
            "duplicate CBOR map key: Text(value=ttl)",
            messageOf { Cbor.decode(short) },
        )
    }

    @Test
    fun `frame key list long spelling is truncated and short is unchanged`() {
        // "[100, 101, ..., 159]" is 300 characters; its first 64
        // are "[" plus "100, " through "111, " plus "112".
        val many = CborValue.Map(
            (100L..159L).map { CborValue.IntVal(it) to CborValue.Null },
        )
        assertEquals(
            "ACK keys must be exactly 1..7, got [100, 101, 102, 103, 104, 105, " +
                "106, 107, 108, 109, 110, 111, 112... (300 characters total)",
            messageOf { many.requireExactIntKeys("ACK", 1..7) },
        )
        val few = CborValue.Map(listOf(CborValue.IntVal(9) to CborValue.Null))
        assertEquals(
            "ACK keys must be exactly 1..7, got [9]",
            messageOf { few.requireExactIntKeys("ACK", 1..7) },
        )
    }

    @Test
    fun `unsupported CBOR map key long bytes are truncated`() {
        // "Bytes(" + 200 hex characters + ")": 207 characters,
        // the first 64 ending after 29 whole hex pairs.
        val value = CborValue.Map(
            listOf(CborValue.Bytes(ByteArray(100) { 0xAB.toByte() }) to CborValue.Null),
        )
        assertEquals(
            "unsupported CBOR map key: Bytes(" + "ab".repeat(29) +
                "... (207 characters total)",
            messageOf { PacketCodec.cborToJson(value) },
        )
    }

    @Test
    fun `unexpected CBOR payload long token is truncated`() {
        // A PAYMENT_INTENT packet whose payload is text, not the
        // dict the encoder writes. The payload is judged before
        // the TTL proof, so the proof bytes are dummies.
        fun packet(payload: String): ByteArray = Cbor.encode(
            cborMapOf(
                CborValue.IntVal(1) to CborValue.IntVal(2),
                CborValue.IntVal(2) to CborValue.IntVal(4),
                CborValue.IntVal(3) to CborValue.Bytes(ByteArray(16)),
                CborValue.IntVal(4) to CborValue.Bytes(ByteArray(32)),
                CborValue.IntVal(5) to CborValue.Bytes(ByteArray(32)),
                CborValue.IntVal(6) to CborValue.IntVal(5),
                CborValue.IntVal(7) to CborValue.IntVal(1_700_000_000_000_000),
                CborValue.IntVal(8) to CborValue.Text(payload),
                CborValue.IntVal(9) to CborValue.Null,
                CborValue.IntVal(10) to CborValue.Bytes(ByteArray(16)),
            ),
        )
        assertEquals(
            "unexpected CBOR payload for PAYMENT_INTENT: Text(value=" +
                "p".repeat(53) + "... (112 characters total)",
            messageOf { RmpPacket.fromCbor(packet("p".repeat(100))) },
        )
        assertEquals(
            "unexpected CBOR payload for PAYMENT_INTENT: Text(value=pay)",
            messageOf { RmpPacket.fromCbor(packet("pay")) },
        )
    }

    @Test
    fun `route entry seqno list long spelling is truncated`() {
        // 100 entries with seqno 0: "[0, 0, ..., 0]" is 300
        // characters and its first 64 are "[" plus 21 copies of
        // "0, ". The entry-count cap is judged after this check,
        // so a local caller could once choose this length.
        val update = RouteUpdate(
            signerPubkey = ByteArray(32),
            entries = List(100) { RouteEntry("d".repeat(64), 1, 0) },
            signature = ByteArray(64),
        )
        assertEquals(
            "route entry seqno must be in 1..2147483647, got [" +
                "0, ".repeat(21) + "... (300 characters total)",
            messageOf { encodeRouteUpdate(update) },
        )
        val short = RouteUpdate(
            signerPubkey = ByteArray(32),
            entries = listOf(RouteEntry("d".repeat(64), 1, 0)),
            signature = ByteArray(64),
        )
        assertEquals(
            "route entry seqno must be in 1..2147483647, got [0]",
            messageOf { encodeRouteUpdate(short) },
        )
    }
}
