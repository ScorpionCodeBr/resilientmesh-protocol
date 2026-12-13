package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CborTest {

    @Test
    fun `integers encode in their shortest form`() {
        assertEquals("00", Cbor.encode(CborValue.IntVal(0)).toHex())
        assertEquals("17", Cbor.encode(CborValue.IntVal(23)).toHex())
        assertEquals("1818", Cbor.encode(CborValue.IntVal(24)).toHex())
        assertEquals("18ff", Cbor.encode(CborValue.IntVal(255)).toHex())
        assertEquals("190100", Cbor.encode(CborValue.IntVal(256)).toHex())
        assertEquals("1a00011170", Cbor.encode(CborValue.IntVal(70000)).toHex())
        assertEquals("20", Cbor.encode(CborValue.IntVal(-1)).toHex())
        assertEquals("37", Cbor.encode(CborValue.IntVal(-24)).toHex())
        assertEquals("3818", Cbor.encode(CborValue.IntVal(-25)).toHex())
    }

    @Test
    fun `bool null bytes text array map encode`() {
        assertEquals("f5", Cbor.encode(CborValue.Bool(true)).toHex())
        assertEquals("f4", Cbor.encode(CborValue.Bool(false)).toHex())
        assertEquals("f6", Cbor.encode(CborValue.Null).toHex())
        assertEquals("420102", Cbor.encode(CborValue.Bytes(byteArrayOf(1, 2))).toHex())
        assertEquals("6161", Cbor.encode(CborValue.Text("a")).toHex())
        assertEquals("820102", Cbor.encode(CborValue.Array(listOf(CborValue.IntVal(1), CborValue.IntVal(2)))).toHex())
        assertEquals("a201020304", Cbor.encode(cborMapOf(CborValue.IntVal(1) to CborValue.IntVal(2), CborValue.IntVal(3) to CborValue.IntVal(4))).toHex())
    }

    @Test
    fun `floats encode as float64 in normal mode (like cbor2 dumps)`() {
        assertEquals("fb3ff8000000000000", Cbor.encode(CborValue.FloatVal(1.5)).toHex())
        assertEquals("fb3ff0000000000000", Cbor.encode(CborValue.FloatVal(1.0)).toHex())
        assertEquals("fb0000000000000000", Cbor.encode(CborValue.FloatVal(0.0)).toHex())
    }

    @Test
    fun `floats encode in the shortest exact form in canonical mode (like cbor2 canonical)`() {
        assertEquals("f93e00", Cbor.encode(CborValue.FloatVal(1.5), canonical = true).toHex())
        assertEquals("f93c00", Cbor.encode(CborValue.FloatVal(1.0), canonical = true).toHex())
        assertEquals("f90000", Cbor.encode(CborValue.FloatVal(0.0), canonical = true).toHex())
        // -15.7801 is not exact in float16 or float32: stays float64.
        assertEquals("fbc02f8f694467381d", Cbor.encode(CborValue.FloatVal(-15.7801), canonical = true).toHex())
        // 0.1 is not exact in float32 either.
        assertEquals("fb3fb999999999999a", Cbor.encode(CborValue.FloatVal(0.1), canonical = true).toHex())
    }

    @Test
    fun `float16 float32 float64 decode`() {
        assertEquals(1.5, (Cbor.decode("f93e00".hexToBytes()) as CborValue.FloatVal).value)
        assertEquals(1.0, (Cbor.decode("f93c00".hexToBytes()) as CborValue.FloatVal).value)
        assertEquals(0.0, (Cbor.decode("f90000".hexToBytes()) as CborValue.FloatVal).value)
        assertEquals(-0.0, (Cbor.decode("f98000".hexToBytes()) as CborValue.FloatVal).value)
        assertEquals(1.5, (Cbor.decode("fb3ff8000000000000".hexToBytes()) as CborValue.FloatVal).value)
        // float32 1.5
        assertEquals(1.5, (Cbor.decode("fa3fc00000".hexToBytes()) as CborValue.FloatVal).value)
        // float32 0.1 is not exactly 0.1
        val decoded = (Cbor.decode("fa3dcccccd".hexToBytes()) as CborValue.FloatVal).value
        assertEquals(0.1f.toDouble(), decoded)
    }

    @Test
    fun `round trip of a nested value`() {
        val value = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text("hello"),
            CborValue.IntVal(2) to CborValue.Array(
                listOf(CborValue.IntVal(-5), CborValue.FloatVal(-15.7801), CborValue.Bool(true), CborValue.Null),
            ),
            CborValue.IntVal(3) to CborValue.Bytes(byteArrayOf(0, 1, 2, 3)),
        )
        val decoded = Cbor.decode(Cbor.encode(value))
        assertEquals(value, decoded)
        // And re-encoding the decoded value gives the same bytes.
        assertArrayEquals(Cbor.encode(value), Cbor.encode(decoded))
    }

    @Test
    fun `canonical mode sorts map keys canonically`() {
        // Keys 10 and 2: canonical order is by encoded length first,
        // so key 2 (1 byte) comes before key 10 (1 byte too, then
        // bytewise: 0x02 < 0x0a). A 2-byte key (24) sorts after both.
        val map = cborMapOf(
            CborValue.IntVal(24) to CborValue.Text("c"),
            CborValue.IntVal(10) to CborValue.Text("b"),
            CborValue.IntVal(2) to CborValue.Text("a"),
        )
        assertEquals("a30261610a616218186163", Cbor.encode(map, canonical = true).toHex())
        // Non-canonical mode keeps insertion order.
        assertEquals("a3181861630a6162026161", Cbor.encode(map).toHex())
    }

    @Test
    fun `decode rejects trailing bytes and truncated input`() {
        assertThrows(IllegalArgumentException::class.java) { Cbor.decode("0102".hexToBytes()) }
        assertThrows(IllegalArgumentException::class.java) { Cbor.decode("1901".hexToBytes()) }
        assertThrows(IllegalArgumentException::class.java) { Cbor.decode("ff".hexToBytes()) }
    }

    @Test
    fun `decode rejects nesting deep enough to overflow the stack`() {
        // 0x81 is a one-element array: 10,000 of them nest 10,000
        // deep. Untrusted wire frames must fail as malformed input,
        // not as StackOverflowError escaping the frame parsers.
        val raw = ByteArray(10_001) { if (it < 10_000) 0x81.toByte() else 0 }
        assertThrows(IllegalArgumentException::class.java) { Cbor.decode(raw) }
    }

    @Test
    fun `decode rejects lengths the remaining bytes cannot hold`() {
        // A 5-byte header declaring a two-billion-element array (or
        // map): trusting it pre-allocated the list and died with
        // OutOfMemoryError — an Error, escaping the frame parsers —
        // instead of failing as malformed input.
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("9a7fffffff".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("ba7fffffff".hexToBytes())
        }
        // Nested arrays each declaring ~a whole frame of elements:
        // allocation must follow decoded elements, not declarations.
        val nested = "9a000f4240".repeat(64).hexToBytes()
        assertThrows(IllegalArgumentException::class.java) { Cbor.decode(nested) }
        // A length past 2^32 truncated through toInt() and aliased a
        // small valid length: bytes/text/array of "2^32 + 1" items
        // with one item present decoded as if the length were 1.
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("5b000000010000000141".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("7b000000010000000161".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("9b000000010000000100".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("bb00000001000000010000".hexToBytes())
        }
    }

    @Test
    fun `half float conversion round trips`() {
        // Every exactly-representable half value converts back exactly.
        for (bits in listOf(0x0000, 0x3C00, 0x3E00, 0xBC00, 0x7C00, 0xFC00, 0x0400, 0x0001)) {
            val value = Cbor.halfToDouble(bits)
            assertEquals(bits, Cbor.doubleToHalfBits(value), "half bits $bits did not round-trip")
        }
        // Values that are not exactly representable return null.
        assertEquals(null, Cbor.doubleToHalfBits(0.1))
        assertEquals(null, Cbor.doubleToHalfBits(1.0001))
        assertEquals(null, Cbor.doubleToHalfBits(70000.0))
        assertTrue(Cbor.doubleToHalfBits(1.5) == 0x3E00)
    }
}
