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
    fun `decode enforces the container-entry cap at the exact boundary`() {
        // SPEC section 2.2: at most 1,024 container entries in total
        // over every map and array in the frame, a map entry counting
        // once, containers in keys or values adding their own,
        // strings not entries. The largest real frame carries 20 (a
        // payment-intent packet); without the cap a ~1 MB map of
        // ~200,000 entries was materialized whole before any
        // signature was checked. The same constructed cases run in
        // Python (tests/test_cbor_entry_cap.py), JavaScript and Rust;
        // decoder level, because a packet-level case would be
        // rejected for its shape with or without the cap.
        val cap = 1_024 // SPEC 2.2, spelled out: the test is the oracle
        fun zeros(n: Int) = CborValue.Array(List(n) { CborValue.IntVal(0) })
        fun intMap(n: Int) = CborValue.Map(
            (0 until n).map { CborValue.IntVal(it.toLong()) to CborValue.IntVal(0) }
        )
        fun keyContainer(n: Int) =
            byteArrayOf(0xA1.toByte()) + Cbor.encode(zeros(n)) + byteArrayOf(0)
        val atCap = listOf(
            Cbor.encode(zeros(cap)),
            Cbor.encode(intMap(cap)),
            // 2 outer + 511 + 511: the frame total, not one container.
            Cbor.encode(CborValue.Array(listOf(zeros(511), zeros(511)))),
            Cbor.encode(CborValue.Map(listOf(CborValue.IntVal(1) to zeros(cap - 1)))),
            keyContainer(cap - 1),
            // Strings are not entries, however long: two items here.
            Cbor.encode(
                CborValue.Array(
                    listOf(
                        CborValue.Bytes(ByteArray(100_000) { 'x'.code.toByte() }),
                        CborValue.Text("a".repeat(100_000)),
                    )
                )
            ),
        )
        for (raw in atCap) Cbor.decode(raw)
        val pastCap = listOf(
            Cbor.encode(zeros(cap + 1)),
            Cbor.encode(intMap(cap + 1)),
            Cbor.encode(CborValue.Array(listOf(zeros(511), zeros(512)))),
            Cbor.encode(CborValue.Map(listOf(CborValue.IntVal(1) to zeros(cap)))),
            keyContainer(cap),
            // No container over 100, 10,100 in total.
            Cbor.encode(CborValue.Array(List(100) { zeros(100) })),
        )
        for (raw in pastCap) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                Cbor.decode(raw)
            }
            assertTrue(error.message!!.contains("1024 container entries"), error.message ?: "")
        }
        // A five-byte header declaring 200,000 entries with no body is
        // malformed whole too (here the remaining-bytes check speaks
        // first; the other decoders name the cap).
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode(byteArrayOf(0xBA.toByte(), 0, 3, 0x0D, 0x40))
        }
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
    fun `frame integer fields past 2^32 do not alias small valid values`() {
        // Same aliasing as the fragment fields, in every other frame
        // decoder: the wire integer is a Long, and truncating it
        // through toInt() before the range check let 2^32 + 5 pass
        // as TTL 5, 2^32 as packet type TEXT, 2^32 + 1 as beacon
        // counter 1 (whose signature then verified, since the
        // signing bytes carry the truncated counter). The Python
        // reference range-checks the unbounded integer and rejects
        // all of these; so must every decoder here.
        val two32 = 1L shl 32
        fun withInt(raw: ByteArray, key: Long, value: Long): ByteArray {
            val map = Cbor.decode(raw) as CborValue.Map
            return Cbor.encode(
                CborValue.Map(
                    map.entries.map { (k, v) ->
                        if (k == CborValue.IntVal(key)) k to CborValue.IntVal(value) else k to v
                    },
                ),
            )
        }
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
        ).sign { alice.sign(it) }
        assertThrows(IllegalArgumentException::class.java) {
            RmpPacket.fromBytes(withInt(packet.toCbor(), 6, two32 + 5)) // ttl
        }
        assertThrows(IllegalArgumentException::class.java) {
            RmpPacket.fromBytes(withInt(packet.toCbor(), 2, two32)) // type TEXT
        }
        // JSON packet: ttl as a Long past 2^32, and a fractional version.
        val jsonTtl = LinkedHashMap(packet.toDict()).apply { this["ttl"] = two32 + 5 }
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(jsonTtl) }
        val jsonVersion = LinkedHashMap(packet.toDict()).apply { this["version"] = 1.9 }
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(jsonVersion) }

        val ack = Ack("aa".repeat(16), 6, setOf(0))
            .sign(alice.signingKeyPair.private, alice.publicKeyBytes)
        assertThrows(IllegalArgumentException::class.java) {
            decodeAck(withInt(encodeAck(ack), 3, two32 + 6)) // total
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeAck(withInt(encodeAck(ack), 5, two32 + 5)) // ttl
        }

        val beacon = Beacon.create(alice, counter = 1)
        assertThrows(IllegalArgumentException::class.java) {
            Beacon.fromBytes(withInt(beacon.toBytes(), 4, two32 + 1)) // counter
        }

        val rotation = RotationAnnouncement.create(alice, bob)
        assertThrows(IllegalArgumentException::class.java) {
            RotationAnnouncement.fromBytes(withInt(rotation.toBytes(), 6, two32 + 5))
        }
        val revocation = Revocation.create(alice, bob.publicKeyBytes, "compromised")
        assertThrows(IllegalArgumentException::class.java) {
            Revocation.fromBytes(withInt(revocation.toBytes(), 6, two32 + 5))
        }

        // Route entries nest inside an array: [destination, metric, seqno].
        val update = RouteUpdate(
            signerPubkey = alice.publicKeyBytes,
            entries = listOf(RouteEntry(bob.nodeId, 256, 1)),
        ).sign(alice.signingKeyPair.private, alice.publicKeyBytes)
        fun withEntry(metric: Long, seqno: Long): ByteArray {
            val map = Cbor.decode(encodeRouteUpdate(update)) as CborValue.Map
            val entry = CborValue.Array(
                listOf(
                    CborValue.Bytes(bob.nodeId.hexToBytes()),
                    CborValue.IntVal(metric),
                    CborValue.IntVal(seqno),
                ),
            )
            return Cbor.encode(
                CborValue.Map(
                    map.entries.map { (k, v) ->
                        if (k == CborValue.IntVal(3)) k to CborValue.Array(listOf(entry)) else k to v
                    },
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeRouteUpdate(withEntry(two32 + 256, 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeRouteUpdate(withEntry(256, two32 + 1))
        }
    }

    @Test
    fun `decode rejects duplicate map keys instead of picking a side`() {
        // {1: 2, 1: 3}: this decoder's lookups take the first entry,
        // a dict-based decoder keeps the last, so the same frame
        // meant different things on the two implementations — a
        // signed packet with a second TTL entry read TTL 5 here
        // and TTL 0 in the Python reference (the signature still
        // verified in both, TTL is not signed). A repeated key is
        // malformed input now, at any nesting level, and even when
        // the repeat uses a non-shortest encoding of the same key
        // (0x01 and 0x1801 are both the integer 1).
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a201020103".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a2616101616102".hexToBytes()) // {"a": 1, "a": 2}
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a101a201020103".hexToBytes()) // nested duplicate
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a20102180103".hexToBytes())
        }
        // End to end: a real packet with a duplicate TTL entry
        // appended (map header 0xaa -> 0xab, then key 6 = 0).
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
        ).sign { alice.sign(it) }
        val raw = packet.toCbor()
        val dup = byteArrayOf(0xAB.toByte()) + raw.copyOfRange(1, raw.size) +
            byteArrayOf(0x06, 0x00)
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromBytes(dup) }
    }

    @Test
    fun `decode rejects tags undefined and invalid utf8 text`() {
        // A tag wraps an item without changing it, so ignoring the
        // tag meant a tagged TTL/text/signature decoded and
        // verified here while the Python reference read a tagged
        // value of a different type and dropped the frame.
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("c101".hexToBytes()) // tag 1 wrapping integer 1
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a101c105".hexToBytes()) // {1: tag(5)}
        }
        // "undefined" (0xf7) read as null: an undefined signature
        // key was a second spelling of unsigned here.
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("f7".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a101f7".hexToBytes()) // {1: undefined}
        }
        // Invalid UTF-8 in a text string was repaired to U+FFFD
        // here and rejected as malformed in the Python reference.
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("62fffe".hexToBytes())
        }
        assertThrows(IllegalArgumentException::class.java) {
            Cbor.decode("a10162fffe".hexToBytes()) // {1: <invalid text>}
        }
        // End to end: a real packet whose signature entry is
        // "undefined" instead of the signature bytes is malformed,
        // not an unsigned packet. The signature entry (key 9, a
        // 64-byte string) sits before the ttl_proof entry (key 10,
        // 18 bytes on the wire).
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
        ).sign { alice.sign(it) }
        val raw = packet.toCbor()
        val undefinedSig = raw.copyOfRange(0, raw.size - 18 - 67) +
            byteArrayOf(0xF7.toByte()) +
            raw.copyOfRange(raw.size - 18, raw.size)
        assertThrows(IllegalArgumentException::class.java) {
            RmpPacket.fromBytes(undefinedSig)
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
