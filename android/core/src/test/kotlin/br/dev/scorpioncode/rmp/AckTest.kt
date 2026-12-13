package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AckTest {

    private val packetId = "aa".repeat(16)

    // Fixed identities, so signed ACKs are deterministic.
    private val destKeys = Crypto.ed25519KeyPairFromSeed("33".repeat(32).hexToBytes())
    private val destNodeId = Crypto.nodeIdFromPublicKey(Crypto.publicKeyBytes(destKeys))
    private val attackerKeys = Crypto.ed25519KeyPairFromSeed("77".repeat(32).hexToBytes())

    private fun signed(packetId: String, total: Int, received: Set<Int>, keys: java.security.KeyPair = destKeys): Ack =
        Ack(packetId, total, received).sign(keys.private, Crypto.publicKeyBytes(keys))

    @Test
    fun `bitmap from indices is lsb-first per byte`() {
        assertArrayEquals(byteArrayOf(0), bitmapFromIndices(emptySet(), 6))
        assertArrayEquals(byteArrayOf(0b00100101), bitmapFromIndices(setOf(0, 2, 5), 6))
        assertEquals(16, bitmapFromIndices((0 until 128).toSet(), 128).size)
        assertEquals((0 until 128).toSet(), indicesFromBitmap(bitmapFromIndices((0 until 128).toSet(), 128), 128))
    }

    @Test
    fun `bitmap round trip`() {
        for (total in listOf(1, 6, 8, 9, 16, 128)) {
            val indices = (0 until total).filter { it % 3 == 0 }.toSet()
            assertEquals(indices, indicesFromBitmap(bitmapFromIndices(indices, total), total))
        }
    }

    @Test
    fun `bitmap rejects out-of-range indices and totals`() {
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(setOf(6), 6) }
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(setOf(-1), 6) }
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(emptySet(), 0) }
        assertThrows(IllegalArgumentException::class.java) { bitmapFromIndices(emptySet(), 129) }
        assertThrows(IllegalArgumentException::class.java) { indicesFromBitmap(byteArrayOf(0, 0), 6) }
    }

    @Test
    fun `bitmap with bits past total is rejected`() {
        // Total 6 needs 1 byte; bit 6 set claims a fragment that does not exist.
        assertThrows(IllegalArgumentException::class.java) { indicesFromBitmap(byteArrayOf(0b01000000), 6) }
        assertEquals(setOf(0, 2, 5), indicesFromBitmap(byteArrayOf(0b00100101), 6))
    }

    @Test
    fun `ack encode decode round trip`() {
        val ack = signed(packetId, 6, setOf(0, 2, 5))
        val raw = encodeAck(ack)
        assertTrue(isAck(raw))
        assertTrue(raw.size <= MAX_ACK_BYTES)
        assertEquals(ack, decodeAck(raw))
        assertTrue(ack.verify(destNodeId))
        assertFalse(ack.isComplete())
        assertEquals(listOf(1, 3, 4), ack.missing())
        assertEquals(ack.copy(ttl = ack.ttl - 1), ack.forwarded())
        // A forwarded ACK keeps its signature (the TTL is not covered).
        assertTrue(ack.forwarded().signature.contentEquals(ack.signature))
        assertTrue(ack.forwarded().verify(destNodeId))
    }

    @Test
    fun `full ack for 128 fragments is 153 bytes`() {
        val ack = signed(packetId, 128, (0 until 128).toSet())
        val raw = encodeAck(ack)
        assertEquals(153, raw.size)
        assertTrue(ack.isComplete())
        assertEquals(emptyList<Int>(), ack.missing())
        assertEquals(ack, decodeAck(raw))
    }

    @Test
    fun `ack must be signed`() {
        // Encoding an unsigned ACK throws, and a frame without the
        // signer key / signature is rejected by the decoder.
        val unsigned = Ack(packetId, 6, setOf(0, 1))
        assertThrows(IllegalArgumentException::class.java) { encodeAck(unsigned) }
        assertFalse(unsigned.verify(destNodeId))
        val oldStyle = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(packetId.hexToBytes()),
            CborValue.IntVal(3) to CborValue.IntVal(6),
            CborValue.IntVal(4) to CborValue.Bytes(byteArrayOf(0b00000011)),
            CborValue.IntVal(5) to CborValue.IntVal(5),
        )
        assertThrows(IllegalArgumentException::class.java) { decodeAck(Cbor.encode(oldStyle)) }
    }

    @Test
    fun `ack signature binds to destination and bitmap`() {
        val ack = signed(packetId, 6, setOf(0, 1))
        assertTrue(ack.verify(destNodeId))
        // Signed by the wrong node: the key does not hash to the destination.
        val forged = signed(packetId, 6, (0 until 6).toSet(), keys = attackerKeys)
        assertFalse(forged.verify(destNodeId))
        // Same signer, but the bitmap was tampered with after signing.
        val tampered = ack.copy(received = (0 until 6).toSet())
        assertFalse(tampered.verify(destNodeId))
        // Same signer and bitmap, but a different packet: no.
        val otherPacket = ack.copy(packetId = "cd".repeat(16))
        assertFalse(otherPacket.verify(destNodeId))
    }

    @Test
    fun `isAck distinguishes frames`() {
        val ack = encodeAck(signed(packetId, 4, setOf(0)))
        assertTrue(isAck(ack))
        assertFalse(isAck("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)))
        assertFalse(isAck("not cbor at all".toByteArray(Charsets.UTF_8)))
        assertFalse(isAck(ByteArray(0)))
        val fragment = encodeFragment(Fragment(packetId, 0, 1, "x".toByteArray(Charsets.UTF_8)))
        assertTrue(isFragment(fragment))
        assertFalse(isAck(fragment))
    }

    @Test
    fun `decodeAck rejects bad ttl and bad packet id`() {
        val badTtl = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(packetId.hexToBytes()),
            CborValue.IntVal(3) to CborValue.IntVal(4),
            CborValue.IntVal(4) to CborValue.Bytes(byteArrayOf(0)),
            CborValue.IntVal(5) to CborValue.IntVal(99),
            CborValue.IntVal(6) to CborValue.Bytes(ByteArray(32)),
            CborValue.IntVal(7) to CborValue.Bytes(ByteArray(64)),
        )
        assertThrows(IllegalArgumentException::class.java) { decodeAck(Cbor.encode(badTtl)) }
        val badId = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(ByteArray(15)),
            CborValue.IntVal(3) to CborValue.IntVal(4),
            CborValue.IntVal(4) to CborValue.Bytes(byteArrayOf(0)),
            CborValue.IntVal(5) to CborValue.IntVal(5),
            CborValue.IntVal(6) to CborValue.Bytes(ByteArray(32)),
            CborValue.IntVal(7) to CborValue.Bytes(ByteArray(64)),
        )
        assertThrows(IllegalArgumentException::class.java) { decodeAck(Cbor.encode(badId)) }
    }

    @Test
    fun `ack tracker records and completes`() {
        val tracker = AckTracker()
        tracker.expect(packetId, 4, destNodeId)
        assertEquals(destNodeId, tracker.destination(packetId))
        assertEquals(listOf(0, 1, 2, 3), tracker.missing(packetId))
        assertFalse(tracker.isComplete(packetId))
        assertTrue(tracker.record(signed(packetId, 4, setOf(0, 2))))
        assertEquals(listOf(1, 3), tracker.missing(packetId))
        assertTrue(tracker.record(signed(packetId, 4, setOf(1, 3))))
        // Union of partials is NOT delivery (unverified fragments).
        assertFalse(tracker.isComplete(packetId))
        assertEquals(emptyList<Int>(), tracker.missing(packetId))
        // Empty-bitmap reset from the destination clears confirmations.
        assertTrue(tracker.record(signed(packetId, 4, emptySet())))
        assertEquals(listOf(0, 1, 2, 3), tracker.missing(packetId))
        assertFalse(tracker.record(signed(packetId, 4, emptySet(), keys = attackerKeys)))
        // Only a single complete ACK completes the tracker.
        assertTrue(tracker.record(signed(packetId, 4, setOf(0, 1, 2, 3))))
        assertTrue(tracker.isComplete(packetId))
        assertEquals(emptyList<Int>(), tracker.missing(packetId))
        // ACKs for other packets, or with a wrong total, are ignored.
        assertFalse(tracker.record(signed("bb".repeat(16), 4, setOf(0))))
        assertFalse(tracker.record(signed(packetId, 9, setOf(0))))
        // An ACK signed by someone other than the destination is ignored.
        assertFalse(tracker.record(signed(packetId, 4, setOf(0), keys = attackerKeys)))
        // An unsigned ACK is ignored.
        assertFalse(tracker.record(Ack(packetId, 4, setOf(0))))
        // A tracker entry without a destination accepts nothing (fail-closed).
        val tracker2 = AckTracker()
        tracker2.expect("cc".repeat(16), 4)
        assertFalse(tracker2.record(signed("cc".repeat(16), 4, setOf(0, 1, 2, 3))))
        tracker.forget(packetId)
        assertFalse(packetId in tracker)
        assertEquals(emptyList<Int>(), tracker.missing(packetId))
    }

    @Test
    fun `ack tracker evicts the oldest entry when full`() {
        val tracker = AckTracker(maxTracked = 2)
        tracker.expect("aa".repeat(16), 1)
        tracker.expect("bb".repeat(16), 1)
        tracker.expect("cc".repeat(16), 1)
        assertFalse("aa".repeat(16) in tracker)
        assertTrue("bb".repeat(16) in tracker)
        assertTrue("cc".repeat(16) in tracker)
    }
}
