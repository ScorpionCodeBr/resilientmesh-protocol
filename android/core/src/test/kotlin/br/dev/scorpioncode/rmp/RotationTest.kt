package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

// ---------------------------------------------------------------------------
// Tests for key rotation and revocation (v0.7, SPEC section 4.6).
// Mirrors the Python tests in tests/test_rotation.py.
// ---------------------------------------------------------------------------

class RotationTest {

    private fun rotation(old: Identity, new: Identity = Identity.generate()): RotationAnnouncement =
        RotationAnnouncement.create(old, new)

    private fun revocation(signer: Identity, revokedPubkey: ByteArray, reason: String = "compromised"): Revocation =
        Revocation.create(signer, revokedPubkey, reason)

    // -- rotation frame -------------------------------------------------

    @Test
    fun `rotation roundtrip and verify`() {
        val old = Identity.generate("A")
        val new = Identity.generate("A")
        val ann = rotation(old, new)
        assertTrue(ann.verify())
        assertEquals(old.nodeId, ann.oldNodeId)
        assertEquals(new.nodeId, ann.newNodeId)
        assertEquals(ann, RotationAnnouncement.fromBytes(ann.toBytes()))
        assertTrue(isRotation(ann.toBytes()))
        assertFalse(isRotation("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)))
        assertFalse(isRotation("garbage".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `rotation frame fits LoRa`() {
        val ann = rotation(Identity.generate("A"))
        val size = ann.toBytes().size
        assertTrue(size <= MAX_ROTATION_BYTES) { "rotation frame is $size bytes" }
        println("rotation frame size: $size bytes (LoRa frame: 200)")
    }

    @Test
    fun `rotation to the same key is refused`() {
        val old = Identity.generate("A")
        assertThrows<IllegalArgumentException> {
            RotationAnnouncement.create(old, old)
        }
    }

    @Test
    fun `tampered rotation fails verify`() {
        val ann = rotation(Identity.generate("A"))
        val tampered = ann.copy(newPubkey = ByteArray(32))
        assertFalse(tampered.verify())
    }

    @Test
    fun `rotation signed by the wrong key fails verify`() {
        val old = Identity.generate("A")
        val other = Identity.generate("M")
        val ann = rotation(old)
        // Re-sign the same fields with a stranger's key: the old
        // key's signature is what counts, so this forgery must fail.
        val forged = ann.copy(signature = other.sign(ann.signingBytes()))
        assertFalse(forged.verify())
    }

    @Test
    fun `rotation fromBytes rejects malformed frames`() {
        val ann = rotation(Identity.generate("A"))
        val raw = ann.toBytes().copyOf()
        raw[raw.size - 1] = (raw.last().toInt() xor 0xFF).toByte()
        // Corrupt signature bytes: still decodes, fails verify.
        assertFalse(RotationAnnouncement.fromBytes(raw).verify())
        assertThrows<IllegalArgumentException> {
            RotationAnnouncement.fromBytes("not cbor at all".toByteArray(Charsets.UTF_8))
        }
        assertThrows<IllegalArgumentException> {
            RotationAnnouncement.fromBytes("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8))
        }
    }

    // -- revocation frame -------------------------------------------------

    @Test
    fun `self revocation roundtrip and verify`() {
        val ident = Identity.generate("A")
        val rev = revocation(ident, ident.publicKeyBytes, "lost")
        assertTrue(rev.verify())
        assertEquals(ident.nodeId, rev.nodeId)
        assertEquals("lost", rev.reason)
        assertEquals(rev, Revocation.fromBytes(rev.toBytes()))
        assertTrue(isRevocation(rev.toBytes()))
        assertFalse(isRevocation("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `revocation frame fits LoRa`() {
        val ident = Identity.generate("A")
        val rev = revocation(ident, ident.publicKeyBytes, "compromised")
        val size = rev.toBytes().size
        assertTrue(size <= MAX_REVOCATION_BYTES) { "revocation frame is $size bytes" }
        println("revocation frame size: $size bytes (LoRa frame: 200)")
    }

    @Test
    fun `revocation reason is truncated`() {
        val ident = Identity.generate("A")
        val rev = revocation(ident, ident.publicKeyBytes, "x".repeat(100))
        assertEquals(MAX_REASON_LEN, rev.reason.length)
        assertTrue(rev.verify())
    }

    @Test
    fun `revocation by a stranger is not trusted`() {
        val victim = Identity.generate("A")
        val stranger = Identity.generate("M")
        val rev = revocation(stranger, victim.publicKeyBytes)
        // The signature is valid under the stranger's key — but the
        // stranger is neither the victim nor an official key.
        assertFalse(rev.verify())
        assertFalse(rev.verify(trustedOfficialKeys = emptySet()))
    }

    @Test
    fun `revocation by an official key is trusted`() {
        val official = Identity.generate("Civil Defense")
        val victim = Identity.generate("A")
        val rev = revocation(official, victim.publicKeyBytes, "abuse")
        assertFalse(rev.verify()) // without the trust list, nobody counts
        assertTrue(rev.verify(trustedOfficialKeys = setOf(official.publicKeyBytes)))
    }

    @Test
    fun `tampered revocation fails verify`() {
        val ident = Identity.generate("A")
        val rev = revocation(ident, ident.publicKeyBytes, "lost")
        assertFalse(rev.copy(reason = "compromised").verify())
    }

    // -- registry: rotations -------------------------------------------------

    @Test
    fun `registry applies a rotation and resolves it`() {
        val registry = KeyRegistry()
        val old = Identity.generate("A")
        val new = Identity.generate("A")
        val ann = rotation(old, new)
        assertEquals("applied", registry.applyRotation(ann))
        assertEquals(new.nodeId, registry.resolve(old.nodeId))
        assertEquals(new.nodeId, registry.resolve(new.nodeId))
        assertEquals("unknown-id", registry.resolve("unknown-id"))
    }

    @Test
    fun `registry ignores a duplicate rotation`() {
        val registry = KeyRegistry()
        val old = Identity.generate("A")
        val ann1 = rotation(old, Identity.generate("A"))
        val ann2 = rotation(old, Identity.generate("A"))
        assertEquals("applied", registry.applyRotation(ann1))
        // First valid announcement wins: a second rotation for the
        // same old key is ignored, even if it is genuine.
        assertEquals("duplicate", registry.applyRotation(ann2))
        assertEquals(ann1.newNodeId, registry.resolve(old.nodeId))
    }

    @Test
    fun `registry follows a rotation chain`() {
        val registry = KeyRegistry()
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        val c = Identity.generate("C")
        assertEquals("applied", registry.applyRotation(rotation(a, b)))
        assertEquals("applied", registry.applyRotation(rotation(b, c)))
        assertEquals(c.nodeId, registry.resolve(a.nodeId))
    }

    @Test
    fun `registry rejects a future rotation`() {
        val registry = KeyRegistry()
        val farFuture = (System.currentTimeMillis() + 3600_000L) * 1000L
        val ann = RotationAnnouncement.create(
            Identity.generate("A"), Identity.generate("A"), timestampUs = farFuture,
        )
        assertEquals("future-timestamp", registry.applyRotation(ann))
        assertEquals(ann.oldNodeId, registry.resolve(ann.oldNodeId))
    }

    @Test
    fun `registry rejects a rotation from a revoked key`() {
        val registry = KeyRegistry()
        val ident = Identity.generate("A")
        val rev = revocation(ident, ident.publicKeyBytes)
        assertEquals("applied", registry.applyRevocation(rev))
        // A revoked key cannot rotate away from its revocation.
        assertEquals("revoked-origin", registry.applyRotation(rotation(ident)))
    }

    @Test
    fun `registry bounds evict the oldest rotation`() {
        val registry = KeyRegistry(maxRotations = 2)
        val olds = (0 until 3).map { Identity.generate("N$it") }
        for (ident in olds) {
            assertEquals("applied", registry.applyRotation(rotation(ident)))
        }
        // The first rotation was evicted: its old id no longer resolves.
        assertEquals(olds[0].nodeId, registry.resolve(olds[0].nodeId))
        assertTrue(registry.resolve(olds[1].nodeId) != olds[1].nodeId)
    }

    // -- registry: revocations -------------------------------------------------

    @Test
    fun `registry applies a self revocation`() {
        val registry = KeyRegistry()
        val ident = Identity.generate("A")
        val rev = revocation(ident, ident.publicKeyBytes, "compromised")
        assertEquals("applied", registry.applyRevocation(rev))
        assertTrue(registry.isRevoked(ident.nodeId))
        assertEquals(rev, registry.revocationFor(ident.nodeId))
        assertEquals("duplicate", registry.applyRevocation(rev))
    }

    @Test
    fun `registry rejects an untrusted revoker`() {
        val registry = KeyRegistry()
        val victim = Identity.generate("A")
        val stranger = Identity.generate("M")
        val rev = revocation(stranger, victim.publicKeyBytes)
        assertEquals("untrusted-revoker", registry.applyRevocation(rev))
        assertFalse(registry.isRevoked(victim.nodeId))
    }

    @Test
    fun `registry applies an official revocation`() {
        val registry = KeyRegistry()
        val official = Identity.generate("Civil Defense")
        val victim = Identity.generate("A")
        val rev = revocation(official, victim.publicKeyBytes)
        assertEquals("untrusted-revoker", registry.applyRevocation(rev))
        assertEquals(
            "applied",
            registry.applyRevocation(rev, trustedOfficialKeys = setOf(official.publicKeyBytes)),
        )
        assertTrue(registry.isRevoked(victim.nodeId))
    }

    @Test
    fun `registry rejects a future revocation`() {
        val registry = KeyRegistry()
        val ident = Identity.generate("A")
        val farFuture = (System.currentTimeMillis() + 3600_000L) * 1000L
        val rev = Revocation.create(
            ident, ident.publicKeyBytes, "compromised", timestampUs = farFuture,
        )
        assertEquals("future-timestamp", registry.applyRevocation(rev))
        assertFalse(registry.isRevoked(ident.nodeId))
    }

    @Test
    fun `registry local block`() {
        val registry = KeyRegistry()
        val ident = Identity.generate("A")
        assertTrue(registry.revokeLocal(ident.nodeId, "blocked"))
        assertTrue(registry.isRevoked(ident.nodeId))
        assertFalse(registry.revokeLocal(ident.nodeId)) // already blocked
        assertNull(registry.revocationFor(ident.nodeId)) // unsigned: no frame
    }

    @Test
    fun `a revoked id stays revoked after rotation`() {
        val registry = KeyRegistry()
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        assertEquals("applied", registry.applyRotation(rotation(a, b)))
        // The NEW key is revoked: the old id resolves to it, so the
        // old id counts as revoked too.
        val rev = revocation(b, b.publicKeyBytes)
        assertEquals("applied", registry.applyRevocation(rev))
        assertTrue(registry.isRevoked(a.nodeId))
        assertTrue(registry.isRevoked(b.nodeId))
    }
}
