package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CryptoTest {

    @Test
    fun `platform crypto probe reports nothing missing on this runtime`() {
        // The probe exists for older Android versions whose
        // java.security lacks Ed25519/X25519 (pre-API 33): there it
        // must name the missing algorithms so the start failure says
        // "Android too old" instead of reading like a radio problem.
        // On any runtime that can run the rest of this suite, it
        // reports nothing missing.
        assertEquals(emptyList<String>(), Crypto.missingPlatformAlgorithms())
    }

    @Test
    fun `ed25519 sign and verify round trip`() {
        val keyPair = Crypto.generateSigningKey()
        val pubkey = Crypto.publicKeyBytes(keyPair)
        assertEquals(32, pubkey.size)
        val data = "hello mesh".toByteArray(Charsets.UTF_8)
        val signature = Crypto.sign(keyPair.private, data)
        assertEquals(64, signature.size)
        Crypto.verifySignature(pubkey, signature, data)
        assertTrue(Crypto.verifySignatureQuiet(pubkey, signature, data))
    }

    @Test
    fun `ed25519 tampered data or signature fails`() {
        val keyPair = Crypto.generateSigningKey()
        val pubkey = Crypto.publicKeyBytes(keyPair)
        val data = "hello mesh".toByteArray(Charsets.UTF_8)
        val signature = Crypto.sign(keyPair.private, data)
        assertFalse(Crypto.verifySignatureQuiet(pubkey, signature, "hello mesH".toByteArray(Charsets.UTF_8)))
        val badSignature = signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse(Crypto.verifySignatureQuiet(pubkey, badSignature, data))
        val otherPubkey = Crypto.publicKeyBytes(Crypto.generateSigningKey())
        assertFalse(Crypto.verifySignatureQuiet(otherPubkey, signature, data))
        assertThrows(java.security.SignatureException::class.java) {
            Crypto.verifySignature(pubkey, badSignature, data)
        }
    }

    @Test
    fun `node id is the sha-256 of the public key`() {
        val keyPair = Crypto.generateSigningKey()
        val pubkey = Crypto.publicKeyBytes(keyPair)
        assertEquals(Crypto.sha256Hex(pubkey), Crypto.nodeIdFromPublicKey(pubkey))
        assertEquals(64, Crypto.nodeIdFromPublicKey(pubkey).length)
    }

    @Test
    fun `ed25519 public key derivation from seed matches jdk key pairs`() {
        // The JDK cannot derive a public key from a private key, so the
        // port does the Edwards25519 scalar multiplication itself —
        // this checks it against 20 JDK-generated key pairs.
        repeat(20) {
            val keyPair = Crypto.generateSigningKey()
            val seed = Crypto.signingKeySeed(keyPair.private)
            val derived = Crypto.ed25519PublicKeyFromSeed(seed)
            assertArrayEquals(Crypto.publicKeyBytes(keyPair), derived)
            // And a key pair rebuilt from the seed signs the same way.
            val rebuilt = Crypto.ed25519KeyPairFromSeed(seed)
            assertArrayEquals(Crypto.publicKeyBytes(keyPair), Crypto.publicKeyBytes(rebuilt))
            val data = "check".toByteArray(Charsets.UTF_8)
            val signature = Crypto.sign(rebuilt.private, data)
            Crypto.verifySignature(Crypto.publicKeyBytes(keyPair), signature, data)
        }
    }

    @Test
    fun `x25519 public key derivation from seed matches jdk key pairs`() {
        repeat(20) {
            val keyPair = Crypto.generateEncryptionKey()
            val seed = Crypto.encryptionKeySeed(keyPair.private)
            val derived = Crypto.x25519PublicKeyFromSeed(seed)
            assertArrayEquals(Crypto.encryptionPublicKeyBytes(keyPair), derived)
            val rebuilt = Crypto.x25519KeyPairFromSeed(seed)
            assertArrayEquals(Crypto.encryptionPublicKeyBytes(keyPair), Crypto.encryptionPublicKeyBytes(rebuilt))
        }
    }

    @Test
    fun `x25519 encrypt decrypt round trip`() {
        val recipient = Crypto.generateEncryptionKey()
        val recipientPubkey = Crypto.encryptionPublicKeyBytes(recipient)
        val plaintext = "Secret for Bob only.".toByteArray(Charsets.UTF_8)
        val envelope = Crypto.encryptFor(recipientPubkey, plaintext)
        assertEquals(32, envelope.ephemeralPubkey.size)
        assertEquals(12, envelope.nonce.size)
        // Ciphertext is plaintext + 16-byte Poly1305 tag.
        assertEquals(plaintext.size + 16, envelope.ciphertext.size)
        val decrypted = Crypto.decryptWith(recipient.private, envelope)
        assertArrayEquals(plaintext, decrypted)
    }

    @Test
    fun `x25519 tampered envelope fails to decrypt`() {
        val recipient = Crypto.generateEncryptionKey()
        val envelope = Crypto.encryptFor(Crypto.encryptionPublicKeyBytes(recipient), "secret".toByteArray(Charsets.UTF_8))
        val tampered = envelope.copy(ciphertext = envelope.ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        assertThrows(Exception::class.java) { Crypto.decryptWith(recipient.private, tampered) }
        // A different recipient cannot decrypt either.
        val other = Crypto.generateEncryptionKey()
        assertThrows(Exception::class.java) { Crypto.decryptWith(other.private, envelope) }
    }

    @Test
    fun `x25519 key agreement is symmetric`() {
        // Both sides of an exchange arrive at the same shared secret:
        // encrypt with A's ephemeral key for B, decrypt with B's key.
        val alice = Crypto.generateEncryptionKey()
        val bob = Crypto.generateEncryptionKey()
        val envelope = Crypto.encryptFor(Crypto.encryptionPublicKeyBytes(bob), "hi".toByteArray(Charsets.UTF_8))
        assertEquals("hi", Crypto.decryptWith(bob.private, envelope).toString(Charsets.UTF_8))
        assertNotEquals(
            Crypto.encryptionPublicKeyBytes(alice).toHex(),
            Crypto.encryptionPublicKeyBytes(bob).toHex(),
        )
    }

    @Test
    fun `hkdf-sha256 with null salt matches python`() {
        // Expected value computed with Python's cryptography HKDF
        // (salt=None, info=b"", length=42) over IKM = 0x0b * 22.
        // The port uses a null salt (32 zero bytes) exactly like that.
        val ikm = ByteArray(22) { 0x0b }
        val okm = Crypto.hkdfSha256(ikm, byteArrayOf(), 42)
        // Expected value computed with Python cryptography HKDF
        // (salt=None, info=b"", length=42) over the same IKM.
        assertEquals(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            okm.toHex(),
        )
        assertEquals(32, Crypto.hkdfSha256(ikm, "rmp-v1-e2ee".toByteArray(Charsets.UTF_8)).size)
    }

    @Test
    fun `hkdf output differs per info label`() {
        val ikm = ByteArray(32) { 7 }
        val a = Crypto.hkdfSha256(ikm, "rmp-v1-e2ee".toByteArray(Charsets.UTF_8))
        val b = Crypto.hkdfSha256(ikm, "other-protocol".toByteArray(Charsets.UTF_8))
        assertFalse(a.contentEquals(b))
    }
}
