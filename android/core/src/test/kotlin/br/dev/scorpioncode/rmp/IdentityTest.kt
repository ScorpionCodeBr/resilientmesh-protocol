package br.dev.scorpioncode.rmp

import java.nio.file.Files
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class IdentityTest {

    @Test
    fun `generate gives two distinct keys and a stable node id`() {
        val identity = Identity.generate("Ana")
        assertEquals(32, identity.publicKeyBytes.size)
        assertEquals(32, identity.encryptionPublicKeyBytes.size)
        assertEquals(64, identity.nodeId.length)
        assertEquals(identity.nodeId.substring(0, 8), identity.shortId)
        assertEquals(Crypto.nodeIdFromPublicKey(identity.publicKeyBytes), identity.nodeId)
        assertNotEquals(
            identity.publicKeyBytes.toHex(),
            identity.encryptionPublicKeyBytes.toHex(),
        )
        assertEquals("Ana", identity.name)
    }

    @Test
    fun `sign and verify through the identity`() {
        val identity = Identity.generate()
        val data = "sign me".toByteArray(Charsets.UTF_8)
        val signature = identity.sign(data)
        assertTrue(Crypto.verifySignatureQuiet(identity.publicKeyBytes, signature, data))
    }

    @Test
    fun `save and load round trip`() {
        val identity = Identity.generate("Bob")
        val dir = Files.createTempDirectory("rmp-identity-test")
        val path = dir.resolve("identity.pem")
        identity.save(path)
        assertTrue(Files.exists(path))
        // Permissions are 0600 on POSIX filesystems.
        val perms = Files.getPosixFilePermissions(path)
        assertEquals(setOf(java.nio.file.attribute.PosixFilePermission.OWNER_READ, java.nio.file.attribute.PosixFilePermission.OWNER_WRITE), perms)
        val loaded = Identity.load(path, "Bob")
        assertEquals(identity.nodeId, loaded.nodeId)
        assertArrayEquals(identity.publicKeyBytes, loaded.publicKeyBytes)
        assertArrayEquals(identity.encryptionPublicKeyBytes, loaded.encryptionPublicKeyBytes)
        // The loaded identity signs verifiably under the same node id.
        val data = "after reload".toByteArray(Charsets.UTF_8)
        val signature = loaded.sign(data)
        assertTrue(Crypto.verifySignatureQuiet(identity.publicKeyBytes, signature, data))
        // And it can decrypt what the original encrypted for it.
        val envelope = Crypto.encryptFor(identity.encryptionPublicKeyBytes, "hi".toByteArray(Charsets.UTF_8))
        assertEquals("hi", Crypto.decryptWith(loaded.encryptionKeyPair.private, envelope).toString(Charsets.UTF_8))
    }

    @Test
    fun `save writes two pkcs8 pem blocks, signing first`() {
        val identity = Identity.generate()
        val dir = Files.createTempDirectory("rmp-identity-pem")
        val path = dir.resolve("id.pem")
        identity.save(path)
        val text = Files.readString(path)
        assertEquals(2, text.split("-----BEGIN PRIVATE KEY-----").size - 1)
        assertEquals(2, text.split("-----END PRIVATE KEY-----").size - 1)
        assertTrue(text.startsWith("-----BEGIN PRIVATE KEY-----\n"))
    }

    @Test
    fun `save over a world-readable file restores 0600 and leaves no temp file`() {
        // save() used to truncate the target in place and chmod only
        // after writing: a crash mid-save left a torn identity (which
        // MeshService silently replaces with a fresh node_id), and a
        // pre-existing world-readable target held private keys at its
        // old permissions until the chmod. The save now writes a 0600
        // temp file in the same directory and renames it over.
        val dir = Files.createTempDirectory("rmp-identity-overwrite")
        val path = dir.resolve("identity.pem")
        Files.writeString(path, "old identity")
        Files.setPosixFilePermissions(
            path,
            setOf(
                java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
                java.nio.file.attribute.PosixFilePermission.GROUP_READ,
                java.nio.file.attribute.PosixFilePermission.OTHERS_READ,
            ),
        )
        val identity = Identity.generate()
        identity.save(path)
        assertEquals(
            setOf(
                java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
            ),
            Files.getPosixFilePermissions(path),
        )
        assertEquals(identity.nodeId, Identity.load(path).nodeId)
        Files.list(dir).use { entries ->
            assertEquals(listOf("identity.pem"), entries.map { it.fileName.toString() }.toList())
        }
    }

    @Test
    fun `load rejects a file without two keys`() {
        val dir = Files.createTempDirectory("rmp-identity-bad")
        val path = dir.resolve("bad.pem")
        Files.writeString(path, "not a key file")
        assertThrows(IllegalArgumentException::class.java) { Identity.load(path) }
        val empty = dir.resolve("empty.pem")
        Files.writeString(empty, "")
        assertThrows(IllegalArgumentException::class.java) { Identity.load(empty) }
    }

    @Test
    fun `identity file of exactly 65536 bytes loads`() {
        // The cap is 65,536 bytes in all four implementations and
        // exactly the cap proceeds: an honest file (238 bytes)
        // padded with trailing whitespace to the cap is still the
        // same identity.
        val identity = Identity.generate()
        val dir = Files.createTempDirectory("rmp-identity-exact-cap")
        val path = dir.resolve("identity.pem")
        identity.save(path)
        val honest = Files.readAllBytes(path)
        assertEquals(238, honest.size)
        Files.write(path, honest + "\n".repeat(65_536 - honest.size).toByteArray(Charsets.US_ASCII))
        assertEquals(65_536L, Files.size(path))
        assertEquals(identity.nodeId, Identity.load(path).nodeId)
    }

    @Test
    fun `identity file one byte past the cap is refused intact`() {
        val identity = Identity.generate()
        val dir = Files.createTempDirectory("rmp-identity-over-cap")
        val path = dir.resolve("identity.pem")
        identity.save(path)
        val honest = Files.readAllBytes(path)
        val oversized = honest + "\n".repeat(65_537 - honest.size).toByteArray(Charsets.US_ASCII)
        Files.write(path, oversized)
        val error = assertThrows(IllegalArgumentException::class.java) { Identity.load(path) }
        assertEquals(
            "invalid identity file: $path (65537 bytes, over the 65536-byte cap)",
            error.message,
        )
        // Refused unread and unmodified: never trimmed, never
        // overwritten, byte for byte what was found.
        assertArrayEquals(oversized, Files.readAllBytes(path))
    }

    @Test
    fun `many identity blocks within the cap are still refused`() {
        // The byte cap does not replace the exactly-two-blocks
        // rule: 100 honest copies are 23,800 bytes, well within
        // the cap, and still not an identity.
        val identity = Identity.generate()
        val dir = Files.createTempDirectory("rmp-identity-many-blocks")
        val path = dir.resolve("identity.pem")
        identity.save(path)
        val honest = Files.readAllBytes(path)
        Files.write(path, ByteArray(honest.size * 100) { honest[it % honest.size] })
        assertEquals(23_800L, Files.size(path))
        val error = assertThrows(IllegalArgumentException::class.java) { Identity.load(path) }
        assertEquals("invalid identity file: $path", error.message)
    }

    @Test
    fun `missing identity file still throws no such file`() {
        val dir = Files.createTempDirectory("rmp-identity-missing")
        assertThrows(java.nio.file.NoSuchFileException::class.java) {
            Identity.load(dir.resolve("absent.pem"))
        }
    }

    @Test
    fun `fixed seeds rebuild the same identity`() {
        val seed = "11".repeat(32).hexToBytes()
        val a = Crypto.ed25519KeyPairFromSeed(seed)
        val b = Crypto.ed25519KeyPairFromSeed(seed)
        assertArrayEquals(Crypto.publicKeyBytes(a), Crypto.publicKeyBytes(b))
    }
}
