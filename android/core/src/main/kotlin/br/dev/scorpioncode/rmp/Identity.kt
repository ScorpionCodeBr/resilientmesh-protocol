package br.dev.scorpioncode.rmp

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

// ---------------------------------------------------------------------------
// Identity of an RMP node (see docs/SPEC.md, section 3).
//
// A node is identified by its public key: the `node_id` is the SHA-256
// of the Ed25519 public key. There is no central registry: anyone
// generates their own identity offline, and the network trusts it
// because all messages are signed.
//
// The identity holds TWO keys, with separate roles:
// * Ed25519 — sign packets and prove who you are (identity).
// * X25519  — receive end-to-end encrypted messages (privacy).
//
// Persistence: the SAME format as the Python implementation — two
// PKCS#8 PEM blocks concatenated (signing key first, encryption key
// second), written with 0600 permissions. A file saved by either
// implementation loads in the other. The public keys are re-derived
// from the seeds on load (see `Crypto.ed25519PublicKeyFromSeed` and
// `Crypto.x25519PublicKeyFromSeed`).
// ---------------------------------------------------------------------------

/** Most bytes an identity file may carry and still be read: an
 * honest file is two PKCS#8 PEM blocks, 238 bytes, so 65,536 is
 * generous headroom for whitespace, never a protocol value. Past
 * it [Identity.load] refuses the file unread and untouched -- the
 * same cap in all four implementations. */
const val MAX_IDENTITY_FILE_BYTES = 65_536L

class Identity(
    val signingKeyPair: KeyPair,
    val encryptionKeyPair: KeyPair,
    val name: String = "",
) {
    // -- identifiers -------------------------------------------------

    /** Raw Ed25519 public key (32 bytes). */
    val publicKeyBytes: ByteArray
        get() = Crypto.publicKeyBytes(signingKeyPair)

    /** Node address: SHA-256 of the public key, in hexadecimal. */
    val nodeId: String
        get() = Crypto.nodeIdFromPublicKey(publicKeyBytes)

    /** Raw X25519 public key (32 bytes), for receiving encrypted messages. */
    val encryptionPublicKeyBytes: ByteArray
        get() = Crypto.encryptionPublicKeyBytes(encryptionKeyPair)

    /** The first 8 characters of the node_id, for display. */
    val shortId: String
        get() = nodeId.substring(0, 8)

    // -- operations -------------------------------------------------------

    /** Sign bytes with this node's Ed25519 key. */
    fun sign(data: ByteArray): ByteArray = Crypto.sign(signingKeyPair.private, data)

    // -- persistence ----------------------------------------------------

    /**
     * Save the private keys to a PEM file (permission 0600: only the
     * owner reads). The file contains both private keys as PKCS#8 PEM
     * blocks, signing key first. Guard it as you would a password:
     * whoever holds this file can impersonate you on the network.
     */
    fun save(path: Path): Path {
        val blob = StringBuilder()
        blob.append(pemEncode("PRIVATE KEY", signingKeyPair.private.encoded))
        blob.append(pemEncode("PRIVATE KEY", encryptionKeyPair.private.encoded))
        val bytes = blob.toString().toByteArray(Charsets.US_ASCII)
        // Write to a fresh temp file in the same directory, restrict
        // it to 0600 before any key material lands in it, fsync, then
        // rename over the target. Writing the target in place (the
        // old code) truncated it first: a crash or battery death
        // mid-save left a torn identity file, and an unreadable
        // identity is an error MeshService reports, never silently
        // replaced — the phone would not come back at all until the
        // file was restored. The
        // rename also replaces a pre-existing target wholesale, so a
        // target that was world-readable does not keep its old
        // permissions, and a symlink target is replaced, not followed.
        val dir = path.toAbsolutePath().parent
        Files.createDirectories(dir)
        val tmp = Files.createTempFile(dir, path.fileName.toString() + ".", ".tmp")
        try {
            restrictToOwner(tmp)
            FileChannel.open(tmp, StandardOpenOption.WRITE).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) {
                    channel.write(buffer)
                }
                channel.force(true)
            }
            try {
                Files.move(
                    tmp, path,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (e: AtomicMoveNotSupportedException) {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            // No-op after a successful move (the temp name is gone);
            // removes the partial temp file after a failed save so
            // key material never lingers in a stray file.
            runCatching { Files.deleteIfExists(tmp) }
        }
        restrictToOwner(path)
        return path
    }

    private fun restrictToOwner(file: Path) {
        try {
            Files.setPosixFilePermissions(
                file,
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
            )
        } catch (e: UnsupportedOperationException) {
            // Non-POSIX filesystem: permissions cannot be restricted.
        }
    }

    override fun toString(): String {
        val label = if (name.isNotEmpty()) " '$name'" else ""
        return "Identity(${shortId}...$label)"
    }

    companion object {
        /** Create a new identity, with random keys. */
        fun generate(name: String = ""): Identity =
            Identity(Crypto.generateSigningKey(), Crypto.generateEncryptionKey(), name)

        /** Load an identity saved by [save]. */
        fun load(path: Path, name: String = ""): Identity {
            // readAllBytes + String, not Files.readString: readString
            // is a Java 11 API that Android only provides from API 33
            // (the app's minSdk), and readAllBytes works on every
            // runtime this core runs on, Android and desktop JVM
            // alike — one code path, no version branch to get wrong
            // and silently regenerate the identity on every start.
            // (Inference from the platform API levels, not a phone
            // measurement.)
            // The length, before a single byte is read: without a
            // cap a hand-grown or hostile file was read and split
            // whole at startup, however large, only to be refused
            // for not holding exactly two blocks (5,000 copies of
            // an honest file, 1,190,000 bytes, and a ~10 MB file
            // were both paid whole, measured on the JVM). Past
            // MAX_IDENTITY_FILE_BYTES the file is refused unread,
            // unparsed and unmodified -- never trimmed or
            // overwritten here, because its content was never
            // examined; exactly the cap loads. Files.size is a
            // Java 7 API, present on every runtime this core runs
            // on (the app's minSdk is 33), and a missing file
            // throws NoSuchFileException here exactly as the read
            // below always did.
            val fileBytes = Files.size(path)
            if (fileBytes > MAX_IDENTITY_FILE_BYTES) {
                throw IllegalArgumentException(
                    "invalid identity file: $path " +
                        "($fileBytes bytes, over the $MAX_IDENTITY_FILE_BYTES-byte cap)",
                )
            }
            val bytes = Files.readAllBytes(path)
            // The file may have grown between the size and the
            // read; what was actually read is held to the same cap
            // before any of it is parsed.
            if (bytes.size > MAX_IDENTITY_FILE_BYTES) {
                throw IllegalArgumentException(
                    "invalid identity file: $path " +
                        "(${bytes.size} bytes, over the $MAX_IDENTITY_FILE_BYTES-byte cap)",
                )
            }
            val data = String(bytes, Charsets.US_ASCII)
            val blocks = data.split("-----END PRIVATE KEY-----")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { it + "\n-----END PRIVATE KEY-----\n" }
            if (blocks.size != 2) {
                throw IllegalArgumentException("invalid identity file: $path")
            }
            val keys = blocks.map { loadPrivateKey(pemDecode(it)) }
            // The file order is signing first, encryption second; the
            // role is also checked from the key algorithm, so a file
            // with the blocks swapped still loads with the right roles.
            // (Note: `PrivateKey.algorithm` is NOT used here — the JDK
            // reports Ed25519 keys as "EdDSA" and X25519 keys as "XDH".)
            val signing = keys.firstOrNull { it.first == "Ed25519" }?.second
                ?: throw IllegalArgumentException("identity file has no Ed25519 key: $path")
            val encryption = keys.firstOrNull { it.first == "X25519" }?.second
                ?: throw IllegalArgumentException("identity file has no X25519 key: $path")
            val signingPair = Crypto.ed25519KeyPairFromSeed(Crypto.signingKeySeed(signing))
            val encryptionPair = Crypto.x25519KeyPairFromSeed(Crypto.encryptionKeySeed(encryption))
            return Identity(signingPair, encryptionPair, name)
        }

        /**
         * Load one PKCS#8 private key, trying Ed25519 first, then
         * X25519. Returns the algorithm that accepted the DER with the
         * key: the role is decided by which KeyFactory succeeded.
         */
        private fun loadPrivateKey(der: ByteArray): Pair<String, java.security.PrivateKey> {
            for (algorithm in listOf("Ed25519", "X25519")) {
                try {
                    return algorithm to KeyFactory.getInstance(algorithm)
                        .generatePrivate(PKCS8EncodedKeySpec(der))
                } catch (e: Exception) {
                    // Try the next algorithm.
                }
            }
            throw IllegalArgumentException("private key is neither Ed25519 nor X25519")
        }

        private fun pemEncode(label: String, der: ByteArray): String {
            val base64 = Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII))
                .encodeToString(der)
            return "-----BEGIN $label-----\n$base64\n-----END $label-----\n"
        }

        private fun pemDecode(pem: String): ByteArray {
            val body = pem.lines()
                .filter { !it.startsWith("-----") }
                .joinToString("")
            return Base64.getMimeDecoder().decode(body)
        }
    }
}
