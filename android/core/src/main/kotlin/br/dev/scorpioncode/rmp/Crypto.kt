package br.dev.scorpioncode.rmp

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// ---------------------------------------------------------------------------
// RMP cryptography (see docs/SPEC.md, section 5).
//
// JDK only, no extra dependency: Ed25519 and X25519 come from
// `java.security` (JDK 15+ / 11+), HKDF-SHA256 is hand-rolled on
// HmacSHA256 (the JDK has no HKDF), ChaCha20-Poly1305 comes from
// `javax.crypto` (JDK 11+).
// ---------------------------------------------------------------------------

/** One E2EE envelope: ephemeral key, nonce, ciphertext (with its tag). */
data class Envelope(
    val ephemeralPubkey: ByteArray,
    val nonce: ByteArray,
    val ciphertext: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        other is Envelope &&
            ephemeralPubkey.contentEquals(other.ephemeralPubkey) &&
            nonce.contentEquals(other.nonce) &&
            ciphertext.contentEquals(other.ciphertext)

    override fun hashCode(): Int {
        var result = ephemeralPubkey.contentHashCode()
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + ciphertext.contentHashCode()
        return result
    }
}

object Crypto {
    // DER prefixes that wrap a raw 32-byte key. An Ed25519/X25519 public
    // key in X.509 (SPKI) form is a fixed 12-byte prefix plus the raw
    // key; a private key in PKCS#8 form is a fixed 16-byte prefix plus
    // the raw 32-byte seed.
    private val ED25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )
    private val ED25519_PKCS8_PREFIX = byteArrayOf(
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
        0x04, 0x22, 0x04, 0x20,
    )
    private val X25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
    )
    private val X25519_PKCS8_PREFIX = byteArrayOf(
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,
        0x04, 0x22, 0x04, 0x20,
    )

    /** Label that separates RMP encryption keys from any other protocol's. */
    const val E2EE_INFO = "rmp-v1-e2ee"

    private val random = SecureRandom()

    /**
     * The platform cryptography this node needs but this runtime does
     * not provide, by name — empty when everything is available.
     *
     * The app declares minSdk 26, but `java.security` only gained
     * Ed25519 and X25519 on Android 13 (API 33), and ChaCha20-Poly1305
     * on Android 9 (API 28): on an older phone the app installs, then
     * identity generation throws NoSuchAlgorithmException and the
     * mesh fails to start with a message that reads like a radio
     * problem. Probing up front lets the caller say plainly that the
     * phone's Android is too old for RMP's cryptography, so a field
     * test records "wrong phone" instead of debugging discovery.
     * (Inference from the platform API levels, not a phone
     * measurement.) The probe generates real keys: a provider that
     * registers the algorithm name but cannot generate must count as
     * missing, not as available.
     */
    fun missingPlatformAlgorithms(): List<String> {
        val missing = mutableListOf<String>()
        try {
            generateSigningKey()
            Signature.getInstance("Ed25519")
        } catch (e: Exception) {
            missing += "Ed25519"
        }
        try {
            generateEncryptionKey()
            KeyAgreement.getInstance("X25519")
        } catch (e: Exception) {
            missing += "X25519"
        }
        try {
            Cipher.getInstance("ChaCha20-Poly1305")
        } catch (e: Exception) {
            missing += "ChaCha20-Poly1305"
        }
        return missing
    }

    // -- Ed25519 ---------------------------------------------------------

    fun generateSigningKey(): KeyPair =
        KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    /** Raw Ed25519 public key (32 bytes) of a key pair. */
    fun publicKeyBytes(keyPair: KeyPair): ByteArray = rawPublicKey(keyPair.public, "Ed25519")

    /** Rebuild an Ed25519 public key from its 32 raw bytes. */
    fun loadPublicKey(raw: ByteArray): PublicKey {
        require(raw.size == 32) { "Ed25519 public key must be 32 bytes" }
        return KeyFactory.getInstance("Ed25519")
            .generatePublic(X509EncodedKeySpec(ED25519_SPKI_PREFIX + raw))
    }

    /** Rebuild an Ed25519 private key from its 32-byte seed. */
    fun loadSigningKey(seed: ByteArray): PrivateKey {
        require(seed.size == 32) { "Ed25519 seed must be 32 bytes" }
        return KeyFactory.getInstance("Ed25519")
            .generatePrivate(PKCS8EncodedKeySpec(ED25519_PKCS8_PREFIX + seed))
    }

    /** The 32-byte seed of an Ed25519 private key. */
    fun signingKeySeed(privateKey: PrivateKey): ByteArray {
        val encoded = privateKey.encoded
        require(encoded.size == 48 && encoded.copyOfRange(0, 16).contentEquals(ED25519_PKCS8_PREFIX)) {
            "not an Ed25519 PKCS8 private key"
        }
        return encoded.copyOfRange(16, 48)
    }

    /**
     * Derive the Ed25519 public key from a 32-byte seed (RFC 8032).
     * The JDK cannot derive a public key from a private key, so the
     * scalar multiplication on Edwards25519 is done here, with
     * BigInteger arithmetic. Verified against JDK-generated key pairs.
     */
    fun ed25519PublicKeyFromSeed(seed: ByteArray): ByteArray {
        require(seed.size == 32) { "Ed25519 seed must be 32 bytes" }
        val h = MessageDigest.getInstance("SHA-512").digest(seed)
        val aBytes = h.copyOfRange(0, 32)
        aBytes[0] = (aBytes[0].toInt() and 248).toByte()
        aBytes[31] = (aBytes[31].toInt() and 127).toByte()
        aBytes[31] = (aBytes[31].toInt() or 64).toByte()
        val a = BigInteger(1, aBytes.reversedArray())
        val point = Edwards25519.scalarMultiply(a, Edwards25519.BASE)
        return Edwards25519.encode(point)
    }

    /** Build an Ed25519 key pair from its 32-byte seed. */
    fun ed25519KeyPairFromSeed(seed: ByteArray): KeyPair {
        val private = loadSigningKey(seed)
        val public = loadPublicKey(ed25519PublicKeyFromSeed(seed))
        return KeyPair(public, private)
    }

    /**
     * Derive the X25519 public key from a 32-byte seed (RFC 7748):
     * the Montgomery ladder of the clamped scalar on the base point.
     * Verified against JDK-generated key pairs.
     */
    fun x25519PublicKeyFromSeed(seed: ByteArray): ByteArray {
        require(seed.size == 32) { "X25519 seed must be 32 bytes" }
        val scalar = seed.copyOf()
        scalar[0] = (scalar[0].toInt() and 248).toByte()
        scalar[31] = (scalar[31].toInt() and 127).toByte()
        scalar[31] = (scalar[31].toInt() or 64).toByte()
        val base = ByteArray(32).also { it[0] = 9 }
        return x25519(scalar, base)
    }

    /** Build an X25519 key pair from its 32-byte seed. */
    fun x25519KeyPairFromSeed(seed: ByteArray): KeyPair {
        val private = loadEncryptionKey(seed)
        val public = loadEncryptionPublicKey(x25519PublicKeyFromSeed(seed))
        return KeyPair(public, private)
    }

    /**
     * X25519 scalar multiplication (RFC 7748), both inputs and the
     * output as 32-byte little-endian values.
     */
    fun x25519(scalarBytes: ByteArray, pointBytes: ByteArray): ByteArray {
        val p = BigInteger("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)
        val a24 = BigInteger.valueOf(121665)
        val scalar = BigInteger(1, scalarBytes.reversedArray())
        val x1Bytes = pointBytes.copyOf()
        x1Bytes[31] = (x1Bytes[31].toInt() and 127).toByte() // clear bit 255
        val x1 = BigInteger(1, x1Bytes.reversedArray())
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val bit = scalar.testBit(t)
            val doSwap = if (bit) 1 else 0
            val swapNow = swap xor doSwap
            if (swapNow == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = doSwap
            // Montgomery ladder step.
            val a = x2.add(z2).mod(p)
            val aa = a.multiply(a).mod(p)
            val b = x2.subtract(z2).mod(p)
            val bb = b.multiply(b).mod(p)
            val e = aa.subtract(bb).mod(p)
            val c = x3.add(z3).mod(p)
            val d = x3.subtract(z3).mod(p)
            val da = d.multiply(a).mod(p)
            val cb = c.multiply(b).mod(p)
            val x3New = da.add(cb).mod(p).let { it.multiply(it).mod(p) }
            val z3New = x1.multiply(da.subtract(cb).mod(p).let { it.multiply(it).mod(p) }).mod(p)
            val x2New = aa.multiply(bb).mod(p)
            val z2New = e.multiply(aa.add(a24.multiply(e)).mod(p)).mod(p)
            x2 = x2New; z2 = z2New; x3 = x3New; z3 = z3New
        }
        if (swap == 1) {
            x2 = x3
            z2 = z3
        }
        val result = x2.multiply(z2.modPow(p.subtract(BigInteger.TWO), p)).mod(p)
        return result.toLittleEndianBytes(32)
    }

    /** Sign `data`, returning the 64-byte signature. */
    fun sign(privateKey: PrivateKey, data: ByteArray): ByteArray {
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(privateKey)
        sig.update(data)
        return sig.sign()
    }

    /**
     * Verify an Ed25519 signature. Returns nothing when valid, throws
     * [java.security.SignatureException] (or [IllegalArgumentException]
     * on a malformed key/signature) when it is not.
     */
    fun verifySignature(publicKeyRaw: ByteArray, signature: ByteArray, data: ByteArray) {
        val publicKey = loadPublicKey(publicKeyRaw)
        val sig = Signature.getInstance("Ed25519")
        sig.initVerify(publicKey)
        sig.update(data)
        if (!sig.verify(signature)) {
            throw java.security.SignatureException("invalid Ed25519 signature")
        }
    }

    /** Like [verifySignature] but returning false instead of throwing. */
    fun verifySignatureQuiet(publicKeyRaw: ByteArray, signature: ByteArray, data: ByteArray): Boolean =
        try {
            verifySignature(publicKeyRaw, signature, data)
            true
        } catch (e: Exception) {
            false
        }

    /** A node's address: SHA-256 of its Ed25519 public key, in hex. */
    fun nodeIdFromPublicKey(publicKeyRaw: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(publicKeyRaw).toHex()

    /** SHA-256 of `data`, in hex. */
    fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).toHex()

    // -- X25519 ----------------------------------------------------------

    fun generateEncryptionKey(): KeyPair =
        KeyPairGenerator.getInstance("X25519").generateKeyPair()

    /** Raw X25519 public key (32 bytes) of a key pair. */
    fun encryptionPublicKeyBytes(keyPair: KeyPair): ByteArray =
        rawPublicKey(keyPair.public, "X25519")

    /** Rebuild an X25519 public key from its 32 raw bytes. */
    fun loadEncryptionPublicKey(raw: ByteArray): PublicKey {
        require(raw.size == 32) { "X25519 public key must be 32 bytes" }
        return KeyFactory.getInstance("X25519")
            .generatePublic(X509EncodedKeySpec(X25519_SPKI_PREFIX + raw))
    }

    /** Rebuild an X25519 private key from its 32-byte seed. */
    fun loadEncryptionKey(seed: ByteArray): PrivateKey {
        require(seed.size == 32) { "X25519 seed must be 32 bytes" }
        return KeyFactory.getInstance("X25519")
            .generatePrivate(PKCS8EncodedKeySpec(X25519_PKCS8_PREFIX + seed))
    }

    /** The 32-byte seed of an X25519 private key. */
    fun encryptionKeySeed(privateKey: PrivateKey): ByteArray {
        val encoded = privateKey.encoded
        require(encoded.size == 48 && encoded.copyOfRange(0, 16).contentEquals(X25519_PKCS8_PREFIX)) {
            "not an X25519 PKCS8 private key"
        }
        return encoded.copyOfRange(16, 48)
    }

    private fun rawPublicKey(publicKey: PublicKey, algorithm: String): ByteArray {
        val encoded = publicKey.encoded
        val prefix = if (algorithm == "Ed25519") ED25519_SPKI_PREFIX else X25519_SPKI_PREFIX
        require(encoded.size == 44 && encoded.copyOfRange(0, 12).contentEquals(prefix)) {
            "not a raw $algorithm public key"
        }
        return encoded.copyOfRange(12, 44)
    }

    // -- E2EE (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) ------------------

    /**
     * HKDF-SHA256 (RFC 5869) with a null salt and `info`, returning
     * `length` bytes. A null salt is a string of HashLen zeros.
     */
    fun hkdfSha256(ikm: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val hashLen = 32
        val salt = ByteArray(hashLen) // null salt = zeros
        val prk = hmacSha256(salt, ikm)
        val out = ByteArrayOutputStream2(length)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /**
     * Encrypt `plaintext` for the owner of `recipientPubkeyRaw`
     * (32 raw X25519 bytes). A fresh ephemeral key is generated per
     * message, so the envelope carries everything the recipient needs.
     */
    fun encryptFor(recipientPubkeyRaw: ByteArray, plaintext: ByteArray): Envelope {
        val ephemeral = generateEncryptionKey()
        val recipientPublic = loadEncryptionPublicKey(recipientPubkeyRaw)
        val agreement = KeyAgreement.getInstance("X25519")
        agreement.init(ephemeral.private)
        agreement.doPhase(recipientPublic, true)
        val sharedSecret = agreement.generateSecret()
        val key = hkdfSha256(sharedSecret, E2EE_INFO.toByteArray(Charsets.UTF_8))
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        val ciphertext = cipher.doFinal(plaintext)
        return Envelope(encryptionPublicKeyBytes(ephemeral), nonce, ciphertext)
    }

    /**
     * Decrypt an envelope created by [encryptFor]. Throws when the
     * envelope was altered or the key is not the recipient's.
     */
    fun decryptWith(privateKey: PrivateKey, envelope: Envelope): ByteArray {
        val ephemeralPublic = loadEncryptionPublicKey(envelope.ephemeralPubkey)
        val agreement = KeyAgreement.getInstance("X25519")
        agreement.init(privateKey)
        agreement.doPhase(ephemeralPublic, true)
        val sharedSecret = agreement.generateSecret()
        val key = hkdfSha256(sharedSecret, E2EE_INFO.toByteArray(Charsets.UTF_8))
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(envelope.nonce))
        return cipher.doFinal(envelope.ciphertext)
    }

    // Small growable byte buffer (avoids importing java.io everywhere).
    private class ByteArrayOutputStream2(capacity: Int) {        private var buf = ByteArray(maxOf(capacity, 32))
        private var count = 0

        fun write(bytes: ByteArray) {
            if (count + bytes.size > buf.size) {
                buf = buf.copyOf(maxOf(buf.size * 2, count + bytes.size))
            }
            bytes.copyInto(buf, count)
            count += bytes.size
        }

        fun size(): Int = count
        fun toByteArray(): ByteArray = buf.copyOf(count)
    }
}

// ---------------------------------------------------------------------------
// Edwards25519 arithmetic (RFC 8032), only what public-key derivation
// needs: scalar multiplication of the base point and point encoding.
// Extended coordinates (X, Y, T, Z) with a = -1, Hisil's addition
// formulas (which also double correctly).
// ---------------------------------------------------------------------------

internal object Edwards25519 {
    private val P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19))
    private val D: BigInteger by lazy {
        val neg121665 = BigInteger.valueOf(-121665)
        val inv121666 = BigInteger.valueOf(121666).modPow(P.subtract(BigInteger.TWO), P)
        neg121665.multiply(inv121666).mod(P)
    }

    /** A point in extended coordinates (X, Y, T, Z). */
    data class Point(val x: BigInteger, val y: BigInteger, val t: BigInteger, val z: BigInteger)

    val IDENTITY = Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ZERO, BigInteger.ONE)

    /** The base point, from RFC 8032. */
    val BASE: Point by lazy {
        val bx = BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202")
        val by = BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960")
        Point(bx, by, bx.multiply(by).mod(P), BigInteger.ONE)
    }

    fun add(p: Point, q: Point): Point {
        val a = p.y.subtract(p.x).mod(P).multiply(q.y.subtract(q.x).mod(P)).mod(P)
        val b = p.y.add(p.x).mod(P).multiply(q.y.add(q.x).mod(P)).mod(P)
        val c = p.t.multiply(q.t).mod(P).multiply(D).multiply(BigInteger.TWO).mod(P)
        val d = p.z.multiply(q.z).mod(P).multiply(BigInteger.TWO).mod(P)
        val e = b.subtract(a).mod(P)
        val f = d.subtract(c).mod(P)
        val g = d.add(c).mod(P)
        val h = b.add(a).mod(P)
        return Point(
            e.multiply(f).mod(P),
            g.multiply(h).mod(P),
            e.multiply(h).mod(P),
            f.multiply(g).mod(P),
        )
    }

    fun scalarMultiply(scalar: BigInteger, point: Point): Point {
        var result = IDENTITY
        for (bit in 254 downTo 0) {
            result = add(result, result)
            if (scalar.testBit(bit)) result = add(result, point)
        }
        return result
    }

    /** Encode a point: y as 32 little-endian bytes, bit 255 = x parity. */
    fun encode(point: Point): ByteArray {
        val zInv = point.z.modPow(P.subtract(BigInteger.TWO), P)
        val x = point.x.multiply(zInv).mod(P)
        val y = point.y.multiply(zInv).mod(P)
        val out = y.toLittleEndianBytes(32)
        if (x.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
        return out
    }
}

/** Big-endian [BigInteger] as a fixed-length little-endian byte array. */
internal fun BigInteger.toLittleEndianBytes(length: Int): ByteArray {
    val bigEndian = this.toByteArray() // may have a leading zero byte
    val out = ByteArray(length)
    val stripped = if (bigEndian.isNotEmpty() && bigEndian[0] == 0.toByte()) bigEndian.copyOfRange(1, bigEndian.size) else bigEndian
    require(stripped.size <= length) { "integer does not fit in $length bytes" }
    for (i in stripped.indices) {
        out[i] = stripped[stripped.size - 1 - i]
    }
    return out
}
