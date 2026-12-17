package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PacketTest {

    private fun alice() = Identity.generate("Alice")
    private fun bob() = Identity.generate("Bob")

    private fun textPacket(identity: Identity, destination: String, text: String): RmpPacket {
        val packet = RmpPacket(
            type = PacketType.TEXT,
            origin = identity.nodeId,
            originPubkey = identity.publicKeyBytes,
            destination = destination,
            payload = linkedMapOf("encrypted" to false, "text" to text),
        )
        return packet.sign { identity.sign(it) }
    }

    @Test
    fun `json round trip keeps the signature valid`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val raw = packet.toJsonBytes()
        val decoded = RmpPacket.fromBytes(raw)
        assertEquals(packet, decoded)
        assertTrue(decoded.verify())
    }

    @Test
    fun `cbor round trip keeps the signature valid`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val raw = packet.toCbor()
        val decoded = RmpPacket.fromBytes(raw)
        assertEquals(packet, decoded)
        assertTrue(decoded.verify())
    }

    @Test
    fun `json and cbor carry the same signature`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val fromJson = RmpPacket.fromBytes(packet.toJsonBytes())
        val fromCbor = RmpPacket.fromBytes(packet.toCbor())
        assertArrayEquals(fromJson.signature, fromCbor.signature)
        assertEquals(fromJson, fromCbor)
    }

    @Test
    fun `fromBytes auto-detects the encoding by the first byte`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        assertTrue(RmpPacket.fromBytes(packet.toJsonBytes()).verify())
        assertTrue(RmpPacket.fromBytes(packet.toCbor()).verify())
    }

    @Test
    fun `all types round trip through cbor`() {
        val alice = alice()
        val bob = bob()
        val packets = listOf(
            textPacket(alice, bob.nodeId, "hi") to alice,
            RmpPacket(PacketType.LOCATION, alice.nodeId, alice.publicKeyBytes, bob.nodeId, linkedMapOf("latitude" to -15.7801, "longitude" to -47.9292, "note" to "Goiânia")) to alice,
            RmpPacket(PacketType.SOS, alice.nodeId, alice.publicKeyBytes, BROADCAST_DESTINATION, linkedMapOf("text" to "Help!", "latitude" to -15.7801, "longitude" to -47.9292)) to alice,
            RmpPacket(PacketType.SOS, alice.nodeId, alice.publicKeyBytes, BROADCAST_DESTINATION, linkedMapOf("text" to "SOS!")) to alice,
            RmpPacket(PacketType.BROADCAST, alice.nodeId, alice.publicKeyBytes, BROADCAST_DESTINATION, linkedMapOf("text" to "Shelter open.", "category" to "alert", "official" to true)) to alice,
            RmpPacket(
                PacketType.PAYMENT_INTENT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
                linkedMapOf(
                    "intent" to linkedMapOf<String, JsonValue>(
                        "intent_id" to "intent-1", "payer" to alice.nodeId, "payee" to bob.nodeId,
                        "amount" to 1500L, "currency" to "BRL", "memo" to "bread",
                        "created_at" to 1796123456.789, "expires_at" to 1796728256.789,
                        "signature" to null,
                    ),
                ),
            ) to alice,
            RmpPacket(PacketType.ACK, bob.nodeId, bob.publicKeyBytes, alice.nodeId, linkedMapOf("received" to true, "packet_id" to "aa".repeat(16))) to bob,
        )
        for ((packet, signer) in packets) {
            val signed = packet.sign { signer.sign(it) }
            val decoded = RmpPacket.fromBytes(signed.toCbor())
            assertEquals(signed, decoded, "failed for ${packet.type}")
            assertTrue(decoded.verify(), "signature failed for ${packet.type}")
            // And through JSON too.
            assertEquals(signed, RmpPacket.fromBytes(signed.toJsonBytes()))
        }
    }

    @Test
    fun `short text cbor fits lora, json does not`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hi")
        assertTrue(packet.toJsonBytes().size > 200, "JSON should not fit LoRa")
        // With the 16-byte ttl_proof in the frame a short unicast
        // text is just inside one LoRa frame.
        assertTrue(packet.toCbor().size < 200, "CBOR should fit LoRa")
    }

    @Test
    fun `sos cbor fits lora`() {
        val alice = alice()
        val packet = RmpPacket(
            PacketType.SOS, alice.nodeId, alice.publicKeyBytes, BROADCAST_DESTINATION,
            linkedMapOf("text" to "Help!"),
        ).sign { alice.sign(it) }
        assertTrue(packet.toCbor().size < 200)
    }

    @Test
    fun `short location cbor exceeds one lora frame`() {
        val alice = alice()
        val packet = RmpPacket(
            PacketType.LOCATION, alice.nodeId, alice.publicKeyBytes, bob().nodeId,
            linkedMapOf("latitude" to -15.7801, "longitude" to -47.9292, "note" to ""),
        ).sign { alice.sign(it) }
        // Since the 16-byte ttl_proof joined the frame, a unicast
        // LOCATION no longer fits one LoRa frame whole; it travels
        // fragmented, like a long text.
        assertTrue(packet.toCbor().size > 200)
    }

    @Test
    fun `tampered payload invalidates the signature`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val tampered = packet.copy(payload = linkedMapOf("encrypted" to false, "text" to "Hello?"))
        assertFalse(tampered.verify())
        // Tampering the CBOR bytes also breaks verification.
        val raw = packet.toCbor().copyOf()
        // Flip a signature byte (the ttl_proof entry follows it).
        raw[raw.size - 20] = (raw[raw.size - 20].toInt() xor 1).toByte()
        val decoded = RmpPacket.fromBytes(raw)
        assertFalse(decoded.verify())
    }

    @Test
    fun `tampered signature invalidates verification`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val badSignature = packet.signature!!.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse(packet.copy(signature = badSignature).verify())
    }

    @Test
    fun `tampered destination invalidates the signature`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        assertFalse(packet.copy(destination = alice.nodeId).verify())
    }

    @Test
    fun `unsigned packet does not verify`() {
        val alice = alice()
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob().nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hello!"),
        )
        assertNull(packet.signature)
        assertFalse(packet.verify())
    }

    @Test
    fun `forwarded decreases ttl and keeps id and signature`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val forwarded = packet.forwarded()
        assertEquals(packet.ttl - 1, forwarded.ttl)
        assertEquals(packet.packetId, forwarded.packetId)
        assertArrayEquals(packet.signature, forwarded.signature)
        // The proof advanced one chain step, in a fresh array, and
        // the forwarded copy still verifies end to end.
        assertArrayEquals(ttlChainStep(packet.ttlProof), forwarded.ttlProof)
        assertTrue(forwarded.ttlProof !== packet.ttlProof)
        assertTrue(forwarded.verify())
        // Inflating the TTL back without the preimage does not.
        assertFalse(forwarded.copy(ttl = packet.ttl).verify())
    }

    @Test
    fun `origin is derived from the public key on decode`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val decoded = RmpPacket.fromBytes(packet.toCbor())
        assertEquals(Crypto.nodeIdFromPublicKey(alice.publicKeyBytes), decoded.origin)
    }

    @Test
    fun `fromBytes rejects non-canonical base64`() {
        // Junk characters, excess padding and non-zero trailing
        // bits are a second spelling of the signed bytes: the
        // Python reference once accepted them (its default decoder
        // discards junk) while this decoder rejected them. Only
        // the canonical encoding is well-formed, in both.
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "hi")
        val json = String(packet.toJsonBytes(), Charsets.UTF_8)
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for (field in listOf("origin_pubkey", "signature")) {
            val value = Regex("\"$field\": \"([^\"]+)\"").find(json)!!.groupValues[1]
            val i = value.trimEnd('=').length - 1
            val flipped = value.substring(0, i) +
                alphabet[alphabet.indexOf(value[i]) xor 1] + value.substring(i + 1)
            for (mutated in listOf(
                value.substring(0, 4) + "! \\n" + value.substring(4),
                value + "===",
                flipped,
            )) {
                assertThrows(IllegalArgumentException::class.java) {
                    RmpPacket.fromBytes(json.replace(value, mutated).toByteArray(Charsets.UTF_8))
                }
            }
        }
    }

    @Test
    fun `fromBytes rejects non-json constants`() {
        // NaN / Infinity / -Infinity are not JSON. The Python
        // reference once accepted them (its parser does by default,
        // and the canonical signing form spells a non-finite float
        // that way), so a signed LOCATION packet with a NaN
        // latitude verified there while this decoder dropped it.
        // Both decoders reject the literals now (SPEC section 2.2);
        // a non-finite float can still arrive over CBOR.
        val alice = alice()
        for (value in listOf(Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY)) {
            val packet = RmpPacket(
                PacketType.LOCATION, alice.nodeId, alice.publicKeyBytes, bob().nodeId,
                linkedMapOf("latitude" to value, "longitude" to 0.0, "note" to ""),
            ).sign { alice.sign(it) }
            assertThrows(IllegalArgumentException::class.java) {
                RmpPacket.fromBytes(packet.toJsonBytes())
            }
        }
    }

    @Test
    fun `fromBytes rejects invalid json`() {
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromBytes("{not json".toByteArray(Charsets.UTF_8)) }
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromBytes("[1,2]".toByteArray(Charsets.UTF_8)) }
    }

    @Test
    fun `fromDict rejects unknown version and unknown type`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val dict = packet.toDict().toMutableMap()
        dict["version"] = 99L
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(dict) }
        dict["version"] = 1L
        dict["type"] = "NOPE"
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(dict) }
        dict["type"] = "TEXT"
        dict.remove("packet_id")
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(dict) }
        val noProof = packet.toDict().toMutableMap()
        noProof.remove("ttl_proof")
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(noProof) }
    }

    @Test
    fun `fromDict rejects coerced field types`() {
        // Field types are exact, never coerced (SPEC section 2.2):
        // a float spelling of an integer, a numeric string field, a
        // payload as a list of pairs and a non-string/empty
        // signature are malformed — the Python reference once
        // coerced all of these to the signed content and verified
        // packets this decoder dropped.
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val mutations: List<Pair<String, Any?>> = listOf(
            "origin" to 123L,
            "destination" to 456L,
            "packet_id" to 789L,
            "timestamp" to 2026L,
            "payload" to listOf(listOf("text", "hi")),
            "ttl" to "5",
            "ttl" to 5.9,
            "ttl" to 5.0,
            "ttl" to true,
            "version" to true,
            "version" to 1.0,
            "signature" to 123L,
            "signature" to "",
            "ttl_proof" to 123L,
            "ttl_proof" to "",
            "ttl_proof" to ByteArray(15).toBase64(),
            "ttl_proof" to ByteArray(17).toBase64(),
            "ttl_proof" to "not canonical base64!!",
        )
        for ((field, value) in mutations) {
            val dict = packet.toDict().toMutableMap()
            dict[field] = value
            assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromDict(dict) }
        }
    }

    @Test
    fun `fromCbor rejects unknown version`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val raw = packet.toCbor().copyOf()
        // The version is key 1, value 2, at the start of the map: aa 01 02 ...
        assertEquals(0xaa.toByte(), raw[0])
        raw[2] = 3 // version 3: a valid int, but unsupported
        assertThrows(IllegalArgumentException::class.java) { RmpPacket.fromBytes(raw) }
    }

    @Test
    fun `cbor uses version 2`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Hello!")
        val data = Cbor.decode(packet.toCbor()) as CborValue.Map
        assertEquals(CborValue.IntVal(2), data.getInt(1))
    }

    @Test
    fun `encrypted text round trips through cbor`() {
        val alice = alice()
        val bob = bob()
        val envelope = Crypto.encryptFor(bob.encryptionPublicKeyBytes, "Secret!".toByteArray(Charsets.UTF_8))
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf(
                "encrypted" to true,
                "ephemeral_pubkey" to envelope.ephemeralPubkey.toBase64(),
                "nonce" to envelope.nonce.toBase64(),
                "ciphertext" to envelope.ciphertext.toBase64(),
            ),
        ).sign { alice.sign(it) }
        val decoded = RmpPacket.fromBytes(packet.toCbor())
        assertEquals(packet, decoded)
        assertTrue(decoded.verify())
        val decrypted = Crypto.decryptWith(
            bob.encryptionKeyPair.private,
            Envelope(
                (decoded.payload["ephemeral_pubkey"] as String).base64ToBytes(),
                (decoded.payload["nonce"] as String).base64ToBytes(),
                (decoded.payload["ciphertext"] as String).base64ToBytes(),
            ),
        )
        assertEquals("Secret!", decrypted.toString(Charsets.UTF_8))
    }

    @Test
    fun `unicode text signs and verifies`() {
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "Olá, mundo! 🎉 Café na praia?")
        assertTrue(packet.verify())
        assertEquals(packet, RmpPacket.fromBytes(packet.toCbor()))
        assertEquals(packet, RmpPacket.fromBytes(packet.toJsonBytes()))
    }

    @Test
    fun `default ttl is 5 and packet ids are unique`() {
        val alice = alice()
        val a = textPacket(alice, bob().nodeId, "a")
        val b = textPacket(alice, bob().nodeId, "b")
        assertEquals(5, a.ttl)
        assertNotEquals(a.packetId, b.packetId)
        assertEquals(32, a.packetId.length)
    }

    @Test
    fun `two packets with the same fields have the same signing bytes`() {
        val alice = alice()
        val bob = bob()
        val a = textPacket(alice, bob.nodeId, "same")
        val b = a.copy(signature = null)
        assertArrayEquals(a.canonicalSigningBytes(), b.canonicalSigningBytes())
    }

    @Test
    fun `fromCbor rejects coerced field types`() {
        // Field types are exact in CBOR too, never coerced (SPEC
        // section 2.2): the Python reference once int()ed/str()ed/
        // bool()ed version 2.0, ttl "5"/5.9/true, a float/string
        // timestamp, integer ids, a TEXT payload of integer 123
        // (the signed text "123") and a BROADCAST official of
        // 1/"yes" (the signed true), and verified packets this
        // decoder dropped. A missing signature key, a non-text
        // LOCATION note and an envelope with extra items were
        // second spellings this decoder once accepted instead.
        val alice = alice()
        val packet = textPacket(alice, bob().nodeId, "123")
        val base = Cbor.decode(packet.toCbor()) as CborValue.Map
        fun mutated(key: Long, value: CborValue?): ByteArray {
            val entries = base.entries.filter { it.first != CborValue.IntVal(key) } +
                listOfNotNull(value?.let { CborValue.IntVal(key) to it })
            return Cbor.encode(CborValue.Map(entries))
        }
        val mutations: List<Pair<Long, CborValue?>> = listOf(
            1L to CborValue.FloatVal(2.0),
            2L to CborValue.Bool(true),
            2L to CborValue.FloatVal(0.0),
            3L to CborValue.IntVal(123),
            5L to CborValue.IntVal(123),
            6L to CborValue.Text("5"),
            6L to CborValue.FloatVal(5.9),
            6L to CborValue.FloatVal(5.0),
            6L to CborValue.Bool(true),
            6L to CborValue.IntVal(1L shl 31),
            7L to CborValue.FloatVal(1797190573849836.0),
            7L to CborValue.Text("1797190573849836"),
            8L to CborValue.IntVal(123),
            8L to CborValue.Array(listOf(CborValue.Bytes(byteArrayOf(1)))),
            8L to CborValue.Array(
                listOf(
                    CborValue.Bytes(byteArrayOf(1)), CborValue.Bytes(byteArrayOf(2)),
                    CborValue.Bytes(byteArrayOf(3)), CborValue.Bytes(byteArrayOf(4)),
                ),
            ),
            9L to null, // missing signature key is not unsigned
            10L to null, // missing ttl_proof key is not unproven
            10L to CborValue.Text("proof"),
            10L to CborValue.Bytes(ByteArray(15)),
            10L to CborValue.Bytes(ByteArray(17)),
        )
        for ((key, value) in mutations) {
            assertThrows(IllegalArgumentException::class.java) {
                RmpPacket.fromBytes(mutated(key, value))
            }
        }
        // BROADCAST official/text/category and LOCATION note.
        val broadcast = RmpPacket(
            PacketType.BROADCAST, alice.nodeId, alice.publicKeyBytes, BROADCAST_DESTINATION,
            linkedMapOf("text" to "hi", "category" to "alert", "official" to true),
        ).sign { alice.sign(it) }
        val bcBase = Cbor.decode(broadcast.toCbor()) as CborValue.Map
        val bcPayload = (bcBase.getInt(8) as CborValue.Map).entries
        for ((payloadKey, value) in listOf(
            1L to CborValue.IntVal(123), 2L to CborValue.IntVal(123),
            3L to CborValue.IntVal(1), 3L to CborValue.Text("yes"),
        )) {
            val payload = CborValue.Map(
                bcPayload.filter { it.first != CborValue.IntVal(payloadKey) } +
                    (CborValue.IntVal(payloadKey) to value),
            )
            val entries = bcBase.entries.filter { it.first != CborValue.IntVal(8) } +
                (CborValue.IntVal(8) to payload)
            assertThrows(IllegalArgumentException::class.java) {
                RmpPacket.fromBytes(Cbor.encode(CborValue.Map(entries)))
            }
        }
        val location = RmpPacket(
            PacketType.LOCATION, alice.nodeId, alice.publicKeyBytes, bob().nodeId,
            linkedMapOf("latitude" to 0.0, "longitude" to 0.0, "note" to ""),
        ).sign { alice.sign(it) }
        val locBase = Cbor.decode(location.toCbor()) as CborValue.Map
        val locPayload = (locBase.getInt(8) as CborValue.Map).entries
        val payload = CborValue.Map(
            locPayload.filter { it.first != CborValue.IntVal(3) } +
                (CborValue.IntVal(3) to CborValue.IntVal(123)),
        )
        val entries = locBase.entries.filter { it.first != CborValue.IntVal(8) } +
            (CborValue.IntVal(8) to payload)
        assertThrows(IllegalArgumentException::class.java) {
            RmpPacket.fromBytes(Cbor.encode(CborValue.Map(entries)))
        }
    }
}
