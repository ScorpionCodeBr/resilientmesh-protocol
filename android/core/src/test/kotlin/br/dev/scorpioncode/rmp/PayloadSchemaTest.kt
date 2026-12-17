package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Payload schema and canonical-field validation on receive (mirrors
// tests/test_payload_schema.py in the Python reference).
//
// A valid signature proves who signed a packet, not that its fields
// mean anything: before this gate, a signed packet with a malformed
// payload or non-canonical id/timestamp/destination was delivered,
// relayed, stored and remembered by deduplication like a genuine
// message. Every malformed packet below is properly signed by its
// origin — the signature is not what rejects it (asserted in
// `assertInvalid`).
// ---------------------------------------------------------------------------

class PayloadSchemaTest {

    private val sender = Identity.generate("sender")

    // One fixed seed for every packet below: the packet_id is its
    // hash-chain commitment and the ttl_proof at TTL 5 is the seed,
    // so packets verify unless a test deliberately breaks a field.
    // A caller that overrides packetId breaks the commitment on
    // purpose (a malformed id can never carry a matching proof).
    private val seed = ByteArray(TTL_PROOF_BYTES) { it.toByte() }

    private fun signed(
        type: PacketType,
        destination: String,
        payload: Map<String, JsonValue>,
        packetId: String? = null,
        origin: String = sender.nodeId,
        timestamp: String = "2026-12-07T12:00:00+00:00",
    ): RmpPacket = RmpPacket(
        type = type,
        origin = origin,
        originPubkey = sender.publicKeyBytes,
        destination = destination,
        payload = payload,
        packetId = packetId,
        timestamp = timestamp,
        ttlProof = seed,
    ).sign { sender.sign(it) }

    private fun receiver(): MeshNode = MeshNode(Identity.generate("receiver"))

    /** The packet is "invalid" and leaves no trace: not delivered,
     * not stored, not remembered by deduplication (so it cannot
     * poison a later genuine packet reusing its id), not charged
     * to the origin's rate-limit budget, and its sender is not
     * recorded as a neighbor. */
    private fun assertInvalid(
        packet: RmpPacket,
        receiver: MeshNode = receiver(),
        verifyExpected: Boolean = true,
    ): MeshNode {
        // A malformed packet_id can never carry a matching ttl_proof
        // (the id is the commitment), so those cases pass
        // verifyExpected = false; every other case is properly
        // signed and proven, and the schema gate alone rejects it.
        assertEquals(
            verifyExpected, packet.verify(),
            "the signature/proof validity is as the case intends",
        )
        assertEquals("invalid", receiver.receive(packet.toJsonBytes()))
        assertTrue(receiver.inbox.isEmpty())
        assertEquals(0, receiver.store.size())
        assertEquals(0, receiver.router.seenCount())
        assertEquals(0, receiver.router.rateLimiter.packetsInWindow(packet.origin))
        assertTrue(receiver.neighbors.isEmpty())
        return receiver
    }

    private fun assertAccepted(
        packet: RmpPacket,
        receiver: MeshNode,
        expected: String,
    ) {
        assertEquals(expected, receiver.receive(packet.toJsonBytes()))
        assertEquals(listOf(packet.packetId), receiver.inbox.map { it.packetId })
    }

    // -- TEXT ---------------------------------------------------------------

    @Test
    fun `malformed text payload is invalid`() {
        val payloads = listOf<Map<String, JsonValue>>(
            emptyMap(),
            linkedMapOf("text" to 123),
            linkedMapOf("text" to null),
            linkedMapOf("encrypted" to false),
            linkedMapOf("encrypted" to false, "text" to 123),
            linkedMapOf("encrypted" to "yes", "text" to "hi"),
            linkedMapOf("encrypted" to 1, "text" to "hi"),
            linkedMapOf("encrypted" to null, "text" to "hi"),
            // Envelope without the encrypted flag, and plaintext mixed
            // with envelope fields: ambiguous, not one or the other.
            linkedMapOf(
                "ephemeral_pubkey" to "AA==", "nonce" to "AA==", "ciphertext" to "AA==",
            ),
            linkedMapOf("text" to "hi", "ciphertext" to "AA=="),
            // Encrypted but missing / mistyped envelope fields, or
            // carrying plaintext alongside the envelope.
            linkedMapOf("encrypted" to true),
            linkedMapOf(
                "encrypted" to true, "ephemeral_pubkey" to "AA==", "nonce" to "AA==",
            ),
            linkedMapOf(
                "encrypted" to true,
                "ephemeral_pubkey" to 7,
                "nonce" to "AA==",
                "ciphertext" to "AA==",
            ),
            linkedMapOf(
                "encrypted" to true,
                "text" to "hi",
                "ephemeral_pubkey" to "AA==",
                "nonce" to "AA==",
                "ciphertext" to "AA==",
            ),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertInvalid(signed(PacketType.TEXT, receiver.nodeId, payload), receiver)
        }
    }

    @Test
    fun `well formed text payload is delivered`() {
        val payloads = listOf<Map<String, JsonValue>>(
            linkedMapOf("text" to "hi"), // bare form older senders use
            linkedMapOf("encrypted" to false, "text" to "hi"),
            linkedMapOf(
                "encrypted" to true,
                "ephemeral_pubkey" to "AA==",
                "nonce" to "AA==",
                "ciphertext" to "AA==",
            ),
            // Extra fields are tolerated: a newer sender may add some.
            linkedMapOf("text" to "hi", "future_field" to 123),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertAccepted(
                signed(PacketType.TEXT, receiver.nodeId, payload), receiver, "delivered",
            )
        }
    }

    // -- SOS / LOCATION / BROADCAST ------------------------------------------

    @Test
    fun `malformed sos payload is invalid`() {
        val payloads = listOf<Map<String, JsonValue>>(
            emptyMap(),
            linkedMapOf("text" to 123),
            linkedMapOf("text" to "help", "latitude" to -16.68), // one coordinate only
            linkedMapOf("text" to "help", "longitude" to -49.25),
            linkedMapOf("text" to "help", "latitude" to 90.1, "longitude" to 0.0),
            linkedMapOf("text" to "help", "latitude" to 0.0, "longitude" to -180.1),
            linkedMapOf("text" to "help", "latitude" to "north", "longitude" to 0.0),
            linkedMapOf("text" to "help", "latitude" to true, "longitude" to 0.0),
            linkedMapOf("text" to "help", "latitude" to null, "longitude" to 0.0),
            linkedMapOf(
                "text" to "help", "latitude" to Long.MAX_VALUE, "longitude" to 0.0,
            ),
        )
        for (payload in payloads) {
            assertInvalid(signed(PacketType.SOS, BROADCAST_DESTINATION, payload))
        }
    }

    @Test
    fun `well formed sos payload is delivered`() {
        val payloads = listOf<Map<String, JsonValue>>(
            linkedMapOf("text" to "help"),
            linkedMapOf("text" to "help", "latitude" to -16.68, "longitude" to -49.25),
            // The WGS84 corners themselves are in range.
            linkedMapOf("text" to "help", "latitude" to 90, "longitude" to -180),
            linkedMapOf("text" to "help", "latitude" to -90.0, "longitude" to 180.0),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertAccepted(
                signed(PacketType.SOS, BROADCAST_DESTINATION, payload), receiver, "relayed",
            )
        }
    }

    @Test
    fun `sos with nan or infinite coordinate over cbor is invalid`() {
        // NaN and the infinities have no JSON spelling, but CBOR
        // carries them as floats.
        for (latitude in listOf(Double.NaN, Double.POSITIVE_INFINITY)) {
            val packet = signed(
                PacketType.SOS,
                BROADCAST_DESTINATION,
                linkedMapOf(
                    "text" to "help", "latitude" to latitude, "longitude" to 0.0,
                ),
            )
            val receiver = receiver()
            assertEquals("invalid", receiver.receive(packet.toCbor()))
            assertTrue(receiver.inbox.isEmpty())
            assertEquals(0, receiver.store.size())
            assertEquals(0, receiver.router.seenCount())
        }
    }

    @Test
    fun `malformed location payload is invalid`() {
        val payloads = listOf<Map<String, JsonValue>>(
            emptyMap(),
            linkedMapOf("latitude" to -16.68),
            linkedMapOf("longitude" to -49.25),
            linkedMapOf("latitude" to -90.1, "longitude" to 0.0),
            linkedMapOf("latitude" to 0.0, "longitude" to 180.1),
            linkedMapOf("latitude" to null, "longitude" to 0.0),
            linkedMapOf("latitude" to 0.0, "longitude" to false),
            linkedMapOf("latitude" to 0.0, "longitude" to 0.0, "note" to 123),
            // A present null note is not a missing note.
            linkedMapOf("latitude" to 0.0, "longitude" to 0.0, "note" to null),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertInvalid(signed(PacketType.LOCATION, receiver.nodeId, payload), receiver)
        }
    }

    @Test
    fun `well formed location payload is delivered`() {
        val payloads = listOf<Map<String, JsonValue>>(
            linkedMapOf("latitude" to -16.68, "longitude" to -49.25),
            linkedMapOf("latitude" to 0, "longitude" to 0, "note" to ""),
            linkedMapOf("latitude" to 90.0, "longitude" to 180.0, "note" to "here"),
            linkedMapOf("latitude" to -90.0, "longitude" to -180.0, "note" to "corner"),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertAccepted(
                signed(PacketType.LOCATION, receiver.nodeId, payload), receiver, "delivered",
            )
        }
    }

    @Test
    fun `malformed broadcast payload is invalid`() {
        val payloads = listOf<Map<String, JsonValue>>(
            emptyMap(),
            linkedMapOf("text" to 123),
            linkedMapOf("text" to "alert", "official" to "yes"),
            linkedMapOf("text" to "alert", "official" to 1),
            linkedMapOf("text" to "alert", "official" to null),
        )
        for (payload in payloads) {
            assertInvalid(signed(PacketType.BROADCAST, BROADCAST_DESTINATION, payload))
        }
    }

    @Test
    fun `well formed broadcast payload is delivered`() {
        val payloads = listOf<Map<String, JsonValue>>(
            linkedMapOf("text" to "alert"),
            linkedMapOf("text" to "alert", "category" to "info", "official" to false),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertAccepted(
                signed(PacketType.BROADCAST, BROADCAST_DESTINATION, payload),
                receiver,
                "relayed",
            )
        }
        // `official: true` is schema-valid; the trust gate, not the
        // schema gate, decides delivery: relayed, counted, not shown.
        val receiver = receiver()
        val official = signed(
            PacketType.BROADCAST,
            BROADCAST_DESTINATION,
            linkedMapOf("text" to "alert", "official" to true),
        )
        assertEquals("relayed", receiver.receive(official.toJsonBytes()))
        assertTrue(receiver.inbox.isEmpty())
        assertEquals(1, receiver.officialDropped)
    }

    // -- PAYMENT_INTENT -------------------------------------------------------

    private fun intent(
        vararg overrides: Pair<String, JsonValue>,
    ): Map<String, JsonValue> {
        val intent = linkedMapOf<String, JsonValue>(
            "intent_id" to "ab".repeat(16),
            "payer" to sender.nodeId,
            "payee" to "cd".repeat(32),
            "amount" to 1500L,
            "currency" to "BRL",
            "memo" to "bread",
            "created_at" to 1_700_000_000.0,
            "expires_at" to 4_000_000_000.0,
            "signature" to "AA==",
        )
        for ((key, value) in overrides) intent[key] = value
        return intent
    }

    @Test
    fun `malformed payment payload is invalid`() {
        val payloads = listOf<Map<String, JsonValue>>(
            emptyMap(),
            linkedMapOf("intent" to "pay me"),
            linkedMapOf("intent" to null),
            linkedMapOf("intent" to intent("amount" to 0L)),
            linkedMapOf("intent" to intent("amount" to -1L)),
            linkedMapOf("intent" to intent("amount" to 1_000_000_000_000_001L)),
            linkedMapOf("intent" to intent("amount" to true)),
            linkedMapOf("intent" to intent("amount" to 15.0)),
            linkedMapOf("intent" to intent("amount" to "1500")),
            linkedMapOf("intent" to intent("amount" to null)),
            linkedMapOf("intent" to intent("currency" to "brl")),
            linkedMapOf("intent" to intent("currency" to "BR")),
            linkedMapOf("intent" to intent("currency" to "BRLBRLBRL")),
            linkedMapOf("intent" to intent("currency" to 123)),
            linkedMapOf("intent" to intent("currency" to null)),
            linkedMapOf("intent" to intent("memo" to "x".repeat(1001))),
            // 501 two-byte characters: over the byte bound, not the
            // character count.
            linkedMapOf("intent" to intent("memo" to "é".repeat(501))),
            linkedMapOf("intent" to intent("memo" to 123)),
            linkedMapOf("intent" to intent("memo" to null)),
            // An unpaired surrogate has no UTF-8 spelling; Python's
            // memo.encode("utf-8") refuses it, so the gate does too.
            linkedMapOf("intent" to intent("memo" to "\uD800")),
        )
        for (payload in payloads) {
            val receiver = receiver()
            assertInvalid(
                signed(PacketType.PAYMENT_INTENT, receiver.nodeId, payload), receiver,
            )
        }
    }

    @Test
    fun `payment at creation bounds is delivered`() {
        val receiver = receiver()
        val senderNode = MeshNode(sender)
        // The amount cap itself, an 8-character alphanumeric
        // currency, and a memo of exactly 1000 UTF-8 bytes (500
        // two-byte characters), signed for real so the delivery
        // gate passes too.
        val packet = senderNode.sendPaymentIntent(
            receiver.nodeId,
            1_000_000_000_000_000L,
            currency = "ABC12345",
            memo = "é".repeat(500),
        )
        assertAccepted(packet, receiver, "delivered")
        assertEquals(0, receiver.paymentDropped)

        // The smallest amount and a 3-character currency, with an
        // extra payload field the schema tolerates.
        val secondReceiver = receiver()
        val small = senderNode.sendPaymentIntent(
            secondReceiver.nodeId, 1L, currency = "BRL", memo = "",
        )
        val withExtra = small.copy(
            payload = LinkedHashMap(small.payload).apply { put("future_field", 123) },
        ).sign { sender.sign(it) }
        assertAccepted(withExtra, secondReceiver, "delivered")
        assertEquals(0, secondReceiver.paymentDropped)
    }

    @Test
    fun `payment intent without memo passes the schema gate`() {
        // A missing memo defaults to "" at the schema gate, exactly
        // as in Python; this intent is unsigned, so the delivery
        // gate drops and counts it — the router still reports the
        // packet delivered, which is how we know the schema gate
        // let it through instead of calling it "invalid".
        val receiver = receiver()
        val noMemo = LinkedHashMap(intent()).apply { remove("memo") }
        val packet = signed(
            PacketType.PAYMENT_INTENT,
            receiver.nodeId,
            linkedMapOf("intent" to noMemo),
        )
        assertEquals("delivered", receiver.receive(packet.toJsonBytes()))
        assertTrue(receiver.inbox.isEmpty())
        assertEquals(1, receiver.paymentDropped)
    }

    // -- ACK ------------------------------------------------------------------

    @Test
    fun `ack payload is not schema checked beyond its destination`() {
        // ACK is the reserved type: no API creates one, so only its
        // unicast destination is checked; the payload shape is not.
        val receiver = receiver()
        assertAccepted(
            signed(
                PacketType.ACK, receiver.nodeId, linkedMapOf("text" to 123),
            ),
            receiver,
            "delivered",
        )
        assertInvalid(
            signed(PacketType.ACK, BROADCAST_DESTINATION, linkedMapOf("text" to "ack")),
        )
    }

    // -- canonical fields and type/destination consistency ---------------------

    @Test
    fun `non canonical packet fields are invalid`() {
        val receiver = receiver()
        val badIds = listOf(
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                packetId = "AB".repeat(16), // uppercase
            ),
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                packetId = "ab".repeat(15), // too short
            ),
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                packetId = "ab".repeat(17), // too long
            ),
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                packetId = "zz".repeat(16), // not hex
            ),
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                packetId = "",
            ),
        )
        // A malformed id is not a hash-chain commitment, so no
        // ttl_proof can make these verify; they are invalid and
        // leave no trace all the same.
        for (packet in badIds) assertInvalid(packet, receiver(), verifyExpected = false)
        val badOrigins = listOf(
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                origin = sender.nodeId.uppercase(),
            ),
            signed(
                PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
                origin = "ab".repeat(31),
            ),
        )
        for (packet in badOrigins) assertInvalid(packet, receiver())

        val timestamps = listOf(
            "not a timestamp",
            "2026-12-07", // date only
            "2026-12-07T12:00:00", // naive, not UTC
            "2026-12-07T12:00:00-03:00", // not UTC
            "2026-12-07T12:00:00+00:01", // not UTC either
            "2026-02-30T12:00:00+00:00", // no such day
            "2026-02-29T12:00:00+00:00", // 2026 is not a leap year
            "2026-04-31T12:00:00+00:00", // April has 30 days
            "2026-13-07T12:00:00+00:00", // no such month
            "2026-12-00T12:00:00+00:00", // no such day
            "2026-12-07T24:00:00+00:00", // no such hour
            "2026-12-07T12:60:00+00:00", // no such minute
            "2026-12-07T12:00:60+00:00", // no leap second
            "0000-12-07T12:00:00+00:00", // Python's datetime starts at year 1
            "2026-12-07 12:00:00+00:00", // space separator
            "2026-12-07T12:00:00+00:00\n", // trailing junk
        )
        for (timestamp in timestamps) {
            val freshReceiver = receiver()
            assertInvalid(
                signed(
                    PacketType.TEXT, freshReceiver.nodeId,
                    linkedMapOf("text" to "hi"), timestamp = timestamp,
                ),
                freshReceiver,
            )
        }
    }

    @Test
    fun `non canonical destination is invalid`() {
        for (destination in listOf("AB".repeat(32), "ab".repeat(31), "not-a-node-id", "")) {
            assertInvalid(signed(PacketType.TEXT, destination, linkedMapOf("text" to "hi")))
        }
    }

    @Test
    fun `canonical utc timestamps are delivered`() {
        val timestamps = listOf(
            "2026-12-07T12:00:00+00:00",
            "2026-12-07T12:00:00.123456+00:00",
            "2026-12-07T12:00:00Z",
            "2026-12-07T12:00:00.123Z", // JavaScript's spelling
            "2026-12-07T12:00:00+0000",
            "2026-12-07T12:00:00+00",
            "2024-02-29T23:59:59Z", // a real leap day
            "0001-01-01T00:00:00Z",
            // No year-9999 entry: that spelling is canonical, but
            // a packet signed that far in the future is now
            // rejected by the timestamp-freshness guard (see
            // TimestampFreshnessTest), not delivered.
        )
        for (timestamp in timestamps) {
            val receiver = receiver()
            assertAccepted(
                signed(
                    PacketType.TEXT, receiver.nodeId,
                    linkedMapOf("text" to "hi"), timestamp = timestamp,
                ),
                receiver,
                "delivered",
            )
        }
    }

    @Test
    fun `broadcast types must not be unicast`() {
        val receiver = receiver()
        assertInvalid(
            signed(PacketType.SOS, receiver.nodeId, linkedMapOf("text" to "help")),
            receiver,
        )
        val secondReceiver = receiver()
        assertInvalid(
            signed(PacketType.BROADCAST, secondReceiver.nodeId, linkedMapOf("text" to "alert")),
            secondReceiver,
        )
    }

    @Test
    fun `unicast types must not be broadcast`() {
        assertInvalid(
            signed(PacketType.TEXT, BROADCAST_DESTINATION, linkedMapOf("text" to "hi")),
        )
        assertInvalid(
            signed(
                PacketType.LOCATION, BROADCAST_DESTINATION,
                linkedMapOf("latitude" to 0.0, "longitude" to 0.0),
            ),
        )
        assertInvalid(
            signed(
                PacketType.PAYMENT_INTENT, BROADCAST_DESTINATION,
                linkedMapOf("intent" to intent()),
            ),
        )
    }

    // -- no relay, no store, no dedup poisoning --------------------------------

    @Test
    fun `malformed packet is not relayed or stored`() {
        val medium = FakeMedium()
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
        )
        val carol = MeshNode(
            identity = Identity.generate("carol"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "carol")),
        )
        medium.link("bob", "carol")
        val packet = signed(PacketType.TEXT, carol.nodeId, linkedMapOf("text" to 123))
        assertEquals("invalid", bob.receive(packet.toJsonBytes()))
        assertTrue(carol.inbox.isEmpty())
        assertEquals(0, bob.store.size())
        assertEquals(0, bob.router.seenCount())
        // A malformed broadcast is not flooded onward either.
        val sos = signed(
            PacketType.SOS, BROADCAST_DESTINATION, linkedMapOf("text" to 123),
        )
        assertEquals("invalid", bob.receive(sos.toJsonBytes()))
        assertTrue(carol.inbox.isEmpty())
        assertEquals(0, bob.router.seenCount())
        bob.stop()
        carol.stop()
    }

    @Test
    fun `malformed packet does not poison dedup`() {
        val receiver = receiver()
        val malformed = signed(
            PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to 123),
        )
        val genuine = signed(
            PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
            packetId = malformed.packetId,
            timestamp = malformed.timestamp,
        )
        assertEquals("invalid", receiver.receive(malformed.toJsonBytes()))
        assertEquals("delivered", receiver.receive(genuine.toJsonBytes()))
        assertEquals(listOf("hi"), receiver.inbox.map { it.payload["text"] })
    }

    @Test
    fun `non canonical packet does not poison dedup`() {
        val receiver = receiver()
        val malformed = signed(
            PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
            timestamp = "2026-12-07T12:00:00-03:00",
        )
        val genuine = signed(
            PacketType.TEXT, receiver.nodeId, linkedMapOf("text" to "hi"),
            packetId = malformed.packetId,
        )
        assertEquals("invalid", receiver.receive(malformed.toJsonBytes()))
        assertEquals("delivered", receiver.receive(genuine.toJsonBytes()))
        assertEquals(1, receiver.inbox.size)
    }
}
