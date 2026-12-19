package br.dev.scorpioncode.rmp

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// The lossy re-encode, the half the exception fix could not see.
// Encoding a schema-valid signed packet can SUCCEED and still
// produce a frame no receiver can accept: the per-type CBOR shapes
// drop a newer sender's payload extra field, fill defaults a bare
// payload omitted, and re-spell a signed `Z` / `+00` / millisecond
// timestamp through integer microseconds; JSON writes the
// `Infinity` literal every receiver rejects; and a re-spelling can
// grow past the receiver cap the arriving frame fit inside. A relay
// emitting one counted the destination reached, the destination
// dropped it as invalid, and the packet left store-and-forward
// without arriving anywhere -- measured Dec/2026 in simulation for
// every shape below, fragmented and pre-cap-queue paths included,
// each "relayed" to an empty inbox with nothing left queued.
//
// Now only a FAITHFUL spelling is emitted or queued: bytes inside
// the 1,000,000-byte receiver cap that decode back to the exact
// signing bytes, TTL, proof and signature (a round trip, not a list
// of shapes). No faithful CBOR skips that transport counted in
// `encodeFailures`, exactly like a throw; faithful JSON rides a
// radio that can carry it; a packet some encoding spells but no
// radio here carries is stored; a packet no encoding spells inside
// the cap is dropped counted in the store's `undeliverableDropped`,
// at both of the queue's doors, never counted reached and never
// retried until expiry. A broadcast still delivers locally.
//
// Oracle: fixed literals (1,000,000 -- never the code's own constant
// read back), genuinely signed packets, the signature itself (what
// went out must verify downstream and carry the same signing bytes),
// and observable transport / store / inbox / file state. No timing
// assertions. Simulation only: in-memory recording transports, no
// radio, no phone.
// ---------------------------------------------------------------------------

class FaithfulSpellingTest {

    private class RecordingTransport(override val maxPayloadBytes: Int) : RmpTransport {
        override val name: String = "sim"
        val sent = ArrayList<ByteArray>()

        override fun start(onReceive: (ByteArray) -> Unit) {}
        override fun stop() {}
        override fun broadcast(data: ByteArray): Boolean {
            sent.add(data)
            return true
        }
    }

    private val alice = Identity.generate("Alice")
    private val carol = Identity.generate("Carol")

    private fun signed(
        type: PacketType,
        destination: String,
        payload: Map<String, JsonValue>,
        timestamp: String = nowTimestamp(),
        from: Identity = alice,
    ): RmpPacket = RmpPacket(
        type, from.nodeId, from.publicKeyBytes, destination, payload,
        timestamp = timestamp,
    ).sign { from.sign(it) }

    private fun extraFieldText(text: String = "hi"): RmpPacket = signed(
        PacketType.TEXT, carol.nodeId,
        linkedMapOf<String, JsonValue>(
            "encrypted" to false, "text" to text, "future_field" to 123L,
        ),
    )

    /** Every unicast shape whose CBOR encodes lossy. */
    private fun lossyUnicasts(): List<Pair<String, RmpPacket>> = listOf(
        "extra field" to extraFieldText(),
        "Z timestamp" to signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
            timestamp = "2026-12-07T12:00:00Z",
        ),
        "+00 timestamp" to signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
            timestamp = "2026-12-07T12:00:00+00",
        ),
        "millisecond timestamp" to signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
            timestamp = "2026-12-07T12:00:00.123+00:00",
        ),
        "bare text" to signed(
            PacketType.TEXT, carol.nodeId, linkedMapOf("text" to "hi"),
        ),
        "location extra field" to signed(
            PacketType.LOCATION, carol.nodeId,
            linkedMapOf<String, JsonValue>(
                "latitude" to -15.5, "longitude" to -47.5,
                "note" to "here", "altitude_m" to 1000L,
            ),
        ),
        "location without a note" to signed(
            PacketType.LOCATION, carol.nodeId,
            linkedMapOf<String, JsonValue>("latitude" to -15.5, "longitude" to -47.5),
        ),
    )

    @Test
    fun `a lossy cbor spelling is no spelling and the json one verifies`() {
        for ((label, packet) in lossyUnicasts()) {
            assertTrue(packet.verify(), "$label: genuinely signed")
            // The old encoder's output, for the record: it encodes,
            // and what it encodes verifies nowhere.
            assertFalse(
                RmpPacket.fromBytes(packet.toCbor()).verify(),
                "$label: the plain CBOR transcode is the lossy frame",
            )
            assertNull(cborWireBytes(packet), "$label: no faithful CBOR")
            val json = jsonWireBytes(packet)
            assertTrue(json != null && json.size <= 1_000_000, "$label: faithful JSON")
            val decoded = RmpPacket.fromBytes(json!!)
            assertTrue(decoded.verify(), "$label: the JSON spelling verifies")
            assertTrue(
                decoded.canonicalSigningBytes()
                    .contentEquals(packet.canonicalSigningBytes()),
                "$label: the same signed fields, byte for byte",
            )
            assertTrue(hasWireSpelling(packet), label)
        }
        // An ordinary packet keeps both spellings, byte-identical to
        // the plain encoders: the judgment refuses, it never rewrites.
        val ordinary = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
        )
        assertTrue(cborWireBytes(ordinary)!!.contentEquals(ordinary.toCbor()))
        assertTrue(jsonWireBytes(ordinary)!!.contentEquals(ordinary.toJsonBytes()))
        // A non-finite float in a dict-as-is payload: JSON has no
        // spelling for it, CBOR carries it whole.
        val nonFinite = signed(
            PacketType.ACK, carol.nodeId,
            linkedMapOf<String, JsonValue>("reading" to Double.POSITIVE_INFINITY),
        )
        assertNull(jsonWireBytes(nonFinite))
        val cbor = cborWireBytes(nonFinite)
        assertTrue(cbor != null && RmpPacket.fromBytes(cbor).verify())
    }

    @Test
    fun `lossy relay on lora alone is stored never reached and retry keeps it`() {
        for ((label, packet) in lossyUnicasts()) {
            val lora = RecordingTransport(200)
            val relay = MeshNode(Identity.generate("Bob"), listOf(lora))
            // The destination is a known neighbor: emitting anything
            // would count it reached, which is the silent loss itself.
            relay.neighbors.add(carol.nodeId)
            assertEquals("stored", relay.receive(packet.toJsonBytes()), label)
            assertEquals(0, lora.sent.size, "$label: nothing lossy on the air")
            assertEquals(1, relay.encodeFailures, "$label: the skip is counted")
            assertTrue(relay.store.contains(packet.packetId, packet.origin), label)
            // A retry transmits nothing, reports nothing delivered,
            // and keeps the packet: a radio that can carry its JSON
            // may still appear.
            assertEquals(emptyMap<String, List<String>>(), relay.retryPending(), label)
            assertEquals(0, lora.sent.size, label)
            assertEquals(2, relay.encodeFailures, "$label: one skip per attempt")
            assertTrue(relay.store.contains(packet.packetId, packet.origin), label)
            assertEquals(0, relay.store.undeliverableDropped, "$label: deliverable, just not here")
        }
    }

    @Test
    fun `the json radio carries what lora cannot spell whole`() {
        val lora = RecordingTransport(200)
        val wifi = RecordingTransport(1_000_000)
        val relay = MeshNode(Identity.generate("Bob"), listOf(lora, wifi))
        relay.neighbors.add(carol.nodeId)
        val packet = extraFieldText()
        assertEquals("relayed", relay.receive(packet.toJsonBytes()))
        assertEquals(0, lora.sent.size)
        assertEquals(1, wifi.sent.size)
        assertEquals(1, relay.encodeFailures)
        assertEquals(0, relay.store.size())
        // Downstream it delivers, extra field and signature intact.
        val destination = MeshNode(carol, emptyList())
        assertEquals("delivered", destination.receive(wifi.sent.single()))
        val got = destination.inbox.single()
        assertEquals(123L, got.payload["future_field"])
        assertTrue(
            got.canonicalSigningBytes().contentEquals(packet.canonicalSigningBytes()),
        )
    }

    @Test
    fun `ble fallback keeps faithful cbor and refuses the lossy one`() {
        // JSON over BLE's 512-byte frame either way. The ordinary
        // packet's CBOR is faithful and still rides it -- the
        // fallback the field test depends on is unchanged.
        val ordinary = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
        )
        assertTrue(ordinary.toJsonBytes().size > 512)
        val ble = RecordingTransport(512)
        val relay = MeshNode(Identity.generate("Bob"), listOf(ble))
        relay.neighbors.add(carol.nodeId)
        assertEquals("relayed", relay.receive(ordinary.toJsonBytes()))
        assertEquals(1, ble.sent.size)
        assertEquals(0, relay.encodeFailures)
        assertEquals("delivered", MeshNode(carol, emptyList()).receive(ble.sent.single()))

        val lossyBle = RecordingTransport(512)
        val lossyRelay = MeshNode(Identity.generate("Bob"), listOf(lossyBle))
        lossyRelay.neighbors.add(carol.nodeId)
        val packet = extraFieldText()
        assertEquals("stored", lossyRelay.receive(packet.toJsonBytes()))
        assertEquals(0, lossyBle.sent.size, "no lossy frame on the fallback either")
        assertEquals(1, lossyRelay.encodeFailures)
        assertTrue(lossyRelay.store.contains(packet.packetId, packet.origin))
    }

    @Test
    fun `fragmented paths emit only the faithful spelling`() {
        // Long enough to fragment: the lossy packet emits no
        // fragment at all on LoRa alone and stays queued, where it
        // used to send nineteen fragments the destination rejected
        // whole and count it relayed.
        val lora = RecordingTransport(200)
        val relay = MeshNode(Identity.generate("Bob"), listOf(lora))
        relay.neighbors.add(carol.nodeId)
        val packet = extraFieldText("x".repeat(2_000))
        assertEquals("stored", relay.receive(packet.toJsonBytes()))
        assertEquals(0, lora.sent.size)
        assertTrue(relay.store.contains(packet.packetId, packet.origin))

        // The ordinary long packet still fragments and delivers.
        val ordinary = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(2_000)),
        )
        assertEquals("relayed", relay.receive(ordinary.toJsonBytes()))
        assertTrue(lora.sent.size > 1, "fragments on the air")
        val destination = MeshNode(carol, emptyList())
        val results = lora.sent.map { destination.receive(it) }
        assertEquals("delivered", results.last())
        assertEquals(1, destination.inbox.size)

        // And a packet that ARRIVES as fragmented JSON (the reliable
        // send below produces exactly that) relays its JSON over the
        // radio that can carry it, nothing over LoRa.
        val lora2 = RecordingTransport(200)
        val wifi = RecordingTransport(1_000_000)
        val relay2 = MeshNode(Identity.generate("Bob"), listOf(lora2, wifi))
        relay2.neighbors.add(carol.nodeId)
        val arriving = extraFieldText("y".repeat(2_000))
        val fragments = fragmentBytes(
            arriving.toJsonBytes(), arriving.packetId, 200,
            destination = arriving.destination, ttl = arriving.ttl,
        )
        val seen = fragments.map { relay2.receive(it) }
        assertEquals("relayed", seen.last())
        assertEquals(0, lora2.sent.size)
        assertEquals(1, wifi.sent.size)
        assertEquals(
            "delivered",
            MeshNode(carol, emptyList()).receive(wifi.sent.single()),
        )
    }

    @Test
    fun `a lossy broadcast still delivers locally and emits nothing lossy`() {
        for (packet in listOf(
            signed(PacketType.BROADCAST, "*", linkedMapOf("text" to "alert")),
            signed(
                PacketType.SOS, "*",
                linkedMapOf<String, JsonValue>("text" to "help", "future_field" to 1L),
            ),
        )) {
            val lora = RecordingTransport(200)
            val relay = MeshNode(Identity.generate("Bob"), listOf(lora))
            assertEquals("relayed", relay.receive(packet.toJsonBytes()))
            assertEquals(listOf(packet.packetId), relay.inbox.map { it.packetId })
            assertEquals(0, lora.sent.size)
            assertEquals(1, relay.encodeFailures)
            assertEquals(0, relay.store.size(), "a broadcast is not stored by a relay")
        }
    }

    /** [packet] as literal-UTF-8 JSON: the arriving frame a sender
     * that does not ASCII-escape produces, far smaller than this
     * node's canonical re-spelling of the same signed fields. */
    private fun literalUtf8(packet: RmpPacket): ByteArray =
        packet.toJsonBytes().toString(Charsets.UTF_8)
            .replace("\\u00e9", "é").toByteArray(Charsets.UTF_8)

    @Test
    fun `no faithful spelling inside the cap drops counted never stored`() {
        // Inside the cap as it arrives, past it re-spelled as ASCII
        // escapes, and its CBOR fits only by dropping the signed
        // extra field. It used to relay that CBOR, count the
        // destination reached, and vanish.
        val packet = extraFieldText("é".repeat(400_000))
        val incoming = literalUtf8(packet)
        assertTrue(incoming.size <= 1_000_000, "the arriving frame is legal: ${incoming.size}")
        assertTrue(packet.toJsonBytes().size > 1_000_000)
        assertTrue(packet.toCbor().size <= 1_000_000, "the lossy form fits comfortably")
        assertFalse(hasWireSpelling(packet))

        val wifi = RecordingTransport(1_000_000)
        val relay = MeshNode(Identity.generate("Bob"), listOf(wifi))
        relay.neighbors.add(carol.nodeId)
        assertEquals("dropped", relay.receive(incoming), "never \"stored\": no retry will happen")
        assertEquals(0, wifi.sent.size)
        assertEquals(0, relay.store.size())
        assertEquals(1, relay.store.undeliverableDropped)
        assertEquals(1, relay.encodeFailures)
        // The node keeps processing exactly as before.
        val good = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "next"),
        )
        assertEquals("relayed", relay.receive(good.toJsonBytes()))
        assertEquals(1, wifi.sent.size)

        // The same shape as a broadcast delivers locally -- the
        // message is genuine -- emits nothing, and charges the inbox
        // budget what it actually holds, not the lossy transcode.
        val broadcast = signed(
            PacketType.BROADCAST, "*",
            linkedMapOf<String, JsonValue>(
                "text" to "é".repeat(400_000), "category" to "alert",
                "official" to false, "future_field" to 123L,
            ),
        )
        val lora = RecordingTransport(200)
        val hearer = MeshNode(Identity.generate("Bob"), listOf(lora))
        assertEquals("relayed", hearer.receive(literalUtf8(broadcast)))
        assertEquals(1, hearer.inbox.size)
        assertEquals(0, lora.sent.size)
        assertEquals(0, hearer.store.size())
        assertEquals(
            broadcast.toJsonBytes().size, hearer.inboxBytes,
            "the faithful spelling's length, never the dropped-field one",
        )
    }

    @Test
    fun `a non finite extra field is undeliverable not a poisoned relay`() {
        // `1e999` on the wire: a legitimate JSON number that reads
        // back as Infinity, signed exactly so. JSON can only
        // re-spell it as the `Infinity` literal receivers reject,
        // and the CBOR text shape drops the field.
        val packet = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf<String, JsonValue>(
                "encrypted" to false, "text" to "hi",
                "future_field" to Double.POSITIVE_INFINITY,
            ),
        )
        assertTrue(packet.verify())
        val incoming = packet.toJsonBytes().toString(Charsets.UTF_8)
            .replace("Infinity", "1e999").toByteArray(Charsets.UTF_8)
        val wifi = RecordingTransport(1_000_000)
        val relay = MeshNode(Identity.generate("Bob"), listOf(wifi))
        relay.neighbors.add(carol.nodeId)
        assertEquals("dropped", relay.receive(incoming))
        assertEquals(0, wifi.sent.size)
        assertEquals(0, relay.store.size())
        assertEquals(1, relay.store.undeliverableDropped)
    }

    @Test
    fun `reliable hand built packet fragments its faithful spelling`() {
        val lora = RecordingTransport(200)
        val sender = MeshNode(alice, listOf(lora))
        val packet = extraFieldText("x".repeat(2_000))
        val result = sender.sendReliable(packet, maxAttempts = 1, ackWaitS = 0.0)
        assertTrue(result.fragmentsSent > 1)
        assertEquals(result.fragmentsSent, lora.sent.size)
        val destination = MeshNode(carol, emptyList())
        val results = lora.sent.map { destination.receive(it) }
        assertEquals("delivered", results.last(), "the JSON spelling, fragmented as it stands")
        val got = destination.inbox.single()
        assertEquals(123L, got.payload["future_field"])
        assertTrue(
            got.canonicalSigningBytes().contentEquals(packet.canonicalSigningBytes()),
        )
    }

    @Test
    fun `reliable packet with no spelling is refused plainly`() {
        val lora = RecordingTransport(200)
        val wifi = RecordingTransport(1_000_000)
        val sender = MeshNode(alice, listOf(lora, wifi))
        // Raw bytes in the payload have no signing form and no wire
        // spelling either.
        val unspellable = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, carol.nodeId,
            linkedMapOf<String, JsonValue>(
                "encrypted" to false, "text" to "hi", "raw" to byteArrayOf(1, 2, 3),
            ),
            signature = ByteArray(64),
        )
        val rawError = assertThrows(IllegalArgumentException::class.java) {
            sender.sendReliable(unspellable, maxAttempts = 1, ackWaitS = 0.0)
        }
        assertTrue(rawError.message!!.contains("no wire spelling"), rawError.message)
        // A free-form packet_id is not the hash-chain commitment, so
        // no decoder accepts it: refused, where it used to fragment
        // nineteen frames under a garbage header and queue the rest.
        val base = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(2_000)),
        )
        val freeId = base.copy(packetId = "z".repeat(32)).sign { alice.sign(it) }
        val idError = assertThrows(IllegalArgumentException::class.java) {
            sender.sendReliable(freeId, maxAttempts = 1, ackWaitS = 0.0)
        }
        assertTrue(idError.message!!.contains("no wire spelling"), idError.message)
        assertEquals(0, lora.sent.size)
        assertEquals(0, wifi.sent.size)
        assertEquals(0, sender.store.size(), "nothing tracked, stored or transmitted")

        // A free-form destination still has a faithful spelling, so
        // it goes best-effort at the receiver's bound instead of
        // being fragmented under a header that names another packet.
        val freeDestination = signed(
            PacketType.TEXT, "somewhere",
            linkedMapOf("encrypted" to false, "text" to "x".repeat(2_000)),
        )
        val result = sender.sendReliable(freeDestination, maxAttempts = 1, ackWaitS = 0.0)
        assertTrue(result.note.contains("canonical"), result.note)
        assertEquals(1, wifi.sent.size)
        assertTrue(RmpPacket.fromBytes(wifi.sent.single()).verify())
    }

    private fun storeFile(path: Path, entries: List<Triple<RmpPacket, Double, Int>>) {
        val root = LinkedHashMap<String, JsonValue>()
        for ((packet, storedAt, attempts) in entries) {
            root["${packet.origin}:${packet.packetId}"] = linkedMapOf<String, JsonValue>(
                "destination" to packet.destination,
                "packet" to packet.toDict(),
                "stored_at" to storedAt,
                "attempts" to attempts,
            )
        }
        Files.write(path, CanonicalJson.dumpsSpaced(root).toByteArray(Charsets.UTF_8))
    }

    @Test
    fun `pre cap queue is judged on the faithful spelling`() {
        val dir = Files.createTempDirectory("rmp-faithful-queue")
        val path = dir.resolve("store.json")
        // Past the cap as JSON, inside it only as lossy CBOR: out,
        // counted. It used to load, retry that CBOR, count the
        // destination delivered and delete itself.
        val lossy = extraFieldText("x".repeat(999_700))
        assertTrue(lossy.toJsonBytes().size > 1_000_000)
        assertTrue(lossy.toCbor().size <= 1_000_000)
        assertFalse(RmpPacket.fromBytes(lossy.toCbor()).verify())
        // Past the cap as base64 JSON, inside it as faithful CBOR: kept.
        val encrypted = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf<String, JsonValue>(
                "encrypted" to true,
                "ephemeral_pubkey" to ByteArray(32).toBase64(),
                "nonce" to ByteArray(12).toBase64(),
                "ciphertext" to ByteArray(900_000) { (it % 251).toByte() }.toBase64(),
            ),
        )
        assertTrue(encrypted.toJsonBytes().size > 1_000_000)
        assertTrue(cborWireBytes(encrypted) != null)
        // No CBOR spelling at all, small faithful JSON: kept.
        val jsonOnly = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
            timestamp = "2026-12-07T12:00:00+0000",
        )
        assertNull(cborWireBytes(jsonOnly))
        val at = System.currentTimeMillis() / 1000.0 - 30
        storeFile(
            path,
            listOf(encrypted, jsonOnly, lossy)
                .mapIndexed { index, packet -> Triple(packet, at + index, 0) },
        )
        val store = PacketStore(path = path)
        assertEquals(1, store.undeliverableDropped, "the lossy one alone")
        assertEquals(0, store.evicted)
        assertEquals(
            setOf(encrypted.packetId, jsonOnly.packetId),
            store.allPending().map { it.packetId }.toSet(),
        )
        // Written out of the file during that load, so no restart
        // resurrects it; the kept mail reloads exactly.
        val reloaded = PacketStore(path = path)
        assertEquals(0, reloaded.undeliverableDropped)
        assertEquals(
            setOf(encrypted.packetId, jsonOnly.packetId),
            reloaded.allPending().map { it.packetId }.toSet(),
        )
        // And the kept JSON-only packet really delivers on retry.
        val wifi = RecordingTransport(1_000_000)
        val node = MeshNode(alice, listOf(wifi), store = reloaded)
        node.neighbors.add(carol.nodeId)
        val delivered = node.retryPending()
        assertTrue(jsonOnly.packetId in delivered.values.flatten(), "$delivered")
        assertTrue(
            wifi.sent.map { RmpPacket.fromBytes(it) }
                .all { it.verify() },
            "every frame a retry emits verifies",
        )
    }

    @Test
    fun `the store add door refuses the undeliverable counted`() {
        val store = PacketStore()
        val lossy = extraFieldText("x".repeat(999_700))
        assertFalse(store.add(lossy))
        assertEquals(1, store.undeliverableDropped)
        assertEquals(0, store.size())
        val ordinary = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "hi"),
        )
        assertTrue(store.add(ordinary), "honest mail is untouched")
        assertEquals(1, store.undeliverableDropped)

        // A better-TTL copy in the undeliverable shape never swaps
        // out the deliverable copy already queued.
        val seed = ByteArray(TTL_PROOF_BYTES) { 7 }
        fun seeded(payload: Map<String, JsonValue>, ttl: Int, proof: ByteArray) = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, carol.nodeId,
            payload, ttl = ttl, ttlProof = proof,
        ).sign { alice.sign(it) }
        val small = seeded(
            linkedMapOf("encrypted" to false, "text" to "small"), 2, ttlChainSteps(seed, 3),
        )
        val big = seeded(
            linkedMapOf<String, JsonValue>(
                "encrypted" to false, "text" to "x".repeat(999_700),
                "future_field" to 123L,
            ),
            5, seed,
        )
        assertEquals(small.packetId, big.packetId)
        assertTrue(store.add(small))
        assertFalse(store.add(big))
        assertEquals(2, store.undeliverableDropped)
        val kept = store.allPending().single { it.packetId == small.packetId }
        assertEquals(2, kept.ttl, "the deliverable copy, exactly as queued")
        assertEquals("small", kept.payload["text"])
    }
}
