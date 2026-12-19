package br.dev.scorpioncode.rmp

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Two named leftovers of the send-size caps, closed here.
//
// (1) The relay re-encode. A packet can arrive validly signed, past
// every intake gate, and still have no spelling for one transport:
// a canonical `+0000` timestamp (or a fraction past nine digits)
// the CBOR encoder's parser rejects, or an encrypted envelope whose
// strings are not base64 (the schema gate checks the shape, not the
// alphabet, and the origin signed exactly those strings). Re-encoding
// one for a LoRa-like transport, or for the CBOR fallback when its
// JSON does not fit a smaller frame, used to throw straight out of
// `receive` -- with the fragmenting radio listed first the packet
// never reached the radio that could carry its JSON whole, and
// deduplication had already remembered it, so the genuine copy
// arriving again read as a duplicate. A stranger's CBOR frame whose
// dict-as-is payload carries raw bytes crashed `receive` one gate
// earlier, inside `verify`, before its signature was even judged.
// Now: an unspellable packet verifies false, an unencodable
// transport is skipped and counted (`encodeFailures`), nothing
// partial goes out, nobody is counted reached there, the other
// transports are still tried, and the reached/store logic decides
// the rest exactly as for a packet too big to fragment.
//
// (2) The queue written before the caps. A store file from before
// the send-size caps (or edited by hand) can hold a packet past the
// receiver cap in every encoding it has. Keeping it was not
// neutral: every retry re-encoded megabytes only for each transport
// to refuse the frame, and as the newest entry past the byte budget
// it was the protected one, so load evicted the honest queued mail
// beside it and kept the undeliverable packet alone. Now load drops
// it, counted in `undeliverableDropped`, and writes it out of the file
// during that load. The measure is deliverability, not one
// encoding: JSON within the cap is kept (a `+0000` packet has no
// CBOR spelling here and still delivers), CBOR within the cap is
// kept (a near-cap encrypted packet is past the cap as base64 JSON),
// exactly the cap is kept, and a packet past the fragmented cap
// alone is kept -- the queue carries no reliable-send intent, and a
// larger radio still carries it whole.
//
// Oracle: fixed literals (1,000,000, 15,104 -- never the code's own
// constants read back), genuinely signed packets, a measured probe
// for the exact-cap calibration, store files built in the documented
// on-disk format, and observable transport / store / file state.
// No timing assertions. Simulation only: in-memory recording
// transports, no radio, no phone.
// ---------------------------------------------------------------------------

class RelayEncodeAndPreCapQueueTest {

    /** A transport that only records what the node handed it. */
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
    ): RmpPacket = RmpPacket(
        type, alice.nodeId, alice.publicKeyBytes, destination, payload,
        timestamp = timestamp,
    ).sign { alice.sign(it) }

    /** Validly signed, canonical, and with no CBOR spelling here. */
    private fun plus0000Text(text: String = "hi"): RmpPacket = signed(
        PacketType.TEXT, carol.nodeId,
        linkedMapOf("encrypted" to false, "text" to text),
        timestamp = "2026-12-07T12:00:00+0000",
    )

    private fun badBase64Envelope(): RmpPacket = signed(
        PacketType.TEXT, carol.nodeId,
        linkedMapOf<String, JsonValue>(
            "encrypted" to true,
            "ephemeral_pubkey" to "!!!not-base64!!!",
            "nonce" to "AAAAAAAAAAAAAAAA",
            "ciphertext" to "aGVsbG8=",
        ),
    )

    /** A store file in the documented format: (packet, stored_at
     * epoch seconds, attempts) under "origin:packet_id" keys. */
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

    private fun nowSeconds(): Double = System.currentTimeMillis() / 1000.0

    // -- (1) the relay re-encode -------------------------------------------

    @Test
    fun `unencodable relay skips that transport and the json radio still carries it`() {
        // The fragmenting radio first: the order that used to lose
        // the packet whole, because the throw came before the Wi-Fi
        // radio was ever tried.
        val lora = RecordingTransport(200)
        val wifi = RecordingTransport(1_000_000)
        val relay = MeshNode(Identity.generate("Bob"), listOf(lora, wifi))
        val packet = plus0000Text()
        assertTrue(packet.verify(), "genuinely signed; only the re-encode can fail")

        // Nobody is a known neighbor, so the unicast is stored after
        // going out -- the ordinary reached/store outcome, not a throw.
        assertEquals("stored", relay.receive(packet.toJsonBytes()))
        assertEquals(0, lora.sent.size, "nothing partial on the unencodable radio")
        assertEquals(1, wifi.sent.size, "the JSON radio still carried it whole")
        assertEquals(1, relay.encodeFailures)
        // What went out is the packet itself, one hop spent, still
        // verifying -- a skip, never a rewrite of a stranger's packet.
        val relayed = RmpPacket.fromBytes(wifi.sent.single())
        assertEquals(packet.packetId, relayed.packetId)
        assertEquals(4, relayed.ttl)
        assertTrue(relayed.verify())

        // The node keeps processing: an ordinary packet behind it
        // relays on both radios exactly as before.
        val good = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "next"),
        )
        relay.receive(good.toJsonBytes())
        assertTrue(lora.sent.isNotEmpty(), "the next packet still relays over LoRa")
        assertEquals(1, relay.encodeFailures, "an ordinary packet counts no failure")
    }

    @Test
    fun `packet no transport can spell is stored never reached and retry does not crash`() {
        for (packet in listOf(plus0000Text(), badBase64Envelope())) {
            val lora = RecordingTransport(200)
            val relay = MeshNode(Identity.generate("Bob"), listOf(lora))
            assertTrue(packet.verify())
            assertEquals("stored", relay.receive(packet.toJsonBytes()))
            assertEquals(0, lora.sent.size)
            assertEquals(1, relay.encodeFailures)
            assertTrue(relay.store.contains(packet.packetId, packet.origin))

            // A retry, even with the destination a known neighbor,
            // transmits nothing, reports nothing delivered, and keeps
            // the packet queued until expiry -- this node cannot know
            // it is undeliverable everywhere, only unspellable here.
            relay.neighbors.add(carol.nodeId)
            assertEquals(emptyMap<String, List<String>>(), relay.retryPending())
            assertEquals(0, lora.sent.size)
            assertEquals(2, relay.encodeFailures, "one skipped transport per attempt")
            assertTrue(relay.store.contains(packet.packetId, packet.origin))
        }
    }

    @Test
    fun `unencodable broadcast delivers locally and is simply not relayed there`() {
        val lora = RecordingTransport(200)
        val ble = RecordingTransport(512)
        val relay = MeshNode(Identity.generate("Bob"), listOf(lora, ble))
        val packet = signed(
            PacketType.BROADCAST, "*",
            linkedMapOf<String, JsonValue>(
                "text" to "alert", "category" to "alert", "official" to false,
            ),
            timestamp = "2026-12-07T12:00:00.1234567890123+00:00",
        )
        assertTrue(packet.verify())
        assertTrue(packet.toJsonBytes().size > 512, "JSON fits neither frame")
        // LoRa wants CBOR outright; BLE falls back to CBOR when the
        // JSON does not fit. Both spellings fail, both are skipped,
        // the local delivery stands, and a broadcast is not stored.
        assertEquals("relayed", relay.receive(packet.toJsonBytes()))
        assertEquals(listOf(packet.packetId), relay.inbox.map { it.packetId })
        assertEquals(0, lora.sent.size)
        assertEquals(0, ble.sent.size)
        assertEquals(2, relay.encodeFailures)
        assertEquals(0, relay.store.size())
    }

    @Test
    fun `cbor raw bytes in a dict payload are invalid never a crash`() {
        // CBOR can carry raw bytes inside a dict-as-is payload; the
        // signature covers canonical JSON, so no signer could ever
        // have signed them. Unsigned garbage and all, the frame used
        // to throw out of receive inside verify.
        val packet = RmpPacket(
            PacketType.ACK, alice.nodeId, alice.publicKeyBytes, carol.nodeId,
            linkedMapOf<String, JsonValue>("x" to byteArrayOf(1, 2, 3)),
            signature = ByteArray(64),
        )
        assertFalse(packet.verify(), "unspellable is unverifiable, not a throw")
        val wifi = RecordingTransport(1_000_000)
        val relay = MeshNode(Identity.generate("Bob"), listOf(wifi))
        assertEquals("invalid", relay.receive(packet.toCbor()))
        assertEquals(0, wifi.sent.size)
        assertEquals(0, relay.store.size())
        assertEquals(0, relay.encodeFailures, "refused at intake, not at encode")
    }

    // -- (2) the queue written before the caps ------------------------------

    @Test
    fun `pre cap oversized packet is dropped counted and the valid neighbor delivers`() {
        val dir = Files.createTempDirectory("rmp-precap")
        val path = dir.resolve("store.json")
        val valid = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "keep me"),
        )
        val oversized = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(1_200_000)),
        )
        assertTrue(oversized.toCbor().size > 1_000_000)
        assertTrue(oversized.toJsonBytes().size > 1_000_000)
        storeFile(
            path,
            listOf(
                Triple(valid, nowSeconds() - 60, 0),
                Triple(oversized, nowSeconds() - 30, 3),
            ),
        )
        assertTrue(Files.size(path) > 1_200_000)

        val store = PacketStore(path = path)
        assertEquals(1, store.undeliverableDropped)
        assertEquals(0, store.evicted, "dropped as undeliverable, not to make room")
        assertEquals(listOf(valid.packetId), store.allPending().map { it.packetId })
        // Written out of the file during that load, so no restart
        // re-parses or resurrects it.
        assertEquals(1, store.wholeFileSaves)
        assertTrue(Files.size(path) < 10_000, "the megabytes left the file too")
        val reloaded = PacketStore(path = path)
        assertEquals(0, reloaded.undeliverableDropped, "nothing oversized came back")
        assertEquals(0, reloaded.wholeFileSaves, "a clean load rewrites nothing")
        assertEquals(listOf(valid.packetId), reloaded.allPending().map { it.packetId })

        // The valid neighbor is not just present, it is usable: a
        // retry with the destination in range delivers it, no
        // oversized frame ever goes out, and repeating the retry
        // finds an empty queue.
        val wifi = RecordingTransport(1_000_000)
        val lora = RecordingTransport(200)
        val node = MeshNode(alice, listOf(lora, wifi), store = reloaded)
        node.neighbors.add(carol.nodeId)
        assertEquals(
            mapOf(carol.nodeId to listOf(valid.packetId)),
            node.retryPending(),
        )
        assertTrue((wifi.sent + lora.sent).all { it.size <= 1_000_000 })
        assertTrue(wifi.sent.any { RmpPacket.fromBytes(it).packetId == valid.packetId })
        assertEquals(0, reloaded.size())
        assertEquals(emptyMap<String, List<String>>(), node.retryPending())
    }

    @Test
    fun `oversized newest past the byte budget no longer evicts the honest mail`() {
        // The concrete harm: as the newest entry the undeliverable
        // packet was the protected one, so the byte cap evicted the
        // valid packet beside it and kept the oversized one alone.
        val dir = Files.createTempDirectory("rmp-precap-budget")
        val path = dir.resolve("store.json")
        val valid = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "keep me"),
        )
        val huge = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "y".repeat(8_500_000)),
        )
        storeFile(
            path,
            listOf(
                Triple(valid, nowSeconds() - 60, 0),
                Triple(huge, nowSeconds() - 30, 0),
            ),
        )
        val store = PacketStore(path = path)
        assertEquals(1, store.undeliverableDropped)
        assertEquals(0, store.evicted)
        assertEquals(listOf(valid.packetId), store.allPending().map { it.packetId })
    }

    @Test
    fun `deliverable in either encoding is kept exactly the cap included`() {
        val dir = Files.createTempDirectory("rmp-precap-kept")
        // Near-cap encrypted: past the cap as base64 JSON, inside it
        // as CBOR. Judging the stored JSON alone would delete it.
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
        assertTrue(encrypted.toCbor().size <= 1_000_000)
        // No CBOR spelling here, small JSON: still deliverable.
        val jsonOnly = plus0000Text()
        // Exactly the cap as CBOR, calibrated by a measured probe of
        // the same shape (the send-cap test's method), and one byte
        // past it in both encodings.
        val probe = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(100_000)),
            signature = ByteArray(64),
        )
        val overhead = probe.toCbor().size - 100_000
        val exact = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(1_000_000 - overhead)),
        )
        assertEquals(1_000_000, exact.toCbor().size)
        val onePast = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf(
                "encrypted" to false,
                "text" to "x".repeat(1_000_001 - overhead),
            ),
        )
        assertEquals(1_000_001, onePast.toCbor().size)
        assertTrue(onePast.toJsonBytes().size > 1_000_000)
        // Past the cap as JSON and with no CBOR spelling at all.
        val unspellableBig = plus0000Text("z".repeat(1_200_000))

        val path = dir.resolve("store.json")
        val at = nowSeconds() - 30
        storeFile(
            path,
            listOf(encrypted, jsonOnly, exact, onePast, unspellableBig)
                .mapIndexed { index, packet -> Triple(packet, at + index, 0) },
        )
        val store = PacketStore(path = path)
        assertEquals(2, store.undeliverableDropped, "one byte past, and unspellable past")
        assertEquals(
            setOf(encrypted.packetId, jsonOnly.packetId, exact.packetId),
            store.allPending().map { it.packetId }.toSet(),
        )
    }

    @Test
    fun `past the fragmented cap alone is kept and rides the larger radio`() {
        // The queue carries no reliable-send intent, so 15,104 is not
        // a load rule: a 20,000-byte packet is general mail a larger
        // radio carries whole. On a fragmenting radio alone it never
        // goes out and never counts as reached, without a crash.
        val dir = Files.createTempDirectory("rmp-precap-mid")
        val mid = signed(
            PacketType.TEXT, carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "z".repeat(20_000)),
        )
        assertTrue(mid.toCbor().size > 15_104)
        assertTrue(mid.toCbor().size <= 1_000_000)

        val loraPath = dir.resolve("lora.json")
        storeFile(loraPath, listOf(Triple(mid, nowSeconds() - 30, 0)))
        val loraStore = PacketStore(path = loraPath)
        assertEquals(0, loraStore.undeliverableDropped)
        assertEquals(1, loraStore.size())
        val lora = RecordingTransport(200)
        val loraNode = MeshNode(alice, listOf(lora), store = loraStore)
        loraNode.neighbors.add(carol.nodeId)
        assertEquals(emptyMap<String, List<String>>(), loraNode.retryPending())
        assertEquals(0, lora.sent.size)
        assertEquals(1, loraStore.size(), "queued until expiry, never reported delivered")

        val wifiPath = dir.resolve("wifi.json")
        storeFile(wifiPath, listOf(Triple(mid, nowSeconds() - 30, 0)))
        val wifiStore = PacketStore(path = wifiPath)
        val wifi = RecordingTransport(1_000_000)
        val wifiNode = MeshNode(alice, listOf(wifi), store = wifiStore)
        wifiNode.neighbors.add(carol.nodeId)
        assertEquals(mapOf(carol.nodeId to listOf(mid.packetId)), wifiNode.retryPending())
        assertEquals(0, wifiStore.size())
    }
}
