package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

// ---------------------------------------------------------------------------
// The send-size caps: a sender refuses, with a clear error, what no
// receiver could ever accept -- never truncates, never accepts and
// silently drops or stores it until expiry as if it might still
// deliver. General originated packets are capped on their encoded
// CBOR (the compact encoding every transport falls back to) at the
// receiver cap, 1,000,000 bytes exactly (SPEC 2.2), whatever radios
// the node has; a reliable send that actually fragments over a
// LoRa-like transport is capped at what fragmentation can carry,
// 128 x 118 = 15,104; `fragmentBytes` itself refuses past that from
// the size alone, before copying a chunk. Two stages: a cheap
// lower-bound pre-check on the caller's text lengths (UTF-16 units,
// never more than the UTF-8 bytes -- a lone surrogate encodes as
// exactly its one unit -- so it can never refuse a deliverable
// message) before encrypting, copying or signing, then the exact
// encoded size with a placeholder signature, before signing. And
// the neighbor table refuses a directly assembled beacon name past
// 32 code points, as its wire decoder already did. The caps refuse
// only what they must: a general send under the receiver cap but too
// big to fragment for a LoRa-like transport skips that transport
// (the Python `_transmit` rule), tries the others, and is stored if
// nobody was reached -- it never throws, and neither does relaying
// or retrying a large received packet onto LoRa.
//
// Oracle: fixed literals (1000000, 15104, 32 -- never the code's own
// constants read back), a measured probe packet for the exact-cap
// calibration, genuinely signed packets and beacons, and observable
// store / transport / neighbor-table state. No timing assertions:
// the cheap stage is proved by its "at least" refusal on a giant
// text, which the exact stage could only reach by encoding it.
// Simulation only: in-memory recording transports, no radio.
// ---------------------------------------------------------------------------

class SendSizeCapsTest {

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

    private fun messageOf(block: () -> Unit): String =
        assertThrows<IllegalArgumentException> { block() }.message ?: ""

    /** A genuinely signed text packet built directly, past every send door. */
    private fun handBuilt(sender: Identity, destination: String, text: String): RmpPacket =
        RmpPacket(
            PacketType.TEXT, sender.nodeId, sender.publicKeyBytes, destination,
            linkedMapOf("encrypted" to false, "text" to text),
        ).sign { sender.sign(it) }

    @Test
    fun `send size cap exact encoded cap accepted one byte past refused`() {
        val alice = MeshNode(Identity.generate("Alice"))
        val bob = Identity.generate("Bob")
        // Calibrate by measurement, not by a remembered overhead: a
        // probe packet of the same shape (same origin, destination
        // and payload keys, a full-size signature, an ASCII text
        // already in the widest CBOR text header) says what the
        // packet around the text costs. The timestamp rides CBOR as
        // integer microseconds, the same width for probe and send.
        val probe = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(100_000)),
            signature = ByteArray(64),
        )
        val overhead = probe.toCbor().size - 100_000
        val exactText = "x".repeat(1_000_000 - overhead)
        // Exactly the receiver cap is accepted -- the receiver
        // refuses only past it -- and, with no transport, stored.
        val packet = alice.sendText(bob.nodeId, exactText)
        assertEquals(1_000_000, packet.toCbor().size)
        assertTrue(packet.verify())
        assertEquals(1, alice.store.size())
        val queuedBefore = alice.pending.map { it.packet.packetId }
        // One byte past: the text alone is still inside the cap, so
        // the cheap pre-check passes and the exact encoded size
        // refuses, naming that size and the cap. Nothing stored,
        // nothing new queued.
        val message = messageOf { alice.sendText(bob.nodeId, exactText + "x") }
        assertTrue(message.contains("1000001"), message)
        assertTrue(message.contains("1000000"), message)
        assertFalse(message.contains("at least"), message)
        assertEquals(1, alice.store.size())
        assertEquals(queuedBefore, alice.pending.map { it.packet.packetId })
    }

    @Test
    fun `fragment size cap exact accepted one past refused before copying`() {
        val packetId = "aa".repeat(16)
        val data = ByteArray(15_104) { (it % 251).toByte() }
        // Exactly 128 x 118 still splits at the default frame, every
        // fragment fits it, and the chunks are the packet whole.
        val fragments = fragmentBytes(data, packetId)
        assertEquals(128, fragments.size)
        assertTrue(fragments.all { it.size <= 200 })
        val rebuilt = fragments.map { decodeFragment(it) }
            .sortedBy { it.index }
            .fold(ByteArray(0)) { acc, fragment -> acc + fragment.data }
        assertArrayEquals(data, rebuilt)
        // One byte past refuses with size and cap, from the size
        // alone -- and so does a giant packet, which the old order
        // copied whole into chunks only to count and refuse them.
        val past = messageOf { fragmentBytes(ByteArray(15_105), packetId) }
        assertTrue(past.contains("15105"), past)
        assertTrue(past.contains("15104"), past)
        val giant = messageOf { fragmentBytes(ByteArray(20_000_000), packetId) }
        assertTrue(giant.contains("20000000"), giant)
        assertTrue(giant.contains("15104"), giant)
        // Inside the cap a smaller custom frame keeps its existing
        // behavior: the chunk shrinks, and a packet the shrunken
        // chunks cannot carry in 128 fragments is still refused.
        assertThrows<IllegalArgumentException> {
            fragmentBytes(ByteArray(15_104), packetId, maxBytes = 100)
        }
        assertTrue(fragmentBytes(ByteArray(2_000), packetId, maxBytes = 100).isNotEmpty())
    }

    @Test
    fun `neighbor table refuses a directly assembled overlong name`() {
        val alice = Identity.generate("Alice")
        fun beacon(name: String, counter: Int, signed: Boolean = true): Beacon {
            val unsigned = Beacon(
                nodeId = alice.nodeId,
                signingPubkey = alice.publicKeyBytes,
                encryptionPubkey = alice.encryptionPublicKeyBytes,
                counter = counter,
                timestampUs = System.currentTimeMillis() * 1000L,
                name = name,
                signature = ByteArray(64),
            )
            return if (signed) unsigned.copy(signature = alice.sign(unsigned.signingBytes()))
            else unsigned
        }
        val table = NeighborTable()
        // Genuinely signed, one code point past the cap: only the
        // name can be the refusal, and nothing is planted.
        val overlong = beacon("n".repeat(33), counter = 1)
        assertTrue(overlong.verify())
        assertEquals("name-too-long", table.update(overlong))
        assertEquals(0, table.size())
        // Exactly 32 code points is accepted, an astral character
        // included (33 UTF-16 units -- the count is code points, as
        // in the decoder).
        val exact = beacon("n".repeat(31) + "😀", counter = 1)
        assertEquals("accepted", table.update(exact))
        assertEquals(1, table.size())
        // Before the rate limiter and the signature check: inside the
        // accepted beacon's rate-limit window, with a garbage
        // signature and a giant name, the verdict is still the name,
        // and the known neighbor is unchanged.
        assertEquals(
            "name-too-long",
            table.update(beacon("n".repeat(1_000_000), counter = 2, signed = false)),
        )
        assertEquals(1, table.size())
        assertEquals(exact.name, table.get(alice.nodeId)?.name)
        assertEquals(1, table.get(alice.nodeId)?.counter)
    }

    @Test
    fun `a giant text is refused cheaply before encrypting or signing`() {
        val alice = MeshNode(Identity.generate("Alice"))
        val bob = Identity.generate("Bob")
        // The cheap stage speaks in at-least sizes: it never encoded
        // the 20-million-character text, plain or encrypted.
        val plain = messageOf { alice.sendText(bob.nodeId, "x".repeat(20_000_000)) }
        assertTrue(plain.contains("at least 20000000"), plain)
        assertTrue(plain.contains("1000000"), plain)
        val encrypted = messageOf {
            alice.sendText(bob.nodeId, "x".repeat(20_000_000), bob.encryptionPublicKeyBytes)
        }
        assertTrue(encrypted.contains("at least 20000000"), encrypted)
        assertEquals(0, alice.store.size())
    }

    @Test
    fun `encrypted and multibyte texts meet the exact encoded cap`() {
        val alice = MeshNode(Identity.generate("Alice"))
        val bob = Identity.generate("Bob")
        // Inside the cheap bound, past the cap once encoded: the
        // ciphertext is no shorter than the plaintext and the
        // envelope and packet around it carry it over.
        val encrypted = messageOf {
            alice.sendText(bob.nodeId, "x".repeat(999_900), bob.encryptionPublicKeyBytes)
        }
        assertTrue(encrypted.contains("1000000"), encrypted)
        assertFalse(encrypted.contains("at least"), encrypted)
        // Multibyte text is why the cheap bound alone cannot decide:
        // 600,000 UTF-16 units are 1,200,000 UTF-8 bytes.
        val multibyte = messageOf { alice.sendText(bob.nodeId, "é".repeat(600_000)) }
        assertTrue(multibyte.contains("1000000"), multibyte)
        assertFalse(multibyte.contains("at least"), multibyte)
        assertEquals(0, alice.store.size())
        // Honest encrypted mail still goes out exactly as before.
        val packet = alice.sendText(bob.nodeId, "secret", bob.encryptionPublicKeyBytes)
        assertEquals(true, packet.payload["encrypted"])
        assertEquals(1, alice.store.size())
    }

    @Test
    fun `broadcast location sos and payment doors are capped too`() {
        val alice = MeshNode(Identity.generate("Alice"))
        val bob = Identity.generate("Bob")
        // Text and category together: neither alone is past the cap.
        val broadcast = messageOf {
            alice.sendBroadcast("x".repeat(600_000), category = "c".repeat(600_000))
        }
        assertTrue(broadcast.contains("at least 1200000"), broadcast)
        assertTrue(
            messageOf { alice.sendOfficialAnnouncement("x".repeat(1_000_001)) }
                .contains("1000000"),
        )
        assertTrue(
            messageOf { alice.sendSos("x".repeat(1_000_001)) }.contains("1000000"),
        )
        assertTrue(
            messageOf { alice.sendLocation(bob.nodeId, 0.0, 0.0, "x".repeat(1_000_001)) }
                .contains("1000000"),
        )
        // The memo bound already kept an intent far inside the cap;
        // a giant memo is now refused from its length, uncopied, and
        // an honest intent still sends through the same exact gate.
        assertTrue(
            messageOf { alice.sendPaymentIntent(bob.nodeId, 1500, memo = "m".repeat(5_000_000)) }
                .contains("memo"),
        )
        assertEquals(0, alice.store.size())
        alice.sendBroadcast("all clear")
        alice.sendPaymentIntent(bob.nodeId, 1500, memo = "lunch")
        assertEquals(2, alice.store.size())
    }

    @Test
    fun `a reliable LoRa send is capped at what fragmentation carries`() {
        val lora = RecordingTransport(maxPayloadBytes = 200)
        val alice = MeshNode(Identity.generate("Alice"), transports = listOf(lora))
        val bob = Identity.generate("Bob")
        // Cheap stage, at the fragmented cap -- not the receiver cap:
        // this send would fragment, and 20,000 bytes never ride LoRa.
        val cheap = messageOf { alice.sendTextReliable(bob.nodeId, "x".repeat(20_000)) }
        assertTrue(cheap.contains("at least 20000"), cheap)
        assertTrue(cheap.contains("15104"), cheap)
        // Exact stage: the text alone fits the cap, the packet does not.
        val exact = messageOf { alice.sendTextReliable(bob.nodeId, "x".repeat(15_100)) }
        assertTrue(exact.contains("15104"), exact)
        assertFalse(exact.contains("at least"), exact)
        assertTrue(lora.sent.isEmpty())
        assertEquals(0, alice.store.size())
        // Inside the cap the reliable path is unchanged: fragments go
        // out, no ACK answers a recording transport, the packet is
        // kept store-and-forward.
        val (_, result) = alice.sendTextReliable(
            bob.nodeId, "abcdefghij".repeat(50), maxAttempts = 1, ackWaitS = 0.0,
        )
        assertFalse(result.delivered)
        assertTrue(result.fragmentsSent > 1)
        assertTrue(result.stored)
        // A packet that fits one LoRa frame never meets the fragmented
        // cap at all: best-effort, exactly as before.
        val (_, small) = alice.sendTextReliable(bob.nodeId, "Hi")
        assertTrue(small.note.contains("fits one LoRa frame"), small.note)
        // Without a LoRa-like transport the same 20,000 characters are
        // an ordinary best-effort send under the receiver cap.
        val wifi = MeshNode(Identity.generate("Wifi"))
        val (_, bestEffort) = wifi.sendTextReliable(bob.nodeId, "x".repeat(20_000))
        assertTrue(bestEffort.note.contains("no LoRa transport"), bestEffort.note)
        assertEquals(1, wifi.store.size())
    }

    @Test
    fun `a hand built packet meets the same reliable gate`() {
        val lora = RecordingTransport(maxPayloadBytes = 200)
        val alice = MeshNode(Identity.generate("Alice"), transports = listOf(lora))
        val bob = Identity.generate("Bob")
        // Signed and valid, built past every send door: the fragmented
        // path still refuses it early, before a fragment, a store
        // entry or a tracker entry exists.
        val oversized = handBuilt(alice.identity, bob.nodeId, "x".repeat(20_000))
        assertTrue(oversized.verify())
        val fragmented = messageOf { alice.sendReliable(oversized) }
        assertTrue(fragmented.contains("15104"), fragmented)
        assertTrue(lora.sent.isEmpty())
        assertEquals(0, alice.store.size())
        // With no LoRa-like transport the receiver cap is the gate:
        // 20,000 bytes send best-effort, past 1,000,000 refuses.
        val wifi = MeshNode(alice.identity)
        wifi.sendReliable(oversized)
        assertEquals(1, wifi.store.size())
        val giant = handBuilt(alice.identity, bob.nodeId, "x".repeat(1_100_000))
        val receiver = messageOf { wifi.sendReliable(giant) }
        assertTrue(receiver.contains("1000000"), receiver)
        assertEquals(1, wifi.store.size())
    }

    @Test
    fun `a general send too big for LoRa skips it and is queued honestly`() {
        val lora = RecordingTransport(maxPayloadBytes = 200)
        val alice = MeshNode(Identity.generate("Alice"), transports = listOf(lora))
        val bob = Identity.generate("Bob")
        // Under the receiver cap, past what fragmentation carries:
        // `fragmentBytes` itself still refuses this exact packet,
        // but a general send is not a reliable LoRa send -- it must
        // not throw after the packet is signed and marked seen, and
        // with nobody reached the packet is queued, not vanished.
        val packet = alice.sendText(bob.nodeId, "x".repeat(20_000))
        assertTrue(packet.verify())
        assertTrue(packet.toCbor().size > 15_104)
        assertTrue(packet.toCbor().size <= 1_000_000)
        assertThrows<IllegalArgumentException> {
            fragmentBytes(
                packet.toCbor(), packet.packetId, 200,
                destination = packet.destination, ttl = packet.ttl,
            )
        }
        assertTrue(lora.sent.isEmpty())
        assertTrue(alice.isQueued(packet.packetId))
        assertEquals(1, alice.store.size())
        // The retry meets the same transport and the same refusal:
        // no throw out of the sweep, nothing on the air, still queued.
        assertTrue(alice.retryPending().isEmpty())
        assertTrue(lora.sent.isEmpty())
        assertTrue(alice.isQueued(packet.packetId))
        assertEquals(1, alice.store.size())
        // Skipping one transport is not abandoning the send: with
        // LoRa first, the same size still rides the transport behind
        // it, whole and verifiable.
        val loraFirst = RecordingTransport(maxPayloadBytes = 200)
        val wifi = RecordingTransport(maxPayloadBytes = 100_000)
        val carol = MeshNode(
            Identity.generate("Carol"), transports = listOf(loraFirst, wifi),
        )
        val carried = carol.sendText(bob.nodeId, "y".repeat(20_000))
        assertTrue(loraFirst.sent.isEmpty())
        assertEquals(1, wifi.sent.size)
        val onAir = RmpPacket.fromBytes(wifi.sent[0])
        assertEquals(carried.packetId, onAir.packetId)
        assertTrue(onAir.verify())
        // Inside the fragmented cap a smaller custom frame can still
        // be unable to fragment a packet (its shrunken chunks need
        // more than 128 fragments): that refusal skips the transport
        // too, not only the size cap's.
        val tiny = RecordingTransport(maxPayloadBytes = 100)
        val dave = MeshNode(Identity.generate("Dave"), transports = listOf(tiny))
        val small = dave.sendText(bob.nodeId, "z".repeat(10_000))
        assertTrue(small.toCbor().size <= 15_104)
        assertThrows<IllegalArgumentException> {
            fragmentBytes(
                small.toCbor(), small.packetId, 100,
                destination = small.destination, ttl = small.ttl,
            )
        }
        assertTrue(tiny.sent.isEmpty())
        assertTrue(dave.isQueued(small.packetId))
        assertEquals(1, dave.store.size())
    }

    @Test
    fun `relaying and retrying a large received packet onto LoRa never throws`() {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val lora = RecordingTransport(maxPayloadBytes = 200)
        val relay = MeshNode(Identity.generate("Relay"), transports = listOf(lora))
        // A genuinely signed packet that arrived whole (a large-frame
        // radio, a socket) and is addressed past this node, whose
        // only way onward cannot fragment it. The receive path must
        // store it for store-and-forward, never crash the thread that
        // received the frame.
        val packet = handBuilt(alice, bob.nodeId, "x".repeat(20_000))
        assertTrue(packet.verify())
        assertTrue(packet.toCbor().size > 15_104)
        assertEquals("stored", relay.receive(packet.toCbor()))
        assertTrue(lora.sent.isEmpty())
        assertEquals(1, relay.store.size())
        val queued = relay.pending.single()
        assertEquals(packet.packetId, queued.packet.packetId)
        assertTrue(queued.relay)
        // Retrying the relay copy (one hop spent, as it would have
        // gone out) meets the same refusal: no throw, nothing
        // delivered, the copy stays queued for a path that can carry
        // it.
        assertTrue(relay.retryPending().isEmpty())
        assertTrue(lora.sent.isEmpty())
        assertEquals(1, relay.store.size())
        assertEquals(packet.packetId, relay.pending.single().packet.packetId)
    }
}
