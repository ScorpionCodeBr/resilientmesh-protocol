package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Retired alias / ACK after key rotation (SPEC sections 4.6, 6.6).
//
// A packet built for an address the destination has since retired
// was always delivered through the router alias, but this node sent
// no ACK for it at all: silent delivery, three full retransmissions,
// a reported failure and a stored copy of a message that had
// arrived. The fix is narrow and wire-free: an alias is confirmed
// on completion and reset on failure, signed by the current key,
// never with partial ACKs; a sender accepts a signer anywhere on
// the destination's recorded, signature-verified rotation chain;
// a sender who never learned the rotation still gets delivery
// without confirmation, declared, with no re-announcement.
//
// The oracle in every test is frames counted at a transport and
// delivery results, never the acceptance formula re-run in the
// test. Simulation only; no radio claims.
// ---------------------------------------------------------------------------

class RetiredAliasAckTest {

    /** One node on a 200-byte LoRa-like transport, with every ACK
     * frame it emits captured on its way out and a one-shot hook
     * that runs just before its first fragment leaves (so a test
     * can inject frames at the sender while its tracker entry is
     * live, exactly as the air could). */
    private class Peer(
        val node: MeshNode,
        val transport: FakeTransport,
        val acks: MutableList<Ack>,
        var onFirstFragment: (() -> Unit)?,
    )

    private fun peer(name: String, medium: FakeMedium, vararg links: String): Peer {
        val identity = Identity.generate(name)
        val inner = FakeTransport("lora", 200, medium, name, nodeId = identity.nodeId)
        val acks = mutableListOf<Ack>()
        // Filled in below, once the Peer exists for the hook to read.
        var holder: Peer? = null
        val capturing = InterceptingTransport(inner) { raw ->
            if (isAck(raw)) acks.add(decodeAck(raw))
            if (isFragment(raw)) {
                val hook = holder?.onFirstFragment
                if (hook != null) {
                    holder?.onFirstFragment = null
                    hook()
                }
            }
            false // lose nothing on the air
        }
        val node = MeshNode(identity = identity, transports = listOf(capturing))
        for (other in links) medium.link(name, other)
        return Peer(node, inner, acks, null).also { holder = it }
    }

    /** A signed plaintext packet carrying [destination] exactly as
     * given — built before a rotation, or prebuilt, so normal
     * construction never gets to resolve the address first. */
    private fun prebuilt(
        from: MeshNode,
        destination: String,
        text: String = "abcdefghij".repeat(50),
    ): RmpPacket = RmpPacket(
        PacketType.TEXT, from.nodeId, from.identity.publicKeyBytes, destination,
        linkedMapOf<String, JsonValue>("encrypted" to false, "text" to text),
    ).sign { from.identity.sign(it) }

    private fun fragmentsOf(packet: RmpPacket): List<ByteArray> = fragmentBytes(
        packet.toCbor(), packet.packetId, 200,
        destination = packet.destination, ttl = packet.ttl,
    )

    private fun completeAckBy(signer: Identity, packet: RmpPacket, total: Int): ByteArray =
        encodeAck(
            Ack(packet.packetId, total, (0 until total).toSet())
                .sign(signer.signingKeyPair.private, signer.publicKeyBytes),
        )

    /** Rotate [bob] while [offline] names cannot hear it, then bring
     * them back. Returns the announcement nobody named has seen. */
    private fun rotateUnheard(
        medium: FakeMedium,
        bob: MeshNode,
        vararg offline: String,
    ): RotationAnnouncement {
        for (name in offline) medium.setOnline(name, false)
        val announcement = bob.rotateIdentity()
        for (name in offline) medium.setOnline(name, true)
        return announcement
    }

    private fun partials(acks: List<Ack>): List<Ack> =
        acks.filter { it.received.isNotEmpty() && !it.isComplete() }

    @Test
    fun `alias completion confirmed when chain known no partials`() {
        val medium = FakeMedium()
        val alice = peer("alice", medium, "bob")
        val bob = peer("bob", medium, "alice")
        val oldId = bob.node.nodeId
        val packet = prebuilt(alice.node, oldId)
        val total = fragmentsOf(packet).size
        assertTrue(total > 1, "the packet must actually fragment")
        // Bob rotates while Alice is partitioned; Alice learns the
        // rotation only after the packet was built for the old id.
        val announcement = rotateUnheard(medium, bob.node, "alice")
        assertEquals(oldId, alice.node.resolve(oldId))
        alice.node.receive(announcement.toBytes())
        assertEquals(bob.node.nodeId, alice.node.resolve(oldId))
        bob.acks.clear()

        val result = alice.node.sendReliable(packet, ackWaitS = 0.0)

        assertTrue(result.delivered, result.note)
        assertEquals(1, result.attempts)
        assertEquals(total, result.fragmentsSent)
        assertEquals(1, bob.node.inbox.count { it.packetId == packet.packetId })
        assertEquals(
            "abcdefghij".repeat(50),
            bob.node.inbox.first { it.packetId == packet.packetId }.payload["text"],
        )
        // Exactly one ACK frame left Bob, counted at the transport:
        // the complete one, signed under the key he holds now. No
        // partial ever answered an alias fragment.
        assertEquals(1, bob.acks.size)
        assertTrue(bob.acks[0].isComplete())
        assertEquals(packet.packetId, bob.acks[0].packetId)
        assertEquals(total, bob.acks[0].total)
        assertTrue(bob.acks[0].signerPubkey.contentEquals(bob.node.identity.publicKeyBytes))
        assertEquals(emptyList<Ack>(), partials(bob.acks))
    }

    @Test
    fun `unknown rotation delivered honestly unconfirmed`() {
        val medium = FakeMedium()
        val alice = peer("alice", medium, "bob")
        val bob = peer("bob", medium, "alice")
        val oldId = bob.node.nodeId
        val packet = prebuilt(alice.node, oldId)
        // Alice never learns this rotation: the declared limit. No
        // re-announcement rescues her, by decision.
        rotateUnheard(medium, bob.node, "alice")
        assertEquals(oldId, alice.node.resolve(oldId))
        bob.acks.clear()

        val result = alice.node.sendReliable(packet, ackWaitS = 0.0)

        // Delivered exactly once, confirmed never: three full
        // attempts, then stored for a later retry.
        assertEquals(1, bob.node.inbox.count { it.packetId == packet.packetId })
        assertFalse(result.delivered)
        assertEquals(3, result.attempts)
        assertTrue(result.stored)
        assertTrue(alice.node.isQueued(packet.packetId))
        // The airtime bound, pinned: Bob answered only with complete
        // ACKs (one per completion or late duplicate), never a
        // partial a sender who missed the rotation would forward
        // onward like a relay, up to a flood per fragment.
        assertTrue(bob.acks.isNotEmpty())
        assertTrue(bob.acks.all { it.isComplete() })
        assertEquals(emptyList<Ack>(), partials(bob.acks))
    }

    @Test
    fun `alias ack forgery and broken chain refused`() {
        // -- forgery against a sender who knows the chain -----------
        val medium = FakeMedium()
        val alice = peer("alice", medium, "bob")
        val bob = peer("bob", medium, "alice")
        val oldId = bob.node.nodeId
        val oldPubkey = bob.node.identity.publicKeyBytes
        val packet = prebuilt(alice.node, oldId)
        val total = fragmentsOf(packet).size
        val announcement = rotateUnheard(medium, bob.node, "alice")
        val attacker = Identity.generate("Mallory")
        // A stranger cannot extend the chain first: a rotation
        // naming the victim's old key, signed with the attacker's
        // own, is refused, and the genuine one still applies.
        val stranger = RotationAnnouncement(
            oldPubkey = oldPubkey,
            newPubkey = attacker.publicKeyBytes,
            newEncPubkey = attacker.encryptionPublicKeyBytes,
            timestampUs = nowMicros(),
        )
        alice.node.receive(
            stranger.copy(signature = attacker.sign(stranger.signingBytes())).toBytes(),
        )
        assertNull(alice.node.keyRegistry.rotationFor(oldId))
        alice.node.receive(announcement.toBytes())
        assertEquals(bob.node.nodeId, alice.node.resolve(oldId))

        // Bob is off the air, so nothing genuine can answer. While
        // the tracker entry is live the attacker injects both
        // forgeries: a complete ACK signed with its own key, and
        // one carrying Bob's new public key with a garbage
        // signature. Knowing the id, the total and both public ids
        // must buy neither of them a delivery.
        medium.setOnline("bob", false)
        alice.onFirstFragment = {
            alice.node.receive(completeAckBy(attacker, packet, total))
            alice.node.receive(
                encodeAck(
                    Ack(
                        packet.packetId, total, (0 until total).toSet(),
                        signerPubkey = bob.node.identity.publicKeyBytes,
                        signature = ByteArray(64) { 7 },
                    ),
                ),
            )
        }
        val forged = alice.node.sendReliable(packet, maxAttempts = 1, ackWaitS = 0.0)
        assertFalse(forged.delivered)
        assertEquals(0, bob.node.inbox.size)

        // And no deduplication state the forgeries left blocks the
        // genuine ACK: Bob returns, the same packet confirms.
        medium.setOnline("bob", true)
        val genuine = alice.node.sendReliable(packet, ackWaitS = 0.0)
        assertTrue(genuine.delivered, genuine.note)
        assertEquals(1, genuine.attempts)
        assertEquals(1, bob.node.inbox.count { it.packetId == packet.packetId })

        // -- a signer beyond a broken chain --------------------------
        // The destination rotated A -> B -> C, but this sender only
        // ever learned A -> B. A complete ACK genuinely signed by C
        // is still refused: no recorded link ties C to the address
        // the packet was built for.
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        val c = Identity.generate("C")
        val lone = peer("lone", FakeMedium())
        val stale = prebuilt(lone.node, a.nodeId)
        val staleTotal = fragmentsOf(stale).size
        lone.node.receive(RotationAnnouncement.create(a, b).toBytes())
        assertEquals(b.nodeId, lone.node.resolve(a.nodeId))
        lone.onFirstFragment = {
            lone.node.receive(completeAckBy(c, stale, staleTotal))
        }
        val broken = lone.node.sendReliable(stale, maxAttempts = 1, ackWaitS = 0.0)
        assertFalse(broken.delivered)
    }

    @Test
    fun `intermediate chain key confirms a retired alias`() {
        // A -> B -> C, both links known, but the ACK was signed by B
        // (the destination completed the packet, then rotated again
        // before the ACK arrived). Accepting only the final resolved
        // id would reject that genuine frame; the chain accepts it.
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        val c = Identity.generate("C")
        val lone = peer("lone", FakeMedium())
        val packet = prebuilt(lone.node, a.nodeId)
        val total = fragmentsOf(packet).size
        lone.node.receive(RotationAnnouncement.create(a, b).toBytes())
        lone.node.receive(RotationAnnouncement.create(b, c).toBytes())
        assertEquals(c.nodeId, lone.node.resolve(a.nodeId))
        lone.onFirstFragment = {
            lone.node.receive(completeAckBy(b, packet, total))
        }
        val result = lone.node.sendReliable(packet, maxAttempts = 1, ackWaitS = 0.0)
        assertTrue(result.delivered, result.note)
        assertEquals(1, result.attempts)
    }

    @Test
    fun `chain ids share resolve bounds and stop at a cycle`() {
        val registry = KeyRegistry()
        val keys = (0..20).map { Identity.generate("k$it") }
        for (i in 0 until 20) {
            assertEquals(
                "applied",
                registry.applyRotation(RotationAnnouncement.create(keys[i], keys[i + 1])),
            )
        }
        // Sixteen hops, no more, and the last chain id is exactly
        // what resolve returns: a signer past the bound is refused
        // by both, never accepted by one.
        val chain = registry.chainIds(keys[0].nodeId)
        assertEquals(17, chain.size)
        assertEquals(keys[16].nodeId, chain.last())
        assertEquals(registry.resolve(keys[0].nodeId), chain.last())
        assertFalse(keys[17].nodeId in chain)
        assertEquals(setOf(keys[20].nodeId), registry.chainIds(keys[20].nodeId))

        val cyclic = KeyRegistry()
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        cyclic.applyRotation(RotationAnnouncement.create(a, b))
        cyclic.applyRotation(RotationAnnouncement.create(b, a))
        assertEquals(setOf(a.nodeId, b.nodeId), cyclic.chainIds(a.nodeId))
        assertEquals(cyclic.resolve(a.nodeId), cyclic.chainIds(a.nodeId).last())
    }

    @Test
    fun `poisoned alias resets once and a late duplicate reconfirms`() {
        val medium = FakeMedium()
        val alice = peer("alice", medium, "bob")
        val bob = peer("bob", medium, "alice")
        val oldId = bob.node.nodeId
        val announcement = rotateUnheard(medium, bob.node, "alice")
        alice.node.receive(announcement.toBytes())

        // An unsigned packet to the alias reassembles and fails
        // verification: exactly one signed empty-bitmap reset under
        // the current key, no complete ACK, nothing delivered.
        val poisoned = RmpPacket(
            PacketType.TEXT, alice.node.nodeId, alice.node.identity.publicKeyBytes, oldId,
            linkedMapOf<String, JsonValue>(
                "encrypted" to false, "text" to "abcdefghij".repeat(50),
            ),
        )
        bob.acks.clear()
        for (fragment in fragmentsOf(poisoned)) {
            bob.node.receive(fragment, alice.node.nodeId)
        }
        assertEquals(0, bob.node.inbox.size)
        assertEquals(1, bob.acks.size)
        assertEquals(poisoned.packetId, bob.acks[0].packetId)
        assertTrue(bob.acks[0].received.isEmpty())
        assertTrue(bob.acks[0].signerPubkey.contentEquals(bob.node.identity.publicKeyBytes))
        assertEquals(64, bob.acks[0].signature.size)

        // A genuine alias packet then completes, and one late
        // duplicate fragment re-draws the complete ACK from the
        // chunk hashes — the resend whose first ACK was lost.
        val packet = prebuilt(alice.node, oldId)
        val result = alice.node.sendReliable(packet, ackWaitS = 0.0)
        assertTrue(result.delivered, result.note)
        bob.acks.clear()
        bob.node.receive(fragmentsOf(packet)[0], alice.node.nodeId)
        assertEquals(1, bob.acks.size)
        assertTrue(bob.acks[0].isComplete())
        assertEquals(packet.packetId, bob.acks[0].packetId)
        assertTrue(bob.acks[0].signerPubkey.contentEquals(bob.node.identity.publicKeyBytes))
        assertEquals(1, bob.node.inbox.count { it.packetId == packet.packetId })
    }

    @Test
    fun `multi hop alias ack returns by breadcrumb unicast`() {
        val medium = FakeMedium()
        val alice = peer("alice", medium, "relay")
        val relay = peer("relay", medium, "alice", "bob")
        val bob = peer("bob", medium, "relay")
        val oldId = bob.node.nodeId
        val packet = prebuilt(alice.node, oldId)
        // Bob rotates unheard, then the announcement reaches Alice
        // and floods one hop to the relay: both know the chain, so
        // the relay's breadcrumb — stored under the old id the
        // packet carries — can answer for an ACK signed by the new.
        val announcement = rotateUnheard(medium, bob.node, "alice", "relay")
        alice.node.receive(announcement.toBytes())
        assertEquals(bob.node.nodeId, alice.node.resolve(oldId))
        assertEquals(bob.node.nodeId, relay.node.resolve(oldId))
        bob.acks.clear()
        relay.acks.clear()
        relay.transport.resetCounters()

        val result = alice.node.sendReliable(packet, ackWaitS = 0.0)

        assertTrue(result.delivered, result.note)
        assertEquals(1, result.attempts)
        assertEquals(1, bob.node.inbox.count { it.packetId == packet.packetId })
        assertEquals(1, bob.acks.size)
        assertTrue(bob.acks[0].isComplete())
        assertEquals(emptyList<Ack>(), partials(bob.acks))
        // One unicast per hop, no flood: the chain scan found the
        // return path the exact signer key would have missed.
        assertEquals(1, relay.transport.ackUnicastCalls)
        assertEquals(0, relay.transport.ackBroadcastCalls)
    }

    @Test
    fun `ambiguous alias breadcrumb floods instead of guessing`() {
        // Two origins reused one packet_id for two addresses of one
        // destination (A and B of A -> B -> C), arriving from
        // different neighbors. An ACK signed by C matches both
        // breadcrumbs through the chain, so there is no one return
        // path to trust: a unicast to a reachable wrong neighbor
        // would never fall back, and the ACK would die there. The
        // ambiguity must flood, exactly as a missing breadcrumb does.
        val medium = FakeMedium()
        // Linked to nobody who exists: every emission is counted at
        // the transport and reaches no node, so nothing answers back.
        val relay = peer("relay", medium, "sink")
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        val c = Identity.generate("C")
        relay.node.receive(RotationAnnouncement.create(a, b).toBytes())
        relay.node.receive(RotationAnnouncement.create(b, c).toBytes())
        val sharedSeed = ByteArray(TTL_PROOF_BYTES) { 0xAB.toByte() }
        fun packetFrom(origin: Identity, destination: String, text: String) = RmpPacket(
            PacketType.TEXT, origin.nodeId, origin.publicKeyBytes, destination,
            linkedMapOf<String, JsonValue>("encrypted" to false, "text" to text),
            ttlProof = sharedSeed,
        ).sign { origin.sign(it) }
        val alice = Identity.generate("alice")
        val carol = Identity.generate("carol")
        val toOld = packetFrom(alice, a.nodeId, "abcdefghij".repeat(50))
        val toMiddle = packetFrom(carol, b.nodeId, "klmnopqrst".repeat(50))
        assertEquals(toOld.packetId, toMiddle.packetId)
        for (fragment in fragmentsOf(toOld)) relay.node.receive(fragment, alice.nodeId)
        for (fragment in fragmentsOf(toMiddle)) relay.node.receive(fragment, carol.nodeId)
        relay.transport.resetCounters()

        relay.node.receive(completeAckBy(c, toOld, fragmentsOf(toOld).size))

        assertEquals(0, relay.transport.ackUnicastCalls)
        assertEquals(1, relay.transport.ackBroadcastCalls)
    }

    @Test
    fun `alias reset evidence lets the relay repair the resend`() {
        // The relay repair cache consumes a known duplicate fragment
        // and re-emits its downstream twin only on signed evidence
        // that the destination lacks it. For a retired alias that
        // evidence is signed by the current key, not the address in
        // the cache entry: a relay that refused to hear it would
        // swallow the sender's whole retransmission with nothing
        // missing — delivered nowhere, confirmed never.
        val medium = FakeMedium()
        val alice = peer("alice", medium, "relay")
        val relay = peer("relay", medium, "alice", "bob")
        val bob = peer("bob", medium, "relay")
        val oldId = bob.node.nodeId
        val packet = prebuilt(alice.node, oldId)
        val announcement = rotateUnheard(medium, bob.node, "alice", "relay")
        alice.node.receive(announcement.toBytes())
        assertEquals(bob.node.nodeId, relay.node.resolve(oldId))

        // One forged fragment of the relayed version races ahead to
        // Bob (fragments are unauthenticated, the id travels in
        // cleartext), so his first reassembly is poisoned and draws
        // the signed reset instead of a delivery.
        val relayed = fragmentsOf(packet.forwarded())
        val genuineFirst = decodeFragment(relayed[0])
        val forged = encodeFragment(
            genuineFirst.copy(data = ByteArray(genuineFirst.data.size) { 'x'.code.toByte() }),
        )
        bob.node.receive(forged, relay.node.nodeId)
        bob.acks.clear()

        val result = alice.node.sendReliable(packet, ackWaitS = 0.0)

        // Attempt one resets, attempt two is repaired downstream
        // fragment by fragment and confirms.
        assertTrue(result.delivered, result.note)
        assertEquals(2, result.attempts)
        assertEquals(1, bob.node.inbox.count { it.packetId == packet.packetId })
        assertTrue(bob.acks.any { it.received.isEmpty() }, "the reset was emitted")
        assertTrue(bob.acks.any { it.isComplete() }, "the completion was confirmed")
        assertEquals(emptyList<Ack>(), partials(bob.acks))
    }
}
