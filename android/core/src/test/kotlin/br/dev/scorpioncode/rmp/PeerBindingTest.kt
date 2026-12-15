package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Peer-handle transports (the real BLE / Wi-Fi Direct radios): the
// transport reports an opaque radio handle as the sender and can
// send to one handle directly, but it never knows a node_id. The
// node binds handle -> node_id only from a verified presence
// beacon, and routed packets / ACKs then go directed to the bound
// peer instead of flooding. These tests drive that wiring with a
// fake peer-handle transport; no radio is involved.
// ---------------------------------------------------------------------------

class FakePeerHandleTransport(
    override val maxPayloadBytes: Int = 200,
) : RmpTransport {
    override val name: String = "fake-peer-handle"
    override val reportsPeerHandles: Boolean = true

    private var onReceive: ((ByteArray, String?) -> Unit)? = null

    /** Frames broadcast (flooded), in order. */
    val broadcasts = mutableListOf<ByteArray>()

    /** Frames sent directed, as (peer handle, frame), in order. */
    val directed = mutableListOf<Pair<String, ByteArray>>()

    /** When false, every directed send is refused (peer unreachable). */
    var directedResult = true

    override fun start(onReceive: (ByteArray) -> Unit) {
        this.onReceive = { data, _ -> onReceive(data) }
    }

    override fun startWithSender(onReceive: (ByteArray, String?) -> Unit) {
        this.onReceive = onReceive
    }

    override fun stop() {
        onReceive = null
    }

    override fun broadcast(data: ByteArray): Boolean {
        if (data.size > maxPayloadBytes) return false
        broadcasts.add(data.copyOf())
        return true
    }

    override fun unicastToPeer(data: ByteArray, peerHandle: String): Boolean {
        if (data.size > maxPayloadBytes) return false
        directed.add(peerHandle to data.copyOf())
        return directedResult
    }

    /** Deliver a frame as if it arrived from the peer at [handle]. */
    fun deliver(frame: ByteArray, handle: String?) {
        onReceive?.invoke(frame, handle)
    }

    fun clearRecords() {
        broadcasts.clear()
        directed.clear()
    }

    fun ackBroadcasts(): Int = broadcasts.count { isAck(it) }
    fun directedAcks(): List<String> =
        directed.filter { isAck(it.second) }.map { it.first }
}

class PeerBindingTest {

    private class FakeClockMs(var nowMs: Long = 1_000_000L) {
        fun advance(ms: Long) {
            nowMs += ms
        }
    }

    private fun node(
        name: String,
        transport: FakePeerHandleTransport,
        clock: FakeClockMs,
        maxPeerBindings: Int = MAX_PEER_BINDINGS,
    ): MeshNode {
        val identity = Identity.generate(name)
        return MeshNode(
            identity = identity,
            transports = listOf(transport),
            presence = NeighborTable(clock = { clock.nowMs }),
            routeTable = RouteTable(identity.nodeId, clock = { clock.nowMs }),
            maxPeerBindings = maxPeerBindings,
        )
    }

    /** A partial fragment addressed to [destination]: draws a partial ACK. */
    private fun partialFragment(packetId: String, destination: String): ByteArray =
        encodeFragment(
            Fragment(
                packetId, 0, 2, "hello".toByteArray(Charsets.UTF_8),
                destination = destination, ttl = DEFAULT_TTL,
            ),
        )

    private fun signedUpdate(signer: Identity, entries: List<RouteEntry>): ByteArray =
        encodeRouteUpdate(
            RouteUpdate(
                signerPubkey = signer.publicKeyBytes,
                entries = entries.sortedBy { it.destination },
            ).sign(signer.signingKeyPair.private, signer.publicKeyBytes),
        )

    @Test
    fun `binding is learned only from a verified beacon`() {
        val clock = FakeClockMs()
        val transport = FakePeerHandleTransport()
        val bob = node("bob", transport, clock)
        val alice = Identity.generate("alice")

        // A forged beacon naming Alice (tampered name, so the
        // signature no longer verifies) binds nothing.
        val forged = Beacon.create(alice, 1).copy(name = "mallory")
        transport.deliver(forged.toBytes(), "aa")
        assertEquals(0, bob.peerBindingCount)
        assertTrue(bob.neighbors.isEmpty())

        // An unverified frame from the same handle binds nothing
        // either: a partial fragment draws its ACK by flooding,
        // because no binding names a peer to direct it to.
        transport.deliver(partialFragment("11".repeat(16), bob.nodeId), "aa")
        assertEquals(0, bob.peerBindingCount)
        assertEquals(1, transport.ackBroadcasts())
        assertTrue(transport.directed.isEmpty())

        // The genuine beacon binds the handle, and the next
        // fragment's ACK goes directed to that peer only.
        transport.clearRecords()
        transport.deliver(Beacon.create(alice, 1).toBytes(), "aa")
        assertEquals(1, bob.peerBindingCount)
        transport.deliver(partialFragment("22".repeat(16), bob.nodeId), "aa")
        assertEquals(listOf("aa"), transport.directedAcks())
        assertEquals(0, transport.ackBroadcasts())
    }

    @Test
    fun `routed packet goes directed to the bound next hop only`() {
        val clock = FakeClockMs()
        val transport = FakePeerHandleTransport(maxPayloadBytes = 1_000_000)
        val alice = node("alice", transport, clock)
        val bob = Identity.generate("bob")
        val carol = Identity.generate("carol")

        // Bob beacons from handle "bb" (binding learned), then
        // advertises a route to Carol: Alice's next hop is Bob.
        transport.deliver(Beacon.create(bob, 1).toBytes(), "bb")
        transport.deliver(
            signedUpdate(bob, listOf(RouteEntry(carol.nodeId, 0, 1))),
            "bb",
        )
        assertEquals(bob.nodeId, alice.routes.lookup(carol.nodeId)!!.nextHop)

        transport.clearRecords()
        alice.sendText(carol.nodeId, "hello carol")
        assertEquals(listOf("bb"), transport.directed.map { it.first })
        assertTrue(transport.broadcasts.isEmpty())
    }

    @Test
    fun `unbound next hop and directed failure both flood`() {
        val carol = Identity.generate("carol")

        // Unbound: Bob is a neighbor and the next hop, but his
        // beacon arrived with no handle, so nothing is bound and
        // the routed packet floods as before.
        run {
            val clock = FakeClockMs()
            val transport = FakePeerHandleTransport(maxPayloadBytes = 1_000_000)
            val alice = node("alice", transport, clock)
            val bob = Identity.generate("bob")
            alice.receive(Beacon.create(bob, 1).toBytes())
            alice.receive(signedUpdate(bob, listOf(RouteEntry(carol.nodeId, 0, 1))))
            assertEquals(0, alice.peerBindingCount)
            transport.clearRecords()
            alice.sendText(carol.nodeId, "hello carol")
            assertTrue(transport.directed.isEmpty())
            assertEquals(1, transport.broadcasts.size)
        }

        // Directed failure: the next hop is bound, but the radio
        // refuses the directed send (peer unreachable), so the
        // packet falls back to flooding.
        run {
            val clock = FakeClockMs()
            val transport = FakePeerHandleTransport(maxPayloadBytes = 1_000_000)
            val alice = node("alice", transport, clock)
            val bob = Identity.generate("bob")
            transport.deliver(Beacon.create(bob, 1).toBytes(), "bb")
            transport.deliver(
                signedUpdate(bob, listOf(RouteEntry(carol.nodeId, 0, 1))),
                "bb",
            )
            transport.clearRecords()
            transport.directedResult = false
            alice.sendText(carol.nodeId, "hello carol")
            assertEquals(listOf("bb"), transport.directed.map { it.first })
            assertEquals(1, transport.broadcasts.size)
        }
    }

    @Test
    fun `ack returns directed along the breadcrumb to the bound peer`() {
        val clock = FakeClockMs()
        val transport = FakePeerHandleTransport()
        val bob = node("bob", transport, clock) // the relay
        val alice = Identity.generate("alice")
        val carol = Identity.generate("carol")

        transport.deliver(Beacon.create(alice, 1).toBytes(), "aa")
        clock.advance(1_000)
        transport.deliver(Beacon.create(carol, 1).toBytes(), "cc")
        assertEquals(2, bob.peerBindingCount)

        // Alice's long packet to Carol arrives fragmented from
        // handle "aa"; Bob reassembles, relays it, and records
        // the breadcrumb neighbor (Alice) from the verified
        // reassembly.
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes,
            carol.nodeId,
            linkedMapOf<String, JsonValue>(
                "encrypted" to false,
                "text" to "abcdefghij".repeat(50),
            ),
        ).sign { alice.sign(it) }
        val fragments = fragmentBytes(
            packet.toCbor(), packet.packetId, transport.maxPayloadBytes,
            destination = carol.nodeId, ttl = packet.ttl,
        )
        for (fragment in fragments) transport.deliver(fragment, "aa")

        // Carol's ACK arrives from handle "cc" and is forwarded
        // directed to Alice's bound handle, not flooded.
        transport.clearRecords()
        val ack = Ack(packet.packetId, fragments.size, (0 until fragments.size).toSet())
            .sign(carol.signingKeyPair.private, carol.publicKeyBytes)
        transport.deliver(encodeAck(ack), "cc")
        assertEquals(listOf("aa"), transport.directedAcks())
        assertEquals(0, transport.ackBroadcasts())
    }

    @Test
    fun `rebinding a handle or a node drops the stale entry`() {
        val clock = FakeClockMs()
        val transport = FakePeerHandleTransport()
        val bob = node("bob", transport, clock)
        val alice = Identity.generate("alice")
        val carol = Identity.generate("carol")

        // Alice beacons from "aa1", then from a new handle "aa2"
        // (a new radio address): one binding, naming "aa2".
        transport.deliver(Beacon.create(alice, 1).toBytes(), "aa1")
        clock.advance(1_000)
        transport.deliver(Beacon.create(alice, 2).toBytes(), "aa2")
        assertEquals(1, bob.peerBindingCount)
        transport.clearRecords()
        transport.deliver(partialFragment("33".repeat(16), bob.nodeId), "aa2")
        assertEquals(listOf("aa2"), transport.directedAcks())

        // Carol now beacons from "aa2" (the address was reused):
        // the handle rebinds to Carol and Alice's entry is gone,
        // so a fragment from Alice's old handle floods its ACK
        // while Carol's goes directed.
        clock.advance(1_000)
        transport.deliver(Beacon.create(carol, 1).toBytes(), "aa2")
        assertEquals(1, bob.peerBindingCount)
        transport.clearRecords()
        transport.deliver(partialFragment("44".repeat(16), bob.nodeId), "aa1")
        assertEquals(1, transport.ackBroadcasts())
        assertTrue(transport.directed.isEmpty())
        transport.deliver(partialFragment("55".repeat(16), bob.nodeId), "aa2")
        assertEquals(listOf("aa2"), transport.directedAcks())
    }

    @Test
    fun `bindings expire with the neighbor and are capped`() {
        // Expiry: after the neighbor silence horizon the binding
        // is forgotten and ACKs flood again.
        run {
            val clock = FakeClockMs()
            val transport = FakePeerHandleTransport()
            val bob = node("bob", transport, clock)
            val alice = Identity.generate("alice")
            transport.deliver(Beacon.create(alice, 1).toBytes(), "aa")
            assertEquals(1, bob.peerBindingCount)
            clock.advance(bob.presence.expiryMs + 1)
            bob.pruneNeighbors()
            assertEquals(0, bob.peerBindingCount)
            transport.clearRecords()
            transport.deliver(partialFragment("66".repeat(16), bob.nodeId), "aa")
            assertEquals(1, transport.ackBroadcasts())
            assertTrue(transport.directed.isEmpty())
        }

        // Cap: past maxPeerBindings the least-recently refreshed
        // binding is forgotten; the newest still directs.
        run {
            val clock = FakeClockMs()
            val transport = FakePeerHandleTransport()
            val bob = node("bob", transport, clock, maxPeerBindings = 2)
            val peers = (1..3).map { Identity.generate("peer$it") }
            peers.forEachIndexed { index, peer ->
                transport.deliver(Beacon.create(peer, 1).toBytes(), "h$index")
                clock.advance(1_000)
            }
            assertEquals(2, bob.peerBindingCount)
            transport.clearRecords()
            // peer1's binding (h0) was evicted: its ACK floods.
            transport.deliver(partialFragment("77".repeat(16), bob.nodeId), "h0")
            assertEquals(1, transport.ackBroadcasts())
            assertTrue(transport.directed.isEmpty())
            // peer3's binding (h2) directs.
            transport.deliver(partialFragment("88".repeat(16), bob.nodeId), "h2")
            assertEquals(listOf("h2"), transport.directedAcks())
        }
    }
}
