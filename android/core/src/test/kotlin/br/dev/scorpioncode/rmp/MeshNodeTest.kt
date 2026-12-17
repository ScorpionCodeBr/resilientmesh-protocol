package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import org.junit.jupiter.api.assertThrows

// ---------------------------------------------------------------------------
// In-memory transports for node tests: a FakeMedium delivers frames
// synchronously to linked peers only, so multi-hop routing can be
// tested without a radio. A broadcast returns false when the frame is
// larger than the transport's maxPayloadBytes.
// ---------------------------------------------------------------------------

class FakeMedium {
    private val transports = HashMap<String, FakeTransport>()
    private val links = HashMap<String, MutableSet<String>>()
    private val offline = HashSet<String>()
    // node_id (hex hash) -> transport name, so a directed
    // transmission addressed by node_id finds its peer.
    private val nodeIds = HashMap<String, String>()

    fun register(name: String, transport: FakeTransport) {
        transports[name] = transport
    }

    fun registerNodeId(nodeId: String, name: String) {
        nodeIds[nodeId] = name
    }

    /** A bidirectional link between two nodes (no link = no delivery). */
    fun link(a: String, b: String) {
        links.getOrPut(a) { HashSet() }.add(b)
        links.getOrPut(b) { HashSet() }.add(a)
    }

    /** Take a node off the air (its frames are dropped) or bring it back. */
    fun setOnline(name: String, online: Boolean) {
        if (online) offline.remove(name) else offline.add(name)
    }

    /** Deliver `data` to every linked peer. Returns how many nodes
     * received it. Unlike a real radio, the fake medium knows who
     * received a frame, so a broadcast reports whether anyone got
     * it — the node then stores-and-forwards exactly like the Python
     * reference, where the simulated medium reports recipients.
     * Each receiver is told who sent the frame (the sender's
     * node_id, when the sender registered one — v0.7, routed ACKs),
     * so breadcrumbs form exactly like in the Python reference. */
    fun deliver(from: String, data: ByteArray): Int {
        val targets = links[from] ?: (transports.keys - from)
        var received = 0
        val senderNodeId = transports[from]?.nodeId
        for (name in targets) {
            if (name in offline) continue
            transports[name]?.deliverFrom(senderNodeId, data)
            received += 1
        }
        return received
    }

    /** Deliver `data` from `from` to one peer only (v0.7 directed
     * transmission). `targetNodeId` is a node_id; it is resolved to
     * the transport name through the registration above. Returns
     * true when it was delivered: the target must be linked to the
     * sender and online. The receiver is told who sent the frame,
     * like in [deliver]. */
    fun deliverTo(from: String, targetNodeId: String, data: ByteArray): Boolean {
        val target = nodeIds[targetNodeId] ?: targetNodeId
        val targets = links[from] ?: (transports.keys - from)
        if (target !in targets) return false
        if (target in offline) return false
        transports[target]?.deliverFrom(transports[from]?.nodeId, data)
        return true
    }
}

class FakeTransport(
    override val name: String,
    override val maxPayloadBytes: Int,
    val medium: FakeMedium,
    val nodeName: String,
    // The node's node_id, when known: the medium resolves directed
    // transmissions by node_id, not by test name.
    val nodeId: String? = null,
) : RmpTransport {
    private var onReceive: ((ByteArray) -> Unit)? = null
    private var onReceiveWithSender: ((ByteArray, String?) -> Unit)? = null
    var started = false
        private set
    var stopped = false
        private set

    override fun start(onReceive: (ByteArray) -> Unit) {
        this.onReceive = onReceive
        started = true
        stopped = false
        medium.register(nodeName, this)
        if (nodeId != null) medium.registerNodeId(nodeId, nodeName)
    }

    // Sender-aware start (v0.7, routed ACKs): the node learns who
    // sent each frame, so breadcrumbs form. Falls back to the plain
    // callback when the sender is unknown.
    override fun startWithSender(onReceive: (ByteArray, String?) -> Unit) {
        this.onReceiveWithSender = onReceive
        started = true
        stopped = false
        medium.register(nodeName, this)
        if (nodeId != null) medium.registerNodeId(nodeId, nodeName)
    }

    override fun stop() {
        stopped = true
        started = false
        onReceive = null
        onReceiveWithSender = null
    }

    override fun broadcast(data: ByteArray): Boolean {
        if (data.size > maxPayloadBytes) return false
        if (!started) return false
        broadcastCalls += 1
        if (isFragment(data)) fragmentBroadcastCalls += 1
        if (isAck(data)) ackBroadcastCalls += 1
        // The fake medium knows who received the frame (see
        // `FakeMedium.deliver`): a broadcast that reached nobody
        // reports false, so the node stores the packet instead of
        // wrongly counting an offline neighbor as reached.
        return medium.deliver(nodeName, data) > 0
    }

    // Directed transmission (v0.7): the node sends a routed packet
    // to its next hop only, instead of flooding it.
    override val supportsUnicast: Boolean = true
    var unicastCalls = 0
        private set
    var broadcastCalls = 0
        private set
    // Fragment transmissions, split from the totals above: delivery
    // records cannot tell a fragment from an ACK (both are recorded
    // under the packet_id), so the fake classifies the raw bytes as
    // they go out — see tests/test_routing.py::track_frames.
    var fragmentUnicastCalls = 0
        private set
    var fragmentBroadcastCalls = 0
        private set
    // ACK transmissions, split the same way (v0.7, routed ACKs).
    var ackUnicastCalls = 0
        private set
    var ackBroadcastCalls = 0
        private set

    override fun unicast(data: ByteArray, targetNodeId: String): Boolean {
        if (data.size > maxPayloadBytes) return false
        if (!started) return false
        unicastCalls += 1
        if (isFragment(data)) fragmentUnicastCalls += 1
        if (isAck(data)) ackUnicastCalls += 1
        return medium.deliverTo(nodeName, targetNodeId, data)
    }

    fun resetCounters() {
        unicastCalls = 0
        broadcastCalls = 0
        fragmentUnicastCalls = 0
        fragmentBroadcastCalls = 0
        ackUnicastCalls = 0
        ackBroadcastCalls = 0
    }

    fun deliver(data: ByteArray) {
        onReceive?.invoke(data)
    }

    /** Deliver a frame, telling the node who sent it (the sender's
     * node_id, null when unknown — v0.7, routed ACKs). */
    fun deliverFrom(senderNodeId: String?, data: ByteArray) {
        val withSender = onReceiveWithSender
        if (withSender != null) {
            withSender(data, senderNodeId)
        } else {
            onReceive?.invoke(data)
        }
    }
}

/** A transport whose radio cannot start (Bluetooth off, no BLE advertising, …). */
class FailingTransport(
    override val name: String,
    private val reason: String,
    override val retriesFailedStart: Boolean = false,
) : RmpTransport {
    override val maxPayloadBytes: Int = 512
    var stopped = false
        private set

    override fun start(onReceive: (ByteArray) -> Unit) {
        throw IllegalStateException(reason)
    }

    override fun stop() {
        stopped = true
    }

    override fun broadcast(data: ByteArray): Boolean = false
}

/**
 * A transport that starts fine but throws on every transmission —
 * a radio whose permission was revoked mid-test, or whose stack
 * died after start. The node must treat a throw as a refusal and
 * keep using the surviving transports.
 */
class ThrowingTransport(
    override val name: String,
) : RmpTransport {
    // Large enough that a text packet is actually attempted on it.
    override val maxPayloadBytes: Int = 1_000_000
    override val supportsUnicast: Boolean = true
    var broadcastAttempts = 0
        private set

    override fun start(onReceive: (ByteArray) -> Unit) {}

    override fun stop() {}

    override fun broadcast(data: ByteArray): Boolean {
        broadcastAttempts += 1
        throw SecurityException("permission revoked")
    }

    override fun unicast(data: ByteArray, targetNodeId: String): Boolean {
        throw SecurityException("permission revoked")
    }
}

/**
 * A transport that lets a test see every frame on its way out:
 * [intercept] runs before the frame reaches the medium and returns
 * true to lose it on the air. A lost frame still reports handed to
 * the radio, so the node does not fall back to flooding a copy the
 * air would have to lose twice. Everything else is the wrapped
 * [FakeTransport] unchanged.
 */
class InterceptingTransport(
    private val inner: FakeTransport,
    private val intercept: (ByteArray) -> Boolean,
) : RmpTransport by inner {
    override fun broadcast(data: ByteArray): Boolean =
        if (intercept(data)) true else inner.broadcast(data)

    override fun unicast(data: ByteArray, targetNodeId: String): Boolean =
        if (intercept(data)) true else inner.unicast(data, targetNodeId)
}

class MeshNodeTest {

    private fun wifiNode(name: String, medium: FakeMedium, vararg links: String): MeshNode {
        val node = MeshNode(
            identity = Identity.generate(name),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, name)),
        )
        for (other in links) medium.link(name, other)
        return node
    }

    private fun loraNode(name: String, medium: FakeMedium, vararg links: String): MeshNode {
        val node = MeshNode(
            identity = Identity.generate(name),
            transports = listOf(FakeTransport("lora", 200, medium, name)),
        )
        for (other in links) medium.link(name, other)
        return node
    }

    @Test
    fun `transport is wired to receive on construction`() {
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("A"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "a")),
        )
        val transport = node.transports[0] as FakeTransport
        assertTrue(transport.started)
        assertTrue(node.transportStartFailures.isEmpty())
        node.stop()
        assertTrue(transport.stopped)
    }

    @Test
    fun `storeError surfaces the queue save failure and clears`() {
        // Node-level parity with the Rust node's store_error: the
        // store already recorded lastSaveError, but an operator
        // (field-test screen) had to reach into the store to read
        // it. The queue holds the packet in memory; only a restart
        // would lose it.
        val dir = Files.createTempDirectory("rmp-node-store-error")
        val blocker = dir.resolve("blocker")
        Files.writeString(blocker, "not a directory")
        val store = PacketStore(path = blocker.resolve("store.json"))
        val node = MeshNode(identity = Identity.generate("queued"), store = store)
        val bob = Identity.generate("B")
        assertNull(node.storeError)
        val packet = node.sendText(bob.nodeId, "queued offline")
        assertTrue(node.isQueued(packet.packetId))
        assertNotNull(node.storeError)
        assertEquals(store.lastSaveError, node.storeError)
        Files.delete(blocker)
        store.markAttempt(packet.packetId, packet.origin)
        assertNull(node.storeError)
        node.stop()
    }

    @Test
    fun `encrypted unicast rides BLE as CBOR when JSON does not fit`() {
        // An encrypted unicast is ~648 bytes as JSON — over BLE's
        // 512-byte cap — and ~245 as CBOR. With JSON-or-nothing on
        // non-LoRa transports it could never ride BLE at all, so
        // the field test's unicast depended entirely on Wi-Fi
        // Direct group formation. When JSON does not fit a
        // transport but CBOR does, the node sends CBOR there (the
        // receiver auto-detects; the signature verifies in both).
        val medium = FakeMedium()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(FakeTransport("ble", 512, medium, "alice")),
        )
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("ble", 512, medium, "bob")),
        )
        medium.link("alice", "bob")
        alice.sendBeacon()
        bob.sendBeacon() // beacon key exchange: the unicast is encrypted
        val packet = alice.sendText(bob.nodeId, "hello B")
        assertEquals(true, packet.payload["encrypted"])
        assertTrue(packet.toJsonBytes().size > 512)
        assertTrue(packet.toCbor().size <= 512)
        assertEquals(1, bob.inbox.size)
        assertEquals("hello B", bob.decryptText(bob.inbox[0]))
        // And the reply rides BLE back the same way.
        bob.sendText(alice.nodeId, "hello A")
        assertEquals(1, alice.inbox.size)
        assertEquals("hello A", alice.decryptText(alice.inbox[0]))
        alice.stop()
        bob.stop()
    }

    @Test
    fun `one transport failing to start leaves the node degraded on the other`() {
        // A phone whose BLE cannot start (Bluetooth off, or no BLE
        // advertising — permanent on some cheap phones) must still
        // run on Wi-Fi Direct: the all-or-nothing start never even
        // attempted the second transport, so unicast was dead on a
        // phone that could have carried it.
        val medium = FakeMedium()
        val ble = FailingTransport("ble", "Bluetooth is off")
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(
                ble,
                FakeTransport("wifi-direct", 1_000_000, medium, "alice"),
            ),
        )
        val bob = wifiNode("bob", medium, "alice")
        medium.link("alice", "bob")
        assertEquals(listOf("ble: Bluetooth is off"), alice.transportStartFailures)
        assertTrue(ble.stopped)
        alice.sendText(bob.nodeId, "still reachable")
        assertEquals(1, bob.inbox.size)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `a transport that retries its failed start is not stopped`() {
        // The Android radios retry a failed first start (Bluetooth
        // switched on, a permission granted in Settings) from the
        // beacon-round broadcast. The node used to stop every
        // transport whose start threw, which disarmed that retry:
        // a radio down at first start stayed down after the cause
        // was fixed, and only STOP/START — erasing queued
        // messages — brought it back, while a radio that failed a
        // later restart recovered on its own.
        val medium = FakeMedium()
        val ble = FailingTransport("ble", "Bluetooth is off", retriesFailedStart = true)
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(
                ble,
                FakeTransport("wifi-direct", 1_000_000, medium, "alice"),
            ),
        )
        assertEquals(listOf("ble: Bluetooth is off"), alice.transportStartFailures)
        assertEquals(false, ble.stopped)
        // Stopping the node still stops it for good.
        alice.stop()
        assertTrue(ble.stopped)
    }

    @Test
    fun `construction throws when every transport fails to start`() {
        val ble = FailingTransport("ble", "Bluetooth is off")
        val wifi = FailingTransport("wifi-direct", "Wi-Fi Direct unavailable")
        val error = assertThrows<IllegalStateException> {
            MeshNode(
                identity = Identity.generate("alice"),
                transports = listOf(ble, wifi),
            )
        }
        assertTrue(error.message!!.contains("ble: Bluetooth is off"))
        assertTrue(error.message!!.contains("wifi-direct: Wi-Fi Direct unavailable"))
        assertTrue(ble.stopped)
        assertTrue(wifi.stopped)
    }

    @Test
    fun `text travels between two nodes`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "Hello, Bob!")
        assertEquals(1, bob.inbox.size)
        assertEquals("Hello, Bob!", bob.inbox[0].payload["text"])
        assertEquals(PacketType.TEXT, bob.inbox[0].type)
        assertEquals(0, alice.inbox.size)
        // Bob learned about Alice from her packet; Alice has not heard
        // from Bob yet, so she does not list him.
        assertTrue(alice.nodeId in bob.neighbors)
        assertFalse(bob.nodeId in alice.neighbors)
    }

    @Test
    fun `inbox is a snapshot a later delivery cannot modify`() {
        // Deliveries land on radio threads while the field-test UI
        // polls and iterates the inbox on the main thread: exposing
        // the live mutable list let a message arriving mid-refresh
        // throw ConcurrentModificationException and crash the app
        // at the moment the test was succeeding.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "first")
        val snapshot = bob.inbox
        alice.sendText(bob.nodeId, "second")
        // The snapshot still holds only the first message, and
        // iterating it after the second delivery cannot fail.
        assertEquals(1, snapshot.size)
        assertEquals(listOf("first"), snapshot.map { it.payload["text"] })
        assertEquals(2, bob.inbox.size)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `location travels`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendLocation(bob.nodeId, -15.7801, -47.9292, "Goiânia")
        assertEquals(1, bob.inbox.size)
        assertEquals(-15.7801, bob.inbox[0].payload["latitude"])
        assertEquals(-47.9292, bob.inbox[0].payload["longitude"])
        assertEquals("Goiânia", bob.inbox[0].payload["note"])
    }

    @Test
    fun `sendLocation refuses out-of-range coordinates before minting`() {
        // Mirrors the Python reference (tests/test_cli.py): a
        // solo node's pending queue is the witness — a refused
        // coordinate must not mint a packet every receiver would
        // drop and queue it store-and-forward.
        val alice = MeshNode(identity = Identity.generate("alice"))
        val bobId = Identity.generate("bob").nodeId
        for (bad in listOf(999.0, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, -91.0)) {
            val error = assertThrows<IllegalArgumentException> {
                alice.sendLocation(bobId, bad, 0.0)
            }
            assertTrue(error.message!!.startsWith("latitude out of range: "))
        }
        for (bad in listOf(181.0, -181.0, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY)) {
            val error = assertThrows<IllegalArgumentException> {
                alice.sendLocation(bobId, 0.0, bad)
            }
            assertTrue(error.message!!.startsWith("longitude out of range: "))
        }
        val error = assertThrows<IllegalArgumentException> {
            alice.sendLocation(bobId, 999.0, 0.0)
        }
        assertEquals("latitude out of range: 999.0", error.message)
        assertEquals(0, alice.pending.size) // nothing undeliverable queued
        // The WGS84 boundaries themselves are accepted (and,
        // alone, queue like any valid send).
        alice.sendLocation(bobId, 90.0, 180.0)
        alice.sendLocation(bobId, -90.0, -180.0)
        assertEquals(2, alice.pending.size)
    }

    @Test
    fun `sos broadcast reaches every node`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob", "carol")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "alice", "bob")
        alice.sendSos("Help! Flood at the bridge.", -15.7801, -47.9292)
        assertEquals(1, bob.inbox.size)
        assertEquals(1, carol.inbox.size)
        assertEquals(PacketType.SOS, bob.inbox[0].type)
        assertEquals(-15.7801, carol.inbox[0].payload["latitude"])
        // The sender does not deliver its own broadcast to itself.
        assertEquals(0, alice.inbox.size)
    }

    @Test
    fun `multi-hop delivery through a relay`() {
        val medium = FakeMedium()
        // Chain: alice <-> bob <-> carol (alice cannot reach carol directly).
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob")
        // Beacons first, so bob knows both neighbors are in range.
        alice.sendBeacon()
        bob.sendBeacon()
        carol.sendBeacon()
        assertEquals(setOf(bob.nodeId), alice.neighbors)
        assertEquals(setOf(alice.nodeId, carol.nodeId), bob.neighbors)
        alice.sendText(carol.nodeId, "Hello via relay!")
        assertEquals(1, carol.inbox.size)
        assertEquals("Hello via relay!", carol.inbox[0].payload["text"])
        assertEquals(0, alice.inbox.size)
        assertEquals(0, bob.inbox.size) // bob relayed, did not deliver
        // The relay decreased the TTL by one hop.
        assertEquals(4, carol.inbox[0].ttl)
    }

    @Test
    fun `relayed or forged origin does not become a neighbor`() {
        // A neighbor is a node in direct radio range. The origin of
        // a relayed packet may be several hops away, and the origin
        // of an unverified packet may be forged outright — yet both
        // used to be recorded as neighbors (permanently: they are
        // not in the presence table, so expiry never removed them),
        // which also made a queued packet for that origin count as
        // delivered the moment any broadcast was accepted, and let
        // a forged packet trigger store-and-forward retries. The
        // relayed copy coming back even recorded this node as its
        // own neighbor.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob")
        alice.sendText(carol.nodeId, "Hello via relay!")
        assertEquals(1, carol.inbox.size)
        assertFalse(alice.nodeId in carol.neighbors)
        assertFalse(alice.nodeId in alice.neighbors)
        // A direct, genuine packet still teaches the neighbor.
        assertTrue(alice.nodeId in bob.neighbors)
        // A forged packet naming Alice as origin (signed by someone
        // else) teaches Carol nothing and is dropped as invalid.
        val mallory = Identity.generate("mallory")
        val forged = RmpPacket(
            type = PacketType.TEXT,
            origin = alice.nodeId,
            originPubkey = alice.identity.publicKeyBytes,
            destination = carol.nodeId,
            payload = linkedMapOf<String, JsonValue>(
                "encrypted" to false,
                "text" to "forged",
            ),
        ).sign { mallory.sign(it) }
        assertEquals("invalid", carol.receive(forged.toJsonBytes()))
        assertFalse(alice.nodeId in carol.neighbors)
        assertEquals(1, carol.inbox.size)
        alice.stop()
        bob.stop()
        carol.stop()
    }

    @Test
    fun `duplicate packets are delivered once`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val packet = alice.sendText(bob.nodeId, "Hello!")
        // Deliver the same bytes again: duplicate, ignored.
        assertEquals("duplicate", bob.receive(packet.toJsonBytes()))
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `old unrelayed packet delivers but does not teach a neighbor`() {
        // Direct-sender learning needs a fresh timestamp: a replayed
        // hour-old packet at full TTL proves its origin sent it
        // once, not that the origin is in range now. Delivery has
        // no age bound (store-and-forward); neighbor learning does.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val old = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes,
            bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "from an hour ago"),
            timestamp = microsToTimestamp(
                System.currentTimeMillis() * 1000L - 3600L * 1_000_000L,
            ),
        ).sign { alice.identity.sign(it) }
        assertEquals(DEFAULT_TTL, old.ttl)
        assertEquals("delivered", bob.receive(old.toJsonBytes()))
        assertEquals(1, bob.inbox.size)
        assertFalse(alice.nodeId in bob.neighbors)
        // A fresh unrelayed packet from the same origin does teach it.
        val fresh = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes,
            bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "from now"),
        ).sign { alice.identity.sign(it) }
        assertEquals("delivered", bob.receive(fresh.toJsonBytes()))
        assertTrue(alice.nodeId in bob.neighbors)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `packet id reused by another origin is not a duplicate`() {
        // A packet_id is only unique per origin: deduplication keyed
        // on the id alone let any node that learned a packet's id
        // (it travels in cleartext) race a validly signed packet of
        // its own reusing that id ahead of the genuine one — the
        // genuine packet then read as a duplicate and was neither
        // delivered nor relayed. The key is (packet_id, origin), so
        // both packets are processed, while a true copy of either
        // still deduplicates. The store keys the same way, so the
        // reused id cannot replace or block the genuine packet
        // there either.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val mallory = Identity.generate("mallory")
        val genuine = RmpPacket(
            PacketType.SOS, alice.identity.nodeId, alice.identity.publicKeyBytes,
            BROADCAST_DESTINATION, linkedMapOf("text" to "real SOS"),
        ).sign { alice.identity.sign(it) }
        // Reusing the id means copying its ttl_proof too: the
        // packet_id is the hash-chain commitment, so the proof that
        // validates genuine's id validates the reuse as well.
        val reused = RmpPacket(
            PacketType.SOS, mallory.nodeId, mallory.publicKeyBytes,
            BROADCAST_DESTINATION, linkedMapOf("text" to "fake"),
            packetId = genuine.packetId,
            ttlProof = genuine.ttlProof,
        ).sign { mallory.sign(it) }
        assertEquals("relayed", bob.receive(reused.toJsonBytes()))
        assertEquals("relayed", bob.receive(genuine.toJsonBytes()))
        assertEquals(listOf("fake", "real SOS"), bob.inbox.map { it.payload["text"] })
        assertEquals(2, bob.router.seenCount())
        assertEquals("duplicate", bob.receive(genuine.toJsonBytes()))
        assertEquals(2, bob.inbox.size)
        // Store: both origins' packets coexist under the reused id.
        val store = PacketStore()
        assertTrue(store.add(reused))
        assertTrue(store.add(genuine))
        assertEquals(2, store.size())
        assertTrue(store.contains(genuine.packetId, alice.identity.nodeId))
        assertTrue(store.remove(genuine.packetId, alice.identity.nodeId))
        assertFalse(store.contains(genuine.packetId, alice.identity.nodeId))
        assertTrue(store.contains(genuine.packetId, mallory.nodeId))
        alice.stop()
        bob.stop()
    }

    @Test
    fun `ttl-zero copy does not poison a later live copy`() {
        // A node can hear a packet first via a long detour (TTL already
        // spent) and only later via the short path. The dead copy is
        // dropped without being remembered, so the live copy is still
        // processed (found by the scale simulation).
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hello!"),
        ).sign { alice.identity.sign(it) }
        assertEquals("dropped", bob.receive(packet.forwarded().forwarded().forwarded().forwarded().forwarded().toJsonBytes()))
        assertEquals(0, bob.router.seenCount())
        assertEquals("delivered", bob.receive(packet.toJsonBytes()))
        assertEquals(1, bob.inbox.size)
        assertEquals(1, bob.router.seenCount())
    }

    @Test
    fun `inflated ttl copy is invalid and genuine copy relays`() {
        // The TTL is authenticated by the hash chain: a copy that
        // spent three hops (TTL 2, proof advanced three steps)
        // cannot be inflated back to TTL 5, because that needs the
        // chain preimage. The inflated copy is invalid before
        // dedup — not remembered, not delivered, not stored — and
        // the genuine TTL-2 copy still relays onward at TTL 1 with
        // the proof advanced one more step.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob")
        // Bob knows Carol is in range, so a relay that reaches her
        // reports "relayed", not "stored".
        carol.sendBeacon()
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes,
            carol.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hello!"),
        ).sign { alice.identity.sign(it) }
        val genuine = packet.forwarded().forwarded().forwarded()
        assertEquals(2, genuine.ttl)
        assertTrue(genuine.verify())
        val inflated = genuine.copy(ttl = DEFAULT_TTL)
        assertFalse(inflated.verify())
        assertEquals("invalid", bob.receive(inflated.toJsonBytes()))
        assertEquals(0, bob.router.seenCount())
        assertTrue(bob.inbox.isEmpty())
        assertEquals(0, bob.store.size())
        assertTrue(carol.inbox.isEmpty())
        // The genuine copy relays: Carol receives it at TTL 1, its
        // proof exactly one chain step past the genuine copy's.
        assertEquals("relayed", bob.receive(genuine.toJsonBytes()))
        assertEquals(1, bob.router.seenCount())
        val received = carol.inbox.single()
        assertEquals(packet.packetId, received.packetId)
        assertEquals(1, received.ttl)
        assertArrayEquals(ttlChainStep(genuine.ttlProof), received.ttlProof)
        assertTrue(received.verify())
    }

    @Test
    fun `dead fragment version does not poison a live version`() {
        // With fragment versioning (v0.8) the lowest version usually
        // completes first (it has the most copies in flight), so the
        // destination often reassembles the dead TTL-0 copy before
        // any live one. The dead completion must not be remembered
        // as "already have it", or every fragment of every live
        // version would be answered with a full ACK instead of
        // reassembled — and the message never delivered.
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val text = "x".repeat(500)
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to text),
        ).sign { alice.identity.sign(it) }
        // The same packet as a dead TTL-0 version and as a live
        // TTL-4 version (what a relay one hop out would forward).
        val deadPacket = packet.forwarded().forwarded().forwarded().forwarded().forwarded()
        val dead = fragmentBytes(deadPacket.toCbor(), packet.packetId, ttl = 0)
        val live = fragmentBytes(packet.forwarded().toCbor(), packet.packetId, ttl = 4)
        assertEquals(6, dead.size)
        assertEquals(6, live.size)
        // The dead version arrives first, complete: nothing is delivered.
        for (frag in dead) bob.receive(frag, fromNode = alice.nodeId)
        assertEquals(0, bob.inbox.size)
        // The live version still delivers, exactly once.
        for (frag in live.dropLast(1)) {
            assertEquals("fragment", bob.receive(frag, fromNode = alice.nodeId))
        }
        assertEquals("delivered", bob.receive(live.last(), fromNode = alice.nodeId))
        assertEquals(1, bob.inbox.size)
        assertEquals(text, bob.inbox[0].payload["text"])
    }

    @Test
    fun `fragment header ttl mismatch is invalid and genuine version delivers`() {
        // The fragment header TTL is never rewritten in transit, so
        // fragments claiming TTL 5 around a packet that honestly
        // spent a hop (TTL 4 inside) reassemble to an invalid
        // packet: no delivery, no dedup memory, no store. The
        // genuine TTL-4 version still delivers afterwards.
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val text = "x".repeat(500)
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to text),
        ).sign { alice.identity.sign(it) }
        val forwarded = packet.forwarded()
        val mismatched = fragmentBytes(
            forwarded.toCbor(), packet.packetId,
            destination = bob.nodeId, ttl = DEFAULT_TTL,
        )
        for (frag in mismatched.dropLast(1)) {
            assertEquals("fragment", bob.receive(frag, fromNode = alice.nodeId))
        }
        assertEquals("invalid", bob.receive(mismatched.last(), fromNode = alice.nodeId))
        assertEquals(0, bob.inbox.size)
        assertEquals(0, bob.router.seenCount())
        assertEquals(0, bob.store.size())
        val genuine = fragmentBytes(
            forwarded.toCbor(), packet.packetId,
            destination = bob.nodeId, ttl = forwarded.ttl,
        )
        for (frag in genuine.dropLast(1)) {
            assertEquals("fragment", bob.receive(frag, fromNode = alice.nodeId))
        }
        assertEquals("delivered", bob.receive(genuine.last(), fromNode = alice.nodeId))
        assertEquals(1, bob.inbox.size)
        assertEquals(text, bob.inbox[0].payload["text"])
    }

    @Test
    fun `better ttl copy is relayed again`() {
        // Bob first hears a packet with TTL 1 left — no transmission
        // left to relay it with, so it is dropped unstored; when the
        // same packet arrives with TTL 5 left, the remembered best TTL
        // lets Bob process and relay it, and Dave receives it — once.
        val medium = FakeMedium()
        // Chain: alice <-> bob <-> carol <-> dave.
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob", "dave")
        val dave = wifiNode("dave", medium, "carol")
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, dave.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hello!"),
        ).sign { alice.identity.sign(it) }
        // The TTL-1 copy is dropped, neither relayed nor stored:
        // Dave was not reached by anyone.
        assertEquals("dropped", bob.receive(packet.forwarded().forwarded().forwarded().forwarded().toJsonBytes()))
        assertEquals(0, bob.store.size())
        assertEquals(0, dave.inbox.size)
        // Bob relays the live copy (TTL 4); Carol relays onward and
        // Dave receives it — once.
        assertEquals("stored", bob.receive(packet.toJsonBytes()))
        assertEquals(1, dave.inbox.size)
        assertEquals(1, bob.router.seenCount())
    }

    @Test
    fun `store keeps the best ttl copy`() {
        // A relay that first stores a stale copy ends up storing the
        // live one, so the retry sends a packet with every hop it
        // still has instead of the detour copy's remainder. (The
        // stale copy is TTL 2: a TTL-1 relay copy is dropped unstored
        // — see the ttl-one test below.)
        val medium = FakeMedium()
        // Chain: alice <-> bob <-> carol <-> dave.
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob", "dave")
        val dave = wifiNode("dave", medium, "carol")
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, dave.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hello!"),
        ).sign { alice.identity.sign(it) }
        // Bob stores the stale copy (TTL 2 left; Carol hears it at
        // TTL 1 and cannot relay it on to Dave).
        assertEquals("stored", bob.receive(packet.forwarded().forwarded().forwarded().toJsonBytes()))
        assertEquals(2, bob.store.pendingFor(dave.nodeId).single().ttl)
        assertEquals(0, dave.inbox.size)
        // Bob stores the live copy (TTL 5 left): the stored copy is
        // replaced, not duplicated, and Dave receives the packet once.
        assertEquals("stored", bob.receive(packet.toJsonBytes()))
        assertEquals(1, bob.store.pendingFor(dave.nodeId).size)
        assertEquals(5, bob.store.pendingFor(dave.nodeId).single().ttl)
        assertEquals(1, dave.inbox.size)
        // A worse copy afterwards is a duplicate and changes nothing.
        assertEquals("duplicate", bob.receive(packet.forwarded().forwarded().forwarded().toJsonBytes()))
        assertEquals(5, bob.store.pendingFor(dave.nodeId).single().ttl)
    }

    @Test
    fun `ttl-one relay is dropped, never stored or reported delivered`() {
        // TTL is the maximum number of transmissions and a TTL-0 copy
        // is dropped without delivery, so a relay holding a TTL-1
        // copy has no transmission left: forwarding it emitted dead
        // TTL-0 traffic, reported "relayed" when the destination was
        // in range (which dropped it), and a stored copy's retry even
        // reported it delivered. Observable evidence throughout: the
        // relay transport's transmission counters, the inboxes, the
        // store and the retry's delivered list.
        val medium = FakeMedium()
        // Chain: alice <-> bob <-> carol. Carol beacons, so Bob knows
        // the destination is in range — exactly the case that used to
        // read as a false "relayed"/"delivered".
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob")
        carol.sendBeacon()
        val bobTransport = bob.transports[0] as FakeTransport
        fun bobTransmissions() = bobTransport.broadcastCalls + bobTransport.unicastCalls
        fun packetFrom(
            origin: MeshNode, destination: String, text: String,
            type: PacketType = PacketType.TEXT,
        ) = RmpPacket(
            type, origin.identity.nodeId, origin.identity.publicKeyBytes, destination,
            if (type == PacketType.SOS) linkedMapOf("text" to text)
            else linkedMapOf("encrypted" to false, "text" to text),
        ).sign { origin.identity.sign(it) }
        fun atTtl(packet: RmpPacket, ttl: Int): RmpPacket {
            var copy = packet
            while (copy.ttl > ttl) copy = copy.forwarded()
            assertEquals(ttl, copy.ttl)
            return copy
        }
        fun inboxCopies(node: MeshNode, packetId: String) =
            node.inbox.filter { it.packetId == packetId }

        // (a) TTL-1 unicast relay, destination in range: dropped, not
        // transmitted, not stored, and Carol gets nothing.
        val relayed = packetFrom(alice, carol.nodeId, "one hop too far")
        bobTransport.resetCounters()
        assertEquals("dropped", bob.receive(atTtl(relayed, 1).toJsonBytes()))
        assertEquals(0, bobTransmissions())
        assertEquals(0, bob.store.size())
        assertTrue(inboxCopies(carol, relayed.packetId).isEmpty())
        // Control: the same packet at TTL 2 — one transmission more,
        // and a better copy than the remembered TTL-1 one — relays
        // for real and Carol receives it at TTL 1.
        assertEquals("relayed", bob.receive(atTtl(relayed, 2).toJsonBytes()))
        assertEquals(1, bobTransmissions())
        assertEquals(1, inboxCopies(carol, relayed.packetId).single().ttl)
        assertEquals(0, bob.store.size())

        // (b) TTL-1 broadcast: delivered locally once, nothing sent
        // onward to either neighbor, nothing stored.
        val sos = packetFrom(alice, BROADCAST_DESTINATION, "last hop SOS", PacketType.SOS)
        bobTransport.resetCounters()
        assertEquals("delivered", bob.receive(atTtl(sos, 1).toJsonBytes()))
        assertEquals("duplicate", bob.receive(atTtl(sos, 1).toJsonBytes()))
        assertEquals(1, inboxCopies(bob, sos.packetId).size)
        assertEquals(0, bobTransmissions())
        assertTrue(inboxCopies(carol, sos.packetId).isEmpty())
        assertTrue(inboxCopies(alice, sos.packetId).isEmpty())
        assertEquals(0, bob.store.size())

        // (c) TTL-1 addressed to this node still delivers: the last
        // transmission was spent bringing it here.
        val mine = packetFrom(alice, bob.nodeId, "just made it")
        assertEquals("delivered", bob.receive(atTtl(mine, 1).toJsonBytes()))
        assertEquals(1, inboxCopies(bob, mine.packetId).single().ttl)

        // (d) A legacy TTL-1 relay copy already in the store (an older
        // version's store file, put here directly), destination
        // reachable: the retry removes it without transmitting and
        // never reports it delivered.
        val legacy = packetFrom(alice, carol.nodeId, "queued by an older version")
        assertTrue(bob.store.add(atTtl(legacy, 1)))
        bobTransport.resetCounters()
        val legacyDelivered = bob.router.retryPending(carol.nodeId)
        assertFalse(legacy.packetId in legacyDelivered)
        assertTrue(legacyDelivered.isEmpty())
        assertEquals(0, bobTransmissions())
        assertEquals(0, bob.store.size())
        assertTrue(inboxCopies(carol, legacy.packetId).isEmpty())

        // Own queued TTL-1 copy is unchanged: it was never transmitted,
        // so it still goes out at TTL 1 and Carol receives it.
        val own = packetFrom(bob, carol.nodeId, "my own last hop")
        assertTrue(bob.store.add(atTtl(own, 1)))
        bobTransport.resetCounters()
        assertEquals(listOf(own.packetId), bob.router.retryPending(carol.nodeId))
        assertEquals(1, bobTransmissions())
        assertEquals(1, inboxCopies(carol, own.packetId).single().ttl)
        assertEquals(0, bob.store.size())
        alice.stop()
        bob.stop()
        carol.stop()
    }

    @Test
    fun `tampered packet is rejected`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "Hello!")
        assertEquals(1, bob.inbox.size)
        // A fresh packet Bob has never seen, with a flipped signature byte.
        val fresh = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Second!"),
        ).sign { alice.identity.sign(it) }
        val raw = fresh.toCbor().copyOf()
        // Flip a signature byte (the ttl_proof entry follows it).
        raw[raw.size - 20] = (raw[raw.size - 20].toInt() xor 1).toByte()
        assertEquals("invalid", bob.receive(raw))
        assertEquals(1, bob.inbox.size)
        assertEquals("invalid", bob.receive("garbage".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `deeply nested frames are invalid instead of overflowing the stack`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        // CBOR: 10,000 one-element arrays nested inside each other.
        val nestedCbor = ByteArray(10_001) { if (it < 10_000) 0x81.toByte() else 0 }
        assertEquals("invalid", bob.receive(nestedCbor))
        // JSON: the same nesting inside an object value.
        val nestedJson = "{\"x\":" + "[".repeat(10_000) +
            "]".repeat(10_000) + "}"
        assertEquals("invalid", bob.receive(nestedJson.toByteArray(Charsets.UTF_8)))
        // CBOR: a 5-byte header declaring a two-billion-element
        // array. Trusting the declared length pre-allocated the
        // list (OutOfMemoryError) instead of dropping the frame.
        assertEquals("invalid", bob.receive("9a7fffffff".hexToBytes()))
        // The node is unharmed: the next genuine message still arrives.
        alice.sendText(bob.nodeId, "Still here!")
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `oversized packet frame rejected at receiver cap`() {
        // Receiver packet-size cap (SPEC 2.2): the cap value itself
        // is part of the contract shared by all four
        // implementations, so it is asserted against the literal,
        // not against another constant in this codebase.
        assertEquals(1_000_000, MAX_PACKET_BYTES)
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        // A genuinely valid signed packet — signature verifies —
        // whose encoded frame is over the cap: size alone must
        // reject it, with the malformed-frame verdict, and
        // nothing is delivered.
        val oversized = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(1_100_000)),
        ).sign { alice.identity.sign(it) }
        assertTrue(oversized.verify())
        val oversizedFrame = oversized.toJsonBytes()
        assertTrue(oversizedFrame.size > 1_000_000)
        assertEquals("invalid", bob.receive(oversizedFrame))
        assertTrue(bob.inbox.isEmpty())
        // A large packet still under the cap behaves exactly as
        // before the cap existed: delivered, text intact.
        val largeText = "y".repeat(900_000)
        val large = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to largeText),
        ).sign { alice.identity.sign(it) }
        assertTrue(large.verify())
        val largeFrame = large.toJsonBytes()
        assertTrue(largeFrame.size <= 1_000_000)
        assertEquals("delivered", bob.receive(largeFrame))
        assertEquals(1, bob.inbox.size)
        assertEquals(largeText, bob.inbox[0].payload["text"])
    }

    @Test
    fun `beacon discovery enables automatic e2ee`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        // Alice announces herself; Bob learns her X25519 key.
        alice.sendBeacon()
        assertEquals(alice.nodeId, bob.neighbors.first())
        assertNotNull(bob.knownEncryptionKey(alice.nodeId))
        // Bob's first message to Alice is already encrypted, with no manual step.
        val packet = bob.sendText(alice.nodeId, "Secret for Alice.")
        assertEquals(true, packet.payload["encrypted"])
        assertEquals(1, alice.inbox.size)
        assertEquals("Secret for Alice.", alice.decryptText(alice.inbox[0]))
        // A message to a node whose key was never learned travels
        // readable (signed, but not confidential).
        val carol = wifiNode("carol", medium, "bob")
        val plain = bob.sendText(carol.nodeId, "Plain hello.")
        assertEquals(false, plain.payload["encrypted"])
        assertEquals(1, carol.inbox.size)
        assertEquals("Plain hello.", carol.decryptText(carol.inbox[0]))
    }

    @Test
    fun `future beacon sets clock warning until accepted`() {
        // A phone whose clock is an hour ahead never appears as a
        // neighbor here, while this phone appears normally on it:
        // discovery looks one-way with no radio cause. The rejection
        // must name the clock skew (lastBeaconWarning) instead of
        // staying silent, and clear once that neighbor's beacon is
        // accepted again (the clock was fixed).
        val node = MeshNode(
            Identity.generate("here"),
            transports = emptyList(),
            presence = NeighborTable(minBeaconGapS = 0.0),
        )
        val ahead = Identity.generate("ahead")
        val future = Beacon.create(
            ahead, counter = 1,
            timestampUs = (System.currentTimeMillis() + 3_600_000L) * 1000L,
        )
        assertEquals("beacon", node.receive(future.toBytes()))
        assertTrue(ahead.nodeId !in node.presence)
        assertTrue("60 minutes ahead" in node.lastBeaconWarning)
        assertTrue("automatic date and time" in node.lastBeaconWarning)
        // Clock fixed: the next beacon is accepted and clears it.
        val fixed = Beacon.create(ahead, counter = 2)
        assertEquals("beacon", node.receive(fixed.toBytes()))
        assertTrue(ahead.nodeId in node.presence)
        assertEquals("", node.lastBeaconWarning)
    }

    @Test
    fun `manual out-of-band key still works`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val packet = bob.sendText(alice.nodeId, "Secret.", encryptTo = alice.identity.encryptionPublicKeyBytes)
        assertEquals(true, packet.payload["encrypted"])
        assertEquals("Secret.", alice.decryptText(alice.inbox[0]))
    }

    @Test
    fun `decryptText returns plain text unchanged`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendText(bob.nodeId, "Readable.")
        assertEquals("Readable.", bob.decryptText(bob.inbox[0]))
    }

    @Test
    fun `reliable long text over lora delivers in one attempt`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val text = "abcdefghij".repeat(50) // 500 chars
        val (packet, result) = alice.sendTextReliable(bob.nodeId, text)
        assertTrue(result.delivered)
        assertEquals(1, result.attempts)
        assertEquals(6, result.fragmentsSent) // 694 bytes as CBOR / 118 per fragment
        assertEquals(emptyList<Int>(), result.missing)
        assertEquals(1, bob.inbox.size)
        assertEquals(text, bob.inbox[0].payload["text"])
        assertEquals(packet.packetId, bob.inbox[0].packetId)
    }

    @Test
    fun `rate limited completion is not acked as delivered`() {
        // The destination reassembled and verified the packet, then
        // the per-origin rate limiter (SPEC 4.5) dropped it — but the
        // complete ACK was sent before routing, so the sender
        // reported delivery for a message that never reached the
        // inbox, and the remembered completion answered every
        // retransmission the same way. Now the packet is routed
        // first: only a delivered (or duplicate) packet is
        // confirmed; a dropped one draws the empty-bitmap reset, so
        // the sender retransmits, gives up honestly, and stores it.
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("lora", 200, medium, "bob")),
            rateLimiter = RateLimiter(maxPackets = 1, windowMs = 60_000, blockMs = 60_000),
        )
        medium.link("alice", "bob")
        val text = "abcdefghij".repeat(50)
        val (_, first) = alice.sendTextReliable(bob.nodeId, text)
        assertTrue(first.delivered)
        assertEquals(1, bob.inbox.size)
        val (packet2, second) = alice.sendTextReliable(bob.nodeId, text + " again")
        assertFalse(second.delivered)
        assertEquals(3, second.attempts)
        assertTrue(second.stored)
        assertTrue(alice.store.pendingFor(bob.nodeId).any { it.packetId == packet2.packetId })
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `lost reset ack union of partials retransmits all`() {
        // A forged fragment 0 (fragments carry a CRC only) races
        // the genuine one to the destination, which partial-ACKs
        // what it holds, fails verification on the poisoned
        // reassembly, discards it and answers with the
        // empty-bitmap reset -- and that one reset ACK is lost on
        // the air (SPEC section 6.6: "a lost ACK is harmless").
        // The sender resends only fragment 5, the one index no
        // partial ever confirmed; the destination now holds just
        // it and partial-ACKs just it, so the union of partials
        // covers every index while no complete ACK ever arrived.
        // The sender used to stop there, budget unused, with a
        // note falsely claiming the maximum attempts and 0
        // fragments unconfirmed. The confirmations are stale: a
        // round that starts with nothing missing and no complete
        // ACK clears them locally, as the lost reset would have,
        // and retransmits every fragment within the same budget.
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        data class Outcome(
            val result: DeliveryResult,
            val transmitted: List<Int>,
            val resetsDropped: Int,
            val inboxTexts: List<JsonValue>,
        )
        fun run(maxAttempts: Int): Outcome {
            val medium = FakeMedium()
            var resetsDropped = 0
            val bob = MeshNode(
                identity = Identity.generate("bob"),
                transports = listOf(
                    InterceptingTransport(FakeTransport("lora", 200, medium, "bob")) { data ->
                        val reset = isAck(data) && decodeAck(data).received.isEmpty()
                        if (reset) resetsDropped += 1
                        reset // the reset ACK is lost on the air
                    },
                ),
            )
            val transmitted = ArrayList<Int>()
            var injected = false
            val alice = MeshNode(
                identity = Identity.generate("alice"),
                transports = listOf(
                    InterceptingTransport(FakeTransport("lora", 200, medium, "alice")) { data ->
                        if (isFragment(data)) {
                            val fragment = decodeFragment(data)
                            transmitted.add(fragment.index)
                            if (!injected && fragment.index == 0) {
                                injected = true
                                // The attacker plants its fragment 0
                                // just before the genuine one arrives.
                                bob.receive(
                                    encodeFragment(
                                        fragment.copy(
                                            data = ByteArray(fragment.data.size) { 'X'.code.toByte() },
                                        ),
                                    ),
                                )
                            }
                        }
                        false
                    },
                ),
            )
            medium.link("alice", "bob")
            val (_, result) = alice.sendTextReliable(
                bob.nodeId, text, maxAttempts = maxAttempts, ackWaitS = 0.0,
            )
            return Outcome(result, transmitted.toList(), resetsDropped, bob.inbox.map { it.payload["text"] })
        }
        // Budget left: the third round retransmits every fragment
        // and the destination, holding only fragment 5, completes
        // the genuine packet and answers with the complete ACK.
        val delivered = run(maxAttempts = 3)
        assertEquals(1, delivered.resetsDropped)
        assertEquals((0..5).toList() + 5 + (0..5).toList(), delivered.transmitted)
        assertTrue(delivered.result.delivered)
        assertEquals(3, delivered.result.attempts)
        assertEquals(listOf(text), delivered.inboxTexts)
        // Budget spent exactly when the union fills: an honest
        // give-up naming the attempts actually used, never
        // "0 of 6 fragments unconfirmed".
        val spent = run(maxAttempts = 2)
        assertEquals(1, spent.resetsDropped)
        assertEquals((0..5).toList() + 5, spent.transmitted)
        assertFalse(spent.result.delivered)
        assertEquals(2, spent.result.attempts)
        assertEquals(emptyList<Int>(), spent.result.missing)
        assertTrue(spent.result.stored)
        assertEquals(
            "gave up after 2 attempts; every fragment was confirmed held but no complete ACK arrived",
            spent.result.note,
        )
        assertEquals(emptyList<JsonValue>(), spent.inboxTexts)
    }

    @Test
    fun `reliable short text falls back to best effort`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val (_, result) = alice.sendTextReliable(bob.nodeId, "Hi")
        assertFalse(result.delivered)
        assertEquals(0, result.attempts)
        assertTrue(result.note.contains("fits one LoRa frame"))
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `reliable send without lora falls back to best effort`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val (_, result) = alice.sendTextReliable(bob.nodeId, "abcdefghij".repeat(50))
        assertFalse(result.delivered)
        assertTrue(result.note.contains("no LoRa transport"))
        assertEquals(1, bob.inbox.size)
    }

    @Test
    fun `long text travels multi-hop over lora fragmented`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice", "carol")
        val carol = loraNode("carol", medium, "bob")
        alice.sendBeacon()
        bob.sendBeacon()
        carol.sendBeacon()
        val text = "abcdefghij".repeat(50)
        alice.sendText(carol.nodeId, text)
        assertEquals(1, carol.inbox.size)
        assertEquals(text, carol.inbox[0].payload["text"])
        assertEquals(0, bob.inbox.size)
    }

    @Test
    fun `long text over lora is fragmented by the sender`() {
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        // The reassembler on Bob's side is fed through receive(); the
        // packet arrives whole in the inbox despite the fragmentation.
        alice.sendText(bob.nodeId, "abcdefghij".repeat(50))
        assertEquals(1, bob.inbox.size)
        assertEquals(500, (bob.inbox[0].payload["text"] as String).length)
    }

    @Test
    fun `beaconing in the background discovers neighbors`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        try {
            alice.startBeaconing(intervalS = 0.05)
            bob.startBeaconing(intervalS = 0.05)
            Thread.sleep(300)
            assertTrue(alice.nodeId in bob.neighbors)
            assertTrue(bob.nodeId in alice.neighbors)
            assertNotNull(alice.knownEncryptionKey(bob.nodeId))
        } finally {
            alice.stopBeaconing()
            bob.stopBeaconing()
        }
    }

    @Test
    fun `beaconing announces immediately, not after one interval`() {
        // The first beacon must go out at start: with the default
        // 30 s interval a freshly started phone used to be
        // undiscoverable for the first 30 s, and a BLE link that
        // formed just after a scheduled beacon waited another whole
        // interval for the next one.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        try {
            alice.startBeaconing(intervalS = 60.0)
            val deadline = System.currentTimeMillis() + 2000
            while (alice.nodeId !in bob.neighbors &&
                System.currentTimeMillis() < deadline
            ) {
                Thread.sleep(20)
            }
            assertTrue(alice.nodeId in bob.neighbors)
        } finally {
            alice.stopBeaconing()
        }
    }

    @Test
    fun `restarting beaconing does not revive a thread stuck in a radio call`() {
        // stopBeaconing() joins for only 2 s. A beacon thread stuck
        // longer than that inside a radio call that ignores the
        // interrupt (a binder call into a wedged Bluetooth stack)
        // outlives the stop; with one shared stop boolean the next
        // startBeaconing() reset it and revived the old thread
        // beside the new one -- two beacon streams for the rest of
        // the test. The stop flag is per generation now, so the old
        // thread exits after its current round.
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val broadcasts = java.util.concurrent.atomic.AtomicInteger(0)
        val beacons = java.util.concurrent.atomic.AtomicInteger(0)
        val blocking = object : RmpTransport {
            override val name = "blocking"
            override val maxPayloadBytes = 1_000_000
            override fun start(onReceive: (ByteArray) -> Unit) {}
            override fun stop() {}
            override fun broadcast(data: ByteArray): Boolean {
                if (isBeacon(data)) beacons.incrementAndGet()
                if (broadcasts.incrementAndGet() == 1) {
                    entered.countDown()
                    // Ignore interrupts until released, like a
                    // binder call that never checks them.
                    while (release.count > 0L) {
                        try {
                            release.await()
                        } catch (e: InterruptedException) {
                            // keep waiting
                        }
                    }
                }
                return true
            }
        }
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(blocking),
        )
        try {
            alice.startBeaconing(intervalS = 0.02)
            assertTrue(entered.await(2, java.util.concurrent.TimeUnit.SECONDS))
            // The join inside times out (2 s): the old thread is
            // still stuck in the first broadcast.
            alice.stopBeaconing()
            // The new generation beacons once, then sleeps a minute:
            // any beacon after the old thread is released can only
            // come from the old thread looping again.
            alice.startBeaconing(intervalS = 60.0)
            // Wait for the new generation's immediate beacon (the
            // second beacon overall) so it cannot land in the
            // measurement window below.
            val deadline = System.currentTimeMillis() + 2000
            while (beacons.get() < 2 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20)
            }
            assertEquals(2, beacons.get())
            release.countDown()
            Thread.sleep(200) // let the old thread finish its round
            val before = beacons.get()
            Thread.sleep(500)
            assertEquals(
                before, beacons.get(),
                "the stopped generation kept beaconing after restart",
            )
        } finally {
            release.countDown()
            alice.stopBeaconing()
        }
    }

    @Test
    fun `node without transports does not break`() {
        val node = MeshNode(identity = Identity.generate("Solo"))
        node.sendText("bb".repeat(32), "Hello?")
        assertEquals(0, node.inbox.size)
        // A packet from elsewhere, addressed to this node, is delivered.
        val alice = Identity.generate("Alice")
        val incoming = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, node.nodeId,
            linkedMapOf("encrypted" to false, "text" to "Hi Solo"),
        ).sign { alice.sign(it) }
        assertEquals("delivered", node.receive(incoming.toJsonBytes()))
        assertEquals(1, node.inbox.size)
        node.stop()
    }

    @Test
    fun `store and forward retries when the destination reappears`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium) // no link to bob yet
        val bob = wifiNode("bob", medium)
        // Alice hears nothing from Bob, so the relayed packet is stored.
        val packet = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "For Bob, later."),
        ).sign { alice.identity.sign(it) }
        // Simulate Bob's packet arriving at Alice through a relay that
        // could not reach Bob: Alice stores it.
        assertEquals("stored", alice.receive(packet.toJsonBytes()))
        assertEquals(1, alice.store.size())
        // Bob appears (link + beacon): Alice retries the stored packet
        // for him as soon as his beacon is accepted.
        medium.link("alice", "bob")
        bob.sendBeacon()
        assertEquals(1, bob.inbox.size)
        assertEquals("For Bob, later.", bob.inbox[0].payload["text"])
        assertEquals(0, alice.store.size())
        // Nothing is left to retry.
        assertEquals(emptyMap<String, List<String>>(), alice.retryPending())
    }

    @Test
    fun `origin stores unicast and sos when nobody is in range`() {
        // A message originated with nobody in range is stored at the
        // origin (SPEC 4.3) instead of vanishing, and goes out when
        // the destination (unicast) or any neighbor (SOS) appears.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium)
        val bob = wifiNode("bob", medium)
        medium.setOnline("bob", false) // nobody in range to hear Alice
        val packet = alice.sendText(bob.nodeId, "hello Bob, later")
        val sos = alice.sendSos("help needed")
        assertEquals(2, alice.store.size())
        // The UI asks isQueued right after sending so a queued packet
        // is never reported as transmitted.
        assertTrue(alice.isQueued(packet.packetId))
        assertTrue(alice.isQueued(sos.packetId))
        assertEquals(0, bob.inbox.size)
        // Bob appears (link + beacon): Alice retries both stored
        // packets -- the unicast for Bob, the SOS for any neighbor.
        medium.setOnline("bob", true)
        medium.link("alice", "bob")
        bob.sendBeacon()
        assertTrue(bob.inbox.any { it.packetId == packet.packetId })
        assertTrue(bob.inbox.any { it.packetId == sos.packetId })
        assertEquals(0, alice.store.size())
        assertFalse(alice.isQueued(packet.packetId))
        assertFalse(alice.isQueued(sos.packetId))
    }

    @Test
    fun `queued at origin packet keeps its full ttl radius`() {
        // Simulation only (in-memory medium, no radio): six nodes in a
        // line, only adjacent nodes linked, so the last node is exactly
        // 5 hops from the first -- the SPEC section 4 limit (TTL 5
        // crosses at most 5 transmissions, delivery within TTL 5). A
        // packet stored at its origin before any successful
        // transmission must go out on retry exactly as it would have
        // live; the retry used to spend a hop unconditionally (as a
        // relay would), so the fifth hop got a TTL-0 copy and dropped
        // it, and the queued SOS copy was then deleted because a
        // neighbor had been reached. Oracle: the live control on the
        // identical chain.
        fun chain(): Pair<FakeMedium, List<MeshNode>> {
            val medium = FakeMedium()
            val nodes = (0..5).map { wifiNode("n$it", medium) }
            for (i in 0 until 5) medium.link("n$i", "n${i + 1}")
            nodes.forEach { it.sendBeacon() } // neighbors known, as on a phone
            return medium to nodes
        }
        fun inboxTtls(node: MeshNode, packetId: String) =
            node.inbox.filter { it.packetId == packetId }.map { it.ttl }

        // Live controls.
        val (_, liveNodes) = chain()
        val live = liveNodes[0].sendText(liveNodes[5].nodeId, "live unicast")
        val liveTtls = inboxTtls(liveNodes[5], live.packetId)
        assertTrue(liveTtls.isNotEmpty()) // delivers at exactly 5 hops
        val liveSos = liveNodes[0].sendSos("live SOS")
        val liveReached = (0..5).filter { inboxTtls(liveNodes[it], liveSos.packetId).isNotEmpty() }
        assertEquals(listOf(1, 2, 3, 4, 5), liveReached)
        liveNodes.forEach { it.stop() }

        // Queued unicast: the only neighbor is off the air at send time.
        val (medium, nodes) = chain()
        medium.setOnline("n1", false)
        val queued = nodes[0].sendText(nodes[5].nodeId, "queued unicast")
        assertTrue(nodes[0].isQueued(queued.packetId))
        medium.setOnline("n1", true)
        nodes[0].retryPending()
        assertEquals(liveTtls, inboxTtls(nodes[5], queued.packetId))
        nodes.forEach { it.stop() }

        // Queued SOS: must reach every node the live SOS reaches, and
        // only then leave the store.
        val (sosMedium, sosNodes) = chain()
        sosMedium.setOnline("n1", false)
        val queuedSos = sosNodes[0].sendSos("queued SOS")
        assertTrue(sosNodes[0].isQueued(queuedSos.packetId))
        sosMedium.setOnline("n1", true)
        sosNodes[0].retryPending()
        val reached = (0..5).filter { inboxTtls(sosNodes[it], queuedSos.packetId).isNotEmpty() }
        assertEquals(liveReached, reached)
        assertFalse(sosNodes[0].isQueued(queuedSos.packetId))
        sosNodes.forEach { it.stop() }
    }

    @Test
    fun `retry spends a hop only for relay copies`() {
        // The other half of the rule (SPEC section 4: each
        // retransmission decreases the TTL by 1): a relay copy still
        // goes out forwarded, a copy originated under a retired alias
        // still goes out as stored, and a relay copy with no hops left
        // -- only a hand-edited store file can hold one -- is dropped
        // instead of retried dead until expiry. Mirrors the JavaScript
        // and Rust nodes.
        val me = Identity.generate("me")
        val oldMe = Identity.generate("old me")
        val other = Identity.generate("other")
        val dest = Identity.generate("dest")
        val store = PacketStore()
        val sent = ArrayList<RmpPacket>()
        val router = Router(
            me.nodeId,
            { },
            { packet -> sent.add(packet); setOf(dest.nodeId) },
            store = store,
        )
        router.addAlias(oldMe.nodeId)
        fun packetFrom(origin: Identity) = RmpPacket(
            PacketType.TEXT, origin.nodeId, origin.publicKeyBytes, dest.nodeId,
            linkedMapOf("encrypted" to false, "text" to "stored"),
        ).sign { origin.sign(it) }
        val relay = packetFrom(other)
        val ownAlias = packetFrom(oldMe)
        var deadRelay = packetFrom(other)
        while (deadRelay.ttl > 0) deadRelay = deadRelay.forwarded()
        for (packet in listOf(relay, ownAlias, deadRelay)) {
            assertTrue(store.add(packet))
        }
        val delivered = router.retryPending(dest.nodeId)
        val byId = sent.associateBy { it.packetId }
        assertEquals(relay.ttl - 1, byId.getValue(relay.packetId).ttl)
        assertEquals(ownAlias.ttl, byId.getValue(ownAlias.packetId).ttl)
        assertFalse(deadRelay.packetId in byId)
        assertFalse(deadRelay.packetId in delivered)
        assertEquals(0, store.size()) // delivered copies and the dead copy all leave
    }

    @Test
    fun `pending snapshot names own and relay copies and counts evictions`() {
        // pending/pendingDropped parity (JS/Rust already had them):
        // the snapshot names own vs relay copies, evictions to make
        // room are counted, expiry is not.
        val medium = FakeMedium()
        val lonely = MeshNode(
            identity = Identity.generate("lonely"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "lonely"),
            ),
            store = PacketStore(maxPackets = 2),
        )
        val bob = Identity.generate("bob")
        val first = lonely.sendText(bob.nodeId, "one")
        assertEquals(
            listOf(first.packetId to false),
            lonely.pending.map { it.packet.packetId to it.relay },
        )
        assertEquals(0, lonely.pendingDropped)
        // A relay copy (another origin) queued here reads as relay.
        val alice = Identity.generate("alice")
        val relayPacket = RmpPacket(
            type = PacketType.TEXT,
            origin = alice.nodeId,
            originPubkey = alice.publicKeyBytes,
            destination = bob.nodeId,
            payload = linkedMapOf("text" to "stored"),
        ).sign { alice.sign(it) }
        lonely.store.add(relayPacket)
        assertEquals(listOf(false, true), lonely.pending.map { it.relay })
        // A third packet evicts the oldest and the drop is counted.
        lonely.sendText(bob.nodeId, "two")
        assertEquals(2, lonely.pending.size)
        assertEquals(1, lonely.pendingDropped)
        assertTrue(lonely.pending.none { it.packet.packetId == first.packetId })
    }

    @Test
    fun `queued packet retries on beacon round when radio returns`() {
        // Destination already known, send queued because the path
        // was down, path comes back: no new-neighbor event ever
        // fires, so the beacon round itself must retry the queued
        // packet. Before this, it sat in the store until expiry
        // while the screen had promised it would go out.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        bob.sendBeacon() // Alice discovers Bob first (BLE-first order)
        assertTrue(bob.nodeId in alice.neighbors)
        medium.setOnline("bob", false) // the carrying radio is down
        val packet = alice.sendText(bob.nodeId, "queued while radio down")
        assertTrue(alice.isQueued(packet.packetId))
        assertEquals(0, bob.inbox.size)
        medium.setOnline("bob", true) // the radio comes back
        bob.sendBeacon() // a known neighbor beaconing again is not new
        assertTrue(alice.isQueued(packet.packetId))
        assertEquals(0, bob.inbox.size)
        // The next beacon round retries it -- no manual retryPending().
        alice.startBeaconing(intervalS = 0.05)
        try {
            var waitedMs = 0
            while (bob.inbox.none { it.packetId == packet.packetId } &&
                waitedMs < 2000
            ) {
                Thread.sleep(20)
                waitedMs += 20
            }
        } finally {
            alice.stopBeaconing()
        }
        assertTrue(bob.inbox.any { it.packetId == packet.packetId })
        assertFalse(alice.isQueued(packet.packetId))
    }

    @Test
    fun `beacon round does not reflood packet for absent destination`() {
        // The per-round retry only fires for destinations with a
        // plausible path: a packet for a destination that is
        // neither a neighbor nor routed via one stays queued and is
        // not re-flooded to present neighbors every round.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val carol = wifiNode("carol", medium) // absent, never discovered
        bob.sendBeacon()
        assertTrue(bob.nodeId in alice.neighbors)
        medium.setOnline("bob", false)
        val packet = alice.sendText(carol.nodeId, "for someone absent")
        assertTrue(alice.isQueued(packet.packetId))
        medium.setOnline("bob", true)
        alice.startBeaconing(intervalS = 0.05)
        try {
            Thread.sleep(300) // several beacon rounds
        } finally {
            alice.stopBeaconing()
        }
        assertTrue(alice.isQueued(packet.packetId))
        assertTrue(bob.inbox.none { it.packetId == packet.packetId })
        assertEquals(0, carol.inbox.size)
    }

    @Test
    fun `origin does not store when a neighbor heard it`() {
        // When a relay heard the packet, the relay owns the retry;
        // the origin keeps no copy that would linger after delivery.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val carol = wifiNode("carol", medium) // unreachable from both
        alice.sendBeacon()
        bob.sendBeacon()
        val packet = alice.sendText(carol.nodeId, "via Bob")
        assertFalse(packet.packetId in alice.store)
        assertFalse(alice.isQueued(packet.packetId))
        assertTrue(packet.packetId in bob.store)
    }

    @Test
    fun `onMessage callback fires on delivery`() {
        val medium = FakeMedium()
        val received = ArrayList<RmpPacket>()
        val alice = wifiNode("alice", medium, "bob")
        val bob = MeshNode(
            identity = Identity.generate("Bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            onMessage = { received.add(it) },
        )
        medium.link("bob", "alice")
        alice.sendText(bob.nodeId, "Callback!")
        assertEquals(1, received.size)
        assertEquals("Callback!", received[0].payload["text"])
    }

    @Test
    fun `pruneNeighbors drops expired neighbors and their keys`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendBeacon()
        assertTrue(alice.nodeId in bob.neighbors)
        assertNotNull(bob.knownEncryptionKey(alice.nodeId))
        // Expire the neighbor by pruning with a far-future clock.
        val removed = bob.pruneNeighbors(now = System.nanoTime() / 1_000_000L + 10_000_000L)
        assertEquals(listOf(alice.nodeId), removed)
        assertFalse(alice.nodeId in bob.neighbors)
        assertNull(bob.knownEncryptionKey(alice.nodeId))
    }

    @Test
    fun `neighborInfos snapshot sorted and queries prune expired`() {
        // Mirrors the Rust node's `neighbors`: live beacon neighbors
        // sorted by nodeId, snapshot copies, expired pruned by the
        // query itself; knownEncryptionKey prunes too, as in the
        // JavaScript and Rust nodes.
        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val carol = wifiNode("carol", medium, "bob")
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            presence = NeighborTable(
                beaconIntervalS = 10.0, missedIntervals = 3, clock = { nowMs },
            ),
        )
        medium.link("bob", "alice")
        medium.link("bob", "carol")
        alice.sendBeacon()
        carol.sendBeacon()
        val infos = bob.neighborInfos()
        assertEquals(
            listOf(alice.nodeId, carol.nodeId).sorted(),
            infos.map { it.nodeId },
        )
        assertEquals(setOf("alice", "carol"), infos.map { it.name }.toSet())
        // Snapshot copies: mutating a returned key does not touch
        // the table, and knownEncryptionKey hands out a copy too.
        infos[0].encryptionPubkey.fill(0)
        assertTrue(
            bob.neighborInfos().all { info ->
                info.encryptionPubkey.any { it != 0.toByte() }
            },
        )
        val key = bob.knownEncryptionKey(alice.nodeId)!!
        key.fill(0)
        assertTrue(bob.knownEncryptionKey(alice.nodeId)!!.any { it != 0.toByte() })
        // Past expiry the queries themselves prune: no explicit
        // pruneNeighbors call, yet nobody is listed as current and
        // the learned key is already forgotten.
        nowMs += 31_000L
        assertNull(bob.knownEncryptionKey(alice.nodeId))
        assertEquals(emptyList<NeighborInfo>(), bob.neighborInfos())
        assertFalse(alice.nodeId in bob.neighbors)
    }

    @Test
    fun `heardNeighbors lists only packet-heard and query prunes expired`() {
        // Mirrors the JavaScript/Rust query: ids heard from directly
        // by packet alone, sorted, expired pruned by the query
        // itself; a beacon neighbor is in neighborInfos, not here,
        // and an accepted beacon moves a heard sender out.
        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val carol = wifiNode("carol", medium, "bob")
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            presence = NeighborTable(
                beaconIntervalS = 10.0, missedIntervals = 3, clock = { nowMs },
            ),
        )
        medium.link("bob", "alice")
        medium.link("bob", "carol")
        alice.sendText(bob.nodeId, "hi, no beacon")
        carol.sendText(bob.nodeId, "hi too")
        assertEquals(
            listOf(alice.nodeId, carol.nodeId).sorted(),
            bob.heardNeighbors(),
        )
        assertEquals(emptyList<NeighborInfo>(), bob.neighborInfos())
        // An accepted beacon takes over Alice's entry.
        alice.sendBeacon()
        assertEquals(listOf(carol.nodeId), bob.heardNeighbors())
        assertEquals(
            listOf(alice.nodeId),
            bob.neighborInfos().map { it.nodeId },
        )
        // Past expiry the query itself prunes: no explicit
        // pruneNeighbors call, yet nobody is listed as current.
        nowMs += 31_000L
        assertEquals(emptyList<String>(), bob.heardNeighbors())
        assertFalse(carol.nodeId in bob.neighbors)
    }

    // -- key rotation and revocation (v0.7, SPEC section 4.6) ----------

    @Test
    fun `rotate changes id and keeps the old address`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val oldId = bob.nodeId
        val announcement = bob.rotateIdentity()
        assertTrue(bob.nodeId != oldId)
        assertEquals(bob.nodeId, announcement.newNodeId)
        // The announcement flooded to Alice: she resolves the old
        // address to the new one.
        assertEquals(bob.nodeId, alice.resolve(oldId))
        // A message to the retired address is re-addressed to the new one.
        val packet = alice.sendText(oldId, "still you?")
        assertEquals(bob.nodeId, packet.destination)
        assertEquals(1, bob.inbox.size)
        // And a packet that still carries the OLD destination — e.g.
        // one built before the rotation — is delivered through the
        // router alias.
        val stale = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId, alice.identity.publicKeyBytes, oldId,
            linkedMapOf("encrypted" to false, "text" to "old address, still you?"),
        ).sign { alice.identity.sign(it) }
        assertEquals("delivered", bob.receive(stale.toJsonBytes()))
        assertEquals(2, bob.inbox.size)
    }

    @Test
    fun `rotation re-saves the identity file`() {
        // MeshService loads identity.pem at start; without the node
        // knowing that path, a rotation lived only in memory and
        // STOP/START resurrected the retired key peers had just been
        // told to stop using. The JavaScript/Rust nodes re-save on
        // rotation; the Kotlin node now does too.
        val dir = Files.createTempDirectory("rmp-rotate-persist")
        val path = dir.resolve("identity.pem")
        val identity = Identity.generate("Bob")
        identity.save(path)
        val node = MeshNode(identity = identity, identityPath = path)
        val oldId = node.nodeId
        val announcement = node.rotateIdentity()
        assertTrue(node.nodeId != oldId)
        assertEquals(announcement.newNodeId, node.nodeId)
        // A restart loads the NEW identity, signing and encryption
        // keys alike.
        val reloaded = Identity.load(path)
        assertEquals(node.nodeId, reloaded.nodeId)
        assertTrue(
            node.identity.encryptionPublicKeyBytes
                .contentEquals(reloaded.encryptionPublicKeyBytes),
        )
        node.stop()
    }

    @Test
    fun `identity and store on one file refused`() {
        // One file cannot be both: the store would quarantine the
        // PEM as corrupt JSON and the next start would silently
        // mint a new identity under a different node_id.
        val dir = Files.createTempDirectory("rmp-same-file")
        val path = dir.resolve("identity.pem")
        val identity = Identity.generate("Bob")
        identity.save(path)
        val before = Files.readAllBytes(path)
        val error = assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = identity,
                identityPath = path,
                store = PacketStore(path = dir.resolve("./identity.pem")),
            )
        }
        assertTrue(error.message!!.contains("must be different files"))
        assertTrue(Files.readAllBytes(path).contentEquals(before))
        assertEquals(identity.nodeId, Identity.load(path).nodeId)
    }

    @Test
    fun `rotation save failure throws before announcing`() {
        // The save runs before the announcement broadcast (as in the
        // JavaScript/Rust nodes): a failure surfaces to the caller
        // with the rotation applied locally but not announced,
        // instead of peers following a new address a restart would
        // silently undo.
        val dir = Files.createTempDirectory("rmp-rotate-save-failure")
        val blocker = dir.resolve("blocker")
        Files.writeString(blocker, "not a directory")
        val medium = FakeMedium()
        val transport = FakeTransport("wifi-direct", 1_000_000, medium, "bob")
        val node = MeshNode(
            identity = Identity.generate("Bob"),
            transports = listOf(transport),
            identityPath = blocker.resolve("identity.pem"),
        )
        val oldId = node.nodeId
        assertThrows<Exception> { node.rotateIdentity() }
        assertTrue(node.nodeId != oldId)
        assertEquals(0, transport.broadcastCalls)
        node.stop()
    }

    @Test
    fun `rotation floods multi-hop`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice", "carol")
        val carol = wifiNode("carol", medium, "bob")
        val oldId = alice.nodeId
        alice.rotateIdentity()
        // Carol is out of Alice's range: the announcement only reaches
        // her because Bob forwards it.
        assertEquals(alice.nodeId, carol.keyRegistry.rotationFor(oldId))
    }

    @Test
    fun `forged rotation does not block the genuine one`() {
        // The flood seen-set was written before verification, so a
        // forged copy (same old/new ids, garbage signature) racing
        // ahead of the genuine announcement poisoned it: the genuine
        // frame read as a duplicate and was never applied here.
        val node = MeshNode(identity = Identity.generate("node"))
        val old = Identity.generate("old")
        val new = Identity.generate("new")
        val genuine = RotationAnnouncement.create(old, new)
        val forged = genuine.copy(signature = ByteArray(64))
        assertEquals("rotation", node.receive(forged.toBytes()))
        assertNull(node.keyRegistry.rotationFor(old.nodeId))
        assertEquals("rotation", node.receive(genuine.toBytes()))
        assertEquals(new.nodeId, node.keyRegistry.rotationFor(old.nodeId))
    }

    @Test
    fun `forged revocation does not block the genuine one`() {
        // Same hole, worse: the revoked nodeId is public, so anyone
        // could pre-poison the seen-set with a forged revocation
        // naming the victim and the genuine revocation of a
        // compromised key would never apply here. An untrusted
        // revoker's frame must not block it either.
        val node = MeshNode(identity = Identity.generate("node"))
        val victim = Identity.generate("victim")
        val genuine = Revocation.create(victim, victim.publicKeyBytes)
        val forged = genuine.copy(signature = ByteArray(64))
        assertEquals("revocation", node.receive(forged.toBytes()))
        assertFalse(node.keyRegistry.isRevoked(victim.nodeId))
        val stranger = Identity.generate("stranger")
        val untrusted = Revocation.create(stranger, victim.publicKeyBytes)
        assertEquals("revocation", node.receive(untrusted.toBytes()))
        assertFalse(node.keyRegistry.isRevoked(victim.nodeId))
        assertEquals("revocation", node.receive(genuine.toBytes()))
        assertTrue(node.keyRegistry.isRevoked(victim.nodeId))
    }

    @Test
    fun `rotation keeps e2ee working`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        alice.sendBeacon()
        bob.sendBeacon()
        assertNotNull(alice.knownEncryptionKey(bob.nodeId))
        val oldBob = bob.nodeId
        bob.rotateIdentity()
        // Alice learned Bob's NEW encryption key from the rotation
        // announcement itself — no beacon needed — so the next message
        // is still encrypted end to end, to the new key.
        val packet = alice.sendText(oldBob, "meet at the shelter")
        assertEquals(true, packet.payload["encrypted"])
        assertEquals(1, bob.inbox.size)
        assertEquals("meet at the shelter", bob.decryptText(bob.inbox[0]))
    }

    @Test
    fun `contact keys are capped and neighbors survive rotation flood`() {
        // A rotation announcement carries the new X25519 key for a
        // node that may never have been a neighbor here, and that
        // key had no expiry and no cap: every distinct identity
        // that ever rotated left one entry for the whole run. The
        // table is now capped, least recently learned-or-used
        // first, and a current beacon neighbor's key is never the
        // victim while a rotation-only key can go -- evicting it
        // would silently downgrade its next message to plaintext.
        assertEquals(1024, MAX_CONTACT_KEYS)
        val node = MeshNode(
            identity = Identity.generate("node"), maxContactKeys = 3,
        )
        val neighbor = Identity.generate("neighbor")
        node.receive(Beacon.create(neighbor, 1).toBytes())
        assertNotNull(node.knownEncryptionKey(neighbor.nodeId))
        val rotated = (0 until 5).map { Identity.generate("new$it") }
        for (new in rotated) {
            node.receive(
                RotationAnnouncement.create(
                    Identity.generate("old"), new,
                ).toBytes(),
            )
        }
        assertEquals(3, node.contactKeyCount)
        assertNotNull(node.knownEncryptionKey(neighbor.nodeId))
        assertEquals(
            listOf(false, false, false, true, true),
            rotated.map { node.knownEncryptionKey(it.nodeId) != null },
        )
        // Writing to a distant contact refreshes its place: the
        // next rotation forgets the now-oldest rotation-only key.
        val packet = node.sendText(rotated[3].nodeId, "still encrypted?")
        assertEquals(true, packet.payload["encrypted"])
        node.receive(
            RotationAnnouncement.create(
                Identity.generate("old"), Identity.generate("new"),
            ).toBytes(),
        )
        assertNotNull(node.knownEncryptionKey(rotated[3].nodeId))
        assertNull(node.knownEncryptionKey(rotated[4].nodeId))
        assertNotNull(node.knownEncryptionKey(neighbor.nodeId))
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxContactKeys = 0)
        }
        node.stop()
    }

    @Test
    fun `revoked origin packets are dropped`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val before = bob.sendText(alice.nodeId, "before revocation")
        assertEquals(1, alice.inbox.size)
        val revocation = bob.revokeSelf("compromised")
        assertTrue(revocation.verify())
        // Alice learned the revocation from the flood: Bob is dead there now.
        assertTrue(alice.keyRegistry.isRevoked(bob.nodeId))
        // Bob cannot send anymore — not even a beacon.
        assertThrows<IllegalStateException> { bob.sendText(alice.nodeId, "after revocation") }
        assertThrows<IllegalStateException> { bob.sendBeacon() }
        // A packet signed with Bob's key, arriving after the
        // revocation, is dropped on arrival: not delivered, not relayed.
        val forgedAfter = RmpPacket(
            PacketType.TEXT, bob.nodeId, bob.identity.publicKeyBytes, alice.nodeId,
            linkedMapOf("encrypted" to false, "text" to "I am still here"),
        ).sign { bob.identity.sign(it) }
        assertEquals("revoked", alice.receive(forgedAfter.toJsonBytes()))
        assertEquals(1, alice.inbox.size)
        assertFalse(bob.nodeId in alice.neighbors)
    }

    @Test
    fun `revoked beacon is ignored`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        bob.sendBeacon()
        assertTrue(bob.nodeId in alice.presence)
        bob.revokeSelf("lost")
        assertFalse(bob.nodeId in alice.presence) // dropped when the revocation arrived
        // A fresh beacon from the revoked key is ignored, not re-accepted.
        val beacon = Beacon.create(bob.identity, 99)
        alice.receive(beacon.toBytes())
        assertFalse(bob.nodeId in alice.presence)
        assertNull(alice.knownEncryptionKey(bob.nodeId))
    }

    @Test
    fun `local revoke blocks packets`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        bob.sendText(alice.nodeId, "hello")
        assertEquals(1, alice.inbox.size)
        assertTrue(alice.revokeLocal(bob.nodeId, "spam"))
        assertFalse(alice.revokeLocal(bob.nodeId))
        assertFalse(bob.nodeId in alice.neighbors)
        val packet = bob.sendText(alice.nodeId, "hello again")
        assertEquals("revoked", alice.receive(packet.toJsonBytes()))
        assertEquals(1, alice.inbox.size)
    }

    @Test
    fun `official revokeOther counts only where the key is trusted`() {
        // SPEC section 4.6: an official node originates the
        // revocation of another key through its public API
        // (revokeOther, as in the Python/JS/Rust nodes); it counts
        // only where the official key is trusted, and the official
        // applies it locally at once.
        val medium = FakeMedium()
        val official = wifiNode("official", medium, "victim", "bystander")
        val victim = wifiNode("victim", medium, "official", "bystander")
        val bystander = wifiNode("bystander", medium, "official", "victim")
        official.trustedOfficialKeys.add(victim.identity.publicKeyBytes.toHex())
        bystander.trustedOfficialKeys.add(official.identity.publicKeyBytes.toHex())
        victim.sendBeacon()
        assertTrue(victim.nodeId in official.presence)
        assertTrue(victim.nodeId in bystander.presence)
        val revocation = official.revokeOther(victim.identity.publicKeyBytes, "abuse")
        assertEquals(victim.nodeId, revocation.nodeId)
        assertTrue(revocation.revokerPubkey.contentEquals(official.identity.publicKeyBytes))
        // Applied locally: presence/trust dropped at once.
        assertTrue(official.keyRegistry.isRevoked(victim.nodeId))
        assertFalse(victim.nodeId in official.presence)
        assertFalse(victim.identity.publicKeyBytes.toHex() in official.trustedOfficialKeys)
        // The bystander trusts the official key, so the flooded
        // frame revoked the victim there too.
        assertTrue(bystander.keyRegistry.isRevoked(victim.nodeId))
        assertFalse(victim.nodeId in bystander.presence)
        val packet = victim.sendText(bystander.nodeId, "still here")
        assertEquals("revoked", bystander.receive(packet.toJsonBytes()))
        assertEquals(0, bystander.inbox.size)
        // Revoking one's own key is revokeSelf; a revoked node
        // cannot revoke anyone else.
        official.revokeOther(official.identity.publicKeyBytes, "lost")
        assertThrows<IllegalStateException> {
            official.revokeOther(bystander.identity.publicKeyBytes, "abuse")
        }
    }

    @Test
    fun `official announcement delivered only from a trusted key`() {
        // SPEC section 9: anyone can sign a packet claiming to be
        // official; only a trusted key's announcement is delivered
        // locally. Relaying continues either way — a downstream
        // node may trust a different official.
        val medium = FakeMedium()
        val bob = wifiNode("bob", medium, "carol") // trusts nobody
        val carol = wifiNode("carol", medium, "bob")
        val official = Identity.generate("Civil Defense")
        val impostor = Identity.generate("Fake authority")
        carol.trustedOfficialKeys.add(official.publicKeyBytes.toHex())
        fun announce(signer: Identity, text: String): RmpPacket =
            RmpPacket(
                PacketType.BROADCAST, signer.nodeId, signer.publicKeyBytes,
                BROADCAST_DESTINATION,
                linkedMapOf("text" to text, "category" to "alert", "official" to true),
            ).sign { signer.sign(it) }
        // Forged: delivered nowhere, counted at both nodes crossed.
        bob.receive(announce(impostor, "Flee via the bridge! (lie)").toCbor())
        assertEquals(0, bob.inbox.size)
        assertEquals(0, carol.inbox.size)
        assertEquals(1, bob.officialDropped)
        assertEquals(1, carol.officialDropped)
        // Real: Bob does not display it but relays it; Carol trusts
        // the channel and receives it.
        bob.receive(announce(official, "Shelter open at the gym.").toCbor())
        assertEquals(0, bob.inbox.size)
        assertEquals(2, bob.officialDropped)
        assertEquals(1, carol.inbox.size)
        assertEquals("Shelter open at the gym.", carol.inbox[0].payload["text"])
    }

    @Test
    fun `node sends plain broadcast and official announcement`() {
        // The public send path (no hand-built packet): plain needs
        // no trust; the official claim is delivered only where this
        // node's key is trusted, relayed undelivered in between.
        val medium = FakeMedium()
        val official = wifiNode("official", medium, "bob")
        val bob = wifiNode("bob", medium, "official", "carol") // trusts nobody
        val carol = wifiNode("carol", medium, "bob")
        carol.trustedOfficialKeys.add(official.identity.publicKeyBytes.toHex())
        val plain = official.sendBroadcast("neighborhood meeting at 18h", "info")
        assertEquals(false, plain.payload["official"])
        assertEquals(1, bob.inbox.size)
        assertEquals(1, carol.inbox.size)
        val announcement = official.sendOfficialAnnouncement("Shelter open at the gym.")
        assertEquals(true, announcement.payload["official"])
        assertEquals("alert", announcement.payload["category"])
        assertEquals(1, bob.inbox.size) // counted, not delivered
        assertEquals(1, bob.officialDropped)
        assertEquals(2, carol.inbox.size) // relayed through bob, trusted here
        assertEquals("Shelter open at the gym.", carol.inbox[1].payload["text"])
    }

    @Test
    fun `payment intent delivered with a verifiable signature`() {
        // SPEC section 8: A originates a signed intent, B receives
        // it in the inbox, and the intent's own signature verifies
        // against A's key over the eight signed fields. A verified
        // intent is a signed promise, not money or settlement.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        val packet = alice.sendPaymentIntent(bob.nodeId, 1500, memo = "bread and milk")
        assertEquals(PacketType.PAYMENT_INTENT, packet.type)
        assertEquals(bob.nodeId, packet.destination)
        assertTrue(packet.verify())
        assertEquals(1, bob.inbox.size)
        assertEquals(0, bob.paymentDropped)
        @Suppress("UNCHECKED_CAST")
        val intent = bob.inbox[0].payload["intent"] as Map<String, JsonValue>
        assertEquals(alice.nodeId, intent["payer"])
        assertEquals(bob.nodeId, intent["payee"])
        assertEquals(1500L, intent["amount"])
        assertEquals("BRL", intent["currency"])
        assertEquals("bread and milk", intent["memo"])
        val intentId = intent["intent_id"] as String
        assertTrue(intentId.matches(Regex("[0-9a-f]{32}")), "intent_id: $intentId")
        val createdAt = intent["created_at"] as Double
        val expiresAt = intent["expires_at"] as Double
        assertEquals(7.0 * 86400.0, expiresAt - createdAt, 0.001)
        val signature = (intent["signature"] as String).base64ToBytes()
        assertEquals(64, signature.size)
        val signedFields = LinkedHashMap(intent)
        signedFields.remove("signature")
        assertTrue(
            Crypto.verifySignatureQuiet(
                alice.identity.publicKeyBytes,
                signature,
                CanonicalJson.dumps(signedFields).toByteArray(Charsets.UTF_8),
            ),
        )
    }

    @Test
    fun `tampered or forged payment intent dropped and counted, relay unchanged`() {
        // The packet signature is valid in both cases below (the
        // origin re-signed the packet), so only the intent gate can
        // stop them: a tampered amount the payer never signed, and
        // a signature that is not the payer's at all. Bob relays
        // the tampered packet to Carol untouched — the gate is at
        // delivery, never at relay — and Carol counts and drops
        // both, with no inbox entry and no onMessage.
        val medium = FakeMedium()
        val alice = MeshNode(identity = Identity.generate("alice"))
        val bob = wifiNode("bob", medium, "carol")
        val messages = java.util.concurrent.atomic.AtomicInteger(0)
        val carol = MeshNode(
            identity = Identity.generate("carol"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "carol")),
            onMessage = { messages.incrementAndGet() },
        )
        medium.link("carol", "bob")
        val genuine = alice.sendPaymentIntent(carol.nodeId, 1500)
        @Suppress("UNCHECKED_CAST")
        val genuineIntent = genuine.payload["intent"] as Map<String, JsonValue>

        val tamperedIntent = LinkedHashMap(genuineIntent)
        tamperedIntent["amount"] = 999_999L
        val tampered = genuine.copy(
            payload = linkedMapOf<String, JsonValue>("intent" to tamperedIntent),
        ).sign { alice.identity.sign(it) }
        bob.receive(tampered.toCbor())
        assertEquals(0, bob.inbox.size)
        assertEquals(0, bob.paymentDropped) // relayed, not gated here
        assertEquals(0, carol.inbox.size)
        assertEquals(1, carol.paymentDropped)
        assertEquals(0, messages.get())

        val forgedIntent = LinkedHashMap(genuineIntent)
        forgedIntent["signature"] = ByteArray(64).toBase64()
        val forged = RmpPacket(
            PacketType.PAYMENT_INTENT, alice.identity.nodeId,
            alice.identity.publicKeyBytes, carol.nodeId,
            linkedMapOf<String, JsonValue>("intent" to forgedIntent),
        ).sign { alice.identity.sign(it) }
        carol.receive(forged.toJsonBytes())
        assertEquals(0, carol.inbox.size)
        assertEquals(2, carol.paymentDropped)
        assertEquals(0, messages.get())
    }

    @Test
    fun `expired payment intent dropped and counted`() {
        // Properly signed, but the promise already expired: an
        // expired intent is worthless and must not reach the inbox.
        val medium = FakeMedium()
        val alice = Identity.generate("alice")
        val bob = wifiNode("bob", medium)
        val now = System.currentTimeMillis() / 1000.0
        val fields = linkedMapOf<String, JsonValue>(
            "intent_id" to "0123456789abcdef0123456789abcdef",
            "payer" to alice.nodeId,
            "payee" to bob.nodeId,
            "amount" to 1500L,
            "currency" to "BRL",
            "memo" to "",
            "created_at" to now - 8 * 86400.0,
            "expires_at" to now - 86400.0,
        )
        val intent = LinkedHashMap<String, JsonValue>(fields)
        intent["signature"] = alice.sign(
            CanonicalJson.dumps(fields).toByteArray(Charsets.UTF_8),
        ).toBase64()
        val packet = RmpPacket(
            PacketType.PAYMENT_INTENT, alice.nodeId, alice.publicKeyBytes,
            bob.nodeId,
            linkedMapOf<String, JsonValue>("intent" to intent),
        ).sign { alice.sign(it) }
        bob.receive(packet.toCbor())
        assertEquals(0, bob.inbox.size)
        assertEquals(1, bob.paymentDropped)
    }

    @Test
    fun `payment intent replay by rewrap delivered only once`() {
        // Packet-id dedup cannot catch the same signed intent
        // wrapped in a NEW packet (fresh packet id, packet
        // re-signed by the payer): delivery dedups on
        // (payer, intent_id) instead, so one promise never lands
        // in the inbox twice. A forged copy arriving first must
        // not block the genuine intent — only verified intents
        // are recorded — and a different genuine intent still
        // delivers.
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")

        val genuine = alice.sendPaymentIntent(bob.nodeId, 1500)
        assertEquals(1, bob.inbox.size)
        assertEquals(0, bob.paymentDuplicates)
        assertEquals(0, bob.paymentDropped)

        // Same intent, new packet: genuine, but not a second
        // promise — counted as a duplicate, not as dropped.
        val rewrapped = RmpPacket(
            PacketType.PAYMENT_INTENT, alice.identity.nodeId,
            alice.identity.publicKeyBytes, bob.nodeId, genuine.payload,
        ).sign { alice.identity.sign(it) }
        bob.receive(rewrapped.toCbor())
        assertEquals(1, bob.inbox.size)
        assertEquals(1, bob.paymentDuplicates)
        assertEquals(0, bob.paymentDropped)

        // A forged copy carrying a fresh intent_id arrives first:
        // dropped by the authenticity gate and NOT recorded, so
        // it cannot block the genuine intent with that id.
        @Suppress("UNCHECKED_CAST")
        val genuineIntent = genuine.payload["intent"] as Map<String, JsonValue>
        val freshId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        val forgedIntent = LinkedHashMap(genuineIntent)
        forgedIntent["intent_id"] = freshId
        val forged = RmpPacket(
            PacketType.PAYMENT_INTENT, alice.identity.nodeId,
            alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf<String, JsonValue>("intent" to forgedIntent),
        ).sign { alice.identity.sign(it) }
        bob.receive(forged.toCbor())
        assertEquals(1, bob.inbox.size)
        assertEquals(1, bob.paymentDropped)
        assertEquals(1, bob.paymentDuplicates)

        // The genuine intent with that same id (properly signed
        // over the fresh id) still delivers.
        val fields = LinkedHashMap<String, JsonValue>(genuineIntent)
        fields.remove("signature")
        fields["intent_id"] = freshId
        val signedIntent = LinkedHashMap<String, JsonValue>(fields)
        signedIntent["signature"] = alice.identity.sign(
            CanonicalJson.dumps(fields).toByteArray(Charsets.UTF_8),
        ).toBase64()
        val laterGenuine = RmpPacket(
            PacketType.PAYMENT_INTENT, alice.nodeId,
            alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf<String, JsonValue>("intent" to signedIntent),
        ).sign { alice.identity.sign(it) }
        bob.receive(laterGenuine.toCbor())
        assertEquals(2, bob.inbox.size)
        assertEquals(1, bob.paymentDuplicates)
        assertEquals(1, bob.paymentDropped)

        // A different genuine intent is a different promise.
        alice.sendPaymentIntent(bob.nodeId, 2000)
        assertEquals(3, bob.inbox.size)
        assertEquals(1, bob.paymentDuplicates)
        assertEquals(1, bob.paymentDropped)
    }

    @Test
    fun `payment intent rejects invalid amount and terms`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        val bob = wifiNode("bob", medium, "alice")
        assertThrows<IllegalArgumentException> { alice.sendPaymentIntent(bob.nodeId, 0) }
        assertThrows<IllegalArgumentException> { alice.sendPaymentIntent(bob.nodeId, -1500) }
        assertThrows<IllegalArgumentException> {
            alice.sendPaymentIntent(bob.nodeId, 1500, currency = "")
        }
        assertThrows<IllegalArgumentException> {
            alice.sendPaymentIntent(bob.nodeId, 1500, validDays = 0.0)
        }
        assertThrows<IllegalArgumentException> {
            alice.sendPaymentIntent(bob.nodeId, 1500, validDays = Double.NaN)
        }
        assertEquals(0, bob.inbox.size)
    }

    @Test
    fun `local destination and payment validation bounds`() {
        // Hidden-client finding: a malformed destination used to be
        // signed, sent and queued store-and-forward until expiry,
        // occupying the store for a node id that can never exist,
        // and a payment amount/currency/memo had no local bound.
        // Every unicast API now refuses locally, before key lookup,
        // signing, sending or queueing — so the store is untouched
        // by every refusal below. No transport: a valid send queues,
        // which is what makes the store size a meaningful witness.
        assertEquals(1_000_000_000_000_000L, MAX_PAYMENT_AMOUNT_CENTS)
        assertEquals(1000, MAX_PAYMENT_MEMO_BYTES)
        val alice = MeshNode(identity = Identity.generate("alice"))
        val bobId = Identity.generate("bob").nodeId
        val storeBefore = alice.store.size()
        val invalidDestinations = listOf(
            "",
            "*",
            "AB".repeat(32), // uppercase hex is not a node id
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64), // right length, not hex
        )
        for (destination in invalidDestinations) {
            assertThrows<IllegalArgumentException> { alice.sendText(destination, "hi") }
            assertThrows<IllegalArgumentException> { alice.sendTextReliable(destination, "hi") }
            assertThrows<IllegalArgumentException> { alice.sendLocation(destination, 0.0, 0.0) }
            assertThrows<IllegalArgumentException> { alice.sendPaymentIntent(destination, 1500) }
        }
        for (amount in listOf(0L, -1L, 1_000_000_000_000_001L)) {
            assertThrows<IllegalArgumentException> { alice.sendPaymentIntent(bobId, amount) }
        }
        for (currency in listOf("", "BR", "brl", "BRL!", "ABCDEFGHI")) {
            assertThrows<IllegalArgumentException> {
                alice.sendPaymentIntent(bobId, 1500, currency = currency)
            }
        }
        assertThrows<IllegalArgumentException> {
            alice.sendPaymentIntent(bobId, 1500, memo = "a".repeat(1001))
        }
        assertEquals(storeBefore, alice.store.size())
        // Boundary values succeed: the amount cap itself, an
        // 8-character alphanumeric currency, and a memo of exactly
        // 1000 UTF-8 bytes (500 two-byte characters — the bound is
        // bytes, not characters).
        val packet = alice.sendPaymentIntent(
            bobId,
            1_000_000_000_000_000L,
            currency = "ABC12345",
            memo = "é".repeat(500),
        )
        assertEquals(bobId, packet.destination)
        @Suppress("UNCHECKED_CAST")
        val intent = packet.payload["intent"] as Map<String, JsonValue>
        assertEquals(1_000_000_000_000_000L, intent["amount"])
        assertEquals("ABC12345", intent["currency"])
        assertEquals("é".repeat(500), intent["memo"])
        assertEquals(storeBefore + 1, alice.store.size())
    }

    @Test
    fun `official key rotation moves trust`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "official")
        val official = Identity.generate("Civil Defense")
        // Alice trusts the official key; the holder node OWNS the
        // official identity and rotates it.
        alice.trustedOfficialKeys.add(official.publicKeyBytes.toHex())
        val holder = MeshNode(
            identity = official,
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "official")),
        )
        medium.link("official", "alice")
        holder.rotateIdentity()
        // Alice moved its trust to the new key: the old key is no
        // longer official.
        assertTrue(holder.identity.publicKeyBytes.toHex() in alice.trustedOfficialKeys)
        assertFalse(official.publicKeyBytes.toHex() in alice.trustedOfficialKeys)
    }

    @Test
    fun `cannot rotate after revoke`() {
        val medium = FakeMedium()
        val alice = wifiNode("alice", medium, "bob")
        alice.revokeSelf()
        assertThrows<IllegalStateException> { alice.rotateIdentity() }
        assertThrows<IllegalStateException> { alice.revokeSelf() }
    }

    // -- distance-vector routing (v0.7) -----------------------------------

    private class FakeClockMs(var nowMs: Long = 1_000_000L) {
        fun advance(ms: Long) {
            nowMs += ms
        }
    }

    private fun routedNode(
        name: String,
        medium: FakeMedium,
        clock: FakeClockMs,
        vararg links: String,
    ): MeshNode {
        val identity = Identity.generate(name)
        val node = MeshNode(
            identity = identity,
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, name, nodeId = identity.nodeId),
            ),
            presence = NeighborTable(clock = { clock.nowMs }),
            routeTable = RouteTable(identity.nodeId, clock = { clock.nowMs }),
        )
        for (other in links) medium.link(name, other)
        return node
    }

    /** Beacon once and advertise until every node routes to every other. */
    private fun converge(nodes: List<MeshNode>) {
        for (node in nodes) node.sendBeacon()
        for (round in 1..3) {
            for (node in nodes) node.advertiseRoutes()
            if (nodes.all { node ->
                    nodes.all { other ->
                        other === node || node.routes.lookup(other.nodeId) != null
                    }
                }
            ) return
        }
        error("routes did not converge")
    }

    private fun signedUpdate(signer: Identity, entries: List<RouteEntry>): RouteUpdate =
        RouteUpdate(
            signerPubkey = signer.publicKeyBytes,
            entries = entries.sortedBy { it.destination },
        ).sign(signer.signingKeyPair.private, signer.publicKeyBytes)

    @Test
    fun `routes converge on a chain`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice", "carol")
        val carol = routedNode("carol", medium, clock, "bob")
        converge(listOf(alice, bob, carol))
        assertEquals(bob.nodeId, alice.routes.lookup(bob.nodeId)!!.nextHop)
        assertEquals(LINK_COST, alice.routes.lookup(bob.nodeId)!!.metric)
        assertEquals(bob.nodeId, alice.routes.lookup(carol.nodeId)!!.nextHop)
        assertEquals(2 * LINK_COST, alice.routes.lookup(carol.nodeId)!!.metric)
        assertEquals(bob.nodeId, carol.routes.lookup(alice.nodeId)!!.nextHop)
        assertEquals(2 * LINK_COST, carol.routes.lookup(alice.nodeId)!!.metric)
        assertEquals(LINK_COST, bob.routes.lookup(alice.nodeId)!!.metric)
        assertEquals(LINK_COST, bob.routes.lookup(carol.nodeId)!!.metric)
    }

    @Test
    fun `routed message costs one transmission per hop`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice", "carol")
        val carol = routedNode("carol", medium, clock, "bob")
        converge(listOf(alice, bob, carol))
        for (node in listOf(alice, bob, carol)) {
            (node.transports[0] as FakeTransport).resetCounters()
        }
        val packet = alice.sendText(carol.nodeId, "Hi Carol, routed!")
        assertTrue(carol.inbox.any { it.packetId == packet.packetId })
        // Exactly 2 directed transmissions (alice -> bob, bob -> carol):
        // nobody flooded.
        val unicasts = listOf(alice, bob, carol).sumOf {
            (it.transports[0] as FakeTransport).unicastCalls
        }
        val broadcasts = listOf(alice, bob, carol).sumOf {
            (it.transports[0] as FakeTransport).broadcastCalls
        }
        assertEquals(2, unicasts)
        assertEquals(0, broadcasts)
        // The relay decreased the TTL by one hop.
        assertEquals(4, carol.inbox[0].ttl)
    }

    @Test
    fun `unicast without route falls back to flooding`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice", "carol")
        val carol = routedNode("carol", medium, clock, "bob")
        val dave = routedNode("dave", medium, clock, "carol")
        converge(listOf(alice, bob, carol))
        // Dave never beaconed and never advertised: nobody has a route to it.
        assertNull(alice.routes.lookup(dave.nodeId))
        val packet = alice.sendText(dave.nodeId, "Hello Dave, via flood")
        assertTrue(dave.inbox.any { it.packetId == packet.packetId })
        // Flooding: bob and carol both relayed it on the way to Dave.
        val unicasts = listOf(alice, bob, carol, dave).sumOf {
            (it.transports[0] as FakeTransport).unicastCalls
        }
        assertEquals(0, unicasts)
    }

    @Test
    fun `routed packet stored when next hop offline`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice", "carol")
        val carol = routedNode("carol", medium, clock, "bob")
        converge(listOf(alice, bob, carol))
        medium.setOnline("carol", false)
        val packet = alice.sendText(carol.nodeId, "Carol, wait for you!")
        assertFalse(carol.inbox.any { it.packetId == packet.packetId })
        // Bob received it from Alice (unicast), could not reach Carol,
        // flooded as a fallback, and stored it: the packet is not lost.
        assertTrue(bob.store.pendingFor(carol.nodeId).any { it.packetId == packet.packetId })
        medium.setOnline("carol", true)
        val delivered = bob.retryPending()
        assertTrue(packet.packetId in (delivered[carol.nodeId] ?: emptyList()))
        assertTrue(carol.inbox.any { it.packetId == packet.packetId })
    }

    @Test
    fun `flood fallback keeps the honest remaining ttl`() {
        // Alice -> R1 -> R2 -> Bob -> Vic -> Carol is the 5-hop
        // route; Vic dies the moment the message is sent. The routed
        // leg spends 3 hops walking to Bob, and the live detour from
        // Bob is 3 hops (Dave, Eve, Carol) — 3 + 3 > TTL 5. The
        // fallback flood cannot refund the spent hops: the TTL is
        // authenticated by the hash chain, so Bob floods with the
        // honest remaining TTL 2 and the detour copy dies at Eve:
        // it arrives there at TTL 1, with no transmission left to
        // relay it on to Carol. The packet is not lost,
        // though: Bob stores it and the retry delivers once Vic is
        // back. Bob's route to Carol goes via Vic (2 hops) rather
        // than via Dave (3), so the fallback is forced — no tie to
        // resolve.
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "r1")
        val r1 = routedNode("r1", medium, clock, "alice", "r2")
        val r2 = routedNode("r2", medium, clock, "r1", "bob")
        val bob = routedNode("bob", medium, clock, "r2", "vic", "dave")
        val vic = routedNode("vic", medium, clock, "bob", "carol")
        val dave = routedNode("dave", medium, clock, "bob", "eve")
        val eve = routedNode("eve", medium, clock, "dave", "carol")
        val carol = routedNode("carol", medium, clock, "vic", "eve")
        val nodes = mapOf(
            "alice" to alice, "r1" to r1, "r2" to r2, "bob" to bob,
            "vic" to vic, "dave" to dave, "eve" to eve, "carol" to carol,
        )
        // Converge until the routes this test depends on have
        // settled: reachability alone is not enough. After round 1
        // every node knows *a* route to Carol (reachability settles
        // in one round), but Dave's route still goes via Bob: Dave
        // learned Carol from Bob's triggered update before Eve's
        // strictly-better direct route reached it, and a better path
        // rides the next periodic advertisement instead of
        // triggering one onward (damped, SPEC section 4.7). So wait
        // for the settled routes — Bob via Vic (2 hops) and Dave via
        // Eve (2 hops) — up to 8 rounds.
        for (round in 1..8) {
            advertiseRound(nodes, nodes.keys, clock)
            if (bob.routes.lookup(carol.nodeId)?.nextHop == vic.nodeId &&
                dave.routes.lookup(carol.nodeId)?.nextHop == eve.nodeId
            ) break
        }
        assertEquals(vic.nodeId, bob.routes.lookup(carol.nodeId)?.nextHop)
        medium.setOnline("vic", false)
        (bob.transports[0] as FakeTransport).resetCounters()
        val packet = alice.sendText(carol.nodeId, "via the detour")
        // No restart: the flood carried TTL 2, so the 3-hop detour
        // died at Eve, one hop short of Carol, at TTL 1.
        assertFalse(carol.inbox.any { it.packetId == packet.packetId })
        assertEquals(1, (bob.transports[0] as FakeTransport).broadcastCalls)
        // Bob stored the copy he received (TTL 3 left) instead of
        // losing it.
        val stored = bob.store.pendingFor(carol.nodeId)
            .single { it.packetId == packet.packetId }
        assertEquals(3, stored.ttl)
        // Once Vic is back, the stored copy retries over the route
        // and Carol receives it with the honest TTL 1. The retry
        // report names only destinations reached directly — Vic is
        // the next hop, so Carol is not in it; her inbox is the
        // delivery evidence.
        medium.setOnline("vic", true)
        bob.retryPending()
        assertEquals(1, carol.inbox.single { it.packetId == packet.packetId }.ttl)
    }

    // -- convergence under churn (v0.7) ----------------------------------

    /** One advertisement round: 30 s pass, every live node beacons
     * (which prunes silent neighbors and retracts their routes) and
     * then advertises its routes. Mirrors scripts/measure_churn.py
     * (one round = one 30 s beacon interval, the protocol's clock). */
    private fun advertiseRound(
        nodes: Map<String, MeshNode>, live: Set<String>, clock: FakeClockMs,
    ) {
        clock.advance(30_000)
        for ((name, node) in nodes) if (name in live) node.sendBeacon()
        for ((name, node) in nodes) if (name in live) node.advertiseRoutes()
    }

    /** The loraGrid links as an explicit topology map (BFS oracle). */
    private val gridLinks = mapOf(
        "alice" to setOf("bob", "eve"),
        "bob" to setOf("alice", "carol", "eve", "frank"),
        "carol" to setOf("bob", "dave", "eve", "frank"),
        "dave" to setOf("carol", "frank"),
        "eve" to setOf("alice", "bob", "carol", "frank"),
        "frank" to setOf("bob", "carol", "dave", "eve"),
    )

    /** BFS distance on the explicit link map (topology only). */
    private fun bfsDistance(
        links: Map<String, Set<String>>, src: String, dst: String,
    ): Int? {
        if (src == dst) return 0
        val seen = mutableSetOf(src)
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(src to 0)
        while (queue.isNotEmpty()) {
            val (cur, dist) = queue.removeFirst()
            for (nb in links[cur].orEmpty()) {
                if (nb == dst) return dist + 1
                if (nb !in seen) {
                    seen.add(nb)
                    queue.add(nb to dist + 1)
                }
            }
        }
        return null
    }

    private fun allRoutable(
        nodes: Map<String, MeshNode>, live: Set<String>,
    ): Boolean = live.all { src ->
        live.all { dst ->
            src == dst || nodes[src]!!.routes.lookup(nodes[dst]!!.nodeId) != null
        }
    }

    /** One pair's route is optimal: its metric equals the shortest
     * path (256/hop). A separate function (not a nested `all`) so
     * the early returns below are unambiguous. */
    private fun pairOptimal(
        nodes: Map<String, MeshNode>,
        links: Map<String, Set<String>>,
        src: String,
        dst: String,
    ): Boolean {
        if (src == dst) return true
        val dist = bfsDistance(links, src, dst) ?: return false
        val route = nodes[src]!!.routes.lookup(nodes[dst]!!.nodeId)
        return route != null && route.metric == LINK_COST * dist
    }

    /** Every live route's metric equals the shortest path (256/hop). */
    private fun allOptimal(
        nodes: Map<String, MeshNode>,
        links: Map<String, Set<String>>,
        live: Set<String>,
    ): Boolean = live.all { src ->
        live.all { dst -> pairOptimal(nodes, links, src, dst) }
    }

    @Test
    fun `routes settle to optimal in about diameter rounds`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        val live = nodes.keys.toSet()
        var reachableRound: Int? = null
        var optimalRound: Int? = null
        for (round in 1..12) {
            advertiseRound(nodes, live, clock)
            if (reachableRound == null && allRoutable(nodes, live)) {
                reachableRound = round
            }
            if (optimalRound == null && allOptimal(nodes, gridLinks, live)) {
                optimalRound = round
            }
            if (reachableRound != null && optimalRound != null) break
        }
        // Reachability converges in one triggered round; the metrics
        // take about one round per hop of diameter (3 here) to settle.
        assertEquals(1, reachableRound)
        assertNotNull(optimalRound)
        assertTrue(optimalRound!! in 2..5)
    }

    @Test
    fun `dead relay is detected and routed around`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        val live = nodes.keys.toMutableSet()
        for (round in 1..6) {
            advertiseRound(nodes, live, clock)
            if (allRoutable(nodes, live) && allOptimal(nodes, gridLinks, live)) break
        }
        assertTrue(allOptimal(nodes, gridLinks, live))
        // Kill carol, the busiest relay on this grid: alice-dave has
        // an alternate branch through eve/frank, so the mesh must
        // route around the hole instead of going dark.
        medium.setOnline("carol", false)
        live.remove("carol")
        val carolId = nodes["carol"]!!.nodeId
        val alice = nodes["alice"]!!
        val dave = nodes["dave"]!!
        // Gap: a message sent the moment carol dies still arrives —
        // the unicast to the dead next hop fails and floods instead.
        val gap = alice.sendText(dave.nodeId, "gap probe")
        assertTrue(dave.inbox.any { it.packetId == gap.packetId })
        val liveLinks = gridLinks
            .mapValues { (_, v) -> v - "carol" }
            .filterKeys { it in live }
        var detectedRound: Int? = null
        var reachableRound: Int? = null
        var optimalRound: Int? = null
        for (round in 1..12) {
            advertiseRound(nodes, live, clock)
            if (detectedRound == null && live.all { name ->
                    nodes[name]!!.routes.allRoutes()
                        .none { it.nextHop == carolId }
                }
            ) {
                detectedRound = round
            }
            if (reachableRound == null && allRoutable(nodes, live)) {
                reachableRound = round
            }
            if (optimalRound == null && allOptimal(nodes, liveLinks, live)) {
                optimalRound = round
            }
            if (
                detectedRound != null && reachableRound != null
                && optimalRound != null
            ) break
        }
        // Detection is neighbor expiry: 90 s of silence, pruned on
        // the next round — 4 rounds (120 s) after the last beacon.
        assertEquals(4, detectedRound)
        assertNotNull(reachableRound)
        assertTrue(reachableRound!! <= 5)
        assertNotNull(optimalRound)
        assertTrue(optimalRound!! <= 12)
        // Delivery after reconvergence, and no route mentions carol.
        val after = alice.sendText(dave.nodeId, "after reconvergence")
        assertTrue(dave.inbox.any { it.packetId == after.packetId })
        assertTrue(
            live.all { name ->
                nodes[name]!!.routes.allRoutes()
                    .none { it.nextHop == carolId }
            },
        )
    }

    @Test
    fun `newcomer joins the routing`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock).toMutableMap()
        val live = nodes.keys.toMutableSet()
        for (round in 1..6) {
            advertiseRound(nodes, live, clock)
            if (allRoutable(nodes, live) && allOptimal(nodes, gridLinks, live)) break
        }
        assertTrue(allOptimal(nodes, gridLinks, live))
        // Grace joins at the edge, linked to dave only.
        val grace = routedLoraNode("grace", medium, clock, "dave")
        nodes["grace"] = grace
        live.add("grace")
        val joinedLinks = gridLinks.toMutableMap()
        joinedLinks["dave"] = gridLinks["dave"]!! + "grace"
        joinedLinks["grace"] = setOf("dave")
        var joinedRound: Int? = null
        for (round in 1..12) {
            advertiseRound(nodes, live, clock)
            if (allRoutable(nodes, live) && allOptimal(nodes, joinedLinks, live)) {
                joinedRound = round
                break
            }
        }
        assertNotNull(joinedRound)
        assertTrue(joinedRound!! <= 6)
        val packet = nodes["alice"]!!.sendText(grace.nodeId, "welcome, grace")
        assertTrue(grace.inbox.any { it.packetId == packet.packetId })
    }

    // -- routed fragments over LoRa (v0.7) -------------------------------

    private fun routedLoraNode(
        name: String,
        medium: FakeMedium,
        clock: FakeClockMs,
        vararg links: String,
    ): MeshNode {
        val identity = Identity.generate(name)
        val node = MeshNode(
            identity = identity,
            transports = listOf(
                FakeTransport("lora", 200, medium, name, nodeId = identity.nodeId),
            ),
            presence = NeighborTable(clock = { clock.nowMs }),
            routeTable = RouteTable(identity.nodeId, clock = { clock.nowMs }),
        )
        for (other in links) medium.link(name, other)
        return node
    }

    /** Six nodes on LoRa, linked like the Python test's grid:
     *
     *     alice — bob — carol — dave
     *              |       |
     *             eve — frank
     *
     * Alice reaches Dave in 3 hops (via bob, carol or via eve,
     * frank); a broadcast from Alice reaches bob *and* eve, so a
     * broadcast fragment and a routed fragment are distinguishable
     * by who receives them.
     */
    private fun loraGrid(medium: FakeMedium, clock: FakeClockMs): Map<String, MeshNode> {
        val alice = routedLoraNode("alice", medium, clock, "bob", "eve")
        val bob = routedLoraNode("bob", medium, clock, "alice", "carol", "eve", "frank")
        val carol = routedLoraNode("carol", medium, clock, "bob", "dave", "eve", "frank")
        val dave = routedLoraNode("dave", medium, clock, "carol", "frank")
        val eve = routedLoraNode("eve", medium, clock, "alice", "bob", "carol", "frank")
        val frank = routedLoraNode("frank", medium, clock, "bob", "carol", "dave", "eve")
        return mapOf(
            "alice" to alice, "bob" to bob, "carol" to carol,
            "dave" to dave, "eve" to eve, "frank" to frank,
        )
    }

    /** The node_ids on `src`'s route to `dst`, by following each
     * node's route table. (Which 3-hop path wins — via bob, carol
     * or via eve, frank — is whatever converged first; the test
     * follows the tables instead of assuming one.) */
    private fun routePath(nodes: Map<String, MeshNode>, src: String, dst: String): List<String> {
        val path = mutableListOf<String>()
        var current = nodes[src]!!
        val target = nodes[dst]!!
        while (current.nodeId != target.nodeId) {
            path.add(current.nodeId)
            val nextHop = current.routes.lookup(target.nodeId)!!.nextHop
            current = nodes.values.first { it.nodeId == nextHop }
            assertTrue(path.size <= 5, "route loops or exceeds TTL 5")
        }
        path.add(target.nodeId)
        return path
    }

    private fun fragmentUnicasts(nodes: Map<String, MeshNode>): Int =
        nodes.values.sumOf { (it.transports[0] as FakeTransport).fragmentUnicastCalls }

    private fun fragmentBroadcasts(nodes: Map<String, MeshNode>): Int =
        nodes.values.sumOf { (it.transports[0] as FakeTransport).fragmentBroadcastCalls }

    @Test
    fun `routed fragments cost one unicast per fragment per hop`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        converge(nodes.values.toList())
        for (node in nodes.values) (node.transports[0] as FakeTransport).resetCounters()
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        val packet = nodes["alice"]!!.sendText(nodes["dave"]!!.nodeId, text)
        assertTrue(nodes["dave"]!!.inbox.any { it.packetId == packet.packetId })
        assertEquals(text, nodes["dave"]!!.inbox.first { it.packetId == packet.packetId }.payload["text"])
        val path = routePath(nodes, "alice", "dave")
        assertEquals(4, path.size) // alice -> dave is 3 hops on this grid
        // 6 fragments x 3 hops = 18 directed fragment transmissions,
        // and no fragment was ever broadcast.
        assertEquals(18, fragmentUnicasts(nodes))
        assertEquals(0, fragmentBroadcasts(nodes))
        // Nobody off the path ever saw the packet: the other branch
        // never heard a fragment (ACKs are not packets, so they do
        // not count toward what the router saw).
        for ((name, node) in nodes) {
            if (node.nodeId !in path) {
                assertEquals(0, node.router.seenCount(), "$name saw a routed fragment")
            }
        }
    }

    @Test
    fun `routed fragments fall back to flooding when next hop offline`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        converge(nodes.values.toList())
        for (node in nodes.values) (node.transports[0] as FakeTransport).resetCounters()
        val alice = nodes["alice"]!!
        val dave = nodes["dave"]!!
        val nextHop = alice.routes.lookup(dave.nodeId)!!.nextHop
        val nextHopName = nodes.entries.first { it.value.nodeId == nextHop }.key
        medium.setOnline(nextHopName, false)
        val text = "abcdefghij".repeat(50)
        val packet = alice.sendText(dave.nodeId, text)
        assertTrue(dave.inbox.any { it.packetId == packet.packetId })
        assertEquals(text, dave.inbox.first { it.packetId == packet.packetId }.payload["text"])
        // Alice's unicast to the dead next hop failed, so the
        // fragments were broadcast instead — and from there the
        // message still found Dave through the other branch.
        val aliceTransport = alice.transports[0] as FakeTransport
        assertEquals(6, aliceTransport.fragmentUnicastCalls)
        assertEquals(6, aliceTransport.fragmentBroadcastCalls)
    }

    @Test
    fun `routed fragments without route flood as before`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        // No beacons, no route updates: nobody has a route to anyone.
        val alice = nodes["alice"]!!
        val dave = nodes["dave"]!!
        assertNull(alice.routes.lookup(dave.nodeId))
        val text = "abcdefghij".repeat(50)
        val packet = alice.sendText(dave.nodeId, text)
        assertTrue(dave.inbox.any { it.packetId == packet.packetId })
        assertEquals(text, dave.inbox.first { it.packetId == packet.packetId }.payload["text"])
        // Flooding: no fragment was ever unicast, and the fragments
        // were re-broadcast by every node that reassembled them —
        // far more transmissions than the 6 x 3 routed ones.
        assertEquals(0, fragmentUnicasts(nodes))
        assertTrue(fragmentBroadcasts(nodes) > 6 * 3)
        // The other branch heard the flood: eve reassembled it.
        assertTrue(nodes["eve"]!!.router.seenCount() > 0)
    }

    @Test
    fun `reliable send routes fragments`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        converge(nodes.values.toList())
        for (node in nodes.values) (node.transports[0] as FakeTransport).resetCounters()
        val alice = nodes["alice"]!!
        val dave = nodes["dave"]!!
        val text = "abcdefghij".repeat(50)
        val (packet, result) = alice.sendTextReliable(dave.nodeId, text)
        assertTrue(result.delivered)
        assertEquals(1, result.attempts)
        assertEquals(6, result.fragmentsSent)
        assertTrue(dave.inbox.any { it.packetId == packet.packetId })
        assertEquals(text, dave.inbox.first { it.packetId == packet.packetId }.payload["text"])
        // Alice only ever transmits fragments for its own packet: a
        // broadcast would have delivered each fragment to both of
        // Alice's neighbors, a unicast to the next hop only.
        val aliceTransport = alice.transports[0] as FakeTransport
        assertEquals(6, aliceTransport.fragmentUnicastCalls)
        assertEquals(0, aliceTransport.fragmentBroadcastCalls)
    }

    // -- routed ACKs over LoRa (v0.7) -------------------------------------

    private fun ackUnicasts(nodes: Map<String, MeshNode>): Int =
        nodes.values.sumOf { (it.transports[0] as FakeTransport).ackUnicastCalls }

    private fun ackBroadcasts(nodes: Map<String, MeshNode>): Int =
        nodes.values.sumOf { (it.transports[0] as FakeTransport).ackBroadcastCalls }

    @Test
    fun `acks route back along the return path`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val nodes = loraGrid(medium, clock)
        converge(nodes.values.toList())
        for (node in nodes.values) (node.transports[0] as FakeTransport).resetCounters()
        val alice = nodes["alice"]!!
        val dave = nodes["dave"]!!
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        val (packet, result) = alice.sendTextReliable(dave.nodeId, text)
        assertTrue(result.delivered)
        assertEquals(1, result.attempts)
        assertEquals(6, result.fragmentsSent)
        assertTrue(dave.inbox.any { it.packetId == packet.packetId })
        assertEquals(text, dave.inbox.first { it.packetId == packet.packetId }.payload["text"])
        // One ACK per fragment (5 partial + 1 complete), each
        // travelling the 3 hops back to the origin by unicast — 18
        // ACK transmissions, none flooded. Before routed ACKs the
        // same 6 ACKs flooded the whole grid.
        assertEquals(18, ackUnicasts(nodes))
        assertEquals(0, ackBroadcasts(nodes))
    }

    @Test
    fun `ack without breadcrumb falls back to flooding`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        routedLoraNode("alice", medium, clock, "bob")
        val bob = routedLoraNode("bob", medium, clock, "alice", "carol")
        val carol = routedLoraNode("carol", medium, clock, "bob")
        // Carol signs an ACK for a packet Bob never heard of; inject
        // it at Bob. Bob has no breadcrumb for it, so it floods.
        val ack = Ack("dd".repeat(16), 6, setOf(0, 1)).sign(
            carol.identity.signingKeyPair.private,
            carol.identity.publicKeyBytes,
        )
        assertEquals("ack", bob.receive(encodeAck(ack)))
        val bobTransport = bob.transports[0] as FakeTransport
        assertEquals(0, bobTransport.ackUnicastCalls)
        assertEquals(1, bobTransport.ackBroadcastCalls)
    }

    @Test
    fun `forged fragment cannot poison the ack breadcrumb`() {
        // Fragments are unauthenticated (CRC32 only) and the
        // packet_id travels in cleartext, so an attacker who learned
        // the id could race one forged fragment naming it to a relay
        // before the genuine fragments arrived. The relay recorded
        // its ACK return path from that first fragment — first
        // receipt wins — so every genuine ACK was unicast to the
        // attacker, who was reachable, so the flood fallback never
        // fired and the ACK died there: the message was delivered
        // and the sender still reported failure. The breadcrumb is
        // now recorded only when a reassembled packet verifies,
        // from the neighbor that delivered the completing fragment.
        // Mirrors test_forged_fragment_cannot_poison_ack_breadcrumb
        // in the Python reference.
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedLoraNode("alice", medium, clock, "bob")
        val bob = routedLoraNode("bob", medium, clock, "alice", "carol", "mallory")
        val carol = routedLoraNode("carol", medium, clock, "bob")
        // Mallory is linked to the relay Bob only, so an ACK unicast
        // to her reaches her and never falls back to flooding.
        val mallory = routedLoraNode("mallory", medium, clock, "bob")
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.identity.publicKeyBytes,
            carol.nodeId,
            linkedMapOf<String, JsonValue>("encrypted" to false, "text" to text),
        ).sign { alice.identity.sign(it) }
        val forged = encodeFragment(
            Fragment(
                packet.packetId, 0, 6, ByteArray(10) { 'x'.code.toByte() },
                destination = carol.nodeId, ttl = DEFAULT_TTL,
            ),
        )
        assertEquals("fragment", bob.receive(forged, mallory.nodeId))
        val result = alice.sendReliable(packet, ackWaitS = 0.01)
        // The forged fragment still poisons Bob's first reassembly
        // (retransmission answers that), so delivery takes a second
        // round — but the ACKs now return via Alice.
        assertTrue(result.delivered)
        assertEquals(2, result.attempts)
        assertEquals(1, carol.inbox.count { it.packetId == packet.packetId })
        assertEquals(text, carol.inbox.first { it.packetId == packet.packetId }.payload["text"])
    }

    @Test
    fun `completed id does not swallow other origin packet here`() {
        // Alice completed packet X addressed to Dave. Carol then sent
        // Dave a different packet reusing X (an id is only unique per
        // origin): with the same fragment count, Dave answered every
        // fragment from its completed table and Carol reported
        // delivery of a message Dave never received; with a different
        // count, Dave answered with the completed packet's total,
        // Carol's tracker ignored those ACKs, and Carol reported
        // failure for a reachable destination. The completed entry
        // now holds the chunk hashes, so Carol's fragments
        // reassemble and deliver like any other packet — and a
        // genuine duplicate of Alice's packet still draws the full
        // ACK afterwards. Mirrors
        // test_completed_id_does_not_swallow_other_origins_packet_here
        // in the Python reference.
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        for (text2 in listOf("klmnopqrst".repeat(50), "Bravo ".repeat(200))) {
            val medium = FakeMedium()
            val clock = FakeClockMs()
            val alice = routedLoraNode("alice", medium, clock, "dave")
            val carol = routedLoraNode("carol", medium, clock, "dave")
            val dave = routedLoraNode("dave", medium, clock, "alice", "carol")
            // One shared seed, so both origins' packets carry the
            // same packet_id commitment and ttl_proof.
            val sharedSeed = ByteArray(TTL_PROOF_BYTES) { 0xAB.toByte() }
            fun packetFrom(node: MeshNode, body: String) = RmpPacket(
                PacketType.TEXT, node.nodeId, node.identity.publicKeyBytes,
                dave.nodeId,
                linkedMapOf<String, JsonValue>("encrypted" to false, "text" to body),
                ttlProof = sharedSeed,
            ).sign { node.identity.sign(it) }
            val first = packetFrom(alice, text)
            assertTrue(alice.sendReliable(first, ackWaitS = 0.0).delivered)
            assertEquals(listOf(text), dave.inbox.map { it.payload["text"] })
            val second = packetFrom(carol, text2)
            assertTrue(carol.sendReliable(second, ackWaitS = 0.0).delivered)
            assertEquals(listOf(text, text2), dave.inbox.map { it.payload["text"] })
            // A genuine duplicate resend of Alice's packet is still
            // confirmed, and delivered exactly once.
            assertTrue(alice.sendReliable(first, ackWaitS = 0.0).delivered)
            assertEquals(listOf(text, text2), dave.inbox.map { it.payload["text"] })
        }
    }

    @Test
    fun `forged ack at a relay does not block the genuine ack`() {
        // The relay does not know the destination, so it cannot
        // verify the ACK against it — but remembering under
        // (packet_id, bitmap) alone let a forgery with the genuine
        // bitmap poison the relay's seen set: the genuine ACK then
        // read as a duplicate and was dropped here, and the sender
        // reported failure for a delivered message. The relay now
        // verifies the signature against the signer key in the
        // frame and deduplicates per signer.
        val medium = FakeMedium()
        val clock = FakeClockMs()
        routedLoraNode("alice", medium, clock, "bob")
        val bob = routedLoraNode("bob", medium, clock, "alice", "carol")
        val carol = routedLoraNode("carol", medium, clock, "bob")
        val mallory = Identity.generate("Mallory")
        val packetId = "dd".repeat(16)
        val genuine = Ack(packetId, 6, (0 until 6).toSet()).sign(
            carol.identity.signingKeyPair.private,
            carol.identity.publicKeyBytes,
        )
        val bobTransport = bob.transports[0] as FakeTransport
        // Copy of the destination's public key, garbage signature:
        // dropped unremembered, not forwarded.
        val copied = Ack(
            packetId, 6, (0 until 6).toSet(),
            signerPubkey = carol.identity.publicKeyBytes,
            signature = ByteArray(64),
        )
        assertFalse(copied.verifySigner())
        assertEquals("ack", bob.receive(encodeAck(copied)))
        assertEquals(0, bobTransport.ackBroadcastCalls)
        // Forgery signed with the attacker's own key, genuine
        // bitmap: forwarded once, but under its own signer entry.
        val forged = Ack(packetId, 6, (0 until 6).toSet()).sign(
            mallory.signingKeyPair.private,
            mallory.publicKeyBytes,
        )
        assertTrue(forged.verifySigner())
        assertEquals("ack", bob.receive(encodeAck(forged)))
        assertEquals(1, bobTransport.ackBroadcastCalls)
        // The genuine ACK is not a duplicate of the forgery.
        assertEquals("ack", bob.receive(encodeAck(genuine)))
        assertEquals(2, bobTransport.ackBroadcastCalls)
        // A genuine duplicate still deduplicates.
        assertEquals("ack", bob.receive(encodeAck(genuine)))
        assertEquals(2, bobTransport.ackBroadcastCalls)
    }

    @Test
    fun `spent-TTL ACK copy does not block the healthy forward`() {
        // The ACK TTL is unsigned (forwarders decrease it), so
        // anyone who heard the genuine ACK can re-emit its exact
        // signed fields at TTL 1, and a long honest path delivers
        // such a copy too. Remembering that spent copy used to
        // poison the relay's seen set with an ACK it never
        // emitted: the healthy-TTL exact copy read as a duplicate
        // and was never forwarded, so the sender never learned of
        // the delivery (and, for an empty-bitmap reset riding the
        // same handler, never retransmitted everything). Mirror
        // of the spent-TTL rotation/revocation rule (SPEC section
        // 2). Oracles are the relay's real ACK emissions and the
        // sender's delivery result. Simulation only.
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice", "carol")
        // Every ACK Carol signs is lost on the air and kept here,
        // so the test can replay the genuine complete ACK at the
        // relay exactly as an eavesdropper heard it.
        val heard = java.util.concurrent.CopyOnWriteArrayList<ByteArray>()
        val carol = MeshNode(
            identity = Identity.generate("carol"),
            transports = listOf(
                InterceptingTransport(FakeTransport("lora", 200, medium, "carol")) { data ->
                    if (!isAck(data)) {
                        false
                    } else {
                        heard.add(data)
                        true // the ACK is lost on the air
                    }
                },
            ),
        )
        medium.link("bob", "carol")
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        var result: DeliveryResult? = null
        val sender = Thread {
            result = alice.sendTextReliable(
                carol.nodeId, text, maxAttempts = 2, ackWaitS = 2.0,
            ).second
        }
        sender.start()
        // The destination delivered the packet and signed a
        // complete ACK; only its trip back is in question.
        var genuine: Ack? = null
        val deadline = System.currentTimeMillis() + 10_000
        while (genuine == null && System.currentTimeMillis() < deadline) {
            genuine = heard.map { decodeAck(it) }.firstOrNull { it.isComplete() }
            if (genuine == null) Thread.sleep(10)
        }
        assertNotNull(genuine)
        assertEquals(listOf(text), carol.inbox.map { it.payload["text"] })
        assertTrue(genuine!!.verify(carol.nodeId))
        assertTrue(genuine.ttl > 1)
        val bobTransport = bob.transports[0] as FakeTransport
        assertEquals(0, bobTransport.ackBroadcastCalls)
        assertEquals(0, bobTransport.ackUnicastCalls)
        // The exact signed fields at TTL 1 first: the relay emits
        // nothing, and must remember nothing either.
        assertEquals("ack", bob.receive(encodeAck(genuine.copy(ttl = 1))))
        assertEquals(0, bobTransport.ackBroadcastCalls)
        assertEquals(0, bobTransport.ackUnicastCalls)
        // The healthy copy is forwarded exactly once, and a repeat
        // of it deduplicates as before.
        assertEquals("ack", bob.receive(encodeAck(genuine)))
        assertEquals(1, bobTransport.ackBroadcastCalls)
        assertEquals(0, bobTransport.ackUnicastCalls)
        assertEquals("ack", bob.receive(encodeAck(genuine)))
        assertEquals(1, bobTransport.ackBroadcastCalls)
        assertEquals(0, bobTransport.ackUnicastCalls)
        // The sender learned of the delivery from that one forward:
        // confirmed on the first attempt, nothing retransmitted.
        sender.join(10_000)
        assertFalse(sender.isAlive)
        val outcome = result!!
        assertTrue(outcome.delivered)
        assertEquals(1, outcome.attempts)
        assertEquals(6, outcome.fragmentsSent)
        alice.stop()
        bob.stop()
        carol.stop()
    }

    @Test
    fun `origin stops ack of best-effort packet`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedLoraNode("alice", medium, clock, "bob")
        val bob = routedLoraNode("bob", medium, clock, "alice", "carol")
        val carol = routedLoraNode("carol", medium, clock, "bob")
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        val packet = alice.sendText(carol.nodeId, text)
        assertTrue(carol.inbox.any { it.packetId == packet.packetId })
        assertEquals(text, carol.inbox.first { it.packetId == packet.packetId }.payload["text"])
        // 6 ACKs (one per fragment) x 2 hops, all unicast — in
        // particular, Alice broadcast none of them onward: the origin
        // is the ACKs' final recipient even for a best-effort packet
        // with no tracker entry.
        val nodes = mapOf("alice" to alice, "bob" to bob, "carol" to carol)
        assertEquals(12, ackUnicasts(nodes))
        assertEquals(0, ackBroadcasts(nodes))
    }

    @Test
    fun `ack for other destination is relayed not eaten`() {
        // A packet_id is only unique per origin, but the sent table
        // keyed on the id alone: a node that had sent a packet with
        // id X ate every ACK naming X — including the genuine ACK,
        // signed by a different destination, for another origin's
        // packet reusing X. That sender then reported failure for a
        // delivered message. Now an ACK whose signer is not a
        // destination this node sent X to is relayed like any other.
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedLoraNode("alice", medium, clock, "bob")
        routedLoraNode("bob", medium, clock, "alice", "carol")
        val carol = routedLoraNode("carol", medium, clock, "bob", "dave")
        val dave = routedLoraNode("dave", medium, clock, "carol")
        // Alice sent a packet to Dave best-effort; Carol's ACK
        // answers another origin's packet reusing that id for Carol.
        val packet = alice.sendText(dave.nodeId, "hello dave")
        val aliceTransport = alice.transports[0] as FakeTransport
        aliceTransport.resetCounters()
        val ack = Ack(packet.packetId, 6, (0 until 6).toSet()).sign(
            carol.identity.signingKeyPair.private,
            carol.identity.publicKeyBytes,
        )
        assertEquals("ack", alice.receive(encodeAck(ack)))
        // Relayed onward, not eaten at Alice.
        assertTrue(aliceTransport.ackBroadcastCalls >= 1)
        // An ACK signed by Dave, the destination Alice actually
        // sent the packet to, still ends at Alice.
        aliceTransport.resetCounters()
        val own = Ack(packet.packetId, 6, (0 until 6).toSet()).sign(
            dave.identity.signingKeyPair.private,
            dave.identity.publicKeyBytes,
        )
        assertEquals("ack", alice.receive(encodeAck(own)))
        assertEquals(0, aliceTransport.ackBroadcastCalls)
        assertEquals(0, aliceTransport.ackUnicastCalls)
    }

    @Test
    fun `completed id does not swallow fragment for other destination`() {
        // Bob completed packet X addressed to Bob. A fragment of a
        // different packet reusing X, addressed to Carol, then
        // arrived at Bob to be relayed — but the completed table
        // keyed on the id alone, so Bob signed a complete ACK it had
        // no right to sign and swallowed every fragment. Now the
        // fragment enters reassembly and Bob signs no ACK for it.
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedLoraNode("alice", medium, clock, "bob")
        val bob = routedLoraNode("bob", medium, clock, "alice", "carol")
        val carol = routedLoraNode("carol", medium, clock, "bob")
        val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments
        val (packet, result) = alice.sendTextReliable(bob.nodeId, text)
        assertTrue(result.delivered)
        val bobTransport = bob.transports[0] as FakeTransport
        bobTransport.resetCounters()
        val relayed = encodeFragment(
            Fragment(packet.packetId, 0, 6, "hello".toByteArray(), destination = carol.nodeId, ttl = 5),
        )
        assertEquals("fragment", bob.receive(relayed, alice.nodeId))
        assertEquals(0, bobTransport.ackBroadcastCalls)
        assertEquals(0, bobTransport.ackUnicastCalls)
        // A duplicate fragment of the packet Bob actually
        // completed, addressed to Bob, still draws the full ACK.
        val duplicate = encodeFragment(
            Fragment(packet.packetId, 0, 6, "hello".toByteArray(), destination = bob.nodeId, ttl = 5),
        )
        assertEquals("fragment", bob.receive(duplicate, alice.nodeId))
        assertTrue(bobTransport.ackBroadcastCalls + bobTransport.ackUnicastCalls >= 1)
    }

    @Test
    fun `update from non-neighbor is ignored`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice")
        val mallory = routedNode("mallory", medium, clock, "alice")
        converge(listOf(alice, bob))
        val ghost = Identity.generate("Ghost").nodeId // a destination Alice never heard of
        // Mallory never beaconed: Alice does not know it as a neighbor,
        // so its route update is ignored even though it is signed.
        assertEquals(
            "route-update",
            alice.receive(encodeRouteUpdate(signedUpdate(mallory.identity, listOf(RouteEntry(ghost, 0, 1))))),
        )
        assertNull(alice.routes.lookup(ghost))
        // Once Mallory beacons, the same update is accepted: neighbor
        // trust is the boundary (a malicious neighbor can lie about
        // routes, like in Babel).
        mallory.sendBeacon()
        assertEquals(
            "route-update",
            alice.receive(encodeRouteUpdate(signedUpdate(mallory.identity, listOf(RouteEntry(ghost, 0, 1))))),
        )
        val route = alice.routes.lookup(ghost)
        assertNotNull(route)
        assertEquals(mallory.nodeId, route!!.nextHop)
    }

    @Test
    fun `forged update is ignored`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice")
        val mallory = routedNode("mallory", medium, clock, "alice")
        converge(listOf(alice, bob))
        mallory.sendBeacon()
        // Mallory takes Bob's genuine update, changes the metric, and
        // re-sends it without re-signing: the signature no longer
        // matches, so Alice keeps its direct route to Bob untouched.
        val genuine = signedUpdate(bob.identity, listOf(RouteEntry(bob.nodeId, 0, 1)))
        val forged = RouteUpdate(
            signerPubkey = genuine.signerPubkey,
            entries = listOf(RouteEntry(bob.nodeId, 9999, 1)),
            signature = genuine.signature,
        )
        assertEquals("route-update", alice.receive(encodeRouteUpdate(forged)))
        val route = alice.routes.lookup(bob.nodeId)
        assertNotNull(route)
        assertEquals(bob.nodeId, route!!.nextHop)
        assertEquals(LINK_COST, route.metric)
        // ... and signing with the attacker's own key while claiming
        // to be Bob fails the same way (the key does not hash to Bob's node_id).
        val impersonating = RouteUpdate(
            signerPubkey = mallory.identity.publicKeyBytes,
            entries = listOf(RouteEntry(bob.nodeId, 0, 1)),
        ).sign(mallory.identity.signingKeyPair.private, mallory.identity.publicKeyBytes)
        assertFalse(impersonating.verify(bob.nodeId))
    }

    @Test
    fun `broadcast still floods with routes known`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice", "carol")
        val carol = routedNode("carol", medium, clock, "bob")
        converge(listOf(alice, bob, carol))
        val packet = alice.sendSos("SOS! Need help.")
        assertTrue(bob.inbox.any { it.packetId == packet.packetId })
        assertTrue(carol.inbox.any { it.packetId == packet.packetId })
    }

    @Test
    fun `neighbor loss retracts routes downstream`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice", "carol")
        val carol = routedNode("carol", medium, clock, "bob", "dave")
        val dave = routedNode("dave", medium, clock, "carol")
        converge(listOf(alice, bob, carol, dave))
        assertEquals(bob.nodeId, alice.routes.lookup(dave.nodeId)!!.nextHop)
        assertEquals(carol.nodeId, bob.routes.lookup(dave.nodeId)!!.nextHop)
        // Dave goes silent. Alice, Bob and Carol keep beaconing and
        // advertising (like the real beacon thread does), so only Dave
        // expires: after 90 s of silence, Carol prunes it — and
        // retracts Dave, so Bob and Alice drop their routes at once
        // (Bob's direct route to Carol itself is untouched: the
        // retraction only concerns the path through Carol).
        repeat(4) {
            clock.advance(25_000)
            for (node in listOf(alice, bob, carol)) {
                node.sendBeacon()
                node.advertiseRoutes()
            }
        }
        assertNull(carol.routes.lookup(dave.nodeId))
        assertNull(bob.routes.lookup(dave.nodeId))
        assertNull(alice.routes.lookup(dave.nodeId))
        assertNotNull(bob.routes.lookup(carol.nodeId))
        assertEquals(carol.nodeId, bob.routes.lookup(carol.nodeId)!!.nextHop)
        // ... and a message to Dave now floods (no route) instead of
        // dying silently at a dead next hop: Dave still receives it,
        // through Bob and Carol relaying.
        val packet = alice.sendText(dave.nodeId, "Dave, are you there?")
        assertTrue(dave.inbox.any { it.packetId == packet.packetId })
    }

    @Test
    fun `revoked node cannot advertise routes`() {
        val medium = FakeMedium()
        val clock = FakeClockMs()
        val alice = routedNode("alice", medium, clock, "bob")
        val bob = routedNode("bob", medium, clock, "alice")
        converge(listOf(alice, bob))
        bob.revokeSelf("compromised")
        assertThrows<IllegalStateException> { bob.advertiseRoutes() }
        // ... and Alice ignores a route update from the revoked key.
        val ghost = Identity.generate("Ghost").nodeId
        assertEquals(
            "route-update",
            alice.receive(encodeRouteUpdate(signedUpdate(bob.identity, listOf(RouteEntry(ghost, 0, 1))))),
        )
        assertNull(alice.routes.lookup(ghost))
    }

    @Test
    fun `a transport that throws on transmit does not block the other radio`() {
        // A radio can start healthy and start throwing later — its
        // permission revoked in Settings mid-test, or the Bluetooth
        // stack dying under it. The throw must count as a refusal:
        // before this, it escaped transmit(), the surviving radio
        // was never attempted, the send failed on screen, and on
        // the relay path it crashed the receiving thread.
        val medium = FakeMedium()
        val throwing = ThrowingTransport("ble")
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(
                throwing,
                FakeTransport("wifi-direct", 1_000_000, medium, "alice"),
            ),
        )
        val bob = wifiNode("bob", medium, "alice")
        medium.link("alice", "bob")
        val packet = alice.sendText(bob.nodeId, "hello over the surviving radio")
        assertTrue(throwing.broadcastAttempts > 0)
        assertTrue(bob.inbox.any { it.packetId == packet.packetId })
        // Beacons ride broadcastRaw, not transmit: same isolation.
        alice.sendBeacon()
        assertTrue(bob.presence.all().any { it.nodeId == alice.nodeId })
    }

    @Test
    fun `when every transport throws the packet is stored not lost`() {
        // Reached nobody (every radio threw): the origin stores the
        // packet for store-and-forward instead of the exception
        // eating it before the store ever saw it.
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(ThrowingTransport("ble")),
        )
        val packet = alice.sendText("f".repeat(64), "anyone out there?")
        assertEquals(1, alice.store.size())
        assertTrue(packet.packetId in alice.store)
    }

    @Test
    fun `inbox is capped oldest first and drops are counted`() {
        // The inbox was the one uncapped table in the node: a long
        // test (or many fake identities under the per-origin rate
        // limit) grew it without bound, and the field-test screen
        // copies it every 2 s. Past the cap the oldest are dropped
        // and counted; the newest stay, and onMessage still fires
        // for every delivery.
        assertEquals(1000, MAX_INBOX_MESSAGES)
        val medium = FakeMedium()
        val delivered = mutableListOf<String>()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "alice")),
        )
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            onMessage = { delivered.add(it.packetId) },
            maxInboxMessages = 3,
        )
        medium.link("alice", "bob")
        val sent = (0 until 5).map { alice.sendText(bob.nodeId, "msg $it") }
        assertEquals(sent.drop(2).map { it.packetId }, bob.inbox.map { it.packetId })
        assertEquals(2, bob.inboxDropped)
        assertEquals(sent.map { it.packetId }, delivered)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxInboxMessages = 0)
        }
        alice.stop()
        bob.stop()
    }

    @Test
    fun `inbox byte budget evicts oldest past the byte cap`() {
        // The count cap alone allows 1000 x 1 MB retained packets;
        // the byte budget bounds the total encoded size. The cap
        // here is sized from a measured encoded packet (a probe
        // delivery of the same text length), not from a replicated
        // size formula: two such packets fit, three do not.
        assertEquals(8_000_000, MAX_INBOX_BYTES)
        val text = { marker: String -> marker + "x".repeat(5000) }
        val probeMedium = FakeMedium()
        val probeAlice = MeshNode(
            identity = Identity.generate("probe-alice"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, probeMedium, "probe-alice"),
            ),
        )
        val probeBob = MeshNode(
            identity = Identity.generate("probe-bob"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, probeMedium, "probe-bob"),
            ),
        )
        probeMedium.link("probe-alice", "probe-bob")
        probeAlice.sendText(probeBob.nodeId, text("p"))
        val measuredBytes = probeBob.inbox.single().toCbor().size
        probeAlice.stop()
        probeBob.stop()

        val medium = FakeMedium()
        val delivered = mutableListOf<String>()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "alice")),
        )
        val byteCap = measuredBytes * 2 + measuredBytes / 2
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            onMessage = { delivered.add(it.packetId) },
            maxInboxBytes = byteCap,
        )
        medium.link("alice", "bob")
        val sent = listOf("a", "b", "c").map { alice.sendText(bob.nodeId, text(it)) }
        assertEquals(sent.drop(1).map { it.packetId }, bob.inbox.map { it.packetId })
        assertEquals(1, bob.inboxDropped)
        assertTrue(bob.inboxBytes <= byteCap)
        assertEquals(bob.inbox.sumOf { it.toCbor().size }, bob.inboxBytes)
        assertEquals(sent.map { it.packetId }, delivered)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `inbox byte budget keeps a single packet larger than the cap`() {
        // The just-delivered newest is never evicted by the byte
        // cap: with a budget smaller than one packet, the inbox
        // holds that one packet (over budget, not counted dropped),
        // and the next delivery replaces it instead of emptying
        // the inbox.
        val medium = FakeMedium()
        val delivered = mutableListOf<String>()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "alice")),
        )
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, "bob")),
            onMessage = { delivered.add(it.packetId) },
            maxInboxBytes = 1,
        )
        medium.link("alice", "bob")
        val first = alice.sendText(bob.nodeId, "a".repeat(5000))
        assertEquals(listOf(first.packetId), bob.inbox.map { it.packetId })
        assertEquals(0, bob.inboxDropped)
        assertEquals(bob.inbox.single().toCbor().size, bob.inboxBytes)
        assertTrue(bob.inboxBytes > bob.maxInboxBytes)
        val second = alice.sendText(bob.nodeId, "b".repeat(5000))
        assertEquals(listOf(second.packetId), bob.inbox.map { it.packetId })
        assertEquals(1, bob.inboxDropped)
        assertEquals(bob.inbox.single().toCbor().size, bob.inboxBytes)
        assertEquals(listOf(first.packetId, second.packetId), delivered)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `inbox byte budget rejects a non-positive cap`() {
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxInboxBytes = 0)
        }
        val node = MeshNode(identity = Identity.generate("dave"))
        assertEquals(MAX_INBOX_BYTES, node.maxInboxBytes)
        assertEquals(0, node.inboxBytes)
        node.stop()
    }

    @Test
    fun `last ack sent is capped and cleared on completion`() {
        // The partial-ACK bitmap table was unbounded: an entry was
        // dropped only on a reset ACK, so every fragmented packet
        // addressed here — completed or never completed (its
        // reassembly expires after 60 s, the bitmap entry did not)
        // — left one entry behind for the whole run. Now completion
        // drops the entry and incomplete packets are capped
        // oldest-first.
        assertEquals(256, MAX_LAST_ACK_SENT)
        val medium = FakeMedium()
        val alice = loraNode("alice", medium, "bob")
        val bob = loraNode("bob", medium, "alice")
        val (_, result) = alice.sendTextReliable(bob.nodeId, "abcdefghij".repeat(50))
        assertTrue(result.delivered)
        assertEquals(0, bob.lastAckSentCount)
        val capped = MeshNode(
            identity = Identity.generate("carol"),
            maxLastAckSent = 3,
        )
        for (i in 0 until 5) {
            capped.receive(
                encodeFragment(
                    Fragment(
                        packetId = "%032x".format(i),
                        index = 0,
                        total = 2,
                        data = "data".toByteArray(),
                        destination = capped.nodeId,
                    ),
                ),
            )
        }
        assertEquals(3, capped.lastAckSentCount)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("dave"), maxLastAckSent = 0)
        }
        alice.stop()
        bob.stop()
        capped.stop()
    }

    @Test
    fun `dedup remember caps are constructor options`() {
        // The six dedup/remember tables were hardcoded in every
        // node; they are now validated constructor options with
        // the same defaults, readable on the node (mirrors the
        // Python max_* options, the JavaScript camelCase options
        // and the Rust NodeOptions).
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(256, defaults.maxCompletedFragments)
        assertEquals(256, defaults.maxSeenRotations)
        assertEquals(256, defaults.maxSeenRevocations)
        assertEquals(256, defaults.maxAckBreadcrumbs)
        assertEquals(1000, defaults.maxSentPackets)
        assertEquals(1000, defaults.maxSeenAcks)
        defaults.stop()
        for (bad in listOf(0, -1)) {
            assertThrows<IllegalArgumentException> {
                MeshNode(Identity.generate("bad"), maxCompletedFragments = bad)
            }
            assertThrows<IllegalArgumentException> {
                MeshNode(Identity.generate("bad"), maxSeenRotations = bad)
            }
            assertThrows<IllegalArgumentException> {
                MeshNode(Identity.generate("bad"), maxSeenRevocations = bad)
            }
            assertThrows<IllegalArgumentException> {
                MeshNode(Identity.generate("bad"), maxAckBreadcrumbs = bad)
            }
            assertThrows<IllegalArgumentException> {
                MeshNode(Identity.generate("bad"), maxSentPackets = bad)
            }
            assertThrows<IllegalArgumentException> {
                MeshNode(Identity.generate("bad"), maxSeenAcks = bad)
            }
        }
        val capped = MeshNode(
            identity = Identity.generate("capped"),
            maxCompletedFragments = 11,
            maxSeenRotations = 12,
            maxSeenRevocations = 13,
            maxAckBreadcrumbs = 14,
            maxSentPackets = 2,
            maxSeenAcks = 16,
        )
        assertEquals(11, capped.maxCompletedFragments)
        assertEquals(12, capped.maxSeenRotations)
        assertEquals(13, capped.maxSeenRevocations)
        assertEquals(14, capped.maxAckBreadcrumbs)
        assertEquals(2, capped.maxSentPackets)
        assertEquals(16, capped.maxSeenAcks)
        // The sent-packets cap is enforced oldest-first via sendText.
        repeat(3) { capped.sendText("ee".repeat(32), "msg $it") }
        assertEquals(2, capped.sentPacketCount)
        capped.stop()
    }

    @Test
    fun `packet-heard neighbor expires by silence`() {
        // A neighbor learned from a packet alone (no beacon) used
        // to stay "current" forever: it was in neither the presence
        // table nor any expiry, so the queued-send retry and the
        // reached-neighbors approximation kept treating a long-gone
        // peer as in range. It now expires on the same silence
        // horizon as a beacon neighbor, and speaking again
        // re-teaches it.
        assertEquals(256, MAX_HEARD_NEIGHBORS)
        var nowMs = 1_000_000L
        val alice = MeshNode(identity = Identity.generate("alice"))
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            presence = NeighborTable(
                beaconIntervalS = 10.0, missedIntervals = 3,
                clock = { nowMs },
            ),
        )
        val packet = alice.sendText(bob.nodeId, "hi, no beacon")
        bob.receive(packet.toJsonBytes(), fromNode = alice.nodeId)
        assertTrue(alice.nodeId in bob.neighbors)
        assertFalse(alice.nodeId in bob.presence)
        nowMs += 20_000
        assertEquals(emptyList<String>(), bob.pruneNeighbors())
        assertTrue(alice.nodeId in bob.neighbors)
        nowMs += 11_000
        assertEquals(listOf(alice.nodeId), bob.pruneNeighbors())
        assertFalse(alice.nodeId in bob.neighbors)
        bob.receive(packet.toJsonBytes(), fromNode = alice.nodeId)
        assertTrue(alice.nodeId in bob.neighbors)
        nowMs += 20_000
        assertEquals(emptyList<String>(), bob.pruneNeighbors())
        assertTrue(alice.nodeId in bob.neighbors)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `packet-heard neighbors are capped oldest silent first`() {
        // Distinct packet senders with no beacons grew the neighbor
        // set without bound (many fake identities, one valid packet
        // each). Past the cap the longest-silent sender is
        // forgotten; a sender that speaks again refreshes its place.
        val alice = MeshNode(identity = Identity.generate("alice"))
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            maxHeardNeighbors = 3,
        )
        val packet = alice.sendText(bob.nodeId, "hi")
        val senders = (0 until 5).map { "%064x".format(it) }
        for (sender in senders) {
            bob.receive(packet.toJsonBytes(), fromNode = sender)
        }
        assertEquals(senders.drop(2).toSet(), bob.neighbors)
        bob.receive(packet.toJsonBytes(), fromNode = senders[2])
        val extra = "%064x".format(99)
        bob.receive(packet.toJsonBytes(), fromNode = extra)
        assertEquals(setOf(senders[2], senders[4], extra), bob.neighbors)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxHeardNeighbors = 0)
        }
        alice.stop()
        bob.stop()
    }

    @Test
    fun `node is never its own neighbor`() {
        // A relayed copy of this node's own packet, or an echoed
        // copy of its own beacon, must not list it as its own
        // neighbor.
        val alice = MeshNode(identity = Identity.generate("alice"))
        val packet = alice.sendText(alice.nodeId, "to myself")
        alice.receive(packet.toJsonBytes(), fromNode = alice.nodeId)
        assertFalse(alice.nodeId in alice.neighbors)
        val beacon = alice.sendBeacon()
        alice.receive(beacon.toBytes())
        assertFalse(alice.nodeId in alice.neighbors)
        assertFalse(alice.nodeId in alice.presence)
        alice.stop()
    }

    @Test
    fun `trust API delivers then drops, invalid key rejected`() {
        // Mirrors the Rust node's trust_official_key semantics:
        // idempotent trust, harmless removal, 32-byte keys only.
        val medium = FakeMedium()
        val official = wifiNode("official", medium, "b")
        val b = wifiNode("b", medium, "official")
        assertFalse(b.isTrustedOfficial(official.identity.publicKeyBytes))
        b.trustOfficialKey(official.identity.publicKeyBytes)
        b.trustOfficialKey(official.identity.publicKeyBytes) // idempotent
        assertTrue(b.isTrustedOfficial(official.identity.publicKeyBytes))
        // allTrustedOfficialKeys: sorted raw-key snapshot, once.
        val snapshot = b.allTrustedOfficialKeys()
        assertEquals(1, snapshot.size)
        assertTrue(snapshot[0].contentEquals(official.identity.publicKeyBytes))
        snapshot[0][0] = (snapshot[0][0] + 1).toByte() // copy, not live
        assertTrue(b.isTrustedOfficial(official.identity.publicKeyBytes))
        official.sendOfficialAnnouncement("Shelter open at the gym.")
        assertEquals(1, b.inbox.size)
        b.removeTrustedOfficialKey(official.identity.publicKeyBytes)
        assertFalse(b.isTrustedOfficial(official.identity.publicKeyBytes))
        assertEquals(emptyList<ByteArray>(), b.allTrustedOfficialKeys())
        official.sendOfficialAnnouncement("Shelter closed.")
        assertEquals(1, b.inbox.size)
        assertEquals(1, b.officialDropped)
        b.removeTrustedOfficialKey(ByteArray(32) { 1 }) // never trusted
        assertThrows<IllegalArgumentException> { b.trustOfficialKey(ByteArray(31)) }
        assertFalse(b.isRevoked(official.nodeId))
        assertNull(b.linkQuality("0".repeat(64))) // unknown neighbor
        assertTrue(b.revokeLocal(official.nodeId))
        assertTrue(b.isRevoked(official.nodeId))
        official.stop()
        b.stop()
    }

    @Test
    fun `routeTo public query mirrors the Rust node`() {
        val medium = FakeMedium()
        val a = wifiNode("a", medium, "b")
        val b = wifiNode("b", medium, "a")
        assertNull(a.routeTo(b.nodeId)) // nothing learned yet
        assertNull(a.routeTo(a.nodeId)) // no route to self
        assertNull(a.routeTo("*")) // broadcasts never route
        a.sendBeacon()
        b.sendBeacon()
        a.advertiseRoutes()
        b.advertiseRoutes()
        val route = a.routeTo(b.nodeId)
        assertEquals(b.nodeId, route?.destination)
        assertEquals(b.nodeId, route?.nextHop)
        assertNull(a.routeTo("0".repeat(64)))
        // allRoutes: the whole live table, sorted by destination.
        val snapshot = a.allRoutes()
        assertEquals(snapshot.map { it.destination }.sorted(), snapshot.map { it.destination })
        assertTrue(snapshot.any { it.destination == b.nodeId })
        // ownSeqno: advertised with the node's own route at metric
        // 0, so the route a peer learned to b carries b's value.
        assertEquals(1, b.ownSeqno)
        assertEquals(b.ownSeqno, route?.seqno)
        b.routes.bumpOwnSeqno() // origin overrides stale self-info
        assertEquals(2, b.ownSeqno)
        b.advertiseRoutes()
        assertEquals(2, a.routeTo(b.nodeId)?.seqno) // newer wins
        // signingPubkey/encryptionPubkey: the node's own raw keys —
        // nodeId derives from the signing key, and the encryption
        // key is exactly what a peer learned from b's beacon.
        assertEquals(32, b.signingPubkey.size)
        assertEquals(32, b.encryptionPubkey.size)
        assertEquals(b.nodeId, Crypto.nodeIdFromPublicKey(b.signingPubkey))
        assertTrue(
            a.knownEncryptionKey(b.nodeId)
                ?.contentEquals(b.encryptionPubkey) == true,
        )
        // A copy: mutating the handed-out array changes nothing.
        b.signingPubkey[0] = (b.signingPubkey[0] + 1).toByte()
        assertEquals(b.nodeId, Crypto.nodeIdFromPublicKey(b.signingPubkey))
        val oldSigning = b.signingPubkey
        b.rotateIdentity()
        assertFalse(oldSigning.contentEquals(b.signingPubkey))
        assertEquals(b.nodeId, Crypto.nodeIdFromPublicKey(b.signingPubkey))
        a.stop()
        b.stop()
    }

    @Test
    fun `identity state queries mirror the Rust node`() {
        val medium = FakeMedium()
        val a = wifiNode("a", medium, "b")
        val b = wifiNode("b", medium, "a")
        assertFalse(b.isRevokedSelf)
        assertEquals(emptyList<String>(), b.oldNodeIds)
        assertEquals(emptyList<RotationAnnouncement>(), b.rotationHistory)
        assertNull(b.rotationFor(b.nodeId))
        assertNull(b.revocationFor(b.nodeId))

        val firstId = b.nodeId
        val announcement = b.rotateIdentity()
        assertEquals(listOf(firstId), b.oldNodeIds)
        assertEquals(listOf(announcement), b.rotationHistory)
        assertEquals(b.nodeId, b.rotationFor(firstId))
        // A peer that heard the announcement answers the same query.
        assertEquals(b.nodeId, a.rotationFor(firstId))
        assertEquals(emptyList<String>(), a.oldNodeIds) // own only

        val secondId = b.nodeId
        b.rotateIdentity()
        assertEquals(listOf(firstId, secondId), b.oldNodeIds) // order
        assertEquals(2, b.rotationHistory.size)

        // A local block is not a signed revocation.
        val c = wifiNode("c", medium, "a")
        assertTrue(a.revokeLocal(c.nodeId))
        assertNull(a.revocationFor(c.nodeId))

        val revocation = b.revokeSelf("compromised")
        assertTrue(b.isRevokedSelf)
        assertEquals(revocation, b.revocationFor(b.nodeId))
        assertEquals("compromised", a.revocationFor(b.nodeId)?.reason)
        a.stop()
        b.stop()
        c.stop()
    }

    @Test
    fun `key registry caps are constructor options`() {
        // The Kotlin node created its key registry with the default
        // caps and offered no way to shrink them, unlike the
        // JavaScript and Rust nodes (and Python, via its injected
        // registry): a small-memory deployment could not bound the
        // registry, and a test could not reach eviction without
        // flooding a thousand entries.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_MAX_ROTATIONS, defaults.maxRotations)
        assertEquals(DEFAULT_MAX_REVOCATIONS, defaults.maxRevocations)
        assertEquals(1024, defaults.maxRotations)
        assertEquals(1024, defaults.maxRevocations)
        assertEquals(DEFAULT_MAX_ROTATIONS, defaults.keyRegistry.maxRotations)
        assertEquals(DEFAULT_MAX_REVOCATIONS, defaults.keyRegistry.maxRevocations)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxRotations = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxRotations = -1)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxRevocations = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxRevocations = -1)
        }
        // A one-entry registry forgets the oldest announcement: the
        // first retired address stops resolving, the second still
        // does. Same for revocations: only the newest dead key is
        // remembered.
        val a = MeshNode(
            identity = Identity.generate("a"),
            maxRotations = 1,
            maxRevocations = 1,
        )
        val b = MeshNode(identity = Identity.generate("b"))
        val c = MeshNode(identity = Identity.generate("c"))
        val bOld = b.nodeId
        assertEquals("rotation", a.receive(b.rotateIdentity().toBytes()))
        assertEquals(b.nodeId, a.resolve(bOld))
        val cOld = c.nodeId
        assertEquals("rotation", a.receive(c.rotateIdentity().toBytes()))
        assertEquals(bOld, a.resolve(bOld)) // evicted, as after expiry
        assertEquals(c.nodeId, a.resolve(cOld))
        assertEquals("revocation", a.receive(b.revokeSelf().toBytes()))
        assertTrue(a.isRevoked(b.nodeId))
        assertEquals("revocation", a.receive(c.revokeSelf().toBytes()))
        assertFalse(a.isRevoked(b.nodeId)) // evicted
        assertTrue(a.isRevoked(c.nodeId))
        defaults.stop()
        a.stop()
        b.stop()
        c.stop()
    }

    @Test
    fun `neighbor cap is a constructor option`() {
        // The beacon-neighbor cap was only reachable by injecting
        // a whole NeighborTable, unlike the JavaScript/Rust node
        // options (maxNeighbors / NodeOptions.max_neighbors) and
        // the other caps here: a small-memory deployment could not
        // shrink it via the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_MAX_NEIGHBORS, defaults.maxNeighbors)
        assertEquals(256, defaults.maxNeighbors)
        assertEquals(DEFAULT_MAX_NEIGHBORS, defaults.presence.maxNeighbors)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxNeighbors = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxNeighbors = -1)
        }
        // With an injected table the cap belongs on that table:
        // passing both is refused instead of one silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                presence = NeighborTable(maxNeighbors = 2),
                maxNeighbors = 1,
            )
        }
        // An injected table keeps its own cap, and the node
        // reports it.
        val injected = MeshNode(
            identity = Identity.generate("injected"),
            presence = NeighborTable(maxNeighbors = 2),
        )
        assertEquals(2, injected.maxNeighbors)
        // A one-neighbor table takes the first beacon and refuses
        // the second distinct neighbor (table-full): it never
        // appears as a neighbor here.
        val node = MeshNode(
            identity = Identity.generate("a"),
            maxNeighbors = 1,
        )
        assertEquals(1, node.maxNeighbors)
        assertEquals(1, node.presence.maxNeighbors)
        val first = Identity.generate("first")
        val second = Identity.generate("second")
        assertEquals("beacon", node.receive(Beacon.create(first, 1).toBytes()))
        assertTrue(first.nodeId in node.presence)
        assertEquals("beacon", node.receive(Beacon.create(second, 1).toBytes()))
        assertFalse(second.nodeId in node.presence)
        assertEquals(
            listOf(first.nodeId),
            node.neighborInfos().map { it.nodeId },
        )
        defaults.stop()
        injected.stop()
        node.stop()
    }

    @Test
    fun `route table caps are constructor options`() {
        // The route-table caps were only reachable by injecting a
        // whole RouteTable, unlike the JavaScript/Rust node
        // options (maxRoutes/maxSeenDestinations /
        // NodeOptions.max_routes/max_seen_destinations) and the
        // other caps here: a small-memory deployment could not
        // shrink them via the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_MAX_ROUTES, defaults.maxRoutes)
        assertEquals(DEFAULT_MAX_SEEN_DESTINATIONS, defaults.maxSeenDestinations)
        assertEquals(1024, defaults.maxRoutes)
        assertEquals(1024, defaults.maxSeenDestinations)
        assertEquals(DEFAULT_MAX_ROUTES, defaults.routes.maxRoutes)
        assertEquals(
            DEFAULT_MAX_SEEN_DESTINATIONS,
            defaults.routes.maxSeenDestinations,
        )
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxRoutes = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxRoutes = -1)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                maxSeenDestinations = 0,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                maxSeenDestinations = -1,
            )
        }
        // With an injected table the caps belong on that table:
        // passing both is refused instead of one silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                routeTable = RouteTable("self", maxRoutes = 2),
                maxRoutes = 1,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                routeTable = RouteTable("self", maxSeenDestinations = 2),
                maxSeenDestinations = 1,
            )
        }
        // An injected table keeps its own caps, and the node
        // reports them.
        val injectedId = Identity.generate("injected")
        val injected = MeshNode(
            identity = injectedId,
            routeTable = RouteTable(
                injectedId.nodeId,
                maxRoutes = 2,
                maxSeenDestinations = 3,
            ),
        )
        assertEquals(2, injected.maxRoutes)
        assertEquals(3, injected.maxSeenDestinations)
        // A one-route table takes the first destination and
        // refuses the second distinct one (table-full).
        val node = MeshNode(
            identity = Identity.generate("a"),
            maxRoutes = 1,
        )
        assertEquals(1, node.maxRoutes)
        assertEquals(1, node.routes.maxRoutes)
        assertEquals("accepted", node.routes.update("d1", "n", 1, 0))
        assertEquals("rejected", node.routes.update("d2", "n", 1, 0))
        assertNotNull(node.routeTo("d1"))
        assertNull(node.routeTo("d2"))
        // A one-entry source table forgets the oldest retraction:
        // only the newest generation is remembered.
        val seen = MeshNode(
            identity = Identity.generate("b"),
            maxSeenDestinations = 1,
        )
        assertEquals(1, seen.maxSeenDestinations)
        assertEquals(
            "ignored",
            seen.routes.update("r1", "n", 1, INFINITY_METRIC),
        )
        assertEquals(
            "ignored",
            seen.routes.update("r2", "n", 1, INFINITY_METRIC),
        )
        assertNull(seen.routes.seenSeqno("r1"))
        assertEquals(1, seen.routes.seenSeqno("r2"))
        defaults.stop()
        injected.stop()
        node.stop()
        seen.stop()
    }

    @Test
    fun `rate limit parameters are constructor options`() {
        // The per-origin rate-limiter parameters were node
        // options in the JavaScript and Rust nodes
        // (rateLimitPackets/rateLimitWindowMs/rateLimitBlockMs/
        // rateLimitMaxTrackedOrigins and NodeOptions.rate_limit_*)
        // but only reachable by injecting a whole RateLimiter
        // here and in Python: a deployment could not tune the
        // DoS budget via the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_MAX_PACKETS_PER_ORIGIN, defaults.rateLimitPackets)
        assertEquals(30, defaults.rateLimitPackets)
        assertEquals(DEFAULT_RATE_WINDOW_MS, defaults.rateLimitWindowMs)
        assertEquals(60_000L, defaults.rateLimitWindowMs)
        assertEquals(DEFAULT_RATE_BLOCK_MS, defaults.rateLimitBlockMs)
        assertEquals(300_000L, defaults.rateLimitBlockMs)
        assertEquals(
            DEFAULT_MAX_TRACKED_SENDERS,
            defaults.rateLimitMaxTrackedOrigins,
        )
        assertEquals(1024, defaults.rateLimitMaxTrackedOrigins)
        assertTrue(defaults.rateLimiter === defaults.router.rateLimiter)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), rateLimitPackets = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), rateLimitWindowMs = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), rateLimitBlockMs = -1)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                rateLimitMaxTrackedOrigins = 0,
            )
        }
        // With an injected limiter the parameters belong on
        // that limiter: passing both is refused instead of one
        // silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                rateLimiter = RateLimiter(maxPackets = 2),
                rateLimitPackets = 1,
            )
        }
        // A zero block is allowed, as in the limiter itself.
        val zeroBlock = MeshNode(
            identity = Identity.generate("carol"),
            rateLimitBlockMs = 0,
        )
        assertEquals(0L, zeroBlock.rateLimitBlockMs)
        zeroBlock.stop()
        // An injected limiter keeps its own parameters, and
        // the node reports them.
        val injected = MeshNode(
            identity = Identity.generate("injected"),
            rateLimiter = RateLimiter(
                maxPackets = 2,
                windowMs = 10_000,
                blockMs = 20_000,
                maxTrackedSenders = 3,
            ),
        )
        assertEquals(2, injected.rateLimitPackets)
        assertEquals(10_000L, injected.rateLimitWindowMs)
        assertEquals(20_000L, injected.rateLimitBlockMs)
        assertEquals(3, injected.rateLimitMaxTrackedOrigins)
        // A two-packet budget is enforced: the third valid
        // packet from the same origin inside the window is
        // rate-limited and never reaches the inbox.
        val node = MeshNode(
            identity = Identity.generate("a"),
            rateLimitPackets = 2,
            rateLimitWindowMs = 60_000,
            rateLimitBlockMs = 60_000,
            rateLimitMaxTrackedOrigins = 4,
        )
        assertEquals(2, node.rateLimitPackets)
        assertEquals(2, node.rateLimiter.maxPackets)
        val peer = Identity.generate("peer")
        repeat(2) {
            val packet = RmpPacket(
                PacketType.TEXT, peer.nodeId, peer.publicKeyBytes,
                node.nodeId, linkedMapOf("text" to "hi"),
            ).sign { peer.sign(it) }
            assertEquals("delivered", node.receive(packet.toJsonBytes()))
        }
        val third = RmpPacket(
            PacketType.TEXT, peer.nodeId, peer.publicKeyBytes,
            node.nodeId, linkedMapOf("text" to "hi"),
        ).sign { peer.sign(it) }
        assertEquals("rate_limited", node.receive(third.toJsonBytes()))
        assertEquals(2, node.inbox.size)
        defaults.stop()
        injected.stop()
        node.stop()
    }

    @Test
    fun `reassembly limits are constructor options`() {
        // The fragment-reassembly DoS limits (simultaneous
        // incomplete reassemblies, total bytes held, incomplete
        // lifetime) were hardcoded at the reassembler's
        // defaults in every node: a small-memory deployment
        // could not shrink them, and a node-level test could
        // not reach the cap without flooding.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_MAX_CONCURRENT, defaults.reassemblyMaxConcurrent)
        assertEquals(16, defaults.reassemblyMaxConcurrent)
        assertEquals(
            DEFAULT_MAX_TOTAL_BYTES,
            defaults.reassemblyMaxTotalBytes,
        )
        assertEquals(1_000_000, defaults.reassemblyMaxTotalBytes)
        assertEquals(DEFAULT_TIMEOUT_MS, defaults.reassemblyTimeoutMs)
        assertEquals(60_000L, defaults.reassemblyTimeoutMs)
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                reassemblyMaxConcurrent = 0,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                reassemblyMaxTotalBytes = 0,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                reassemblyTimeoutMs = 0,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                reassemblyTimeoutMs = -1,
            )
        }
        // A one-slot table is enforced by eviction: the first
        // fragment of packet A is held, packet B's first
        // fragment evicts A's partial (both would hold one
        // chunk, so the least-progress / oldest partial goes —
        // fragments are unauthenticated, and refusing B would
        // let one junk first fragment block the slot until the
        // timeout), B completes and delivers, and A then
        // reassembles from a fresh copy of its fragments.
        val node = MeshNode(
            identity = Identity.generate("a"),
            reassemblyMaxConcurrent = 1,
            reassemblyMaxTotalBytes = 4096,
            reassemblyTimeoutMs = 5_000,
        )
        assertEquals(1, node.reassemblyMaxConcurrent)
        assertEquals(4096, node.reassemblyMaxTotalBytes)
        assertEquals(5_000L, node.reassemblyTimeoutMs)
        val peer = Identity.generate("peer")
        fun packet(text: String) = RmpPacket(
            PacketType.TEXT, peer.nodeId, peer.publicKeyBytes,
            node.nodeId,
            linkedMapOf<String, JsonValue>(
                "encrypted" to false, "text" to text,
            ),
        ).sign { peer.sign(it) }
        fun halves(packet: RmpPacket): List<ByteArray> {
            val whole = packet.toCbor()
            val half = (whole.size + 1) / 2
            return (0..1).map { index ->
                encodeFragment(
                    Fragment(
                        packet.packetId, index, 2,
                        whole.copyOfRange(
                            index * half,
                            minOf((index + 1) * half, whole.size),
                        ),
                        destination = node.nodeId, ttl = packet.ttl,
                    ),
                )
            }
        }
        val fragA = halves(packet("first packet, held first"))
        val fragB = halves(packet("second packet, waits its turn"))
        assertEquals("fragment", node.receive(fragA[0]))
        assertEquals("fragment", node.receive(fragB[0])) // evicts A's partial
        assertEquals(0, node.inbox.size)
        assertEquals("delivered", node.receive(fragB[1]))
        assertEquals(
            "second packet, waits its turn",
            node.inbox[0].payload["text"],
        )
        // A's evicted partial is re-created by a fresh copy.
        assertEquals("fragment", node.receive(fragA[0]))
        assertEquals("delivered", node.receive(fragA[1]))
        assertEquals(
            "first packet, held first",
            node.inbox[1].payload["text"],
        )
        defaults.stop()
        node.stop()
    }

    @Test
    fun `maxTrackedPackets is a constructor option`() {
        // Reliable sends tracked at once were hardcoded at the
        // ACK tracker's default (64) in every node: a deployment
        // sending many long messages at once could not raise it,
        // and a small-memory one could not shrink it.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(MAX_TRACKED_PACKETS, defaults.maxTrackedPackets)
        assertEquals(64, defaults.maxTrackedPackets)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxTrackedPackets = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxTrackedPackets = -1)
        }
        // A one-slot tracker is enforced: a second reliable send
        // started while the first still waits for ACKs evicts
        // the first, which then gives up stored with nothing
        // confirmed instead of reporting delivery.
        val medium = FakeMedium()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(FakeTransport("lora", 200, medium, "alice")),
            maxTrackedPackets = 1,
        )
        val bob = loraNode("bob", medium)
        medium.setOnline("bob", false) // off the air: no ACKs
        assertEquals(1, alice.maxTrackedPackets)
        val text = "abcdefghij".repeat(50)
        var firstResult: DeliveryResult? = null
        val firstThread = Thread {
            firstResult = alice.sendTextReliable(
                bob.nodeId, text, maxAttempts = 2, ackWaitS = 2.0,
            ).second
        }
        firstThread.start()
        Thread.sleep(300) // first send is tracked and waiting
        val (_, second) = alice.sendTextReliable(
            bob.nodeId, text + " again", maxAttempts = 1, ackWaitS = 0.0,
        )
        assertFalse(second.delivered)
        assertTrue(second.stored)
        firstThread.join(10_000)
        assertFalse(firstThread.isAlive)
        assertFalse(firstResult!!.delivered)
        assertTrue(firstResult!!.stored)
        defaults.stop()
        alice.stop()
        bob.stop()
    }

    @Test
    fun `maxSeenPackets is a constructor option`() {
        // The deduplication table cap was hardcoded at 10,000
        // (packet_id, origin) pairs in every node: a busy
        // deployment could not raise it, and a small-memory one
        // could not shrink it.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(MAX_SEEN_IDS, defaults.maxSeenPackets)
        assertEquals(10_000, defaults.maxSeenPackets)
        assertEquals(10_000, defaults.router.maxSeenPackets)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxSeenPackets = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxSeenPackets = -1)
        }
        // A two-slot table is enforced: the third distinct
        // packet evicts the first, whose copy is then processed
        // again instead of reading as a duplicate.
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            maxSeenPackets = 2,
        )
        assertEquals(2, bob.maxSeenPackets)
        assertEquals(2, bob.router.maxSeenPackets)
        val alice = Identity.generate("alice")
        fun packet(text: String) = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to text),
        ).sign { alice.sign(it) }
        val first = packet("one")
        assertEquals("delivered", bob.receive(first.toJsonBytes()))
        assertEquals("duplicate", bob.receive(first.toJsonBytes()))
        assertEquals("delivered", bob.receive(packet("two").toJsonBytes()))
        assertEquals("delivered", bob.receive(packet("three").toJsonBytes()))
        assertEquals(2, bob.router.seenCount())
        assertEquals("delivered", bob.receive(first.toJsonBytes()))
        assertEquals(2, bob.router.seenCount())
        assertEquals(4, bob.inbox.size)
        defaults.stop()
        bob.stop()
    }

    @Test
    fun `neighbor expiry is a constructor option`() {
        // Neighbor expiry was hardcoded at 90 s in the JavaScript
        // and Rust nodes and only reachable by injecting a whole
        // NeighborTable here and in Python, unlike the neighbor
        // cap: a deployment could not tune how long a neighbor
        // survives silence via the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_NEIGHBOR_EXPIRY_MS, defaults.neighborExpiryMs)
        assertEquals(90_000L, defaults.neighborExpiryMs)
        assertEquals(DEFAULT_NEIGHBOR_EXPIRY_MS, defaults.presence.expiryMs)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), neighborExpiryMs = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), neighborExpiryMs = -1)
        }
        // With an injected table the expiry belongs on that
        // table: passing both is refused instead of one
        // silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                presence = NeighborTable(expiryOverrideMs = 5_000),
                neighborExpiryMs = 1_000,
            )
        }
        // An injected table keeps its own expiry, and the node
        // reports it.
        val injected = MeshNode(
            identity = Identity.generate("injected"),
            presence = NeighborTable(expiryOverrideMs = 5_000),
        )
        assertEquals(5_000L, injected.neighborExpiryMs)
        // A short expiry is enforced: the neighbor heard from is
        // still listed just before the horizon and gone just
        // after it (prune judged at explicit times on the
        // table's clock).
        val node = MeshNode(
            identity = Identity.generate("a"),
            neighborExpiryMs = 5_000,
        )
        assertEquals(5_000L, node.neighborExpiryMs)
        assertEquals(5_000L, node.presence.expiryMs)
        val peer = Identity.generate("peer")
        assertEquals("beacon", node.receive(Beacon.create(peer, 1).toBytes()))
        val lastSeen = node.presence.get(peer.nodeId)!!.lastSeen
        assertEquals(emptyList<String>(), node.presence.prune(lastSeen + 4_000))
        assertTrue(peer.nodeId in node.presence)
        assertEquals(listOf(peer.nodeId), node.presence.prune(lastSeen + 6_000))
        assertFalse(peer.nodeId in node.presence)
        defaults.stop()
        injected.stop()
        node.stop()
    }

    @Test
    fun `min beacon gap is a constructor option`() {
        // The minimum gap between accepted beacons from one
        // sender (SPEC 4.4) was hardcoded at 500 ms in the Rust
        // node, absent in JavaScript, and only reachable by
        // injecting a whole NeighborTable here and in Python: a
        // deployment could not tune or disable the beacon rate
        // limit via the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(500L, defaults.minBeaconGapMs)
        assertEquals(DEFAULT_MIN_BEACON_GAP_S, defaults.presence.minBeaconGapS)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), minBeaconGapMs = -1)
        }
        // With an injected table the gap belongs on that table:
        // passing both is refused instead of one silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                presence = NeighborTable(minBeaconGapS = 5.0),
                minBeaconGapMs = 1_000,
            )
        }
        // An injected table keeps its own gap, and the node
        // reports it.
        val injected = MeshNode(
            identity = Identity.generate("injected"),
            presence = NeighborTable(minBeaconGapS = 5.0),
        )
        assertEquals(5_000L, injected.minBeaconGapMs)
        // A large gap is enforced: the first beacon from a peer
        // is accepted, a second fresh one right after it is not
        // (receive still reports "beacon", so the accepted
        // counter is the evidence).
        val node = MeshNode(
            identity = Identity.generate("a"),
            minBeaconGapMs = 60_000,
        )
        assertEquals(60_000L, node.minBeaconGapMs)
        assertEquals(60.0, node.presence.minBeaconGapS)
        val peer = Identity.generate("peer")
        assertEquals("beacon", node.receive(Beacon.create(peer, 1).toBytes()))
        assertEquals(1, node.neighborInfos()[0].counter)
        assertEquals("beacon", node.receive(Beacon.create(peer, 2).toBytes()))
        assertEquals(1, node.neighborInfos()[0].counter)
        // A zero gap disables the limit: both beacons accepted.
        val openNode = MeshNode(
            identity = Identity.generate("b"),
            minBeaconGapMs = 0,
        )
        assertEquals(0L, openNode.minBeaconGapMs)
        assertEquals("beacon", openNode.receive(Beacon.create(peer, 1).toBytes()))
        assertEquals(1, openNode.neighborInfos()[0].counter)
        assertEquals("beacon", openNode.receive(Beacon.create(peer, 2).toBytes()))
        assertEquals(2, openNode.neighborInfos()[0].counter)
        defaults.stop()
        injected.stop()
        node.stop()
        openNode.stop()
    }

    @Test
    fun `route expiry is a constructor option`() {
        // Route expiry was hardcoded at 90 s in every node,
        // unlike the route-table caps: a deployment could not
        // tune how long a route lives without a refresh via
        // the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_ROUTE_EXPIRY_MS, defaults.routeExpiryMs)
        assertEquals(90_000L, defaults.routeExpiryMs)
        assertEquals(DEFAULT_ROUTE_EXPIRY_MS, defaults.routes.expiryMs)
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), routeExpiryMs = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), routeExpiryMs = -1)
        }
        // With an injected table the expiry belongs on that
        // table: passing both is refused instead of one
        // silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                routeTable = RouteTable("self", expiryMs = 5_000),
                routeExpiryMs = 1_000,
            )
        }
        // An injected table keeps its own expiry, and the node
        // reports it.
        val injectedId = Identity.generate("injected")
        val injected = MeshNode(
            identity = injectedId,
            routeTable = RouteTable(injectedId.nodeId, expiryMs = 5_000),
        )
        assertEquals(5_000L, injected.routeExpiryMs)
        // A short expiry is enforced: the route learned at
        // t=1,000,000 is live just before the horizon and gone
        // just after it.
        val node = MeshNode(
            identity = Identity.generate("a"),
            routeExpiryMs = 5_000,
        )
        assertEquals(5_000L, node.routeExpiryMs)
        assertEquals(5_000L, node.routes.expiryMs)
        assertEquals(
            "accepted",
            node.routes.update("d1", "n", 1, 0, nowMs = 1_000_000),
        )
        assertNotNull(node.routes.lookup("d1", nowMs = 1_004_000))
        assertNull(node.routes.lookup("d1", nowMs = 1_006_000))
        defaults.stop()
        injected.stop()
        node.stop()
    }

    @Test
    fun `store queue cap and expiry are constructor options`() {
        // The store-and-forward queue cap and expiry were only
        // reachable by injecting a whole PacketStore, unlike the
        // JavaScript/Rust node options (maxPending/
        // storeMaxAgeSeconds / NodeOptions.max_pending/
        // store_max_age_seconds) and the other caps here: a
        // small-memory deployment could not shrink them via the
        // node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(DEFAULT_MAX_PACKETS, defaults.maxPending)
        assertEquals(500, defaults.maxPending)
        assertEquals(DEFAULT_MAX_AGE_SECONDS, defaults.storeMaxAgeSeconds)
        assertEquals(24 * 3600, defaults.storeMaxAgeSeconds)
        assertEquals(DEFAULT_MAX_PACKETS, defaults.store.maxPackets)
        assertEquals(
            DEFAULT_MAX_AGE_SECONDS,
            defaults.store.maxAgeSeconds,
        )
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxPending = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("carol"), maxPending = -1)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                storeMaxAgeSeconds = 0,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                storeMaxAgeSeconds = -1,
            )
        }
        // With an injected store the cap and expiry belong on
        // that store: passing both is refused instead of one
        // silently winning.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                store = PacketStore(maxPackets = 2),
                maxPending = 1,
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                store = PacketStore(maxAgeSeconds = 60),
                storeMaxAgeSeconds = 30,
            )
        }
        // An injected store keeps its own cap and expiry, and
        // the node reports them.
        val injected = MeshNode(
            identity = Identity.generate("injected"),
            store = PacketStore(maxPackets = 2, maxAgeSeconds = 60),
        )
        assertEquals(2, injected.maxPending)
        assertEquals(60, injected.storeMaxAgeSeconds)
        // A one-packet queue keeps the first queued send and
        // evicts it (counted) when the second is queued: no
        // transport, so both sends stay in store-and-forward.
        val node = MeshNode(
            identity = Identity.generate("a"),
            maxPending = 1,
            storeMaxAgeSeconds = 3600,
        )
        assertEquals(1, node.maxPending)
        assertEquals(3600, node.storeMaxAgeSeconds)
        assertEquals(1, node.store.maxPackets)
        assertEquals(3600, node.store.maxAgeSeconds)
        val bob = Identity.generate("bob")
        val first = node.sendText(bob.nodeId, "one")
        assertEquals(
            listOf(first.packetId),
            node.pending.map { it.packet.packetId },
        )
        assertEquals(0, node.pendingDropped)
        val second = node.sendText(bob.nodeId, "two")
        assertEquals(
            listOf(second.packetId),
            node.pending.map { it.packet.packetId },
        )
        assertEquals(1, node.pendingDropped)
        defaults.stop()
        injected.stop()
        node.stop()
    }

    @Test
    fun `trusted official keys are a constructor option`() {
        // Trusted official keys were only settable after
        // construction (one trustOfficialKey call per key), unlike
        // the JavaScript node's trustedOfficialKeys option: a
        // deployment that knows its official channel up front
        // could not declare it in the node options.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(emptySet<String>(), defaults.trustedOfficialKeys)
        assertEquals(0, defaults.allTrustedOfficialKeys().size)

        val official = Identity.generate("Civil Defense")
        val node = MeshNode(
            identity = Identity.generate("a"),
            trustedOfficialKeys = listOf(
                official.publicKeyBytes,
                official.publicKeyBytes, // duplicate: listed once
            ),
        )
        assertTrue(node.isTrustedOfficial(official.publicKeyBytes))
        assertEquals(1, node.allTrustedOfficialKeys().size)
        assertTrue(
            node.allTrustedOfficialKeys()[0]
                .contentEquals(official.publicKeyBytes),
        )

        // Invalid keys are refused at construction, exactly as
        // trustOfficialKey refuses them.
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                trustedOfficialKeys = listOf(ByteArray(31)),
            )
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(
                identity = Identity.generate("carol"),
                trustedOfficialKeys = listOf(ByteArray(0)),
            )
        }

        // Effect: the announcement is delivered, not counted
        // dropped, with no trust call after construction.
        val announcement = RmpPacket(
            PacketType.BROADCAST, official.nodeId,
            official.publicKeyBytes, BROADCAST_DESTINATION,
            linkedMapOf(
                "text" to "Shelter open at the gym.",
                "category" to "alert", "official" to true,
            ),
        ).sign { official.sign(it) }
        node.receive(announcement.toCbor())
        assertEquals(1, node.inbox.size)
        assertEquals("Shelter open at the gym.", node.inbox[0].payload["text"])
        assertEquals(0, node.officialDropped)
        defaults.stop()
        node.stop()
    }

    @Test
    fun `control-frame budget caps ack generation and rotation forwarding`() {
        // Fragments are unauthenticated and rotation frames
        // flood, so without a global budget anyone in range
        // could make this node emit ACKs and forward rotations
        // without bound. The budget counts actual emissions in
        // a sliding window over the node's monotonic (presence)
        // clock; suppression leaves no state that blocks a
        // later retry. The oracle is the frames the transport
        // actually emitted.
        val defaults = MeshNode(identity = Identity.generate("defaults"))
        assertEquals(256, defaults.controlFrameBudget)
        assertEquals(60_000L, defaults.controlFrameWindowMs)
        defaults.stop()
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("bad"), controlFrameBudget = 0)
        }
        assertThrows<IllegalArgumentException> {
            MeshNode(identity = Identity.generate("bad"), controlFrameWindowMs = 0)
        }

        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("node"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "node"),
            ),
            presence = NeighborTable(clock = { nowMs }),
            controlFrameBudget = 2,
            controlFrameWindowMs = 60_000,
        )
        val transport = node.transports[0] as FakeTransport

        // Three distinct incomplete packets addressed here:
        // each first fragment would draw a partial ACK, but
        // only the budget's two are emitted.
        fun fragment(packetIndex: Int) = encodeFragment(
            Fragment(
                packetId = "%032x".format(packetIndex + 1),
                index = 0,
                total = 2,
                data = "data".toByteArray(),
                destination = node.nodeId,
            ),
        )
        node.receive(fragment(0))
        node.receive(fragment(1))
        assertEquals(2, transport.ackBroadcastCalls)
        node.receive(fragment(2))
        assertEquals(2, transport.ackBroadcastCalls)
        // The suppressed ACK left no last-ACK bitmap behind:
        // only the two emitted ACKs are remembered.
        assertEquals(2, node.lastAckSentCount)

        // A valid rotation arriving with the budget exhausted
        // is applied locally but not forwarded.
        val old = Identity.generate("old")
        val new = Identity.generate("new")
        val announcement = RotationAnnouncement.create(old, new)
        val broadcastsBefore = transport.broadcastCalls
        node.receive(announcement.toBytes())
        assertEquals(new.nodeId, node.resolve(old.nodeId))
        assertEquals(broadcastsBefore, transport.broadcastCalls)

        // Once the window slides past the two ACK emissions,
        // the suppressed triggers succeed on retry: the same
        // fragment re-draws its partial ACK (no last-ACK state
        // blocked it), and a duplicate copy of the rotation —
        // a registry duplicate that was never marked seen — is
        // forwarded.
        nowMs += 60_000
        node.receive(fragment(2))
        assertEquals(3, transport.ackBroadcastCalls)
        node.receive(announcement.toBytes())
        assertEquals(broadcastsBefore + 2, transport.broadcastCalls)
        // Forwarded once: a further copy is a seen duplicate.
        node.receive(announcement.toBytes())
        assertEquals(broadcastsBefore + 2, transport.broadcastCalls)
        node.stop()
    }
    @Test
    fun `same-pair rotation with another encryption key is never flooded`() {
        // First valid wins pins the SIGNED FIELDS, not just the
        // (old, new) pair (SPEC section 4.6): a thief holding the
        // old key can sign a second valid rotation naming the same
        // pair with the thief's X25519 key. A relay whose genuine
        // forwarding was budget-suppressed must not flood that
        // frame -- downstream would encrypt to the thief -- and
        // must not let it block the genuine copy's retry. A node
        // whose FIRST copy is the thief's still applies it; that
        // race is the honest limit, and the defense is revocation.
        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("node"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "node"),
            ),
            presence = NeighborTable(clock = { nowMs }),
            controlFrameBudget = 1,
            controlFrameWindowMs = 60_000,
        )
        val transport = node.transports[0] as FakeTransport
        node.receive(
            RotationAnnouncement.create(
                Identity.generate("x"), Identity.generate("x2"),
            ).toBytes(),
        )
        assertEquals(1, transport.broadcastCalls)

        val old = Identity.generate("old")
        val new = Identity.generate("new")
        val thief = Identity.generate("thief")
        val announcement = RotationAnnouncement.create(old, new)
        node.receive(announcement.toBytes())
        assertEquals(new.nodeId, node.resolve(old.nodeId))
        assertEquals(1, transport.broadcastCalls) // suppressed

        nowMs += 60_001
        val unsigned = announcement.copy(
            newEncPubkey = thief.encryptionPublicKeyBytes,
            signature = ByteArray(0),
        )
        val evil = unsigned.copy(signature = old.sign(unsigned.signingBytes()))
        assertTrue(evil.verify())
        node.receive(evil.toBytes())
        assertEquals(1, transport.broadcastCalls) // never flooded
        assertEquals(new.nodeId, node.resolve(old.nodeId))

        // A re-signed copy of the SAME keys at a different timestamp
        // is a different announcement -- the owner signs once (SPEC
        // section 4.6) -- so it is not flooded either. The pin is
        // the exact signed fields, not the X25519 key alone.
        val unsigned2 = announcement.copy(
            timestampUs = announcement.timestampUs + 1_000_000,
            signature = ByteArray(0),
        )
        val resigned = unsigned2.copy(
            signature = old.sign(unsigned2.signingBytes()),
        )
        assertTrue(resigned.verify())
        node.receive(resigned.toBytes())
        assertEquals(1, transport.broadcastCalls)

        node.receive(announcement.toBytes())
        assertEquals(2, transport.broadcastCalls)
        node.receive(announcement.toBytes())
        assertEquals(2, transport.broadcastCalls)
        node.stop()
    }
    @Test
    fun `different genuine revocation does not block the recorded retry`() {
        // Mirror of the rotation pin: a different genuine
        // revocation of the same key (the thief can sign one with
        // another reason) used to be remembered as seen, so a
        // budget-suppressed recorded revocation never flooded
        // from this relay and downstream kept accepting the
        // stolen key.
        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("node"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "node"),
            ),
            presence = NeighborTable(clock = { nowMs }),
            controlFrameBudget = 1,
            controlFrameWindowMs = 60_000,
        )
        val transport = node.transports[0] as FakeTransport
        node.receive(
            RotationAnnouncement.create(
                Identity.generate("x"), Identity.generate("x2"),
            ).toBytes(),
        )
        assertEquals(1, transport.broadcastCalls)
        val victim = Identity.generate("victim")
        val genuine = Revocation.create(victim, victim.publicKeyBytes, "compromised")
        node.receive(genuine.toBytes())
        assertEquals(1, transport.broadcastCalls) // suppressed
        nowMs += 60_001
        node.receive(
            Revocation.create(victim, victim.publicKeyBytes, "lost").toBytes(),
        )
        assertEquals(1, transport.broadcastCalls) // variant not flooded
        node.receive(genuine.toBytes())
        assertEquals(2, transport.broadcastCalls) // retry floods once
        node.stop()
    }
    @Test
    fun `spent-TTL rotation copy does not block the healthy flood`() {
        // The TTL is unsigned, so anyone who hears the genuine
        // announcement can re-emit the exact signed fields at
        // TTL 1, and a long path delivers such a copy honestly
        // too. Remembering it used to poison the seen set with a
        // frame this node never emitted: the healthy-TTL exact
        // copy read as a duplicate and downstream kept encrypting
        // to the retired key (SPEC section 4.6). Both orders:
        // spent after a budget-suppressed forwarding, and spent
        // as the first arrival. Actually forwarded stays seen.
        // Oracles are the relay's broadcast calls and the
        // downstream node's registry. Simulation only.
        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("node"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "node"),
            ),
            presence = NeighborTable(clock = { nowMs }),
            controlFrameBudget = 1,
            controlFrameWindowMs = 60_000,
        )
        val down = MeshNode(
            identity = Identity.generate("down"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "down"),
            ),
        )
        medium.link("node", "down")
        val transport = node.transports[0] as FakeTransport
        node.receive(
            RotationAnnouncement.create(
                Identity.generate("x"), Identity.generate("x2"),
            ).toBytes(),
        )
        assertEquals(1, transport.broadcastCalls)
        val old = Identity.generate("old")
        val new = Identity.generate("new")
        val genuine = RotationAnnouncement.create(old, new)
        node.receive(genuine.toBytes())
        assertEquals(1, transport.broadcastCalls) // suppressed
        nowMs += 60_001
        node.receive(genuine.copy(ttl = 1).toBytes())
        assertEquals(1, transport.broadcastCalls) // spent floods nothing
        assertEquals(null, down.rotationFor(old.nodeId))
        node.receive(genuine.toBytes())
        assertEquals(2, transport.broadcastCalls) // healthy still floods
        assertEquals(new.nodeId, down.rotationFor(old.nodeId))
        // First arrival spent.
        nowMs += 60_001
        val old2 = Identity.generate("old2")
        val new2 = Identity.generate("new2")
        val genuine2 = RotationAnnouncement.create(old2, new2)
        node.receive(genuine2.copy(ttl = 1).toBytes())
        assertEquals(new2.nodeId, node.rotationFor(old2.nodeId))
        assertEquals(2, transport.broadcastCalls)
        assertEquals(null, down.rotationFor(old2.nodeId))
        node.receive(genuine2.toBytes())
        assertEquals(3, transport.broadcastCalls)
        assertEquals(new2.nodeId, down.rotationFor(old2.nodeId))
        // Actually forwarded is still seen, fresh budget or not.
        nowMs += 60_001
        node.receive(genuine2.toBytes())
        assertEquals(3, transport.broadcastCalls)
        node.stop()
        down.stop()
    }
    @Test
    fun `spent-TTL revocation copy does not block the healthy flood`() {
        // The sharper mirror: the TTL is unsigned, so the thief
        // can re-emit a stolen key's genuine revocation at TTL 1
        // ahead of the healthy flood. Remembering it suppressed
        // the revocation at this relay with one frame, and
        // downstream kept accepting the stolen key (SPEC section
        // 4.6). Both orders pinned; actually forwarded stays seen.
        var nowMs = 1_000_000L
        val medium = FakeMedium()
        val node = MeshNode(
            identity = Identity.generate("node"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "node"),
            ),
            presence = NeighborTable(clock = { nowMs }),
            controlFrameBudget = 1,
            controlFrameWindowMs = 60_000,
        )
        val down = MeshNode(
            identity = Identity.generate("down"),
            transports = listOf(
                FakeTransport("wifi-direct", 1_000_000, medium, "down"),
            ),
        )
        medium.link("node", "down")
        val transport = node.transports[0] as FakeTransport
        node.receive(
            RotationAnnouncement.create(
                Identity.generate("x"), Identity.generate("x2"),
            ).toBytes(),
        )
        assertEquals(1, transport.broadcastCalls)
        val victim = Identity.generate("victim")
        val genuine = Revocation.create(victim, victim.publicKeyBytes, "compromised")
        node.receive(genuine.toBytes())
        assertEquals(1, transport.broadcastCalls) // suppressed
        nowMs += 60_001
        node.receive(genuine.copy(ttl = 1).toBytes())
        assertEquals(1, transport.broadcastCalls)
        assertEquals(false, down.isRevoked(victim.nodeId))
        node.receive(genuine.toBytes())
        assertEquals(2, transport.broadcastCalls)
        assertEquals(true, down.isRevoked(victim.nodeId))
        // First arrival spent.
        nowMs += 60_001
        val victim2 = Identity.generate("victim2")
        val genuine2 = Revocation.create(victim2, victim2.publicKeyBytes, "lost")
        node.receive(genuine2.copy(ttl = 1).toBytes())
        assertEquals(true, node.isRevoked(victim2.nodeId))
        assertEquals(2, transport.broadcastCalls)
        assertEquals(false, down.isRevoked(victim2.nodeId))
        node.receive(genuine2.toBytes())
        assertEquals(3, transport.broadcastCalls)
        assertEquals(true, down.isRevoked(victim2.nodeId))
        nowMs += 60_001
        node.receive(genuine2.toBytes())
        assertEquals(3, transport.broadcastCalls)
        node.stop()
        down.stop()
    }
    @Test
    fun `better-TTL control copy re-floods past a deflated forward`() {
        // The control-frame TTL is unsigned and capped at 5, and a
        // spent copy is never remembered -- but a deflated-but-not-
        // spent copy first still poisoned the flood: anyone who
        // heard the genuine frame re-emits its exact signed fields
        // at TTL 2 (a long honest detour delivers such a copy
        // too), the relay forwards it at TTL 1 and marked it seen,
        // and the later healthy TTL-5 exact copy read as a
        // duplicate and was never forwarded, so nodes beyond the
        // next hop never got the rotation, revocation or ACK. The
        // seen tables now store the best TTL forwarded, like the
        // packet router's better-TTL exception: at or below it is
        // a duplicate, strictly above it re-floods through the
        // normal registry/signature checks. Oracles are the real
        // emissions of a relay -- near -- far chain and the far
        // node's own state (for the ACK, which leaves no registry
        // state, the far node's own forward proves it arrived).
        // Simulation only.
        fun chain(): Triple<MeshNode, MeshNode, MeshNode> {
            val medium = FakeMedium()
            fun node(name: String) = MeshNode(
                identity = Identity.generate(name),
                transports = listOf(
                    FakeTransport("wifi-direct", 1_000_000, medium, name),
                ),
            )
            val relay = node("relay")
            val near = node("near")
            val far = node("far")
            medium.link("relay", "near")
            medium.link("near", "far")
            return Triple(relay, near, far)
        }
        fun transport(node: MeshNode) = node.transports[0] as FakeTransport

        // Rotation: the deflated copy reaches the next hop spent,
        // so the far node keeps encrypting to the retired key
        // until the healthy copy re-floods.
        run {
            val (relay, near, far) = chain()
            val old = Identity.generate("old")
            val new = Identity.generate("new")
            val genuine = RotationAnnouncement.create(old, new)
            assertTrue(genuine.verify())
            assertEquals(5, genuine.ttl)
            assertEquals("rotation", relay.receive(genuine.copy(ttl = 2).toBytes()))
            assertEquals(1, transport(relay).broadcastCalls)
            assertEquals(new.nodeId, near.rotationFor(old.nodeId))
            assertEquals(0, transport(near).broadcastCalls)
            assertEquals(null, far.rotationFor(old.nodeId))
            assertEquals(0, transport(far).broadcastCalls)
            assertEquals("rotation", relay.receive(genuine.toBytes()))
            assertEquals(2, transport(relay).broadcastCalls)
            assertEquals(new.nodeId, far.rotationFor(old.nodeId))
            assertEquals(1, transport(near).broadcastCalls)
            assertEquals(1, transport(far).broadcastCalls)
            // A repeat at the best TTL, and a lower copy, emit
            // nothing anywhere on the chain.
            relay.receive(genuine.toBytes())
            relay.receive(genuine.copy(ttl = 4).toBytes())
            assertEquals(2, transport(relay).broadcastCalls)
            assertEquals(1, transport(near).broadcastCalls)
            assertEquals(1, transport(far).broadcastCalls)
            relay.stop(); near.stop(); far.stop()
        }

        // Revocation, the sharper mirror: one deflated frame from
        // the thief must not leave the far node accepting the
        // stolen key once the healthy flood arrives.
        run {
            val (relay, near, far) = chain()
            val victim = Identity.generate("victim")
            val genuine = Revocation.create(victim, victim.publicKeyBytes, "compromised")
            assertTrue(genuine.verify())
            assertEquals(5, genuine.ttl)
            assertEquals("revocation", relay.receive(genuine.copy(ttl = 2).toBytes()))
            assertEquals(1, transport(relay).broadcastCalls)
            assertEquals(true, near.isRevoked(victim.nodeId))
            assertEquals(0, transport(near).broadcastCalls)
            assertEquals(false, far.isRevoked(victim.nodeId))
            assertEquals(0, transport(far).broadcastCalls)
            assertEquals("revocation", relay.receive(genuine.toBytes()))
            assertEquals(2, transport(relay).broadcastCalls)
            assertEquals(true, far.isRevoked(victim.nodeId))
            assertEquals(1, transport(near).broadcastCalls)
            assertEquals(1, transport(far).broadcastCalls)
            relay.receive(genuine.toBytes())
            relay.receive(genuine.copy(ttl = 4).toBytes())
            assertEquals(2, transport(relay).broadcastCalls)
            assertEquals(1, transport(near).broadcastCalls)
            assertEquals(1, transport(far).broadcastCalls)
            relay.stop(); near.stop(); far.stop()
        }

        // ACK: no node on the chain sent the packet or holds a
        // breadcrumb for it, so the genuine complete ACK floods;
        // the far node's own forward is the proof it got past the
        // next hop.
        run {
            val (relay, near, far) = chain()
            val destination = Identity.generate("destination")
            val genuine = Ack("ee".repeat(16), 6, (0 until 6).toSet()).sign(
                destination.signingKeyPair.private,
                destination.publicKeyBytes,
            )
            assertTrue(genuine.verify(destination.nodeId))
            assertEquals(5, genuine.ttl)
            assertEquals("ack", relay.receive(encodeAck(genuine.copy(ttl = 2))))
            assertEquals(1, transport(relay).ackBroadcastCalls)
            assertEquals(0, transport(near).ackBroadcastCalls)
            assertEquals(0, transport(far).ackBroadcastCalls)
            assertEquals("ack", relay.receive(encodeAck(genuine)))
            assertEquals(2, transport(relay).ackBroadcastCalls)
            assertEquals(1, transport(near).ackBroadcastCalls)
            assertEquals(1, transport(far).ackBroadcastCalls)
            relay.receive(encodeAck(genuine))
            relay.receive(encodeAck(genuine.copy(ttl = 4)))
            assertEquals(2, transport(relay).ackBroadcastCalls)
            assertEquals(1, transport(near).ackBroadcastCalls)
            assertEquals(1, transport(far).ackBroadcastCalls)
            assertEquals(0, transport(relay).ackUnicastCalls)
            relay.stop(); near.stop(); far.stop()
        }
    }
    @Test
    fun `same-bitmap ACK for another total does not block the genuine forward`() {
        // The bitmap is ceil(total / 8) bytes, so totals that share
        // a byte length can share the bitmap bytes too: a genuinely
        // signed partial ACK for total 8 holding fragments 0..4 and
        // the complete ACK for total 5 holding 0..4 carry the same
        // single bitmap byte. Fragments are unauthenticated and the
        // packet_id and destination travel in cleartext, so anyone
        // can send forged total-8 fragments naming the victim's id
        // to the destination and have the destination itself sign
        // that partial ACK; an id is only unique per origin, so a
        // same-id packet of another size reaches the same place
        // honestly too. Remembering seen ACKs without the signed
        // total made the decoy, forwarded first at full TTL, the
        // deduplication entry for the genuine complete ACK at the
        // same TTL -- suppressed as a duplicate, so the far sender
        // never confirmed a delivered message. The signed total is
        // part of the key now, as it already was in the completed
        // and last-ACK tables. Oracles are the real
        // emissions of a relay -- near -- far chain and the far
        // sender's own tracker, never the key formula. Simulation
        // only.
        fun chain(): Triple<MeshNode, MeshNode, MeshNode> {
            val medium = FakeMedium()
            fun node(name: String) = MeshNode(
                identity = Identity.generate(name),
                transports = listOf(
                    FakeTransport("lora", 200, medium, name),
                ),
            )
            val relay = node("relay")
            val near = node("near")
            val far = node("far")
            medium.link("relay", "near")
            medium.link("near", "far")
            return Triple(relay, near, far)
        }
        fun transport(node: MeshNode) = node.transports[0] as FakeTransport

        // The complete ACK: the far node really sends a five-
        // fragment packet reliably toward a destination that is
        // not on the chain, so its tracker is waiting and no ACK
        // has been drawn yet.
        run {
            val (relay, near, far) = chain()
            val destination = Identity.generate("destination")
            fun packet(text: String) = RmpPacket(
                PacketType.TEXT, far.nodeId, far.identity.publicKeyBytes,
                destination.nodeId,
                linkedMapOf<String, JsonValue>("encrypted" to false, "text" to text),
            ).sign { far.identity.sign(it) }
            // A text that really fragments to five over this
            // transport, measured with the real fragmentation.
            val packet = (30..60).map { packet("abcdefghij".repeat(it)) }.first {
                fragmentBytes(
                    it.toCbor(), it.packetId, 200,
                    destination = it.destination, ttl = it.ttl,
                ).size == 5
            }
            val decoy = Ack(packet.packetId, 8, (0..4).toSet()).sign(
                destination.signingKeyPair.private,
                destination.publicKeyBytes,
            )
            val genuine = Ack(packet.packetId, 5, (0 until 5).toSet()).sign(
                destination.signingKeyPair.private,
                destination.publicKeyBytes,
            )
            assertTrue(decoy.verify(destination.nodeId))
            assertTrue(genuine.verify(destination.nodeId))
            assertFalse(decoy.isComplete())
            assertTrue(genuine.isComplete())
            assertArrayEquals(decoy.bitmap(), genuine.bitmap())
            assertEquals(5, decoy.ttl)
            assertEquals(5, genuine.ttl)
            var result: DeliveryResult? = null
            val sendThread = Thread {
                result = far.sendReliable(packet, maxAttempts = 2, ackWaitS = 3.0)
            }
            sendThread.start()
            // Wait for the real fragments to go out (the tracker
            // entry is created before the first transmission), not
            // for a guessed delay: the send is then in its ACK wait.
            val deadlineMs = System.currentTimeMillis() + 10_000
            while (transport(far).fragmentBroadcastCalls < 5 &&
                System.currentTimeMillis() < deadlineMs
            ) {
                Thread.sleep(10)
            }
            assertTrue(transport(far).fragmentBroadcastCalls >= 5)
            assertFalse(far.trackedAckComplete(packet.packetId))
            assertEquals(0, transport(relay).ackBroadcastCalls)
            assertEquals(0, transport(near).ackBroadcastCalls)
            assertEquals(0, transport(far).ackBroadcastCalls)
            // The decoy partial arrives first at full TTL and is
            // forwarded once; the far tracker rightly ignores its
            // wrong total.
            assertEquals("ack", relay.receive(encodeAck(decoy)))
            assertEquals(1, transport(relay).ackBroadcastCalls)
            assertEquals(1, transport(near).ackBroadcastCalls)
            assertEquals(0, transport(far).ackBroadcastCalls)
            assertFalse(far.trackedAckComplete(packet.packetId))
            // The genuine complete ACK, same bitmap bytes and same
            // TTL, is a different signed frame: it forwards, and
            // the far sender confirms delivery.
            assertEquals("ack", relay.receive(encodeAck(genuine)))
            assertEquals(2, transport(relay).ackBroadcastCalls)
            assertEquals(2, transport(near).ackBroadcastCalls)
            assertEquals(0, transport(far).ackBroadcastCalls)
            assertTrue(far.trackedAckComplete(packet.packetId))
            // Repeating the genuine ACK stays deduplicated.
            relay.receive(encodeAck(genuine))
            relay.receive(encodeAck(decoy))
            assertEquals(2, transport(relay).ackBroadcastCalls)
            assertEquals(2, transport(near).ackBroadcastCalls)
            assertEquals(0, transport(far).ackBroadcastCalls)
            assertEquals(0, transport(relay).ackUnicastCalls)
            sendThread.join(10_000)
            assertFalse(sendThread.isAlive)
            assertTrue(result!!.delivered)
            assertEquals(1, result!!.attempts)
            assertEquals(5, result!!.fragmentsSent)
            relay.stop(); near.stop(); far.stop()
        }

        // The empty-bitmap mirror: a signed total-8 reset and the
        // genuine total-5 reset also share their one bitmap byte,
        // so the first must not eat the second -- a sender that
        // never hears the reset never retransmits everything. No
        // node here sent the packet, so each node's own forward
        // proves the frame reached it.
        run {
            val (relay, near, far) = chain()
            val destination = Identity.generate("destination")
            val packetId = "ef".repeat(16)
            val decoy = Ack(packetId, 8, emptySet()).sign(
                destination.signingKeyPair.private,
                destination.publicKeyBytes,
            )
            val genuine = Ack(packetId, 5, emptySet()).sign(
                destination.signingKeyPair.private,
                destination.publicKeyBytes,
            )
            assertTrue(decoy.verify(destination.nodeId))
            assertTrue(genuine.verify(destination.nodeId))
            assertArrayEquals(decoy.bitmap(), genuine.bitmap())
            assertEquals("ack", relay.receive(encodeAck(decoy)))
            assertEquals(1, transport(relay).ackBroadcastCalls)
            assertEquals(1, transport(near).ackBroadcastCalls)
            assertEquals(1, transport(far).ackBroadcastCalls)
            assertEquals("ack", relay.receive(encodeAck(genuine)))
            assertEquals(2, transport(relay).ackBroadcastCalls)
            assertEquals(2, transport(near).ackBroadcastCalls)
            assertEquals(2, transport(far).ackBroadcastCalls)
            relay.receive(encodeAck(genuine))
            relay.receive(encodeAck(decoy))
            assertEquals(2, transport(relay).ackBroadcastCalls)
            assertEquals(2, transport(near).ackBroadcastCalls)
            assertEquals(2, transport(far).ackBroadcastCalls)
            relay.stop(); near.stop(); far.stop()
        }
    }
    @Test
    fun `control frames over 200 bytes or with extra keys are rejected`() {
        // SPEC 6.3: a control frame is at most 200 bytes and its
        // map keys are exactly the keys the encoder writes. The
        // signature does not cover an extra key, so before this
        // rule a genuinely signed frame plus unsigned padding was
        // accepted — and an oversized junk frame was fully
        // CBOR-decoded once per control-frame type in the receive
        // dispatch before falling through to the packet decode.
        // Oracles are the literal 200 and the genuine frames
        // themselves (signatures verified), never a size formula
        // copied from the implementation.
        val alice = Identity.generate("alice")
        val bob = MeshNode(identity = Identity.generate("bob"))

        fun withExtraKey(raw: ByteArray, value: CborValue): ByteArray {
            val map = Cbor.decode(raw) as CborValue.Map
            return Cbor.encode(
                CborValue.Map(map.entries + (CborValue.IntVal(99) to value)),
                canonical = true,
            )
        }
        // Small extra key: still within the cap, so only the
        // exact-key rule can reject it.
        fun extraKey(raw: ByteArray): ByteArray = withExtraKey(raw, CborValue.IntVal(0))
        // Same extra key carrying padding: over the cap.
        fun padded(raw: ByteArray): ByteArray =
            withExtraKey(raw, CborValue.Bytes(ByteArray(160)))

        val beacon = Beacon.create(alice, 1, name = "alice")
        assertTrue(beacon.verify())
        val ack = Ack(
            packetId = "00".repeat(16), total = 4, received = setOf(0, 1),
        ).sign(alice.signingKeyPair.private, alice.publicKeyBytes)
        assertTrue(ack.verify(alice.nodeId))
        val rotation = RotationAnnouncement.create(alice, Identity.generate("alice-new"))
        assertTrue(rotation.verify())
        val revocation = Revocation.create(alice, alice.publicKeyBytes, "lost")
        assertTrue(revocation.verify())
        val route = signedUpdate(alice, listOf(RouteEntry("11".repeat(32), 256, 1)))
        assertTrue(route.verify(alice.nodeId))
        // Fragment with both optional keys (7 destination, 8 TTL):
        // the genuine article the exact-key rule must still accept.
        val fragmentRaw = encodeFragment(
            Fragment(
                packetId = "22".repeat(16), index = 0, total = 2,
                data = "chunk".toByteArray(Charsets.UTF_8),
                destination = "33".repeat(32), ttl = 5,
            ),
        )

        val genuine: List<Pair<String, ByteArray>> = listOf(
            "beacon" to beacon.toBytes(),
            "ack" to encodeAck(ack),
            "rotation" to rotation.toBytes(),
            "revocation" to revocation.toBytes(),
            "route" to encodeRouteUpdate(route),
            "fragment" to fragmentRaw,
        )
        val decoders: List<Pair<String, (ByteArray) -> Any>> = listOf(
            "beacon" to { raw: ByteArray -> Beacon.fromBytes(raw) },
            "ack" to { raw: ByteArray -> decodeAck(raw) },
            "rotation" to { raw: ByteArray -> RotationAnnouncement.fromBytes(raw) },
            "revocation" to { raw: ByteArray -> Revocation.fromBytes(raw) },
            "route" to { raw: ByteArray -> decodeRouteUpdate(raw) },
            "fragment" to { raw: ByteArray -> decodeFragment(raw) },
        )
        val classifiers: List<Pair<String, (ByteArray) -> Boolean>> = listOf(
            "beacon" to { raw: ByteArray -> isBeacon(raw) },
            "ack" to { raw: ByteArray -> isAck(raw) },
            "rotation" to { raw: ByteArray -> isRotation(raw) },
            "revocation" to { raw: ByteArray -> isRevocation(raw) },
            "route" to { raw: ByteArray -> isRouteUpdate(raw) },
            "fragment" to { raw: ByteArray -> isFragment(raw) },
        )
        for ((index, entry) in genuine.withIndex()) {
            val (name, raw) = entry
            val decode = decoders[index].second
            val classify = classifiers[index].second
            assertTrue(raw.size <= 200, "$name genuine frame is ${raw.size} bytes")
            decode(raw) // genuine frame accepted
            assertTrue(classify(raw), "$name genuine frame classified")
            val small = extraKey(raw)
            assertTrue(small.size <= 200, "$name extra-key frame is ${small.size} bytes")
            assertThrows<IllegalArgumentException>("$name extra key accepted") {
                decode(small)
            }
            val big = padded(raw)
            assertTrue(big.size > 200, "$name padded frame is ${big.size} bytes")
            assertThrows<IllegalArgumentException>("$name oversized frame accepted") {
                decode(big)
            }
            // Dispatch: over the cap, no classifier claims it (and
            // none decodes it), so receive reaches the packet
            // decode exactly once.
            assertFalse(classify(big), "$name oversized frame classified")
        }
        // A non-integer extra key is not an encoder key either.
        val beaconMap = Cbor.decode(beacon.toBytes()) as CborValue.Map
        val textKey = Cbor.encode(
            CborValue.Map(
                beaconMap.entries + (CborValue.Text("99") to CborValue.IntVal(0)),
            ),
            canonical = true,
        )
        assertThrows<IllegalArgumentException> { Beacon.fromBytes(textKey) }

        // Oversized with exactly the encoder keys and a genuine
        // signature, where the frame format allows one: size alone
        // must reject these. A 32-character name/reason of 3-byte
        // characters passes the character cap but not the byte cap.
        val longNameUnsigned = Beacon(
            nodeId = alice.nodeId,
            signingPubkey = alice.publicKeyBytes,
            encryptionPubkey = alice.encryptionPublicKeyBytes,
            counter = 7,
            timestampUs = System.currentTimeMillis() * 1000L,
            name = "€".repeat(32),
            signature = ByteArray(0),
        )
        val longName = longNameUnsigned.copy(
            signature = alice.sign(longNameUnsigned.signingBytes()),
        )
        assertTrue(longName.verify())
        assertTrue(longName.toBytes().size > 200)
        assertThrows<IllegalArgumentException> { Beacon.fromBytes(longName.toBytes()) }
        assertFalse(isBeacon(longName.toBytes()))

        val longReasonUnsigned = Revocation(
            pubkey = alice.publicKeyBytes,
            revokerPubkey = alice.publicKeyBytes,
            reason = "€".repeat(32),
            timestampUs = System.currentTimeMillis() * 1000L,
        )
        val longReason = longReasonUnsigned.copy(
            signature = alice.sign(longReasonUnsigned.signingBytes()),
        )
        assertTrue(longReason.verify())
        assertTrue(longReason.toBytes().size > 200)
        assertThrows<IllegalArgumentException> { Revocation.fromBytes(longReason.toBytes()) }
        assertFalse(isRevocation(longReason.toBytes()))

        // Two route entries with the largest seqnos a peer can
        // advertise widen the frame past the cap with every field
        // in range and the signature genuine.
        val hugeRoute = signedUpdate(
            alice,
            listOf(
                RouteEntry("11".repeat(32), 65535, Int.MAX_VALUE),
                RouteEntry("22".repeat(32), 65535, Int.MAX_VALUE),
            ),
        )
        assertTrue(hugeRoute.verify(alice.nodeId))
        assertTrue(encodeRouteUpdate(hugeRoute).size > 200)
        assertThrows<IllegalArgumentException> {
            decodeRouteUpdate(encodeRouteUpdate(hugeRoute))
        }
        assertFalse(isRouteUpdate(encodeRouteUpdate(hugeRoute)))

        // Node level: an extra-key or oversized beacon teaches the
        // node no neighbor; the normal beacon does.
        val carol = Identity.generate("carol")
        val carolBeacon = Beacon.create(carol, 1, name = "carol").toBytes()
        bob.receive(extraKey(carolBeacon))
        assertEquals(emptyList<NeighborInfo>(), bob.neighborInfos())
        assertEquals("invalid", bob.receive(padded(carolBeacon)))
        assertEquals(emptyList<NeighborInfo>(), bob.neighborInfos())
        assertEquals("beacon", bob.receive(carolBeacon))
        assertEquals(listOf(carol.nodeId), bob.neighborInfos().map { it.nodeId })

        // Sender side: a long multibyte name is truncated whole
        // characters at a time until the frame fits, and a peer
        // accepts the result (no split surrogate, no replacement
        // character).
        val dave = Identity.generate("dave")
        val daveBeacon = Beacon.create(dave, 1, name = "🙂".repeat(40))
        assertTrue(daveBeacon.toBytes().size <= 200)
        assertTrue(daveBeacon.name.isNotEmpty())
        assertFalse(daveBeacon.name.contains('�'))
        assertTrue(
            daveBeacon.name.codePoints().allMatch { it == "🙂".codePointAt(0) },
        )
        assertTrue(Beacon.fromBytes(daveBeacon.toBytes()).verify())
        assertEquals("beacon", bob.receive(daveBeacon.toBytes()))
        assertTrue(bob.neighborInfos().any { it.nodeId == dave.nodeId })
        // Same for a multibyte revocation reason.
        val daveRevocation = Revocation.create(
            dave, dave.publicKeyBytes, "🙂".repeat(40),
        )
        assertTrue(daveRevocation.toBytes().size <= 200)
        assertTrue(Revocation.fromBytes(daveRevocation.toBytes()).verify())

        // A packet over 200 bytes is still a packet: the cap is on
        // control frames, not on receive.
        val longText = "x".repeat(300)
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to longText),
        ).sign { alice.sign(it) }
        assertTrue(packet.toCbor().size > 200)
        assertEquals("delivered", bob.receive(packet.toCbor()))
        assertEquals(longText, bob.inbox.last().payload["text"])
        bob.stop()
    }
}
