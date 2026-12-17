package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Timestamp freshness on receive.
//
// Packets: a signed timestamp more than 300 s in the future is
// "invalid" — the schema gate's verdict, before dedup, neighbor
// recording, store, relay and inbox — for every packet type,
// official BROADCAST included. There is no lower bound: an old
// packet is what store-and-forward exists to deliver.
//
// Beacons: presence is a claim about NOW, so a beacon more than
// 300 s old is "stale-timestamp" and changes nothing — no neighbor
// entry, no rate-limiter clock advance.
//
// All offsets are literal seconds from the current time, so the
// tests pin the 300 s bound itself, not a fixed calendar date.
// ---------------------------------------------------------------------------

class TimestampFreshnessTest {

    private val sender = Identity.generate("sender")

    // One fixed seed: the packet_id is its hash-chain commitment,
    // so a later packet reusing the id carries the same proof.
    private val seed = ByteArray(TTL_PROOF_BYTES) { it.toByte() }

    /** A signed TEXT packet to [destination], timestamped [offsetS] seconds from now. */
    private fun signedText(
        destination: String,
        offsetS: Long,
        packetId: String? = null,
    ): RmpPacket = RmpPacket(
        type = PacketType.TEXT,
        origin = sender.nodeId,
        originPubkey = sender.publicKeyBytes,
        destination = destination,
        payload = linkedMapOf("text" to "hi"),
        packetId = packetId,
        ttlProof = seed,
        timestamp = microsToTimestamp(
            System.currentTimeMillis() * 1000L + offsetS * 1_000_000L,
        ),
    ).sign { sender.sign(it) }

    private fun receiver(): MeshNode = MeshNode(Identity.generate("receiver"))

    // -- packets: future ------------------------------------------------------

    @Test
    fun `future packet is invalid and does not poison dedup`() {
        val receiver = receiver()
        // Signed an hour ahead of this node's clock.
        val future = signedText(receiver.nodeId, offsetS = 3600)
        assertTrue(future.verify(), "the signature is valid; freshness must reject it")
        assertEquals("invalid", receiver.receive(future.toJsonBytes()))
        // No trace: not in the inbox, not stored, not remembered by
        // deduplication, its sender not recorded as a neighbor.
        assertTrue(receiver.inbox.isEmpty())
        assertEquals(0, receiver.store.size())
        assertEquals(0, receiver.router.seenCount())
        assertTrue(receiver.neighbors.isEmpty())
        // A genuine packet reusing the same id afterwards delivers.
        val genuine = signedText(receiver.nodeId, offsetS = 0, packetId = future.packetId)
        assertEquals("delivered", receiver.receive(genuine.toJsonBytes()))
        assertEquals(listOf(genuine.packetId), receiver.inbox.map { it.packetId })
    }

    @Test
    fun `packet 299 seconds ahead is accepted and 301 is invalid`() {
        val almostReceiver = receiver()
        val almost = signedText(almostReceiver.nodeId, offsetS = 299)
        assertEquals("delivered", almostReceiver.receive(almost.toJsonBytes()))
        assertEquals(1, almostReceiver.inbox.size)

        val futureReceiver = receiver()
        val future = signedText(futureReceiver.nodeId, offsetS = 301)
        assertEquals("invalid", futureReceiver.receive(future.toJsonBytes()))
        assertTrue(futureReceiver.inbox.isEmpty())
    }

    @Test
    fun `future official broadcast is invalid`() {
        // The freshness guard covers every packet type, including
        // an official BROADCAST from a trusted official key: it is
        // rejected before delivery, not shown and not relayed.
        val receiver = receiver()
        receiver.trustOfficialKey(sender.publicKeyBytes)
        fun official(offsetS: Long): RmpPacket = RmpPacket(
            type = PacketType.BROADCAST,
            origin = sender.nodeId,
            originPubkey = sender.publicKeyBytes,
            destination = BROADCAST_DESTINATION,
            payload = linkedMapOf(
                "text" to "alert", "category" to "alert", "official" to true,
            ),
            ttlProof = seed,
            timestamp = microsToTimestamp(
                System.currentTimeMillis() * 1000L + offsetS * 1_000_000L,
            ),
        ).sign { sender.sign(it) }

        assertEquals("invalid", receiver.receive(official(offsetS = 3600).toJsonBytes()))
        assertTrue(receiver.inbox.isEmpty())
        assertEquals(0, receiver.officialDropped)
        assertEquals(0, receiver.router.seenCount())
        // The genuine announcement reusing the id is delivered as
        // official (broadcasts report "relayed").
        assertEquals("relayed", receiver.receive(official(offsetS = 0).toJsonBytes()))
        assertEquals(1, receiver.inbox.size)
    }

    // -- packets: old ---------------------------------------------------------

    @Test
    fun `packet seven days old is still delivered`() {
        // Store-and-forward: no lower bound on a packet's age. A
        // message carried for a week through a partitioned mesh
        // must still arrive.
        val receiver = receiver()
        val old = signedText(receiver.nodeId, offsetS = -604_800)
        assertEquals("delivered", receiver.receive(old.toJsonBytes()))
        assertEquals(listOf(old.packetId), receiver.inbox.map { it.packetId })
    }

    // -- beacons: stale -------------------------------------------------------

    @Test
    fun `stale beacon is rejected and a fresh one right after is accepted`() {
        val table = NeighborTable()
        val alice = Identity.generate("Ana")
        // Signed an hour ago: a replay, not presence.
        val stale = Beacon.create(
            alice, counter = 1,
            timestampUs = (System.currentTimeMillis() - 3_600_000L) * 1000L,
        )
        assertEquals("stale-timestamp", table.update(stale))
        assertEquals(0, table.size())
        assertTrue(alice.nodeId !in table)
        // The stale frame did not advance the rate-limiter clock:
        // a fresh beacon arriving immediately (well inside the
        // 0.5 s minimum gap an accepted beacon would impose) is
        // accepted, not rate-limited.
        val fresh = Beacon.create(alice, counter = 2)
        assertEquals("accepted", table.update(fresh))
        assertTrue(alice.nodeId in table)
    }

    @Test
    fun `beacon 299 seconds old is accepted and 301 is stale`() {
        val alice = Identity.generate("Ana")

        val almostTable = NeighborTable()
        val almost = Beacon.create(
            alice, counter = 1,
            timestampUs = (System.currentTimeMillis() - 299_000L) * 1000L,
        )
        assertEquals("accepted", almostTable.update(almost))
        assertTrue(alice.nodeId in almostTable)

        val staleTable = NeighborTable()
        val stale = Beacon.create(
            alice, counter = 1,
            timestampUs = (System.currentTimeMillis() - 301_000L) * 1000L,
        )
        assertEquals("stale-timestamp", staleTable.update(stale))
        assertEquals(0, staleTable.size())
    }

    @Test
    fun `stale beacon on a fresh node records no neighbor`() {
        val node = MeshNode(
            Identity.generate("here"),
            transports = emptyList(),
            presence = NeighborTable(minBeaconGapS = 0.0),
        )
        val alice = Identity.generate("Ana")
        val stale = Beacon.create(
            alice, counter = 1,
            timestampUs = (System.currentTimeMillis() - 3_600_000L) * 1000L,
        )
        assertEquals("beacon", node.receive(stale.toBytes()))
        assertTrue(alice.nodeId !in node.presence)
        assertTrue(node.neighbors.isEmpty())
        // A fresh beacon from the same node is then accepted.
        val fresh = Beacon.create(alice, counter = 2)
        assertEquals("beacon", node.receive(fresh.toBytes()))
        assertTrue(alice.nodeId in node.presence)
        assertTrue(alice.nodeId in node.neighbors)
    }
}
