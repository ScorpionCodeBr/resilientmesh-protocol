package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

// ---------------------------------------------------------------------------
// The wire counter cap (SPEC sections 4.4/4.7): a beacon counter and a
// route sequence number are both 1..2147483647 (positive int32) in every
// implementation. Kotlin always rejected more on the wire (its fields are
// Int), while the other implementations accepted crafted values past the
// cap -- so an honest node that learned a poisoned route re-advertised a
// chunk every Kotlin neighbor had to drop whole, innocent co-chunked route
// included. The Kotlin bugs of its own were at the other end: its own
// beacon counter wrapped negative past the cap, which made beacon creation
// throw inside the one try block that also carries periodic routes and
// queue retries (a permanently silent node), and its own route sequence
// number wrapped negative instead of saturating.
//
// Oracle: fixed literals (2147483648 past the cap, 2147483647 at it),
// genuinely signed frames -- the past-cap frames are built as raw CBOR with
// a Long field and signed with the sender's real key, because the typed
// builders cannot even spell the value -- and observable neighbor/route
// table state. Never the code's own cap constant read back. Simulation
// only: in-memory recording transports and injected clocks, no radio.
// ---------------------------------------------------------------------------

class WireCounterCapTest {

    /** A transport that only records what the node handed it. */
    private class RecordingTransport : RmpTransport {
        override val name: String = "sim"
        override val maxPayloadBytes: Int = 1_000_000
        val sent = ArrayList<ByteArray>()

        override fun start(onReceive: (ByteArray) -> Unit) {}
        override fun stop() {}
        override fun broadcast(data: ByteArray): Boolean {
            sent.add(data)
            return true
        }
    }

    private var nowMs: Long = 1_000_000L

    /** A node whose monotonic clock this test drives. */
    private fun node(name: String, transport: RecordingTransport = RecordingTransport()): MeshNode {
        val identity = Identity.generate(name)
        return MeshNode(
            identity = identity,
            transports = listOf(transport),
            presence = NeighborTable(clock = { nowMs }),
            routeTable = RouteTable(identity.nodeId, clock = { nowMs }),
        )
    }

    /** A ghost destination an attacker can invent at will. */
    private fun ghost(n: Int): String = "%064x".format(0xD000 + n)

    /**
     * One genuinely signed route-update frame whose entries carry [Long]
     * metrics/seqnos, so a seqno past int32 can be spelled at all. The
     * signing bytes are the frame's own (marker, signer key, entries sorted
     * by destination, canonical CBOR) and the signature is checked here, so
     * a rejection below can only be the range, never a bad signature.
     */
    private fun signedRouteFrame(
        signer: Identity,
        entries: List<Triple<String, Long, Long>>,
    ): ByteArray {
        val ordered = entries.sortedBy { it.first }
        fun frame(signature: ByteArray?): ByteArray {
            val fields = ArrayList<Pair<CborValue, CborValue>>()
            fields.add(CborValue.IntVal(1) to CborValue.Text(ROUTE_MARKER))
            fields.add(CborValue.IntVal(2) to CborValue.Bytes(signer.publicKeyBytes))
            fields.add(
                CborValue.IntVal(3) to CborValue.Array(
                    ordered.map { (destination, metric, seqno) ->
                        CborValue.Array(
                            listOf(
                                CborValue.Bytes(destination.hexToBytes()),
                                CborValue.IntVal(metric),
                                CborValue.IntVal(seqno),
                            ),
                        )
                    },
                ),
            )
            if (signature != null) {
                fields.add(CborValue.IntVal(4) to CborValue.Bytes(signature))
            }
            return Cbor.encode(CborValue.Map(fields), canonical = true)
        }
        val signingBytes = frame(null)
        val signature = signer.sign(signingBytes)
        check(Crypto.verifySignatureQuiet(signer.publicKeyBytes, signature, signingBytes)) {
            "the crafted route frame must be genuinely signed"
        }
        return frame(signature)
    }

    /** [signedRouteFrame]'s beacon twin: a [Long] counter, really signed. */
    private fun signedBeaconFrame(signer: Identity, counter: Long, timestampUs: Long): ByteArray {
        fun frame(signature: ByteArray?): ByteArray {
            val fields = ArrayList<Pair<CborValue, CborValue>>()
            fields.add(CborValue.IntVal(1) to CborValue.Text(BEACON_MARKER))
            fields.add(CborValue.IntVal(2) to CborValue.Bytes(signer.publicKeyBytes))
            fields.add(CborValue.IntVal(3) to CborValue.Bytes(signer.encryptionPublicKeyBytes))
            fields.add(CborValue.IntVal(4) to CborValue.IntVal(counter))
            fields.add(CborValue.IntVal(5) to CborValue.IntVal(timestampUs))
            fields.add(CborValue.IntVal(6) to CborValue.Text(signer.name))
            if (signature != null) {
                fields.add(CborValue.IntVal(7) to CborValue.Bytes(signature))
            }
            return Cbor.encode(CborValue.Map(fields), canonical = true)
        }
        val signingBytes = frame(null)
        val signature = signer.sign(signingBytes)
        check(Crypto.verifySignatureQuiet(signer.publicKeyBytes, signature, signingBytes)) {
            "the crafted beacon must be genuinely signed"
        }
        return frame(signature)
    }

    /** Set one private Int field (the own counters have no test seam, and
     * two billion beacons are not a test). */
    private fun setPrivateInt(target: Any, field: String, value: Int) {
        val declared = target.javaClass.getDeclaredField(field)
        declared.isAccessible = true
        declared.setInt(target, value)
    }

    @Test
    fun `route seqno past int32 cap rejected whole frame`() {
        val victim = node("Victim")
        val neighbor = Identity.generate("Neighbor")
        val innocent = Identity.generate("Innocent")
        // A real current neighbor first, through its real signed beacon:
        // only a neighbor may advertise routes at all.
        victim.receive(Beacon.create(neighbor, counter = 1).toBytes())
        assertTrue(neighbor.nodeId in victim.presence, "beacon must be accepted")

        // One genuinely signed frame, two finite entries: a ghost one past
        // the cap and an innocent destination at seqno 1. The whole frame
        // is malformed -- the innocent entry falls with it, exactly as a
        // metric past infinity already did, never clamped into a
        // generation no origin issued.
        val poisoned = signedRouteFrame(
            neighbor,
            listOf(
                Triple(ghost(1), 256L, 2147483648L),
                Triple(innocent.nodeId, 256L, 1L),
            ),
        )
        assertTrue(poisoned.size <= 200, "the frame fits a LoRa frame: ${poisoned.size}")
        assertEquals("route-update", victim.receive(poisoned))
        assertNull(victim.routes.lookup(ghost(1)), "no ghost route past the cap")
        assertNull(
            victim.routes.lookup(innocent.nodeId),
            "whole-frame rejection: the innocent entry is not taken from that frame",
        )
        assertNull(victim.routes.seenSeqno(ghost(1)), "nothing remembered either")

        // The neighbor's next clean frame installs the innocent route.
        val clean = signedRouteFrame(neighbor, listOf(Triple(innocent.nodeId, 256L, 1L)))
        assertEquals("route-update", victim.receive(clean))
        val installed = victim.routes.lookup(innocent.nodeId)
        assertNotNull(installed, "the clean frame installs the innocent route")
        assertEquals(1, installed!!.seqno)
        assertEquals(neighbor.nodeId, installed.nextHop)

        // Boundary twin: exactly at the cap is a real generation, accepted
        // and stored as itself.
        val atCap = signedRouteFrame(neighbor, listOf(Triple(ghost(2), 256L, 2147483647L)))
        assertEquals("route-update", victim.receive(atCap))
        val stored = victim.routes.lookup(ghost(2))
        assertNotNull(stored, "a seqno at the cap is accepted")
        assertEquals(2147483647, stored!!.seqno)
        assertEquals(2147483647, victim.routes.seenSeqno(ghost(2)))
        victim.stop()
    }

    @Test
    fun `beacon counter past int32 cap rejected, cap accepted`() {
        val victim = node("Victim")
        val sender = Identity.generate("Sender")
        val stampUs = System.currentTimeMillis() * 1000L

        // Genuinely signed, one past the cap: not a neighbor, and nothing
        // about it is remembered (the cap frame below is not rate-limited
        // by it either).
        val pastCap = signedBeaconFrame(sender, 2147483648L, stampUs)
        assertTrue(pastCap.size <= 200, "the frame fits a LoRa frame: ${pastCap.size}")
        assertEquals("beacon", victim.receive(pastCap))
        assertNull(victim.presence.get(sender.nodeId), "past the cap is not a neighbor")

        // Exactly at the cap: a neighbor, with that counter.
        val atCap = signedBeaconFrame(sender, 2147483647L, stampUs)
        assertEquals("beacon", victim.receive(atCap))
        val info = victim.presence.get(sender.nodeId)
        assertNotNull(info, "a counter at the cap is accepted")
        assertEquals(2147483647, info!!.counter)
        victim.stop()
    }

    @Test
    fun `own beacon counter resets at cap, peer accepts restart`() {
        val transport = RecordingTransport()
        val sender = node("Sender", transport)
        val peer = node("Peer")
        // One beacon short of the cap. Before the fix the second beacon
        // below wrapped the counter negative and creation threw -- inside
        // the beacon thread's one try block, so beacons, periodic routes
        // and queue retries all went silent until restart.
        setPrivateInt(sender, "beaconCounter", 2147483646)

        val first = sender.sendBeacon()
        assertEquals(2147483647, first.counter)
        peer.receive(first.toBytes())
        assertEquals(2147483647, peer.presence.get(sender.nodeId)?.counter)

        // The next beacon would pass the cap: it resets to 1 instead, with
        // a strictly newer signed timestamp (wait for the wall clock to
        // move, so the peer can tell the restart from a replay), and the
        // peer's monotonic clock moves past the beacon rate limit.
        while (System.currentTimeMillis() <= first.timestampUs / 1000L) {
            Thread.sleep(1)
        }
        nowMs += 1_000L
        val second = sender.sendBeacon()
        assertEquals(1, second.counter, "the own counter resets, never wraps")
        assertTrue(second.timestampUs > first.timestampUs, "a newer signed timestamp")
        peer.receive(second.toBytes())
        assertEquals(
            1,
            peer.presence.get(sender.nodeId)?.counter,
            "the peer accepts the reset as a restart",
        )

        // And the node still advertises routes: its own route reaches the
        // peer's table, so the cap silenced nothing.
        transport.sent.clear()
        assertTrue(sender.advertiseRoutes() >= 1, "periodic routes still go out")
        for (raw in transport.sent) peer.receive(raw)
        val route = peer.routes.lookup(sender.nodeId)
        assertNotNull(route, "the peer installs the sender's own route")
        assertEquals(1, route!!.seqno)
        sender.stop()
        peer.stop()
    }

    @Test
    fun `bumpOwnSeqno saturates at int32 cap and rotation restarts the generation`() {
        val table = RouteTable(ghost(10), clock = { nowMs })
        setPrivateInt(table, "ownSeqno", 2147483646)
        assertEquals(2147483647, table.bumpOwnSeqno(), "the last real generation")
        assertEquals(2147483647, table.bumpOwnSeqno(), "saturated, never wrapped negative")
        assertEquals(2147483647, table.bumpOwnSeqno(), "still saturated")
        assertEquals(2147483647, table.ownSeqno)

        // The documented way out of the cap must actually work: a rotated
        // identity is a new destination, so its generation starts at 1
        // again instead of carrying the retired address's saturation.
        table.reidentify(ghost(11))
        assertEquals(1, table.ownSeqno, "a new identity starts its own generation")
        assertEquals(2, table.bumpOwnSeqno())
    }

    @Test
    fun `etx window clamps a cap-sized counter gap`() {
        val table = NeighborTable(clock = { nowMs })
        val alice = Identity.generate("Alice")
        val stampUs = System.currentTimeMillis() * 1000L
        assertEquals("accepted", table.update(Beacon.create(alice, 1, timestampUs = stampUs)))
        nowMs += 1_000L
        // A gap of two billion expected beacons fills the 16-beacon window
        // once -- 15 missed and this one received -- with no overflow in
        // the gap arithmetic and no unbounded window.
        assertEquals(
            "accepted",
            table.update(Beacon.create(alice, 2147483647, timestampUs = stampUs + 1_000_000L)),
        )
        assertEquals(2147483647, table.get(alice.nodeId)?.counter)
        assertEquals(1.0 / 16.0, table.linkQuality(alice.nodeId))
    }

    @Test
    fun `table and creation entry points refuse out-of-range counters`() {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        // The wire decoders refuse these first; the tables and builders
        // refuse them again, so a directly built object cannot plant a
        // counter the wire would never carry.
        val presence = NeighborTable(clock = { nowMs })
        val unsigned = Beacon(
            nodeId = alice.nodeId,
            signingPubkey = alice.publicKeyBytes,
            encryptionPubkey = alice.encryptionPublicKeyBytes,
            counter = 0,
            timestampUs = System.currentTimeMillis() * 1000L,
            name = "Alice",
            signature = ByteArray(64),
        )
        assertEquals("counter-out-of-range", presence.update(unsigned))
        assertEquals("counter-out-of-range", presence.update(unsigned.copy(counter = -1)))
        assertNull(presence.get(alice.nodeId))

        val routes = RouteTable(alice.nodeId, clock = { nowMs })
        assertEquals("rejected", routes.update(bob.nodeId, bob.nodeId, 0, 256))
        assertEquals("rejected", routes.update(bob.nodeId, bob.nodeId, -1, 256))
        assertNull(routes.lookup(bob.nodeId))

        assertThrows<IllegalArgumentException> { Beacon.create(alice, counter = 0) }
        val badEntry = RouteUpdate(
            signerPubkey = alice.publicKeyBytes,
            entries = listOf(RouteEntry(bob.nodeId, 256, 0)),
        ).sign(alice.signingKeyPair.private, alice.publicKeyBytes)
        assertThrows<IllegalArgumentException> { encodeRouteUpdate(badEntry) }

        // Signing an update built without a signer key signs the key it
        // is given, not an empty one: the frame verifies as its signer.
        val unkeyed = RouteUpdate(entries = listOf(RouteEntry(bob.nodeId, 256, 1)))
            .sign(alice.signingKeyPair.private, alice.publicKeyBytes)
        assertTrue(decodeRouteUpdate(encodeRouteUpdate(unkeyed)).verify(alice.nodeId))
    }
}
