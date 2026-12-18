package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

// ---------------------------------------------------------------------------
// Triggered route updates are budgeted (SPEC sections 4.5/4.7): a
// current neighbor alternating one destination between finite and
// infinite metric with a rising sequence number qualifies as
// new/retracted every time, so before this budget 1000 signed frames
// drew 1000 victim emissions, charged to nothing. The fix is a
// separate triggered-route budget (256 frames per control window by
// default, the `triggeredRouteBudget` option) plus a fixed
// per-destination cap of 4 triggered emissions per window, on one
// code path that also carries neighbor-expiry retractions. The own
// periodic advertisement stays exempt, and the local route table is
// always applied — only emission is suppressed.
//
// Oracle: real frames counted at the transport and decoded back
// (route marker, destinations, metrics), never a replication of the
// budget arithmetic. Simulation only: an in-memory recording
// transport and an injected clock, no radio.
// ---------------------------------------------------------------------------

class TriggeredRouteBudgetTest {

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

    private class Fixture(
        triggeredRouteBudget: Int = DEFAULT_TRIGGERED_ROUTE_BUDGET,
        controlFrameWindowMs: Long = DEFAULT_CONTROL_FRAME_WINDOW_MS,
    ) {
        var nowMs: Long = 1_000_000L
        val transport = RecordingTransport()
        val identity: Identity = Identity.generate("Victim")
        val node = MeshNode(
            identity = identity,
            transports = listOf(transport),
            presence = NeighborTable(clock = { nowMs }),
            routeTable = RouteTable(identity.nodeId, clock = { nowMs }),
            controlFrameWindowMs = controlFrameWindowMs,
            triggeredRouteBudget = triggeredRouteBudget,
        )
        private var beaconCounter = 0

        /** Make [who] a current neighbor through its real signed beacon. */
        fun neighbor(who: Identity) {
            beaconCounter += 1
            node.receive(Beacon.create(who, beaconCounter).toBytes())
            assertTrue(who.nodeId in node.presence, "beacon must be accepted")
            transport.sent.clear()
        }

        /** Deliver one real signed route-update frame from [signer]. */
        fun update(signer: Identity, vararg entries: RouteEntry) {
            val frame = RouteUpdate(
                signerPubkey = signer.publicKeyBytes,
                entries = entries.sortedBy { it.destination },
            ).sign(signer.signingKeyPair.private, signer.publicKeyBytes)
            assertEquals("route-update", node.receive(encodeRouteUpdate(frame)))
        }

        /** Flip [destination] through [seqnos]: odd finite, even infinite. */
        fun flip(signer: Identity, destination: String, seqnos: IntRange) {
            for (seqno in seqnos) {
                val metric = if (seqno % 2 == 1) LINK_COST else INFINITY_METRIC
                update(signer, RouteEntry(destination, metric, seqno))
            }
        }

        /** Every route-update frame the node really transmitted, decoded. */
        fun routeFrames(): List<RouteUpdate> =
            transport.sent.filter { isRouteUpdate(it) }.map { decodeRouteUpdate(it) }
    }

    /** A ghost destination an attacker can invent at will. */
    private fun ghost(n: Int): String = "%064x".format(0xD000 + n)

    @Test
    fun `flip-flopping one destination draws four triggered frames, not hundreds`() {
        val f = Fixture()
        val attacker = Identity.generate("Attacker")
        f.neighbor(attacker)
        val d = ghost(1)
        f.flip(attacker, d, 1..200)
        // 200 qualifying signed frames (new/retracted every time),
        // exactly the per-destination cap out — a legitimate
        // new -> retract -> new -> retract, frozen clock included.
        val frames = f.routeFrames()
        assertEquals(4, frames.size)
        assertEquals(
            listOf(false, true, false, true),
            frames.map { it.entries.single().metric == INFINITY_METRIC },
        )
        assertTrue(frames.all { it.entries.single().destination == d })
        assertTrue(
            frames.all { Crypto.nodeIdFromPublicKey(it.signerPubkey) == f.node.nodeId },
            "the victim advertises its own table, signed by itself",
        )
        // The local table is ALWAYS applied: the last flip was a
        // retraction, and one more finite frame — emission still
        // suppressed — puts the route back locally.
        assertNull(f.node.routes.lookup(d))
        f.flip(attacker, d, 201..201)
        assertEquals(4, f.routeFrames().size)
        assertNotNull(f.node.routes.lookup(d), "suppression gates emission, never the table")
    }

    @Test
    fun `a capped destination cannot starve a legitimate new route`() {
        val f = Fixture()
        val attacker = Identity.generate("Attacker")
        val honest = Identity.generate("Honest")
        f.neighbor(attacker)
        f.neighbor(honest)
        val d = ghost(1)
        val e = ghost(2)
        f.flip(attacker, d, 1..20) // d spent its 4, ends retracted
        assertEquals(4, f.routeFrames().size)
        // One frame from another neighbor carrying both the capped
        // destination (new again, higher seqno) and a legitimate new
        // route: the capped entry is filtered, the new one goes out
        // at once — the aggregate budget was never the attacker's.
        f.update(
            honest,
            RouteEntry(d, LINK_COST, 21),
            RouteEntry(e, LINK_COST, 1),
        )
        val frames = f.routeFrames()
        assertEquals(5, frames.size)
        assertEquals(listOf(e), frames.last().entries.map { it.destination })
        assertNotNull(f.node.routes.lookup(d), "the filtered route still applied locally")
        assertNotNull(f.node.routes.lookup(e))
    }

    @Test
    fun `aggregate budget caps distinct destinations and the window frees it`() {
        val f = Fixture(triggeredRouteBudget = 2)
        val neighbor = Identity.generate("Neighbor")
        f.neighbor(neighbor)
        // Rotating destinations defeats the per-destination cap
        // alone; the aggregate stops it at the budget.
        for (n in 1..3) f.update(neighbor, RouteEntry(ghost(n), LINK_COST, 1))
        assertEquals(2, f.routeFrames().size)
        for (n in 1..3) {
            assertNotNull(f.node.routes.lookup(ghost(n)), "local table always applied")
        }
        // One millisecond short of the window the budget is still spent.
        f.nowMs += DEFAULT_CONTROL_FRAME_WINDOW_MS - 1
        f.update(neighbor, RouteEntry(ghost(4), LINK_COST, 1))
        assertEquals(2, f.routeFrames().size)
        // At the window edge the oldest emissions slide out.
        f.nowMs += 1
        f.update(neighbor, RouteEntry(ghost(5), LINK_COST, 1))
        val frames = f.routeFrames()
        assertEquals(3, frames.size)
        assertEquals(listOf(ghost(5)), frames.last().entries.map { it.destination })
    }

    @Test
    fun `a suppressed frame counts for nobody`() {
        val f = Fixture(triggeredRouteBudget = 4)
        val neighbor = Identity.generate("Neighbor")
        f.neighbor(neighbor)
        for (n in 1..4) f.update(neighbor, RouteEntry(ghost(n), LINK_COST, 1))
        assertEquals(4, f.routeFrames().size)
        // Half a window later the aggregate is still spent, and the
        // victim destination flips 10 suppressed times. If a
        // suppressed frame recorded its destination, those times
        // would still be inside the window below and the destination
        // would get nothing.
        val c = ghost(9)
        f.nowMs += DEFAULT_CONTROL_FRAME_WINDOW_MS / 2
        f.flip(neighbor, c, 1..10)
        assertEquals(4, f.routeFrames().size)
        // The spenders slide out; the destination keeps its whole
        // per-destination allowance of 4.
        f.nowMs += DEFAULT_CONTROL_FRAME_WINDOW_MS / 2
        f.flip(neighbor, c, 11..20)
        assertEquals(8, f.routeFrames().size)
    }

    @Test
    fun `periodic advertisement is exempt and records nothing`() {
        // Exempt: with the triggered budget spent, the periodic still
        // carries the full live table, the suppressed route included.
        val f = Fixture(triggeredRouteBudget = 1)
        val neighbor = Identity.generate("Neighbor")
        f.neighbor(neighbor)
        f.update(neighbor, RouteEntry(ghost(1), LINK_COST, 1))
        f.update(neighbor, RouteEntry(ghost(2), LINK_COST, 1)) // suppressed
        assertEquals(1, f.routeFrames().size)
        f.transport.sent.clear()
        val sent = f.node.advertiseRoutes()
        val frames = f.routeFrames()
        assertEquals(sent, frames.size)
        assertEquals(
            setOf(f.node.nodeId, ghost(1), ghost(2)),
            frames.flatMap { it.entries }.map { it.destination }.toSet(),
            "the safety net carries what the spent budget delayed",
        )

        // Records nothing: periodic rounds never eat a destination's
        // triggered allowance.
        val g = Fixture()
        val other = Identity.generate("Other")
        g.neighbor(other)
        val d = ghost(3)
        g.flip(other, d, 1..1) // 1 triggered
        repeat(8) { g.node.advertiseRoutes() }
        g.transport.sent.clear()
        g.flip(other, d, 2..10)
        assertEquals(3, g.routeFrames().size, "4 triggered in all, periodic uncounted")
    }

    @Test
    fun `neighbor-expiry retractions ride the same triggered budget`() {
        // A window far longer than neighbor expiry, so the budget
        // spent learning the routes is still spent when they retract.
        // Two destinations in one update chunk into ONE frame, one slot.
        fun run(budget: Int): Pair<Fixture, Identity> {
            val f = Fixture(
                triggeredRouteBudget = budget,
                controlFrameWindowMs = 600_000L,
            )
            val neighbor = Identity.generate("Neighbor")
            f.neighbor(neighbor)
            f.update(
                neighbor,
                RouteEntry(ghost(1), LINK_COST, 1),
                RouteEntry(ghost(2), LINK_COST, 1),
            )
            assertEquals(1, f.routeFrames().size, "two entries, one frame, one slot")
            f.transport.sent.clear()
            f.nowMs += 90_001L // past the 90 s neighbor expiry
            assertEquals(listOf(neighbor.nodeId), f.node.pruneNeighbors())
            return f to neighbor
        }

        // Budget left: the retractions go out, both destinations at
        // infinite metric, exactly as before this budget existed.
        val (open, _) = run(budget = 2)
        val retractions = open.routeFrames()
        assertEquals(1, retractions.size)
        assertEquals(
            setOf(ghost(1), ghost(2)),
            retractions.single().entries.map { it.destination }.toSet(),
        )
        assertTrue(retractions.single().entries.all { it.metric == INFINITY_METRIC })

        // Budget spent: the retraction emission is suppressed, but
        // the local state is fully applied — neighbor gone, routes
        // gone. Declared residual: a stale downstream copy then
        // lives until route expiry, since the periodic carries live
        // routes only.
        val (spent, neighbor) = run(budget = 1)
        assertEquals(0, spent.routeFrames().size)
        assertTrue(neighbor.nodeId !in spent.node.presence)
        assertNull(spent.node.routes.lookup(ghost(1)))
        assertNull(spent.node.routes.lookup(ghost(2)))
    }

    @Test
    fun `triggered route budget option is validated and readable`() {
        assertEquals(256, Fixture().node.triggeredRouteBudget)
        assertEquals(7, Fixture(triggeredRouteBudget = 7).node.triggeredRouteBudget)
        assertThrows<IllegalArgumentException> { Fixture(triggeredRouteBudget = 0) }
    }
}
