package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

// ---------------------------------------------------------------------------
// Tests for Babel-inspired distance-vector routing (Routing.kt):
// the route-update frame (signed, fits LoRa with 2 entries) and the
// route table (Babel's feasibility condition, retractions, expiry).
// ---------------------------------------------------------------------------

class RoutingTest {

    private class FakeClock(var nowMs: Long = 1_000_000L) {
        fun advance(ms: Long) {
            nowMs += ms
        }
    }

    private fun signedUpdate(signer: Identity, entries: List<RouteEntry>): RouteUpdate =
        RouteUpdate(
            signerPubkey = signer.publicKeyBytes,
            entries = entries.sortedBy { it.destination },
        ).sign(signer.signingKeyPair.private, signer.publicKeyBytes)

    // -- the route-update frame -------------------------------------------

    @Test
    fun `route update round-trips and verifies`() {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val carol = Identity.generate("Carol")
        val update = signedUpdate(
            alice,
            listOf(RouteEntry(bob.nodeId, 0, 1), RouteEntry(carol.nodeId, 256, 3)),
        )
        val decoded = decodeRouteUpdate(encodeRouteUpdate(update))
        assertEquals(update.entries, decoded.entries)
        assertTrue(decoded.verify(alice.nodeId))
        assertFalse(decoded.verify(bob.nodeId)) // signed by Alice, not Bob
    }

    @Test
    fun `route update tampered entry fails verify`() {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val update = signedUpdate(alice, listOf(RouteEntry(bob.nodeId, 0, 1)))
        val decoded = decodeRouteUpdate(encodeRouteUpdate(update))
        val tampered = decoded.copy(entries = listOf(RouteEntry(bob.nodeId, 999, 1)))
        assertFalse(tampered.verify(alice.nodeId))
    }

    @Test
    fun `route update frame fits lora with 2 entries`() {
        val alice = Identity.generate("Alice")
        val others = (0..2).map { Identity.generate("N$it") }
        val one = signedUpdate(alice, listOf(RouteEntry(others[0].nodeId, 0, 1)))
        assertEquals(153, encodeRouteUpdate(one).size)
        val two = signedUpdate(
            alice,
            listOf(RouteEntry(others[0].nodeId, 0, 1), RouteEntry(others[1].nodeId, 256, 1)),
        )
        assertEquals(192, encodeRouteUpdate(two).size)
        assertTrue(encodeRouteUpdate(two).size <= 200)
        val three = signedUpdate(
            alice,
            listOf(
                RouteEntry(others[0].nodeId, 0, 1),
                RouteEntry(others[1].nodeId, 256, 1),
                RouteEntry(others[2].nodeId, 512, 1),
            ),
        )
        assertThrows<IllegalArgumentException> { encodeRouteUpdate(three) }
        assertTrue(three.toBytes().size > 200)
    }

    @Test
    fun `isRouteUpdate discriminates frames`() {
        val alice = Identity.generate("Alice")
        val beacon = Beacon.create(alice, 1)
        assertFalse(isRouteUpdate(beacon.toBytes()))
        val ack = Ack("aa".repeat(16), 1, setOf(0)).sign(
            alice.signingKeyPair.private, alice.publicKeyBytes,
        )
        assertFalse(isRouteUpdate(encodeAck(ack)))
        assertFalse(isRouteUpdate("not cbor".toByteArray()))
        assertFalse(isRouteUpdate("{}".toByteArray()))
        val update = signedUpdate(alice, listOf(RouteEntry(alice.nodeId, 0, 1)))
        assertTrue(isRouteUpdate(encodeRouteUpdate(update)))
    }

    @Test
    fun `decode rejects malformed updates`() {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val good = cborMapOf(
            CborValue.IntVal(1) to CborValue.Text(ROUTE_MARKER),
            CborValue.IntVal(2) to CborValue.Bytes(alice.publicKeyBytes),
            CborValue.IntVal(3) to CborValue.Array(
                listOf(
                    CborValue.Array(
                        listOf(
                            CborValue.Bytes(bob.nodeId.hexToBytes()),
                            CborValue.IntVal(0),
                            CborValue.IntVal(1),
                        ),
                    ),
                ),
            ),
            CborValue.IntVal(4) to CborValue.Bytes(ByteArray(64)),
        )
        fun withChange(vararg changes: Pair<CborValue, CborValue>): ByteArray {
            val entries = good.entries.toMutableList()
            for ((key, value) in changes) {
                val index = entries.indexOfFirst { it.first == key }
                if (index >= 0) entries[index] = key to value else entries.add(key to value)
            }
            return Cbor.encode(CborValue.Map(entries))
        }
        assertEquals(
            listOf(RouteEntry(bob.nodeId, 0, 1)),
            decodeRouteUpdate(withChange()).entries,
        )
        assertThrows<IllegalArgumentException> {
            decodeRouteUpdate(withChange(CborValue.IntVal(1) to CborValue.Text("RMP-ACK")))
        }
        assertThrows<IllegalArgumentException> {
            decodeRouteUpdate(withChange(CborValue.IntVal(2) to CborValue.Bytes(ByteArray(4))))
        }
        assertThrows<IllegalArgumentException> {
            decodeRouteUpdate(withChange(CborValue.IntVal(4) to CborValue.Bytes(ByteArray(4))))
        }
        assertThrows<IllegalArgumentException> { // metric above infinity
            decodeRouteUpdate(
                withChange(
                    CborValue.IntVal(3) to CborValue.Array(
                        listOf(
                            CborValue.Array(
                                listOf(
                                    CborValue.Bytes(bob.nodeId.hexToBytes()),
                                    CborValue.IntVal(65536),
                                    CborValue.IntVal(1),
                                ),
                            ),
                        ),
                    ),
                ),
            )
        }
        assertThrows<IllegalArgumentException> { // seqno 0
            decodeRouteUpdate(
                withChange(
                    CborValue.IntVal(3) to CborValue.Array(
                        listOf(
                            CborValue.Array(
                                listOf(
                                    CborValue.Bytes(bob.nodeId.hexToBytes()),
                                    CborValue.IntVal(0),
                                    CborValue.IntVal(0),
                                ),
                            ),
                        ),
                    ),
                ),
            )
        }
        assertThrows<IllegalArgumentException> { // same destination twice
            decodeRouteUpdate(
                withChange(
                    CborValue.IntVal(3) to CborValue.Array(
                        listOf(
                            CborValue.Array(
                                listOf(
                                    CborValue.Bytes(bob.nodeId.hexToBytes()),
                                    CborValue.IntVal(0),
                                    CborValue.IntVal(1),
                                ),
                            ),
                            CborValue.Array(
                                listOf(
                                    CborValue.Bytes(bob.nodeId.hexToBytes()),
                                    CborValue.IntVal(256),
                                    CborValue.IntVal(1),
                                ),
                            ),
                        ),
                    ),
                ),
            )
        }
    }

    // -- the route table ----------------------------------------------------

    @Test
    fun `table stores route with link cost`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 0))
        val route = table.lookup("dest")
        assertNotNull(route)
        assertEquals("next", route!!.nextHop)
        assertEquals(LINK_COST, route.metric) // advertised 0 + one link
        assertEquals(1, route.seqno)
    }

    // -- link cost: ETX-like, from the measured beacon-reception ratio --

    @Test
    fun `link cost for quality`() {
        assertEquals(LINK_COST, linkCostForQuality(null)) // unmeasured: assume good
        assertEquals(LINK_COST, linkCostForQuality(1.0))
        assertEquals(2 * LINK_COST, linkCostForQuality(0.5))
        assertEquals(4 * LINK_COST, linkCostForQuality(0.25))
        assertEquals(2560, linkCostForQuality(0.1)) // ceil(256 / 0.1)
        assertEquals(MAX_LINK_COST, linkCostForQuality(1.0 / 16.0)) // worst measurable
        assertEquals(MAX_LINK_COST, linkCostForQuality(0.01)) // capped, not infinite
        assertEquals(MAX_LINK_COST, linkCostForQuality(0.0))
        assertThrows<IllegalArgumentException> { linkCostForQuality(1.5) }
        assertThrows<IllegalArgumentException> { linkCostForQuality(-0.1) }
    }

    @Test
    fun `table stores route with measured link cost`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 0, linkCost = 512))
        val route = table.lookup("dest")
        assertEquals(512, route!!.metric) // advertised 0 + the measured link
        assertEquals(512, route.linkCost)
    }

    @Test
    fun `table rejects bad link cost`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("rejected", table.update("dest", "next", 1, 0, linkCost = 0))
        assertEquals("rejected", table.update("dest", "next", 1, 0, linkCost = MAX_LINK_COST + 1))
        assertNull(table.lookup("dest"))
    }

    @Test
    fun `refresh recosts route when link degrades`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 0, linkCost = LINK_COST))
        assertEquals(LINK_COST, table.lookup("dest")!!.metric)
        // The same neighbor re-advertises the same destination at the
        // same advertised metric, but this node's link to it degraded:
        // the route is re-costed in place instead of waiting for expiry.
        assertEquals("refreshed", table.update("dest", "next", 1, 0, linkCost = 1024))
        val route = table.lookup("dest")!!
        assertEquals(1024, route.metric)
        assertEquals(1024, route.linkCost)
        assertEquals("next", route.nextHop) // re-costed, never re-routed
    }

    @Test
    fun `refresh recosts route when link improves`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 0, linkCost = 1024))
        // The same neighbor re-advertises the same destination at the
        // same advertised metric, but this node's link to it improved:
        // the strictly better metric is accepted (a new best route).
        assertEquals("accepted", table.update("dest", "next", 1, 0, linkCost = LINK_COST))
        assertEquals(LINK_COST, table.lookup("dest")!!.metric)
        assertEquals(LINK_COST, table.lookup("dest")!!.linkCost)
    }

    @Test
    fun `refresh still rejects metric increase from neighbor`() {
        // A higher metric *advertised by the neighbor* is still rejected,
        // even from the same next hop: counting to infinity stays
        // impossible. Only this node's own link cost may raise a metric.
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 0))
        assertEquals("rejected", table.update("dest", "next", 1, 256))
        assertEquals(LINK_COST, table.lookup("dest")!!.metric)
    }

    @Test
    fun `refresh recosting lets a better path win`() {
        // The direct link degrades, so the route through another neighbor
        // — advertised at the same time, at a higher metric — wins.
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "direct", 1, 0, linkCost = LINK_COST))
        assertEquals("direct", table.lookup("dest")!!.nextHop)
        assertEquals("refreshed", table.update("dest", "direct", 1, 0, linkCost = 1024))
        assertEquals(1024, table.lookup("dest")!!.metric)
        assertEquals("accepted", table.update("dest", "relay", 1, 256, linkCost = LINK_COST))
        val route = table.lookup("dest")!!
        assertEquals("relay", route.nextHop)
        assertEquals(2 * LINK_COST, route.metric)
    }

    @Test
    fun `table rejects self routes`() {
        val clock = FakeClock()
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val table = RouteTable(alice.nodeId, clock = { clock.nowMs })
        assertEquals("rejected", table.update(alice.nodeId, bob.nodeId, 1, 0))
        assertEquals("rejected", table.update(bob.nodeId, alice.nodeId, 1, 0))
    }

    @Test
    fun `feasibility newer seqno wins even with worse metric`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next-a", 1, 0))
        assertEquals("accepted", table.update("dest", "next-b", 2, 5000))
        val route = table.lookup("dest")
        assertEquals("next-b", route!!.nextHop)
        assertEquals(5000 + LINK_COST, route.metric)
    }

    @Test
    fun `feasibility same seqno lower metric wins`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next-a", 1, 512))
        assertEquals("accepted", table.update("dest", "next-b", 1, 256))
        assertEquals("next-b", table.lookup("dest")!!.nextHop)
    }

    @Test
    fun `feasibility same seqno worse metric rejected`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next-a", 1, 0))
        assertEquals("rejected", table.update("dest", "next-b", 1, 256))
        assertEquals("next-a", table.lookup("dest")!!.nextHop)
    }

    @Test
    fun `feasibility older seqno rejected`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next-a", 5, 0))
        assertEquals("rejected", table.update("dest", "next-b", 4, 0))
        assertEquals(5, table.lookup("dest")!!.seqno)
    }

    @Test
    fun `refresh extends expiry without changing route`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 0))
        clock.advance(80_000)
        assertEquals("refreshed", table.update("dest", "next", 1, 0))
        clock.advance(80_000) // 160 s after the first update, 80 after the refresh
        assertNotNull(table.lookup("dest"))
        clock.advance(20_000) // past the refreshed expiry
        assertNull(table.lookup("dest"))
    }

    @Test
    fun `retraction removes and blocks stale then expires`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "next", 1, 256))
        assertEquals("retracted", table.update("dest", "next", 1, INFINITY_METRIC))
        assertNull(table.lookup("dest"))
        // A stale finite advertisement from the same generation must
        // not resurrect the retracted route.
        assertEquals("rejected", table.update("dest", "next", 1, 0))
        assertNull(table.lookup("dest"))
        // After the source-table entry expires, the destination is
        // re-learnable from scratch.
        clock.advance(91_000)
        assertEquals("accepted", table.update("dest", "next", 1, 0))
    }

    @Test
    fun `retraction only concerns the path through its sender`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", table.update("dest", "c", 1, 0)) // direct, via C
        assertEquals("rejected", table.update("dest", "a", 1, INFINITY_METRIC))
        assertNotNull(table.lookup("dest"))
        assertEquals("c", table.lookup("dest")!!.nextHop)
        // ... but a retraction from C itself does remove it.
        assertEquals("retracted", table.update("dest", "c", 1, INFINITY_METRIC))
        assertNull(table.lookup("dest"))
    }

    @Test
    fun `table expiry and removeVia`() {
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        table.update("d1", "b", 1, 0)
        table.update("d2", "b", 1, 0)
        table.update("d3", "c", 1, 0)
        val removed = table.removeVia("b")
        assertEquals(listOf("d1", "d2"), removed.map { it.destination })
        assertNotNull(table.lookup("d3"))
        clock.advance(91_000)
        assertEquals("d3", table.prune()[0].destination)
        assertEquals(0, table.size())
    }

    @Test
    fun `table full ignores new destinations`() {
        val clock = FakeClock()
        val table = RouteTable("self", maxRoutes = 2, clock = { clock.nowMs })
        assertEquals("accepted", table.update("d1", "n", 1, 0))
        assertEquals("accepted", table.update("d2", "n", 1, 0))
        assertEquals("rejected", table.update("d3", "n", 1, 0))
        // ... but an existing route can still improve.
        assertEquals("accepted", table.update("d1", "n", 2, 0))
    }

    @Test
    fun `source table capped against retraction flood`() {
        // A retraction for a destination with no route still stored
        // a source-table entry, so one neighbor advertising
        // retractions for ever-new destinations grew it without
        // bound (the route table itself was already capped). Past
        // the cap the oldest entry with no live route is evicted,
        // and an entry backing a live route is never evicted —
        // losing it would let an older generation overwrite that
        // route.
        val clock = FakeClock()
        val table = RouteTable(
            "self", clock = { clock.nowMs }, maxSeenDestinations = 3,
        )
        for (i in 0 until 16) {
            assertEquals("ignored", table.update("r$i", "n", 1, INFINITY_METRIC))
        }
        assertEquals(0, table.size())
        assertNull(table.seenSeqno("r12"))
        assertEquals(1, table.seenSeqno("r13"))
        assertEquals(1, table.seenSeqno("r15"))
        // The newest retraction still blocks a stale finite
        // advertisement from its generation; the evicted oldest no
        // longer does (the documented cost, like expiry).
        assertEquals("rejected", table.update("r15", "n", 1, 0))
        assertEquals("accepted", table.update("r0", "n", 1, 0))
        // "r0" is now a live route: a further flood evicts the
        // retraction-only entries around it, never its own.
        for (i in 16 until 24) {
            assertEquals("ignored", table.update("r$i", "n", 1, INFINITY_METRIC))
        }
        assertEquals(1, table.seenSeqno("r0"))
        assertNotNull(table.lookup("r0"))
        // With every entry backing a live route, a retraction for
        // an unknown destination is ignored and not remembered, and
        // a new finite route is rejected rather than stored
        // unremembered.
        val full = RouteTable(
            "self", maxRoutes = 8, clock = { clock.nowMs },
            maxSeenDestinations = 2,
        )
        assertEquals("accepted", full.update("d1", "n", 1, 0))
        assertEquals("accepted", full.update("d2", "n", 1, 0))
        assertEquals("ignored", full.update("dx", "n", 1, INFINITY_METRIC))
        assertNull(full.seenSeqno("dx"))
        assertEquals("rejected", full.update("d3", "n", 1, 0))
        assertNull(full.lookup("d3"))
        // Retracting a live route still works and keeps its
        // generation.
        assertEquals("retracted", full.update("d1", "n", 1, INFINITY_METRIC))
        assertEquals("rejected", full.update("d1", "n", 1, 0))
        assertThrows<IllegalArgumentException> {
            RouteTable("self", maxSeenDestinations = 0)
        }
    }

    @Test
    fun `route metric never reaches infinity too-far rejected ETX crossing recovers`() {
        // The link cost was added uncapped: a finite advertisement
        // near infinity was stored at or above INFINITY_METRIC, so
        // lookup returned it while peers rejected the whole frame
        // that re-advertised it.
        val clock = FakeClock()
        val table = RouteTable("self", clock = { clock.nowMs })
        // Boundary: a total of 65534 is storable, 65535 is not. The
        // too-far entry records no sequence number, so a clean
        // advertisement from the same generation still wins.
        assertEquals("accepted", table.update("edge", "next", 1, 65278, linkCost = 256))
        assertEquals(65534, table.lookup("edge")!!.metric)
        assertEquals("rejected", table.update("too-far", "next", 1, 65279, linkCost = 256))
        assertNull(table.lookup("too-far"))
        assertNull(table.seenSeqno("too-far"))
        assertEquals("accepted", table.update("too-far", "next", 1, 0, linkCost = 256))
        assertEquals(256, table.lookup("too-far")!!.metric)
        // A ghost just below infinity is too far once the link is added.
        assertEquals("rejected", table.update("ghost", "next", 1, 65534, linkCost = 256))
        assertNull(table.lookup("ghost"))
        assertEquals("accepted", table.update("ghost", "next", 1, 0, linkCost = 256))

        // ETX crossing: only this node's link cost moved, and the new
        // total reaches infinity, so the route is dropped as
        // unreachable while its generation stays remembered.
        val crossing = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", crossing.update("dest", "next-a", 5, 63000, linkCost = 256))
        assertEquals(63256, crossing.lookup("dest")!!.metric)
        assertEquals("unreachable", crossing.update("dest", "next-a", 5, 63000, linkCost = 4096))
        assertNull(crossing.lookup("dest"))
        // An older generation stays rejected, and so does another
        // neighbor that is not strictly better than the dropped
        // route's feasibility distance.
        assertEquals("rejected", crossing.update("dest", "next-b", 4, 0, linkCost = 256))
        assertEquals("rejected", crossing.update("dest", "next-b", 5, 65000, linkCost = 256))
        assertNull(crossing.lookup("dest"))
        assertEquals("accepted", crossing.update("dest", "next-b", 5, 1000, linkCost = 256))
        assertEquals(1256, crossing.lookup("dest")!!.metric)

        // The same drop, then the same link improves enough: the same
        // neighbor at the same advertised metric recovers the route,
        // even above the dropped metric.
        val improved = RouteTable("self", clock = { clock.nowMs })
        assertEquals("accepted", improved.update("dest", "next-a", 5, 63000, linkCost = 256))
        assertEquals("unreachable", improved.update("dest", "next-a", 5, 63000, linkCost = 4096))
        assertNull(improved.lookup("dest"))
        assertEquals("accepted", improved.update("dest", "next-a", 5, 63000, linkCost = 512))
        assertEquals(63512, improved.lookup("dest")!!.metric)
    }

    @Test
    fun `replayed retraction cannot keep a destination dead`() {
        // A retraction is one-shot state, never a refresh (SPEC 4.7).
        // Route frames carry no timestamp or nonce, so anyone in range
        // can capture an honest neighbor's one-shot retraction and
        // replay the exact bytes while the signer remains a neighbor.
        // That used to renew the tombstone's 90 s expiry (and its
        // eviction place) every time, even with no route left to
        // remove, so one captured frame a minute suppressed a live
        // destination's route forever. Times are literals against the
        // 90 s expiry; the oracle is the observable outcome and
        // lookup. Simulation only; no radio.
        val clock = FakeClock()
        fun node(name: String): MeshNode {
            val identity = Identity.generate(name)
            return MeshNode(
                identity = identity,
                presence = NeighborTable(clock = { clock.nowMs }),
                routeTable = RouteTable(identity.nodeId, clock = { clock.nowMs }),
            )
        }
        val victim = node("V")
        val relay = node("R")
        val destination = Identity.generate("D").nodeId
        val finite = encodeRouteUpdate(
            signedUpdate(relay.identity, listOf(RouteEntry(destination, 256, 1))),
        )
        val retraction = encodeRouteUpdate(
            signedUpdate(relay.identity, listOf(RouteEntry(destination, 65535, 1))),
        )
        // The signer stays an honest current neighbor throughout:
        // that is what makes the captured frame replayable at all.
        fun beacon() = victim.receive(relay.sendBeacon().toBytes())
        beacon()
        assertEquals("route-update", victim.receive(finite))
        assertEquals(relay.nodeId, victim.routes.lookup(destination)!!.nextHop)
        assertEquals(512, victim.routes.lookup(destination)!!.metric)
        assertEquals("route-update", victim.receive(retraction))
        assertNull(victim.routes.lookup(destination))
        clock.advance(60_000)
        beacon()
        victim.receive(retraction) // the captured bytes, replayed
        // (a) Inside the original 90 s the tombstone still does its job.
        clock.advance(20_000) // 80 s after the retraction
        beacon()
        victim.receive(finite)
        assertNull(victim.routes.lookup(destination))
        // Past the original expiry the replay bought nothing: the
        // live destination is re-learned. (A replay after this point
        // would remove the live route again, like any retraction
        // from its next hop -- no tombstone is ever held open by
        // replaying into an empty table.)
        clock.advance(15_000) // 95 s after the retraction
        beacon()
        victim.receive(finite)
        assertEquals(512, victim.routes.lookup(destination)!!.metric)

        // (b) Never seen: the tombstone is still created, but born
        // non-renewable.
        val clockB = FakeClock()
        val neverSeen = RouteTable("self", clock = { clockB.nowMs })
        assertEquals("ignored", neverSeen.update("dest", "next", 1, 65535))
        clockB.advance(60_000)
        assertEquals("ignored", neverSeen.update("dest", "next", 1, 65535))
        clockB.advance(20_000) // 80 s: still blocked
        assertEquals("rejected", neverSeen.update("dest", "next", 1, 0))
        clockB.advance(15_000) // 95 s: learnable
        assertEquals("accepted", neverSeen.update("dest", "next", 1, 0))
        assertNotNull(neverSeen.lookup("dest"))

        // (c) A strictly higher sequence number replaces the
        // tombstone and blocks for its own window; a replay of it
        // renews nothing.
        val clockC = FakeClock()
        val newer = RouteTable("self", clock = { clockC.nowMs })
        assertEquals("ignored", newer.update("dest", "next", 1, 65535))
        clockC.advance(60_000)
        assertEquals("ignored", newer.update("dest", "next", 2, 65535))
        clockC.advance(35_000) // 95 s after the first, 35 s into the second
        assertEquals("rejected", newer.update("dest", "next", 2, 0))
        assertEquals("ignored", newer.update("dest", "next", 2, 65535)) // replay
        clockC.advance(60_000) // 155 s: past the second window (60 + 90)
        assertEquals("accepted", newer.update("dest", "next", 2, 0))
        assertNotNull(newer.lookup("dest"))

        // (d) A distance-dropped generation: a same-sequence
        // retraction still locks it, but keeps the original expiry.
        val clockD = FakeClock()
        val dropped = RouteTable("self", clock = { clockD.nowMs })
        assertEquals("accepted", dropped.update("dest", "next-a", 5, 63000, linkCost = 256))
        assertEquals("unreachable", dropped.update("dest", "next-a", 5, 63000, linkCost = 4096))
        assertNull(dropped.lookup("dest"))
        clockD.advance(60_000)
        assertEquals("ignored", dropped.update("dest", "next-a", 5, 65535))
        clockD.advance(10_000) // 70 s: locked, even a clean path is refused
        assertEquals("rejected", dropped.update("dest", "next-b", 5, 1000, linkCost = 256))
        clockD.advance(25_000) // 95 s after the drop: the lock expired with it
        assertEquals("accepted", dropped.update("dest", "next-b", 5, 1000, linkCost = 256))
        assertEquals(1256, dropped.lookup("dest")!!.metric)

        // (e) No eviction-place touch: a replayed tombstone is still
        // the oldest entry, so past the cap it is the one evicted.
        val clockE = FakeClock()
        val capped = RouteTable(
            "self", clock = { clockE.nowMs }, maxSeenDestinations = 3,
        )
        for (dest in listOf("r0", "r1", "r2")) {
            assertEquals("ignored", capped.update(dest, "next", 1, 65535))
        }
        clockE.advance(60_000)
        assertEquals("ignored", capped.update("r0", "next", 1, 65535)) // replay
        assertEquals("ignored", capped.update("r3", "next", 1, 65535))
        assertEquals("rejected", capped.update("r1", "next", 1, 0))
        assertEquals("accepted", capped.update("r0", "next", 1, 0))
        assertNotNull(capped.lookup("r0"))
    }
}
