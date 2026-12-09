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
}
