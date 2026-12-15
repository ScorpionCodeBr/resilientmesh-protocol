package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

// Per-node rate limiting tests: the DoS defense of SPEC section 4.5
// (Limits.kt). The Kotlin core had no limiter at all — the Python
// reference limited packets since v0.7, but the field-test phones
// accepted every valid packet. These tests mirror
// tests/test_limits.py.

class LimitsTest {

    private class FakeClock(var now: Long = 1_000_000L) {
        fun advanceMs(ms: Long) {
            now += ms
        }
    }

    private fun textPacket(identity: Identity, destination: String, text: String): RmpPacket {
        val packet = RmpPacket(
            type = PacketType.TEXT,
            origin = identity.nodeId,
            originPubkey = identity.publicKeyBytes,
            destination = destination,
            payload = linkedMapOf("encrypted" to false, "text" to text),
        )
        return packet.sign { identity.sign(it) }
    }

    @Test
    fun `under budget is ok and crossing blocks the origin`() {
        val clock = FakeClock()
        val limiter = RateLimiter(
            maxPackets = 3, windowMs = 60_000, blockMs = 60_000,
            clockMs = { clock.now },
        )
        repeat(3) { assertEquals("ok", limiter.check("alice")) }
        assertEquals(3, limiter.packetsInWindow("alice"))
        assertEquals("rate-limited", limiter.check("alice"))
        assertTrue(limiter.isBlocked("alice"))
        assertEquals("blocked", limiter.check("alice"))
        // A different origin is not punished.
        assertEquals("ok", limiter.check("bob"))
    }

    @Test
    fun `block expires and the budget is fresh`() {
        val clock = FakeClock()
        val limiter = RateLimiter(
            maxPackets = 2, windowMs = 60_000, blockMs = 70_000,
            clockMs = { clock.now },
        )
        limiter.check("alice")
        limiter.check("alice")
        assertEquals("rate-limited", limiter.check("alice"))
        limiter.check("alice") // blocked: must not count
        clock.advanceMs(71_000)
        assertFalse(limiter.isBlocked("alice"))
        assertEquals("ok", limiter.check("alice"))
        assertEquals("ok", limiter.check("alice"))
        assertEquals("rate-limited", limiter.check("alice"))
    }

    @Test
    fun `window slides old packets fall out`() {
        val clock = FakeClock()
        val limiter = RateLimiter(
            maxPackets = 2, windowMs = 10_000, blockMs = 60_000,
            clockMs = { clock.now },
        )
        assertEquals("ok", limiter.check("alice"))
        assertEquals("ok", limiter.check("alice"))
        clock.advanceMs(11_000)
        assertEquals("ok", limiter.check("alice"))
        assertEquals("ok", limiter.check("alice"))
        assertEquals("rate-limited", limiter.check("alice"))
    }

    @Test
    fun `sybil flood cannot evict a blocked flooder`() {
        // Eviction must not take the earliest-tracked origin whatever
        // it is doing: a few one-packet fake identities would evict
        // a flooder inside its block and erase the block — a fresh
        // budget for the price of a few Sybils.
        val clock = FakeClock()
        val limiter = RateLimiter(
            maxPackets = 2, windowMs = 60_000, blockMs = 300_000,
            maxTrackedSenders = 3, clockMs = { clock.now },
        )
        assertEquals("ok", limiter.check("flooder"))
        assertEquals("ok", limiter.check("flooder"))
        assertEquals("rate-limited", limiter.check("flooder"))
        repeat(10) { i ->
            clock.advanceMs(1_000)
            assertEquals("ok", limiter.check("sybil-$i"))
        }
        assertTrue(limiter.isBlocked("flooder"))
        assertEquals("blocked", limiter.check("flooder"))
        assertEquals(3, limiter.trackedCount())
    }

    @Test
    fun `active sender is not evicted before an idle one`() {
        val clock = FakeClock()
        val limiter = RateLimiter(
            maxPackets = 10, windowMs = 60_000, blockMs = 60_000,
            maxTrackedSenders = 2, clockMs = { clock.now },
        )
        limiter.check("alice")
        limiter.check("bob")
        repeat(5) {
            clock.advanceMs(1_000)
            limiter.check("alice")
        }
        limiter.check("carol") // evicts bob (idle), not alice (active)
        assertEquals(6, limiter.packetsInWindow("alice"))
        assertEquals(0, limiter.packetsInWindow("bob"))
    }

    @Test
    fun `querying an untracked origin evicts nobody`() {
        val limiter = RateLimiter(
            maxPackets = 1, windowMs = 60_000, blockMs = 60_000,
            maxTrackedSenders = 1,
        )
        limiter.check("alice")
        assertEquals("rate-limited", limiter.check("alice"))
        assertEquals(0, limiter.packetsInWindow("mallory"))
        assertTrue(limiter.isBlocked("alice"))
        assertEquals(1, limiter.trackedCount())
    }

    @Test
    fun `invalid parameters are rejected`() {
        assertThrows<IllegalArgumentException> { RateLimiter(maxPackets = 0) }
        assertThrows<IllegalArgumentException> { RateLimiter(windowMs = 0) }
        assertThrows<IllegalArgumentException> { RateLimiter(blockMs = -1) }
        assertThrows<IllegalArgumentException> { RateLimiter(maxTrackedSenders = 0) }
    }

    @Test
    fun `node rate limits a flooding origin`() {
        // The field-test phones run this core: after its budget, a
        // flooding origin's packets are dropped by the router — not
        // delivered — and a legitimate origin still gets through.
        val clock = FakeClock()
        val alice = Identity.generate("alice")
        val carol = Identity.generate("carol")
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            rateLimiter = RateLimiter(
                maxPackets = 3, windowMs = 60_000, blockMs = 60_000,
                clockMs = { clock.now },
            ),
        )
        repeat(3) { i ->
            val pkt = textPacket(alice, bob.nodeId, "msg $i")
            assertEquals("delivered", bob.receive(pkt.toJsonBytes()))
        }
        assertEquals(
            "rate_limited",
            bob.receive(textPacket(alice, bob.nodeId, "msg 3").toJsonBytes()),
        )
        assertEquals(
            "rate_limited",
            bob.receive(textPacket(alice, bob.nodeId, "msg 4").toJsonBytes()),
        )
        assertEquals(3, bob.inbox.size)
        // Carol is a different origin: still welcome.
        assertEquals(
            "delivered",
            bob.receive(textPacket(carol, bob.nodeId, "hello").toJsonBytes()),
        )
        // After the block, Alice is usable again.
        clock.advanceMs(61_000)
        assertEquals(
            "delivered",
            bob.receive(textPacket(alice, bob.nodeId, "back").toJsonBytes()),
        )
    }

    @Test
    fun `invalid packets do not consume the budget`() {
        // Forged packets fail verification before the limiter, so an
        // attacker cannot burn a victim's budget with packets signed
        // by someone else.
        val alice = Identity.generate("alice")
        val bob = MeshNode(
            identity = Identity.generate("bob"),
            rateLimiter = RateLimiter(maxPackets = 2, windowMs = 60_000, blockMs = 60_000),
        )
        repeat(5) {
            val forged = textPacket(alice, bob.nodeId, "hi")
            val tampered = forged.copy(
                payload = linkedMapOf("encrypted" to false, "text" to "forged on the way"),
            )
            assertEquals("invalid", bob.receive(tampered.toJsonBytes()))
        }
        assertEquals(0, bob.router.rateLimiter.packetsInWindow(alice.nodeId))
        assertEquals(
            "delivered",
            bob.receive(textPacket(alice, bob.nodeId, "one").toJsonBytes()),
        )
        assertEquals(
            "delivered",
            bob.receive(textPacket(alice, bob.nodeId, "two").toJsonBytes()),
        )
        assertEquals(
            "rate_limited",
            bob.receive(textPacket(alice, bob.nodeId, "three").toJsonBytes()),
        )
    }
}
