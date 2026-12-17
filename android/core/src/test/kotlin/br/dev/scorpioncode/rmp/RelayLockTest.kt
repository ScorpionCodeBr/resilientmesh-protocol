package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// ---------------------------------------------------------------------------
// Relay emissions must never run under the node lock.
//
// `receive` used to hold the node's lock while relaying, and a
// synchronous transport delivers straight into the neighbor's
// `receive` on the same thread — so two nodes relaying to each other
// on two threads could each wait forever for the other's lock (the
// known approximation the SPEC carried; a flaky instance deadlocked
// a `:core` audit run under load on 2026-12-17). These tests force
// the interleaving with barriers/latches in the transport instead of
// depending on machine load: on the old code the first test deadlocks
// deterministically and the bounded join reports it; threads are
// daemons, so a regression fails the test instead of hanging the
// suite. In-process simulation only — no radio is involved.
// ---------------------------------------------------------------------------

class RelayLockTest {

    private fun sosFrom(origin: Identity, text: String) = RmpPacket(
        PacketType.SOS, origin.nodeId, origin.publicKeyBytes,
        BROADCAST_DESTINATION, linkedMapOf("text" to text),
    ).sign { origin.sign(it) }

    /** A node whose first broadcast runs [gate] before reaching the medium. */
    private fun gatedNode(
        name: String,
        medium: FakeMedium,
        gate: () -> Unit,
    ): Pair<MeshNode, FakeTransport> {
        val inner = FakeTransport("wifi-direct", 1_000_000, medium, name)
        val first = AtomicBoolean(true)
        val transport = InterceptingTransport(inner) {
            if (first.compareAndSet(true, false)) gate()
            false // never lose the frame; the gate only orders threads
        }
        val node = MeshNode(
            identity = Identity.generate(name),
            transports = listOf(transport),
        )
        return node to inner
    }

    private fun daemon(name: String, body: () -> Unit): Thread =
        Thread(body, name).apply { isDaemon = true }

    @Test
    fun `two nodes relaying to each other at once do not deadlock`() {
        val medium = FakeMedium()
        // Both relays must be inside their first broadcast before
        // either frame is delivered: exactly the interleaving that
        // deadlocked when the broadcast ran under the node lock
        // (each thread held its own node's lock, then needed the
        // other's to deliver).
        val barrier = CyclicBarrier(2)
        val gate = { barrier.await(30, TimeUnit.SECONDS); Unit }
        val (alice, _) = gatedNode("alice", medium, gate)
        val (bob, _) = gatedNode("bob", medium, gate)
        medium.link("alice", "bob")

        val sosA = sosFrom(Identity.generate("x"), "sos via alice")
        val sosB = sosFrom(Identity.generate("y"), "sos via bob")
        val resultA = AtomicReference<String>()
        val resultB = AtomicReference<String>()
        val failure = AtomicReference<Throwable>()
        val threadA = daemon("relay-alice") {
            try {
                resultA.set(alice.receive(sosA.toJsonBytes()))
            } catch (e: Throwable) {
                failure.compareAndSet(null, e)
            }
        }
        val threadB = daemon("relay-bob") {
            try {
                resultB.set(bob.receive(sosB.toJsonBytes()))
            } catch (e: Throwable) {
                failure.compareAndSet(null, e)
            }
        }
        threadA.start()
        threadB.start()
        threadA.join(20_000)
        threadB.join(20_000)
        assertFalse(
            threadA.isAlive || threadB.isAlive,
            "relay threads deadlocked: a relay broadcast ran under the node lock",
        )
        assertNull(failure.get(), "relay thread threw: ${failure.get()}")
        assertEquals("relayed", resultA.get())
        assertEquals("relayed", resultB.get())
        // Each node delivered the SOS it heard directly and the one
        // relayed to it, exactly once each.
        assertEquals(
            setOf("sos via alice", "sos via bob"),
            alice.inbox.map { it.payload["text"] }.toSet(),
        )
        assertEquals(2, alice.inbox.size)
        assertEquals(
            setOf("sos via alice", "sos via bob"),
            bob.inbox.map { it.payload["text"] }.toSet(),
        )
        assertEquals(2, bob.inbox.size)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `seen is written before the relay emission, so a concurrent duplicate does not re-flood`() {
        val medium = FakeMedium()
        val emissionEntered = CountDownLatch(1)
        val releaseEmission = CountDownLatch(1)
        val (alice, aliceRadio) = gatedNode("alice", medium) {
            emissionEntered.countDown()
            releaseEmission.await(30, TimeUnit.SECONDS)
        }
        val (bob, _) = gatedNode("bob", medium) {}
        medium.link("alice", "bob")

        val sos = sosFrom(Identity.generate("x"), "one flood only")
        val first = AtomicReference<String>()
        val failure = AtomicReference<Throwable>()
        val relaying = daemon("relay-first") {
            try {
                first.set(alice.receive(sos.toJsonBytes()))
            } catch (e: Throwable) {
                failure.compareAndSet(null, e)
            }
        }
        relaying.start()
        try {
            assertTrue(
                emissionEntered.await(20, TimeUnit.SECONDS),
                "relay emission never started",
            )
            // The emission is parked inside the transport. The node
            // lock must already be free and the packet already seen:
            // the same frame arriving again on another thread reads
            // as a duplicate now, not after the emission finishes,
            // and queues no second flood.
            val duplicate = AtomicReference<String>()
            val second = daemon("relay-duplicate") {
                try {
                    duplicate.set(alice.receive(sos.toJsonBytes()))
                } catch (e: Throwable) {
                    failure.compareAndSet(null, e)
                }
            }
            second.start()
            second.join(10_000)
            assertFalse(
                second.isAlive,
                "duplicate receive blocked behind a parked relay emission",
            )
            assertEquals("duplicate", duplicate.get())
        } finally {
            releaseEmission.countDown()
        }
        relaying.join(20_000)
        assertFalse(relaying.isAlive, "relay thread never finished")
        assertNull(failure.get(), "relay thread threw: ${failure.get()}")
        assertEquals("relayed", first.get())
        // Exactly one flood left Alice (Bob's relay back was the
        // duplicate it always is), and each inbox holds one copy.
        assertEquals(1, aliceRadio.broadcastCalls)
        assertEquals(1, alice.inbox.size)
        assertEquals(1, bob.inbox.size)
        alice.stop()
        bob.stop()
    }

    @Test
    fun `two threads retrying the same stored packet transmit it once`() {
        val medium = FakeMedium()
        val emissionEntered = CountDownLatch(1)
        val releaseEmission = CountDownLatch(1)
        val (alice, aliceRadio) = gatedNode("alice", medium) {
            emissionEntered.countDown()
            releaseEmission.await(30, TimeUnit.SECONDS)
        }
        val (bob, _) = gatedNode("bob", medium) {}
        medium.link("alice", "bob")
        val queued = RmpPacket(
            PacketType.TEXT, alice.identity.nodeId,
            alice.identity.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "queued once"),
        ).sign { alice.identity.sign(it) }
        assertTrue(alice.store.add(queued))

        val failure = AtomicReference<Throwable>()
        fun retrying(name: String) = daemon(name) {
            try {
                alice.retryPending()
            } catch (e: Throwable) {
                failure.compareAndSet(null, e)
            }
        }
        val first = retrying("retry-first")
        first.start()
        try {
            assertTrue(
                emissionEntered.await(20, TimeUnit.SECONDS),
                "retry emission never started",
            )
            // The first retry is parked inside the transport with
            // the packet claimed: a second retry round on another
            // thread skips the claimed entry instead of putting the
            // same packet on the air again.
            val second = retrying("retry-second")
            second.start()
            second.join(10_000)
            assertFalse(second.isAlive, "second retry blocked behind the first")
        } finally {
            releaseEmission.countDown()
        }
        first.join(20_000)
        assertFalse(first.isAlive, "retry thread never finished")
        assertNull(failure.get(), "retry thread threw: ${failure.get()}")
        assertEquals(1, aliceRadio.broadcastCalls)
        assertEquals(1, bob.inbox.size)
        alice.stop()
        bob.stop()
    }
}
