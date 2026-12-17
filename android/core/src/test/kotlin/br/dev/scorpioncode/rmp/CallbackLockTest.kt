package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// ---------------------------------------------------------------------------
// The application callback (`onMessage`) must never run under the
// node lock, and must never be able to break routing.
//
// Delivery used to invoke `onMessage` inline: `deliver` released its
// own critical section first, but the caller still held the node
// lock (`receive` -> router step 3, local delivery, before step 4,
// the relay). So a callback that threw aborted the relay of a packet
// that was already in the inbox — the Python reference isolates the
// callback, so this was a real divergence — and a callback that
// blocked (a slow UI, a disk write, a latch in these tests) held the
// node lock with it, stalling every other radio thread. Delivery now
// records the state and queues the callback; the queue drains after
// the receive cascade, under no lock, one callback at a time.
//
// These tests force the interleavings with latches instead of machine
// load: on the old code the throwing callback kills the relay and the
// parked callback blocks the second receive, deterministically, and
// the bounded joins report it. Threads are daemons and every latch is
// released in a `finally`, so a regression fails a test instead of
// hanging the suite. In-process simulation only — no radio involved.
// ---------------------------------------------------------------------------

class CallbackLockTest {

    /** A broadcast SOS from a fresh origin (a fresh rate-limit budget each). */
    private fun sos(text: String): RmpPacket {
        val origin = Identity.generate("origin-$text")
        return RmpPacket(
            PacketType.SOS, origin.nodeId, origin.publicKeyBytes,
            BROADCAST_DESTINATION, linkedMapOf("text" to text),
        ).sign { origin.sign(it) }
    }

    private fun node(
        name: String,
        medium: FakeMedium,
        onMessage: ((RmpPacket) -> Unit)? = null,
    ): MeshNode = MeshNode(
        identity = Identity.generate(name),
        transports = listOf(FakeTransport("wifi-direct", 1_000_000, medium, name)),
        onMessage = onMessage,
    )

    private fun texts(node: MeshNode): List<Any?> =
        node.inbox.map { it.payload["text"] }

    private fun daemon(name: String, body: () -> Unit): Thread =
        Thread(body, name).apply { isDaemon = true }

    /** Run [body] on a daemon thread, capturing its result or its throw. */
    private fun receiving(
        name: String,
        result: AtomicReference<String>,
        failure: AtomicReference<Throwable>,
        body: () -> String,
    ): Thread = daemon(name) {
        try {
            result.set(body())
        } catch (e: Throwable) {
            failure.compareAndSet(null, e)
        }
    }

    @Test
    fun `a throwing callback does not abort the relay`() {
        val medium = FakeMedium()
        val attempts = CopyOnWriteArrayList<Any?>()
        val alice = node("alice", medium) { packet ->
            attempts.add(packet.payload["text"])
            throw IllegalStateException("the application is broken")
        }
        val bob = node("bob", medium)
        medium.link("alice", "bob")

        // On the old code the first receive threw out of the router's
        // delivery step and the relay never ran: Bob heard nothing,
        // and a later copy read as a duplicate of a packet that had
        // in fact been delivered here.
        assertEquals("relayed", alice.receive(sos("one").toJsonBytes()))
        assertEquals("relayed", alice.receive(sos("two").toJsonBytes()))
        assertEquals(listOf("one", "two"), attempts.toList())
        assertEquals(listOf("one", "two"), texts(alice))
        assertEquals(listOf("one", "two"), texts(bob))
        alice.stop()
        bob.stop()
    }

    @Test
    fun `the callback runs after the relay, not inside it`() {
        val medium = FakeMedium()
        val bobRef = AtomicReference<MeshNode>()
        val relayedAtCallback = AtomicReference<List<Any?>>()
        val alice = node("alice", medium) {
            relayedAtCallback.set(texts(bobRef.get()))
        }
        val bob = node("bob", medium)
        bobRef.set(bob)
        medium.link("alice", "bob")

        assertEquals("relayed", alice.receive(sos("one").toJsonBytes()))
        // The frame was already on the air and in Bob's inbox before
        // Alice's application heard about its own copy: routing
        // finishes first, notification follows.
        assertEquals(listOf("one"), relayedAtCallback.get())
        alice.stop()
        bob.stop()
    }

    @Test
    fun `a parked callback blocks no receive and no relay`() {
        val medium = FakeMedium()
        val started = CopyOnWriteArrayList<Any?>()
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val alice = node("alice", medium) { packet ->
            started.add(packet.payload["text"])
            if (packet.payload["text"] == "one") {
                parked.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
        }
        val bob = node("bob", medium)
        medium.link("alice", "bob")

        val first = AtomicReference<String>()
        val second = AtomicReference<String>()
        val failure = AtomicReference<Throwable>()
        val firstThread = receiving("callback-parked", first, failure) {
            alice.receive(sos("one").toJsonBytes())
        }
        firstThread.start()
        var secondBlocked: Boolean
        var startedWhileParked: List<Any?>
        var relayedWhileParked: List<Any?>
        val secondThread = receiving("callback-second", second, failure) {
            alice.receive(sos("two").toJsonBytes())
        }
        try {
            assertTrue(
                parked.await(20, TimeUnit.SECONDS),
                "the first callback never started",
            )
            // Alice's application is parked inside its callback. A
            // second frame on another radio thread must still be
            // received and relayed at once — the callback holds no
            // node lock — and its own callback must wait in the
            // queue, not run beside the parked one.
            secondThread.start()
            secondThread.join(10_000)
            secondBlocked = secondThread.isAlive
            startedWhileParked = started.toList()
            relayedWhileParked = texts(bob)
        } finally {
            release.countDown()
        }
        firstThread.join(20_000)
        secondThread.join(20_000)
        assertFalse(firstThread.isAlive, "the parked thread never finished")
        assertFalse(
            secondBlocked,
            "a receive blocked behind a parked callback: the callback ran under the node lock",
        )
        assertNull(failure.get(), "a receive thread threw: ${failure.get()}")
        assertEquals("relayed", first.get())
        assertEquals("relayed", second.get())
        // Both frames reached Bob while the first callback was still
        // parked, and only that one callback had started: one
        // drainer, never two callbacks at once.
        assertEquals(listOf("one", "two"), relayedWhileParked)
        assertEquals(listOf("one"), startedWhileParked)
        // Then the queue drained in delivery order, exactly once each.
        assertEquals(listOf("one", "two"), started.toList())
        assertEquals(listOf("one", "two"), texts(alice))
        alice.stop()
        bob.stop()
    }

    @Test
    fun `a queued callback still fires after the one before it throws`() {
        val started = CopyOnWriteArrayList<Any?>()
        val parked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            onMessage = { packet ->
                started.add(packet.payload["text"])
                if (packet.payload["text"] == "one") {
                    parked.countDown()
                    release.await(30, TimeUnit.SECONDS)
                    throw IllegalStateException("the application is broken")
                }
            },
        )
        val first = AtomicReference<String>()
        val second = AtomicReference<String>()
        val failure = AtomicReference<Throwable>()
        val firstThread = receiving("callback-throws", first, failure) {
            alice.receive(sos("one").toJsonBytes())
        }
        val secondThread = receiving("callback-queued", second, failure) {
            alice.receive(sos("two").toJsonBytes())
        }
        firstThread.start()
        try {
            assertTrue(
                parked.await(20, TimeUnit.SECONDS),
                "the first callback never started",
            )
            // Queue the second delivery behind the parked callback,
            // so one drain has to survive the throw to reach it.
            secondThread.start()
            secondThread.join(10_000)
            assertFalse(secondThread.isAlive, "the second receive blocked")
        } finally {
            release.countDown()
        }
        firstThread.join(20_000)
        secondThread.join(20_000)
        assertFalse(firstThread.isAlive, "the throwing thread never finished")
        assertNull(failure.get(), "a receive thread threw: ${failure.get()}")
        assertEquals("relayed", first.get())
        assertEquals("relayed", second.get())
        // Isolated per callback: the throw cost that one notification
        // its own stack, not the queued one behind it.
        assertEquals(listOf("one", "two"), started.toList())
        alice.stop()
    }

    @Test
    fun `deliveries inside one cascade wait for the cascade to end`() {
        val medium = FakeMedium()
        val aliceCallbacks = CopyOnWriteArrayList<Any?>()
        val alice = node("alice", medium) { aliceCallbacks.add(it.payload["text"]) }
        // Bob's application answers the first SOS by receiving a
        // second one, which Bob relays straight back into Alice —
        // on Alice's own receive thread, while Alice's first receive
        // is still inside its relay. That nested receive records a
        // second delivery for Alice, but no Alice callback may fire
        // until the outer cascade is over.
        val bobRef = AtomicReference<MeshNode>()
        val aliceCallbacksMidCascade = AtomicReference<List<Any?>>()
        val bob = node("bob", medium) { packet ->
            if (packet.payload["text"] == "one") {
                bobRef.get().receive(sos("two").toJsonBytes())
                aliceCallbacksMidCascade.set(aliceCallbacks.toList())
            }
        }
        bobRef.set(bob)
        medium.link("alice", "bob")

        assertEquals("relayed", alice.receive(sos("one").toJsonBytes()))
        assertEquals(emptyList<Any?>(), aliceCallbacksMidCascade.get())
        // Both deliveries then fired once, in the order they were
        // recorded, before the outer receive returned.
        assertEquals(listOf("one", "two"), aliceCallbacks.toList())
        assertEquals(listOf("one", "two"), texts(alice))
        alice.stop()
        bob.stop()
    }

    @Test
    fun `the callback may re-enter the node`() {
        val started = CopyOnWriteArrayList<Any?>()
        val nodeRef = AtomicReference<MeshNode>()
        val innerResult = AtomicReference<String>()
        val startedDuringInner = AtomicReference<List<Any?>>()
        val inboxDuringInner = AtomicReference<List<Any?>>()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            onMessage = { packet ->
                started.add(packet.payload["text"])
                if (packet.payload["text"] == "one") {
                    // No lock is held here, so the application can
                    // call straight back in: receive another frame
                    // and read the inbox it was just written to.
                    innerResult.set(nodeRef.get().receive(sos("two").toJsonBytes()))
                    startedDuringInner.set(started.toList())
                    inboxDuringInner.set(texts(nodeRef.get()))
                }
            },
        )
        nodeRef.set(alice)

        assertEquals("relayed", alice.receive(sos("one").toJsonBytes()))
        assertEquals("relayed", innerResult.get())
        assertEquals(listOf("one", "two"), inboxDuringInner.get())
        // The inner delivery queued behind the callback that caused
        // it instead of recursing into the application: one drainer
        // keeps the order honest and the stack flat.
        assertEquals(listOf("one"), startedDuringInner.get())
        assertEquals(listOf("one", "two"), started.toList())
        alice.stop()
    }

    @Test
    fun `each delivery fires exactly once, in delivery order`() {
        val started = CopyOnWriteArrayList<Any?>()
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            onMessage = { started.add(it.payload["text"]) },
        )
        val one = sos("one")
        // The long-detour copy first (one hop spent), then a second
        // packet, then the same packet again twice: the exact
        // duplicate, and the better copy with more hops left, which
        // the router processes again to relay it further. Neither is
        // a second delivery, so neither is a second callback.
        assertEquals("relayed", alice.receive(one.forwarded().toJsonBytes()))
        assertEquals("relayed", alice.receive(sos("two").toJsonBytes()))
        assertEquals("duplicate", alice.receive(one.forwarded().toJsonBytes()))
        assertEquals("relayed", alice.receive(one.toJsonBytes()))
        assertEquals(listOf("one", "two"), started.toList())
        assertEquals(listOf("one", "two"), texts(alice))
        alice.stop()
    }

    @Test
    fun `a packet handed straight to the router still notifies`() {
        val medium = FakeMedium()
        val started = CopyOnWriteArrayList<Any?>()
        val alice = node("alice", medium) { packet ->
            started.add(packet.payload["text"])
            throw IllegalStateException("the application is broken")
        }
        val bob = node("bob", medium)
        medium.link("alice", "bob")

        // `router` is public, so a direct `handle` is a delivery
        // path of its own: its callback must not sit in the queue
        // until some later frame happens to arrive, and a throw
        // there must not abort the relay either.
        assertEquals("relayed", alice.router.handle(sos("one")))
        assertEquals(listOf("one"), started.toList())
        assertEquals(listOf("one"), texts(bob))
        alice.stop()
        bob.stop()
    }

    @Test
    fun `an overlapping cascade neither announces early nor overtakes`() {
        val medium = FakeMedium()
        val started = CopyOnWriteArrayList<Any?>()
        val emissionParked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val firstEmission = AtomicBoolean(true)
        // Alice's first relay parks inside the transport — the node
        // lock already dropped, the delivery already recorded, the
        // cascade still mid-relay.
        val inner = FakeTransport("wifi-direct", 1_000_000, medium, "alice")
        val gated = InterceptingTransport(inner) {
            if (firstEmission.compareAndSet(true, false)) {
                emissionParked.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
            false
        }
        val alice = MeshNode(
            identity = Identity.generate("alice"),
            transports = listOf(gated),
            onMessage = { started.add(it.payload["text"]) },
        )
        val bob = node("bob", medium)
        medium.link("alice", "bob")

        val first = AtomicReference<String>()
        val second = AtomicReference<String>()
        val failure = AtomicReference<Throwable>()
        val firstThread = receiving("cascade-parked", first, failure) {
            alice.receive(sos("one").toJsonBytes())
        }
        val secondThread = receiving("cascade-second", second, failure) {
            alice.receive(sos("two").toJsonBytes())
        }
        firstThread.start()
        var startedWhileParked: List<Any?>
        var relayedWhileParked: List<Any?>
        try {
            assertTrue(
                emissionParked.await(20, TimeUnit.SECONDS),
                "the first relay never reached the transport",
            )
            // A second frame is received and relayed in full while
            // the first cascade is still routing. Its thread must
            // announce neither delivery: the first is not ready —
            // its relay is still on the air — and announcing the
            // second around it would hand the application the inbox
            // out of order.
            secondThread.start()
            secondThread.join(10_000)
            assertFalse(secondThread.isAlive, "the second receive blocked")
            startedWhileParked = started.toList()
            relayedWhileParked = texts(bob)
        } finally {
            release.countDown()
        }
        firstThread.join(20_000)
        secondThread.join(20_000)
        assertFalse(firstThread.isAlive, "the parked thread never finished")
        assertNull(failure.get(), "a receive thread threw: ${failure.get()}")
        assertEquals("relayed", first.get())
        assertEquals("relayed", second.get())
        assertEquals(listOf("two"), relayedWhileParked)
        assertEquals(emptyList<Any?>(), startedWhileParked)
        // Once the first cascade ended, both fired in inbox order.
        assertEquals(listOf("one", "two"), started.toList())
        assertEquals(listOf("one", "two"), texts(alice))
        alice.stop()
        bob.stop()
    }
}
