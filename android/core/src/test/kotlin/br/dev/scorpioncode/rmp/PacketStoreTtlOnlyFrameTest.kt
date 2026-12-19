package br.dev.scorpioncode.rmp

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// A better-TTL copy is not worth a whole-file rewrite, and one
// received frame pays at most one (SPEC, section 4.3).
//
// A copy that only improves the TTL of a packet already processed is
// deliberately not charged to the origin's rate limit again (the
// origin already paid for this packet once) -- but storing it used
// to rewrite and fsync the whole store file, so an uncharged frame
// bought the store's most expensive operation, flash wear included
// on a phone. The old entry is already durable, so a truly TTL-only
// replacement (equal except ttl and ttl_proof, encoded size
// unchanged) now updates memory only and rides the next real save:
// a crash before that save loses only the TTL improvement, never
// mail. Any other replacement -- an id reused for a different
// destination, payload or size -- saves exactly as before.
//
// One packet frame also used to pay two saves here: the new-neighbor
// discovery sweep's batch exit, then the routing store outside any
// batch. The frame's note-and-route now runs in one batch (the
// per-thread batch holds no lock, and every transmission still runs
// outside it), so the frame's own mutations are one save, while mail
// a synchronous reply stores mid-transmission is still durable at
// once, in that reply frame's own save.
//
// Saves are counted (wholeFileSaves), never timed on a shared
// machine. In-process simulation only -- no radio is involved.
// ---------------------------------------------------------------------------

class PacketStoreTtlOnlyFrameTest {

    private val alice = Identity.generate("alice")
    private val bob = Identity.generate("bob")
    private val carol = Identity.generate("carol")
    private val dave = Identity.generate("dave")

    // Fixed wall clock (epoch milliseconds) the store tests advance
    // by hand. The frame tests use the real clock instead: a received
    // packet's signed timestamp is judged against it.
    private var nowMs = 1_760_000_000_123L

    private fun packet(
        text: String = "hello",
        ttl: Int = DEFAULT_TTL,
        destination: String = bob.nodeId,
        origin: Identity = alice,
    ): RmpPacket = RmpPacket(
        PacketType.TEXT, origin.nodeId, origin.publicKeyBytes, destination,
        linkedMapOf("text" to text),
        ttl = ttl,
    ).sign { origin.sign(it) }

    private fun storeAt(path: Path, maxAgeSeconds: Int = DEFAULT_MAX_AGE_SECONDS) =
        PacketStore(maxAgeSeconds = maxAgeSeconds, clockMs = { nowMs }, path = path)

    private fun stored(store: PacketStore, packet: RmpPacket): RmpPacket =
        store.allPending().single {
            it.origin == packet.origin && it.packetId == packet.packetId
        }

    // -- the TTL-only replacement ------------------------------------------

    @Test
    fun `a TTL-only better copy saves nothing, improves memory, and rides the next real save`() {
        val dir = Files.createTempDirectory("rmp-store-ttl-only")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val unspent = packet("heard via a detour first")
        val stale = unspent.forwarded().forwarded()
        store.add(stale)
        store.markAttempt(stale.packetId, stale.origin)
        val fileBefore = Files.readAllBytes(path)
        val before = store.wholeFileSaves

        // The same packet with its hops unspent: equal except ttl and
        // ttl_proof, same encoded size. Changed, so true -- but no
        // rewrite, and the file is byte for byte what it was.
        assertTrue(store.add(unspent))
        assertEquals(0, store.wholeFileSaves - before)
        assertArrayEquals(fileBefore, Files.readAllBytes(path))
        // Memory holds the better copy at once, proof and all, and a
        // worse copy is still refused against it.
        assertEquals(unspent, stored(store, unspent))
        assertFalse(store.add(stale))
        assertEquals(0, store.wholeFileSaves - before)

        // A crash (or kill) here reloads the old entry intact: no mail
        // lost, only the TTL improvement.
        val crashed = storeAt(path)
        assertEquals(stale, stored(crashed, stale))
        assertEquals(1, crashed.size())

        // The next real mutation persists the improvement with it --
        // one save, the original attempt count kept, and the cached
        // text never spells the stale copy.
        val other = packet("real mail", destination = carol.nodeId)
        assertTrue(store.add(other))
        assertEquals(1, store.wholeFileSaves - before)
        val reloaded = storeAt(path)
        assertEquals(unspent, stored(reloaded, unspent))
        assertEquals(other, stored(reloaded, other))
        assertTrue(Files.readString(path).contains("\"attempts\":1"))
    }

    @Test
    fun `an id reused for anything but the TTL saves exactly as before`() {
        val dir = Files.createTempDirectory("rmp-store-ttl-reuse")
        val path = dir.resolve("store.json")
        val store = storeAt(path)

        // Different payload, same encoded size, better TTL: the key is
        // only (origin, packet_id), so this is new content, not a
        // TTL improvement, and it must reach the file at once.
        val first = packet("hello")
        store.add(first.forwarded().forwarded())
        var before = store.wholeFileSaves
        val swapped = first.copy(payload = linkedMapOf("text" to "world"))
        assertEquals(first.toJsonBytes().size, swapped.toJsonBytes().size)
        assertTrue(store.add(swapped))
        assertEquals(1, store.wholeFileSaves - before)
        assertEquals(swapped, stored(storeAt(path), swapped))

        // Different destination, better TTL: same rule.
        val second = packet("addressed elsewhere")
        store.add(second.forwarded())
        before = store.wholeFileSaves
        val redirected = second.copy(destination = carol.nodeId)
        assertTrue(store.add(redirected))
        assertEquals(1, store.wholeFileSaves - before)
        assertEquals(redirected, stored(storeAt(path), redirected))

        // A direct store call past the wire's TTLs no longer reaches
        // the size question at all: a TTL the hash chain cannot prove
        // has no faithful spelling a decoder accepts, so the queue's
        // door refuses it counted, queue and file untouched (see
        // FaithfulSpellingTest). For a packet that can be queued the
        // TTL is one digit and the proof one length, so a truly
        // TTL-only copy never moves the encoded size; the size term
        // in the TTL-only test stays as defense, not a reachable path.
        val third = packet("wide ttl").copy(ttl = 9)
        before = store.wholeFileSaves
        val droppedBefore = store.undeliverableDropped
        assertFalse(store.add(third))
        assertFalse(store.add(third.copy(ttl = 10)))
        assertEquals(2, store.undeliverableDropped - droppedBefore)
        assertEquals(0, store.wholeFileSaves - before)
        assertFalse(store.contains(third.packetId, third.origin))
    }

    @Test
    fun `a TTL-only copy alone in a batch writes nothing, with a real mutation one save`() {
        val dir = Files.createTempDirectory("rmp-store-ttl-batch")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val unspent = packet("batched improvement")
        store.add(unspent.forwarded().forwarded())
        val fileBefore = Files.readAllBytes(path)
        var before = store.wholeFileSaves

        // Alone: the batch changed nothing durable, so its exit writes
        // nothing -- the improvement is not a dirty mark.
        store.batch { assertTrue(store.add(unspent.forwarded())) }
        assertEquals(0, store.wholeFileSaves - before)
        assertArrayEquals(fileBefore, Files.readAllBytes(path))
        assertEquals(unspent.ttl - 1, stored(store, unspent).ttl)

        // With a real mutation: one save at the exit, improvement in it.
        before = store.wholeFileSaves
        val other = packet("batched mail", destination = carol.nodeId)
        store.batch {
            assertTrue(store.add(unspent))
            assertTrue(store.add(other))
        }
        assertEquals(1, store.wholeFileSaves - before)
        assertEquals(unspent, stored(storeAt(path), unspent))
    }

    @Test
    fun `an expiry pruned by the same add still saves, and reload keeps the old TTL`() {
        val dir = Files.createTempDirectory("rmp-store-ttl-prune")
        val path = dir.resolve("store.json")
        val store = storeAt(path, maxAgeSeconds = 3600)
        val expiring = packet("will expire", destination = carol.nodeId)
        store.add(expiring)
        nowMs += 1_800_000L
        val unspent = packet("still fresh")
        val stale = unspent.forwarded().forwarded()
        store.add(stale)
        nowMs += 1_801_000L // the first entry is past its age, the second is not
        val before = store.wholeFileSaves

        // The add's prune is a real mutation and saves once; the
        // TTL-only improvement after it adds no second save. On reload
        // the expired entry stays gone and the old TTL is intact -- the
        // prune's side effect was never deferred with the improvement.
        assertTrue(store.add(unspent))
        assertEquals(1, store.wholeFileSaves - before)
        assertEquals(unspent, stored(store, unspent))
        val reloaded = storeAt(path, maxAgeSeconds = 3600)
        assertEquals(listOf(stale), reloaded.allPending())
    }

    @Test
    fun `a deferred improvement is visible to another thread and its save persists it`() {
        val dir = Files.createTempDirectory("rmp-store-ttl-thread")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val unspent = packet("seen across threads")
        store.add(unspent.forwarded().forwarded())
        assertTrue(store.add(unspent))

        // The store's lock is the whole story: another thread reads the
        // improved copy, never a torn one, and its own real mutation
        // writes the improvement out with it.
        val seenTtl = AtomicReference<Int>()
        val failure = AtomicReference<Throwable>()
        val other = packet("from the other thread", destination = carol.nodeId)
        val thread = Thread {
            try {
                seenTtl.set(stored(store, unspent).ttl)
                store.add(other)
            } catch (e: Throwable) {
                failure.set(e)
            }
        }.apply { isDaemon = true }
        thread.start()
        thread.join(10_000)
        assertFalse(thread.isAlive)
        assertNull(failure.get())
        assertEquals(unspent.ttl, seenTtl.get())
        assertEquals(unspent, stored(storeAt(path), unspent))
    }

    // -- one received frame, at most one save of its own --------------------

    /** A radio that runs [onBroadcast] inside the transmission, the
     * way a synchronous transport delivers a reply back into the node
     * on the transmitting thread. */
    private class HookTransport(private val onBroadcast: () -> Unit) : RmpTransport {
        override val name: String = "wifi-direct"
        override val maxPayloadBytes: Int = 1_000_000
        override fun start(onReceive: (ByteArray) -> Unit) {}
        override fun stop() {}
        override fun broadcast(data: ByteArray): Boolean {
            onBroadcast()
            return true
        }
    }

    @Test
    fun `a frame that discovers a neighbor and stores its packet is one save, not two`() {
        val dir = Files.createTempDirectory("rmp-frame-one-save")
        val path = dir.resolve("store.json")
        val store = PacketStore(path = path)
        val relay = MeshNode(identity = Identity.generate("relay"), store = store)
        // Mail already queued for the sender this frame is about to
        // discover: the discovery sweep attempts it (a real mutation),
        // no transport reaches anyone, and the frame's own packet is
        // then stored for a destination nobody reached. Two saves
        // before -- the sweep's batch exit, then the routing store
        // outside any batch.
        val queued = packet("queued for the sender", destination = alice.nodeId, origin = carol)
        store.add(queued)
        val incoming = packet("for someone absent", destination = dave.nodeId, origin = alice)
        val before = store.wholeFileSaves

        assertEquals("stored", relay.receive(incoming.toJsonBytes(), fromNode = alice.nodeId))
        assertEquals(1, store.wholeFileSaves - before)
        // Both mutations are in that one save: the sweep's attempt and
        // the incoming packet, intact on reload.
        val reloaded = PacketStore(path = path)
        assertEquals(queued, stored(reloaded, queued))
        assertEquals(incoming, stored(reloaded, incoming))
        assertTrue(Files.readString(path).contains("\"attempts\":1"))
        relay.stop()
    }

    @Test
    fun `mail a synchronous reply stores mid-frame is durable at once, one save per frame`() {
        val dir = Files.createTempDirectory("rmp-frame-reply")
        val path = dir.resolve("store.json")
        val store = PacketStore(path = path)
        val reply = packet("the reply", destination = carol.nodeId, origin = dave)
        val nodeRef = AtomicReference<MeshNode>()
        var replied = false
        var replyResult: String? = null
        var durableInTransmission = false
        val transport = HookTransport {
            if (!replied) {
                replied = true
                // The neighbor answers synchronously, on this thread,
                // while the outer frame is still transmitting. The
                // transmission runs outside the outer frame's batch, so
                // the reply's mail must be in the file when the
                // transmission returns, not owed to the outer exit.
                replyResult = nodeRef.get().receive(
                    reply.toJsonBytes(), fromNode = alice.nodeId,
                )
                durableInTransmission = Files.exists(path) &&
                    Files.readString(path).contains(reply.packetId)
            }
        }
        val relay = MeshNode(
            identity = Identity.generate("relay"),
            transports = listOf(transport),
            store = store,
        )
        nodeRef.set(relay)
        val incoming = packet("the outer frame", destination = bob.nodeId, origin = alice)
        val before = store.wholeFileSaves

        assertEquals("stored", relay.receive(incoming.toJsonBytes(), fromNode = alice.nodeId))
        assertEquals("stored", replyResult)
        assertTrue(durableInTransmission, "the reply waited for the outer frame's exit")
        // Two frames, two saves: the reply's own, then the outer
        // frame's -- never two for either one alone.
        assertEquals(2, store.wholeFileSaves - before)
        val reloaded = PacketStore(path = path)
        assertEquals(reply, stored(reloaded, reply))
        assertEquals(incoming, stored(reloaded, incoming))
        relay.stop()
    }
}
