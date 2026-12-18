package br.dev.scorpioncode.rmp

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Save coalescing and the per-entry serialization cache (SPEC,
// section 4.3). The store used to rewrite its whole file on every
// mutation, re-spelling every entry: a retry sweep was two rewrites
// per packet, quadratic in the queue and seconds of CPU at the caps,
// and one small packet stored at the byte cap cost ~52 ms of CPU
// (measured Dec/2026 on the reference machine, not a phone). A sweep
// now runs in one PacketStore.batch (one atomic save at the exit) and
// a save joins the entries' cached texts, re-spelling only what
// changed.
//
// Two kinds of proof here, neither of them a timing on a shared
// machine: saves are COUNTED (wholeFileSaves), and the file is
// compared byte for byte against an oracle that rebuilds the old
// uncached serializer's whole map in the test -- never against the
// cache or the join under test. In-process simulation only.
// ---------------------------------------------------------------------------

class PacketStoreBatchCacheTest {

    private val alice = Identity.generate("alice")
    private val bob = Identity.generate("bob")
    private val carol = Identity.generate("carol")

    // Fixed wall clock (epoch milliseconds) the tests advance by hand.
    private var nowMs = 1_760_000_000_123L

    private fun packet(
        text: String = "hello",
        ttl: Int = DEFAULT_TTL,
        destination: String = bob.nodeId,
        origin: Identity = alice,
        payload: Map<String, JsonValue> = linkedMapOf("text" to text),
    ): RmpPacket = RmpPacket(
        PacketType.TEXT, origin.nodeId, origin.publicKeyBytes, destination,
        payload,
        ttl = ttl,
    ).sign { origin.sign(it) }

    private fun storeAt(
        path: Path,
        maxAgeSeconds: Int = DEFAULT_MAX_AGE_SECONDS,
        maxPackets: Int = DEFAULT_MAX_PACKETS,
        maxBytes: Int = DEFAULT_MAX_STORE_BYTES,
    ) =
        PacketStore(
            maxAgeSeconds = maxAgeSeconds,
            maxPackets = maxPackets,
            clockMs = { nowMs },
            path = path,
            maxBytes = maxBytes,
        )

    /** One logical queue entry, as the test itself tracks it. */
    private data class Expected(
        val packet: RmpPacket,
        val storedAtMs: Long,
        var attempts: Int = 0,
        val destination: String = packet.destination,
    )

    /**
     * The old uncached save, rebuilt here from the logical queue:
     * the whole "origin:packet_id" map spelled in one
     * CanonicalJson.dumps, no cache and no join. The store file
     * must stay byte-identical to this after every step.
     */
    private fun oracle(entries: Collection<Expected>): ByteArray {
        val byKey = LinkedHashMap<String, JsonValue>()
        for (entry in entries) {
            byKey["${entry.packet.origin}:${entry.packet.packetId}"] =
                linkedMapOf<String, JsonValue>(
                    "destination" to entry.destination,
                    "packet" to entry.packet.toDict(),
                    "stored_at" to entry.storedAtMs / 1000.0,
                    "attempts" to entry.attempts,
                )
        }
        return CanonicalJson.dumps(byKey).toByteArray(Charsets.UTF_8)
    }

    private fun assertFile(path: Path, entries: Collection<Expected>, step: String) {
        assertArrayEquals(oracle(entries), Files.readAllBytes(path), step)
    }

    private fun assertBytes(store: PacketStore, entries: Collection<Expected>, step: String) {
        assertEquals(
            entries.sumOf { it.packet.toJsonBytes().size.toLong() },
            store.storedBytes,
            step,
        )
    }

    // -- the sweep: 2N saves before, 1 after -----------------------------

    @Test
    fun `a retry sweep is one save, where the unbatched loop was two per packet`() {
        val dir = Files.createTempDirectory("rmp-store-sweep")
        val packets = (1..50).map { packet("queued $it") }

        // The old sweep, exactly as it ran: markAttempt and remove
        // per packet, each rewriting the whole file. Mutations
        // outside a batch are unchanged, so this counts the old
        // behavior, not a model of it.
        val oldStore = storeAt(dir.resolve("old.json"))
        packets.forEach { oldStore.add(it) }
        val oldBefore = oldStore.wholeFileSaves
        for (queued in oldStore.pendingFor(bob.nodeId)) {
            oldStore.markAttempt(queued.packetId, queued.origin)
            oldStore.remove(queued.packetId, queued.origin)
        }
        assertEquals(100, oldStore.wholeFileSaves - oldBefore)

        // The same queue through the router's sweep, every packet
        // delivered: one save for all fifty, the prune included.
        val path = dir.resolve("new.json")
        val store = storeAt(path)
        packets.forEach { store.add(it) }
        val router = Router(
            nodeId = alice.nodeId,
            deliverFn = {},
            transmitFn = { setOf(bob.nodeId) },
            store = store,
        )
        val before = store.wholeFileSaves
        val delivered = router.retryPending(bob.nodeId)
        assertEquals(packets.map { it.packetId }.toSet(), delivered.toSet())
        assertEquals(1, store.wholeFileSaves - before)
        assertEquals(0, store.size())
        assertEquals("{}", Files.readString(path))
    }

    @Test
    fun `an undelivered sweep is one save and every attempt is in the file`() {
        val dir = Files.createTempDirectory("rmp-store-sweep-undelivered")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val expected = (1..30).map {
            val queued = packet("still queued $it")
            store.add(queued)
            Expected(queued, nowMs)
        }
        val router = Router(
            nodeId = alice.nodeId,
            deliverFn = {},
            transmitFn = { emptySet() },
            store = store,
        )
        val before = store.wholeFileSaves
        assertTrue(router.retryPending(bob.nodeId).isEmpty())
        assertEquals(1, store.wholeFileSaves - before)
        // Attempts changed in place, so every cached text had to be
        // dropped: the file is the oracle's, attempts and all.
        expected.forEach { it.attempts = 1 }
        assertFile(path, expected, "undelivered sweep")
        // A sweep with nothing pending changes nothing and writes
        // nothing.
        val settled = store.wholeFileSaves
        assertTrue(router.retryPending(carol.nodeId).isEmpty())
        assertEquals(settled, store.wholeFileSaves)
    }

    // -- batch semantics ---------------------------------------------------

    @Test
    fun `batch defers to the outermost exit, nests, and writes nothing for no change`() {
        val dir = Files.createTempDirectory("rmp-store-batch")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val first = packet("first")
        store.add(first)
        val fileBefore = Files.readAllBytes(path)
        val savesBefore = store.wholeFileSaves

        val second = packet("second")
        val value = store.batch {
            store.add(second)
            store.batch {
                store.markAttempt(first.packetId, first.origin)
                // The inner exit is not the outermost: no save yet,
                // and the file is still the pre-batch one -- a crash
                // here leaves exactly that file, with the first
                // packet still in it.
            }
            assertEquals(savesBefore, store.wholeFileSaves)
            assertArrayEquals(fileBefore, Files.readAllBytes(path))
            // Reads inside see the mutations at once.
            assertEquals(2, store.size())
            "the block's value"
        }
        assertEquals("the block's value", value)
        assertEquals(1, store.wholeFileSaves - savesBefore)
        assertFile(
            path,
            listOf(Expected(first, nowMs, attempts = 1), Expected(second, nowMs)),
            "nested batch",
        )

        // No change, no save: an empty batch, a duplicate add (which
        // never saved outside a batch either), a remove and an
        // attempt for a packet that is not there.
        val settled = store.wholeFileSaves
        store.batch { }
        store.batch {
            assertFalse(store.add(first))
            assertFalse(store.remove("no such packet"))
            store.markAttempt("no such packet")
            store.size()
        }
        assertEquals(settled, store.wholeFileSaves)
    }

    @Test
    fun `a batch that throws still saves once, and the exception is itself`() {
        val dir = Files.createTempDirectory("rmp-store-batch-throws")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val kept = packet("kept")
        store.add(kept)
        val added = packet("added before the failure")
        val before = store.wholeFileSaves
        val thrown = assertThrows(IllegalStateException::class.java) {
            store.batch {
                store.add(added)
                store.markAttempt(kept.packetId, kept.origin)
                throw IllegalStateException("the sweep failed midway")
            }
        }
        assertEquals("the sweep failed midway", thrown.message)
        assertEquals(1, store.wholeFileSaves - before)
        assertFile(
            path,
            listOf(Expected(kept, nowMs, attempts = 1), Expected(added, nowMs)),
            "throwing batch",
        )
        // The batch is closed, not leaked into the next mutation.
        val after = store.wholeFileSaves
        store.markAttempt(kept.packetId, kept.origin)
        assertEquals(1, store.wholeFileSaves - after)
    }

    @Test
    fun `a batch holds no lock - another thread mutates and saves at once`() {
        val dir = Files.createTempDirectory("rmp-store-batch-thread")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val queued = packet("queued")
        store.add(queued)
        val fromOther = packet("arrived during the sweep", destination = carol.nodeId)
        val failure = AtomicReference<Throwable>()
        store.batch {
            store.markAttempt(queued.packetId, queued.origin)
            val other = Thread {
                try {
                    store.add(fromOther)
                } catch (e: Throwable) {
                    failure.set(e)
                }
            }.apply { isDaemon = true }
            other.start()
            other.join(10_000)
            assertFalse(other.isAlive, "another thread parked behind an open batch")
            // Its packet reached the file at once, mid-batch, the
            // sweep's own mutation written with it (more durable,
            // never less).
            assertTrue(Files.readString(path).contains(fromOther.packetId))
        }
        assertNull(failure.get())
        assertFile(
            path,
            listOf(Expected(queued, nowMs, attempts = 1), Expected(fromOther, nowMs)),
            "other thread during batch",
        )
    }

    @Test
    fun `mail stored by a synchronous reply during a transmission is durable at once`() {
        val dir = Files.createTempDirectory("rmp-store-sweep-reply")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val queued = (1..5).map { packet("queued $it").also { p -> store.add(p) } }
        // What a synchronous transport does: the neighbor's reply
        // comes back into this node on the sweep's own thread and
        // stores new mail. It must be in the file when the
        // transmission returns, not owed to a sweep that may crash
        // first -- the transmission runs outside the batch.
        val reply = packet("the reply", destination = carol.nodeId, origin = bob)
        var replied = false
        var durableInTransmission = false
        val router = Router(
            nodeId = alice.nodeId,
            deliverFn = {},
            transmitFn = {
                if (!replied) {
                    replied = true
                    store.add(reply)
                    durableInTransmission =
                        Files.readString(path).contains(reply.packetId)
                }
                setOf(bob.nodeId)
            },
            store = store,
        )
        val before = store.wholeFileSaves
        assertEquals(5, router.retryPending(bob.nodeId).size)
        assertTrue(durableInTransmission, "the reply waited for the sweep's exit")
        // The reply's own save, plus the sweep's exit save.
        assertEquals(2, store.wholeFileSaves - before)
        assertEquals(queued.size - 5 + 1, store.size())
        assertFile(path, listOf(Expected(reply, nowMs)), "reply during sweep")
    }

    // -- the cache: byte-identical, every field that can change -----------

    @Test
    fun `the file stays byte-identical to the uncached serializer through every change`() {
        val dir = Files.createTempDirectory("rmp-store-cache")
        val path = dir.resolve("store.json")
        val store = storeAt(path, maxAgeSeconds = 3600)
        val expected = LinkedHashMap<Pair<String, String>, Expected>()
        fun track(entry: Expected) {
            expected[entry.packet.origin to entry.packet.packetId] = entry
        }
        fun check(step: String) {
            assertFile(path, expected.values, step)
            assertBytes(store, expected.values, step)
        }

        // Escapes and non-ASCII the cache must carry untouched:
        // accents, a surrogate pair, quote, backslash, the short
        // escapes, a control character and DEL, plus payload values
        // of every JSON kind, floats included.
        val fancy = packet(
            payload = linkedMapOf<String, JsonValue>(
                "text" to "olá \"mesh\" \\ \n\r\t\b\u000C\u0001\u007F 📡 fim",
                "latitude" to -15.793889,
                "longitude" to 1.0e16,
                "count" to 7L,
                "official" to true,
                "note" to null,
                "tags" to listOf("a", "é", 2.5, linkedMapOf("deep" to "ü")),
            ),
        )
        store.add(fancy)
        track(Expected(fancy, nowMs))
        check("escapes and payload kinds")

        // A different stored_at, milliseconds and all, and a packet
        // from another origin reusing the first one's id (the id
        // travels in cleartext): two entries, two cached texts.
        nowMs += 61_877L
        val later = packet("later")
        store.add(later)
        track(Expected(later, nowMs))
        val reused = fancy.copy(
            origin = carol.nodeId,
            originPubkey = carol.publicKeyBytes,
            payload = linkedMapOf("text" to "same id, another origin"),
        )
        store.add(reused)
        track(Expected(reused, nowMs))
        check("stored_at and a reused id")

        // Attempts, the one in-place change -- by id alone, so both
        // entries carrying it change and both texts must drop.
        store.markAttempt(fancy.packetId)
        expected.values.filter { it.packet.packetId == fancy.packetId }
            .forEach { it.attempts += 1 }
        check("markAttempt by id alone")
        store.markAttempt(later.packetId, later.origin)
        store.markAttempt(later.packetId, later.origin)
        expected[later.origin to later.packetId]!!.attempts = 2
        check("markAttempt twice")

        // A duplicate changes nothing: no save, same bytes.
        val settled = store.wholeFileSaves
        assertFalse(store.add(later))
        assertFalse(store.add(later.forwarded()))
        assertEquals(settled, store.wholeFileSaves)
        check("duplicates")

        // A higher-TTL copy replaces the stored one: packet,
        // destination and byte count change, the original stored_at
        // and attempts stay, and the stale text must not survive.
        val unspent = packet("heard via a detour")
        val stale = unspent.forwarded().forwarded()
        store.add(stale)
        track(Expected(stale, nowMs))
        store.markAttempt(stale.packetId, stale.origin)
        expected[stale.origin to stale.packetId]!!.attempts = 1
        check("stale copy stored")
        nowMs += 5_000L
        // The same packet before its hops were spent, carrying a
        // different destination and payload -- the id-reuse swap
        // add documents, and the widest change a replacement can
        // make to a cached text.
        val better = unspent.copy(
            destination = carol.nodeId,
            payload = linkedMapOf("text" to "the better copy, é"),
        )
        assertTrue(better.ttl > stale.ttl)
        assertTrue(store.add(better))
        track(
            Expected(
                better,
                expected[stale.origin to stale.packetId]!!.storedAtMs,
                attempts = 1,
            ),
        )
        check("higher-TTL replacement")

        // A batch of mixed changes, then a remove.
        val extra = packet("extra")
        store.batch {
            store.add(extra)
            store.markAttempt(fancy.packetId, fancy.origin)
            store.remove(reused.packetId, reused.origin)
        }
        track(Expected(extra, nowMs))
        expected[fancy.origin to fancy.packetId]!!.attempts += 1
        expected.remove(reused.origin to reused.packetId)
        check("mixed batch")

        // Prune: the first entry ages out, the rest keep their texts.
        nowMs = expected[fancy.origin to fancy.packetId]!!.storedAtMs + 3600_000L + 1L
        store.size()
        expected.remove(fancy.origin to fancy.packetId)
        check("prune")

        // Empty again, spelled as it always was.
        store.batch {
            expected.values.toList().forEach {
                store.remove(it.packet.packetId, it.packet.origin)
            }
        }
        expected.clear()
        assertEquals("{}", Files.readString(path))
        check("empty")
    }

    @Test
    fun `eviction past both caps keeps the file and the byte count exact`() {
        val dir = Files.createTempDirectory("rmp-store-cache-evict")

        // Count cap: the oldest goes, the survivors' texts stand.
        val countPath = dir.resolve("count.json")
        val counted = storeAt(countPath, maxPackets = 3)
        val kept = ArrayList<Expected>()
        for (i in 1..5) {
            val queued = packet("counted $i")
            counted.add(queued)
            kept.add(Expected(queued, nowMs))
            nowMs += 1_000L
        }
        assertEquals(2, counted.evicted)
        assertFile(countPath, kept.drop(2), "count eviction")
        assertBytes(counted, kept.drop(2), "count eviction")

        // Byte cap: one large packet evicts several small ones at
        // once, and the accounting is the packets' own JSON sizes.
        val bytePath = dir.resolve("bytes.json")
        val small = (1..4).map { packet("small $it") }
        val large = packet("x".repeat(4_000))
        val budgeted = storeAt(
            bytePath,
            maxBytes = large.toJsonBytes().size + small[3].toJsonBytes().size,
        )
        val entries = ArrayList<Expected>()
        for (queued in small) {
            budgeted.add(queued)
            entries.add(Expected(queued, nowMs))
            nowMs += 1_000L
        }
        budgeted.add(large)
        entries.add(Expected(large, nowMs))
        val survivors = entries.filter {
            budgeted.contains(it.packet.packetId, it.packet.origin)
        }
        assertTrue(survivors.size < entries.size, "nothing was evicted")
        assertTrue(survivors.any { it.packet == large })
        assertFile(bytePath, survivors, "byte eviction")
        assertBytes(budgeted, survivors, "byte eviction")
    }

    @Test
    fun `a file written by the uncached serializer loads and re-saves byte-identical`() {
        val dir = Files.createTempDirectory("rmp-store-cache-legacy")
        val path = dir.resolve("store.json")
        // A legacy queue, written by the oracle (the old save):
        // non-ASCII, attempts, stored_at with and without
        // milliseconds.
        val entries = listOf(
            Expected(packet("olá 📡"), nowMs - 60_123L, attempts = 3),
            Expected(packet("plain"), nowMs - 60_000L),
            Expected(packet("from carol", origin = carol), nowMs - 1_999L, attempts = 1),
        )
        val legacyBytes = oracle(entries)
        Files.write(path, legacyBytes)

        val store = storeAt(path)
        assertEquals(3, store.size())
        // A clean load rewrites nothing.
        assertEquals(0, store.wholeFileSaves)
        assertArrayEquals(legacyBytes, Files.readAllBytes(path))
        // Force a save of the same logical queue (add and remove
        // inside one batch): the loaded entries, spelled once and
        // cached, come back byte for byte.
        val transient = packet("transient")
        store.batch {
            store.add(transient)
            store.remove(transient.packetId, transient.origin)
        }
        assertEquals(1, store.wholeFileSaves)
        assertArrayEquals(legacyBytes, Files.readAllBytes(path))
        assertBytes(store, entries, "legacy queue")
    }

    @Test
    fun `a clamped future stored_at is re-spelled at load, a bare-id file rekeyed`() {
        val dir = Files.createTempDirectory("rmp-store-cache-clamp")
        val path = dir.resolve("store.json")
        val future = packet("from the future")
        val ordinary = packet("ordinary")
        Files.write(
            path,
            oracle(
                listOf(
                    Expected(future, nowMs + 86_400_000L, attempts = 2),
                    Expected(ordinary, nowMs - 1_000L),
                ),
            ),
        )
        val store = storeAt(path)
        // The clamp is written back during load, one save, and the
        // clamped entry's text spells the clamped time -- never a
        // cached future one.
        assertEquals(1, store.wholeFileSaves)
        assertFile(
            path,
            listOf(
                Expected(future, nowMs, attempts = 2),
                Expected(ordinary, nowMs - 1_000L),
            ),
            "clamp at load",
        )

        // The oldest format: bare packet_id keys. It loads rekeyed
        // from the packet itself, and the next save is the current
        // format, byte for byte.
        val barePath = dir.resolve("bare.json")
        val queued = packet("bare key")
        val bare = LinkedHashMap<String, JsonValue>()
        bare[queued.packetId] = linkedMapOf<String, JsonValue>(
            "destination" to queued.destination,
            "packet" to queued.toDict(),
            "stored_at" to (nowMs - 2_000L) / 1000.0,
            "attempts" to 1,
        )
        Files.write(barePath, CanonicalJson.dumps(bare).toByteArray(Charsets.UTF_8))
        val rekeyed = storeAt(barePath)
        assertEquals(1, rekeyed.size())
        rekeyed.markAttempt(queued.packetId, queued.origin)
        assertFile(
            barePath,
            listOf(Expected(queued, nowMs - 2_000L, attempts = 2)),
            "bare-id file rekeyed",
        )
    }

    @Test
    fun `an in-memory store batches the same way and writes nothing`() {
        val store = PacketStore(clockMs = { nowMs })
        val queued = packet("memory only")
        store.batch {
            store.add(queued)
            store.markAttempt(queued.packetId, queued.origin)
        }
        assertEquals(1, store.size())
        assertEquals(0, store.wholeFileSaves)
        assertNull(store.lastSaveError)
    }
}
