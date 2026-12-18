package br.dev.scorpioncode.rmp

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Store-and-forward queue persistence (SPEC, section 4.3): the Kotlin
// PacketStore mirrors rmp/store.py, including the JSON file format
// (keyed "origin:packet_id", stored_at in epoch seconds), so a queue
// written by either implementation loads in the other and queued
// packets survive a restart. In memory only when no path is given.
// ---------------------------------------------------------------------------

class PacketStoreTest {

    private val alice = Identity.generate("alice")
    private val bob = Identity.generate("bob")

    // Fixed wall clock (epoch milliseconds) the tests advance by hand.
    private var nowMs = 1_760_000_000_123L

    private fun packet(
        text: String = "hello",
        ttl: Int = DEFAULT_TTL,
        destination: String = bob.nodeId,
    ): RmpPacket = RmpPacket(
        PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, destination,
        linkedMapOf("text" to text),
        ttl = ttl,
    ).sign { alice.sign(it) }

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

    /** The store file parsed back: "origin:packet_id" -> entry fields. */
    @Suppress("UNCHECKED_CAST")
    private fun fileEntries(path: Path): Map<String, Map<String, JsonValue>> =
        JsonParser.parse(Files.readString(path)) as Map<String, Map<String, JsonValue>>

    @Test
    fun `round trip reload preserves packet destination attempts and stored_at`() {
        val dir = Files.createTempDirectory("rmp-store-roundtrip")
        // A nested path: the save creates the parent directories,
        // like the reference.
        val path = dir.resolve("nested/store.json")
        val store = storeAt(path)
        val packet = packet()
        assertTrue(store.add(packet))
        store.markAttempt(packet.packetId, packet.origin)
        store.markAttempt(packet.packetId, packet.origin)

        // On disk: the reference format, stored_at in epoch seconds.
        val entries = fileEntries(path)
        assertEquals(setOf("${packet.origin}:${packet.packetId}"), entries.keys)
        val entry = entries.values.single()
        assertEquals(bob.nodeId, entry["destination"])
        assertEquals(1_760_000_000.123, entry["stored_at"])
        assertEquals(2L, entry["attempts"])
        // Canonical-JSON equality: the parsed dict holds Long where
        // toDict holds Int, so the maps are not directly equal.
        assertEquals(CanonicalJson.dumps(packet.toDict()), CanonicalJson.dumps(entry["packet"]))
        // The atomic save leaves no temp file behind.
        Files.list(path.parent).use { listing ->
            assertEquals(listOf("store.json"), listing.map { it.fileName.toString() }.toList())
        }

        val reloaded = storeAt(path)
        assertEquals(1, reloaded.size())
        assertEquals(listOf(packet), reloaded.pendingFor(bob.nodeId))
        assertEquals(listOf(packet), reloaded.allPending())
        assertTrue(reloaded.contains(packet.packetId, packet.origin))
        assertEquals(setOf(bob.nodeId), reloaded.destinations())
        assertNull(reloaded.lastSaveError)
    }

    @Test
    fun `higher ttl replacement keeps stored_at and attempts after reload`() {
        val dir = Files.createTempDirectory("rmp-store-replace")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        // The stale copy is the same packet after three honest hops
        // (TTL 2, proof advanced); the better copy is the original.
        val fresh = packet(ttl = 5)
        val stale = fresh.forwarded().forwarded().forwarded()
        assertEquals(2, stale.ttl)
        assertTrue(store.add(stale))
        store.markAttempt(stale.packetId, stale.origin)

        nowMs += 10_000 // the better copy arrives 10 s later
        assertTrue(store.add(fresh))
        // An equal or worse copy changes nothing.
        assertFalse(store.add(fresh))
        assertFalse(store.add(stale.forwarded()))
        // A truly TTL-only improvement requests no save of its own
        // (see PacketStoreTtlOnlyFrameTest): memory holds the fresh
        // copy, the file still the stale one. A real mutation -- one
        // more attempt -- persists the improvement with it.
        assertEquals(5, store.allPending().single().ttl)
        assertEquals(2, storeAt(path).allPending().single().ttl)
        store.markAttempt(fresh.packetId, fresh.origin)

        val entry = fileEntries(path).values.single()
        // Expiry still runs from the first store; retries still count
        // (the one before the replacement plus the one after it --
        // a replacement that reset the count would read 1 here).
        assertEquals(1_760_000_000.123, entry["stored_at"])
        assertEquals(2L, entry["attempts"])

        val reloaded = storeAt(path)
        assertEquals(5, reloaded.allPending().single().ttl)
    }

    @Test
    fun `corrupt file is quarantined and the store stays usable`() {
        val dir = Files.createTempDirectory("rmp-store-corrupt")
        val path = dir.resolve("store.json")
        Files.writeString(path, "{not json at all")
        val store = storeAt(path)
        assertEquals(0, store.size())
        // The corrupt bytes are moved aside, not left for the next
        // save to overwrite, and the loss is recorded.
        val quarantined = dir.resolve("store.json.corrupt")
        assertEquals(quarantined.toString(), store.quarantinedPath)
        assertNotNull(store.lastLoadError)
        assertEquals("{not json at all", Files.readString(quarantined))
        assertFalse(Files.exists(path))

        // The store is usable right away: the next save writes a
        // fresh file at the original path and leaves the
        // quarantined evidence untouched.
        val packet = packet()
        assertTrue(store.add(packet))
        assertEquals(listOf(packet), storeAt(path).allPending())
        assertEquals("{not json at all", Files.readString(quarantined))
    }

    @Test
    fun `second corruption takes the next quarantine name`() {
        val dir = Files.createTempDirectory("rmp-store-corrupt-twice")
        val path = dir.resolve("store.json")
        Files.writeString(path, "first corruption")
        assertEquals(
            dir.resolve("store.json.corrupt").toString(),
            storeAt(path).quarantinedPath,
        )

        // Corrupt again with the first quarantine still in place:
        // the new one lands beside it, never over it.
        Files.writeString(path, "second corruption")
        val store = storeAt(path)
        assertEquals(0, store.size())
        assertEquals(
            dir.resolve("store.json.corrupt.1").toString(),
            store.quarantinedPath,
        )
        assertNotNull(store.lastLoadError)
        assertEquals(
            "first corruption",
            Files.readString(dir.resolve("store.json.corrupt")),
        )
        assertEquals(
            "second corruption",
            Files.readString(dir.resolve("store.json.corrupt.1")),
        )
    }

    @Test
    fun `non-object and empty files are quarantined as corrupt`() {
        val dir = Files.createTempDirectory("rmp-store-non-object")
        // Valid JSON that is not a store object is corrupt too.
        val other = dir.resolve("other.json")
        Files.writeString(other, "[1, 2, 3]")
        val store = storeAt(other)
        assertEquals(0, store.size())
        assertEquals(
            dir.resolve("other.json.corrupt").toString(),
            store.quarantinedPath,
        )
        assertNotNull(store.lastLoadError)
        assertEquals(
            "[1, 2, 3]",
            Files.readString(dir.resolve("other.json.corrupt")),
        )

        // An empty file does not parse: corrupt, quarantined.
        val empty = dir.resolve("empty.json")
        Files.writeString(empty, "")
        val emptyStore = storeAt(empty)
        assertEquals(0, emptyStore.size())
        assertEquals(
            dir.resolve("empty.json.corrupt").toString(),
            emptyStore.quarantinedPath,
        )
        assertNotNull(emptyStore.lastLoadError)
    }

    @Test
    fun `valid and missing files are not quarantined`() {
        val dir = Files.createTempDirectory("rmp-store-clean")
        // Missing file: first run, clean empty start.
        val path = dir.resolve("store.json")
        val fresh = storeAt(path)
        assertEquals(0, fresh.size())
        assertNull(fresh.lastLoadError)
        assertNull(fresh.quarantinedPath)

        // A valid store file loads with nothing recorded and no
        // quarantine file created beside it.
        val packet = packet()
        assertTrue(fresh.add(packet))
        val reloaded = storeAt(path)
        assertEquals(listOf(packet), reloaded.allPending())
        assertNull(reloaded.lastLoadError)
        assertNull(reloaded.quarantinedPath)
        Files.list(dir).use { listing ->
            assertEquals(
                listOf("store.json"),
                listing.map { it.fileName.toString() }.toList(),
            )
        }
    }

    @Test
    fun `directory path is not renamed as corrupt`() {
        // Unreadable is not corrupt: a store path pointing at a
        // directory must not rename the directory aside as
        // quarantine. The error is recorded, the store starts
        // empty (the JavaScript store's semantics, now in all
        // four).
        val dir = Files.createTempDirectory("rmp-store-dirpath")
        val path = dir.resolve("queue")
        Files.createDirectory(path)
        Files.write(path.resolve("keep.txt"), "mine".toByteArray())
        val store = storeAt(path)
        assertEquals(0, store.size())
        assertNotNull(store.lastLoadError)
        assertTrue(store.lastLoadError!!.contains("could not read store file"))
        assertNull(store.quarantinedPath)
        assertEquals(
            "mine",
            String(Files.readAllBytes(path.resolve("keep.txt")), Charsets.UTF_8),
        )
        assertFalse(Files.exists(dir.resolve("queue.corrupt")))
    }

    @Test
    fun `malformed entries are dropped while the valid one is kept`() {
        val dir = Files.createTempDirectory("rmp-store-malformed")
        val path = dir.resolve("store.json")
        val good = packet()
        fun entry(
            packetDict: JsonValue,
            storedAt: JsonValue = nowMs / 1000.0,
            attempts: JsonValue = 0L,
        ): Map<String, JsonValue> = linkedMapOf(
            "destination" to bob.nodeId,
            "packet" to packetDict,
            "stored_at" to storedAt,
            "attempts" to attempts,
        )
        Files.writeString(
            path,
            CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    "junk" to "not an entry",
                    "bad-packet" to entry(linkedMapOf("origin" to "x")),
                    "no-stored-at" to entry(good.toDict(), storedAt = "soon"),
                    "negative-attempts" to entry(good.toDict(), attempts = -1L),
                    "${good.origin}:${good.packetId}" to entry(good.toDict(), attempts = 3L),
                ),
            ),
        )
        val store = storeAt(path)
        assertEquals(1, store.size())
        assertEquals(listOf(good), store.allPending())
        // A valid JSON object is not corruption, however malformed
        // its entries: nothing quarantined, no load error.
        assertNull(store.lastLoadError)
        assertNull(store.quarantinedPath)
        assertFalse(Files.exists(dir.resolve("store.json.corrupt")))
        // The surviving entry kept its attempt count: a save (here
        // via markAttempt) writes it back incremented, alone.
        store.markAttempt(good.packetId, good.origin)
        val entries = fileEntries(path)
        assertEquals(setOf("${good.origin}:${good.packetId}"), entries.keys)
        assertEquals(4L, entries.values.single()["attempts"])
    }

    @Test
    fun `legacy bare packet_id key is rekeyed from the stored packet`() {
        val dir = Files.createTempDirectory("rmp-store-legacy")
        val path = dir.resolve("store.json")
        val packet = packet()
        // Files written before the key carried the origin used the
        // bare packet_id; the packet dict names its origin.
        Files.writeString(
            path,
            CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    packet.packetId to linkedMapOf<String, JsonValue>(
                        "destination" to bob.nodeId,
                        "packet" to packet.toDict(),
                        "stored_at" to nowMs / 1000.0,
                        "attempts" to 1L,
                    ),
                ),
            ),
        )
        val store = storeAt(path)
        assertEquals(listOf(packet), store.allPending())
        assertTrue(store.contains(packet.packetId, packet.origin))
        // The next save writes the origin-carrying key.
        store.markAttempt(packet.packetId, packet.origin)
        assertEquals(
            setOf("${packet.origin}:${packet.packetId}"),
            fileEntries(path).keys,
        )
    }

    @Test
    fun `expired entry is dropped on load, not counted as evicted`() {
        val dir = Files.createTempDirectory("rmp-store-expiry")
        val path = dir.resolve("store.json")
        val packet = packet()
        assertTrue(storeAt(path, maxAgeSeconds = 60).add(packet))

        nowMs += 61_000 // past the 60 s storage TTL
        val reloaded = storeAt(path, maxAgeSeconds = 60)
        // Load enforces expiry itself: the entry is already gone,
        // before any access, and expiry is not an eviction.
        assertFalse(reloaded.contains(packet.packetId, packet.origin))
        assertEquals(0, reloaded.size())
        assertEquals(0, reloaded.evicted)
        assertEquals(0, storeAt(path, maxAgeSeconds = 60).size())
    }

    @Test
    fun `malformed store entries dropped, load capped and clamped`() {
        val dir = Files.createTempDirectory("rmp-store-load-limits")
        val path = dir.resolve("store.json")
        val nowSeconds = nowMs / 1000.0
        // Five valid entries against a cap of three, oldest first;
        // the newest carries a stored_at far in the future.
        val oldest = packet("oldest")
        val secondOldest = packet("second oldest")
        val keptOld = packet("kept old")
        val keptNew = packet("kept new")
        val future = packet("future")
        val expired = packet("expired")
        val stringStoredAt = packet("string stored_at")
        val negativeAttempts = packet("negative attempts")
        fun entry(
            packetDict: JsonValue,
            storedAt: JsonValue,
            attempts: JsonValue = 0L,
        ): Map<String, JsonValue> = linkedMapOf(
            "destination" to bob.nodeId,
            "packet" to packetDict,
            "stored_at" to storedAt,
            "attempts" to attempts,
        )
        fun key(packet: RmpPacket) = "${packet.origin}:${packet.packetId}"
        Files.writeString(
            path,
            CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    key(oldest) to entry(oldest.toDict(), nowSeconds - 50),
                    key(secondOldest) to entry(secondOldest.toDict(), nowSeconds - 40),
                    key(keptOld) to entry(keptOld.toDict(), nowSeconds - 30),
                    key(keptNew) to entry(keptNew.toDict(), nowSeconds - 20),
                    key(future) to entry(future.toDict(), nowSeconds + 100_000),
                    // Already expired at load (max age 3600 s).
                    key(expired) to entry(expired.toDict(), nowSeconds - 7_200),
                    // Malformed entries: a bad packet, a string
                    // stored_at, and negative attempts.
                    "bad-packet" to entry(
                        linkedMapOf("origin" to "x"),
                        nowSeconds,
                    ),
                    key(stringStoredAt) to entry(stringStoredAt.toDict(), "soon"),
                    key(negativeAttempts) to entry(
                        negativeAttempts.toDict(),
                        nowSeconds,
                        attempts = -1L,
                    ),
                ),
            ),
        )

        // No crash, and the cap is applied on load: the three
        // newest valid entries survive (the future one counts as
        // newest once clamped), the two oldest valid ones are the
        // cap evictions, and the expired/malformed ones are gone
        // without counting as evicted.
        val store = storeAt(path, maxAgeSeconds = 3600, maxPackets = 3)
        assertEquals(3, store.size())
        assertEquals(setOf(keptOld, keptNew, future), store.allPending().toSet())
        assertEquals(2, store.evicted)
        for (gone in listOf(oldest, secondOldest, expired, stringStoredAt, negativeAttempts)) {
            assertFalse(store.contains(gone.packetId, gone.origin))
        }
        assertNull(store.lastLoadError)
        assertNull(store.quarantinedPath)

        // The future stored_at was clamped to now, so the entry
        // ages from load instead of evading expiry: the next save
        // writes it back at now, alone with the other survivors.
        store.markAttempt(future.packetId, future.origin)
        val entries = fileEntries(path)
        assertEquals(setOf(key(keptOld), key(keptNew), key(future)), entries.keys)
        assertEquals(nowSeconds, entries.getValue(key(future))["stored_at"])

        // The saved file is owner-only where POSIX modes exist.
        try {
            assertEquals(
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"),
                Files.getPosixFilePermissions(path),
            )
        } catch (e: UnsupportedOperationException) {
            // Non-POSIX filesystem: permissions are best-effort.
        }
    }

    @Test
    fun `future stored_at clamp persisted at load, expiry survives restart`() {
        val dir = Files.createTempDirectory("rmp-store-future-clamp")
        val path = dir.resolve("store.json")
        // Fixed oracle time: the fixed clock above
        // (1_760_000_000_123 ms), milliseconds included, so the
        // persisted clamp must be exactly this, not the whole
        // second and not whatever a later save would write.
        val nowSeconds = 1_760_000_000.123
        val future = packet("future")
        Files.writeString(
            path,
            CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    "${future.origin}:${future.packetId}" to
                        linkedMapOf<String, JsonValue>(
                            "destination" to bob.nodeId,
                            "packet" to future.toDict(),
                            // Ten years ahead of the fixed clock.
                            "stored_at" to nowSeconds + 315_360_000,
                            "attempts" to 0L,
                        ),
                ),
            ),
        )

        val store = storeAt(path, maxAgeSeconds = 86400)
        // No mutating call at all: load itself must have written
        // the clamp back before construction returned. Clamping
        // only in memory left the future value on disk whenever
        // nothing mutated the queue before shutdown, so every
        // restart re-clamped and the entry never expired.
        assertEquals(
            nowSeconds,
            fileEntries(path).values.single()["stored_at"],
        )
        assertTrue(store.contains(future.packetId, future.origin))
        assertNull(store.lastSaveError)

        // Restart 30 days later, well past the 24 h max age: the
        // entry aged from the persisted clamp, so load drops it
        // (contains never prunes, so this is load's own verdict).
        nowMs += 30L * 24 * 3600 * 1000
        val restarted = storeAt(path, maxAgeSeconds = 86400)
        assertFalse(restarted.contains(future.packetId, future.origin))
        assertEquals(0, restarted.size())

        // A clean load clamps nothing, so it must not rewrite the
        // file. The trailing newline is the tell: a save writes
        // the canonical JSON with no newline, so byte-identical
        // bytes prove no rewrite happened, not merely that a
        // rewrite spelled the same queue the same way.
        val cleanPath = dir.resolve("clean.json")
        val clean = packet("clean")
        Files.writeString(
            cleanPath,
            CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    "${clean.origin}:${clean.packetId}" to
                        linkedMapOf<String, JsonValue>(
                            "destination" to bob.nodeId,
                            "packet" to clean.toDict(),
                            "stored_at" to nowMs / 1000.0,
                            "attempts" to 0L,
                        ),
                ),
            ) + "\n",
        )
        val before = Files.readAllBytes(cleanPath)
        val cleanStore = storeAt(cleanPath, maxAgeSeconds = 86400)
        assertTrue(cleanStore.contains(clean.packetId, clean.origin))
        assertTrue(before.contentEquals(Files.readAllBytes(cleanPath)))
    }

    @Test
    fun `cap eviction of the oldest is persisted`() {
        val dir = Files.createTempDirectory("rmp-store-cap")
        val path = dir.resolve("store.json")
        val store = storeAt(path, maxPackets = 2)
        val first = packet("first")
        val second = packet("second")
        val third = packet("third")
        assertTrue(store.add(first))
        nowMs += 1_000
        assertTrue(store.add(second))
        nowMs += 1_000
        assertTrue(store.add(third)) // full: the oldest is evicted

        val reloaded = storeAt(path, maxPackets = 2)
        assertEquals(2, reloaded.size())
        assertFalse(reloaded.contains(first.packetId, first.origin))
        assertTrue(reloaded.contains(second.packetId, second.origin))
        assertTrue(reloaded.contains(third.packetId, third.origin))
    }

    @Test
    fun `remove and markAttempt are persisted`() {
        val dir = Files.createTempDirectory("rmp-store-remove")
        val path = dir.resolve("store.json")
        val store = storeAt(path)
        val delivered = packet("delivered")
        val kept = packet("kept")
        assertTrue(store.add(delivered))
        assertTrue(store.add(kept))
        store.markAttempt(kept.packetId, kept.origin)
        assertTrue(store.remove(delivered.packetId, delivered.origin))
        assertFalse(store.remove(delivered.packetId, delivered.origin))

        val reloaded = storeAt(path)
        assertEquals(listOf(kept), reloaded.allPending())
        assertEquals(1L, fileEntries(path).values.single()["attempts"])
    }

    @Test
    fun `in-memory default writes no file`() {
        val dir = Files.createTempDirectory("rmp-store-memory")
        val store = PacketStore(clockMs = { nowMs })
        assertNull(store.path)
        val packet = packet()
        assertTrue(store.add(packet))
        store.markAttempt(packet.packetId, packet.origin)
        assertEquals(listOf(packet), store.allPending())
        assertTrue(store.remove(packet.packetId, packet.origin))
        assertNull(store.lastSaveError)
        Files.list(dir).use { listing ->
            assertEquals(emptyList<String>(), listing.map { it.fileName.toString() }.toList())
        }
    }

    @Test
    fun `a python-format store file loads`() {
        // Hand-written in the shape rmp/store.py writes it:
        // json.dumps default separators (", " and ": "), insertion
        // order, stored_at a float of epoch seconds (time.time()).
        val dir = Files.createTempDirectory("rmp-store-python")
        val path = dir.resolve("store.json")
        val packet = packet("from python")
        val signature = packet.signature!!.toBase64()
        Files.writeString(
            path,
            """{"${packet.origin}:${packet.packetId}": {"destination": "${bob.nodeId}", """ +
                """"packet": {"type": "TEXT", "packet_id": "${packet.packetId}", """ +
                """"origin": "${packet.origin}", "origin_pubkey": "${alice.publicKeyBytes.toBase64()}", """ +
                """"destination": "${bob.nodeId}", "timestamp": "${packet.timestamp}", """ +
                """"payload": {"text": "from python"}, "version": 1, "ttl": 5, """ +
                """"ttl_proof": "${packet.ttlProof.toBase64()}", """ +
                """"signature": "$signature"}, "stored_at": 1760000000.123, "attempts": 2}}""",
        )
        val store = storeAt(path)
        assertEquals(listOf(packet), store.pendingFor(bob.nodeId))
        // The attempt count and stored_at survive a rewrite.
        store.markAttempt(packet.packetId, packet.origin)
        val entry = fileEntries(path).values.single()
        assertEquals(3L, entry["attempts"])
        assertEquals(1_760_000_000.123, entry["stored_at"])
    }

    @Test
    fun `an old entry without ttl_proof is dropped on load`() {
        // A queue file from before the TTL hash chain: the stored
        // packet has no ttl_proof, so its TTL cannot be proven and
        // the entry is discarded at load — not resurrected, not a
        // crash, and the store stays usable for new packets.
        val dir = Files.createTempDirectory("rmp-store-old-entry")
        val path = dir.resolve("store.json")
        val packet = packet("from before the chain")
        val dict = LinkedHashMap(packet.toDict()).apply { remove("ttl_proof") }
        val entry = linkedMapOf<String, JsonValue>(
            "destination" to bob.nodeId,
            "packet" to dict,
            "stored_at" to 1760000000.123,
            "attempts" to 0,
        )
        Files.writeString(
            path,
            CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    "${packet.origin}:${packet.packetId}" to entry,
                ),
            ),
        )
        val store = storeAt(path)
        assertEquals(0, store.size())
        assertTrue(store.allPending().isEmpty())
        assertNull(store.lastLoadError)
        val fresh = packet("new")
        assertTrue(store.add(fresh))
        assertEquals(listOf(fresh), storeAt(path).allPending())
    }

    @Test
    fun `a save failure is recorded, never crashes the store, and clears`() {
        val dir = Files.createTempDirectory("rmp-store-save-failure")
        // The store's parent is a regular file: no save can succeed.
        val blocker = dir.resolve("blocker")
        Files.writeString(blocker, "not a directory")
        val path = blocker.resolve("store.json")
        val store = storeAt(path)
        val packet = packet()
        // The packet is still queued in memory; only a restart
        // would lose it, and the failure is surfaced, not thrown
        // into the node's receive/send paths.
        assertTrue(store.add(packet))
        assertEquals(listOf(packet), store.allPending())
        assertNotNull(store.lastSaveError)

        // Once the path is writable, the next save lands and the
        // recorded error clears.
        Files.delete(blocker)
        store.markAttempt(packet.packetId, packet.origin)
        assertNull(store.lastSaveError)
        assertEquals(listOf(packet), storeAt(path).allPending())
    }
    @Test
    fun `store byte budget evicts oldest, newest always kept`() {
        // The count cap alone allowed 500 maximum-size packets
        // (~500 MB, rewritten whole on every change). The byte
        // budget charges each packet its encoded JSON size -- the
        // spelling the store file holds -- measured here from the
        // packets themselves, with margin, never an exact-byte
        // boundary replicated from a size formula.
        assertEquals(8_000_000, DEFAULT_MAX_STORE_BYTES)
        val first = packet("a" + "x".repeat(2000))
        val second = packet("b" + "x".repeat(2000))
        val third = packet("c" + "x".repeat(2000))
        fun bytes(packet: RmpPacket) = packet.toJsonBytes().size
        // Any two of these fit with 200 bytes to spare; all three
        // are a whole packet past that, so no spelling wobble of
        // a few bytes can flip the verdict.
        val cap = maxOf(bytes(first) + bytes(second), bytes(second) + bytes(third)) + 200
        val store = PacketStore(clockMs = { nowMs }, maxBytes = cap)
        assertTrue(store.add(first))
        nowMs += 1_000
        assertTrue(store.add(second))
        assertEquals(0, store.evicted)
        assertEquals((bytes(first) + bytes(second)).toLong(), store.storedBytes)
        nowMs += 1_000
        assertTrue(store.add(third))
        // Past the byte cap the oldest goes, counted like a count
        // eviction; the queue and its byte total agree.
        assertEquals(listOf(second.packetId, third.packetId), store.allPending().map { it.packetId })
        assertEquals(1, store.evicted)
        assertEquals((bytes(second) + bytes(third)).toLong(), store.storedBytes)

        // One packet larger than the whole cap is still stored,
        // alone: the loop evicts every older entry and then stops,
        // because dropping the newest packet to satisfy a byte
        // cap would defeat store-and-forward.
        val oversized = packet("d" + "x".repeat(20_000))
        assertTrue(bytes(oversized) > cap)
        nowMs += 1_000
        assertTrue(store.add(oversized))
        assertEquals(listOf(oversized.packetId), store.allPending().map { it.packetId })
        assertEquals(3, store.evicted)
        assertEquals(bytes(oversized).toLong(), store.storedBytes)

        // Expiry un-accounts too: past the storage TTL the total
        // is zero again, not a stale sum no entry backs.
        nowMs += (DEFAULT_MAX_AGE_SECONDS + 1) * 1000L
        assertEquals(0L, store.storedBytes)
        assertEquals(0, store.size())
        assertEquals(3, store.evicted)
    }

    @Test
    fun `better copy cannot grow the store past the byte cap`() {
        // The key is only (origin, packet_id), so the origin that
        // knows the chain seed can re-sign the same id with a far
        // larger payload and more TTL left. That replacement used
        // to swap the entry with no size check at all; now it
        // re-accounts and evicts the oldest OTHER entries -- the
        // replaced entry keeps its original stored_at, so it is
        // itself the oldest here and must still survive.
        val dir = Files.createTempDirectory("rmp-store-byte-replace")
        val path = dir.resolve("store.json")
        val seed = ByteArray(TTL_PROOF_BYTES) { 7 }
        fun seeded(text: String, ttl: Int, proof: ByteArray) = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf<String, JsonValue>("text" to text),
            ttl = ttl,
            ttlProof = proof,
        ).sign { alice.sign(it) }
        val small = seeded("small", ttl = 2, proof = ttlChainSteps(seed, 3))
        val big = seeded("b" + "x".repeat(4000), ttl = 5, proof = seed)
        assertEquals(small.packetId, big.packetId)
        val middle = packet("m" + "x".repeat(2000))
        val newest = packet("n" + "x".repeat(2000))
        fun bytes(packet: RmpPacket) = packet.toJsonBytes().size
        // The opening queue fits, and big+newest fits, each with
        // 200 bytes to spare; big+middle+newest is a whole packet
        // past either, so exactly the middle must go.
        val cap = maxOf(
            bytes(small) + bytes(middle) + bytes(newest),
            bytes(big) + bytes(newest),
        ) + 200
        val store = storeAt(path, maxBytes = cap)
        val storedAt = nowMs / 1000.0
        assertTrue(store.add(small))
        nowMs += 1_000
        assertTrue(store.add(middle))
        nowMs += 1_000
        assertTrue(store.add(newest))
        assertEquals(0, store.evicted)

        nowMs += 1_000
        assertTrue(store.add(big))
        assertEquals(listOf(big.packetId, newest.packetId), store.allPending().map { it.packetId })
        assertEquals(1, store.evicted)
        assertEquals((bytes(big) + bytes(newest)).toLong(), store.storedBytes)
        assertTrue(store.storedBytes <= cap)
        // The replacement kept the first store time: expiry still
        // runs from when the packet was first stored.
        assertEquals(
            storedAt,
            fileEntries(path).getValue("${big.origin}:${big.packetId}")["stored_at"],
        )
        // Removal un-accounts exactly the entry that left.
        assertTrue(store.remove(newest.packetId, newest.origin))
        assertEquals(bytes(big).toLong(), store.storedBytes)
    }

    @Test
    fun `store load trims past the byte cap without quarantine`() {
        // A legitimate pre-upgrade queue can be far past the byte
        // cap: load trims it newest-first and counts the
        // evictions, never quarantines it for its size -- the
        // queue is valid, only too large, and losing all of it to
        // a file-size pre-check would be the worse failure.
        val dir = Files.createTempDirectory("rmp-store-byte-load")
        val nowSeconds = nowMs / 1000.0
        fun bytes(packet: RmpPacket) = packet.toJsonBytes().size
        fun writeQueue(path: Path, vararg entries: Pair<RmpPacket, Double>) {
            Files.writeString(
                path,
                CanonicalJson.dumps(
                    entries.associate { (packet, storedAt) ->
                        "${packet.origin}:${packet.packetId}" to
                            linkedMapOf<String, JsonValue>(
                                "destination" to bob.nodeId,
                                "packet" to packet.toDict(),
                                "stored_at" to storedAt,
                                "attempts" to 0L,
                            )
                    },
                ),
            )
        }
        val oldest = packet("a" + "x".repeat(2000))
        val middle = packet("b" + "x".repeat(2000))
        val newest = packet("c" + "x".repeat(2000))
        val path = dir.resolve("store.json")
        writeQueue(
            path,
            oldest to nowSeconds - 30,
            middle to nowSeconds - 20,
            newest to nowSeconds - 10,
        )
        // The two newest fit with 200 bytes to spare; the oldest
        // is a whole packet past that.
        val cap = bytes(middle) + bytes(newest) + 200
        val store = storeAt(path, maxBytes = cap)
        assertEquals(listOf(middle.packetId, newest.packetId), store.allPending().map { it.packetId })
        assertEquals(1, store.evicted)
        assertEquals((bytes(middle) + bytes(newest)).toLong(), store.storedBytes)
        assertNull(store.lastLoadError)
        assertNull(store.quarantinedPath)
        assertFalse(Files.exists(dir.resolve("store.json.corrupt")))

        // A single newest packet larger than the whole cap loads
        // alone, exactly as add keeps it: the older entry is the
        // counted eviction, the newest is never the one dropped.
        val oversized = packet("d" + "x".repeat(20_000))
        val alonePath = dir.resolve("alone.json")
        writeQueue(alonePath, oldest to nowSeconds - 20, oversized to nowSeconds - 10)
        val alone = storeAt(alonePath, maxBytes = cap)
        assertEquals(listOf(oversized.packetId), alone.allPending().map { it.packetId })
        assertEquals(1, alone.evicted)
        assertEquals(bytes(oversized).toLong(), alone.storedBytes)
        assertNull(alone.lastLoadError)
        assertNull(alone.quarantinedPath)
    }

    @Test
    fun `store save failure recorded, queue survives, next save clears`() {
        // The four-language contract: a store mutation never
        // throws for I/O. The packet was already relayed or
        // queued by the caller, so crashing the receive path over
        // a full disk protects nothing -- the failure is recorded,
        // the in-memory queue stays authoritative, and the next
        // successful save persists everything and clears it.
        val dir = Files.createTempDirectory("rmp-store-save-contract")
        val blocker = dir.resolve("blocker")
        Files.writeString(blocker, "not a directory")
        val path = blocker.resolve("store.json")
        val store = storeAt(path)
        val first = packet("first")
        val second = packet("second")
        assertTrue(store.add(first))
        assertNotNull(store.lastSaveError)
        nowMs += 1_000
        assertTrue(store.add(second)) // still no throw, disk still bad
        assertEquals(listOf(first, second), store.allPending())
        assertNotNull(store.lastSaveError)

        Files.delete(blocker)
        store.markAttempt(first.packetId, first.origin)
        assertNull(store.lastSaveError)
        assertEquals(listOf(first, second), storeAt(path).allPending())

        // The foreign-PEM refusal is the same contract, not an
        // exception: recorded, the identity file untouched, the
        // queue alive in memory.
        val pemPath = dir.resolve("identity.pem")
        val pem = "-----BEGIN PRIVATE KEY-----\nnot a queue\n-----END PRIVATE KEY-----\n"
        Files.writeString(pemPath, pem)
        val foreign = storeAt(pemPath)
        assertTrue(foreign.add(packet("queued anyway")))
        assertEquals(1, foreign.size())
        assertNotNull(foreign.lastSaveError)
        assertEquals(pem, Files.readString(pemPath))
    }

    @Test
    fun `full disk does not crash receive`() {
        // Node level: an unreachable unicast is relayed nowhere
        // and stored, and the store's file cannot be written.
        // Receive must still report "stored" -- the packet was
        // handled -- with the failure surfaced as storeError, and
        // the next mutation after the disk recovers must persist
        // the queue and clear it.
        val dir = Files.createTempDirectory("rmp-node-full-disk")
        val blocker = dir.resolve("blocker")
        Files.writeString(blocker, "not a directory")
        val path = blocker.resolve("store.json")
        val store = PacketStore(path = path)
        val relay = MeshNode(identity = Identity.generate("relay"), store = store)
        val unicast = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf<String, JsonValue>("encrypted" to false, "text" to "for bob"),
        ).sign { alice.sign(it) }
        assertEquals("stored", relay.receive(unicast.toJsonBytes()))
        assertTrue(store.contains(unicast.packetId, unicast.origin))
        assertEquals(listOf(unicast.packetId), relay.pending.map { it.packet.packetId })
        assertNotNull(relay.storeError)

        Files.delete(blocker)
        store.markAttempt(unicast.packetId, unicast.origin)
        assertNull(relay.storeError)
        assertTrue(PacketStore(path = path).contains(unicast.packetId, unicast.origin))
        relay.stop()
    }

    @Test
    fun `pending order is by stored_at not file order`() {
        // Oldest first means by stored_at, not by however the
        // file lists entries: this store saves canonical JSON
        // with sorted keys, so a reloaded queue used to iterate
        // by random packet id (two queue tests passed or failed
        // on the coin flip of the ids they drew), and a
        // hand-edited file can be in any order. This file lists
        // the newest first and the oldest last, written by hand
        // so no encoder reorders it; a same-timestamp pair keeps
        // the order it arrived in (the tie rule eviction uses),
        // in all four implementations.
        val dir = Files.createTempDirectory("rmp-store-order")
        val nowSeconds = nowMs / 1000.0
        val oldest = packet("old")
        val tieFirst = packet("t1")
        val tieSecond = packet("t2")
        val newest = packet("new")
        fun entry(packet: RmpPacket, storedAt: Double) =
            "\"${packet.origin}:${packet.packetId}\": " +
                CanonicalJson.dumps(
                    linkedMapOf<String, JsonValue>(
                        "destination" to bob.nodeId,
                        "packet" to packet.toDict(),
                        "stored_at" to storedAt,
                        "attempts" to 0L,
                    ),
                )
        val path = dir.resolve("store.json")
        Files.writeString(
            path,
            "{" + listOf(
                entry(newest, nowSeconds - 10),
                entry(tieFirst, nowSeconds - 20),
                entry(tieSecond, nowSeconds - 20),
                entry(oldest, nowSeconds - 30),
            ).joinToString(", ") + "}",
        )
        val store = storeAt(path)
        val expected = listOf(oldest, tieFirst, tieSecond, newest)
            .map { it.packetId }
        assertEquals(expected, store.allPending().map { it.packetId })
        assertEquals(expected, store.pendingFor(bob.nodeId).map { it.packetId })
    }

    @Test
    fun `store file of exactly the load cap loads`() {
        // The four-language load cap, 4 * maxBytes + 1,000,000 +
        // 65,536: the
        // default spelled out, a negative budget coerced to the
        // effective 0 the caps enforce (so the 1,065,536 floor,
        // below it), and a budget whose quadruple overflows Int
        // still exact in Long.
        assertEquals(33_065_536L, PacketStore().loadCapBytes)
        assertEquals(1_065_536L, PacketStore(maxBytes = -5).loadCapBytes)
        assertEquals(8_591_000_124L, PacketStore(maxBytes = Int.MAX_VALUE).loadCapBytes)

        // A small budget keeps the boundary cheap to reach: an
        // honest file padded with trailing whitespace (which the
        // parser accepts) to exactly the cap still loads whole,
        // no error, no quarantine -- the cap refuses past itself,
        // not at itself.
        val dir = Files.createTempDirectory("rmp-store-load-cap-exact")
        val path = dir.resolve("store.json")
        val queued = packet("at the cap")
        assertTrue(storeAt(path, maxBytes = 1_000).add(queued))
        val cap = 1_069_536L // 4 * 1,000 + 1,000,000 + 65,536
        val honest = Files.readAllBytes(path)
        assertTrue(honest.size < cap)
        Files.write(path, honest + " ".repeat((cap - honest.size).toInt()).toByteArray())
        assertEquals(cap, Files.size(path))

        val store = storeAt(path, maxBytes = 1_000)
        assertEquals(cap, store.loadCapBytes)
        assertEquals(listOf(queued.packetId), store.allPending().map { it.packetId })
        assertNull(store.lastLoadError)
        assertNull(store.quarantinedPath)
    }

    @Test
    fun `store file one byte past the load cap is refused untouched`() {
        // One byte past the cap the file is not read at all, even
        // though this one would parse: the bound is on the length
        // measured before reading, or a hand-grown file is an
        // unbounded startup parse again. Never examined means
        // never quarantined, renamed or overwritten either -- it
        // may be a queue written under a far larger budget -- so
        // the store starts empty, names the size and the cap, and
        // every later save refuses with that reason of its own
        // while the in-memory queue stays alive.
        val dir = Files.createTempDirectory("rmp-store-load-cap-past")
        val path = dir.resolve("store.json")
        assertTrue(storeAt(path, maxBytes = 1_000).add(packet("never read back")))
        val cap = 1_069_536L // 4 * 1,000 + 1,000,000 + 65,536
        val honest = Files.readAllBytes(path)
        Files.write(path, honest + " ".repeat((cap + 1 - honest.size).toInt()).toByteArray())
        val before = Files.readAllBytes(path)
        assertEquals(cap + 1, Files.size(path))

        val store = storeAt(path, maxBytes = 1_000)
        assertEquals(0, store.size())
        assertNotNull(store.lastLoadError)
        assertTrue(store.lastLoadError!!.contains((cap + 1).toString()))
        assertTrue(store.lastLoadError!!.contains(cap.toString()))
        assertNull(store.quarantinedPath)
        assertTrue(before.contentEquals(Files.readAllBytes(path)))

        // A later mutation queues in memory and its save refuses:
        // recorded, naming the load cap rather than the PEM
        // refusal, the file byte-for-byte what it was, and no
        // quarantine or temp file left beside it.
        val queued = packet("queued anyway")
        assertTrue(store.add(queued))
        assertEquals(listOf(queued.packetId), store.allPending().map { it.packetId })
        assertNotNull(store.lastSaveError)
        assertTrue(store.lastSaveError!!.contains((cap + 1).toString()))
        assertTrue(store.lastSaveError!!.contains(cap.toString()))
        assertFalse(store.lastSaveError!!.contains("PEM"))
        assertTrue(before.contentEquals(Files.readAllBytes(path)))
        Files.list(dir).use { listing ->
            assertEquals(
                listOf("store.json"),
                listing.map { it.fileName.toString() }.toList(),
            )
        }
    }

    @Test
    fun `honest queue at the byte budget reloads well under the load cap`() {
        // Why the cap never refuses an honest file, measured: a
        // queue charged exactly its whole byte budget -- the most
        // a store under that budget writes, bookkeeping included
        // on disk -- lands far under the load cap and
        // reloads entire, no eviction, no error.
        val dir = Files.createTempDirectory("rmp-store-load-cap-honest")
        val path = dir.resolve("store.json")
        val packets = (0..3).map { packet("$it" + "x".repeat(20_000)) }
        val budget = packets.sumOf { it.toJsonBytes().size }
        val store = storeAt(path, maxBytes = budget)
        for (queued in packets) {
            assertTrue(store.add(queued))
            nowMs += 1_000
        }
        assertEquals(0, store.evicted)
        assertEquals(budget.toLong(), store.storedBytes)
        assertTrue(Files.size(path) < store.loadCapBytes)

        val reloaded = storeAt(path, maxBytes = budget)
        assertEquals(
            packets.map { it.packetId },
            reloaded.allPending().map { it.packetId },
        )
        assertEquals(budget.toLong(), reloaded.storedBytes)
        assertEquals(0, reloaded.evicted)
        assertNull(reloaded.lastLoadError)
        assertNull(reloaded.quarantinedPath)
    }

    @Test
    fun `tiny budget store reloads its own lone large packet`() {
        // The 1,000,000 term: one newest packet over the whole
        // budget is kept alone, so a tiny budget writes a file far
        // past 4 * maxBytes + 65,536 (here 69,536); one maximum
        // wire packet plus slack must always fit.
        val dir = Files.createTempDirectory("rmp-store-load-cap-lone")
        val path = dir.resolve("store.json")
        val queued = packet("x".repeat(300_000))
        assertTrue(storeAt(path, maxBytes = 1_000).add(queued))
        assertTrue(Files.size(path) > 69_536L)
        val reloaded = storeAt(path, maxBytes = 1_000)
        assertNull(reloaded.lastLoadError)
        assertEquals(
            listOf(queued.packetId),
            reloaded.allPending().map { it.packetId },
        )
    }
}
