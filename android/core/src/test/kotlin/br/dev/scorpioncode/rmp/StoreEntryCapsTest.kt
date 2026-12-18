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
// Store-file entry caps (Dec/2026): the byte cap alone still admitted
// a cap-sized file of tiny tokens -- seconds of CPU and hundreds of
// megabytes of heap at startup, parsed whole before any cap could
// trim it. Two caps, the same in all four implementations, enforced
// inside the hand parser: top-level members at 4 * maxPackets + 512
// and container entries in total at 1,040 * maxPackets + 65,536.
// Exactly either cap loads; one entry more is refused intact, never
// trimmed to the cap and never quarantined. The constructed cases
// in the first test are the shared ones every implementation runs.
// Simulation only; timings live in the code comments, not asserted
// here -- a shared machine's clock is not a test oracle.
// ---------------------------------------------------------------------------

class StoreEntryCapsTest {

    private val alice = Identity.generate("alice")
    private val bob = Identity.generate("bob")

    // Fixed wall clock (epoch milliseconds) the tests advance by hand.
    private var nowMs = 1_760_000_000_123L

    private fun packet(text: String = "hello"): RmpPacket = RmpPacket(
        PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
        linkedMapOf("text" to text),
    ).sign { alice.sign(it) }

    private fun storeAt(
        path: Path,
        maxPackets: Int = DEFAULT_MAX_PACKETS,
        maxBytes: Int = DEFAULT_MAX_STORE_BYTES,
    ) = PacketStore(
        maxPackets = maxPackets,
        clockMs = { nowMs },
        path = path,
        maxBytes = maxBytes,
    )

    /** A top-level object of [n] tiny members, none a stored packet. */
    private fun invalidMembers(n: Int): String =
        "{" + (0 until n).joinToString(",") { "\"k$it\":0" } + "}"

    /** `{"a":{"x":[0, ...]}}` with [n] zeros: n + 2 container
     * entries in total, one top-level member. */
    private fun nestedZeros(n: Int): String =
        "{\"a\":{\"x\":[" + List(n) { "0" }.joinToString(",") + "]}}"

    /** The refusal contract, whole: empty start, the cap named, no
     * quarantine, the file byte-for-byte what it was after the load
     * and after a later mutation whose save refuses naming the same
     * cap -- while the in-memory queue stays alive. */
    private fun assertRefusedIntact(
        path: Path,
        before: ByteArray,
        cap: Long,
        which: String,
    ) {
        val store = storeAt(path, maxPackets = 1)
        assertEquals(0, store.size())
        assertNotNull(store.lastLoadError)
        assertTrue(store.lastLoadError!!.contains(cap.toString()), store.lastLoadError)
        assertTrue(store.lastLoadError!!.contains(which), store.lastLoadError)
        assertNull(store.quarantinedPath)
        assertTrue(before.contentEquals(Files.readAllBytes(path)))

        val queued = packet("queued anyway")
        assertTrue(store.add(queued))
        assertEquals(listOf(queued.packetId), store.allPending().map { it.packetId })
        assertNotNull(store.lastSaveError)
        assertTrue(store.lastSaveError!!.contains(cap.toString()), store.lastSaveError)
        assertTrue(store.lastSaveError!!.contains(which), store.lastSaveError)
        assertFalse(store.lastSaveError!!.contains("PEM"))
        assertTrue(before.contentEquals(Files.readAllBytes(path)))
        Files.list(path.parent).use { listing ->
            assertEquals(
                listOf(path.fileName.toString()),
                listing.map { it.fileName.toString() }.toList(),
            )
        }
    }

    @Test
    fun `store entry caps refused intact, exact caps load`() {
        // The shared cases, at maxPackets = 1, spelled out so the
        // test is the oracle: top-level 4 * 1 + 512 = 516, total
        // 1,040 * 1 + 65,536 = 66,576.
        assertEquals(516L, PacketStore(maxPackets = 1).loadCapTopLevelEntries)
        assertEquals(66_576L, PacketStore(maxPackets = 1).loadCapTotalEntries)
        val dir = Files.createTempDirectory("rmp-store-entry-caps")

        // Exactly the top-level cap loads: 516 members, none of them
        // a stored packet, so an empty queue with no error and no
        // quarantine -- the cap refuses past itself, not at itself.
        val exactTop = dir.resolve("exact-top/store.json")
        Files.createDirectories(exactTop.parent)
        Files.writeString(exactTop, invalidMembers(516))
        val loadedTop = storeAt(exactTop, maxPackets = 1)
        assertEquals(0, loadedTop.size())
        assertNull(loadedTop.lastLoadError)
        assertNull(loadedTop.quarantinedPath)

        // One member more: refused intact, bytes identical after the
        // load and after a save attempt.
        val pastTop = dir.resolve("past-top/store.json")
        Files.createDirectories(pastTop.parent)
        Files.writeString(pastTop, invalidMembers(517))
        assertRefusedIntact(pastTop, Files.readAllBytes(pastTop), 516L, "top-level")

        // Exactly the total cap loads: one top-level member, one
        // nested member and 66,574 zeros are 66,576 container
        // entries, none of it a stored packet.
        val exactTotal = dir.resolve("exact-total/store.json")
        Files.createDirectories(exactTotal.parent)
        Files.writeString(exactTotal, nestedZeros(66_574))
        val loadedTotal = storeAt(exactTotal, maxPackets = 1)
        assertEquals(0, loadedTotal.size())
        assertNull(loadedTotal.lastLoadError)
        assertNull(loadedTotal.quarantinedPath)

        // One zero more, 66,577 in total: refused intact the same
        // way, naming the total cap.
        val pastTotal = dir.resolve("past-total/store.json")
        Files.createDirectories(pastTotal.parent)
        Files.writeString(pastTotal, nestedZeros(66_575))
        assertRefusedIntact(pastTotal, Files.readAllBytes(pastTotal), 66_576L, "total")

        // Equivalence within the caps: five valid entries against a
        // two-packet queue trim exactly as they did before the caps
        // existed. Expected by hand, not from the code: the two
        // newest by stored_at survive, oldest first, three counted
        // evicted, no error.
        val trimPath = dir.resolve("trim/store.json")
        Files.createDirectories(trimPath.parent)
        val packets = (0 until 5).map { packet("packet $it") }
        val nowSeconds = nowMs / 1000.0
        Files.writeString(
            trimPath,
            CanonicalJson.dumps(
                packets.withIndex().associate { (i, queued) ->
                    "${queued.origin}:${queued.packetId}" to
                        linkedMapOf<String, JsonValue>(
                            "destination" to bob.nodeId,
                            "packet" to queued.toDict(),
                            "stored_at" to nowSeconds - 50 + 10 * i,
                            "attempts" to 0L,
                        )
                },
            ),
        )
        val trimmed = storeAt(trimPath, maxPackets = 2)
        assertEquals(
            listOf(packets[3].packetId, packets[4].packetId),
            trimmed.allPending().map { it.packetId },
        )
        assertEquals(3, trimmed.evicted)
        assertNull(trimmed.lastLoadError)
        assertNull(trimmed.quarantinedPath)

        // And an ordinary round trip is untouched: what one store
        // writes, the next reads back whole, same order, same bytes
        // charged.
        val roundTripPath = dir.resolve("round-trip/store.json")
        val store = storeAt(roundTripPath, maxPackets = 5)
        val queued = (0 until 3).map { i ->
            packet("round trip $i").also {
                assertTrue(store.add(it))
                nowMs += 1_000
            }
        }
        val reloaded = storeAt(roundTripPath, maxPackets = 5)
        assertEquals(queued.map { it.packetId }, reloaded.allPending().map { it.packetId })
        assertEquals(store.storedBytes, reloaded.storedBytes)
        assertEquals(0, reloaded.evicted)
        assertNull(reloaded.lastLoadError)
        assertNull(reloaded.quarantinedPath)
    }

    @Test
    fun `entry cap formulas hold at the defaults and the extremes`() {
        // The defaults spelled out, a negative packet cap coerced to
        // the effective 0 the queue caps enforce (so the 512 and
        // 65,536 floors, never below them), and a cap whose 1,040
        // multiple overflows Int still exact in Long.
        assertEquals(2_512L, PacketStore().loadCapTopLevelEntries)
        assertEquals(585_536L, PacketStore().loadCapTotalEntries)
        assertEquals(512L, PacketStore(maxPackets = -5).loadCapTopLevelEntries)
        assertEquals(65_536L, PacketStore(maxPackets = -5).loadCapTotalEntries)
        assertEquals(
            8_589_935_100L,
            PacketStore(maxPackets = Int.MAX_VALUE).loadCapTopLevelEntries,
        )
        assertEquals(
            2_233_383_058_416L,
            PacketStore(maxPackets = Int.MAX_VALUE).loadCapTotalEntries,
        )
    }

    @Test
    fun `byte cap first, duplicates count, malformed still quarantines`() {
        val dir = Files.createTempDirectory("rmp-store-entry-caps-edges")

        // Past both caps, the byte cap speaks: it is judged on the
        // length before a byte is read, so the entry caps never see
        // this file and the refusal names bytes, not entries.
        val bothPath = dir.resolve("both/store.json")
        Files.createDirectories(bothPath.parent)
        val byteCap = 1_069_536L // 4 * 1,000 + 1,000,000 + 65,536
        val past = invalidMembers(517)
        Files.writeString(bothPath, past + " ".repeat((byteCap + 1 - past.length).toInt()))
        assertEquals(byteCap + 1, Files.size(bothPath))
        val both = storeAt(bothPath, maxPackets = 1, maxBytes = 1_000)
        assertEquals(0, both.size())
        assertTrue(both.lastLoadError!!.contains("$byteCap-byte load cap"), both.lastLoadError)
        assertFalse(both.lastLoadError!!.contains("top-level"), both.lastLoadError)
        assertNull(both.quarantinedPath)

        // Entries count as encountered: the 517th member repeats the
        // first key, and the cap still trips on it -- refused intact
        // naming the cap, where a duplicate judged first would have
        // quarantined the file as malformed.
        val duplicatePath = dir.resolve("duplicate/store.json")
        Files.createDirectories(duplicatePath.parent)
        Files.writeString(
            duplicatePath,
            invalidMembers(516).dropLast(1) + ",\"k0\":0}",
        )
        assertRefusedIntact(
            duplicatePath, Files.readAllBytes(duplicatePath), 516L, "top-level",
        )

        // Within the caps nothing changed: a duplicate key and plain
        // malformed JSON are corrupt exactly as before, quarantined
        // with the evidence moved aside.
        for ((name, text) in listOf("dup-within" to "{\"a\":0,\"a\":0}", "broken" to "{")) {
            val path = dir.resolve("$name/store.json")
            Files.createDirectories(path.parent)
            Files.writeString(path, text)
            val store = storeAt(path, maxPackets = 1)
            assertEquals(0, store.size(), name)
            assertNotNull(store.lastLoadError, name)
            assertNotNull(store.quarantinedPath, name)
            assertEquals(text, Files.readString(Path.of(store.quarantinedPath!!)))
        }

        // The top-level cap is an object's: a top-level array charges
        // only the total, so one past the total cap is refused
        // intact naming the total -- not quarantined as "not a JSON
        // object", which a small array within the caps still is.
        val arrayPath = dir.resolve("array/store.json")
        Files.createDirectories(arrayPath.parent)
        Files.writeString(
            arrayPath,
            "[" + List(66_577) { "0" }.joinToString(",") + "]",
        )
        assertRefusedIntact(arrayPath, Files.readAllBytes(arrayPath), 66_576L, "total")

        val smallArrayPath = dir.resolve("small-array/store.json")
        Files.createDirectories(smallArrayPath.parent)
        Files.writeString(smallArrayPath, "[0,0]")
        val smallArray = storeAt(smallArrayPath, maxPackets = 1)
        assertEquals(0, smallArray.size())
        assertNotNull(smallArray.quarantinedPath)
    }
}
