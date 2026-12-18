package br.dev.scorpioncode.rmp

import java.io.ByteArrayOutputStream
import java.nio.file.Files
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Response speed is quality (Dec/2026): Kotlin's load-time cap
// eviction kept the one-at-a-time quadratic shape the Rust store
// had just lost (refilter and rescan the whole queue per victim,
// against a file cap that admits tens of thousands of minimal
// packets), its canonical-CBOR comparator re-encoded both keys on
// every comparison, and its code-point comparator materialized
// both strings' code-point arrays on every comparison. All three
// now do the work once or in place. Speed was not bought with a
// different answer: each test below holds the new code against the
// old algorithm, transcribed plainly as the oracle. Timings are
// recorded in the code comments, not asserted here -- a shared
// machine's clock is not a test oracle. Simulation only.
// ---------------------------------------------------------------------------

class StoreLoadSpeedEquivalenceTest {

    /** The original eviction loop, transcribed: refilter, rescan
     * for the oldest unprotected entry, drop it, repeat. Returns
     * the victims in drop order. */
    private fun naiveVictims(
        rows: List<StoreCapRow>,
        countCap: Int,
        byteCap: Long,
        protected: Pair<String, String>?,
    ): List<Pair<String, String>> {
        val entries = LinkedHashMap<Pair<String, String>, StoreCapRow>()
        for (row in rows) entries[row.key] = row
        var totalBytes = rows.sumOf { it.bytes.toLong() }
        val victims = mutableListOf<Pair<String, String>>()
        while (entries.size > 1 &&
            (entries.size > countCap || totalBytes > byteCap)
        ) {
            val oldest = entries.entries
                .filter { it.key != protected }
                .minByOrNull { it.value.storedAtMs }
                ?.key ?: break
            totalBytes -= entries.remove(oldest)!!.bytes
            victims.add(oldest)
        }
        return victims
    }

    @Test
    fun `cap eviction matches the naive one-at-a-time loop`() {
        // Deterministic rounds across ties (repeated stamps, the
        // Long extremes a saturated stored_at can carry), a
        // protected oldest, an absent protected key, zero caps,
        // byte caps one packet alone exceeds and queues already
        // within both caps. Victims in order, survivors in order
        // and the eviction count must all be the loop's.
        var state = 0x2545F4914F6CDD1DL
        fun next(): Int {
            state = state * 6364136223846793005L + 1442695040888963407L
            return ((state ushr 33) and 0x7FFFFFFFL).toInt()
        }
        val stamps = longArrayOf(
            Long.MIN_VALUE, -5, 0, 0, 1, 1, 2, 3, 3, 10, 99, Long.MAX_VALUE,
        )
        repeat(600) { round ->
            val n = next() % 41
            val rows = (0 until n).map { i ->
                StoreCapRow(
                    "origin-${i % 3}" to "k$i",
                    stamps[next() % stamps.size],
                    1 + next() % 900,
                )
            }
            val countCap = next() % 13
            val byteCap = (next() % 6001).toLong()
            val protected = when (next() % 4) {
                0 -> null
                1 -> "absent" to "absent"
                else -> if (n > 0) rows[next() % n].key else null
            }
            val expected = naiveVictims(rows, countCap, byteCap, protected)
            val victims = storeCapVictims(
                rows, countCap, byteCap,
                rows.sumOf { it.bytes.toLong() }, protected,
            )
            val where = "round $round n=$n caps=$countCap/$byteCap protected=$protected"
            assertEquals(expected, victims, where)
            assertEquals(
                rows.map { it.key } - expected.toSet(),
                rows.map { it.key } - victims.toSet(),
                where,
            )
        }
    }

    @Test
    fun `cap eviction keeps a protected packet alone past the byte cap`() {
        // Named corners, readable without the rounds above: the
        // protected entry is the oldest and alone exceeds the
        // byte cap, so everything else goes and it stays; one
        // entry past both caps is never dropped; an absent
        // protected key protects nothing; ties drop the earliest
        // inserted first.
        val rows = listOf(
            StoreCapRow("a" to "old-big", 1, 10_000),
            StoreCapRow("a" to "mid", 2, 10),
            StoreCapRow("a" to "new", 3, 10),
        )
        assertEquals(
            listOf("a" to "mid", "a" to "new"),
            storeCapVictims(rows, 500, 100, 10_020, "a" to "old-big"),
        )
        assertEquals(
            emptyList<Pair<String, String>>(),
            storeCapVictims(rows.take(1), 0, 0, 10_000, null),
        )
        assertEquals(
            listOf("a" to "old-big"),
            storeCapVictims(rows, 500, 100, 10_020, "absent" to "absent"),
        )
        val tied = (0 until 5).map { StoreCapRow("a" to "k$it", 7, 10) }
        assertEquals(
            listOf("a" to "k0", "a" to "k1", "a" to "k3"),
            storeCapVictims(tied, 2, 1_000, 50, "a" to "k2"),
        )
    }

    private val nowMs = 1_760_000_000_000L

    private fun packet(i: Int, text: String = "x"): RmpPacket {
        val seed = ByteArray(16)
        for (b in 0 until 4) seed[b] = (i ushr (8 * b)).toByte()
        seed[15] = 7
        return RmpPacket(
            PacketType.TEXT, "origin-a", ByteArray(32) { 3 }, "dest-b",
            linkedMapOf<String, JsonValue>("text" to text),
            ttl = 5, timestamp = "2026-12-18T00:00:00.000000+00:00",
            ttlProof = seed,
        )
    }

    private fun storeFile(entries: List<Pair<RmpPacket, Double>>): java.nio.file.Path {
        val dir = Files.createTempDirectory("rmp-store-speed")
        val path = dir.resolve("store.json")
        val text = entries.mapIndexed { i, (packet, storedAt) ->
            "\"k$i\":" + CanonicalJson.dumps(
                linkedMapOf<String, JsonValue>(
                    "attempts" to 0,
                    "packet" to packet.toDict(),
                    "stored_at" to storedAt,
                ),
            )
        }.joinToString(",", "{", "}")
        Files.writeString(path, text)
        return path
    }

    @Test
    fun `a queue far past the count cap loads trimmed to the newest`() {
        // The shape whose quadratic load the sorted eviction
        // replaced, at the largest size that still trims: the
        // entry caps (StoreEntryCapsTest) admit 4 * 500 + 512 =
        // 2,512 top-level entries against the 500-packet queue,
        // where this test once loaded 3,000. Correctness here;
        // the timing is recorded in storeCapVictims.
        val packets = (0 until 2_513).map { packet(it) }
        fun fileOf(n: Int) = storeFile(
            packets.take(n).mapIndexed { i, p ->
                p to (nowMs / 1000.0 - 80_000.0 + i * 20.0)
            },
        )
        val store = PacketStore(clockMs = { nowMs }, path = fileOf(2_512))
        assertEquals(DEFAULT_MAX_PACKETS, store.size())
        assertEquals(2_512 - DEFAULT_MAX_PACKETS, store.evicted)
        assertEquals(
            packets.take(2_512).takeLast(DEFAULT_MAX_PACKETS).map { it.packetId },
            store.allPending().map { it.packetId },
        )
        // One valid packet more is the caps' declared break, on a
        // real queue and not only on junk: refused intact, never
        // trimmed to the cap, recoverable by raising the packet cap.
        val pastPath = fileOf(2_513)
        val before = Files.readAllBytes(pastPath)
        val refused = PacketStore(clockMs = { nowMs }, path = pastPath)
        assertEquals(0, refused.size())
        assertTrue(refused.lastLoadError!!.contains("2512"), refused.lastLoadError)
        assertEquals(null, refused.quarantinedPath)
        assertTrue(before.contentEquals(Files.readAllBytes(pastPath)))
    }

    @Test
    fun `a newest packet larger than the whole byte cap loads alone`() {
        val small = packet(1)
        val big = packet(2, "y".repeat(5_000))
        val path = storeFile(
            listOf(
                small to (nowMs / 1000.0 - 100.0),
                big to (nowMs / 1000.0 - 50.0),
            ),
        )
        val store = PacketStore(clockMs = { nowMs }, path = path, maxBytes = 100)
        assertEquals(listOf(big.packetId), store.allPending().map { it.packetId })
        assertEquals(1, store.evicted)
        assertTrue(store.storedBytes > 100)
    }

    /** Canonical CBOR of a map the old way: sort with a comparator
     * that re-encodes both keys per comparison, then write each
     * key and value through the encoder. Values in the corpus are
     * scalars and arrays, so the oracle never leans on the map
     * sort it is checking. */
    private fun naiveCanonicalMap(entries: List<Pair<CborValue, CborValue>>): ByteArray {
        val sorted = entries.sortedWith(Comparator { a, b ->
            val ka = Cbor.encode(a.first, canonical = true)
            val kb = Cbor.encode(b.first, canonical = true)
            val byLength = ka.size - kb.size
            if (byLength != 0) byLength else compareBytesUnsigned(ka, kb)
        })
        val out = ByteArrayOutputStream()
        // Map head, spelled here for the sizes the corpus uses.
        when {
            sorted.size < 24 -> out.write(0xA0 or sorted.size)
            sorted.size <= 0xFF -> {
                out.write(0xB8)
                out.write(sorted.size)
            }
            else -> {
                out.write(0xB9)
                out.write(sorted.size ushr 8)
                out.write(sorted.size)
            }
        }
        for ((k, v) in sorted) {
            out.write(Cbor.encode(k, canonical = true))
            out.write(Cbor.encode(v, canonical = true))
        }
        return out.toByteArray()
    }

    @Test
    fun `canonical cbor bytes match the re-encoding comparator`() {
        val keys = mutableListOf<CborValue>(
            CborValue.Null, CborValue.Bool(false), CborValue.Bool(true),
            CborValue.IntVal(0), CborValue.IntVal(23), CborValue.IntVal(24),
            CborValue.IntVal(255), CborValue.IntVal(256),
            CborValue.IntVal(65_535), CborValue.IntVal(65_536),
            CborValue.IntVal(-1), CborValue.IntVal(-24), CborValue.IntVal(-25),
            CborValue.IntVal(Long.MAX_VALUE), CborValue.IntVal(Long.MIN_VALUE),
            CborValue.FloatVal(1.5), CborValue.FloatVal(0.1),
            CborValue.FloatVal(-0.0), CborValue.FloatVal(0.0),
            CborValue.Bytes(byteArrayOf()), CborValue.Bytes(byteArrayOf(0)),
            CborValue.Bytes(byteArrayOf(-1, 0, 1)),
            CborValue.Text(""), CborValue.Text("a"), CborValue.Text("z"),
            CborValue.Text("é"), CborValue.Text("🎉"),
            CborValue.Text("a".repeat(23)), CborValue.Text("a".repeat(24)),
            CborValue.Text("b".repeat(255)), CborValue.Text("b".repeat(256)),
            CborValue.Array(emptyList()),
            CborValue.Array(listOf(CborValue.IntVal(1), CborValue.Text("x"))),
            // A duplicate key with a different value below: the
            // stable sort keeps the given order of equal keys.
            CborValue.Text("dup"), CborValue.Text("dup"),
        )
        for (i in 0 until 200) keys.add(CborValue.Text("field-%03d".format(i)))
        for (i in 0 until 200) keys.add(CborValue.IntVal((i * 37L) - 3_000))
        val entries = keys.mapIndexed { i, k ->
            k to if (i % 5 == 0) {
                CborValue.Array(listOf(CborValue.IntVal(i.toLong()), CborValue.Text("v$i")))
            } else {
                CborValue.IntVal(i.toLong())
            }
        }
        // The corpus as given, reversed, and rotated -- the sort
        // must land on the oracle's bytes from any starting order
        // (the duplicate pair's relative order flips with the
        // reversal, and both sides must flip together).
        for (candidate in listOf(
            entries, entries.reversed(),
            entries.drop(137) + entries.take(137),
            emptyList(), entries.take(1),
        )) {
            assertArrayEquals(
                naiveCanonicalMap(candidate),
                Cbor.encode(CborValue.Map(candidate), canonical = true),
            )
        }
        // Nested maps canonicalize at every level, pinned by exact
        // bytes rather than by the oracle above: {2: {10: 1, 2: 2},
        // 10: 3} sorts 2 before 10 outside and inside.
        val nested = cborMapOf(
            CborValue.IntVal(10) to CborValue.IntVal(3),
            CborValue.IntVal(2) to cborMapOf(
                CborValue.IntVal(10) to CborValue.IntVal(1),
                CborValue.IntVal(2) to CborValue.IntVal(2),
            ),
        )
        assertEquals("a202a202020a010a03", Cbor.encode(nested, canonical = true).toHex())
    }

    @Test
    fun `code point order matches the materialized arrays`() {
        fun naive(a: String, b: String): Int {
            val ac = a.codePoints().toArray()
            val bc = b.codePoints().toArray()
            val n = minOf(ac.size, bc.size)
            for (i in 0 until n) {
                val d = ac[i] - bc[i]
                if (d != 0) return d
            }
            return ac.size - bc.size
        }
        val corpus = listOf(
            "", "a", "aa", "ab", "b", "Z", "origin-a:00ff", "origin-a:00fg",
            "é", "é", "🎉", "🎉🎉", "\uFFFF", "\uFFFE",
            "\uD83C", "\uDF89", "\uD83Cx", "x\uD83C", "\uD83C\uD83C",
            "a".repeat(300), "a".repeat(300) + "b", "a".repeat(299) + "b",
            "👩‍💻", "👩", "\u0000", "\u0000a", "~", "\u007F",
        )
        for (a in corpus) {
            for (b in corpus) {
                // Exact value, not only sign: magnitude included.
                assertEquals(naive(a, b), compareCodePoints(a, b), "[$a] vs [$b]")
            }
        }
        assertEquals(
            corpus.sortedWith { a, b -> naive(a, b) },
            corpus.sortedWith(::compareCodePoints),
        )
        // And where it is used: a canonical-JSON map whose keys
        // order differently by code point than by UTF-16 unit
        // (U+FFFF before U+1F389), spelled exactly.
        val map = linkedMapOf<String, JsonValue>(
            "🎉" to 1L, "\uFFFF" to 2L, "a" to 3L,
        )
        assertEquals(
            "{\"a\":3,\"\\uffff\":2,\"\\ud83c\\udf89\":1}",
            CanonicalJson.dumps(map),
        )
    }
}
