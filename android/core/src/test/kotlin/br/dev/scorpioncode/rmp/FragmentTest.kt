package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class FragmentTest {

    private val packetId = "aa".repeat(16)
    private val destination = "bb".repeat(32)

    private fun longCbor(): ByteArray {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "abcdefghij".repeat(50)),
            ttlProof = ByteArray(TTL_PROOF_BYTES) { 0xAA.toByte() },
        ).sign { alice.sign(it) }
        return packet.toCbor()
    }

    @Test
    fun `a 500-char text splits into 6 fragments`() {
        val data = longCbor()
        assertEquals(694, data.size)
        assertTrue(needsFragmentation(data))
        val fragments = fragmentBytes(data, packetId, destination = destination)
        assertEquals(6, fragments.size)
        assertTrue(fragments.all { it.size <= MAX_FRAGMENT_BYTES })
    }

    @Test
    fun `short data does not need fragmentation`() {
        val alice = Identity.generate("Alice")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, "bb".repeat(32),
            linkedMapOf("encrypted" to false, "text" to "Hi"),
        ).sign { alice.sign(it) }
        assertFalse(needsFragmentation(packet.toCbor()))
    }

    @Test
    fun `fragment encode decode round trip`() {
        val fragment = Fragment(packetId, 2, 6, "chunk-data".toByteArray(Charsets.UTF_8), destination)
        val raw = encodeFragment(fragment)
        assertTrue(isFragment(raw))
        assertTrue(raw.size <= MAX_FRAGMENT_BYTES)
        assertEquals(fragment, decodeFragment(raw))
    }

    @Test
    fun `broadcast fragment omits the destination`() {
        val fragment = Fragment(packetId, 0, 1, "x".toByteArray(Charsets.UTF_8), null)
        assertNull(decodeFragment(encodeFragment(fragment)).destination)
        // A "*" destination is also omitted on the wire.
        val broadcast = Fragment(packetId, 0, 1, "x".toByteArray(Charsets.UTF_8), BROADCAST_DESTINATION)
        assertNull(decodeFragment(encodeFragment(broadcast)).destination)
    }

    @Test
    fun `out-of-order fragments reassemble`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, destination = destination)
        val reassembler = FragmentReassembler()
        // Reverse order, plus a duplicate of fragment 0.
        val shuffled = fragments.reversed() + fragments[0]
        var completed: ByteArray? = null
        for (raw in shuffled) {
            val result = reassembler.add(raw)
            if (result != null) completed = result
        }
        assertNotNull(completed)
        assertArrayEquals(data, completed!!)
    }

    @Test
    fun `duplicate fragment does not break reassembly`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, destination = destination)
        val reassembler = FragmentReassembler()
        // A duplicate mid-reassembly is ignored: the reassembly still
        // completes exactly once from the first set.
        assertNull(reassembler.add(fragments[0]))
        assertNull(reassembler.add(fragments[1]))
        assertNull(reassembler.add(fragments[0])) // duplicate: ignored
        assertEquals(1, reassembler.pendingCount())
        var completed: ByteArray? = null
        for (raw in fragments.drop(2)) completed = reassembler.add(raw) ?: completed
        assertNotNull(completed)
        assertArrayEquals(data, completed!!)
        assertEquals(0, reassembler.pendingCount())
        // Like the Python reassembler, a full second set starts a fresh
        // reassembly and completes again (remembering completions is
        // the node's job, see MeshNode._completed_fragments).
        var second: ByteArray? = null
        for (raw in fragments) second = reassembler.add(raw) ?: second
        assertNotNull(second)
        assertArrayEquals(data, second!!)
    }

    @Test
    fun `corrupt fragment is discarded`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, destination = destination)
        val reassembler = FragmentReassembler()
        // Flip a byte in the middle of the frame: it lands inside the
        // 118-byte chunk, so the CRC no longer matches. (isFragment
        // only checks the marker, not the CRC — a corrupt fragment
        // still "looks like" a fragment, it just fails validation.)
        val corrupt = fragments[0].copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0xFF).toByte() }
        assertThrows(IllegalArgumentException::class.java) { decodeFragment(corrupt) }
        assertNull(reassembler.add(corrupt))
        assertEquals(0, reassembler.pendingCount())
        // The good fragments still reassemble afterwards.
        var completed: ByteArray? = null
        for (raw in fragments) completed = reassembler.add(raw) ?: completed
        assertNotNull(completed)
        assertArrayEquals(data, completed!!)
    }

    @Test
    fun `fragment with a bad index or total is rejected`() {
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 5, 3, "x".toByteArray(Charsets.UTF_8))))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 0, 0, "x".toByteArray(Charsets.UTF_8))))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 0, 129, "x".toByteArray(Charsets.UTF_8))))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(encodeFragment(Fragment(packetId, 0, 1, ByteArray(119) { 1 })))
        }
    }

    @Test
    fun `fragment fields past 2^32 do not alias small valid values`() {
        // Wire integers are Longs; truncating them through toInt()
        // before the range checks let 2^32 + 1 pass as total 1 (and
        // 2^32 + 5 as TTL 5), which the Python reference rejects:
        // it range-checks the unbounded integer. Every integer field
        // of every frame decoder must reject, never alias.
        val chunk = "x".toByteArray(Charsets.UTF_8)
        fun frame(index: Long, total: Long, ttl: Long) = Cbor.encode(
            cborMapOf(
                CborValue.IntVal(1) to CborValue.Text(FRAGMENT_MARKER),
                CborValue.IntVal(2) to CborValue.Bytes(packetId.hexToBytes()),
                CborValue.IntVal(3) to CborValue.IntVal(index),
                CborValue.IntVal(4) to CborValue.IntVal(total),
                CborValue.IntVal(5) to CborValue.Bytes(chunk),
                CborValue.IntVal(6) to CborValue.IntVal(crc32(chunk)),
                CborValue.IntVal(8) to CborValue.IntVal(ttl),
            ),
        )
        val two32 = 1L shl 32
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(0, two32 + 1, 5))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(two32, two32 + 1, 5))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(0, 1, two32 + 5))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(0, 1, -two32 + 5))
        }
    }

    @Test
    fun `isFragment distinguishes frames`() {
        val data = longCbor()
        val frag = fragmentBytes(data, packetId)[0]
        assertTrue(isFragment(frag))
        assertFalse(isFragment(data))
        assertFalse(isFragment("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)))
        assertFalse(isFragment("not cbor at all".toByteArray(Charsets.UTF_8)))
        assertFalse(isFragment(ByteArray(0)))
    }

    @Test
    fun `incomplete reassembly expires`() {
        var now = 1000L
        val reassembler = FragmentReassembler(clock = { now })
        val fragments = fragmentBytes(longCbor(), packetId, destination = destination)
        assertNull(reassembler.add(fragments[0]))
        assertEquals(1, reassembler.pendingCount())
        now += 61_000L
        assertEquals(1, reassembler.expire())
        assertEquals(0, reassembler.pendingCount())
        // After expiry, the same first fragment starts a fresh reassembly.
        assertNull(reassembler.add(fragments[0]))
        assertEquals(1, reassembler.pendingCount())
    }

    @Test
    fun `snapshot reports what has arrived`() {
        val fragments = fragmentBytes(longCbor(), packetId, destination = destination)
        val reassembler = FragmentReassembler()
        assertNull(reassembler.snapshot(packetId, destination = destination))
        reassembler.add(fragments[2])
        reassembler.add(fragments[0])
        assertEquals(
            6 to setOf(0, 2),
            reassembler.snapshot(packetId, destination = destination),
        )
    }

    @Test
    fun `concurrent reassembly cap evicts the least-progress partial`() {
        val reassembler = FragmentReassembler(maxConcurrent = 2)
        val ids = listOf("aa".repeat(16), "bb".repeat(16), "cc".repeat(16))
        for (id in ids) {
            val frag = encodeFragment(Fragment(id, 0, 2, "x".toByteArray(Charsets.UTF_8)))
            reassembler.add(frag)
        }
        // The third packet is admitted by evicting the first (all
        // hold one chunk, so the oldest / earliest inserted goes);
        // the cap itself still holds at 2.
        assertEquals(2, reassembler.pendingCount())
        assertNull(reassembler.snapshot(ids[0]))
        assertEquals(2 to setOf(0), reassembler.snapshot(ids[1]))
        assertEquals(2 to setOf(0), reassembler.snapshot(ids[2]))
    }

    @Test
    fun `reassembly slot eviction under first-fragment flood`() {
        fun frag(id: String, index: Int, total: Int, chunk: String) =
            encodeFragment(Fragment(id, index, total, chunk.toByteArray(Charsets.UTF_8)))

        // (a) A table full of 1-chunk junk partials no longer
        // blocks a legitimate packet: its first fragment evicts
        // one junk partial and the packet completes.
        run {
            val reassembler = FragmentReassembler(maxConcurrent = 3)
            val junk = listOf("11".repeat(16), "22".repeat(16), "33".repeat(16))
            for (id in junk) assertNull(reassembler.add(frag(id, 0, 4, "j")))
            assertEquals(3, reassembler.pendingCount())
            val legit = "44".repeat(16)
            assertNull(reassembler.add(frag(legit, 0, 3, "A")))
            assertEquals(3, reassembler.pendingCount())
            assertNull(reassembler.snapshot(junk[0]))
            assertEquals(3 to setOf(0), reassembler.snapshot(legit))
            assertNull(reassembler.add(frag(legit, 1, 3, "B")))
            assertArrayEquals(
                "ABC".toByteArray(Charsets.UTF_8),
                reassembler.add(frag(legit, 2, 3, "C")),
            )
            assertEquals(2, reassembler.pendingCount())
            assertEquals(4 to setOf(0), reassembler.snapshot(junk[1]))
            assertEquals(4 to setOf(0), reassembler.snapshot(junk[2]))
        }

        // (b) Least progress is evicted: a partial holding 2
        // chunks survives while a 1-chunk partial exists, and
        // later completes.
        run {
            var now = 1_000L
            val reassembler = FragmentReassembler(maxConcurrent = 2, clock = { now })
            val advanced = "55".repeat(16)
            val junk = "66".repeat(16)
            val newcomer = "77".repeat(16)
            assertNull(reassembler.add(frag(advanced, 0, 3, "A")))
            now = 1_010L
            assertNull(reassembler.add(frag(advanced, 1, 3, "B")))
            now = 1_020L
            assertNull(reassembler.add(frag(junk, 0, 4, "j")))
            assertEquals(2, reassembler.pendingCount())
            now = 1_030L
            assertNull(reassembler.add(frag(newcomer, 0, 2, "N")))
            assertEquals(2, reassembler.pendingCount())
            assertNull(reassembler.snapshot(junk))
            assertEquals(3 to setOf(0, 1), reassembler.snapshot(advanced))
            assertEquals(2 to setOf(0), reassembler.snapshot(newcomer))
            assertArrayEquals(
                "ABC".toByteArray(Charsets.UTF_8),
                reassembler.add(frag(advanced, 2, 3, "C")),
            )
            assertArrayEquals(
                "NM".toByteArray(Charsets.UTF_8),
                reassembler.add(frag(newcomer, 1, 2, "M")),
            )
            assertEquals(0, reassembler.pendingCount())
        }

        // (c) A tie in chunks held evicts the oldest partial;
        // with equal timestamps, the earliest inserted.
        run {
            var now = 1_000L
            val reassembler = FragmentReassembler(maxConcurrent = 2, clock = { now })
            val oldest = "88".repeat(16)
            val newer = "99".repeat(16)
            val newcomer = "ab".repeat(16)
            assertNull(reassembler.add(frag(oldest, 0, 2, "o")))
            now = 2_000L
            assertNull(reassembler.add(frag(newer, 0, 2, "n")))
            now = 3_000L
            assertNull(reassembler.add(frag(newcomer, 0, 2, "q")))
            assertEquals(2, reassembler.pendingCount())
            assertNull(reassembler.snapshot(oldest))
            assertEquals(2 to setOf(0), reassembler.snapshot(newer))
            assertEquals(2 to setOf(0), reassembler.snapshot(newcomer))

            val sameTime = FragmentReassembler(maxConcurrent = 2, clock = { 5_000L })
            val first = "cd".repeat(16)
            val second = "ef".repeat(16)
            val third = "12".repeat(16)
            assertNull(sameTime.add(frag(first, 0, 2, "f")))
            assertNull(sameTime.add(frag(second, 0, 2, "s")))
            assertNull(sameTime.add(frag(third, 0, 2, "t")))
            assertEquals(2, sameTime.pendingCount())
            assertNull(sameTime.snapshot(first))
            assertEquals(2 to setOf(0), sameTime.snapshot(second))
            assertEquals(2 to setOf(0), sameTime.snapshot(third))
        }

        // (d) A byte-budget refusal of a new fragment creates no
        // partial and evicts none — neither with a free slot
        // (the old empty-partial leak) nor when evicting the
        // victim would still leave the chunk over budget.
        run {
            val reassembler = FragmentReassembler(maxConcurrent = 3, maxTotalBytes = 10)
            val held = "34".repeat(16)
            val refused = "56".repeat(16)
            assertNull(
                reassembler.add(
                    encodeFragment(Fragment(held, 0, 2, ByteArray(8) { 1 })),
                ),
            )
            assertEquals(1, reassembler.pendingCount())
            assertNull(
                reassembler.add(
                    encodeFragment(Fragment(refused, 0, 2, ByteArray(3) { 2 })),
                ),
            )
            assertEquals(1, reassembler.pendingCount())
            assertNull(reassembler.snapshot(refused))
            assertEquals(2 to setOf(0), reassembler.snapshot(held))

            val full = FragmentReassembler(maxConcurrent = 2, maxTotalBytes = 10)
            val first = "78".repeat(16)
            val second = "9a".repeat(16)
            val newcomer = "bc".repeat(16)
            assertNull(
                full.add(encodeFragment(Fragment(first, 0, 2, ByteArray(4) { 1 }))),
            )
            assertNull(
                full.add(encodeFragment(Fragment(second, 0, 2, ByteArray(4) { 2 }))),
            )
            assertEquals(2, full.pendingCount())
            // Evicting a 4-byte victim would leave 4 held, and
            // 4 + 7 = 11 still exceeds the 10-byte budget.
            assertNull(
                full.add(encodeFragment(Fragment(newcomer, 0, 2, ByteArray(7) { 3 }))),
            )
            assertEquals(2, full.pendingCount())
            assertNull(full.snapshot(newcomer))
            assertEquals(2 to setOf(0), full.snapshot(first))
            assertEquals(2 to setOf(0), full.snapshot(second))
            // A 6-byte chunk fits exactly after eviction: 4 + 6 = 10.
            assertNull(
                full.add(encodeFragment(Fragment(newcomer, 0, 2, ByteArray(6) { 3 }))),
            )
            assertEquals(2, full.pendingCount())
            assertNull(full.snapshot(first))
            assertEquals(2 to setOf(0), full.snapshot(second))
            assertEquals(2 to setOf(0), full.snapshot(newcomer))
        }

        // (e) No slots at all: refused, and nothing is created.
        run {
            val reassembler = FragmentReassembler(maxConcurrent = 0)
            val id = "de".repeat(16)
            assertNull(reassembler.add(frag(id, 0, 2, "x")))
            assertEquals(0, reassembler.pendingCount())
            assertNull(reassembler.snapshot(id))
        }
    }

    @Test
    fun `total bytes cap drops fragments that would overflow it`() {
        val reassembler = FragmentReassembler(maxTotalBytes = 100)
        val frag = encodeFragment(Fragment(packetId, 0, 2, ByteArray(60) { 1 }))
        assertNull(reassembler.add(frag)) // 60 bytes held
        assertEquals(1, reassembler.pendingCount())
        val frag2 = encodeFragment(Fragment(packetId, 1, 2, ByteArray(60) { 2 }))
        assertNull(reassembler.add(frag2)) // 120 > 100: ignored
        assertEquals(1, reassembler.pendingCount())
    }

    @Test
    fun `fragmenting empty data fails`() {
        assertThrows(IllegalArgumentException::class.java) {
            fragmentBytes(ByteArray(0), packetId)
        }
    }

    @Test
    fun `a 5000-char text needs many fragments but stays under the cap`() {
        val alice = Identity.generate("Alice")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, "bb".repeat(32),
            linkedMapOf("encrypted" to false, "text" to "x".repeat(5000)),
        ).sign { alice.sign(it) }
        val fragments = fragmentBytes(packet.toCbor(), packet.packetId)
        assertTrue(fragments.size > 6)
        assertTrue(fragments.size <= MAX_FRAGMENTS_PER_PACKET)
        val reassembler = FragmentReassembler()
        var completed: ByteArray? = null
        for (raw in fragments) completed = reassembler.add(raw) ?: completed
        assertNotNull(completed)
        assertEquals(packet, RmpPacket.fromBytes(completed!!))
    }

    // -- fragment versioning (v0.8, SPEC 6.5): the TTL-mixing fix ----

    /**
     * The same packet as two TTL versions (TTL 5 and the forwarded
     * TTL 4). Neither TTL nor ttl_proof is signed, so the two CBOR
     * encodings differ only in the TTL byte and the proof bytes —
     * the same packet on the wire in two versions, exactly what a
     * flood produces. Returns (packetId, cborTtl5, cborTtl4, the
     * fragment indices whose chunks carry a differing byte).
     */
    private fun twoVersions(): TwoVersions {
        val alice = Identity.generate("Alice")
        val bob = Identity.generate("Bob")
        val packet = RmpPacket(
            PacketType.TEXT, alice.nodeId, alice.publicKeyBytes, bob.nodeId,
            linkedMapOf("encrypted" to false, "text" to "x".repeat(500)),
            ttlProof = ByteArray(TTL_PROOF_BYTES) { 0xAA.toByte() },
        ).sign { alice.sign(it) }
        val cbor5 = packet.toCbor()
        val cbor4 = packet.forwarded().toCbor()
        assertEquals(cbor5.size, cbor4.size)
        val diffChunks = cbor5.indices
            .filter { cbor5[it] != cbor4[it] }
            .map { it / FRAGMENT_PAYLOAD_BYTES }
            .toSet()
        assertTrue(diffChunks.isNotEmpty(), "versions must differ somewhere")
        return TwoVersions(packet.packetId, cbor5, cbor4, diffChunks)
    }

    private data class TwoVersions(
        val packetId: String,
        val cbor5: ByteArray,
        val cbor4: ByteArray,
        val diffChunks: Set<Int>,
    )

    @Test
    fun `fragment carries its ttl version`() {
        val data = longCbor()
        val fragments = fragmentBytes(data, packetId, ttl = 4)
        assertEquals(6, fragments.size)
        assertTrue(fragments.all { it.size <= MAX_FRAGMENT_BYTES })
        for ((i, raw) in fragments.withIndex()) {
            val decoded = decodeFragment(raw)
            assertEquals(4, decoded.ttl)
            assertEquals(i, decoded.index)
            assertEquals(6, decoded.total)
        }
        // The TTL rides in the CBOR map as key 8 (visible on the wire).
        val map = Cbor.decode(fragments[0]) as CborValue.Map
        assertEquals(CborValue.IntVal(4), map.getInt(8))
        // Without a TTL the fragment is legacy: no key 8, ttl is null.
        val legacy = fragmentBytes(data, packetId)
        assertNull(decodeFragment(legacy[0]).ttl)
        assertNull((Cbor.decode(legacy[0]) as CborValue.Map).getInt(8))
    }

    @Test
    fun `fragment with a bad ttl is rejected`() {
        val fragments = fragmentBytes(longCbor(), packetId)
        val good = decodeFragment(fragments[0])
        for (badTtl in listOf(6, 99, -1)) {
            assertThrows(IllegalArgumentException::class.java) {
                decodeFragment(
                    encodeFragment(
                        Fragment(good.packetId, 0, 6, good.data, ttl = badTtl),
                    ),
                )
            }
        }
        val reassembler = FragmentReassembler()
        assertNull(
            reassembler.add(
                encodeFragment(
                    Fragment(good.packetId, 0, 6, good.data, ttl = 99),
                ),
            ),
        )
        assertEquals(0, reassembler.pendingCount())
    }

    @Test
    fun `versions do not mix`() {
        val (id, cbor5, cbor4, diffChunks) = twoVersions()
        val frags5 = fragmentBytes(cbor5, id, ttl = 5)
        val frags4 = fragmentBytes(cbor4, id, ttl = 4)
        assertEquals(6, frags5.size)
        assertEquals(6, frags4.size)
        val reassembler = FragmentReassembler()
        // Interleave the versions, fragment by fragment — the flood's
        // order — but hold back every chunk that carries a byte the
        // versions disagree on (the TTL and ttl_proof chunks).
        for (i in 0 until 6) {
            if (i !in diffChunks) {
                assertNull(reassembler.add(frags5[i]))
                assertNull(reassembler.add(frags4[i]))
            }
        }
        assertEquals(2, reassembler.pendingCount())
        // Version 4's held chunks complete version 4 — with TTL 4 —
        // and leave version 5 open. (A mixing reassembler would
        // have completed the packet here and freed everything.)
        val held4 = diffChunks.sorted()
        for (i in held4.dropLast(1)) assertNull(reassembler.add(frags4[i]))
        assertArrayEquals(cbor4, reassembler.add(frags4[held4.last()]))
        assertEquals(1, reassembler.pendingCount())
        // Version 5's own held chunks complete version 5 — with TTL 5.
        for (i in held4.dropLast(1)) assertNull(reassembler.add(frags5[i]))
        assertArrayEquals(cbor5, reassembler.add(frags5[held4.last()]))
        assertEquals(0, reassembler.pendingCount())
    }

    @Test
    fun `versions complete independently`() {
        val (id, cbor5, cbor4, _) = twoVersions()
        val frags5 = fragmentBytes(cbor5, id, ttl = 5)
        val frags4 = fragmentBytes(cbor4, id, ttl = 4)
        val reassembler = FragmentReassembler()
        for (raw in frags5.dropLast(1)) assertNull(reassembler.add(raw))
        assertArrayEquals(cbor5, reassembler.add(frags5.last()))
        for (raw in frags4.dropLast(1)) assertNull(reassembler.add(raw))
        assertArrayEquals(cbor4, reassembler.add(frags4.last()))
        assertEquals(0, reassembler.pendingCount())
    }

    @Test
    fun `legacy fragments never mix with versioned`() {
        val (id, cbor5, cbor4, _) = twoVersions()
        val legacy = fragmentBytes(cbor5, id) // ttl = null
        val versioned = fragmentBytes(cbor4, id, ttl = 4)
        val reassembler = FragmentReassembler()
        for (raw in legacy.dropLast(1)) assertNull(reassembler.add(raw))
        for (raw in versioned.dropLast(1)) assertNull(reassembler.add(raw))
        assertEquals(2, reassembler.pendingCount())
        assertArrayEquals(cbor5, reassembler.add(legacy.last()))
        assertEquals(1, reassembler.pendingCount())
        assertArrayEquals(cbor4, reassembler.add(versioned.last()))
        assertEquals(0, reassembler.pendingCount())
    }

    @Test
    fun `snapshot picks version and best`() {
        val (id, cbor5, cbor4, _) = twoVersions()
        val frags5 = fragmentBytes(cbor5, id, ttl = 5)
        val frags4 = fragmentBytes(cbor4, id, ttl = 4)
        val reassembler = FragmentReassembler()
        assertNull(reassembler.snapshot(id))
        reassembler.add(frags5[0])
        reassembler.add(frags5[1])
        reassembler.add(frags4[0])
        // Best version is 5 (2 fragments vs 1); each version snapshots alone.
        assertEquals(6 to setOf(0, 1), reassembler.snapshot(id))
        assertEquals(6 to setOf(0, 1), reassembler.snapshot(id, ttl = 5))
        assertEquals(6 to setOf(0), reassembler.snapshot(id, ttl = 4))
        assertNull(reassembler.snapshot(id, ttl = 3))
        // Tie at 2 fragments each: the higher TTL (5) wins.
        reassembler.add(frags4[1])
        assertEquals(6 to setOf(0, 1), reassembler.snapshot(id))
        assertEquals(6 to setOf(0, 1), reassembler.snapshot(id, ttl = 4))
    }

    @Test
    fun `conflicting total gets its own partial`() {
        val (id, cbor5, _, _) = twoVersions()
        val genuine = fragmentBytes(cbor5, id, ttl = 5)
        val forged = encodeFragment(
            Fragment(id, 0, 128, ByteArray(10) { 'X'.code.toByte() }, null, 5),
        )
        val reassembler = FragmentReassembler()
        assertNull(reassembler.add(forged))
        for (raw in genuine.dropLast(1)) assertNull(reassembler.add(raw))
        assertEquals(6 to setOf(0, 1, 2, 3, 4), reassembler.snapshot(id, ttl = 5, total = 6))
        assertArrayEquals(cbor5, reassembler.add(genuine.last()))
    }

    @Test
    fun `same id different destinations never mix`() {
        // Two packets reusing one id for different destinations keep
        // separate partials: an id is only unique per origin, so at
        // a relay the second packet's fragments are not duplicates
        // of the first packet's. Keyed without the destination, the
        // interleaved fragments swallowed each other (first writer
        // per index) and only one packet ever completed -- the
        // other was lost at the relay, and a destination could
        // snapshot (and partial-ACK) a bitmap lent by a same-id
        // packet addressed elsewhere.
        val id = "ab".repeat(16)
        val destOne = "11".repeat(32)
        val destTwo = "22".repeat(32)
        val dataOne = ByteArray(300) { 'A'.code.toByte() }
        val dataTwo = ByteArray(300) { 'B'.code.toByte() }
        val fragsOne = fragmentBytes(dataOne, id, destination = destOne, ttl = 5)
        val fragsTwo = fragmentBytes(dataTwo, id, destination = destTwo, ttl = 5)
        assertEquals(3, fragsOne.size)
        assertEquals(3, fragsTwo.size)
        val reassembler = FragmentReassembler()
        assertNull(reassembler.add(fragsOne[0]))
        assertNull(reassembler.add(fragsTwo[0]))
        assertEquals(2, reassembler.pendingCount())
        assertEquals(
            3 to setOf(0),
            reassembler.snapshot(id, ttl = 5, total = 3, destination = destOne),
        )
        assertEquals(
            3 to setOf(0),
            reassembler.snapshot(id, ttl = 5, total = 3, destination = destTwo),
        )
        // A broadcast (no destination) partial is its own, too.
        assertNull(reassembler.snapshot(id, ttl = 5, total = 3))
        assertNull(reassembler.add(fragsOne[1]))
        assertNull(reassembler.add(fragsTwo[1]))
        assertArrayEquals(dataOne, reassembler.add(fragsOne[2]))
        assertArrayEquals(dataTwo, reassembler.add(fragsTwo[2]))
        assertEquals(0, reassembler.pendingCount())
    }

    @Test
    fun `non-bytes fragment destination is rejected, not read as absent`() {
        // Optional keys are exact (SPEC section 2.2): a destination
        // written as text, an integer or null once read here as
        // absent — the fragment lost its ACK address — while the
        // Python reference rejected the same bytes.
        val chunk = "x".toByteArray(Charsets.UTF_8)
        fun frame(destination: CborValue) = Cbor.encode(
            cborMapOf(
                CborValue.IntVal(1) to CborValue.Text(FRAGMENT_MARKER),
                CborValue.IntVal(2) to CborValue.Bytes(packetId.hexToBytes()),
                CborValue.IntVal(3) to CborValue.IntVal(0),
                CborValue.IntVal(4) to CborValue.IntVal(1),
                CborValue.IntVal(5) to CborValue.Bytes(chunk),
                CborValue.IntVal(6) to CborValue.IntVal(crc32(chunk)),
                CborValue.IntVal(7) to destination,
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(CborValue.Text("x")))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(CborValue.IntVal(7)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFragment(frame(CborValue.Null))
        }
    }
}
