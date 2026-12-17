package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PresenceTest {

    /** A monotonic clock tests can move forward without sleeping. */
    private class FakeClock(var now: Long = 1_000_000L) {
        operator fun invoke(): Long = now
        fun advance(millis: Long) {
            now += millis
        }
    }

    private fun smallTable(clock: FakeClock, wallClockMs: Long = 1_796_000_000_000L): NeighborTable {
        return NeighborTable(
            beaconIntervalS = 10.0,
            missedIntervals = 3,
            clock = { clock() },
            wallClockMs = { wallClockMs },
        )
    }

    /**
     * A neighbor table that never rate-limits, so a test can send
     * many beacons on the frozen fake clock without advancing it.
     */
    private fun beaconTable(clock: FakeClock): NeighborTable {
        return NeighborTable(
            beaconIntervalS = 10.0,
            missedIntervals = 3,
            minBeaconGapS = 0.0,
            clock = { clock() },
            wallClockMs = { 1_796_000_000_000L },
        )
    }

    @Test
    fun `beacon round trip and verify`() {
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1)
        val raw = beacon.toBytes()
        assertTrue(isBeacon(raw))
        assertTrue(raw.size < MAX_BEACON_BYTES) // fits a LoRa frame
        val decoded = Beacon.fromBytes(raw)
        assertEquals(beacon, decoded)
        assertTrue(decoded.verify())
        assertEquals(alice.nodeId, decoded.nodeId)
        assertArrayEquals(alice.encryptionPublicKeyBytes, decoded.encryptionPubkey)
        assertEquals("Ana", decoded.name)
        assertEquals(1, decoded.counter)
    }

    @Test
    fun `beacon with a long name still fits lora`() {
        val alice = Identity.generate("A".repeat(100))
        val beacon = Beacon.create(alice, counter = 1)
        assertEquals(32, beacon.name.length)
        assertTrue(beacon.toBytes().size < MAX_BEACON_BYTES)
    }

    @Test
    fun `beacon tampered name fails verification`() {
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1)
        val tampered = beacon.copy(name = "Eve")
        assertFalse(tampered.verify())
        // Tampering the wire bytes also breaks it.
        val raw = beacon.toBytes().copyOf()
        raw[raw.size - 10] = (raw[raw.size - 10].toInt() xor 1).toByte()
        assertFalse(Beacon.fromBytes(raw).verify())
    }

    @Test
    fun `beacon with a forged signature fails verification`() {
        val alice = Identity.generate("Ana")
        val eve = Identity.generate("Eve")
        val beacon = Beacon.create(alice, counter = 1)
        // Same fields, signed by Eve's key instead of Alice's.
        val forged = Beacon(
            nodeId = alice.nodeId,
            signingPubkey = alice.publicKeyBytes,
            encryptionPubkey = alice.encryptionPublicKeyBytes,
            counter = 1,
            timestampUs = beacon.timestampUs,
            name = "Ana",
            signature = eve.sign(beacon.signingBytes()),
        )
        assertFalse(forged.verify())
    }

    @Test
    fun `beacon counter must be at least 1`() {
        val alice = Identity.generate("Ana")
        assertThrows(IllegalArgumentException::class.java) { Beacon.create(alice, counter = 0) }
    }

    @Test
    fun `beacon fromBytes rejects malformed frames`() {
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1)
        val raw = beacon.toBytes()
        // Truncated.
        assertThrows(IllegalArgumentException::class.java) { Beacon.fromBytes(raw.copyOfRange(0, raw.size / 2)) }
        // Not a beacon at all.
        assertThrows(IllegalArgumentException::class.java) { Beacon.fromBytes("{\"type\": \"TEXT\"}".toByteArray(Charsets.UTF_8)) }
        assertFalse(isBeacon("not cbor".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `beacon signing bytes are canonical cbor`() {
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1, timestampUs = 1_796_000_000_000_000L)
        // Re-encoding the signing map canonically gives the same bytes.
        val again = Beacon(
            nodeId = beacon.nodeId,
            signingPubkey = beacon.signingPubkey,
            encryptionPubkey = beacon.encryptionPubkey,
            counter = beacon.counter,
            timestampUs = beacon.timestampUs,
            name = beacon.name,
            signature = ByteArray(0),
        ).signingBytes()
        assertArrayEquals(beacon.signingBytes(), again)
        // The signing bytes decode to the beacon's fields (keys 1-6).
        val decoded = Cbor.decode(beacon.signingBytes()) as CborValue.Map
        assertEquals(CborValue.Text(BEACON_MARKER), decoded.getInt(1))
        assertEquals(CborValue.IntVal(1), decoded.getInt(4))
        assertEquals(CborValue.Text("Ana"), decoded.getInt(6))
    }

    @Test
    fun `neighbor table accepts and expires beacons`() {
        val clock = FakeClock()
        val table = smallTable(clock)
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1, timestampUs = 1_796_000_000_000_000L)
        assertEquals("accepted", table.update(beacon))
        assertEquals(1, table.size())
        assertTrue(alice.nodeId in table)
        assertArrayEquals(alice.encryptionPublicKeyBytes, table.encryptionKey(alice.nodeId))
        // Silence for longer than 3 x 10 s expires the neighbor.
        clock.advance(29_000L)
        assertEquals(emptyList<String>(), table.prune())
        clock.advance(2_000L)
        assertEquals(listOf(alice.nodeId), table.prune())
        assertEquals(0, table.size())
        assertNull(table.get(alice.nodeId))
    }

    @Test
    fun `neighbor table rejects replays`() {
        val clock = FakeClock()
        val table = smallTable(clock)
        val alice = Identity.generate("Ana")
        val first = Beacon.create(alice, counter = 2, timestampUs = 1_796_000_000_000_000L)
        assertEquals("accepted", table.update(first))
        clock.advance(1_000L)
        // Same counter again: replay.
        val replay = Beacon.create(alice, counter = 2, timestampUs = 1_796_000_000_000_000L)
        assertEquals("replay", table.update(replay))
        // Lower counter: replay too.
        val older = Beacon.create(alice, counter = 1, timestampUs = 1_796_000_000_000_000L)
        clock.advance(1_000L)
        assertEquals("replay", table.update(older))
        // Higher counter: accepted.
        clock.advance(1_000L)
        val newer = Beacon.create(alice, counter = 3, timestampUs = 1_796_000_000_000_000L)
        assertEquals("accepted", table.update(newer))
        assertEquals(3, table.get(alice.nodeId)!!.counter)
    }

    @Test
    fun `restarted counter with a newer timestamp is accepted at once`() {
        // A node that restarts resets its counter to 1 (STOP/START
        // in the field test does exactly this). The signed
        // timestamp is newer than the last accepted beacon's, so
        // the restarted node is recognized immediately instead of
        // reading as a replay until the old entry expires.
        val clock = FakeClock()
        val table = beaconTable(clock)
        val alice = Identity.generate("Ana")
        val t0 = 1_796_000_000_000_000L
        // A lossy old incarnation: beacons 38, 40 (39 lost).
        assertEquals("accepted", table.update(Beacon.create(alice, counter = 38, timestampUs = t0)))
        clock.advance(1_000L)
        assertEquals("accepted", table.update(Beacon.create(alice, counter = 40, timestampUs = t0)))
        assertEquals(2.0 / 3.0, table.linkQuality(alice.nodeId)!!, 1e-9)
        clock.advance(1_000L)
        // Restart: counter back to 1, signed a minute later.
        val restarted = Beacon.create(alice, counter = 1, timestampUs = t0 + 60_000_000L)
        assertEquals("accepted", table.update(restarted))
        assertEquals(1, table.get(alice.nodeId)!!.counter)
        // The old incarnation's misses do not carry over.
        assertEquals(1.0, table.linkQuality(alice.nodeId)!!, 0.0)
        // A beacon from before the restart is still a replay.
        clock.advance(1_000L)
        val stale = Beacon.create(alice, counter = 1, timestampUs = t0)
        assertEquals("replay", table.update(stale))
    }

    @Test
    fun `restarted counter with an older timestamp waits for expiry`() {
        // A restart whose clock also went backwards cannot be told
        // from a replay: rejected while the old entry lives.
        val clock = FakeClock()
        val table = smallTable(clock)
        val alice = Identity.generate("Ana")
        val t0 = 1_796_000_000_000_000L
        assertEquals("accepted", table.update(Beacon.create(alice, counter = 5, timestampUs = t0)))
        clock.advance(1_000L)
        val oldClock = Beacon.create(alice, counter = 1, timestampUs = t0 - 60_000_000L)
        assertEquals("replay", table.update(oldClock))
        clock.advance(31_000L)
        table.prune()
        assertEquals("accepted", table.update(oldClock))
    }

    @Test
    fun `captured frames from two incarnations cannot ping pong a ghost neighbor`() {
        // Two captured, validly signed frames from one node: the old
        // incarnation's counter 100 (signed at T-120 s) and the
        // post-restart counter 1 (signed at T-60 s). The restart
        // exception checked the timestamp, but a HIGHER counter was
        // accepted however old its signed timestamp was — so after
        // the new frame, the old one came back in on counter 100 > 1,
        // and then the new one read as another "restart" (lower
        // counter, newer timestamp). Alternating the two inside the
        // 300 s skew window kept a ghost neighbor alive far past the
        // 90 s expiry, against the replay-proof promise of SPEC 4.4.
        // A signed timestamp older than the last accepted beacon's is
        // a replay whatever the counter says; an equal one is allowed.
        val clock = FakeClock()
        var wallMs = 1_796_000_000_000L
        val table = NeighborTable(
            beaconIntervalS = 30.0,
            missedIntervals = 3, // 90 s expiry
            clock = { clock() },
            wallClockMs = { wallMs },
        )
        fun advance(millis: Long) {
            clock.advance(millis)
            wallMs += millis
        }
        val alice = Identity.generate("Ana")
        val t = 1_796_000_000_000_000L
        val oldFrame = Beacon.create(alice, counter = 100, timestampUs = t - 120_000_000L)
        val newFrame = Beacon.create(alice, counter = 1, timestampUs = t - 60_000_000L)
        assertEquals("accepted", table.update(newFrame))
        // 60 s on, the old frame is 180 s old — still inside the 300 s
        // skew window — but its signed timestamp is older than the
        // accepted beacon's, so its higher counter buys it nothing.
        advance(60_000L)
        assertEquals("replay", table.update(oldFrame))
        assertEquals(1, table.get(alice.nodeId)!!.counter)
        assertEquals(t - 60_000_000L, table.get(alice.nodeId)!!.timestampUs)
        // The new frame again is a replay too, not a second restart.
        advance(20_000L)
        assertEquals("replay", table.update(newFrame))
        // Neither rejection refreshed lastSeen: 91 s after the one
        // accepted beacon, the silent neighbor expires on schedule.
        advance(11_000L)
        assertEquals(listOf(alice.nodeId), table.prune())
        assertEquals(0, table.size())

        // Control: an equal signed timestamp is allowed — a rising
        // counter stamped in the same instant is genuine traffic,
        // not a replay (a coarse wall clock can repeat a stamp).
        val equalClock = FakeClock()
        val equalTable = smallTable(equalClock)
        val bob = Identity.generate("Bob")
        assertEquals("accepted", equalTable.update(Beacon.create(bob, counter = 1, timestampUs = t - 60_000_000L)))
        equalClock.advance(1_000L)
        assertEquals("accepted", equalTable.update(Beacon.create(bob, counter = 2, timestampUs = t - 60_000_000L)))

        // Controls: a genuine restart is still accepted once, a
        // genuine later beacon still lands, and the replay in
        // between did not renew the rate-limiter window (the later
        // beacon arrives at the same instant as the replay, 1 s
        // after the last accepted one).
        val restartClock = FakeClock()
        val restartTable = smallTable(restartClock)
        val carol = Identity.generate("Carol")
        val beforeRestart = Beacon.create(carol, counter = 100, timestampUs = t - 120_000_000L)
        assertEquals("accepted", restartTable.update(beforeRestart))
        restartClock.advance(1_000L)
        assertEquals("accepted", restartTable.update(Beacon.create(carol, counter = 1, timestampUs = t - 60_000_000L)))
        restartClock.advance(1_000L)
        assertEquals("replay", restartTable.update(beforeRestart))
        assertEquals("accepted", restartTable.update(Beacon.create(carol, counter = 2, timestampUs = t - 30_000_000L)))
        assertEquals(2, restartTable.get(carol.nodeId)!!.counter)
    }

    // -- link quality: beacon reception measures the link (v0.7, ETX-like) --

    @Test
    fun `link quality of a perfect link is one`() {
        val clock = FakeClock()
        val table = beaconTable(clock)
        val alice = Identity.generate("Ana")
        for (counter in 1..5) {
            assertEquals(
                "accepted",
                table.update(Beacon.create(alice, counter = counter, timestampUs = 1_796_000_000_000_000L)),
            )
        }
        assertEquals(1.0, table.linkQuality(alice.nodeId)!!, 0.0)
    }

    @Test
    fun `link quality counts missed beacons`() {
        val clock = FakeClock()
        val table = beaconTable(clock)
        val alice = Identity.generate("Ana")
        // Beacons 1, 2, then 5: beacons 3 and 4 were lost on the link.
        for (counter in listOf(1, 2, 5)) {
            assertEquals(
                "accepted",
                table.update(Beacon.create(alice, counter = counter, timestampUs = 1_796_000_000_000_000L)),
            )
        }
        assertEquals(3.0 / 5.0, table.linkQuality(alice.nodeId)!!, 1e-9)
    }

    @Test
    fun `link quality window forgets old misses`() {
        val clock = FakeClock()
        val table = beaconTable(clock)
        val alice = Identity.generate("Ana")
        // A bad start: beacons 1, 2, then 5 (3 of 5 received).
        for (counter in listOf(1, 2, 5)) {
            assertEquals(
                "accepted",
                table.update(Beacon.create(alice, counter = counter, timestampUs = 1_796_000_000_000_000L)),
            )
        }
        assertEquals(3.0 / 5.0, table.linkQuality(alice.nodeId)!!, 1e-9)
        // Sixteen more beacons, all received: the window (16 expected
        // beacons) now holds only received ones — the old misses fell off.
        for (counter in 6..21) {
            assertEquals(
                "accepted",
                table.update(Beacon.create(alice, counter = counter, timestampUs = 1_796_000_000_000_000L)),
            )
        }
        assertEquals(1.0, table.linkQuality(alice.nodeId)!!, 0.0)
    }

    @Test
    fun `link quality of an unknown neighbor is null`() {
        val clock = FakeClock()
        val table = beaconTable(clock)
        assertNull(table.linkQuality("nobody"))
    }

    @Test
    fun `link quality survives replay rejection`() {
        // A replayed beacon (counter not larger) changes nothing — not
        // the counter, not the reception window.
        val clock = FakeClock()
        val table = beaconTable(clock)
        val alice = Identity.generate("Ana")
        for (counter in listOf(1, 2, 5)) {
            assertEquals(
                "accepted",
                table.update(Beacon.create(alice, counter = counter, timestampUs = 1_796_000_000_000_000L)),
            )
        }
        assertEquals(
            "replay",
            table.update(Beacon.create(alice, counter = 5, timestampUs = 1_796_000_000_000_000L)),
        )
        assertEquals(3.0 / 5.0, table.linkQuality(alice.nodeId)!!, 1e-9)
    }

    @Test
    fun `neighbor table rate limits before verifying`() {
        val clock = FakeClock()
        val table = smallTable(clock)
        val alice = Identity.generate("Ana")
        val first = Beacon.create(alice, counter = 1, timestampUs = 1_796_000_000_000_000L)
        assertEquals("accepted", table.update(first))
        // 100 ms later: too soon, dropped without verifying.
        clock.advance(100L)
        val second = Beacon.create(alice, counter = 2, timestampUs = 1_796_000_000_000_000L)
        assertEquals("rate-limited", table.update(second))
        // 600 ms after the first: accepted (gap measured from the last accepted beacon).
        clock.advance(600L)
        val third = Beacon.create(alice, counter = 2, timestampUs = 1_796_000_000_000_000L)
        assertEquals("accepted", table.update(third))
    }

    @Test
    fun `forged beacons cannot rate limit the genuine neighbor`() {
        // The rate-limiter clock only advances on an ACCEPTED beacon.
        // It used to timestamp every frame before verification, keyed
        // by the unauthenticated node_id in the frame — so a flood of
        // forged beacons naming a victim kept renewing the victim's
        // rate-limit window and every genuine beacon landed inside
        // it, suppressing discovery for as long as the flood lasted.
        val clock = FakeClock()
        val table = smallTable(clock)
        val alice = Identity.generate("Ana")
        val ts = 1_796_000_000_000_000L
        assertEquals("accepted", table.update(Beacon.create(alice, counter = 1, timestampUs = ts)))
        val genuine = Beacon.create(alice, counter = 2, timestampUs = ts)
        val forged = genuine.copy(name = "Mallory")
        repeat(5) {
            clock.advance(400L)
            val result = table.update(forged)
            assertTrue(result == "rate-limited" || result == "bad-signature", result)
        }
        // 2 s after the accepted beacon the genuine one is accepted,
        // although a forgery arrived 400 ms ago.
        assertEquals("accepted", table.update(genuine))
        assertEquals(2, table.get(alice.nodeId)!!.counter)
        // A replay does not renew the window either.
        clock.advance(400L)
        assertEquals("rate-limited", table.update(genuine))
        clock.advance(200L)
        assertEquals("replay", table.update(genuine))
        assertEquals("accepted", table.update(Beacon.create(alice, counter = 3, timestampUs = ts)))
    }

    @Test
    fun `neighbor table rejects bad signatures`() {
        val clock = FakeClock()
        val table = smallTable(clock)
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1, timestampUs = 1_796_000_000_000_000L)
        val forged = beacon.copy(name = "Mallory")
        clock.advance(1_000L)
        assertEquals("bad-signature", table.update(forged))
        assertEquals(0, table.size())
    }

    @Test
    fun `neighbor table rejects beacons from the far future`() {
        val clock = FakeClock()
        val table = smallTable(clock, wallClockMs = 1_796_000_000_000L)
        val alice = Identity.generate("Ana")
        // 301 s ahead of the wall clock: beyond the 300 s skew guard.
        val future = Beacon.create(alice, counter = 1, timestampUs = (1_796_000_000_000L + 301_000L) * 1000L)
        assertEquals("future-timestamp", table.update(future))
        // 299 s ahead: accepted.
        clock.advance(1_000L)
        val almost = Beacon.create(alice, counter = 1, timestampUs = (1_796_000_000_000L + 299_000L) * 1000L)
        assertEquals("accepted", table.update(almost))
    }

    @Test
    fun `neighbor table full rejects strangers but keeps neighbors`() {
        val clock = FakeClock()
        val table = NeighborTable(
            beaconIntervalS = 10.0,
            missedIntervals = 3,
            maxNeighbors = 2,
            clock = { clock() },
            wallClockMs = { 1_796_000_000_000L },
        )
        val a = Identity.generate("A")
        val b = Identity.generate("B")
        val c = Identity.generate("C")
        assertEquals("accepted", table.update(Beacon.create(a, 1, timestampUs = 1_796_000_000_000_000L)))
        clock.advance(1_000L)
        assertEquals("accepted", table.update(Beacon.create(b, 1, timestampUs = 1_796_000_000_000_000L)))
        clock.advance(1_000L)
        assertEquals("table-full", table.update(Beacon.create(c, 1, timestampUs = 1_796_000_000_000_000L)))
        // An existing neighbor can still refresh.
        clock.advance(1_000L)
        assertEquals("accepted", table.update(Beacon.create(a, 2, timestampUs = 1_796_000_000_000_000L)))
        assertEquals(2, table.size())
    }

    @Test
    fun `node id mismatch fails verification`() {
        val alice = Identity.generate("Ana")
        val beacon = Beacon.create(alice, counter = 1)
        val mismatched = beacon.copy(nodeId = "00".repeat(32))
        assertFalse(mismatched.verify())
    }

    @Test
    fun `beacon name cap counts characters not utf16 units`() {
        // The cap is 32 characters (SPEC 4.4), and the sender counts
        // code points; the decoder counted UTF-16 units, so a valid
        // 32-character name carrying one astral emoji -- including a
        // frame this node's own sender had just emitted -- was
        // rejected here while Python, JavaScript and Rust accepted
        // the same bytes, and the neighbor was silently never learned.
        val alice = Identity.generate("Ana")
        val emoji = "\uD83D\uDE00" // one code point, two UTF-16 units
        val name = "a".repeat(31) + emoji
        val beacon = Beacon.create(alice, counter = 1, name = name)
        assertEquals(name, beacon.name) // the sender kept all 32 characters
        assertTrue(beacon.toBytes().size <= MAX_BEACON_BYTES)
        val decoded = Beacon.fromBytes(beacon.toBytes())
        assertEquals(name, decoded.name)
        assertTrue(decoded.verify())
        // Control: 32 ASCII characters still round-trip.
        val ascii = Beacon.create(alice, counter = 2, name = "a".repeat(32))
        assertEquals("a".repeat(32), Beacon.fromBytes(ascii.toBytes()).name)
        // Negative: 33 characters are still over the cap, even though
        // the frame itself fits the byte cap (crafted past the sender,
        // which would have truncated; the decoder checks structure,
        // the signature is verified separately).
        val over = ascii.copy(name = "a".repeat(33)).toBytes()
        assertTrue(over.size <= MAX_BEACON_BYTES) { "crafted frame is ${over.size} bytes" }
        assertThrows(IllegalArgumentException::class.java) { Beacon.fromBytes(over) }
    }

}
