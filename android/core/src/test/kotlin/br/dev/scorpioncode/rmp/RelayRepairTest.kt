package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// ---------------------------------------------------------------------------
// Relay fragment repair, in the synchronous simulated LoRa medium of
// MeshNodeTest (simulation only; no radio or field claim). A fragment
// lost downstream of a relay used to be unrecoverable: the relay's
// reassembly was deleted at completion, the sender resent only the
// fragment the signed partial ACK said was missing, and that one
// fragment never reassembled at the relay again. The relay now keeps
// a bounded repair cache of verified packets it relayed, learns what
// the destination lacks only from signed ACKs, and re-emits the
// downstream twin of a resent fragment — capped, and charged to the
// control-frame budget. Oracles are observable behavior only:
// delivery, the destination inbox, and the fragments the relay
// actually put on the air.
// ---------------------------------------------------------------------------

class RelayRepairTest {

    /** One sender-relay-destination line on simulated LoRa, with
     * every fragment the sender and the relay put on the air kept
     * for the assertions (and for replaying a genuine upstream
     * fragment exactly as it was transmitted). */
    private class Line(
        val alice: MeshNode,
        val bob: MeshNode,
        val carol: MeshNode,
        val upstream: MutableList<ByteArray>,
        val relayEmissions: MutableList<Fragment>,
    ) {
        /** The genuine upstream fragment [index], as transmitted. */
        fun upstreamFragment(index: Int): ByteArray =
            upstream.first { decodeFragment(it).index == index }

        /** How many times the relay put fragment [index] on the air. */
        fun relayEmissionsOf(index: Int): Int =
            relayEmissions.count { it.index == index }
    }

    /** Alice — Bob — Carol, LoRa only, no routes and no beacons, so
     * fragments flood and ACKs return along the breadcrumb path.
     * [relayDrops] sees each fragment Bob is about to transmit
     * (after it is recorded) and returns true to lose it on the air:
     * the frame still reports handed to the radio, like a real loss
     * downstream of the relay. */
    private fun line(relayDrops: (Fragment) -> Boolean = { false }): Line {
        val medium = FakeMedium()
        val upstream = ArrayList<ByteArray>()
        val relayEmissions = ArrayList<Fragment>()
        val aliceIdentity = Identity.generate("alice")
        val alice = MeshNode(
            identity = aliceIdentity,
            transports = listOf(
                InterceptingTransport(
                    FakeTransport("lora", 200, medium, "alice", nodeId = aliceIdentity.nodeId),
                ) { data ->
                    if (isFragment(data)) upstream.add(data.copyOf())
                    false
                },
            ),
        )
        val bobIdentity = Identity.generate("bob")
        val bob = MeshNode(
            identity = bobIdentity,
            transports = listOf(
                InterceptingTransport(
                    FakeTransport("lora", 200, medium, "bob", nodeId = bobIdentity.nodeId),
                ) { data ->
                    if (!isFragment(data)) {
                        false
                    } else {
                        val fragment = decodeFragment(data)
                        relayEmissions.add(fragment)
                        relayDrops(fragment)
                    }
                },
            ),
        )
        val carolIdentity = Identity.generate("carol")
        val carol = MeshNode(
            identity = carolIdentity,
            transports = listOf(
                FakeTransport("lora", 200, medium, "carol", nodeId = carolIdentity.nodeId),
            ),
        )
        medium.link("alice", "bob")
        medium.link("bob", "carol")
        return Line(alice, bob, carol, upstream, relayEmissions)
    }

    private val text = "abcdefghij".repeat(50) // 500 chars, 6 fragments

    @Test
    fun `relay repairs a fragment lost downstream`() {
        // Fragment 2 of 6 is lost only on the relay's downstream
        // transmission. Carol's signed partial ACKs tell Alice (and
        // the relay they pass through) exactly what she lacks, and
        // Alice resends only fragment 2. That resend used to die at
        // Bob, whose reassembly was deleted at completion: three
        // attempts, fragment 2 missing, nothing delivered. Now the
        // resent fragment draws the cached downstream twin out of
        // the relay, and the second attempt delivers.
        var dropped = false
        val line = line { fragment ->
            if (fragment.index == 2 && !dropped) {
                dropped = true
                true // lost on the air, downstream of the relay only
            } else {
                false
            }
        }
        val (packet, result) = line.alice.sendTextReliable(
            line.carol.nodeId, text, ackWaitS = 0.0,
        )
        assertTrue(dropped, "the downstream fragment 2 was never dropped")
        assertTrue(result.delivered, "not delivered: $result")
        assertEquals(2, result.attempts)
        assertEquals(7, result.fragmentsSent) // 6, then only the missing one
        assertEquals(emptyList<Int>(), result.missing)
        assertEquals(listOf(text), line.carol.inbox.map { it.payload["text"] })
        assertEquals(packet.packetId, line.carol.inbox[0].packetId)
        // The relay put fragment 2 on the air exactly twice: the
        // lost downstream copy and the one repair.
        assertEquals(2, line.relayEmissionsOf(2))
    }

    @Test
    fun `no signed evidence no relay repair amplification`() {
        // Lossless multi-hop delivery: Carol's complete ACK clears
        // the relay's missing evidence, so a replayed genuine
        // upstream fragment — a duplicate copy of the kind a flood
        // delivers all the time — draws no downstream re-emission.
        // Repair without evidence would multiply flood traffic with
        // no sign anything was lost.
        val line = line()
        val (_, result) = line.alice.sendTextReliable(
            line.carol.nodeId, text, ackWaitS = 0.0,
        )
        assertTrue(result.delivered, "not delivered: $result")
        assertEquals(1, result.attempts)
        assertEquals(listOf(text), line.carol.inbox.map { it.payload["text"] })
        val emissionsBefore = line.relayEmissions.size
        repeat(3) {
            assertEquals(
                "fragment",
                line.bob.receive(line.upstreamFragment(2), line.alice.nodeId),
            )
        }
        assertEquals(emissionsBefore, line.relayEmissions.size)
        assertEquals(listOf(text), line.carol.inbox.map { it.payload["text"] })
    }

    @Test
    fun `forged chunk draws no relay repair and keeps the cache`() {
        // After a real downstream loss the relay holds signed
        // evidence that fragment 2 is missing — but a same-header
        // fragment with different chunk bytes (valid CRC; fragments
        // are unauthenticated) is not the fragment the relay
        // verified, so it draws nothing and delivers nothing. It
        // must not evict the cache either: the genuine resend that
        // follows still repairs and delivers.
        var dropped = false
        val line = line { fragment ->
            if (fragment.index == 2 && !dropped) {
                dropped = true
                true
            } else {
                false
            }
        }
        line.alice.sendText(line.carol.nodeId, text)
        assertTrue(dropped, "the downstream fragment 2 was never dropped")
        assertTrue(line.carol.inbox.isEmpty())
        val emissionsBefore = line.relayEmissions.size
        val genuine = decodeFragment(line.upstreamFragment(2))
        val forged = encodeFragment(
            genuine.copy(data = ByteArray(genuine.data.size) { 'X'.code.toByte() }),
        )
        assertEquals("fragment", line.bob.receive(forged, line.alice.nodeId))
        assertEquals(emissionsBefore, line.relayEmissions.size)
        assertTrue(line.carol.inbox.isEmpty())
        // The entry survived the forgery: the genuine fragment
        // repairs its downstream twin and Carol completes.
        assertEquals(
            "fragment",
            line.bob.receive(line.upstreamFragment(2), line.alice.nodeId),
        )
        assertEquals(2, line.relayEmissionsOf(2))
        assertEquals(listOf(text), line.carol.inbox.map { it.payload["text"] })
    }

    @Test
    fun `relay repairs of one fragment stop at four`() {
        // The downstream twin keeps being lost, and the genuine
        // upstream fragment keeps arriving (a sender with a large
        // attempt budget, or a replay): the relay repairs at most
        // four times per fragment, so one fragment in can never
        // draw unbounded fragments out. The first emission below is
        // the original downstream copy; only four repairs follow,
        // however many resends arrive.
        val line = line { fragment -> fragment.index == 2 }
        line.alice.sendText(line.carol.nodeId, text)
        assertTrue(line.carol.inbox.isEmpty())
        assertEquals(1, line.relayEmissionsOf(2))
        repeat(6) {
            assertEquals(
                "fragment",
                line.bob.receive(line.upstreamFragment(2), line.alice.nodeId),
            )
        }
        assertEquals(5, line.relayEmissionsOf(2)) // 1 original + 4 repairs
        assertTrue(line.carol.inbox.isEmpty())
    }
}
