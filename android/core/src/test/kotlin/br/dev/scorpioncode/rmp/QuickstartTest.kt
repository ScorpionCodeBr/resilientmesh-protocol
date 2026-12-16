package br.dev.scorpioncode.rmp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

// The README quickstart, kept compiling and passing as a test so the
// documented snippet can never rot. Simulation only: frames are
// handed between the two nodes in memory; no radio is involved.

/** In-memory wire: broadcast delivers synchronously to the peer. */
class LoopbackTransport(override val name: String) : RmpTransport {
    override val maxPayloadBytes: Int = 1_000_000
    var peer: LoopbackTransport? = null
    private var onReceive: ((ByteArray) -> Unit)? = null

    override fun start(onReceive: (ByteArray) -> Unit) {
        this.onReceive = onReceive
    }

    override fun stop() {
        onReceive = null
    }

    override fun broadcast(data: ByteArray): Boolean {
        val target = peer ?: return false
        target.onReceive?.invoke(data) ?: return false
        return true
    }
}

class QuickstartTest {
    @Test
    fun `readme quickstart - beacons then encrypted text`() {
        val aliceWire = LoopbackTransport("alice-wire")
        val bobWire = LoopbackTransport("bob-wire")
        aliceWire.peer = bobWire
        bobWire.peer = aliceWire

        val alice = MeshNode(Identity.generate("alice"), listOf(aliceWire))
        val bob = MeshNode(Identity.generate("bob"), listOf(bobWire))

        // Signed presence beacons teach each node the other's X25519
        // key, so the text below is encrypted end to end.
        alice.sendBeacon()
        bob.sendBeacon()

        alice.sendText(bob.nodeId, "hello from alice")
        assertEquals(1, bob.inbox.size)
        assertEquals("hello from alice", bob.decryptText(bob.inbox[0]))

        alice.stop()
        bob.stop()
    }
}
