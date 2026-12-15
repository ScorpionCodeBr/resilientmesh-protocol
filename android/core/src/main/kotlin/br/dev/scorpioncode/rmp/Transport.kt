package br.dev.scorpioncode.rmp

/**
 * A transport is "the radio" frames travel on.
 *
 * This is the same abstraction as the Python `TransportProfile` /
 * simulated medium (see `rmp/transports.py` and SPEC section 6), but
 * for real radios: a transport broadcasts raw frames to every peer in
 * range and delivers received frames to [onReceive]. It knows nothing
 * about packets, fragments, ACKs or beacons — the [MeshNode] decides
 * what to send and what a received frame means.
 *
 * Contract (both transports must honor it):
 * - [broadcast] sends [data] to all peers in range. It returns the
 *   best-effort result; delivery is never guaranteed.
 * - Frames are delivered to [onReceive] exactly as received (the
 *   transport must not alter bytes). Frames larger than
 *   [maxPayloadBytes] are refused by the caller, never silently cut.
 * - [start] begins advertising/scanning/listening; [stop] releases
 *   every radio resource (advertiser, scanner, sockets, threads).
 * - All callbacks happen off the UI thread; implementations must be
 *   thread-safe.
 */
interface RmpTransport {
    /** Human-readable name: "ble" or "wifi-direct". */
    val name: String

    /** Largest single frame this transport accepts (BLE 512, Wi-Fi Direct ~1 MB). */
    val maxPayloadBytes: Int

    /** Start the radio (advertise/scan/listen). Calls [onReceive] for each frame. */
    fun start(onReceive: (ByteArray) -> Unit)

    /**
     * Start the radio with a sender-aware callback: [onReceive] gets
     * each frame plus who sent it, when the transport knows it
     * (v0.7, routed ACKs — the node records which neighbor first
     * sent it each fragment, so ACKs route back along the
     * fragments' return path instead of flooding). What the sender
     * string means depends on [reportsPeerHandles]: a node_id for a
     * transport that knows node identities (the simulated medium /
     * test fakes, like the Python reference), or an opaque peer
     * handle — a radio address — for a real radio, which knows the
     * immediate peer but no node_id. The default implementation
     * delegates to [start] with a null sender: a transport that
     * cannot report senders behaves exactly as before, and ACKs
     * flood there (see SPEC 6.6).
     */
    fun startWithSender(onReceive: (ByteArray, String?) -> Unit) {
        start { data -> onReceive(data, null) }
    }

    /** Stop the radio and release every resource. Safe to call twice. */
    fun stop()

    /**
     * True when a [start] that throws still leaves this transport
     * armed: it keeps the receive callback, retries the start by
     * itself (the Android radios retry on the beacon-round
     * broadcast and when the radio is switched back on), and only
     * [stop] disarms it. The caller must therefore NOT stop such a
     * transport just because its first start failed — stopping it
     * is exactly what used to kill a radio that failed its first
     * start (Bluetooth off, a permission denied) for the rest of
     * the run, even after the cause was fixed, while a radio that
     * failed a later restart recovered on its own. A caller that
     * abandons the node entirely must still [stop] it.
     */
    val retriesFailedStart: Boolean
        get() = false

    /**
     * Broadcast [data] to all peers in range.
     * Returns true when the frame was handed to the radio; false when
     * it was refused (too large, radio off, no peers). "Handed to the
     * radio" is not "delivered" — delivery is never guaranteed.
     */
    fun broadcast(data: ByteArray): Boolean

    /**
     * True when this transport can address one peer directly by
     * node_id (v0.7, distance-vector routing). A transport that
     * cannot — the default — sends [unicast] as a broadcast
     * instead, and the node counts the delivery as a broadcast
     * (all neighbors). Real radios do not set this: they address
     * peers by handle instead (see [reportsPeerHandles]).
     */
    val supportsUnicast: Boolean
        get() = false

    /**
     * Send [data] to one peer only, addressed by node_id (v0.7:
     * a routed packet goes to its next hop, not to everyone in
     * range). Returns true when the frame was handed to the radio
     * for that peer. The default implementation broadcasts (see
     * [supportsUnicast]).
     */
    fun unicast(data: ByteArray, targetNodeId: String): Boolean = broadcast(data)

    /**
     * True when the sender string in [startWithSender] is an opaque
     * peer handle (a radio address: a BLE device address, a socket
     * peer) rather than a node_id, and [unicastToPeer] can address
     * that handle directly. The transport stays frame-agnostic: it
     * never learns which node_id a handle belongs to. The node
     * binds handle to node_id itself, and only from a verified
     * presence beacon that arrived on that handle, so a forged
     * frame cannot plant a binding (see MeshNode and SPEC 6.6).
     */
    val reportsPeerHandles: Boolean
        get() = false

    /**
     * Send [data] to the one peer named by [peerHandle] — a handle
     * this transport previously reported as a sender — and to
     * nobody else. Returns true when the frame was handed to the
     * radio for that peer; false when no such peer is currently
     * reachable on this transport (no link, no socket, frame too
     * large for that link), so the node falls back to flooding.
     * Only meaningful when [reportsPeerHandles] is true; the
     * default refuses.
     */
    fun unicastToPeer(data: ByteArray, peerHandle: String): Boolean = false
}
