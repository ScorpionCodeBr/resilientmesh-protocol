// ResilientMesh Protocol (RMP) — v0.6: transport manager.
//
// Owns one BleTransport and one WifiDirectTransport and presents them
// as a single radio to the protocol layer (the MeshNode in :core).
// The manager imports only the transport classes in this module and
// the `RmpTransport` interface from :core — it never touches core
// internals, and it performs no deduplication: a frame that arrives
// on both radios is delivered twice on purpose, because dedup belongs
// to the protocol layer (the Python node already dedups by packet id).
//
// Compiles (assembleDebug verified 2026-12-08) but has not run on a
// real phone yet. See android/app/Battery.md before
// any claim is made.
package br.dev.scorpioncode.rmp.transport

import android.content.Context
import android.util.Log

/**
 * Owns the BLE and Wi-Fi Direct transports as one radio.
 *
 * @param context Any context; the application context is kept, so
 *   passing an Activity does not leak it.
 * @param onError Best-effort error sink, forwarded to both
 *   transports with the reporting radio's name ("ble" or
 *   "wifi-direct") and the subsystem that failed. Failures that
 *   happen after [start] (a radio died, a group dropped) are
 *   reported here instead of being swallowed. Both tags matter:
 *   the radios — and the subsystems inside each radio — fail and
 *   recover independently, so a recovery on one must never clear
 *   another's still-standing warning (see MeshService).
 * @param onStatus Recovery sink, likewise tagged with the radio
 *   and subsystem that recovered.
 */
class TransportManager(
    context: Context,
    private val onError: (String, String, String) -> Unit =
        { _, _, msg -> Log.e(TAG, msg) },
    onStatus: (String, String, String) -> Unit =
        { _, _, msg -> Log.i(TAG, msg) },
) {
    private val appContext: Context = context.applicationContext

    /** BLE transport: short range, low power, frames up to 512 bytes. */
    val ble: BleTransport = BleTransport(
        appContext,
        onError = { subsystem, msg -> onError("ble", subsystem, msg) },
        onStatus = { subsystem, msg -> onStatus("ble", subsystem, msg) },
    )

    /** Wi-Fi Direct transport: longer range, faster, frames up to 1 MB. */
    val wifiDirect: WifiDirectTransport = WifiDirectTransport(
        appContext,
        onError = { subsystem, msg ->
            onError("wifi-direct", subsystem, msg)
        },
        onStatus = { subsystem, msg ->
            onStatus("wifi-direct", subsystem, msg)
        },
    )

    @Volatile
    private var running = false

    /**
     * Starts both radios. [onFrame] receives every frame from either
     * radio, tagged with the transport that delivered it ("ble" or
     * "wifi-direct") so the protocol layer can tell them apart (for
     * logging, metrics, and per-radio policy).
     *
     * A transport that cannot start (Bluetooth off, Wi-Fi Direct
     * unavailable, permissions missing) throws from its own start()
     * — see [start] failure handling below. The manager does NOT
     * catch those exceptions: a radio that cannot start must be a
     * loud, visible failure, not a mesh that silently runs on one
     * radio while the user believes both work. The caller (the mesh
     * foreground service) catches the exception, reports it, and
     * decides whether to run degraded on the surviving radio.
     */
    fun start(onFrame: (frame: ByteArray, transportName: String) -> Unit) {
        if (running) return
        // Each transport is started with a callback that tags the
        // frame with its name. Both callbacks run off the UI thread
        // (BLE binder threads, socket threads), as the RmpTransport
        // contract requires.
        ble.start { frame -> onFrame(frame, ble.name) }
        try {
            wifiDirect.start { frame -> onFrame(frame, wifiDirect.name) }
        } catch (e: RuntimeException) {
            // Wi-Fi Direct failed after BLE already started. BLE
            // keeps running; the error is rethrown so the caller
            // knows the mesh is degraded instead of discovering it
            // from missing frames.
            onError(
                "wifi-direct",
                "wifi",
                "Wi-Fi Direct failed to start; continuing on BLE only: ${e.message}",
            )
            throw e
        }
        running = true
    }

    /**
     * Stops both radios and releases every radio resource (advertiser,
     * scanner, GATT server/clients, group, sockets, threads). Safe to
     * call twice and safe to call when never started. Each transport's
     * stop() is attempted even if the other one throws, so a broken
     * radio cannot leave the other one running.
     */
    fun stop() {
        if (!running) {
            // Still stop both transports: start() may have thrown
            // halfway through, leaving BLE running.
            runCatching { ble.stop() }
            runCatching { wifiDirect.stop() }
            return
        }
        running = false
        runCatching { ble.stop() }
        runCatching { wifiDirect.stop() }
    }

    /**
     * Broadcasts [data] to all peers in range. Returns true when the
     * frame was handed to at least one radio; false when it was
     * refused everywhere. "Handed to a radio" is not "delivered".
     *
     * Routing rule (deliberate, and the protocol layer relies on it):
     * - Frames larger than [BleTransport.maxPayloadBytes] (512 bytes)
     *   go to Wi-Fi Direct ONLY. BLE cannot carry them: a GATT
     *   characteristic value is at most 512 bytes, and the scan
     *   response fits 10. Sending them to BLE would either fail or
     *   silently truncate, so they are not attempted there.
     * - Frames of 512 bytes or fewer go to BLE FIRST (cheaper radio,
     *   no group needed, works the moment a peer is in range), and
     *   to Wi-Fi Direct as a fallback when BLE refuses the frame
     *   (no peers connected, Bluetooth busy). Both radios may deliver
     *   the same frame to a peer that has both — dedup is the
     *   protocol layer's job, not this manager's.
     */
    fun broadcast(data: ByteArray): Boolean {
        if (data.size > ble.maxPayloadBytes) {
            // Large frame: Wi-Fi Direct only (see routing rule above).
            return runCatching { wifiDirect.broadcast(data) }.getOrDefault(false)
        }
        // Small frame: BLE first, Wi-Fi Direct as fallback. A radio
        // that throws (permission revoked, stack died) counts as a
        // refusal, never as a reason to skip the surviving radio.
        if (runCatching { ble.broadcast(data) }.getOrDefault(false)) return true
        return runCatching { wifiDirect.broadcast(data) }.getOrDefault(false)
    }

    /**
     * Runtime permissions both radios need on this device (BLE's plus
     * Wi-Fi Direct's, de-duplicated). The UI requests these before
     * calling [start]; each transport also re-checks its own set and
     * throws SecurityException if anything is missing.
     */
    fun requiredPermissions(): List<String> =
        (ble.requiredPermissions() + wifiDirect.requiredPermissions()).distinct()

    /**
     * True when every permission in [requiredPermissions] is granted
     * on this device. Note this checks the grant, not the radio state:
     * permissions granted + Bluetooth off still fails loudly in
     * [start], by design.
     */
    fun hasRequiredPermissions(): Boolean =
        ble.hasRequiredPermissions() && wifiDirect.hasRequiredPermissions()

    /**
     * True when at least one radio holds every permission it needs.
     * The UI's permission gate uses this, not [hasRequiredPermissions]:
     * denying one radio's permission (location on Android 12, nearby
     * Wi-Fi on Android 13+) must not block the whole mesh when the
     * other radio can still run — the node starts degraded on the
     * surviving radio and names the failed one, the same rule a radio
     * that fails to start already follows. Only when neither radio
     * can start is the start refused outright.
     */
    fun hasAnyRadioPermissions(): Boolean =
        ble.hasRequiredPermissions() || wifiDirect.hasRequiredPermissions()

    /**
     * One-line status snapshot for the UI / logs. "started" means
     * start() was called, not that both radios are healthy — a radio
     * can die after start, in which case [onError] was already called
     * with the reason.
     */
    fun status(): String {
        val radios = listOf(
            "${ble.name}=${if (running) "started" else "stopped"}",
            "${wifiDirect.name}=${if (running) "started" else "stopped"}",
        )
        return "TransportManager(running=$running, ${radios.joinToString(", ")})"
    }

    companion object {
        private const val TAG = "RmpTransports"
    }
}
