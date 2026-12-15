// ResilientMesh Protocol (RMP) — v0.6: real BLE transport.
//
// Implements the core `RmpTransport` interface (see
// android/core/.../rmp/Transport.kt) over real Bluetooth Low Energy.
// The transport knows nothing about packets, fragments, ACKs or
// beacons — it moves raw frames and delivers received frames unchanged.
//
// Design (three channels, because one BLE channel cannot do it all):
//   1. Advertising: the phone advertises the RMP service UUID so peers
//      can discover it. A BLE advertisement is at most 31 bytes, so it
//      can never carry a full frame.
//   2. Scan response: tiny frames (<= 13 bytes, e.g. presence beacons)
//      ride as service data in the scan response. Anything larger
//      cannot fit and is never sent this way.
//   3. GATT: full frames (up to 512 bytes) travel over a GATT service
//      with one characteristic. This phone is both a GATT server
//      (peripheral: peers connect and write frames to us, and subscribe
//      to notifications) and a GATT client (central: we connect to peers
//      we scan and write frames to them).
//
// Compiles (assembleDebug verified 2026-12-08) but has not run on a
// real phone yet. See the VERIFY IN ANDROID STUDIO
// comments and android/app/Battery.md before any claim is made.
package br.dev.scorpioncode.rmp.transport

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelUuid
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import br.dev.scorpioncode.rmp.RmpTransport
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * BLE transport for RMP.
 *
 * @param context Any context; the application context is kept, so
 *   passing an Activity does not leak it.
 * @param onError Best-effort error sink, tagged with the subsystem
 *   that failed ("bluetooth", "advertising", "scan", "gatt-server",
 *   "link", "frame"). The [RmpTransport] interface has no error
 *   callback, so failures that happen after [start] (advertising
 *   dropped, a GATT link died) are reported here instead of being
 *   swallowed. The tag matters: the subsystems fail and recover
 *   independently, so a recovery reported through [onStatus] must
 *   clear only its own subsystem's warning in the service — with
 *   one warning per radio, the scan restarting erased a standing
 *   advertising failure and the status line read healthy while
 *   this phone was invisible to discovery. Defaults to logging.
 * @param onStatus Recovery sink, tagged with the subsystem that
 *   recovered, for the same reason.
 */
class BleTransport(
    context: Context,
    private val onError: (String, String) -> Unit = { _, msg -> Log.e(TAG, msg) },
    private val onStatus: (String, String) -> Unit = { _, msg -> Log.i(TAG, msg) },
) : RmpTransport {

    override val name: String = "ble"

    /**
     * Largest single frame this transport accepts.
     * 512 is the GATT maximum attribute length (Bluetooth Core Spec,
     * Vol 3, Part F, 3.2.9); a characteristic value can never exceed it.
     * Note a single ATT write is further limited to the negotiated
     * MTU minus 3 bytes — see [broadcast] and [requestMtu].
     */
    override val maxPayloadBytes: Int = 512

    // A failed first start stays armed and retries (see start()):
    // the node must not stop this transport for failing to start
    // while the other radio carries the mesh.
    override val retriesFailedStart: Boolean = true

    // Sender strings are peer handles — the immediate peer's
    // Bluetooth device address — never a node_id, which this
    // transport cannot know. The node binds handle to node_id
    // from a verified beacon and directs routed packets and ACKs
    // back through unicastToPeer (see Transport.kt, SPEC 6.6).
    override val reportsPeerHandles: Boolean = true

    private val appContext: Context = context.applicationContext
    private val bluetoothManager: BluetoothManager? =
        appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager?.adapter

    @Volatile
    private var onReceive: ((ByteArray, String?) -> Unit)? = null

    @Volatile
    private var running = false

    // True from start() until stop(): the transport is
    // wanted. Bluetooth being switched off stops the radio work but
    // keeps this set (and the state receiver registered), so turning
    // Bluetooth back on restarts BLE by itself. Without it, toggling
    // Bluetooth during a field test killed BLE for good while the
    // node and UI still claimed the mesh was running — the only
    // recovery was STOP/START, and nothing said so.
    @Volatile
    private var desiredRunning = false

    // A restart after Bluetooth came back that FAILED (permission
    // revoked while it was off, stack not ready): the STATE_ON
    // broadcast is an edge, not a level, so it never fires again
    // while Bluetooth stays on, and nothing else called
    // startInternal — one failed restart left BLE dead for the
    // rest of the test even after the tester fixed the cause,
    // with STOP/START (which erases queued messages) the only
    // way back. broadcast() now retries a failed restart, spaced
    // [RESTART_RETRY_MS] like the other beacon-round retries;
    // the flag is set only by a failed restart attempt, so a
    // radio that is simply off is never hammered, and switching
    // Bluetooth off again clears it (the next STATE_ON owns the
    // restart). Guarded by synchronized(restartLock): the
    // receiver runs on the main thread, broadcast() on the
    // beacon/send/relay threads, and two rival startInternal
    // calls would leave one worker/advertiser overwritten.
    // Inference from the code, not a phone measurement.
    private val restartLock = Any()
    @Volatile
    private var restartFailed = false
    private var lastRestartAttemptMs = 0L
    private var lastRestartError: String? = null

    @Volatile
    private var receiverRegistered = false

    // Duty-cycle clock. BLE scanning is the hungriest radio job here,
    // so scanning runs in bursts instead of continuously.
    private var workerThread: HandlerThread? = null
    private var worker: Handler? = null

    // True while the last scan window failed to start — startScan
    // threw, or the stack reported the failure asynchronously
    // through onScanFailed — and a retry is pending (see
    // startScanWindow): the first window that starts cleanly after
    // it reports recovery, so the error the failure put on the
    // status screen does not outlive its cause.
    @Volatile
    private var scanStartFailed = false

    // Advertising failure state (see startAdvertising /
    // advertisingFailed): a transient advertise failure used
    // to be permanent — reported once, never retried, and
    // startAdvertising is otherwise only called at start (real
    // beacon frames are far larger than the scan-response path
    // that re-issues it), so this phone stayed invisible to BLE
    // discovery until STOP/START while scanning and the GATT
    // server kept the mesh looking alive. Attempts are bounded
    // and spaced; exhausting them pauses until the next
    // broadcast restarts the chain (see advertisePaused), so a
    // phone that truly cannot advertise retries at most once
    // per beacon round instead of hammering the stack.
    @Volatile
    private var advertiseFailed = false
    private val advertiseAttempts = AtomicInteger(0)
    private val advertiseRetryScheduled = AtomicBoolean(false)
    // True when the bounded retry chain exhausted its attempts
    // while advertising was still down. Exhausting the attempts
    // used to be a death: nothing else ever calls
    // startAdvertising again (real beacon frames are far larger
    // than the scan-response path that re-issues it), so a
    // transient cause lasting longer than the ~2.5 minutes of
    // retries — another app owning the advertiser, too many
    // advertisers — left this phone invisible to BLE discovery
    // until STOP/START, which erases the queued messages. It is
    // now a pause, like every Wi-Fi Direct chain: the next
    // broadcast (the beacon round guarantees one every ~30 s)
    // restarts advertising with a fresh attempt budget. The flag
    // (not the attempt counter) is what broadcast() checks, and
    // claiming it with compareAndSet keeps a burst of broadcasts
    // from issuing rival restarts.
    private val advertisePaused = AtomicBoolean(false)
    // The beacon bytes the next (re)start of advertising must
    // carry, kept separately from lastBeacon (what was actually
    // issued): a failed attempt must not mark its beacon as
    // announced, or broadcast() would report the scan-response
    // path handed off for an advertisement that never ran.
    @Volatile
    private var desiredBeacon: ByteArray? = null

    // Which advertising / scan generation may act through its
    // callback. Both callbacks are asynchronous and name nothing
    // that identifies the start they answer, so with one shared
    // callback object a report from an advertisement or scan
    // window a Bluetooth toggle, STOP or beacon-change restart
    // already replaced was indistinguishable from the
    // replacement's own once the restart made `running` true
    // again — the running guard alone cannot tell them apart. A
    // stale advertising failure marked the healthy new
    // advertisement failed, cleared its beacon and burned a
    // retry attempt (a stale permanent-cause failure reported
    // advertising dead with no retry at all); a stale success
    // cleared the new advertisement's failure flag and attempt
    // budget before its own answer arrived; a stale scan
    // failure wrote a scan warning beside a working window,
    // and a stale scan result delivered a dead window's beacon
    // and connected to a peer it had seen. Each issued start
    // therefore gets its own callback carrying its generation,
    // current only once the start is issued and invalidated on
    // stop, on failure and (scan) when the window closes; only
    // the current generation acts. Guarded by the matching
    // lock, which also serializes issuing a start against
    // invalidating it in stopInternal. Inference from the
    // advertiser/scanner contracts, not a phone measurement.
    private val advertiseLock = Any()
    private var nextAdvertiseGeneration = 0
    private var currentAdvertiseGeneration = 0
    private var currentAdvertiseCallback: AdvertiseCallback? = null
    private val scanLock = Any()
    private var nextScanGeneration = 0
    private var currentScanGeneration = 0
    private var currentScanCallback: ScanCallback? = null

    /** True while [generation] is the live advertisement's. */
    private fun isCurrentAdvertiseGeneration(generation: Int): Boolean =
        synchronized(advertiseLock) {
            running && generation != 0 &&
                generation == currentAdvertiseGeneration
        }

    /** True while [generation] is the live scan window's. */
    private fun isCurrentScanGeneration(generation: Int): Boolean =
        synchronized(scanLock) {
            running && generation != 0 &&
                generation == currentScanGeneration
        }

    // Peers we connected to as a GATT client (central), keyed by
    // address. Each link owns the queue of GATT operations for that
    // connection (see ClientLink): the Android GATT client allows
    // only ONE outstanding operation per connection, so frames must
    // be written one at a time, each waiting for the previous
    // write's callback. Firing writes back-to-back — which is what
    // broadcast() used to do, and the beacon thread guarantees it
    // every round (beacon, then route updates immediately after) —
    // makes Android refuse every write after the first, silently
    // dropping those frames on the BLE path.
    private val clientLinks = ConcurrentHashMap<String, ClientLink>()
    // Negotiated ATT MTU per connected peer; default 23 until
    // onMtuChanged reports the real value.
    private val peerMtu = ConcurrentHashMap<String, Int>()
    // Peers subscribed to our GATT server characteristic (peripheral).
    private val subscribers = ConcurrentHashMap<String, BluetoothDevice>()
    // Negotiated ATT MTU per subscriber, reported by the server
    // callback's onMtuChanged when the peer (our own client code on
    // the other phone) requests a larger MTU. Default 23 until then:
    // a notification larger than MTU - 3 is truncated by the stack,
    // so broadcast() refuses frames that do not fit instead of
    // handing the peer a cut-off frame it must drop as corrupt.
    private val serverMtu = ConcurrentHashMap<String, Int>()
    // Outgoing notifications, one in flight at a time across ALL
    // subscribers: onNotificationSent is the signal that the stack
    // is ready for the next one, and before API 33 every
    // notification reads the same shared characteristic value, so
    // two notifications in flight could also overwrite each other.
    // Guarded by synchronized(notifyQueue).
    private val notifyQueue = ArrayDeque<NotifyOp>()
    private var notifyInFlight = false
    private var notifyInFlightAddress: String? = null
    // The exact notification in flight, for the timeout in
    // drainNotifyQueue: onNotificationSent is the
    // only normal release, so a callback that never arrives (peer
    // vanished without a disconnect callback, stack wedged) held
    // notifyInFlight forever and every later notification to every
    // subscriber queued behind a dead one while broadcast() kept
    // reporting frames handed off. Identity, not just address: a
    // late timeout for one notification must not release the next
    // notification to the same peer.
    private var notifyInFlightOp: NotifyOp? = null

    private var gattServer: BluetoothGattServer? = null
    private var serverCharacteristic: BluetoothGattCharacteristic? = null

    // The service object handed to the current server's addService.
    // onServiceAdded is asynchronous and the callback object is
    // shared across server generations, so the service identity is
    // the only thing that tells a current answer from a stale one:
    // a failure for a server closed by a Bluetooth toggle (or STOP)
    // can arrive after the restart opened a new server, and acting
    // on it closed the healthy new server, cleared its subscribers
    // and wrote a gatt-server warning beside a radio that had just
    // recovered; a stale success likewise cleared the new server's
    // failure flag before its own answer arrived. Guarded by
    // synchronized(gattServerLock), like the fields it identifies.
    // Inference from the GATT server contract, not a phone
    // measurement.
    private var serverService: BluetoothGattService? = null

    // Which server generation may act through the server callback.
    // The service identity above only identifies onServiceAdded:
    // every other server callback (disconnect, MTU, notification
    // sent, characteristic/descriptor writes) names only the peer
    // device, so with one shared callback object a report from a
    // server a Bluetooth toggle or STOP already closed was
    // indistinguishable from the new server's own once the restart
    // made `running` true again — a stale disconnect removed the
    // peer that had just re-subscribed to the new server (and its
    // MTU and queued notifications), so notifications to it stopped
    // while it believed itself subscribed and never re-subscribed;
    // a stale MTU or descriptor write repopulated the maps
    // stopInternal cleared with a dead link's values; a stale
    // notification-sent released the new server's in-flight
    // notification to the same peer. Each opened server therefore
    // gets its own callback carrying its generation, and only the
    // current generation acts. Guarded by
    // synchronized(gattServerLock), like serverService.
    // Inference from the GATT server contract, not a phone
    // measurement.
    private var nextServerGeneration = 0
    private var currentServerGeneration = 0

    /** True while [generation] is the live GATT server's. */
    private fun isCurrentServerGeneration(generation: Int): Boolean =
        synchronized(gattServerLock) {
            running && generation != 0 &&
                generation == currentServerGeneration &&
                gattServer != null
        }

    // GATT server failure state (see startGattServer): opening the
    // server used to be the one start step with no retry and no
    // lasting report — openGattServer returning null was reported
    // once through onError during MeshNode construction, where the
    // service then overwrote lastError with its degraded-start
    // warning (empty when every transport "started"), a null
    // BluetoothManager returned silently, addService's result was
    // ignored, and nothing ever tried again. The phone advertised
    // and scanned and could write to peers as a client, but no peer
    // could write or subscribe to it — BLE half-dead for the whole
    // test with a healthy status line. A failed open now retries
    // from broadcast() (the beacon round guarantees one every
    // ~30 s), spaced like the advertising retry, and a server that
    // comes back clears the stale error through onStatus.
    // Guarded by synchronized(gattServerLock): broadcast() runs on
    // the beacon, send and relay threads at once.
    private val gattServerLock = Any()
    @Volatile
    private var gattServerFailed = false
    private var lastGattServerAttemptMs = 0L

    // Last beacon bytes placed in the scan response, so advertising is
    // only restarted when the beacon actually changes.
    private var lastBeacon: ByteArray? = null

    private val bluetoothOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(
                BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR
            )
            if (state == BluetoothAdapter.STATE_OFF &&
                (running || restartFailed)
            ) {
                // The radio vanished under us. Stop the radio work
                // cleanly instead of spinning on dead APIs, but stay
                // desired (receiver kept registered): STATE_ON below
                // restarts BLE without the user touching the app.
                // Also when a restart had already failed and
                // Bluetooth goes off again before the broadcast
                // retry succeeds: the retry pauses with the radio
                // (clearing restartFailed) instead of attempting
                // starts against a radio that is off, and the
                // paused warning supersedes the restart error.
                synchronized(restartLock) {
                    restartFailed = false
                    lastRestartError = null
                    onError(
                        "bluetooth",
                        "Bluetooth was turned off; BLE transport paused " +
                            "until Bluetooth is turned back on."
                    )
                    stopInternal()
                }
            } else if (state == BluetoothAdapter.STATE_ON &&
                desiredRunning && !running
            ) {
                attemptRestart(retry = false)
            }
        }
    }

    /**
     * Restart BLE after Bluetooth came back, or retry a restart
     * that already failed once (see [restartFailed]). The retry
     * path is driven by broadcast() — the beacon round guarantees
     * one every ~30 s even while this radio is down, because the
     * node broadcasts on every transport — and is spaced
     * [RESTART_RETRY_MS] so send bursts do not hammer a refusing
     * stack. A repeated failure with the same message is not
     * re-reported: the whole-radio warning already stands, and
     * re-reporting it every round would supersede subsystem
     * warnings a partial restart just raised. A STOP landing
     * mid-start wins: desiredRunning is re-checked after
     * startInternal, and a start nobody wants anymore is stopped
     * again instead of resurrecting a stopped mesh. Reports go
     * out after the lock, like the other error paths.
     */
    private fun attemptRestart(retry: Boolean) {
        var report: (() -> Unit)? = null
        synchronized(restartLock) {
            if (running || !desiredRunning) return
            val now = SystemClock.elapsedRealtime()
            if (retry &&
                (!restartFailed ||
                    now - lastRestartAttemptMs < RESTART_RETRY_MS)
            ) {
                return
            }
            lastRestartAttemptMs = now
            try {
                startInternal()
                if (!desiredRunning) {
                    stopInternal()
                    return
                }
                restartFailed = false
                lastRestartError = null
                report = {
                    onStatus(
                        "bluetooth",
                        "BLE transport restarted.",
                    )
                }
            } catch (e: Exception) {
                stopInternal()
                if (!desiredRunning) return
                restartFailed = true
                val message = "BLE transport could not restart: " +
                    "${e.message}; retrying every " +
                    "${RESTART_RETRY_MS / 1000} s while the mesh " +
                    "runs — fix the cause and BLE recovers " +
                    "without STOP/START."
                if (message != lastRestartError) {
                    lastRestartError = message
                    report = { onError("bluetooth", message) }
                }
            }
        }
        report?.invoke()
    }

    // One callback per issued advertising start, carrying that
    // start's generation (see currentAdvertiseGeneration): only
    // the current generation's reports may act.
    private fun advertiseCallback(
        generation: Int,
    ): AdvertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
            // A success arriving after Bluetooth was switched off
            // (or the mesh stopped) describes an advertisement
            // that no longer exists: acting on it would clear the
            // failure flag and warning of whatever came next.
            // The same holds for a success from an advertisement
            // a restart already replaced, arriving once `running`
            // is true again. The restart re-issues advertising
            // and its own callback reports the outcome. Inference
            // from the advertiser contract, not a phone
            // measurement.
            if (!isCurrentAdvertiseGeneration(generation)) return
            Log.i(TAG, "BLE advertising started.")
            if (advertiseFailed) {
                // Recovery clears the stale error, like the scan
                // restart does: a warning that outlives its cause
                // reads as a failed test on the status screen.
                advertiseFailed = false
                advertiseAttempts.set(0)
                advertisePaused.set(false)
                onStatus("advertising", "BLE advertising restarted.")
            } else {
                advertiseAttempts.set(0)
                advertisePaused.set(false)
            }
        }

        override fun onStartFailure(errorCode: Int) {
            val reason = when (errorCode) {
                ADVERTISE_FAILED_ALREADY_STARTED -> "already started"
                ADVERTISE_FAILED_DATA_TOO_LARGE -> "advertise data too large"
                ADVERTISE_FAILED_FEATURE_UNSUPPORTED -> "advertising unsupported"
                ADVERTISE_FAILED_INTERNAL_ERROR -> "internal error"
                ADVERTISE_FAILED_TOO_MANY_ADVERTISERS -> "too many advertisers"
                else -> "unknown error $errorCode"
            }
            // Transient causes (another app momentarily owning
            // the advertiser, a stack internal error, a stop that
            // had not taken effect yet) get a bounded, spaced
            // retry: without one this phone is invisible to BLE
            // discovery for the rest of the test, because nothing
            // else ever calls startAdvertising again. Permanent
            // causes (data too large, feature unsupported) are
            // reported loudly and not retried — retrying those
            // would only burn battery. Inference from the
            // advertiser contract, not a phone measurement.
            val retryable = errorCode != ADVERTISE_FAILED_DATA_TOO_LARGE &&
                errorCode != ADVERTISE_FAILED_FEATURE_UNSUPPORTED
            advertisingFailed(
                "BLE advertising failed: $reason.", retryable, generation,
            )
        }
    }

    /**
     * Record one advertising failure and, for a transient cause,
     * schedule the bounded retry. [lastBeacon] is cleared so
     * broadcast() never claims the scan-response path for an
     * advertisement that is not running.
     *
     * A failure reported while the transport is not running is
     * dropped, not recorded: the advertise callback is
     * asynchronous, so a failure from before Bluetooth was
     * switched off can arrive after the whole-radio warning
     * already superseded this radio's subsystem warnings — and
     * nothing would ever clear the fresh advertising warning it
     * wrote, because the restart resets [advertiseFailed], so
     * the successful re-advertise reports no recovery. A
     * recovered radio recorded as broken for the rest of the
     * test (the same hole the Wi-Fi Direct channel listener
     * and the GATT service-added callback already guard). A
     * subsystem still broken after the restart re-reports
     * itself then. A failure naming a [generation] that is no
     * longer current is dropped the same way: it describes an
     * advertisement a restart already replaced, and acting on
     * it would mark the healthy replacement failed. The
     * current generation is claimed (invalidated) here, so a
     * duplicate failure for the same dead advertisement is
     * dropped instead of burning another retry attempt.
     * Synchronous reports with no advertiser to issue on name
     * no generation and claim nothing: advertising is already
     * down on those paths (the failure that scheduled the
     * retry or pause claimed its generation), and claiming
     * whatever stands could silence a live advertisement's
     * callback. A throwing start names its own generation.
     * Inference from the code, not a phone measurement.
     */
    private fun advertisingFailed(
        message: String,
        retryable: Boolean,
        generation: Int? = null,
    ) {
        synchronized(advertiseLock) {
            if (!running) return
            if (generation != null) {
                if (generation != currentAdvertiseGeneration) return
                currentAdvertiseGeneration = 0
                currentAdvertiseCallback = null
            }
        }
        advertiseFailed = true
        lastBeacon = null
        if (!retryable) {
            onError("advertising", message)
            return
        }
        // Paused after exhausting the attempts: the next
        // broadcast owns the restart (see broadcast), so a late
        // failure report for the same episode must neither burn
        // another attempt nor repeat the pause message.
        if (advertisePaused.get()) return
        if (!advertiseRetryScheduled.compareAndSet(false, true)) {
            onError("advertising", message)
            return
        }
        val attempt = advertiseAttempts.incrementAndGet()
        if (attempt > MAX_ADVERTISE_ATTEMPTS) {
            advertiseRetryScheduled.set(false)
            advertisePaused.set(true)
            onError(
                "advertising",
                "$message Pausing after $MAX_ADVERTISE_ATTEMPTS " +
                    "retries; the next beacon round will try again."
            )
            return
        }
        onError(
            "advertising",
            "$message Retrying in ${ADVERTISE_RETRY_MS / 1000} s " +
                "(attempt $attempt)."
        )
        val posted = worker?.postDelayed(
            {
                advertiseRetryScheduled.set(false)
                if (!running) return@postDelayed
                val advertiser = adapter?.bluetoothLeAdvertiser
                if (advertiser == null) {
                    advertisingFailed(
                        "BLE advertising could not restart: " +
                            "advertiser unavailable.",
                        retryable = true,
                    )
                } else {
                    startAdvertising(advertiser, desiredBeacon)
                }
            },
            ADVERTISE_RETRY_MS,
        )
        // A refused post (worker looper quitting) must not leave
        // the guard claimed: every later failure would skip its
        // retry and advertising would stay dead.
        if (posted != true) advertiseRetryScheduled.set(false)
    }

    /**
     * Hand one received frame to the protocol layer. A throw from
     * that layer must drop this frame, never take the radio callback
     * down with it: unguarded, the throw escaped the scan callback
     * before connectAsClient ran (the peer was seen and never
     * connected to), escaped the GATT write request before
     * sendResponse ran (the peer's write waited for a response that
     * never came, stalling its queue), and escaped the notification
     * callbacks on binder threads, where an unhandled exception can
     * kill the process mid-test. The frame is dropped and reported;
     * the next frame, the connection attempt and the write response
     * all still happen. Inference from the callback contracts, not a
     * phone measurement.
     */
    // True while a dropped-frame warning stands: the next frame
    // the protocol layer handles cleanly clears it, so a one-off
    // throw does not warn for the rest of the test now that
    // recoveries clear only their own subsystem.
    @Volatile
    private var frameWarningStanding = false

    // True while the standing "link" warning is a transient one —
    // a queued frame dropped after refused operations, a write or
    // notification that completed with a failure status, a
    // notification never confirmed. The only link recovery used
    // to be a fresh successful subscription (see
    // onDescriptorWrite), which a healthy link that simply stays
    // up never repeats: one dropped frame or one unconfirmed
    // notification warned on the status line for the rest of the
    // test while later frames flowed fine, so a recovered link
    // was recorded as broken. A transient warning now clears on
    // the next confirmed write or notification. Persistent link
    // limits — a granted MTU too small for full-size frames, a
    // failed or impossible subscription — do NOT set this flag:
    // a successful small write does not lift them, and clearing
    // them would hide exactly the limit the field test must
    // record; they still clear only on a full subscription.
    // Inference from the code, not a phone measurement.
    @Volatile
    private var transientLinkWarningStanding = false

    // The standing persistent link warning, if any. The service
    // keeps one warning slot per subsystem, so a transient link
    // failure reported after a persistent limit (the ordinary
    // order: subscription succeeds at a small MTU and names the
    // limit, then one write at range fails) overwrites the
    // persistent warning in that slot — and when the next
    // confirmed write cleared the transient warning, the slot
    // emptied and the status line read healthy for the rest of
    // the test while broadcast() still refused every frame over
    // the MTU payload for that peer. Nothing re-reports the
    // limit: its only reporter is the subscription callback,
    // which a healthy already-subscribed link never repeats.
    // The persistent message is therefore kept here and
    // restored when a transient warning clears; it is dropped
    // only where the limit is genuinely lifted — a full-size
    // subscription succeeding, or the transport stopping.
    // Inference from the code, not a phone measurement.
    @Volatile
    private var persistentLinkWarning: String? = null

    /**
     * Report a persistent link limit (see above): it replaces any
     * transient warning in the service, so the transient flag
     * must not let a later confirmed write clear it. Reports
     * while the transport is not running are dropped (see
     * advertisingFailed): a late link failure after Bluetooth
     * off would strand its warning beside the whole-radio one,
     * cleared only if a peer later subscribes or confirms.
     */
    private fun reportPersistentLinkError(message: String) {
        if (!running) return
        transientLinkWarningStanding = false
        persistentLinkWarning = message
        onError("link", message)
    }

    /** Report a transient link failure (see above). */
    private fun reportTransientLinkError(message: String) {
        if (!running) return
        transientLinkWarningStanding = true
        onError("link", message)
    }

    /**
     * A confirmed GATT operation proves frames flow again. When
     * a persistent limit stands underneath the transient
     * warning, restoring it (not claiming recovery) is the
     * honest report: the confirmed write lifted only the
     * transient failure, and the service's one slot must go
     * back to naming the limit (see persistentLinkWarning).
     */
    private fun clearTransientLinkWarning(proof: String) {
        if (!transientLinkWarningStanding) return
        transientLinkWarningStanding = false
        val persistent = persistentLinkWarning
        if (persistent != null) {
            onError("link", persistent)
        } else {
            onStatus("link", proof)
        }
    }

    private fun deliverFrame(frame: ByteArray, peerHandle: String?) {
        // A frame arriving after Bluetooth was switched off (or
        // the mesh stopped) is stale: delivering it would hand
        // the node traffic from a radio that is down, and a
        // handling failure would write a frame warning beside
        // the whole-radio one that superseded it.
        if (!running) return
        try {
            onReceive?.invoke(frame, peerHandle)
            if (frameWarningStanding) {
                frameWarningStanding = false
                onStatus("frame", "BLE frames are being handled again.")
            }
        } catch (e: Exception) {
            frameWarningStanding = true
            Log.w(TAG, "BLE frame dropped: protocol layer threw.", e)
            runCatching {
                onError(
                    "frame",
                    "A BLE frame was dropped because handling it " +
                        "failed (${e.message ?: e.toString()}); " +
                        "the radio stays up."
                )
            }
        }
    }

    // One callback per issued scan window, carrying that
    // window's generation (see currentScanGeneration): only
    // the current generation's reports may act.
    private fun scanCallback(generation: Int): ScanCallback =
        object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            // Late result after Bluetooth off / STOP, or from a
            // window the duty cycle already closed: the peer it
            // names belongs to a radio (or window) that is down
            // (see advertisingFailed). The next window re-sees a
            // peer still in range.
            if (!isCurrentScanGeneration(generation)) return
            val device = result.device ?: return
            // Tiny frames arrive in the scan response service data.
            val beacon = result.scanRecord?.getServiceData(SERVICE_PARCEL_UUID)
            if (beacon != null && beacon.isNotEmpty()) {
                deliverFrame(beacon.copyOf(), device.address)
            }
            // A peer advertising our service is a mesh peer: connect
            // as a GATT client so full frames can flow both ways.
            connectAsClient(device)
        }

        override fun onScanFailed(errorCode: Int) {
            // SCAN_FAILED_APPLICATION_REGISTRATION_FAILED (2) and
            // SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES (5) happen when
            // the scanner is exhausted; the duty-cycle timer will try
            // again on the next window instead of hammering the API.
            // Mark the failure like the throwing-startScan path
            // does: without the flag the next window started
            // cleanly and said nothing, so this warning stood on
            // the status screen for the rest of the test even
            // though scanning had recovered — a transient scanner
            // exhaustion recorded as a discovery failure.
            // A failure arriving after Bluetooth off / STOP is
            // dropped instead (see advertisingFailed): the
            // whole-radio warning is the record, and the restart
            // re-reports a scanner still broken. So is a failure
            // from a window a restart already replaced, arriving
            // once `running` is true again: it would write a
            // scan warning beside the working window, cleared
            // only by a later window's clean start. The current
            // generation is claimed here, so a duplicate failure
            // for the same dead window reports once; the duty
            // timer still stops this window's callback and opens
            // the next.
            synchronized(scanLock) {
                if (!running ||
                    generation != currentScanGeneration
                ) {
                    return
                }
                currentScanGeneration = 0
                currentScanCallback = null
            }
            scanStartFailed = true
            onError(
                "scan",
                "BLE scan failed with error code $errorCode; " +
                    "retrying on the next scan window.",
            )
        }
    }

    // One callback per opened server, carrying that server's
    // generation (see currentServerGeneration): only the current
    // generation's reports may act.
    private fun gattServerCallback(
        generation: Int,
    ): BluetoothGattServerCallback =
        object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            // addService only starts the addition; this callback is
            // the result. A failure here used to be invisible: the
            // server object existed, so broadcast() believed the
            // notification path was up, but peers discovering this
            // phone found no RMP service to write or subscribe to.
            // Close the half-open server so the broadcast retry in
            // startGattServer reopens it from scratch, and report
            // the reason. A success after a failure is the recovery
            // that clears the stale error. Only the current
            // server's service may answer, though: an answer for a
            // server a Bluetooth toggle or STOP already closed can
            // arrive after the restart opened a new one, and the
            // running check passes again by then — a stale failure
            // closed the healthy new server and a stale success
            // cleared its failure flag (see serverService).
            // Inference from the GATT server contract, not a phone
            // measurement.
            if (!running) return
            synchronized(gattServerLock) {
                if (service !== serverService) return
            }
            if (status == BluetoothGatt.GATT_SUCCESS) {
                // Re-check under the lock: a toggle landing between
                // the guard above and here replaced the server, and
                // this answer no longer describes it.
                val recovered = synchronized(gattServerLock) {
                    if (service !== serverService) return
                    val wasFailed = gattServerFailed
                    gattServerFailed = false
                    wasFailed
                }
                if (recovered) onStatus("gatt-server", "BLE GATT server restarted.")
                return
            }
            synchronized(gattServerLock) {
                if (service !== serverService) return
                gattServerFailed = true
                try {
                    gattServer?.close()
                } catch (_: Exception) {
                }
                gattServer = null
                serverCharacteristic = null
                serverService = null
                // This server is dead: its late disconnect/MTU/
                // write reports must not act on the replacement
                // the broadcast retry opens.
                currentServerGeneration = 0
            }
            subscribers.clear()
            serverMtu.clear()
            onError(
                "gatt-server",
                "BLE GATT service could not be added (status " +
                    "$status); peers cannot write or subscribe to " +
                    "this phone until it is retried on the next " +
                    "beacon round."
            )
        }

        override fun onConnectionStateChange(
            device: BluetoothDevice, status: Int, newState: Int
        ) {
            // A disconnect from a dead server generation must not
            // evict the same peer's fresh subscription to the new
            // server (see currentServerGeneration).
            if (!isCurrentServerGeneration(generation)) return
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                subscribers.remove(device.address)
                serverMtu.remove(device.address)
                // Queued notifications for a gone peer are dropped;
                // if the in-flight one was for this peer, its
                // onNotificationSent may never come, so release the
                // queue here instead of wedging every later
                // notification behind a dead connection.
                var released = false
                synchronized(notifyQueue) {
                    notifyQueue.removeAll { it.device.address == device.address }
                    if (notifyInFlightAddress == device.address) {
                        notifyInFlight = false
                        notifyInFlightAddress = null
                        notifyInFlightOp = null
                        released = true
                    }
                }
                if (released) drainNotifyQueue()
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            // The peer requested a larger MTU and the stack settled
            // on this value: notifications to this peer may now be
            // up to mtu - 3 bytes (see serverMtu). A late report
            // after Bluetooth off / STOP must not repopulate the
            // map stopInternal cleared: after a restart, broadcast
            // would trust a stale MTU the new link never granted
            // and hand the stack frames it truncates. The
            // generation check covers the restart half of that
            // hole: running is true again by then, and only the
            // generation tells a dead server's MTU from the new
            // link's (see currentServerGeneration).
            if (!isCurrentServerGeneration(generation)) return
            serverMtu[device.address] = mtu
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            // The stack finished with the in-flight notification:
            // send the next queued one, if any. Only the callback
            // for the peer actually in flight may release the
            // queue: when a peer disconnects mid-notification, the
            // disconnect handler releases the queue and the next
            // notification (to another peer) goes out, and a late
            // onNotificationSent for the gone peer arriving after
            // that would otherwise clear the NEW in-flight flag
            // and put two notifications in flight at once — before
            // API 33 both read the same shared characteristic
            // value, so one peer could receive the other's frame.
            // A report after Bluetooth off / STOP is dropped:
            // stopInternal already cleared the queue, and a
            // failure status would write a link warning beside
            // the whole-radio one, cleared only if a peer later
            // subscribes or confirms a frame (see
            // advertisingFailed). A dead generation's report
            // after a restart is dropped the same way: by address
            // alone it would release the new server's in-flight
            // notification to the same peer (see
            // currentServerGeneration).
            if (!isCurrentServerGeneration(generation)) return
            val released = synchronized(notifyQueue) {
                if (notifyInFlightAddress != device.address) {
                    false
                } else {
                    notifyInFlight = false
                    notifyInFlightAddress = null
                    notifyInFlightOp = null
                    true
                }
            }
            if (released) {
                // A failed notification used to be silent (the
                // status was never read): the frame was lost and
                // nothing on the status line said so. A confirmed
                // one is the recovery that clears a transient
                // link warning (see transientLinkWarningStanding).
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    clearTransientLinkWarning(
                        "BLE notifications are being confirmed again; " +
                            "frames can flow."
                    )
                } else {
                    reportTransientLinkError(
                        "BLE notification to ${device.address} failed " +
                            "with status $status; that frame was lost, " +
                            "later notifications continue."
                    )
                }
                drainNotifyQueue()
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray,
        ) {
            // A write to a dead server generation is dropped
            // whole: delivering it is harmless (dedup), but its
            // response would go out through the NEW server under
            // the old request id (see currentServerGeneration).
            // The peer's link to the dead server is gone either
            // way; it reconnects to the new one from its next
            // scan window.
            if (!isCurrentServerGeneration(generation)) return
            // A peer wrote a full frame to our characteristic. The
            // frame is delivered exactly as received; the protocol
            // layer above decides what it means.
            if (characteristic.uuid == FRAME_CHARACTERISTIC_UUID) {
                deliverFrame(value.copyOf(), device.address)
            }
            if (responseNeeded) {
                // VERIFY IN ANDROID STUDIO: sendResponse signature on
                // API 34 — (device, requestId, status, offset, value)
                // with status BluetoothGatt.GATT_SUCCESS. If the peer
                // used WRITE_TYPE_DEFAULT it waits for this response;
                // never answering it stalls the peer's next write.
                sendGattResponse(device, requestId, offset, value)
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray,
        ) {
            // A peer writes the Client Characteristic Configuration
            // Descriptor (0x2902) to subscribe to / unsubscribe from
            // notifications. Without this subscription, notify calls
            // silently go nowhere — the most common "BLE works one
            // way" bug. A late write after Bluetooth off / STOP
            // must not repopulate the subscriber map stopInternal
            // cleared — nor may a dead generation's write after a
            // restart, when running is true again (see
            // currentServerGeneration); its response would also
            // go out through the new server under the old
            // request id, so the whole report is dropped.
            if (!isCurrentServerGeneration(generation)) return
            if (descriptor.uuid == CCCD_UUID) {
                if (value.contentEquals(
                        BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                    )
                ) {
                    subscribers[device.address] = device
                } else {
                    subscribers.remove(device.address)
                }
            }
            if (responseNeeded) {
                sendGattResponse(device, requestId, offset, value)
            }
        }
    }

    /**
     * Answer one GATT server request. sendResponse can throw
     * instead of returning false (SecurityException when the
     * Bluetooth permission was revoked mid-test, a stack tearing
     * down as Bluetooth is switched off): unguarded, the throw
     * escaped this binder-thread callback, where an unhandled
     * exception can kill the process mid-test — the frame was
     * already delivered, so the only casualty would be the app
     * itself. A failed response is logged and dropped; the peer's
     * write times out on its side and its queue retries or drops
     * that one operation. Inference from the GATT server contract,
     * not a phone measurement.
     */
    @SuppressLint("MissingPermission")
    private fun sendGattResponse(
        device: BluetoothDevice,
        requestId: Int,
        offset: Int,
        value: ByteArray,
    ) {
        try {
            gattServer?.sendResponse(
                device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value
            )
        } catch (e: Exception) {
            Log.w(TAG, "BLE sendResponse threw; response dropped.", e)
        }
    }

    private val gattClientCallback = object : BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(
            gatt: BluetoothGatt, status: Int, newState: Int
        ) {
            val address = gatt.device.address
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                // A connection completing after Bluetooth off /
                // STOP belongs to a radio that is down: close it
                // instead of discovering services on it — a
                // refused discovery would drop-and-report a link
                // warning beside the whole-radio one (see
                // advertisingFailed), and a successful one would
                // act on a link stopInternal already forgot. The
                // same holds for a connection completing after
                // its link was already dropped (watchdog, failed
                // setup) and possibly replaced by the next scan
                // window's reconnect to the same peer: this was
                // the one client callback with no identity guard,
                // so the dead link ran service discovery anyway
                // and, when that succeeded, onServicesDiscovered
                // dropped the answer by identity and left the
                // old GATT connection open and unregistered for
                // good — no watchdog watches an unregistered
                // link, and the peer counts a connection this
                // phone has forgotten. The check runs under the
                // clientLinks lock connectAsClient holds across
                // connectGatt + registration, so a connection
                // completing on a binder thread before the
                // registering thread inserts its link waits and
                // then sees itself registered instead of being
                // mistaken for stale.
                val registered = synchronized(clientLinks) {
                    clientLinks[address]?.gatt === gatt
                }
                if (!running || !registered) {
                    try {
                        gatt.disconnect()
                    } catch (_: Exception) {
                    }
                    try {
                        gatt.close()
                    } catch (_: Exception) {
                    }
                    return
                }
                // Discover services first; nothing can be written
                // until the peer's service table is known. A refused
                // discoverServices() (returns false) means no
                // onServicesDiscovered callback will ever come for
                // this connection, so the link must be dropped here:
                // kept, it would sit in clientLinks forever with
                // subscriptionDone false, every queued frame held
                // behind a subscription that never happens,
                // broadcast() still reporting the frame handed off,
                // and the scan never reconnecting because the
                // address is already in clientLinks — BLE dead for
                // that peer until STOP/START, with nothing on the
                // status screen saying why.
                // discoverServices can also throw instead of
                // returning false (SecurityException when the
                // Bluetooth permission was revoked between the scan
                // and the connect): uncaught, it escapes this
                // callback and wedges the link exactly like the
                // refused case below, so a throw is a refusal.
                val discoveryStarted = try {
                    gatt.discoverServices()
                } catch (e: Exception) {
                    Log.w(TAG, "BLE discoverServices threw for $address.", e)
                    false
                }
                if (!discoveryStarted) {
                    dropClientLink(
                        gatt,
                        "BLE service discovery could not start for " +
                            "$address; dropping the link so the next " +
                            "scan window reconnects.",
                    )
                }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                // A stale disconnect for a connection already dropped
                // and replaced (the next scan window reconnected to
                // the same peer before this callback arrived) must
                // not evict the replacement: removing by address
                // alone took the healthy new link out of clientLinks
                // — broadcast() stopped writing to it while its
                // connection stayed up, its MTU was forgotten, and
                // the scan opened yet another connection to the same
                // peer. Only the registered link's own disconnect
                // removes it; a stale one just closes its own GATT.
                val link = clientLinks[address]
                if (link != null && link.gatt === gatt) {
                    clientLinks.remove(address)
                    synchronized(link) {
                        link.closed = true
                        link.queue.clear()
                    }
                    peerMtu.remove(address)
                }
                try {
                    gatt.close()
                } catch (e: Exception) {
                    // A dying stack must not take this binder-thread
                    // callback down with it (see sendGattResponse):
                    // the link is already out of clientLinks, so a
                    // failed close loses nothing but the handle.
                    Log.w(TAG, "BLE gatt.close threw for $address.", e)
                }
            }
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            // A stale callback for a link already dropped and
            // replaced must not act on the new connection.
            val link = clientLinks[gatt.device.address]
            if (link == null || link.gatt !== gatt) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                // Service discovery failed (a transient GATT error,
                // e.g. status 129/133, is common on real stacks).
                // The connection itself is still up, so no
                // disconnect callback is coming to clean this link
                // up: returning here used to wedge it in
                // clientLinks forever — subscription never done,
                // queued frames never written yet reported handed
                // off, and the scan never reconnecting because the
                // address was already known. Drop the link so the
                // next scan window reconnects from scratch.
                dropClientLink(
                    gatt,
                    "BLE service discovery failed for " +
                        "${gatt.device.address} with status $status; " +
                        "dropping the link so the next scan window " +
                        "reconnects.",
                )
                return
            }
            val service = gatt.getService(SERVICE_UUID) ?: run {
                // Not an RMP peer (or its service vanished — the
                // peer may have connected before its GATT server
                // finished adding the service). Drop the link
                // explicitly instead of holding a useless
                // connection and hoping a disconnect callback
                // cleans it up; the next scan window retries.
                dropClientLink(
                    gatt,
                    "BLE peer ${gatt.device.address} has no RMP " +
                        "service; dropping the link.",
                )
                return
            }
            if (service.getCharacteristic(FRAME_CHARACTERISTIC_UUID) == null) {
                dropClientLink(
                    gatt,
                    "BLE peer ${gatt.device.address} has no RMP frame " +
                        "characteristic; dropping the link.",
                )
                return
            }
            // Record discovery before anything else: the CCCD
            // subscription may only be enqueued once BOTH discovery
            // and the MTU exchange are done (see enqueueSubscription).
            // The MTU callback can arrive first — on the symmetric
            // two-phone setup both phones connect as clients over
            // one ACL, so the second link (or a reconnect while the
            // reverse link holds the ACL) can be told the already-
            // negotiated MTU before its own discovery finishes.
            // Enqueueing the subscription from that early callback
            // ran it against an undiscovered service table: no
            // characteristic yet, or a descriptor write refused as a
            // second outstanding operation during discovery — and
            // with subscriptionEnqueued never reset and no second
            // onMtuChanged coming for an already-negotiated MTU,
            // the peer -> us notification path stayed dead for the
            // life of the link while the watchdog saw
            // subscriptionDone and left it alone. Inference from
            // the GATT contract, not a phone measurement.
            val mtuAlreadyReady = synchronized(link) {
                link.servicesDiscovered = true
                link.mtuReady
            }
            if (mtuAlreadyReady) {
                // MTU already negotiated on this ACL: asking again
                // may be refused or answered with no callback at
                // all, and either way there is nothing to wait for —
                // subscribe now that discovery has finished.
                enqueueSubscription(gatt.device.address)
                return
            }
            // Ask for the largest MTU the link supports before any
            // frame is written. The default ATT MTU is 23 bytes, so
            // without this a 512-byte frame can never be written in
            // one ATT packet. requestMtu is best-effort: the peer may
            // grant less, and onMtuChanged reports what we got.
            //
            // The CCCD subscription write must wait for that MTU
            // exchange: the Android GATT client allows only ONE
            // outstanding operation per connection, so writing the
            // descriptor while requestMtu is pending is refused
            // (writeDescriptor returns false / the write is dropped)
            // and the peer never learns we subscribed — its
            // notifications to us silently go nowhere, the classic
            // "BLE works one way" failure. The subscription therefore
            // goes through the link's operation queue (see
            // ClientLink), ahead of any frame writes: enqueued from
            // onMtuChanged once the exchange finishes with a usable
            // MTU (a refused request or a failed/too-small exchange
            // drops the link instead — see below). Frame writes
            // queued before the
            // subscription completes wait behind it in the same
            // queue, so no write can collide with it either.
            // requestMtu can throw instead of returning false
            // (SecurityException on a revoked permission): uncaught,
            // the subscription is never enqueued, frame writes wait
            // behind subscriptionDone forever, and broadcast()
            // keeps reporting frames handed off to a link that
            // writes nothing. A throw is a refusal, like false.
            //
            // A refused request is not a reason to carry on at the
            // default MTU either: at 23 bytes the usable payload is
            // 20, and every RMP frame is far larger (the presence
            // beacon alone is ~164 bytes), so broadcast() would
            // refuse every frame for this peer while the link sat
            // connected, the subscription succeeded, and the status
            // line claimed frames could flow both ways — discovery
            // failing with no warning naming the cause. The link
            // can carry nothing, so drop it like a failed service
            // discovery: the next scan window reconnects and the
            // MTU exchange is retried from scratch. Inference from
            // the GATT contract, not a phone measurement.
            val mtuRequested = try {
                gatt.requestMtu(REQUESTED_MTU)
            } catch (e: Exception) {
                Log.w(
                    TAG,
                    "BLE requestMtu threw for ${gatt.device.address}.",
                    e,
                )
                false
            }
            if (!mtuRequested) {
                dropClientLink(
                    gatt,
                    "BLE MTU request was refused for " +
                        "${gatt.device.address}; at the default " +
                        "$DEFAULT_MTU-byte MTU no RMP frame fits, " +
                        "so dropping the link for the next scan " +
                        "window to retry.",
                )
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            // A stale MTU callback for a connection already dropped
            // and replaced must not act on the replacement link:
            // storing the old connection's MTU (up to 512) for a
            // link still at the default 23 lets broadcast() queue
            // frames the new link cannot carry whole, and enqueueing
            // its subscription now — before its own MTU exchange
            // finishes — puts a second outstanding GATT operation on
            // it, so the subscription write is refused; after the
            // bounded retries it is dropped and peer -> us
            // notifications never start, the classic "BLE works one
            // way" failure. The replacement's own onMtuChanged
            // enqueues its subscription at the right time.
            val link = clientLinks[gatt.device.address]
            if (link == null || link.gatt !== gatt) return
            // A failed exchange, or a granted MTU too small to carry
            // even a presence beacon (~164 bytes; see
            // MIN_USEFUL_PAYLOAD_BYTES), leaves a link that can
            // carry no RMP frame at all: broadcast() refuses every
            // frame for this peer, yet the subscription below would
            // still succeed and report the link healthy both ways,
            // so the field test would record a discovery failure
            // with nothing naming the MTU as the cause — and the
            // scan would never reconnect, because the address is
            // already in clientLinks. Drop the link instead, like
            // a failed service discovery, so the next scan window
            // retries the exchange from scratch. Inference from
            // the GATT contract, not a phone measurement.
            if (status != BluetoothGatt.GATT_SUCCESS ||
                mtu - ATT_HEADER_BYTES < MIN_USEFUL_PAYLOAD_BYTES
            ) {
                dropClientLink(
                    gatt,
                    "BLE MTU exchange with ${gatt.device.address} " +
                        "ended at MTU $mtu (status $status); a " +
                        "presence beacon needs " +
                        "$MIN_USEFUL_PAYLOAD_BYTES bytes of payload, " +
                        "so dropping the link for the next scan " +
                        "window to retry.",
                )
                return
            }
            // Store the MTU the peer actually granted. broadcast()
            // refuses frames larger than mtu - 3 (ATT opcode + handle)
            // for that peer instead of silently truncating them.
            peerMtu[gatt.device.address] = mtu
            synchronized(link) { link.mtuReady = true }
            // The MTU exchange is done, so the GATT client is free
            // for the next operation: now enqueue the CCCD
            // subscription that onServicesDiscovered deferred — if
            // discovery has finished. If this callback arrived
            // first (already-negotiated MTU on a shared ACL, see
            // onServicesDiscovered), enqueueSubscription holds off
            // and discovery enqueues it instead.
            enqueueSubscription(gatt.device.address)
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            // The outstanding write finished (or failed): the link
            // is free for the next queued operation.
            val link = clientLinks[gatt.device.address] ?: return
            if (link.gatt !== gatt) return
            synchronized(link) { link.inFlight = false }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                // Log-only used to hide a lost frame from the
                // status line entirely; report it as the
                // transient warning it is, and let the next
                // confirmed write clear it (see
                // transientLinkWarningStanding).
                Log.w(
                    TAG,
                    "BLE write to ${gatt.device.address} failed " +
                        "with status $status.",
                )
                reportTransientLinkError(
                    "BLE write to ${gatt.device.address} failed " +
                        "with status $status; that frame was lost, " +
                        "later writes continue."
                )
            } else {
                clearTransientLinkWarning(
                    "BLE writes are being confirmed again; " +
                        "frames can flow."
                )
            }
            drainClientQueue(gatt.device.address, link)
        }

        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            // The subscription write finished: frame writes queued
            // behind it may go out now, even when the subscription
            // itself failed (the write path does not depend on it;
            // only peer -> us notifications do).
            val link = clientLinks[gatt.device.address] ?: return
            if (link.gatt !== gatt) return
            synchronized(link) {
                link.inFlight = false
                link.subscriptionDone = true
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    link.subscribed = true
                }
            }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                reportPersistentLinkError(
                    "BLE subscription to ${gatt.device.address} failed " +
                        "with status $status; frames from that peer " +
                        "may not arrive over BLE yet — retrying the " +
                        "subscription while writes continue."
                )
                // A failed subscription used to be terminal for the
                // life of the link (subscriptionDone opened the
                // write gate and disarmed the watchdog, and nothing
                // ever re-subscribed): one transient GATT error
                // silently killed peer -> us notifications until
                // STOP/START. Retry it boundedly instead.
                scheduleSubscriptionRetry(gatt.device.address, link)
            } else if ((peerMtu[gatt.device.address] ?: DEFAULT_MTU) -
                ATT_HEADER_BYTES < maxPayloadBytes
            ) {
                // Subscribed, but the granted MTU cannot carry a
                // full-size frame: beacons and route updates fit,
                // larger frames (an encrypted unicast is ~245
                // bytes) are refused on BLE and must ride Wi-Fi
                // Direct. Reporting the link simply healthy would
                // clear exactly the warning the field test needs
                // to record why a unicast did not cross BLE, so
                // name the limit instead of claiming both ways.
                val payload = (peerMtu[gatt.device.address]
                    ?: DEFAULT_MTU) - ATT_HEADER_BYTES
                reportPersistentLinkError(
                    "BLE link to ${gatt.device.address} subscribed, " +
                        "but its MTU carries only $payload-byte " +
                        "frames; larger frames must ride Wi-Fi Direct."
                )
            } else {
                // A working subscription proves this BLE link is
                // healthy end to end, so clear any stale error an
                // earlier dropped link for this peer reported —
                // otherwise the status screen keeps warning about a
                // failure that already recovered, and the field
                // test records a healthy radio as broken. (The
                // service keeps a degraded-start warning across
                // onStatus, so this cannot hide a radio that never
                // started.)
                transientLinkWarningStanding = false
                persistentLinkWarning = null
                onStatus(
                    "link",
                    "BLE link to ${gatt.device.address} subscribed; " +
                        "frames can flow both ways."
                )
            }
            drainClientQueue(gatt.device.address, link)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            // API 33+ overload: the value arrives as a parameter.
            // (On older APIs the deprecated one-argument overload
            // below is called instead.) A notification from a
            // link already dropped and replaced must not deliver
            // its frame: every sibling callback identity-guards
            // against exactly that replacement, but this one
            // delivered whatever arrived while the transport
            // ran, so a frame queued on the dead connection
            // could land after the replacement subscribed —
            // resurrecting a neighbor entry for a peer that had
            // already left, or clearing a standing frame warning
            // with traffic from a link this phone dropped.
            if (characteristic.uuid == FRAME_CHARACTERISTIC_UUID &&
                clientLinks[gatt.device.address]?.gatt === gatt
            ) {
                deliverFrame(value.copyOf(), gatt.device.address)
            }
        }

        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            // Pre-API 33 overload: the value must be read off the
            // characteristic. Deprecated in API 33 because reading
            // shared mutable state is not memory-safe; minSdk is 33,
            // so the framework calls the overload above — this one
            // stays only as a harmless fallback. Same identity
            // guard as the API 33+ overload above.
            if (characteristic.uuid == FRAME_CHARACTERISTIC_UUID &&
                clientLinks[gatt.device.address]?.gatt === gatt
            ) {
                characteristic.value?.let {
                    deliverFrame(it.copyOf(), gatt.device.address)
                }
            }
        }
    }

    /**
     * Runtime permissions this transport needs on this device.
     * minSdk is 33, so the Android 12+ split permissions always
     * apply and no location permission is involved. The UI must
     * request these and receive the grant BEFORE calling [start];
     * [start] throws SecurityException if they are missing instead
     * of failing silently mid-scan.
     */
    fun requiredPermissions(): List<String> = listOf(
        Manifest.permission.BLUETOOTH_SCAN,
        Manifest.permission.BLUETOOTH_CONNECT,
        Manifest.permission.BLUETOOTH_ADVERTISE,
    )

    /**
     * True when every permission in [requiredPermissions] is granted.
     * Call this before [start] (the UI uses it to decide whether to
     * show the runtime permission prompt).
     */
    fun hasRequiredPermissions(): Boolean =
        requiredPermissions().all { permission ->
            ContextCompat.checkSelfPermission(appContext, permission) ==
                PackageManager.PERMISSION_GRANTED
        }

    /**
     * Starts advertising, duty-cycled scanning and the GATT server.
     * Throws IllegalStateException (never fails silently) when
     * Bluetooth is absent or off, when the phone cannot advertise, or
     * when the scanner is unavailable; throws SecurityException when
     * a runtime permission is missing. Safe to call twice: the second
     * call is a no-op.
     */
    override fun start(onReceive: (ByteArray) -> Unit) {
        startWithSender { data, _ -> onReceive(data) }
    }

    @SuppressLint("MissingPermission")
    override fun startWithSender(onReceive: (ByteArray, String?) -> Unit) {
        // Under restartLock, like attemptRestart and stop(): a
        // broadcast-driven restart retry from before a STOP must
        // not race this start into two rival workers.
        synchronized(restartLock) {
            if (running) return
            this.onReceive = onReceive
            desiredRunning = true
            restartFailed = false
            lastRestartError = null
            registerStateReceiver()
            try {
                startInternal()
            } catch (e: Exception) {
                // A failed FIRST start stays armed, like a failed
                // restart: the mesh runs degraded on Wi-Fi Direct,
                // and the cause (Bluetooth off, a permission denied)
                // is one the tester can fix mid-test — turning
                // Bluetooth on fires STATE_ON into attemptRestart,
                // and the beacon-round broadcast retries a granted
                // permission within ~30 s. Disarming here (the old
                // code, mirrored by the node stopping this
                // transport) left BLE dead after the fix, with
                // STOP/START — erasing queued messages — the only
                // way back, while a radio that failed a later
                // restart recovered on its own. The failure is
                // still thrown, so the node records the degraded
                // start; if no radio could start, the caller stops
                // this transport for good. lastRestartError carries
                // the retry message attemptRestart would report, so
                // an unchanged cause is not re-reported over the
                // degraded-start warning every round.
                stopInternal()
                restartFailed = true
                lastRestartAttemptMs = SystemClock.elapsedRealtime()
                lastRestartError = "BLE transport could not " +
                    "restart: ${e.message}; retrying every " +
                    "${RESTART_RETRY_MS / 1000} s while the mesh " +
                    "runs — fix the cause and BLE recovers " +
                    "without STOP/START."
                throw e
            }
        }
    }

    private fun registerStateReceiver() {
        if (receiverRegistered) return
        appContext.registerReceiver(
            bluetoothOffReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
        )
        receiverRegistered = true
    }

    private fun unregisterStateReceiver() {
        if (!receiverRegistered) return
        receiverRegistered = false
        try {
            appContext.unregisterReceiver(bluetoothOffReceiver)
        } catch (_: IllegalArgumentException) {
            // Receiver was never registered; ignore.
        }
    }

    @SuppressLint("MissingPermission")
    private fun startInternal() {
        val adapter = this.adapter
            ?: throw IllegalStateException(
                "Bluetooth is not available on this device; " +
                    "BLE transport cannot start."
            )
        if (!adapter.isEnabled) {
            throw IllegalStateException(
                "Bluetooth is off; turn Bluetooth on before starting " +
                    "the BLE transport."
            )
        }
        if (!hasRequiredPermissions()) {
            throw SecurityException(
                "Missing BLE runtime permissions: " +
                    requiredPermissions().joinToString() +
                    ". Request them before starting the BLE transport."
            )
        }
        // Deliberately no isMultipleAdvertisementSupported gate:
        // false there means the controller has a single advertising
        // instance, not that it cannot advertise — and one
        // connectable advertisement is all this transport ever
        // runs. Gating on it (the old code) killed the whole BLE
        // transport on single-advertiser phones before scanning or
        // the GATT server even started, so discovery failed in both
        // directions on hardware that could have carried the test,
        // with a status line blaming the phone. A phone that truly
        // cannot advertise surfaces ADVERTISE_FAILED_FEATURE_
        // UNSUPPORTED through the advertise callback instead, while
        // scanning and GATT keep running. Inference from the
        // BluetoothAdapter contract, not a phone measurement.
        val advertiser = adapter.bluetoothLeAdvertiser
        val scanner = adapter.bluetoothLeScanner
        if (advertiser == null && scanner == null) {
            throw IllegalStateException(
                "BluetoothLeAdvertiser and BluetoothLeScanner are " +
                    "both null even though Bluetooth is on; the BLE " +
                    "stack is not usable."
            )
        }

        running = true
        advertiseFailed = false
        advertiseAttempts.set(0)
        advertiseRetryScheduled.set(false)
        advertisePaused.set(false)
        // Worker first: an advertising failure below schedules its
        // retry on it, and with no worker yet that retry would be
        // lost and discovery dead until STOP/START.
        val thread = HandlerThread("rmp-ble").apply { start() }
        workerThread = thread
        worker = Handler(thread.looper)
        startGattServer()
        // One half missing degrades, it does not kill the radio:
        // with no advertiser this phone still scans, connects as a
        // GATT client and carries frames both ways over the link
        // it initiated (writes out, notifications back); with no
        // scanner it still advertises and serves GATT to a peer
        // that connects. Either way the status line names the
        // missing half instead of the whole transport reading as
        // down. A null advertiser/scanner with Bluetooth on means
        // that half is unsupported on this phone, so it is reported
        // once, not retried; a Bluetooth toggle re-runs this start
        // and re-checks. Inference from the BluetoothAdapter
        // contract, not a phone measurement.
        if (advertiser != null) {
            startAdvertising(advertiser, beacon = null)
        } else {
            advertisingFailed(
                "BLE advertising is not supported on this phone; " +
                    "scanning and GATT still run, so this phone " +
                    "connects to peers it discovers.",
                retryable = false,
            )
        }
        if (scanner != null) {
            // First scan window starts immediately; the duty-cycle
            // loop below keeps it going.
            startScanWindow(scanner)
        } else if (running) {
            // Only while running, like every other report here:
            // Bluetooth switched off again during this start
            // already put the whole-radio warning on the status
            // line and reset scanStartFailed in stopInternal, so
            // a late unsupported-scanner report would stand
            // beside it — and beside a working scanner after the
            // restart, whose first clean window reports no
            // recovery because no failure flag is set (see
            // advertisingFailed). A scanner still missing after
            // the restart re-reports itself then.
            onError(
                "scan",
                "BLE scanning is not supported on this phone; " +
                    "advertising and the GATT server still run, so " +
                    "peers that discover this phone can connect."
            )
        }
    }

    /**
     * Stops advertising, scanning, the GATT server and every GATT
     * client connection, and shuts down the worker thread. Safe to
     * call twice and safe to call when never started.
     */
    @SuppressLint("MissingPermission")
    override fun stop() {
        // Under restartLock: a restart retry in flight finishes
        // first, then this stop owns the final state — never a
        // stopInternal interleaved with a startInternal.
        synchronized(restartLock) {
            desiredRunning = false
            restartFailed = false
            lastRestartError = null
            stopInternal()
            unregisterStateReceiver()
            onReceive = null
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopInternal() {
        running = false
        worker?.removeCallbacksAndMessages(null)
        workerThread?.quitSafely()
        workerThread = null
        worker = null
        // Invalidate both discovery generations before stopping
        // them, under their locks: a late report from the
        // advertisement or scan window just stopped must not
        // act on its replacement once a restart makes `running`
        // true again (see currentAdvertiseGeneration). The
        // captured callbacks are the ones actually issued, so
        // they are the ones stopped.
        val stoppedAdvertiseCallback = synchronized(advertiseLock) {
            val callback = currentAdvertiseCallback
            currentAdvertiseGeneration = 0
            currentAdvertiseCallback = null
            callback
        }
        val stoppedScanCallback = synchronized(scanLock) {
            val callback = currentScanCallback
            currentScanGeneration = 0
            currentScanCallback = null
            callback
        }
        try {
            if (stoppedAdvertiseCallback != null) {
                adapter?.bluetoothLeAdvertiser
                    ?.stopAdvertising(stoppedAdvertiseCallback)
            }
        } catch (_: Exception) {
            // Already stopped or Bluetooth died; stop() must not throw.
        }
        try {
            if (stoppedScanCallback != null) {
                adapter?.bluetoothLeScanner?.stopScan(stoppedScanCallback)
            }
        } catch (_: Exception) {
        }
        clientLinks.values.forEach { link ->
            synchronized(link) {
                link.closed = true
                link.queue.clear()
            }
            try {
                link.gatt.disconnect()
                link.gatt.close()
            } catch (_: Exception) {
            }
        }
        clientLinks.clear()
        peerMtu.clear()
        subscribers.clear()
        serverMtu.clear()
        synchronized(notifyQueue) {
            notifyQueue.clear()
            notifyInFlight = false
            notifyInFlightAddress = null
            notifyInFlightOp = null
        }
        try {
            gattServer?.close()
        } catch (_: Exception) {
        }
        gattServer = null
        serverCharacteristic = null
        // No current service: a late onServiceAdded for the server
        // just closed is stale and must not act on its replacement
        // (see serverService).
        synchronized(gattServerLock) {
            serverService = null
            // No live generation: late reports from the server
            // just closed must not act on its replacement (see
            // currentServerGeneration).
            currentServerGeneration = 0
            gattServerFailed = false
            lastGattServerAttemptMs = 0L
        }
        lastBeacon = null
        desiredBeacon = null
        scanStartFailed = false
        frameWarningStanding = false
        transientLinkWarningStanding = false
        persistentLinkWarning = null
        advertiseFailed = false
        advertiseAttempts.set(0)
        advertiseRetryScheduled.set(false)
        advertisePaused.set(false)
        // onReceive and the state receiver survive stopInternal():
        // they are what lets a Bluetooth toggle restart BLE.
        // stop() clears both.
    }

    /**
     * Broadcasts [data] to all peers in range. Returns true when the
     * frame was handed to at least one radio path; false when it was
     * refused (too large, radio not running, or no peer could take
     * it). "Handed to the radio" is not "delivered".
     *
     * Routing inside BLE, in order:
     * 1. Frames of [MAX_BEACON_BYTES] or fewer also go into the scan
     *    response as service data, so peers see them without a GATT
     *    connection. This is the ONLY path that reaches peers we are
     *    not connected to.
     * 2. The full frame is notified to every peer subscribed to our
     *    GATT characteristic, and written to every peer we connected
     *    to as a GATT client (when it fits that peer's negotiated
     *    MTU minus 3 bytes, on either path — a notification larger
     *    than that would be truncated by the stack). Both paths go
     *    through a bounded operation queue (one GATT operation in
     *    flight at a time — see [ClientLink]), so a burst of frames
     *    is delivered in order instead of every frame after the
     *    first being refused by Android. "Handed off" therefore
     *    includes "queued"; a full queue refuses the frame for that
     *    peer instead of growing without bound.
     * A frame larger than [maxPayloadBytes] is refused outright.
     */
    @SuppressLint("MissingPermission")
    override fun broadcast(data: ByteArray): Boolean {
        if (!running) {
            // A restart that failed once gets a spaced retry
            // here (see restartFailed): this frame is still
            // refused, and the queued-packet retry on a later
            // beacon round resends what matters once BLE is back.
            attemptRestart(retry = true)
            return false
        }
        if (data.size > maxPayloadBytes) return false
        var handedOff = false
        if (data.size <= MAX_BEACON_BYTES) {
            if (advertiseFailed) {
                // Advertising is down and its bounded retry owns
                // the restart: remember the newest beacon for
                // that retry, but do not claim this path handed
                // the frame off — no advertisement is running.
                desiredBeacon = data.copyOf()
            } else if (!data.contentEquals(lastBeacon)) {
                // Restart advertising only when the beacon bytes
                // changed: every restart re-registers with the
                // controller. Handed off only when the restart
                // was actually issued.
                val advertiser = adapter?.bluetoothLeAdvertiser
                if (advertiser != null &&
                    startAdvertising(advertiser, beacon = data)
                ) {
                    handedOff = true
                }
            } else {
                handedOff = true
            }
        }
        // Advertising whose bounded retry chain exhausted its
        // attempts is paused, not dead: this broadcast restarts
        // it with a fresh attempt budget. The beacon round
        // guarantees a broadcast every ~30 s whatever the frame
        // size (real beacons are far larger than the
        // scan-response path above, so keying the restart to
        // that path alone would never fire), so a transient
        // cause that outlasted the retries — another app owning
        // the advertiser for a few minutes — recovers on its own
        // instead of leaving this phone invisible to BLE
        // discovery until STOP/START erases the queued messages.
        // Broadcasts during the normal retry spacing do not
        // bypass it: the paused flag is only set once that chain
        // has given up, and claiming it keeps a burst from
        // issuing rival restarts. A restart that fails again
        // re-enters the bounded chain through advertisingFailed.
        if (advertisePaused.compareAndSet(true, false)) {
            advertiseAttempts.set(0)
            val advertiser = adapter?.bluetoothLeAdvertiser
            if (advertiser == null) {
                advertisingFailed(
                    "BLE advertising could not restart: " +
                        "advertiser unavailable.",
                    retryable = true,
                )
            } else if (startAdvertising(advertiser, desiredBeacon) &&
                data.size <= MAX_BEACON_BYTES
            ) {
                // The restart just issued carries this frame as
                // its scan-response beacon (stored above).
                handedOff = true
            }
        }
        // A GATT server that failed to open (or whose service
        // addition failed) gets a fresh attempt from here: the
        // beacon round broadcasts every ~30 s, so recovery needs
        // no timer of its own and no STOP/START — the same rule
        // the Wi-Fi Direct sockets follow. startGattServer spaces
        // the attempts, so a burst of broadcasts does not hammer
        // a stack that keeps refusing.
        if (gattServer == null) startGattServer()
        // GATT server side: notify subscribed peers (queued, one
        // notification in flight — see notifyQueue). A frame that
        // does not fit the subscriber's negotiated MTU is refused
        // for that peer: the stack would truncate it, and a
        // truncated frame is dropped as corrupt at the other end
        // while this side believed it was sent.
        if (serverCharacteristic != null && gattServer != null) {
            for (device in subscribers.values) {
                val mtu = serverMtu[device.address] ?: DEFAULT_MTU
                if (data.size > mtu - ATT_HEADER_BYTES) continue
                if (enqueueNotify(device, data)) {
                    handedOff = true
                }
            }
        }
        // A CCCD subscription whose bounded retry chain exhausted
        // its attempts is paused, not dead (see
        // scheduleSubscriptionRetry): this broadcast restarts it
        // with a fresh attempt budget. The beacon round guarantees
        // a broadcast every ~30 s, so a transient cause that
        // outlasted the retries — a permission revoked and granted
        // back minutes later, a stack error that clears — recovers
        // on its own instead of leaving peer -> us notifications
        // dead for the life of a link whose writes keep flowing.
        // Claiming the paused flag under the link lock keeps a
        // burst of broadcasts from issuing rival restarts, and
        // broadcasts during the normal retry spacing do not bypass
        // it: the flag is only set once that chain has given up.
        for ((address, link) in clientLinks) {
            val restartSubscription = synchronized(link) {
                if (link.closed || link.subscribed ||
                    !link.subscriptionPaused
                ) {
                    false
                } else {
                    link.subscriptionPaused = false
                    link.subscriptionRetries = 0
                    link.subscriptionEnqueued = false
                    true
                }
            }
            if (restartSubscription) enqueueSubscription(address)
        }
        // GATT client side: write to each connected peer (queued
        // per connection — see ClientLink).
        for ((address, link) in clientLinks) {
            val mtu = peerMtu[address] ?: DEFAULT_MTU
            if (data.size > mtu - ATT_HEADER_BYTES) continue
            if (enqueueClientWrite(address, link, data)) {
                handedOff = true
            }
        }
        return handedOff
    }

    /**
     * Send [data] to the one peer named by [peerHandle] (its
     * Bluetooth device address, as reported with received frames)
     * and to nobody else: a write on that peer's client link
     * and/or a notification to that subscriber, whichever exist,
     * through the same bounded queues and MTU checks as
     * [broadcast]. Returns false when neither path exists — no
     * link, no subscription, frame too large for that peer's MTU,
     * radio down — so the node falls back to flooding (whose
     * broadcast also owns the restart retries, so this method
     * attempts none). A queued frame counts as handed off, like
     * broadcast; the queue machinery drops it if the link dies
     * before it drains. Inference from the GATT contract, not a
     * phone measurement.
     */
    override fun unicastToPeer(data: ByteArray, peerHandle: String): Boolean {
        if (!running) return false
        if (data.size > maxPayloadBytes) return false
        var handedOff = false
        val subscriber = subscribers[peerHandle]
        if (subscriber != null &&
            serverCharacteristic != null && gattServer != null
        ) {
            val mtu = serverMtu[peerHandle] ?: DEFAULT_MTU
            if (data.size <= mtu - ATT_HEADER_BYTES &&
                enqueueNotify(subscriber, data)
            ) {
                handedOff = true
            }
        }
        val link = clientLinks[peerHandle]
        if (link != null) {
            val mtu = peerMtu[peerHandle] ?: DEFAULT_MTU
            if (data.size <= mtu - ATT_HEADER_BYTES &&
                enqueueClientWrite(peerHandle, link, data)
            ) {
                handedOff = true
            }
        }
        return handedOff
    }

    /**
     * Open the GATT server and add the RMP service, or record why
     * not. Every failure path — no BluetoothManager, openGattServer
     * returning null or throwing, addService refusing — sets
     * [gattServerFailed] and reports through onError, and
     * broadcast() retries on the beacon round (spaced by
     * [GATT_SERVER_RETRY_MS] so a burst does not hammer a refusing
     * stack; the first attempt at start is never spaced out). The
     * asynchronous half of addService is onServiceAdded: until it
     * reports success after a failure, the failed flag stays set.
     * Before this, a failed open was reported once during node
     * construction — where the service overwrote it — or not at
     * all, and never retried: peers could never write or
     * subscribe to this phone while the status line stayed
     * healthy. Inference from the GATT server contract, not a
     * phone measurement.
     */
    @SuppressLint("MissingPermission")
    private fun startGattServer() {
        var failure: String? = null
        synchronized(gattServerLock) {
            if (gattServer != null || !running) return
            val now = SystemClock.elapsedRealtime()
            if (lastGattServerAttemptMs != 0L &&
                now - lastGattServerAttemptMs < GATT_SERVER_RETRY_MS
            ) {
                return
            }
            lastGattServerAttemptMs = now
            val manager = bluetoothManager
            if (manager == null) {
                gattServerFailed = true
                failure = "BluetoothManager is unavailable; the BLE " +
                    "GATT server cannot open, so peers cannot write " +
                    "or subscribe to this phone. Retrying on the " +
                    "next beacon round."
            } else {
                var server: BluetoothGattServer? = null
                // This attempt's generation, claimed by its own
                // callback; it becomes current only when the
                // service addition is issued below, so reports
                // from a server that never opened cannot act.
                val generation = ++nextServerGeneration
                try {
                    server = manager.openGattServer(
                        appContext, gattServerCallback(generation)
                    )
                    if (server == null) {
                        gattServerFailed = true
                        failure = "Could not open the BLE GATT " +
                            "server; peers cannot write or " +
                            "subscribe to this phone. Retrying on " +
                            "the next beacon round."
                    } else {
                        val characteristic = BluetoothGattCharacteristic(
                            FRAME_CHARACTERISTIC_UUID,
                            BluetoothGattCharacteristic.PROPERTY_WRITE or
                                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                            BluetoothGattCharacteristic.PERMISSION_WRITE,
                        )
                        // The CCCD (0x2902) is what lets peers
                        // subscribe to notifications. A
                        // characteristic without it can never notify.
                        characteristic.addDescriptor(
                            BluetoothGattDescriptor(
                                CCCD_UUID,
                                BluetoothGattDescriptor.PERMISSION_READ or
                                    BluetoothGattDescriptor.PERMISSION_WRITE,
                            )
                        )
                        val service = BluetoothGattService(
                            SERVICE_UUID,
                            BluetoothGattService.SERVICE_TYPE_PRIMARY,
                        ).apply { addCharacteristic(characteristic) }
                        if (server.addService(service)) {
                            gattServer = server
                            serverCharacteristic = characteristic
                            // Only this service's onServiceAdded may
                            // act on this server (see serverService),
                            // and only this generation's other
                            // reports may act at all (see
                            // currentServerGeneration).
                            serverService = service
                            currentServerGeneration = generation
                            server = null // ownership moved; do not close
                        } else {
                            gattServerFailed = true
                            failure = "BLE GATT service addition " +
                                "was refused; peers cannot write " +
                                "or subscribe to this phone. " +
                                "Retrying on the next beacon round."
                        }
                    }
                } catch (e: Exception) {
                    // A throw (permission revoked, stack tearing
                    // down) is a refusal like any other: recorded
                    // and retried, never escaping into broadcast()
                    // or startInternal() to kill the surviving
                    // radio paths with it.
                    gattServerFailed = true
                    failure = "BLE GATT server could not open " +
                        "(${e.message ?: e.toString()}); peers " +
                        "cannot write or subscribe to this phone. " +
                        "Retrying on the next beacon round."
                } finally {
                    try {
                        server?.close()
                    } catch (_: Exception) {
                    }
                }
            }
        }
        // Reported outside the lock: onError reaches the
        // notification manager, which must not run while other
        // broadcast threads contend for gattServerLock. Only
        // while running, though: Bluetooth switched off (or STOP)
        // between the failure above and this report already put
        // the whole-radio warning on the status line and reset
        // gattServerFailed in stopInternal, so a late report here
        // wrote a fresh gatt-server warning beside it that the
        // restart never cleared — the server reopened, the
        // service-added success saw no failed flag and reported
        // no recovery, and a working GATT server read as broken
        // for the rest of the test (the same hole
        // advertisingFailed already guards). A server still
        // broken after the restart re-reports itself then.
        // Inference from the code, not a phone measurement.
        failure?.let { if (running) onError("gatt-server", it) }
    }

    /**
     * Issue one advertising (re)start. Returns true when the
     * request was handed to the stack (the result still arrives
     * in [advertiseCallback]); false when it threw synchronously
     * — a revoked permission or a dying stack — in which case
     * the failure is recorded and the bounded retry scheduled,
     * exactly like an asynchronous onStartFailure. Before this,
     * a throw escaped into broadcast()/startInternal() after
     * stopAdvertising had already run and lastBeacon had already
     * been set, so the phone stopped advertising while later
     * broadcasts of the same beacon still reported handed off.
     * Inference from the advertiser contract, not a phone
     * measurement.
     */
    @SuppressLint("MissingPermission")
    private fun startAdvertising(
        advertiser: BluetoothLeAdvertiser,
        beacon: ByteArray?,
    ): Boolean {
        desiredBeacon = beacon?.copyOf()
        // Settings/data building can throw too (a beacon over
        // the scan-response limit): that failure names no
        // generation, like the other synchronous reports.
        var generation: Int? = null
        return try {
        // ADVERTISE_MODE_LOW_POWER + TX_POWER_MEDIUM: a mesh node
        // advertises for hours, so range is traded for battery. The
        // timeout is 0 (advertise until stopped); the foreground
        // service keeps the process alive so Android 12+ does not
        // kill background advertising.
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .setTimeout(0)
            .build()
        // The advertisement itself carries only the service UUID, so
        // a ScanFilter on that UUID matches it. The beacon bytes go
        // in the scan response (second packet, also <= 31 bytes):
        // flags (3) + service data header (2) + UUID (16) leaves
        // MAX_BEACON_BYTES for payload.
        val advertiseData = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addServiceUuid(SERVICE_PARCEL_UUID)
            .build()
        val scanResponse = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .apply {
                if (beacon != null) {
                    addServiceData(SERVICE_PARCEL_UUID, beacon)
                }
            }
            .build()
            // Claim this start's generation and issue it under
            // advertiseLock, so stopInternal's invalidation
            // either runs first (this start then sees the
            // transport down and issues nothing — a broadcast
            // that checked `running` before a STOP must not
            // resurrect advertising on a stopped mesh) or after
            // (and stops the callback captured here). The
            // previous advertisement is stopped by its own
            // callback, and its late reports are stale from the
            // claim on. Only an issued request marks the beacon
            // announced.
            synchronized(advertiseLock) {
                if (!running) return false
                val previous = currentAdvertiseCallback
                val claimed = ++nextAdvertiseGeneration
                generation = claimed
                val callback = advertiseCallback(claimed)
                currentAdvertiseGeneration = claimed
                currentAdvertiseCallback = callback
                try {
                    if (previous != null) {
                        advertiser.stopAdvertising(previous)
                    }
                } catch (_: Exception) {
                }
                advertiser.startAdvertising(
                    settings, advertiseData, scanResponse, callback
                )
                lastBeacon = beacon?.copyOf()
            }
            true
        } catch (e: Exception) {
            advertisingFailed(
                "BLE advertising could not start: " +
                    "${e.message ?: e.toString()}.",
                retryable = true,
                generation = generation,
            )
            false
        }
    }

    @SuppressLint("MissingPermission")
    private fun startScanWindow(scanner: BluetoothLeScanner) {
        if (!running) return
        // SCAN_MODE_LOW_POWER is the cheapest mode that still finds
        // nearby advertisers; MATCH_NUM_ONE_ADVERTISEMENT reports each
        // peer once per window instead of once per packet. The filter
        // matters beyond battery: on Android 8+, an UNFILTERED scan
        // pauses while the screen is off, while a filtered scan keeps
        // delivering results.
        val filter = ScanFilter.Builder()
            .setServiceUuid(SERVICE_PARCEL_UUID)
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .setMatchMode(ScanSettings.MATCH_MODE_AGGRESSIVE)
            .setNumOfMatches(ScanSettings.MATCH_NUM_ONE_ADVERTISEMENT)
            .build()
        // Claim this window's generation and issue it under
        // scanLock, like startAdvertising: stopInternal's
        // invalidation either runs first (this window then sees
        // the transport down and issues nothing) or after (and
        // stops the callback captured there). A previous
        // window's late reports are stale from the claim on.
        var generation = 0
        val callback: ScanCallback
        try {
            callback = synchronized(scanLock) {
                if (!running) return
                generation = ++nextScanGeneration
                val claimed = scanCallback(generation)
                currentScanGeneration = generation
                currentScanCallback = claimed
                scanner.startScan(listOf(filter), settings, claimed)
                claimed
            }
        } catch (e: Exception) {
            // A throwing startScan (permission revoked mid-test, the
            // Bluetooth stack busy or restarting) used to return
            // without scheduling anything: the duty-cycle timer below
            // is the only thing that ever starts another window, so
            // BLE discovery stayed dead until STOP/START while
            // advertising and the GATT server kept the mesh looking
            // alive — test 1 failing with no radio reason. (The
            // onScanFailed callback path never had this hole: its
            // window timer is already running.) Retry on the normal
            // duty cycle instead; stopInternal removes the pending
            // retry with every other worker callback, and a Bluetooth
            // toggle restarts through startInternal with a fresh
            // scanner. Inference from the scanner contract, not a
            // phone measurement.
            // Claim the failed window's generation first: if
            // Bluetooth went off (or STOP landed) while startScan
            // was throwing, stopInternal already invalidated it
            // and put the whole-radio warning up — reporting
            // beside it, and scheduling a retry on a dead worker,
            // would strand a scan warning the restart never
            // clears (its first clean window sees no failure
            // flag). The restart re-reports a scanner still
            // broken.
            synchronized(scanLock) {
                if (!running ||
                    generation != currentScanGeneration
                ) {
                    return
                }
                currentScanGeneration = 0
                currentScanCallback = null
            }
            scanStartFailed = true
            onError(
                "scan",
                "BLE scan could not start: ${e.message}; " +
                    "retrying in ${(SCAN_WINDOW_MS + SCAN_REST_MS) / 1000} s."
            )
            worker?.postDelayed(
                { startScanWindow(scanner) },
                SCAN_WINDOW_MS + SCAN_REST_MS,
            )
            return
        }
        // Only a window still current reports recovery: a stop
        // landing while startScan issued already reset the
        // failure flag, and a recovery beside the whole-radio
        // warning would clear nothing and misrecord the toggle.
        if (scanStartFailed && isCurrentScanGeneration(generation)) {
            scanStartFailed = false
            onStatus("scan", "BLE scan restarted.")
        }
        // Duty cycle: SCAN_WINDOW_MS on, SCAN_REST_MS off. Two reasons:
        // battery (the radio is the expensive part), and Android 7+
        // throttles apps that start/stop scans more than 5 times in
        // 30 seconds — one start per 30-second cycle stays under it.
        // The timer stops this window's own callback and closes
        // its generation (only if still current — a failure or
        // stop may have claimed it, and a replacement window
        // must not be closed by this timer), so results arriving
        // during the rest are stale and dropped.
        worker?.postDelayed(
            {
                if (!running) return@postDelayed
                synchronized(scanLock) {
                    if (generation == currentScanGeneration) {
                        currentScanGeneration = 0
                        currentScanCallback = null
                    }
                }
                try {
                    scanner.stopScan(callback)
                } catch (_: Exception) {
                }
                worker?.postDelayed({ startScanWindow(scanner) }, SCAN_REST_MS)
            },
            SCAN_WINDOW_MS,
        )
    }

    @SuppressLint("MissingPermission")
    private fun connectAsClient(device: BluetoothDevice) {
        if (!running) return
        // Reading the address and connectGatt can both throw
        // instead of refusing cleanly (SecurityException when the
        // Bluetooth permission was revoked between the scan result
        // and the connect, a stack tearing down as Bluetooth is
        // switched off): unguarded, the throw escaped the scan
        // callback on its binder thread, where an unhandled
        // exception can kill the process mid-test. A throw is a
        // refusal: no link is registered, so the next scan window
        // retries the peer from scratch. Inference from the GATT
        // client contract, not a phone measurement.
        var failure: String? = null
        var createdAddress: String? = null
        var createdLink: ClientLink? = null
        try {
            val address = device.address
            // Scan callbacks can arrive on more than one binder
            // thread: the check-and-insert is one critical
            // section, so two callbacks for the same peer cannot
            // open two connections.
            synchronized(clientLinks) {
                if (clientLinks.containsKey(address)) return
                if (clientLinks.size >= MAX_GATT_CONNECTIONS) return
                // autoConnect = false: we want a connection now,
                // not a background auto-connect that lingers.
                // TRANSPORT_LE forces the LE transport on dual-mode
                // phones; without it Android may try Bluetooth
                // Classic first.
                val gatt = device.connectGatt(
                    appContext, false, gattClientCallback,
                    BluetoothDevice.TRANSPORT_LE,
                ) ?: return
                val link = ClientLink(gatt)
                clientLinks[address] = link
                peerMtu[address] = DEFAULT_MTU
                createdAddress = address
                createdLink = link
            }
        } catch (e: Exception) {
            Log.w(TAG, "BLE connectAsClient threw.", e)
            failure = e.message ?: e.toString()
        }
        // Reported outside the lock: onError reaches the
        // notification manager, which must not run while scan
        // callbacks contend for clientLinks.
        if (failure != null) {
            reportPersistentLinkError(
                "BLE connection to a scanned peer could not start " +
                    "($failure); the next scan window retries."
            )
        }
        // Arm this link's watchdog (see checkClientLink). A refused
        // post means the worker is quitting (transport stopping),
        // and stopInternal clears the link anyway.
        val address = createdAddress
        val link = createdLink
        if (address != null && link != null) {
            worker?.postDelayed(
                { checkClientLink(address, link) },
                GATT_LINK_CHECK_MS,
            )
        }
    }

    /**
     * Watchdog for one GATT client link, re-armed every
     * [GATT_LINK_CHECK_MS] while the link is the registered one
     * for its peer. Every other exit from a link waits for a
     * callback — connected, disconnected, services discovered, MTU
     * changed, write/descriptor finished — and a callback that
     * never arrives wedged the link for the rest of the test: a
     * peer that advertised and then walked out of range (or a
     * stack that simply never answers connectGatt) left the
     * address in clientLinks, so the scan never reconnected,
     * frame writes queued behind a subscription that never
     * happened while broadcast() reported them handed off until
     * the queue filled, and a few such peers filled
     * [MAX_GATT_CONNECTIONS] outright; the same hole held a
     * subscribed link whose write callback was lost, inFlight
     * set forever. The Wi-Fi Direct side already times its
     * formation and its socket connect; this is the BLE side of
     * the same rule. Setup (connect + discovery + MTU +
     * subscription) normally takes seconds and the ATT
     * transaction timeout is 30 s (Bluetooth Core Spec, Vol 3,
     * Part F, 3.3.3), so a link still unsubscribed after
     * [GATT_SETUP_TIMEOUT_MS], or one operation still in flight
     * after [GATT_OP_TIMEOUT_MS], is dead by definition: drop it
     * so the next scan window reconnects from scratch, and say
     * why on the status line. Inference from the GATT contract,
     * not a phone measurement.
     */
    private fun checkClientLink(address: String, link: ClientLink) {
        if (!running) return
        // Dropped and possibly replaced: the replacement has its
        // own watchdog, and this stale check must not act on it.
        if (clientLinks[address] !== link) return
        val now = SystemClock.elapsedRealtime()
        val wedge: String? = synchronized(link) {
            when {
                link.closed -> return
                !link.subscriptionDone &&
                    now - link.createdAtMs > GATT_SETUP_TIMEOUT_MS ->
                    "BLE link to $address did not finish connecting " +
                        "and subscribing within " +
                        "${GATT_SETUP_TIMEOUT_MS / 1000} s; dropping " +
                        "it so the next scan window reconnects."
                link.inFlight && link.inFlightSinceMs != 0L &&
                    now - link.inFlightSinceMs > GATT_OP_TIMEOUT_MS ->
                    "BLE operation to $address was not confirmed " +
                        "within ${GATT_OP_TIMEOUT_MS / 1000} s; " +
                        "dropping the link so the next scan window " +
                        "reconnects."
                else -> null
            }
        }
        if (wedge != null) {
            dropClientLink(link.gatt, wedge)
            return
        }
        // Still healthy (or still within its budget): check again
        // later. A refused post means the worker is quitting;
        // stopInternal clears the link, so nothing is lost.
        worker?.postDelayed(
            { checkClientLink(address, link) },
            GATT_LINK_CHECK_MS,
        )
    }

    /**
     * Drops one GATT client link completely: removed from
     * [clientLinks] (so the next scan window may reconnect to that
     * peer), its queue cleared and marked closed (so no queued frame
     * is issued on a dead connection), and the GATT connection
     * disconnected and closed. Used when a link can never become
     * usable — service discovery refused or failed, or the peer has
     * no RMP service/characteristic — where waiting for a disconnect
     * callback would wedge the peer in [clientLinks] forever (the
     * connection is still up, so that callback may never come).
     * Idempotent against the disconnect callback, which only cleans
     * up a link that is still the registered one. The reason is
     * reported through [onError] only when this call actually
     * dropped the registered link while the transport is running:
     * a duplicate or stale drop (the disconnect callback or the
     * watchdog got there first, a replacement link already
     * subscribed and cleared the warning) used to report anyway,
     * overwriting the healthy state with a dead link's reason
     * that no later subscription would clear — the replacement
     * already had its subscription. A drop after Bluetooth off /
     * STOP likewise stays silent beside the whole-radio warning
     * (see advertisingFailed). A later successful subscription
     * clears a reported reason through [onStatus] (see
     * onDescriptorWrite).
     */
    @SuppressLint("MissingPermission")
    private fun dropClientLink(gatt: BluetoothGatt, reason: String) {
        val address = gatt.device.address
        val link = clientLinks[address]
        val droppedRegistered = link != null && link.gatt === gatt
        if (link != null && droppedRegistered) {
            clientLinks.remove(address)
            synchronized(link) {
                link.closed = true
                link.queue.clear()
            }
            peerMtu.remove(address)
        }
        try {
            gatt.disconnect()
        } catch (_: Exception) {
        }
        try {
            gatt.close()
        } catch (_: Exception) {
        }
        if (droppedRegistered && running) {
            reportPersistentLinkError(reason)
        }
    }

    // ---- GATT operation queues -------------------------------------------
    //
    // Android's GATT client allows one outstanding operation per
    // connection: a second writeCharacteristic (or descriptor write)
    // issued before the first one's callback is refused and the
    // frame is lost. The mesh produces bursts by design — the
    // beacon thread sends a beacon and then the route updates, a
    // relay forwards what it just received, a triggered route
    // update answers a neighbor's — so every client operation goes
    // through the link's FIFO queue and only the head runs. The
    // CCCD subscription is an operation in the same queue, ahead of
    // frame writes, which also keeps it from colliding with the
    // MTU exchange (it is enqueued only after onMtuChanged) or with
    // a frame write. Server notifications get the same treatment
    // (one in flight, advanced by onNotificationSent).
    // Inference from the Android GATT contract, not a phone
    // measurement: this has not run on a real phone yet.

    private fun enqueueClientWrite(
        address: String,
        link: ClientLink,
        data: ByteArray,
    ): Boolean {
        synchronized(link) {
            if (link.closed || link.queue.size >= MAX_GATT_QUEUE) {
                return false
            }
            link.queue.addLast(ClientOp.Write(data.copyOf()))
        }
        drainClientQueue(address, link)
        return true
    }

    private fun enqueueSubscription(address: String) {
        val link = clientLinks[address] ?: return
        synchronized(link) {
            // Both halves of setup must be done (see
            // onServicesDiscovered): subscribing before discovery
            // finds no characteristic, and subscribing before the
            // MTU exchange collides with it as a second outstanding
            // GATT operation. Whichever callback finishes second
            // calls this again, so holding off here loses nothing.
            if (link.closed || link.subscriptionEnqueued ||
                link.subscribed || !link.servicesDiscovered ||
                !link.mtuReady
            ) {
                return
            }
            link.subscriptionEnqueued = true
            // Ahead of frame writes queued while the MTU exchange
            // was still running: subscribing first is what opens
            // the peer -> us notification path. A fresh instance per
            // link: the refusal counter lives on the operation, so
            // a shared singleton would accumulate refusals across
            // peers and restarts and eventually drop every future
            // subscription on its first refusal.
            link.queue.addFirst(ClientOp.Subscribe())
        }
        drainClientQueue(address, link)
    }

    /**
     * Re-arm a failed CCCD subscription after
     * [SUBSCRIPTION_RETRY_MS], at most [MAX_SUBSCRIPTION_RETRIES]
     * times per chain. The write gate stays open meanwhile
     * (subscriptionDone), so our frames keep flowing; only the
     * peer -> us notification path waits for the retry. A retry
     * that finds the link dropped, replaced or already subscribed
     * does nothing.
     *
     * Exhausting the chain used to be a death — the last bounded
     * retry chain in either transport that still gave up for
     * good: nothing else ever re-subscribes a link that stays up
     * (the watchdog leaves it alone once subscriptionDone opens
     * the write gate, and the scan never reconnects an address
     * already in clientLinks), so a transient cause lasting
     * longer than the ~2.5 minutes of retries — a permission
     * revoked mid-test and granted back, a stack that keeps
     * answering GATT errors for a few minutes — left peer -> us
     * notifications dead until STOP/START erased the queued
     * messages, while writes to that peer kept flowing and the
     * warning kept saying the subscription was being retried.
     * It is now a pause, like BLE advertising and every Wi-Fi
     * Direct chain: exhausting the attempts sets
     * [ClientLink.subscriptionPaused], and the next broadcast
     * (the beacon round, ~30 s) restarts the chain with a fresh
     * budget. A refused timer post pauses the same way instead
     * of losing the retry: the attempt was already counted and
     * no failure callback is coming to schedule another.
     * Inference from the code, not a phone measurement.
     */
    private fun scheduleSubscriptionRetry(address: String, link: ClientLink) {
        synchronized(link) {
            if (link.closed || link.subscribed) return
            if (link.subscriptionRetries >= MAX_SUBSCRIPTION_RETRIES) {
                link.subscriptionPaused = true
                return
            }
            link.subscriptionRetries++
            link.subscriptionEnqueued = false
        }
        val posted = worker?.postDelayed(
            {
                if (running && clientLinks[address] === link) {
                    enqueueSubscription(address)
                }
            },
            SUBSCRIPTION_RETRY_MS,
        )
        if (posted != true) {
            synchronized(link) {
                if (!link.closed && !link.subscribed) {
                    link.subscriptionPaused = true
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun drainClientQueue(address: String, link: ClientLink) {
        while (true) {
            val op = synchronized(link) {
                if (link.closed || link.inFlight) return
                val head = link.queue.firstOrNull() ?: return
                // Frame writes wait for the subscription: before it,
                // the MTU exchange may still be running and a write
                // would be refused as a second outstanding operation.
                if (head is ClientOp.Write && !link.subscriptionDone) {
                    return
                }
                link.queue.removeFirst()
                link.inFlight = true
                link.inFlightSinceMs = SystemClock.elapsedRealtime()
                head
            }
            // Issuing the operation can throw instead of refusing
            // synchronously (SecurityException when the Bluetooth
            // permission is revoked mid-test, IllegalStateException
            // from a dying stack). Uncaught, the throw escapes with
            // inFlight still set: no callback will ever clear it,
            // so this link's queue wedges forever — every later
            // frame is queued, reported handed off, and never
            // written, even after the permission is granted back.
            // A throw is a refusal: the bounded retry below either
            // recovers or drops the operation and opens the write
            // gate, exactly like a synchronous refusal.
            val started = try {
                when (op) {
                    is ClientOp.Subscribe -> startSubscription(link)
                    is ClientOp.Write -> startClientWrite(address, link, op.data)
                }
            } catch (e: Exception) {
                Log.w(TAG, "BLE operation to $address threw.", e)
                OpStart.REFUSED
            }
            when (started) {
                OpStart.STARTED -> return // callback drains the next op
                OpStart.DONE -> {
                    // Nothing was issued (no characteristic, frame no
                    // longer fits the MTU, subscription impossible):
                    // the link is free, move to the next operation.
                    synchronized(link) { link.inFlight = false }
                }
                OpStart.REFUSED -> {
                    // The stack refused synchronously: something we
                    // do not track is still outstanding on this
                    // connection. Put the operation back at the head
                    // and retry shortly, a bounded number of times,
                    // instead of dropping the frame on the spot.
                    val retry = synchronized(link) {
                        link.inFlight = false
                        if (link.closed) {
                            false
                        } else if (++op.attempts > MAX_GATT_OP_ATTEMPTS) {
                            false
                        } else {
                            link.queue.addFirst(op)
                            true
                        }
                    }
                    if (!retry) {
                        if (op is ClientOp.Subscribe) {
                            // A dropped subscription must still open
                            // the write gate: frame writes wait for
                            // subscriptionDone, so leaving it false
                            // wedges this link's queue forever —
                            // broadcast() keeps reporting frames
                            // handed off while none is ever written.
                            // The write path does not depend on the
                            // subscription; only peer -> us
                            // notifications do.
                            synchronized(link) { link.subscriptionDone = true }
                            reportPersistentLinkError(
                                "BLE subscription to $address was " +
                                    "refused $MAX_GATT_OP_ATTEMPTS " +
                                    "times; frames from that peer may " +
                                    "not arrive over BLE yet, but writes " +
                                    "to it continue and the subscription " +
                                    "is retried."
                            )
                            scheduleSubscriptionRetry(address, link)
                        } else {
                            reportTransientLinkError(
                                "BLE operation to $address was refused " +
                                    "$MAX_GATT_OP_ATTEMPTS times; dropping " +
                                    "one queued frame for that peer."
                            )
                        }
                        continue
                    }
                    val posted = worker?.postDelayed(
                        { drainClientQueue(address, link) },
                        GATT_OP_RETRY_MS,
                    )
                    if (posted != true) {
                        // No worker to retry on (transport stopping):
                        // the queue is cleared by stopInternal.
                        return
                    }
                    return
                }
            }
        }
    }

    /** Issue the CCCD subscription write for [link]'s peer. */
    @SuppressLint("MissingPermission")
    private fun startSubscription(link: ClientLink): OpStart {
        val gatt = link.gatt
        val characteristic = gatt.getService(SERVICE_UUID)
            ?.getCharacteristic(FRAME_CHARACTERISTIC_UUID)
        val cccd = characteristic?.getDescriptor(CCCD_UUID)
        if (characteristic == null || cccd == null) {
            // No characteristic/descriptor to subscribe to: mark the
            // subscription done so queued frame writes are not held
            // forever behind an impossible operation.
            synchronized(link) { link.subscriptionDone = true }
            reportPersistentLinkError(
                "BLE peer ${gatt.device.address} has no subscribable " +
                    "characteristic; frames from that peer may not " +
                    "arrive over BLE yet — retrying the subscription " +
                    "while writes continue."
            )
            scheduleSubscriptionRetry(gatt.device.address, link)
            return OpStart.DONE
        }
        gatt.setCharacteristicNotification(characteristic, true)
        val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // API 33+ overload takes the value as a parameter and
            // returns an Int status, like writeCharacteristic above.
            gatt.writeDescriptor(
                cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            ) == BluetoothGatt.GATT_SUCCESS
        } else {
            @Suppress("DEPRECATION")
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            @Suppress("DEPRECATION")
            gatt.writeDescriptor(cccd)
        }
        return if (started) OpStart.STARTED else OpStart.REFUSED
    }

    /** Issue one frame write to [link]'s peer. */
    @SuppressLint("MissingPermission")
    private fun startClientWrite(
        address: String,
        link: ClientLink,
        data: ByteArray,
    ): OpStart {
        // Re-check the MTU at issue time: it was checked when the
        // frame was queued, but the negotiated value is the one
        // that decides whether the write can carry the frame whole.
        val mtu = peerMtu[address] ?: DEFAULT_MTU
        if (data.size > mtu - ATT_HEADER_BYTES) return OpStart.DONE
        val characteristic = link.gatt.getService(SERVICE_UUID)
            ?.getCharacteristic(FRAME_CHARACTERISTIC_UUID)
            ?: return OpStart.DONE
        return if (writeCharacteristic(link.gatt, characteristic, data)) {
            OpStart.STARTED
        } else {
            OpStart.REFUSED
        }
    }

    private fun enqueueNotify(device: BluetoothDevice, data: ByteArray): Boolean {
        synchronized(notifyQueue) {
            if (notifyQueue.size >= MAX_GATT_QUEUE) return false
            notifyQueue.addLast(NotifyOp(device, data.copyOf()))
        }
        drainNotifyQueue()
        return true
    }

    @SuppressLint("MissingPermission")
    private fun drainNotifyQueue() {
        while (true) {
            val op = synchronized(notifyQueue) {
                if (notifyInFlight) return
                val head = notifyQueue.firstOrNull() ?: return
                notifyQueue.removeFirst()
                notifyInFlight = true
                notifyInFlightAddress = head.device.address
                notifyInFlightOp = head
                head
            }
            val server = gattServer
            val characteristic = serverCharacteristic
            val mtu = serverMtu[op.device.address] ?: DEFAULT_MTU
            // notifyPeer can throw instead of returning false
            // (SecurityException on a revoked permission):
            // uncaught, it escapes with notifyInFlight still set
            // and wedges every later notification to every
            // subscriber, even after the permission returns. A
            // throw is a refusal, handled like one below.
            val sent = try {
                server != null && characteristic != null &&
                    subscribers.containsKey(op.device.address) &&
                    op.data.size <= mtu - ATT_HEADER_BYTES &&
                    notifyPeer(server, characteristic, op.device, op.data)
            } catch (e: Exception) {
                Log.w(
                    TAG,
                    "BLE notification to ${op.device.address} threw.",
                    e,
                )
                false
            }
            if (sent) {
                // onNotificationSent normally drains the next one,
                // but it is the ONLY release: if it never arrives
                // (the peer vanished without a disconnect callback,
                // the stack wedged) the queue stayed held forever —
                // every later notification to every subscriber
                // queued behind this one while broadcast() reported
                // frames handed off. The ATT transaction timeout is
                // 30 s (Bluetooth Core Spec, Vol 3, Part F, 3.3.3):
                // past it the transaction is dead by definition, so
                // release the queue then and say so. The check is
                // by operation identity, so it cannot release a
                // newer notification to the same peer, and a refused
                // post (worker quitting) loses nothing stopInternal
                // does not already clear. Inference from the GATT
                // contract, not a phone measurement.
                worker?.postDelayed(
                    {
                        val released = synchronized(notifyQueue) {
                            if (notifyInFlightOp !== op) {
                                false
                            } else {
                                notifyInFlight = false
                                notifyInFlightAddress = null
                                notifyInFlightOp = null
                                true
                            }
                        }
                        if (released) {
                            reportTransientLinkError(
                                "BLE notification to " +
                                    "${op.device.address} was not " +
                                    "confirmed within " +
                                    "${GATT_OP_TIMEOUT_MS / 1000} s; " +
                                    "releasing the notification " +
                                    "queue so later frames can flow."
                            )
                            drainNotifyQueue()
                        }
                    },
                    GATT_OP_TIMEOUT_MS,
                )
                return
            }
            // Refused or no longer sendable (peer gone, MTU shrank,
            // server closed): drop this notification and move on —
            // holding the queue behind it would stall every later
            // frame to every subscriber.
            synchronized(notifyQueue) {
                notifyInFlight = false
                notifyInFlightAddress = null
                notifyInFlightOp = null
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun notifyPeer(
        server: BluetoothGattServer,
        characteristic: BluetoothGattCharacteristic,
        device: BluetoothDevice,
        data: ByteArray,
    ): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // API 33+ overload takes the value as a parameter and
            // returns a status Int (0 = GATT_SUCCESS). The old
            // 3-argument overload is deprecated in API 33 because
            // reading characteristic.value is not memory-safe.
            // VERIFY IN ANDROID STUDIO: confirm the 4-argument
            // overload returns Int with GATT_SUCCESS == 0 on API 34,
            // and that no characteristic.setValue call is needed.
            server.notifyCharacteristicChanged(
                device, characteristic, false, data
            ) == BluetoothGatt.GATT_SUCCESS
        } else {
            @Suppress("DEPRECATION")
            characteristic.value = data
            @Suppress("DEPRECATION")
            server.notifyCharacteristicChanged(device, characteristic, false)
        }
    }

    @SuppressLint("MissingPermission")
    private fun writeCharacteristic(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        data: ByteArray,
    ): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // API 33+ overload: writeCharacteristic(characteristic,
            // value, writeType) returns an Int status synchronously;
            // the result of the write itself still arrives in
            // onCharacteristicWrite. WRITE_TYPE_DEFAULT requests a
            // response, so a failed write is visible.
            // VERIFY IN ANDROID STUDIO: confirm this overload returns
            // Int (not Boolean) on API 34 and that GATT_SUCCESS == 0
            // is the right success check for the synchronous return.
            gatt.writeCharacteristic(
                characteristic, data,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            ) == BluetoothGatt.GATT_SUCCESS
        } else {
            @Suppress("DEPRECATION")
            characteristic.value = data
            @Suppress("DEPRECATION")
            characteristic.writeType =
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            @Suppress("DEPRECATION")
            gatt.writeCharacteristic(characteristic)
        }
    }

    /**
     * One GATT client connection and its operation queue. All fields
     * are guarded by synchronized(link); the GATT calls themselves
     * are issued outside that lock (see drainClientQueue).
     */
    private class ClientLink(val gatt: BluetoothGatt) {
        val queue = ArrayDeque<ClientOp>()
        var inFlight = false
        // Setup halves, in either callback order (see
        // onServicesDiscovered): the subscription is enqueued
        // only when both are true.
        var servicesDiscovered = false
        var mtuReady = false
        var subscriptionEnqueued = false
        // subscriptionDone opens the frame-write gate once a
        // subscription attempt has finished, success or not;
        // subscribed is the peer -> us notification path actually
        // being open, and is what stops subscription retries.
        var subscriptionDone = false
        var subscribed = false
        var subscriptionRetries = 0
        // True when the bounded subscription retry chain
        // exhausted its attempts while still unsubscribed: the
        // next broadcast restarts it with a fresh budget (see
        // scheduleSubscriptionRetry).
        var subscriptionPaused = false
        var closed = false
        // Watchdog clocks (see checkClientLink): when this link was
        // registered, and when the operation now in flight was
        // issued (0 when none is). Guarded by synchronized(link),
        // like every other field here.
        val createdAtMs = SystemClock.elapsedRealtime()
        var inFlightSinceMs = 0L
    }

    /**
     * One queued GATT client operation; [attempts] counts refusals.
     * [Subscribe] is a class, not an object: its counter must be
     * per link, or refusals accumulate across peers and restarts.
     */
    private sealed class ClientOp {
        var attempts = 0

        class Write(val data: ByteArray) : ClientOp()
        class Subscribe : ClientOp()
    }

    /** One queued server notification. */
    private class NotifyOp(val device: BluetoothDevice, val data: ByteArray)

    /** How issuing one queued operation went (see drainClientQueue). */
    private enum class OpStart { STARTED, DONE, REFUSED }

    companion object {
        private const val TAG = "RmpBle"

        // RMP service and characteristic UUIDs (128-bit, generated for
        // this project; not a Bluetooth SIG assigned number).
        val SERVICE_UUID: UUID =
            UUID.fromString("8f3a1b00-1c2d-4e5f-9a6b-7c8d9e0f1a2b")
        val FRAME_CHARACTERISTIC_UUID: UUID =
            UUID.fromString("8f3a1b01-1c2d-4e5f-9a6b-7c8d9e0f1a2b")
        private val SERVICE_PARCEL_UUID = ParcelUuid(SERVICE_UUID)

        // Client Characteristic Configuration Descriptor (0x2902,
        // Bluetooth SIG assigned): the standard descriptor peers
        // write to subscribe to notifications.
        val CCCD_UUID: UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        /** ATT MTU before negotiation; usable payload is MTU - 3. */
        const val DEFAULT_MTU: Int = 23

        /**
         * MTU requested from every peer: 517 is the ATT maximum,
         * and a 512-byte frame needs MTU 515 (512 + 3 header
         * bytes) — requesting 512 left the usable payload at 509,
         * so the largest frames this transport claims to accept
         * were refused on every BLE link.
         */
        const val REQUESTED_MTU: Int = 517

        /**
         * Smallest usable payload (MTU - 3) worth keeping a link
         * for: a presence beacon is ~164 bytes today, so below
         * that no discovery frame can cross and the link is
         * useless to the mesh however healthy it looks.
         */
        const val MIN_USEFUL_PAYLOAD_BYTES: Int = 164

        /** Bytes of ATT header in every ATT packet (opcode + handle). */
        const val ATT_HEADER_BYTES: Int = 3

        /**
         * Largest frame that fits the scan response as service data:
         * 31-byte packet minus flags (3), service-data header (2) and
         * the 16-byte service UUID. Larger frames go over GATT only.
         */
        const val MAX_BEACON_BYTES: Int = 10

        /** Scan on-time per duty-cycle window. */
        const val SCAN_WINDOW_MS: Long = 10_000L

        /** Scan off-time per duty-cycle window. */
        const val SCAN_REST_MS: Long = 20_000L

        /** Maximum simultaneous GATT client connections (battery/RAM). */
        const val MAX_GATT_CONNECTIONS: Int = 4

        /**
         * Maximum queued GATT operations per connection (and queued
         * notifications overall). A burst is a beacon plus a few
         * route updates; 32 is far above that, and a peer that
         * cannot drain 32 frames is gone or wedged — refusing new
         * frames for it beats queueing without bound.
         */
        const val MAX_GATT_QUEUE: Int = 32

        /** Synchronous refusals tolerated before a queued op is dropped. */
        const val MAX_GATT_OP_ATTEMPTS: Int = 5

        /** Delay before retrying a synchronously refused GATT operation. */
        const val GATT_OP_RETRY_MS: Long = 500L

        /** Spacing between CCCD subscription retries (one beacon round). */
        const val SUBSCRIPTION_RETRY_MS: Long = 30_000L

        /** Failed subscriptions retried per chain before pausing until the next broadcast. */
        const val MAX_SUBSCRIPTION_RETRIES: Int = 5

        /** Spacing between advertising retries (one scan cycle). */
        const val ADVERTISE_RETRY_MS: Long = 30_000L

        /** Transient advertising failures retried before pausing (next broadcast restarts). */
        const val MAX_ADVERTISE_ATTEMPTS: Int = 5

        /** Spacing between GATT server reopen attempts (one beacon round). */
        const val GATT_SERVER_RETRY_MS: Long = 30_000L

        /** Spacing between failed-restart retries (one beacon round). */
        const val RESTART_RETRY_MS: Long = 30_000L

        /** How often each GATT client link's watchdog checks it. */
        const val GATT_LINK_CHECK_MS: Long = 10_000L

        /**
         * Longest a client link may take to connect, discover,
         * exchange MTU and subscribe before the watchdog drops it
         * (see checkClientLink). Generous: the whole sequence
         * normally takes seconds, and 30 s is one scan cycle.
         */
        const val GATT_SETUP_TIMEOUT_MS: Long = 30_000L

        /**
         * Longest one GATT operation (client write/descriptor, or
         * server notification) may stay unconfirmed before it is
         * treated as dead: the ATT transaction timeout is 30 s
         * (Bluetooth Core Spec, Vol 3, Part F, 3.3.3).
         */
        const val GATT_OP_TIMEOUT_MS: Long = 30_000L
    }
}
