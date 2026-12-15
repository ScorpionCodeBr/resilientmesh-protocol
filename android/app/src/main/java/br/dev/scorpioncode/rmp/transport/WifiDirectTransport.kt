// ResilientMesh Protocol (RMP) — v0.6: real Wi-Fi Direct transport.
//
// Implements the core `RmpTransport` interface (see
// android/core/.../rmp/Transport.kt) over real Wi-Fi Direct (Wi-Fi
// P2P). The transport knows nothing about packets, fragments, ACKs or
// beacons — it moves raw frames and delivers received frames unchanged.
//
// Framing matches the Python LoopbackTCP transport
// (rmp/transports.py): each frame on the wire is a 4-byte big-endian
// length followed by exactly that many bytes. Keeping the same framing
// means the same parser works on both sides.
//
// Topology: Wi-Fi Direct has no true broadcast — one phone must be the
// group owner (GO) and every other phone connects to it. The GO is
// the relay hub: a frame sent to the GO is forwarded to every other
// connected client. A client sends its frames to the GO, which relays
// them. This is a star, not a mesh, at the radio layer; multi-hop
// meshing stays the protocol layer's job.
//
// Compiles (assembleDebug verified 2026-12-08) but has not run on a
// real phone yet. See the VERIFY IN ANDROID STUDIO
// comments and android/app/Battery.md before any claim is made.
package br.dev.scorpioncode.rmp.transport

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import br.dev.scorpioncode.rmp.RmpTransport
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Wi-Fi Direct transport for RMP.
 *
 * @param context Any context; the application context is kept, so
 *   passing an Activity does not leak it.
 * @param onError Best-effort error sink, tagged with the subsystem
 *   that failed ("wifi", "group", "relay", "relay-client",
 *   "uplink", "frame"). The [RmpTransport] interface has no error
 *   callback, so failures that happen after [start] (group
 *   dropped, relay socket died) are reported here instead of being
 *   swallowed. The tag matters: the subsystems fail and recover
 *   independently, so a recovery reported through [onStatus] must
 *   clear only its own subsystem's warning in the service — with
 *   one warning per radio, the group forming erased a standing
 *   relay-server failure and the status line read healthy while
 *   no client could connect. Defaults to logging.
 * @param onStatus Recovery sink, tagged with the subsystem that
 *   recovered, for the same reason.
 */
class WifiDirectTransport(
    context: Context,
    private val onError: (String, String) -> Unit = { _, msg -> Log.e(TAG, msg) },
    private val onStatus: (String, String) -> Unit = { _, msg -> Log.i(TAG, msg) },
) : RmpTransport {

    override val name: String = "wifi-direct"

    /**
     * Largest single frame this transport accepts. 1 MB matches the
     * Python simulated profiles; a TCP stream has no small packet
     * limit, but an unbounded frame would let one peer exhaust memory,
     * so the length prefix is capped and oversized frames are dropped
     * with the connection closed.
     */
    override val maxPayloadBytes: Int = 1_000_000

    // A failed first start stays armed and retries (see start()):
    // the node must not stop this transport for failing to start
    // while the other radio carries the mesh.
    override val retriesFailedStart: Boolean = true

    // Sender strings are peer handles — the immediate socket
    // peer's remote address — never a node_id, which this
    // transport cannot know. The node binds handle to node_id
    // from a verified beacon and directs routed packets and ACKs
    // back through unicastToPeer (see Transport.kt, SPEC 6.6).
    // For a frame the group owner relayed, the immediate peer is
    // the group owner: that is the correct next hop back.
    override val reportsPeerHandles: Boolean = true

    private val appContext: Context = context.applicationContext
    private val manager: WifiP2pManager? =
        appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager

    // The WifiP2pManager channel. A null channel at start means
    // Wi-Fi Direct is unavailable on this device; a null channel
    // later means re-initialization after a channel death failed
    // and must be retried (see ensureChannel) — every manager call
    // needs a channel, so a channel that stays null wedges
    // discovery, formation and group removal while the sockets
    // of a formed group keep working and hide it.
    @Volatile
    private var channel: WifiP2pManager.Channel? = null

    // Guards channel (re)initialization: broadcast threads, the
    // main-thread receiver and the worker timers can all find a
    // null channel at once, and two rival initialize() calls
    // would leave one channel overwritten — its query answers
    // then dropped as stale-channel reports.
    private val channelLock = Any()

    // Which channel generation may act through the channel
    // listener. onChannelDisconnected names no channel, so with
    // one shared listener a disconnect for a channel a Wi-Fi
    // toggle or STOP already replaced was indistinguishable from
    // the new channel's own once the restart made `running` true
    // again — the stale report force-reinitialized the healthy
    // new channel (discarding it, so every query and action
    // already issued on it was dropped as stale), wrote a group
    // warning beside the recovered radio, and scheduled a
    // reconnect the formed group did not need; a duplicate
    // disconnect for the same dead channel, delivered after its
    // replacement was already up, did the same. Each initialized
    // channel therefore gets its own listener carrying its
    // generation, and only the current generation acts. Guarded
    // by synchronized(channelLock), like the channel it
    // identifies. Inference from the WifiP2pManager contract,
    // not a phone measurement.
    private var nextChannelGeneration = 0
    private var currentChannelGeneration = 0

    @Volatile
    private var onReceive: ((ByteArray, String?) -> Unit)? = null

    @Volatile
    private var running = false

    // True from start() until stop(): the transport is
    // wanted. Wi-Fi being switched off stops the group/socket work
    // but keeps this set (and the receiver registered), so turning
    // Wi-Fi back on restarts discovery/group formation by itself.
    // Without it, toggling Wi-Fi during a field test killed Wi-Fi
    // Direct — the only radio unicast rides in this build — while
    // the node and UI still claimed the mesh was running.
    @Volatile
    private var desiredRunning = false

    // A restart after Wi-Fi came back that FAILED (permission
    // revoked while it was off, initialize() returning a null
    // channel): the ENABLED broadcast is an edge, not a level,
    // so it never fires again while Wi-Fi stays on, and nothing
    // else called startInternal — one failed restart left Wi-Fi
    // Direct dead for the rest of the test even after the tester
    // fixed the cause, with STOP/START (which erases queued
    // messages) the only way back. broadcast() now retries a
    // failed restart, spaced [RESTART_RETRY_MS] like the other
    // beacon-round retries; the flag is set only by a failed
    // restart attempt, so a radio that is simply off is never
    // hammered, and switching Wi-Fi off again clears it (the
    // next ENABLED owns the restart). Guarded by
    // synchronized(restartLock): the receiver runs on the main
    // thread, broadcast() on the beacon/send/relay threads, and
    // two rival startInternal calls would leave one worker/
    // channel overwritten. Inference from the code, not a phone
    // measurement.
    private val restartLock = Any()
    @Volatile
    private var restartFailed = false
    private var lastRestartAttemptMs = 0L
    private var lastRestartError: String? = null

    @Volatile
    private var receiverRegistered = false

    /** True once a Wi-Fi Direct group exists and we are part of it. */
    @Volatile
    private var grouped = false

    /** True when this phone is the group owner (the relay hub). */
    @Volatile
    private var isGroupOwner = false

    /** Address of the group owner; null while we are the GO or ungrouped. */
    @Volatile
    private var groupOwnerAddress: InetAddress? = null

    // Reconnection attempts since the group last dropped. Reset on
    // every successful group formation; capped so a phone in an empty
    // field does not retry in a tight loop forever — exhausting the
    // cap is a pause, not a death (see reconnectGaveUp).
    private val reconnectAttempts = AtomicInteger(0)

    // True when the reconnect chain exhausted its attempts while this
    // phone stayed ungrouped. The next broadcast (the beacon round
    // guarantees one every ~30 s) restarts it with a fresh attempt
    // budget — the same rule the uplink and the relay server already
    // follow. Giving up used to be terminal: broadcast() returned
    // false at once while ungrouped and nothing re-ran discovery, so
    // a peer that appeared (or finally accepted the invitation) after
    // the cap was never joined, Wi-Fi Direct stayed dead until
    // STOP/START, and STOP/START erases the queued messages the field
    // test was waiting on. The flag (not the attempt counter) is what
    // broadcast checks, so broadcasts during the normal backoff
    // cannot bypass it and hammer discovery. Inference from the code,
    // not a phone measurement.
    @Volatile
    private var reconnectGaveUp = false

    // One reconnect chain at a time (see scheduleReconnect): several
    // failure paths can report the same episode — a group drop and a
    // channel disconnect together, a create failure followed by the
    // forming timeout — and each used to stack its own timer and
    // increment the attempt counter, so the cap could be exhausted
    // by stacked calls for one episode instead of by sequential
    // attempts, leaving Wi-Fi Direct, the only radio unicast rides
    // in this build, dead until STOP/START.
    private val reconnectScheduled = AtomicBoolean(false)

    private var workerThread: HandlerThread? = null
    private var worker: Handler? = null

    // Sockets. The GO keeps one accepted socket per client; a client
    // keeps one socket to the GO. All socket I/O runs on plain
    // background threads, never on the main thread (Android throws
    // NetworkOnMainThreadException otherwise).
    private var serverSocket: ServerSocket? = null
    private var serverThread: Thread? = null

    // True when the relay server exhausted its bind/accept retries
    // while this phone stayed group owner. The next broadcast (the
    // beacon round guarantees one every ~30 s) restarts it: giving
    // up used to be terminal for the group, so a port that freed
    // itself a minute later — the previous server's TIME_WAIT
    // expiring, the other app closing — still left Wi-Fi Direct
    // dead until STOP/START, and STOP/START erases the queued
    // messages the field test was waiting on. Inference from the
    // socket contract, not a phone measurement.
    @Volatile
    private var serverGaveUp = false

    // Relay-server generation. closeAllSockets() bumps it, so a
    // server thread from a previous group (or a previous
    // STOP/START) can tell it is stale: its accept() failing
    // because stop closed its socket must not be reported as a
    // fresh failure, and it must not retry a bind for a group
    // this phone no longer owns.
    private val serverGeneration = AtomicInteger(0)
    private val clientSockets = ConcurrentHashMap<String, Socket>()

    // Guards registering an accepted client against closeRelayServer
    // clearing the map (see serveClient): the generation check and
    // the put must be atomic with the generation bump and the
    // clear, or a socket accepted just before a group drop can
    // register after the clear and outlive its group.
    private val clientSocketsLock = Any()

    // One bounded writer queue + thread per socket (see writeFrame):
    // a socket write has no timeout, so writing synchronously on the
    // caller's thread let one peer that walked out of range — send
    // buffer full of unacknowledged frames — stall the beacon
    // thread, every broadcast to the other clients, and the relay
    // reader behind it, until the 90 s read timeout closed the
    // socket: three missed beacon rounds, exactly the neighbor
    // expiry horizon, on BOTH radios because the same thread
    // beacons on BLE first and then blocks here. Enqueueing is
    // non-blocking; a peer whose queue fills is refused and closed
    // by the caller, like a failed write already was. Inference
    // from the socket contract, not a phone measurement.
    private val socketWriters = ConcurrentHashMap<Socket, SocketWriter>()
    private var uplinkSocket: Socket? = null
    private var uplinkOut: DataOutputStream? = null

    // Uplink identity guard. Android can deliver the
    // CONNECTION_CHANGED broadcast more than once for the same
    // group; without this guard each repeat spawned another uplink
    // socket to the group owner, overwrote uplinkSocket, and when
    // the older socket's reader thread finally exited its cleanup
    // closed whichever socket uplinkSocket then pointed at — the
    // new, healthy one. Unicast rides Wi-Fi Direct only in this
    // build, so that read in the field as "test 2 failed" for no
    // radio reason. connectUplink is therefore idempotent for the
    // same group-owner address, and a reader thread only ever
    // closes its own socket.
    @Volatile
    private var uplinkAddress: InetAddress? = null
    private val uplinkConnecting = AtomicBoolean(false)

    // Uplink retry state (see scheduleUplinkRetry): attempts since
    // the uplink last connected, and a guard so the reader thread,
    // a failed broadcast and a failed connect cannot stack retries.
    private val uplinkRetryAttempts = AtomicInteger(0)
    private val uplinkRetryScheduled = AtomicBoolean(false)

    // True when the uplink exhausted its retries while this phone
    // stayed a client of the group. The next broadcast restarts it
    // with a fresh attempt budget (see broadcast): the retry chain
    // covers the group owner's relay server starting late, but a
    // server that comes back after the chain gave up — the owner
    // phone restarted the mesh, its own server recovered — was
    // never reconnected to, because nothing re-ran connectUplink
    // while the group stayed formed and broadcast() with no uplink
    // simply returned false. The flag (not the attempt counter) is
    // what broadcast checks, so broadcasts during the normal
    // backoff cannot bypass it and hammer the group owner.
    // Inference from the code, not a phone measurement.
    @Volatile
    private var uplinkGaveUp = false

    // Set while a group is being formed, so a second create/connect
    // attempt cannot race the first. Every formation attempt also
    // arms a timeout (see beginForming): connect()/createGroup()
    // onSuccess only means the request was accepted — the group
    // itself forms asynchronously and is confirmed by the
    // connection broadcast. If the peer declines the invitation or
    // it expires, that broadcast may never come, and without a
    // timeout formingGroup would stay set forever: onPeersAvailable
    // returns early, the create-our-own-group timer cannot claim
    // the flag, and Wi-Fi Direct — the only radio unicast rides in
    // this build — stays dead until STOP/START with nothing on the
    // status screen saying why. The generation counter keeps a
    // stale timeout from cancelling a newer attempt.
    private val formingGroup = AtomicBoolean(false)
    private val formingGeneration = AtomicInteger(0)

    // Connection-info re-query state (see scheduleConnectionInfoRetry):
    // a client can be told a group formed while the group owner's
    // address in that same report is still null. Grouped with no
    // address is a dead end — no uplink can connect, peer handling
    // and the reconnect chain both return early because grouped is
    // true, and the broadcast restart needs an address — so the
    // address is re-asked with backoff instead of only reported.
    // Exhausting the attempts is a pause, not a death: the next
    // broadcast re-asks with a fresh budget, like every other
    // give-up in this transport.
    private val connectionInfoAttempts = AtomicInteger(0)
    private val connectionInfoRetryScheduled = AtomicBoolean(false)

    @Volatile
    private var connectionInfoGaveUp = false

    // True while the group-owner-address warning stands. It is
    // reported under its own subsystem ("group-address"), not
    // "group": the address arriving is not a group formation —
    // grouped was already true, so the group-formed recovery in
    // onConnectionInfo (which fires only on the ungrouped ->
    // grouped edge) never ran for it, and the "address is not
    // known yet" warning stood on the status line for the rest
    // of the test beside a working uplink, a recovered radio
    // recorded as broken. Sharing the "group" subsystem would
    // also have let a later group warning overwrite it (or its
    // recovery clear that newer warning). The warning now
    // clears when a usable group report arrives — the address
    // known, or this phone now the owner — and when the group
    // drops, which makes it moot. Inference from the code, not
    // a phone measurement.
    @Volatile
    private var groupAddressWarningStanding = false

    // True while a "group" warning stands. Its recovery used to
    // fire only on the ungrouped -> grouped edge in
    // onConnectionInfo, but several group warnings are reported
    // while this phone already counts itself grouped: the
    // framework channel dying under a formed group, a peer
    // discovery/request failure arriving after the group formed,
    // a create/connect throw racing an adopted group. None of
    // those is followed by a formation edge — the group is
    // already there — so the warning stood on the status line
    // for the rest of the test beside a working group, a
    // recovered radio recorded as broken (the same hole the
    // group-address warning had, one subsystem over). The
    // warning now clears on any usable group report — this
    // phone the owner, or the owner's address known — not only
    // the first one; a client report without an address still
    // proves nothing and clears nothing. Inference from the
    // code, not a phone measurement.
    @Volatile
    private var groupWarningStanding = false

    /**
     * Report a group-subsystem failure (see [groupWarningStanding]).
     * Reports while the transport is not running are dropped: the
     * WifiP2pManager action callbacks are asynchronous, so a failure
     * from before Wi-Fi was switched off (or the mesh stopped) can
     * arrive after the whole-radio warning already superseded this
     * radio's subsystem warnings — and stopInternal had just reset
     * [groupWarningStanding], so the late report wrote a fresh
     * group warning beside the whole-radio one that nothing
     * cleared until a group formed after the restart (the same
     * hole the BLE transport's report helpers and this transport's
     * channel listener already guard). A group still broken after
     * the restart re-reports itself then. Inference from the code,
     * not a phone measurement.
     */
    private fun reportGroupError(message: String) {
        if (!running) return
        groupWarningStanding = true
        onError("group", message)
    }

    // True while the dead-relay-client warning stands (see
    // serveClient): the next client the relay registers clears it.
    @Volatile
    private var relayClientWarningStanding = false

    // True once the relay-full refusal (see MAX_RELAY_CLIENTS) has
    // been reported for the current full episode, so a flood of
    // refused connections reports once instead of rewriting the
    // status line per connection. Cleared with the relay-client
    // warning: the next client that registers, a group drop, a
    // role flip or STOP ends the episode.
    private val relayClientFullReported = AtomicBoolean(false)

    // True while a relay-server / uplink warning stands. Each
    // socket subsystem's recovery used to be reachable only from
    // inside its own role: the relay warning cleared only when
    // the same server thread recovered (failures > 0) or a
    // give-up was restarted by a broadcast, and the uplink
    // warning only when an uplink connected. A group drop or a
    // role flip resets the give-up flags and kills the threads,
    // so a relay that failed, lost its group, and then listened
    // cleanly as owner of the next group (fresh thread, zero
    // failures) never cleared its warning; an uplink warning
    // likewise stood for the rest of the test beside a working
    // relay once this phone became the owner, and the relay
    // warnings beside a working uplink once it became a client
    // — a recovered radio recorded as broken (the same hole the
    // group and group-address warnings had). The warnings are
    // now tracked, cleared by their own recovery wherever it
    // happens, and cleared as moot when the group drops (the
    // group-drop warning is the record then) or when a grouped
    // report puts this phone in the other role, where that
    // socket does not exist. Inference from the code, not a
    // phone measurement.
    @Volatile
    private var relayWarningStanding = false

    @Volatile
    private var uplinkWarningStanding = false

    /**
     * Report a relay-server failure (see [relayWarningStanding]).
     * Reports while the transport is not running are dropped,
     * like [reportGroupError]: the relay thread checks it is
     * still the current server before reporting, but Wi-Fi
     * switched off (or STOP) can land between that check and
     * this report — stopInternal had just reset the standing
     * flags and the whole-radio warning already superseded
     * this radio's subsystem warnings, so the late report
     * wrote a fresh relay warning beside it that nothing
     * cleared until this phone owned a group again and the
     * server listened, or became a client and the moot clear
     * ran. A relay still broken after the restart re-reports
     * itself then. Inference from the code, not a phone
     * measurement.
     */
    private fun reportRelayError(message: String) {
        if (!running) return
        relayWarningStanding = true
        onError("relay", message)
    }

    /**
     * Report an uplink failure (see [uplinkWarningStanding]).
     * Dropped while not running, for the same reason as
     * [reportRelayError]: the uplink reader and the retry
     * chain check the group before reporting, but a Wi-Fi
     * toggle or STOP can land between that check and this
     * report, stranding a fresh uplink warning beside the
     * whole-radio one until an uplink next connects or this
     * phone becomes the owner. An uplink still broken after
     * the restart re-reports itself then.
     */
    private fun reportUplinkError(message: String) {
        if (!running) return
        uplinkWarningStanding = true
        onError("uplink", message)
    }

    /** Clear a standing relay warning, if any, with [message]. */
    private fun clearRelayWarning(message: String) {
        if (!relayWarningStanding) return
        relayWarningStanding = false
        onStatus("relay", message)
    }

    /** Clear a standing relay-client warning, if any. */
    private fun clearRelayClientWarning(message: String) {
        relayClientFullReported.set(false)
        if (!relayClientWarningStanding) return
        relayClientWarningStanding = false
        onStatus("relay-client", message)
    }

    /**
     * Report that the relay refused a client at the
     * [MAX_RELAY_CLIENTS] cap, once per full episode (see
     * [relayClientFullReported]). Dropped while not running, like
     * [reportRelayError]: a refusal racing STOP must not write a
     * warning beside the whole-radio one stopInternal just left.
     */
    private fun reportRelayClientFull() {
        if (!running) return
        if (!relayClientFullReported.compareAndSet(false, true)) return
        relayClientWarningStanding = true
        onError(
            "relay-client",
            "Wi-Fi Direct relay already has $MAX_RELAY_CLIENTS " +
                "clients; refusing new ones until one leaves."
        )
    }

    /** Clear a standing uplink warning, if any, with [message]. */
    private fun clearUplinkWarning(message: String) {
        if (!uplinkWarningStanding) return
        uplinkWarningStanding = false
        onStatus("uplink", message)
    }

    // Lone-group-owner watchdog (see scheduleAloneGroupWatchdog):
    // consecutive checks with zero clients, and a guard so repeated
    // connection broadcasts cannot stack watchdog chains.
    private val aloneChecks = AtomicInteger(0)
    private val aloneWatchdogScheduled = AtomicBoolean(false)

    /**
     * Hand one received frame to the protocol layer. A throw from
     * that layer must drop this frame, never take the socket down
     * with it: the relay server's per-client loop catches only
     * IOException, so unguarded the throw killed that client's
     * thread, closed its socket in the finally block, and skipped
     * relaying the frame to every other client — one bad frame
     * disconnecting a healthy phone from the only radio unicast
     * rides in this build. On the uplink reader the same throw
     * closed a healthy uplink and burned a reconnect cycle. The
     * frame is dropped and reported; the socket and the relay loop
     * carry on with the next frame. Inference from the socket
     * contract, not a phone measurement.
     */
    // True while a dropped-frame warning stands: the next frame
    // the protocol layer handles cleanly clears it, so a one-off
    // throw does not warn for the rest of the test now that
    // recoveries clear only their own subsystem.
    @Volatile
    private var frameWarningStanding = false

    private fun deliverFrame(frame: ByteArray, peerHandle: String?) {
        // A frame read just before Wi-Fi was switched off (or
        // the mesh stopped) is stale: delivering it would hand
        // the node traffic from a radio that is down, and a
        // handling failure would write a frame warning beside
        // the whole-radio one that superseded it.
        if (!running) return
        try {
            onReceive?.invoke(frame, peerHandle)
            if (frameWarningStanding) {
                frameWarningStanding = false
                onStatus(
                    "frame",
                    "Wi-Fi Direct frames are being handled again.",
                )
            }
        } catch (e: Exception) {
            frameWarningStanding = true
            Log.w(TAG, "Wi-Fi Direct frame dropped: protocol layer threw.", e)
            runCatching {
                onError(
                    "frame",
                    "A Wi-Fi Direct frame was dropped because " +
                        "handling it failed " +
                        "(${e.message ?: e.toString()}); the " +
                        "connection stays up."
                )
            }
        }
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
                    val state = intent.getIntExtra(
                        WifiP2pManager.EXTRA_WIFI_STATE,
                        WifiP2pManager.WIFI_P2P_STATE_DISABLED,
                    )
                    if (state != WifiP2pManager.WIFI_P2P_STATE_ENABLED &&
                        (running || restartFailed)
                    ) {
                        // Wi-Fi was turned off under us. Stop the
                        // group/socket work instead of calling a dead
                        // manager, but stay desired (receiver kept
                        // registered): the ENABLED broadcast below
                        // restarts Wi-Fi Direct by itself. Also when
                        // a restart had already failed and Wi-Fi goes
                        // off again before the broadcast retry
                        // succeeds: the retry pauses with the radio
                        // (clearing restartFailed) instead of
                        // attempting starts against a radio that is
                        // off, and the paused warning supersedes the
                        // restart error.
                        synchronized(restartLock) {
                            restartFailed = false
                            lastRestartError = null
                            onError(
                                "wifi",
                                "Wi-Fi was turned off; Wi-Fi Direct transport " +
                                    "paused until Wi-Fi is turned back on."
                            )
                            stopInternal()
                        }
                    } else if (state == WifiP2pManager.WIFI_P2P_STATE_ENABLED &&
                        desiredRunning && !running
                    ) {
                        attemptRestart(retry = false)
                    }
                }
                WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                    // Peers appeared, vanished, or changed state.
                    // Ask for the fresh list; the listener decides
                    // whether to join an existing group.
                    requestPeers()
                }
                WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                    // VERIFY IN ANDROID STUDIO: EXTRA_WIFI_P2P_INFO
                    // is the documented extra for this broadcast, but
                    // confirm it is populated on API 34 (the older
                    // EXTRA_NETWORK_INFO / NetworkInfo path is
                    // deprecated and must not be relied on).
                    @Suppress("DEPRECATION")
                    val info = intent.getParcelableExtra<WifiP2pInfo>(
                        WifiP2pManager.EXTRA_WIFI_P2P_INFO
                    ) ?: return
                    onConnectionInfo(info)
                }
                WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION -> {
                    // Our own device record changed (name, status).
                    // Nothing to do: group state comes from the
                    // connection broadcast, not from this one.
                }
            }
        }
    }

    /**
     * Restart Wi-Fi Direct after Wi-Fi came back, or retry a
     * restart that already failed once (see [restartFailed]).
     * The retry path is driven by broadcast() — the beacon round
     * guarantees one every ~30 s even while this radio is down,
     * because the node broadcasts on every transport — and is
     * spaced [RESTART_RETRY_MS] so send bursts do not hammer a
     * refusing stack. A repeated failure with the same message
     * is not re-reported: the whole-radio warning already
     * stands, and re-reporting it every round would supersede
     * subsystem warnings a partial restart just raised. A STOP
     * landing mid-start wins: desiredRunning is re-checked after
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
                        "wifi",
                        "Wi-Fi Direct transport restarted.",
                    )
                }
            } catch (e: Exception) {
                stopInternal()
                if (!desiredRunning) return
                restartFailed = true
                val message = "Wi-Fi Direct transport could not " +
                    "restart: ${e.message}; retrying every " +
                    "${RESTART_RETRY_MS / 1000} s while the mesh " +
                    "runs — fix the cause and Wi-Fi Direct " +
                    "recovers without STOP/START."
                if (message != lastRestartError) {
                    lastRestartError = message
                    report = { onError("wifi", message) }
                }
            }
        }
        report?.invoke()
    }

    // One listener per initialized channel, carrying that
    // channel's generation (see currentChannelGeneration): only
    // the current generation's disconnect may act.
    private fun channelListener(
        generation: Int,
    ): WifiP2pManager.ChannelListener =
        WifiP2pManager.ChannelListener {
        // The framework killed our channel (Wi-Fi restarted, system
        // reclaimed it). Re-initializing is the only recovery; the
        // reconnect logic below re-forms the group. A disconnect
        // reported after stop (or after Wi-Fi was switched off and
        // the whole-radio warning already superseded this radio's
        // warnings) must not write a fresh group warning beside
        // it: nothing would clear that warning until a group
        // formed, and the radio is off. Nor may a dead channel's
        // disconnect, delivered after a restart already replaced
        // it, force-reinitialize the healthy replacement (see
        // currentChannelGeneration). And when the group
        // survives the channel death — sockets still up, grouped
        // still true — the reconnect timer returns early and no
        // formation edge ever follows, so ask the new channel for
        // the connection info: a usable answer clears the warning
        // through onConnectionInfo, an unformed answer takes the
        // ordinary group-dropped path. Inference from the
        // WifiP2pManager contract, not a phone measurement.
        if (!running) return@ChannelListener
        // Claim this channel's death and re-initialize atomically:
        // a duplicate disconnect for the same channel then finds
        // its generation superseded and drops, and no broadcast
        // can slip a fresh channel in between the claim and the
        // re-initialization for reinitializeChannel to discard.
        synchronized(channelLock) {
            if (generation == 0 ||
                generation != currentChannelGeneration ||
                channel == null
            ) {
                return@ChannelListener
            }
            currentChannelGeneration = 0
            reinitializeChannel()
        }
        reportGroupError("Wi-Fi Direct channel disconnected; re-initializing.")
        requestConnectionInfo()
        scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
    }

    /**
     * Initialize a fresh channel and make its generation current.
     * The caller holds [channelLock]. A null return or a throw
     * leaves no current generation, so the failed attempt's
     * listener can never act; a throw still propagates to the
     * caller (startInternal fails the start with it,
     * ensureChannel logs and retries it).
     */
    private fun initializeChannel(
        manager: WifiP2pManager,
    ): WifiP2pManager.Channel? {
        val generation = ++nextChannelGeneration
        val created = try {
            manager.initialize(
                appContext, Looper.getMainLooper(),
                channelListener(generation),
            )
        } catch (e: Exception) {
            channel = null
            currentChannelGeneration = 0
            throw e
        }
        channel = created
        currentChannelGeneration = if (created != null) generation else 0
        return created
    }

    /**
     * Runtime permissions this transport needs on this device.
     * minSdk is 33, so NEARBY_WIFI_DEVICES always covers Wi-Fi
     * Direct discovery and no location permission is involved.
     * The UI must request these and receive the grant BEFORE calling
     * [start]; [start] throws SecurityException if they are missing
     * instead of failing silently mid-discovery.
     */
    fun requiredPermissions(): List<String> =
        listOf(Manifest.permission.NEARBY_WIFI_DEVICES)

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
     * Starts peer discovery and group formation. Throws
     * IllegalStateException (never fails silently) when Wi-Fi Direct
     * is unavailable on this device, and SecurityException when a
     * runtime permission is missing. Safe to call twice: the second
     * call is a no-op.
     *
     * Group-owner election: the first phone to call createGroup
     * becomes the group owner. On start this phone discovers peers
     * for [DISCOVERY_WINDOW_MS]; if it finds a peer that already owns
     * a group it joins that group instead of creating its own, so two
     * phones meeting do not end up as two rival groups of one.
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
            registerReceiver()
            try {
                startInternal()
            } catch (e: Exception) {
                // A failed FIRST start stays armed, like a failed
                // restart: the mesh runs degraded on BLE, and the
                // cause (a permission denied, initialize() returning
                // a null channel) is one the tester can fix
                // mid-test — the beacon-round broadcast retries
                // within ~30 s, and turning Wi-Fi back on fires the
                // ENABLED broadcast into attemptRestart. Disarming
                // here (the old code, mirrored by the node stopping
                // this transport) left Wi-Fi Direct dead after the
                // fix, with STOP/START — erasing queued messages —
                // the only way back, while a radio that failed a
                // later restart recovered on its own. The failure
                // is still thrown, so the node records the degraded
                // start; if no radio could start, the caller stops
                // this transport for good. lastRestartError carries
                // the retry message attemptRestart would report, so
                // an unchanged cause is not re-reported over the
                // degraded-start warning every round.
                stopInternal()
                restartFailed = true
                lastRestartAttemptMs = SystemClock.elapsedRealtime()
                lastRestartError = "Wi-Fi Direct transport could " +
                    "not restart: ${e.message}; retrying every " +
                    "${RESTART_RETRY_MS / 1000} s while the mesh " +
                    "runs — fix the cause and Wi-Fi Direct " +
                    "recovers without STOP/START."
                throw e
            }
        }
    }

    private fun registerReceiver() {
        if (receiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION)
        }
        appContext.registerReceiver(receiver, filter)
        receiverRegistered = true
    }

    private fun unregisterReceiver() {
        if (!receiverRegistered) return
        receiverRegistered = false
        try {
            appContext.unregisterReceiver(receiver)
        } catch (_: IllegalArgumentException) {
            // Receiver was never registered; ignore.
        }
    }

    @SuppressLint("MissingPermission")
    private fun startInternal() {
        val manager = this.manager
            ?: throw IllegalStateException(
                "Wi-Fi Direct is not available on this device; " +
                    "WIFI_P2P_SERVICE returned null."
            )
        if (!hasRequiredPermissions()) {
            throw SecurityException(
                "Missing Wi-Fi Direct runtime permissions: " +
                    requiredPermissions().joinToString() +
                    ". Request them before starting the Wi-Fi Direct transport."
            )
        }
        running = true
        reconnectAttempts.set(0)
        reconnectScheduled.set(false)
        reconnectGaveUp = false
        val thread = HandlerThread("rmp-wifi-direct").apply { start() }
        workerThread = thread
        worker = Handler(thread.looper)
        // Under channelLock, like ensureChannel: a peers-changed
        // broadcast landing during this start must not initialize
        // a rival channel that this assignment then overwrites.
        synchronized(channelLock) { initializeChannel(manager) }
        if (channel == null) {
            running = false
            throw IllegalStateException(
                "WifiP2pManager.initialize returned a null channel; " +
                    "Wi-Fi Direct cannot start on this device."
            )
        }
        // Adopt a group the framework already has us in (paired
        // from Settings before the test, left over from an earlier
        // run whose removeGroup never completed, or formed by a
        // pending invitation after STOP): the connection broadcast
        // is not sticky, so a fresh receiver never hears about it,
        // grouped stayed false, createGroup kept failing BUSY —
        // we are the busy ones, already in a group — and every
        // broadcast returned false while the status line blamed
        // group creation. Ask once at start; a formed group goes
        // through the ordinary onConnectionInfo path, which raises
        // the relay server or uplink. Inference from the
        // WifiP2pManager contract, not a phone measurement.
        adoptExistingGroup()
        discoverPeers()
        // If no group-owning peer shows up inside the discovery
        // window, create our own group and become the hub.
        worker?.postDelayed(
            {
                if (running && !grouped && beginForming()) {
                    createGroup()
                }
            },
            DISCOVERY_WINDOW_MS,
        )
    }

    /**
     * Leaves the group, closes every socket, stops discovery and
     * unregisters the receiver. Safe to call twice and safe to call
     * when never started.
     */
    override fun stop() {
        // Under restartLock: a restart retry in flight finishes
        // first, then this stop owns the final state — never a
        // stopInternal interleaved with a startInternal.
        synchronized(restartLock) {
            desiredRunning = false
            restartFailed = false
            lastRestartError = null
            stopInternal()
            unregisterReceiver()
            onReceive = null
        }
    }

    private fun stopInternal() {
        running = false
        grouped = false
        isGroupOwner = false
        groupOwnerAddress = null
        formingGroup.set(false)
        formingGeneration.incrementAndGet()
        aloneChecks.set(0)
        aloneWatchdogScheduled.set(false)
        reconnectScheduled.set(false)
        reconnectGaveUp = false
        uplinkRetryAttempts.set(0)
        uplinkRetryScheduled.set(false)
        uplinkGaveUp = false
        serverGaveUp = false
        connectionInfoAttempts.set(0)
        connectionInfoRetryScheduled.set(false)
        connectionInfoGaveUp = false
        groupAddressWarningStanding = false
        groupWarningStanding = false
        relayWarningStanding = false
        relayClientWarningStanding = false
        relayClientFullReported.set(false)
        uplinkWarningStanding = false
        frameWarningStanding = false
        worker?.removeCallbacksAndMessages(null)
        workerThread?.quitSafely()
        workerThread = null
        worker = null
        closeAllSockets()
        // Cancel a pending invitation and stop discovery before
        // removing the group: either left running can form a
        // group after STOP, which the next START then has to
        // adopt (see adoptExistingGroup) instead of forming its
        // own. Best-effort, like removeGroup: stop must not throw.
        try {
            channel?.let { manager?.cancelConnect(it, null) }
        } catch (_: Exception) {
        }
        try {
            channel?.let { manager?.stopPeerDiscovery(it, null) }
        } catch (_: Exception) {
        }
        try {
            channel?.let { manager?.removeGroup(it, null) }
        } catch (_: Exception) {
        }
        synchronized(channelLock) {
            channel = null
            // This channel's disconnect, delivered after a restart
            // replaced it, must not act on the replacement (see
            // currentChannelGeneration).
            currentChannelGeneration = 0
        }
        // onReceive and the receiver survive stopInternal(): they
        // are what lets a Wi-Fi toggle restart the transport.
        // stop() clears both.
    }

    /**
     * Broadcasts [data] to all peers in range. Returns true when the
     * frame was handed to at least one socket; false when it was
     * refused (too large, no group yet, or every socket failed).
     * "Handed to a socket" is not "delivered".
     *
     * Routing: as group owner, the frame is written to every connected
     * client socket. As a client, the frame is written once to the
     * group owner, which relays it to the other clients — the client
     * never talks to peers directly, because in a Wi-Fi Direct group
     * only the GO's address is routable.
     */
    override fun broadcast(data: ByteArray): Boolean {
        if (!running) {
            // A restart that failed once gets a spaced retry
            // here (see restartFailed): this frame is still
            // refused, and the queued-packet retry on a later
            // beacon round resends what matters once Wi-Fi
            // Direct is back.
            attemptRestart(retry = true)
            return false
        }
        if (data.size > maxPayloadBytes) return false
        // A dead channel whose re-initialization failed (see
        // ensureChannel) gets a fresh attempt here: the beacon
        // round broadcasts every ~30 s, so recovery needs no
        // timer of its own and no STOP/START — the same rule the
        // sockets follow. While grouped, the sockets below still
        // carry this frame either way; a channel that comes back
        // is asked for the connection info, so a usable answer
        // clears the channel-death warning and an unformed one
        // takes the ordinary group-dropped path instead of this
        // phone counting itself in a group the framework removed.
        if (channel == null && ensureChannel() != null && grouped) {
            requestConnectionInfo()
        }
        if (!grouped) {
            // No group: this frame cannot ride Wi-Fi Direct. While
            // the reconnect chain is still working that is just its
            // backoff — leave it alone. But a chain that gave up
            // (see reconnectGaveUp) left this phone ungrouped with
            // nothing that would ever re-run discovery, even after
            // a peer appeared or accepted: every broadcast returned
            // false and queued packets retried into the same dead
            // end each beacon round. Restart the chain from here,
            // with a fresh attempt budget; this frame is still
            // refused, and the queued-packet retry on a later beacon
            // round resends what matters once a group forms. Not
            // while a formation attempt is in flight: that attempt
            // owns the outcome and its timeout re-enters the chain.
            if (reconnectGaveUp && !formingGroup.get()) {
                reconnectGaveUp = false
                reconnectAttempts.set(0)
                scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
            }
            return false
        }
        return if (isGroupOwner) {
            // A relay server that gave up (see serverGaveUp) gets a
            // fresh start from this broadcast — the beacon round
            // broadcasts every ~30 s, so recovery needs no timer of
            // its own and no STOP/START. Only once its thread has
            // actually exited: startRelayServer refuses while a
            // thread is alive, and clearing the flag for a refused
            // start would lose the restart. This frame still goes
            // to whatever clients are connected (none, if the
            // server was down); the next round carries the next one.
            if (serverGaveUp && serverThread?.isAlive != true) {
                // The flag stays set until the new server is
                // actually listening (see startRelayServer): that
                // is what lets it clear the stale "pausing" error
                // the give-up put on the status screen. While the
                // new thread is alive this branch cannot re-fire.
                startRelayServer()
            }
            var sent = false
            for ((key, socket) in clientSockets) {
                if (writeFrame(socket, data)) {
                    sent = true
                } else {
                    // Remove only this socket's entry: the same
                    // remote address may already have reconnected
                    // and registered a replacement under this key,
                    // and removing by key alone would evict the
                    // healthy replacement from every later
                    // broadcast and relay while its reader stays up.
                    clientSockets.remove(key, socket)
                    closeQuietly(socket)
                }
            }
            sent
        } else {
            val out = uplinkOut
            val socket = uplinkSocket
            if (out == null || socket == null || socket.isClosed) {
                // No uplink. While the retry chain is still working
                // this is just its backoff — leave it alone. But a
                // chain that gave up (see uplinkGaveUp) left this
                // phone grouped with no socket and nothing that
                // would ever reconnect, even after the group
                // owner's relay server came back: every broadcast
                // returned false and queued packets retried into
                // the same dead end each beacon round. Restart the
                // uplink from here, with a fresh attempt budget;
                // this frame is still refused (the connect is
                // asynchronous), and the queued-packet retry on the
                // next beacon round resends what matters.
                val address = groupOwnerAddress
                if (uplinkGaveUp && address != null) {
                    uplinkGaveUp = false
                    uplinkRetryAttempts.set(0)
                    connectUplink(address)
                } else if (address == null && connectionInfoGaveUp) {
                    // Grouped as a client, but the group owner's
                    // address never arrived and the re-query chain
                    // paused (see scheduleConnectionInfoRetry):
                    // re-ask from here with a fresh budget. This
                    // frame is still refused; once an address
                    // arrives the uplink connects and a later beacon
                    // round resends what matters.
                    connectionInfoGaveUp = false
                    connectionInfoAttempts.set(0)
                    requestConnectionInfo()
                }
                return false
            }
            if (!writeFrame(socket, data)) {
                // The group may still exist with a dead socket
                // (the group owner restarted its relay, or the
                // socket timed out): retry the uplink itself.
                // scheduleReconnect would not help here — it only
                // re-forms a group, and grouped is still true, so
                // it would discover peers and then do nothing,
                // leaving unicast dead until STOP/START.
                val address = groupOwnerAddress
                // Close only the socket that failed: a group change
                // may already have replaced the uplink, and closing
                // "the current one" would kill the healthy
                // replacement for the old socket's failure.
                closeUplink(socket)
                if (address != null) scheduleUplinkRetry(address)
                return false
            }
            true
        }
    }

    /**
     * Send [data] to the one peer named by [peerHandle] (its
     * socket remote address, as reported with received frames)
     * and to nobody else: as group owner, only that client's
     * socket writer queue; as a client, only the uplink socket
     * when [peerHandle] is the group owner at its other end.
     * Returns false when no such socket exists — radio down, no
     * group, that client gone, a different group owner — so the
     * node falls back to flooding (whose broadcast also owns the
     * restart/reconnect retries, so this method attempts none).
     * A frame queued on the socket's writer counts as handed
     * off, like broadcast; a full queue or a closed socket
     * refuses, and the dead client entry is dropped exactly as
     * broadcast drops it. Inference from the socket contract,
     * not a phone measurement.
     */
    override fun unicastToPeer(data: ByteArray, peerHandle: String): Boolean {
        if (!running || !grouped) return false
        if (data.size > maxPayloadBytes) return false
        return if (isGroupOwner) {
            val socket = clientSockets[peerHandle] ?: return false
            if (writeFrame(socket, data)) {
                true
            } else {
                // Remove only this socket's entry, like broadcast:
                // a replacement may already hold the key.
                clientSockets.remove(peerHandle, socket)
                closeQuietly(socket)
                false
            }
        } else {
            val socket = uplinkSocket ?: return false
            if (socket.isClosed ||
                socket.remoteSocketAddress?.toString() != peerHandle
            ) {
                false
            } else {
                writeFrame(socket, data)
            }
        }
    }

    // ---- Group formation -------------------------------------------------

    /**
     * Claims the forming flag for one create/connect attempt and
     * arms its timeout. Returns false when an attempt is already
     * in flight. The timeout is the only exit when the request was
     * accepted (onSuccess) but the group never forms and no
     * connection broadcast follows — a declined or expired
     * invitation on the peer is the ordinary field-test case.
     * Inference from the WifiP2pManager contract, not a phone
     * measurement: this has not run on a real phone yet.
     */
    private fun beginForming(): Boolean {
        if (!formingGroup.compareAndSet(false, true)) return false
        val generation = formingGeneration.incrementAndGet()
        val posted = worker?.postDelayed(
            {
                if (generation != formingGeneration.get()) return@postDelayed
                if (!running || grouped) return@postDelayed
                if (!formingGroup.compareAndSet(true, false)) {
                    return@postDelayed
                }
                reportGroupError(
                    "Wi-Fi Direct group did not form within " +
                        "${FORMING_TIMEOUT_MS / 1000} s (invitation " +
                        "declined or expired?); retrying discovery."
                )
                // Cancel the pending invitation so it cannot form
                // a group later, on top of the retry below.
                try {
                    channel?.let { manager?.cancelConnect(it, null) }
                } catch (_: Exception) {
                }
                scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
            },
            FORMING_TIMEOUT_MS,
        )
        if (posted != true) {
            // No worker to time the attempt out (transport
            // stopping): do not leave the flag claimed.
            formingGroup.set(false)
            return false
        }
        return true
    }

    // The WifiP2pManager calls below (discoverPeers, requestPeers,
    // createGroup, connect) can also throw synchronously instead of
    // reporting through onFailure — a runtime permission revoked
    // mid-test (SecurityException), a channel the framework has
    // already torn down, a busy stack. Unguarded, that throw escaped
    // on whichever thread called in: the broadcast receiver and the
    // peer-list listener run on the main thread, the reconnect and
    // dissolve timers on the worker, so one synchronous refusal
    // crashed the app outright — and where it did not, it skipped
    // the caller's next step (the create-our-own-group timer armed
    // after discoverPeers, the forming flag createGroup/connectTo
    // had just claimed), leaving Wi-Fi Direct, the only radio
    // unicast rides in this build, dead until STOP/START or the
    // 45 s forming timeout. A synchronous throw is therefore
    // treated exactly like an onFailure: reported, forming flag
    // released, reconnect scheduled where onFailure schedules one,
    // and the caller's timers still run. Inference from the
    // WifiP2pManager contract, not a phone measurement.

    @SuppressLint("MissingPermission")
    private fun discoverPeers() {
        val manager = this.manager ?: return
        val channel = ensureChannel() ?: return
        if (!running) return
        // Discovery is best-effort: a failed discoverPeers (busy
        // radio, throttled by the system) is reported and retried by
        // the reconnect timer instead of crashing start().
        try {
            manager.discoverPeers(channel, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    Log.i(TAG, "Wi-Fi Direct peer discovery started.")
                }

                override fun onFailure(reason: Int) {
                    // Reason 1 = P2P_UNSUPPORTED, 2 = BUSY, 0 = ERROR.
                    // BUSY is transient; the reconnect timer retries.
                    // A failure arriving after a group formed is
                    // moot — discovery is not needed while grouped,
                    // and no formation edge follows to clear the
                    // warning (see groupWarningStanding). A failure
                    // from a dead channel (Wi-Fi toggled off and
                    // back on, STOP/START, channel re-initialized
                    // under us) is likewise dropped: it describes
                    // discovery the current channel never ran, and
                    // reporting it would strand a stale warning
                    // beside the restarted radio (see
                    // reportGroupError).
                    if (!running || this@WifiDirectTransport.channel !== channel) return
                    if (grouped) return
                    reportGroupError("Wi-Fi Direct peer discovery failed (reason $reason).")
                }
            })
        } catch (e: Exception) {
            if (running && !grouped) {
                reportGroupError("Wi-Fi Direct peer discovery could not start: ${e.message}")
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun requestPeers() {
        val manager = this.manager ?: return
        val channel = ensureChannel() ?: return
        if (!running) return
        try {
            // The answer is asynchronous and must belong to the
            // channel that asked (see requestConnectionInfo): a
            // peer list from before a Wi-Fi toggle, a STOP/START
            // or a channel re-initialization, delivered after the
            // restart, describes peers the current channel never
            // saw — acting on it claims the forming flag and
            // invites a group owner that may no longer exist,
            // wedging formation for the 45 s timeout while the
            // real peers wait. A shared listener cannot tell
            // which channel asked, so capture it per request.
            // Inference from the WifiP2pManager contract, not a
            // phone measurement.
            manager.requestPeers(channel) answer@{ peers ->
                if (!running || this.channel !== channel) return@answer
                onPeersAvailable(peers)
            }
        } catch (e: Exception) {
            // Peers-changed broadcasts keep arriving while grouped;
            // a request failure then is moot (see discoverPeers).
            if (!grouped) {
                reportGroupError("Wi-Fi Direct peer request could not start: ${e.message}")
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun onPeersAvailable(peers: WifiP2pDeviceList) {
        if (!running || grouped || formingGroup.get()) return
        // Prefer joining an existing group over creating a rival one:
        // a peer that is already a group owner (or is connected to
        // one) is the fastest way into the mesh.
        val groupOwner = peers.deviceList.firstOrNull { it.isGroupOwner }
            ?: peers.deviceList.firstOrNull {
                it.status == WifiP2pDevice.CONNECTED
            }
            ?: return
        if (!beginForming()) return
        connectTo(groupOwner)
    }

    @SuppressLint("MissingPermission")
    private fun createGroup() {
        val manager = this.manager
        val channel = ensureChannel()
        // The forming generation this attempt belongs to. The
        // action callback is asynchronous: a failure from an
        // attempt a stop, a Wi-Fi toggle or the forming timeout
        // already superseded must not release the NEW attempt's
        // forming flag (the create timer could then claim it and
        // race a connect invitation with a rival group — the
        // race scheduleReconnect's generation guard exists to
        // prevent), report its stale reason over the new attempt,
        // or burn the new generation's reconnect budget.
        // stopInternal and beginForming both advance the
        // generation, so one comparison covers every supersede.
        // Inference from the code, not a phone measurement.
        val generation = formingGeneration.get()
        if (!running) {
            if (generation == formingGeneration.get()) {
                formingGroup.set(false)
            }
            return
        }
        if (manager == null || channel == null) {
            // beginForming already claimed the flag for this attempt;
            // returning with it claimed wedges formation until the
            // 45 s timeout for a refusal known right now.
            formingGroup.set(false)
            reportGroupError("Wi-Fi Direct group creation could not start: no channel.")
            scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
            return
        }
        try {
            manager.createGroup(channel, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    // Group creation is async: the connection broadcast
                    // confirms it and starts the relay server.
                    Log.i(TAG, "Wi-Fi Direct group creation requested.")
                }

                override fun onFailure(reason: Int) {
                    // A superseded attempt's failure (see the
                    // generation capture above): the current
                    // attempt owns the flag, the warning and the
                    // reconnect budget now.
                    if (generation != formingGeneration.get()) return
                    formingGroup.set(false)
                    // A group adopted while this attempt was in
                    // flight (see adoptExistingGroup) makes the
                    // failure moot: reporting it would leave a
                    // stale error on a working radio.
                    if (grouped) return
                    // Reason 2 (BUSY) can mean this phone is
                    // already in a group the framework never told
                    // us about — adopt it instead of looping
                    // discover/createGroup/BUSY. Another phone's
                    // group does not make our createGroup BUSY.
                    // Re-discover and reconnect either way; the
                    // reconnect timer stands down if adoption
                    // lands first.
                    reportGroupError("Wi-Fi Direct group creation failed (reason $reason).")
                    if (running) {
                        if (reason == WifiP2pManager.BUSY) {
                            adoptExistingGroup()
                        }
                        discoverPeers()
                        scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
                    }
                }
            })
        } catch (e: Exception) {
            if (generation != formingGeneration.get()) return
            formingGroup.set(false)
            // Same moot-failure guard as onFailure above: a group
            // adopted meanwhile is already carrying the mesh.
            if (grouped) return
            reportGroupError("Wi-Fi Direct group creation could not start: ${e.message}")
            if (running) scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
        }
    }

    @SuppressLint("MissingPermission")
    private fun connectTo(device: WifiP2pDevice) {
        val manager = this.manager
        val channel = ensureChannel()
        // The forming generation this attempt belongs to (see
        // createGroup): a superseded attempt's late failure must
        // not release the new attempt's forming flag, report over
        // it, or burn its reconnect budget.
        val generation = formingGeneration.get()
        if (!running) {
            if (generation == formingGeneration.get()) {
                formingGroup.set(false)
            }
            return
        }
        if (manager == null || channel == null) {
            formingGroup.set(false)
            reportGroupError("Wi-Fi Direct connect could not start: no channel.")
            scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
            return
        }
        // groupOwnerIntent is 0-15: 0 means "I least want to be the
        // group owner", 15 means "I most want to be". When joining an
        // existing group the value is ignored (the GO is already
        // decided), but 0 states the intent honestly.
        // VERIFY IN ANDROID STUDIO: WifiP2pConfig field assignment
        // (deviceAddress + groupOwnerIntent) is the pre-API-29 style;
        // confirm it still works on API 34, or switch to
        // WifiP2pConfig.Builder (API 29+) if the fields are ignored.
        try {
            val config = WifiP2pConfig().apply {
                deviceAddress = device.deviceAddress
                groupOwnerIntent = 0
            }
            manager.connect(channel, config, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    Log.i(TAG, "Wi-Fi Direct connect requested to ${device.deviceAddress}.")
                }

                override fun onFailure(reason: Int) {
                    // A superseded attempt's failure (see the
                    // generation capture above).
                    if (generation != formingGeneration.get()) return
                    formingGroup.set(false)
                    // Same moot-failure guard as createGroup: a
                    // group adopted meanwhile is already carrying
                    // the mesh.
                    if (grouped) return
                    reportGroupError("Wi-Fi Direct connect failed (reason $reason).")
                    if (running) scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
                }
            })
        } catch (e: Exception) {
            if (generation != formingGeneration.get()) return
            formingGroup.set(false)
            // Same moot-failure guard as onFailure above.
            if (grouped) return
            reportGroupError("Wi-Fi Direct connect could not start: ${e.message}")
            if (running) scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
        }
    }

    private fun onConnectionInfo(info: WifiP2pInfo) {
        if (!running) return
        if (!info.groupFormed) {
            // Group dropped (peer left, GO went away). Tear down the
            // sockets and reconnect with backoff; see scheduleReconnect.
            if (grouped) {
                reportGroupError("Wi-Fi Direct group dropped; reconnecting.")
                grouped = false
                isGroupOwner = false
                groupOwnerAddress = null
                uplinkRetryAttempts.set(0)
                uplinkGaveUp = false
                serverGaveUp = false
                connectionInfoAttempts.set(0)
                connectionInfoGaveUp = false
                closeAllSockets()
                scheduleReconnect(RECONNECT_INITIAL_DELAY_MS)
                // The sockets those warnings described belonged
                // to the dropped group; the group-drop warning
                // above is the record now. Left standing, a
                // relay warning survived a clean listen in the
                // next group and an uplink warning survived this
                // phone becoming the owner (see
                // relayWarningStanding). A socket still broken
                // in the next group re-reports itself there.
                clearRelayWarning(
                    "Wi-Fi Direct group dropped; the relay-server " +
                        "warning no longer applies."
                )
                clearRelayClientWarning(
                    "Wi-Fi Direct group dropped; the dead-client " +
                        "warning no longer applies."
                )
                clearUplinkWarning(
                    "Wi-Fi Direct group dropped; the uplink " +
                        "warning no longer applies."
                )
                formingGroup.set(false)
            }
            // Already ungrouped: do NOT clear the forming flag
            // here. A not-formed report in this state is either
            // the declined/expired invitation this attempt was
            // waiting on, a late removeGroup broadcast from a
            // dissolved lone group landing on a newer attempt, or
            // a stale report while an invitation is still
            // pending — and clearing the flag disarms the
            // attempt's 45 s timeout (its compareAndSet then
            // fails and it exits silently), while nothing else
            // re-runs discovery: the reconnect chain never ran,
            // so broadcast() does not restart it, and the
            // one-shot create timer was already turned away by
            // the claimed flag. Wi-Fi Direct stayed dead with a
            // healthy status line until STOP/START erased the
            // queued messages. Leaving the flag claimed lets
            // the timeout do its job — report, cancelConnect,
            // scheduleReconnect — and if the invitation was in
            // fact still pending and forms, the formed report
            // below clears the flag as usual. Inference from
            // the WifiP2pManager contract, not a phone
            // measurement.
            // The group the address warning described is gone;
            // the group-drop warning above is the record now.
            if (groupAddressWarningStanding) {
                groupAddressWarningStanding = false
                onStatus(
                    "group-address",
                    "Wi-Fi Direct group dropped; the unknown " +
                        "group-owner address no longer applies.",
                )
            }
            return
        }
        formingGroup.set(false)
        reconnectAttempts.set(0)
        reconnectGaveUp = false
        aloneChecks.set(0)
        if (groupWarningStanding &&
            (info.isGroupOwner || info.groupOwnerAddress != null)
        ) {
            // A usable group report proves this radio recovered,
            // so clear any stale error an earlier timed-out or
            // failed formation reported — otherwise the status
            // screen keeps warning about a failure that already
            // healed and the field test records a working radio
            // as broken. This must run on every usable report,
            // not only the ungrouped -> grouped edge: a warning
            // reported while already grouped (the channel dying
            // under a formed group, a discovery failure arriving
            // late) is never followed by a formation edge (see
            // groupWarningStanding). (The service keeps a
            // degraded-start warning across onStatus, so this
            // cannot hide a radio that never started.) A client
            // report with no group-owner address proves no such
            // thing: no uplink can connect yet, so it must not
            // clear the warning the re-query below is about to
            // raise (see scheduleConnectionInfoRetry).
            groupWarningStanding = false
            onStatus(
                "group",
                if (grouped) {
                    "Wi-Fi Direct group is still formed " +
                        "(${if (info.isGroupOwner) "group owner" else "client"})."
                } else {
                    "Wi-Fi Direct group formed " +
                        "(${if (info.isGroupOwner) "group owner" else "client"})."
                },
            )
        }
        // A role flip inside a formed group (owner -> client or
        // client -> owner, with no groupFormed=false broadcast in
        // between) must retire the old role's sockets: an ex-owner
        // whose relay server keeps listening accepts and relays for
        // a group it no longer owns, and an ex-client whose uplink
        // reader stays up keeps delivering frames from the old
        // group owner. Neither was closed before — only a group
        // drop (closeAllSockets) or a client-side owner change
        // (connectUplink) cleaned up — so the stale side competed
        // with the new role for the rest of the group. Inference
        // from the broadcast contract, not a phone measurement.
        if (grouped && isGroupOwner != info.isGroupOwner) {
            if (isGroupOwner) {
                closeRelayServer()
            } else {
                closeUplink()
            }
            // The old role's give-up state must not leak into the
            // new role: an ex-client whose uplink gave up, now
            // group owner, would otherwise restart a relay server
            // from broadcast on a stale flag (and vice versa).
            uplinkGaveUp = false
            serverGaveUp = false
            uplinkRetryAttempts.set(0)
        }
        grouped = true
        isGroupOwner = info.isGroupOwner
        groupOwnerAddress = if (info.isGroupOwner) null else info.groupOwnerAddress
        // A usable group report — this phone is the owner, or
        // the owner's address is finally known — retires the
        // group-owner-address warning (see
        // groupAddressWarningStanding). This must run on every
        // usable report, not only the ungrouped -> grouped
        // edge: the address normally arrives in a later report
        // for a group this phone already counted itself in.
        if (groupAddressWarningStanding &&
            (info.isGroupOwner || info.groupOwnerAddress != null)
        ) {
            groupAddressWarningStanding = false
            onStatus(
                "group-address",
                if (info.isGroupOwner) {
                    "This phone is now the Wi-Fi Direct group " +
                        "owner; no group-owner address is needed."
                } else {
                    "Wi-Fi Direct group owner address is known; " +
                        "the uplink can connect."
                },
            )
        }
        // A grouped report also retires the other role's socket
        // warnings as moot: an owner has no uplink and a client
        // has no relay server, so those recoveries can never run
        // in this role — a role flip inside a formed group (or a
        // late socket failure reported after one) otherwise left
        // the old role's warning standing beside the working new
        // role for the rest of the test (see
        // relayWarningStanding). This runs on every grouped
        // report, not only the flip: the failure report can
        // arrive after the flip's report.
        if (info.isGroupOwner) {
            clearUplinkWarning(
                "This phone is the Wi-Fi Direct group owner; " +
                    "the uplink warning no longer applies."
            )
        } else {
            clearRelayWarning(
                "This phone is a Wi-Fi Direct client; the " +
                    "relay-server warning no longer applies."
            )
            clearRelayClientWarning(
                "This phone is a Wi-Fi Direct client; the " +
                    "dead-client warning no longer applies."
            )
        }
        if (info.isGroupOwner) {
            connectionInfoAttempts.set(0)
            connectionInfoGaveUp = false
            startRelayServer()
            scheduleAloneGroupWatchdog()
        } else {
            val address = info.groupOwnerAddress
            if (address != null) {
                connectionInfoAttempts.set(0)
                connectionInfoGaveUp = false
                connectUplink(address)
            } else {
                // Grouped, but with nobody to connect the uplink
                // to. Reporting this once and stopping left the
                // phone in a group it could not use: peer handling
                // and the reconnect chain return early while
                // grouped, the broadcast restart needs an address,
                // and nothing re-asked — so if this report was the
                // last one, Wi-Fi Direct stayed dead until
                // STOP/START erased the queued messages. Re-ask
                // for the connection info with backoff instead.
                // Inference from the code, not a phone measurement.
                scheduleConnectionInfoRetry()
            }
        }
    }

    /**
     * Re-ask the framework for the connection info. The answer
     * arrives through [onConnectionInfo], exactly like the
     * connection broadcast, so a late address connects the uplink
     * through the ordinary path. A synchronous throw (permission
     * revoked, channel dead) counts as another address-less
     * report and re-enters the bounded retry instead of escaping
     * into broadcast().
     */
    /**
     * Ask whether the framework already has this phone in a group
     * and adopt it if so (see startInternal). Only a formed group
     * is acted on: an unformed answer must not clear a formation
     * attempt begun after this query was issued, which the plain
     * [requestConnectionInfo] path would do through
     * [onConnectionInfo]. A synchronous throw is logged and left
     * to the ordinary discovery/reconnect chain.
     */
    private fun adoptExistingGroup() {
        val manager = this.manager ?: return
        val channel = ensureChannel() ?: return
        try {
            manager.requestConnectionInfo(channel) { info ->
                // Only the channel that asked may answer (see
                // requestConnectionInfo): a formed-group answer
                // from before a STOP/START or Wi-Fi toggle,
                // delivered after the restart, would adopt a
                // group the framework may already have removed —
                // relay server or uplink raised for a group that
                // does not exist, grouped=true blocking real
                // formation until the lone-owner watchdog or a
                // drop broadcast sorted it out.
                if (this.channel !== channel) return@requestConnectionInfo
                if (running && !grouped && info != null && info.groupFormed) {
                    onConnectionInfo(info)
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Wi-Fi Direct existing-group query threw.", e)
        }
    }

    private fun requestConnectionInfo() {
        val manager = this.manager
        val channel = ensureChannel()
        if (manager == null || channel == null) {
            scheduleConnectionInfoRetry()
            return
        }
        try {
            manager.requestConnectionInfo(channel) answer@{ info ->
                // Only the channel that asked may answer. The
                // query is asynchronous, and every restart —
                // Wi-Fi toggled off and back on, STOP/START, the
                // channel re-initialized after dying — replaces
                // the channel, but nothing stopped an answer
                // issued on the dead channel from arriving after
                // the restart: onConnectionInfo's running check
                // passes again by then, so a stale
                // groupFormed=false tore down the healthy new
                // group (sockets closed, reconnect chain), a
                // stale formed answer flipped the role or
                // connected the uplink to the old group owner,
                // and a stale null burned the new group's
                // address re-query budget. The discovery-failure
                // callback already drops dead-channel reports
                // the same way. Inference from the
                // WifiP2pManager contract, not a phone
                // measurement.
                if (this.channel !== channel) return@answer
                if (info != null) onConnectionInfo(info)
                else scheduleConnectionInfoRetry()
            }
        } catch (e: Exception) {
            Log.w(TAG, "Wi-Fi Direct connection-info request threw.", e)
            scheduleConnectionInfoRetry()
        }
    }

    /**
     * One bounded, spaced re-query of the group owner's address
     * while this phone is a grouped client without one. One chain
     * at a time: repeated address-less reports for the same group
     * must not stack timers or burn the attempt budget. Pauses
     * loudly after [MAX_CONNECTION_INFO_ATTEMPTS] — an address
     * that never arrives is a real failure the field test must
     * record — until the next broadcast re-asks with a fresh
     * budget (see connectionInfoGaveUp).
     */
    private fun scheduleConnectionInfoRetry() {
        if (!running || !grouped || isGroupOwner) return
        if (groupOwnerAddress != null) return
        // Paused: only the broadcast restart re-opens the chain, so
        // a late address-less report neither burns an attempt nor
        // repeats the give-up message.
        if (connectionInfoGaveUp) return
        if (!connectionInfoRetryScheduled.compareAndSet(false, true)) return
        val attempt = connectionInfoAttempts.incrementAndGet()
        if (attempt > MAX_CONNECTION_INFO_ATTEMPTS) {
            connectionInfoRetryScheduled.set(false)
            connectionInfoGaveUp = true
            groupAddressWarningStanding = true
            onError(
                "group-address",
                "Joined a Wi-Fi Direct group but the group owner " +
                    "address is still unknown after " +
                    "$MAX_CONNECTION_INFO_ATTEMPTS re-queries; " +
                    "pausing until the next broadcast re-asks."
            )
            return
        }
        val delay = minOf(
            CONNECTION_INFO_RETRY_INITIAL_DELAY_MS * (1L shl (attempt - 1)),
            CONNECTION_INFO_RETRY_MAX_DELAY_MS,
        )
        groupAddressWarningStanding = true
        onError(
            "group-address",
            "Joined a Wi-Fi Direct group but the group owner " +
                "address is not known yet; re-asking in " +
                "${delay / 1000} s (attempt $attempt)."
        )
        val posted = worker?.postDelayed(
            {
                connectionInfoRetryScheduled.set(false)
                if (running && grouped && !isGroupOwner &&
                    groupOwnerAddress == null
                ) {
                    requestConnectionInfo()
                }
            },
            delay,
        )
        // A refused post (worker looper quitting) must not leave
        // the guard claimed: every later report would skip its
        // retry and the address would never be re-asked.
        if (posted != true) connectionInfoRetryScheduled.set(false)
    }

    // ---- Lone group owner ------------------------------------------------
    //
    // Two phones started at the same moment can each create their own
    // group before either discovers the other as group owner: two
    // rival groups of one, grouped=true on both, no clients on
    // either, and onPeersAvailable returns early because grouped —
    // so neither ever joins the other and every unicast (which rides
    // Wi-Fi Direct in this build) silently goes nowhere. A group
    // owner with zero clients for a sustained period therefore
    // dissolves its group and re-discovers: if the other phone is
    // still a group owner it joins that group instead. The dissolve
    // is delayed by a random jitter so two lone owners do not
    // dissolve in lockstep and recreate rival groups forever.
    // Inference, not a phone measurement: this has not run on a
    // real phone yet (see docs/FIELD_TEST.md).

    private fun scheduleAloneGroupWatchdog() {
        if (!aloneWatchdogScheduled.compareAndSet(false, true)) return
        val posted = worker?.postDelayed(
            {
                aloneWatchdogScheduled.set(false)
                if (!running || !grouped || !isGroupOwner) return@postDelayed
                if (clientSockets.isNotEmpty()) {
                    aloneChecks.set(0)
                    scheduleAloneGroupWatchdog()
                    return@postDelayed
                }
                if (aloneChecks.incrementAndGet() < ALONE_CHECKS_BEFORE_DISSOLVE) {
                    scheduleAloneGroupWatchdog()
                    return@postDelayed
                }
                val jitterMs =
                    kotlin.random.Random.nextLong(0, ALONE_DISSOLVE_JITTER_MS)
                // A refused dissolve post must not end the chain:
                // re-arm the watchdog instead of leaving a lone
                // group owner that never dissolves.
                if (worker?.postDelayed({ dissolveAloneGroup() }, jitterMs) != true) {
                    scheduleAloneGroupWatchdog()
                }
            },
            ALONE_CHECK_MS,
        )
        // A refused post (worker looper quitting) must not leave
        // the guard claimed: every later schedule call would return
        // early and a lone group owner would never dissolve.
        if (posted != true) aloneWatchdogScheduled.set(false)
    }

    @SuppressLint("MissingPermission")
    private fun dissolveAloneGroup() {
        // A client may have joined during the jitter delay; only
        // dissolve a group that is still alone.
        if (!running || !grouped || !isGroupOwner) return
        if (clientSockets.isNotEmpty()) {
            aloneChecks.set(0)
            scheduleAloneGroupWatchdog()
            return
        }
        reportGroupError(
            "Wi-Fi Direct group owner with no clients; dissolving " +
                "the lone group to look for a peer group to join."
        )
        aloneChecks.set(0)
        grouped = false
        isGroupOwner = false
        groupOwnerAddress = null
        uplinkGaveUp = false
        serverGaveUp = false
        closeAllSockets()
        // removeGroup fires the connection broadcast with
        // groupFormed=false; grouped is already false, so that
        // handler does not schedule a second reconnect on top of
        // the discovery below.
        try {
            channel?.let { manager?.removeGroup(it, null) }
        } catch (_: Exception) {
        }
        reconnectAttempts.set(0)
        discoverPeers()
        worker?.postDelayed(
            {
                if (running && !grouped && beginForming()) {
                    createGroup()
                }
            },
            DISCOVERY_WINDOW_MS,
        )
    }

    // ---- Reconnection ----------------------------------------------------

    private fun scheduleReconnect(delayMs: Long) {
        if (!running) return
        // Paused after giving up: the next broadcast owns the restart
        // (see reconnectGaveUp). A late failure report for the same
        // episode must neither burn another attempt nor repeat the
        // give-up message on the status screen.
        if (reconnectGaveUp) return
        // One chain at a time (see reconnectScheduled): a second
        // failure report for the same episode neither stacks a
        // timer nor burns an attempt. The pending chain already
        // re-discovers and re-creates; a genuinely new failure
        // after it fires schedules the next attempt then.
        if (!reconnectScheduled.compareAndSet(false, true)) return
        val attempt = reconnectAttempts.incrementAndGet()
        if (attempt > MAX_RECONNECT_ATTEMPTS) {
            reconnectScheduled.set(false)
            // Pause loudly instead of retrying in a tight loop in an
            // empty field — but only pause: the next broadcast (the
            // beacon round, every ~30 s) restarts the chain with a
            // fresh budget, so a peer that shows up later is still
            // joined without STOP/START erasing the queued messages.
            reconnectGaveUp = true
            reportGroupError(
                "Wi-Fi Direct paused reconnecting after " +
                    "$MAX_RECONNECT_ATTEMPTS attempts; the next " +
                    "broadcast restarts it."
            )
            return
        }
        // Exponential backoff: 2s, 4s, 8s ... capped at 32s. Without
        // backoff, two phones that both lost the group would hammer
        // discoverPeers/createGroup in lockstep and never settle.
        val delay = minOf(delayMs * (1L shl (attempt - 1)), RECONNECT_MAX_DELAY_MS)
        // The forming generation at schedule time: the timer may
        // release the forming flag only for the attempt that was
        // already in flight when this reconnect was scheduled (a
        // channel disconnect orphans that attempt — it was issued
        // on the dead channel and will never confirm). Clearing the
        // flag unconditionally, as before, also cancelled a NEWER
        // attempt begun after scheduling — a peer appearing during
        // the backoff, its connect invitation still awaiting the
        // other phone — and the create timer below could then claim
        // the flag and race that connect with a rival group.
        // Inference from the code, not a phone measurement.
        val formingAtSchedule = formingGeneration.get()
        val posted = worker?.postDelayed(
            {
                reconnectScheduled.set(false)
                if (!running || grouped) return@postDelayed
                if (formingGeneration.get() == formingAtSchedule) {
                    formingGroup.set(false)
                }
                discoverPeers()
                worker?.postDelayed(
                    {
                        if (running && !grouped && beginForming()) {
                            createGroup()
                        }
                    },
                    DISCOVERY_WINDOW_MS,
                )
            },
            delay,
        )
        // A refused post (worker looper quitting) must not leave
        // the guard claimed: every later schedule call would return
        // early and reconnect would never run again.
        if (posted != true) reconnectScheduled.set(false)
    }

    /**
     * The live channel, re-initializing it first when there is
     * none. The channel listener used to assign initialize()'s
     * result unchecked: startInternal treats a null channel as
     * Wi-Fi Direct unavailable, but after a channel death a null
     * (or a throw, escaping the listener) left [channel] null
     * for good — discoverPeers and requestPeers returned
     * silently, createGroup/connectTo reported "no channel" and
     * burned the reconnect budget, requestConnectionInfo's
     * retry stood down while grouped, and nothing ever called
     * initialize() again. While the group stayed formed the
     * sockets hid it; once the group dropped, formation looped
     * on the missing channel until STOP/START erased the queued
     * messages. Every manager call now goes through here, and
     * broadcast() retries on the beacon round, so a channel that
     * can come back does. A failed attempt is logged, not
     * reported: the callers that need the channel report their
     * own failure, and the channel-death warning already stands
     * until a usable group report clears it. Inference from the
     * WifiP2pManager contract, not a phone measurement.
     */
    private fun ensureChannel(): WifiP2pManager.Channel? {
        channel?.let { return it }
        if (!running) return null
        val manager = this.manager ?: return null
        synchronized(channelLock) {
            channel?.let { return it }
            // Re-checked under the lock: a stop landing while this
            // call waited must not leave a fresh channel behind
            // for a transport that is no longer running.
            if (!running) return null
            try {
                initializeChannel(manager)
            } catch (e: Exception) {
                Log.w(TAG, "Wi-Fi Direct channel re-initialization threw.", e)
            }
            if (channel == null) {
                Log.w(
                    TAG,
                    "Wi-Fi Direct channel re-initialization returned " +
                        "null; retrying on the next broadcast or " +
                        "discovery attempt.",
                )
            }
            return channel
        }
    }

    @SuppressLint("MissingPermission")
    private fun reinitializeChannel() {
        // Force a fresh channel: the old one is dead, and keeping
        // it would make ensureChannel hand it back to every
        // caller. A failed re-initialization leaves channel null
        // for ensureChannel's retries instead of wedging here.
        // The dead channel's generation is invalidated with it,
        // so a duplicate disconnect cannot discard the fresh
        // channel (see currentChannelGeneration).
        synchronized(channelLock) {
            channel = null
            currentChannelGeneration = 0
        }
        ensureChannel()
    }

    // ---- Sockets: relay server (group owner) ------------------------------

    // Synchronized: broadcast() can now call this from the beacon
    // thread and a send thread at once, and the isAlive check alone
    // has a window between assigning serverThread and starting it
    // where a second caller would spawn a rival server thread.
    @Synchronized
    private fun startRelayServer() {
        if (serverThread?.isAlive == true) return
        val generation = serverGeneration.incrementAndGet()
        val thread = Thread({
            // The relay server is the only path unicast rides in
            // this build, so a bind failure must not kill it for
            // the rest of the group: nothing re-calls
            // startRelayServer while the group stays formed, and
            // the client's uplink retries give up after
            // MAX_UPLINK_RETRY_ATTEMPTS. A bind can fail in
            // ordinary field-test moves — STOP/START, the
            // lone-group dissolve, a Wi-Fi toggle — because the
            // previous server socket (or its accepted connections)
            // can still hold the port in TIME_WAIT. Two fixes:
            // reuseAddress is set BEFORE bind (setting it after
            // ServerSocket(PORT) has already bound is a no-op),
            // and a failed bind/accept retries with backoff while
            // this phone is still group owner, pausing loudly
            // after MAX_SERVER_ATTEMPTS until the next broadcast
            // restarts it (see serverGaveUp). Inference from the
            // socket contract, not a phone measurement.
            var failures = 0
            while (isCurrentServer(generation)) {
                var server: ServerSocket? = null
                try {
                    server = ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(PORT))
                    }
                    serverSocket = server
                    Log.i(TAG, "Wi-Fi Direct relay server listening on port $PORT.")
                    if (failures > 0 || serverGaveUp ||
                        relayWarningStanding
                    ) {
                        // Clear the stale error the retries (or the
                        // give-up a broadcast restarted from)
                        // reported: the relay is listening again, and
                        // a warning that outlives its cause reads as
                        // a failed test on the status screen. The
                        // standing-warning check covers a warning
                        // from a previous group whose thread died
                        // with it: this fresh thread listened with
                        // zero failures, so neither counter above
                        // would have cleared it (see
                        // relayWarningStanding).
                        failures = 0
                        serverGaveUp = false
                        relayWarningStanding = false
                        onStatus(
                            "relay",
                            "Wi-Fi Direct relay server is listening again."
                        )
                    }
                    while (isCurrentServer(generation) && !server.isClosed) {
                        val socket = server.accept()
                        failures = 0
                        // Refuse past the relay-client cap before
                        // spawning the reader thread (see
                        // MAX_RELAY_CLIENTS): the socket listens
                        // on every interface, so anything that can
                        // reach this phone — a group member, or a
                        // device on the same LAN while this phone
                        // is also on home Wi-Fi — could otherwise
                        // open connections without bound, each
                        // holding a reader thread, a writer thread
                        // and a slot in every broadcast and relay
                        // fan-out. A reconnect under a key already
                        // registered replaces its entry and is
                        // never refused by the cap. This pre-check
                        // is approximate (registrations in flight
                        // are not counted yet); serveClient
                        // re-checks under clientSocketsLock, which
                        // is the authoritative count. Inference
                        // from the socket contract, not a phone
                        // measurement.
                        val key = socket.remoteSocketAddress?.toString()
                            ?: socket.hashCode().toString()
                        if (clientSockets.size >= MAX_RELAY_CLIENTS &&
                            !clientSockets.containsKey(key)
                        ) {
                            closeQuietly(socket)
                            reportRelayClientFull()
                            continue
                        }
                        // One thread per client: a slow or dead client must
                        // never block the relay for everyone else.
                        Thread(
                            { serveClient(socket, generation) },
                            "rmp-wd-client",
                        ).start()
                    }
                } catch (e: IOException) {
                    if (!isCurrentServer(generation)) break
                    failures++
                    if (failures > MAX_SERVER_ATTEMPTS) {
                        // Not terminal for the group: the next
                        // broadcast restarts the server (see
                        // serverGaveUp), so a port that frees
                        // itself later heals without STOP/START.
                        serverGaveUp = true
                        reportRelayError(
                            "Wi-Fi Direct relay server failed " +
                                "$MAX_SERVER_ATTEMPTS times (${e.message}); " +
                                "pausing until the next broadcast " +
                                "restarts it."
                        )
                        break
                    }
                    reportRelayError(
                        "Wi-Fi Direct relay server failed (${e.message}); " +
                            "retrying (attempt $failures)."
                    )
                    try {
                        Thread.sleep(
                            minOf(
                                SERVER_RETRY_INITIAL_DELAY_MS *
                                    (1L shl (failures - 1)),
                                SERVER_RETRY_MAX_DELAY_MS,
                            )
                        )
                    } catch (_: InterruptedException) {
                        break
                    }
                } finally {
                    if (serverSocket === server) serverSocket = null
                    try {
                        server?.close()
                    } catch (_: IOException) {
                    }
                }
            }
        }, "rmp-wd-server")
        thread.isDaemon = true
        serverThread = thread
        thread.start()
    }

    /** True while [generation] is the live relay server for our group. */
    private fun isCurrentServer(generation: Int): Boolean =
        running && grouped && isGroupOwner &&
            serverGeneration.get() == generation

    private fun serveClient(socket: Socket, generation: Int) {
        val key = socket.remoteSocketAddress?.toString() ?: socket.hashCode().toString()
        // Register only while the server that accepted this socket
        // is still the live one. accept() hands the socket to this
        // thread, but a group drop or role flip can land before it
        // runs: closeRelayServer bumps the generation and closes
        // the sockets registered at that instant — this one is not
        // among them, and closing the ServerSocket does not close
        // connections already accepted. Registering it anyway (the
        // old code checked only `running`, which a drop does not
        // clear) left a ghost client from the dead group: its
        // frames were delivered and relayed, the lone-owner
        // watchdog counted it as a client and never dissolved a
        // rival group, and broadcast() reported frames handed off
        // into its writer queue — so a message too large for BLE
        // was neither delivered nor queued for store-and-forward,
        // with a success record. The check and the put run under
        // clientSocketsLock, the same lock closeRelayServer holds
        // while it bumps the generation and clears the map, so one
        // of the two orders always wins cleanly: registered before
        // the clear (and closed by it), or refused after it. A
        // reconnect from the same remote address replaces the old
        // entry; close the replaced socket so its reader exits
        // instead of relaying alongside its replacement. Its
        // cleanup removes by (key, socket), so it cannot evict
        // this registration on the way out. The relay-client cap
        // is re-checked here, under the same lock, because the
        // accept loop's pre-check cannot count registrations
        // still in flight on their reader threads — a burst of
        // simultaneous connections could each pass it and land
        // here together. A key already registered replaces its
        // entry and is never refused. Inference from the socket
        // contract, not a phone measurement.
        var replaced: Socket? = null
        var refusedFull = false
        synchronized(clientSocketsLock) {
            if (!isCurrentServer(generation)) {
                closeQuietly(socket)
                return
            }
            if (clientSockets.size >= MAX_RELAY_CLIENTS &&
                !clientSockets.containsKey(key)
            ) {
                closeQuietly(socket)
                refusedFull = true
            } else {
                replaced = clientSockets.put(key, socket)
            }
        }
        // Reported outside the lock: onError reaches the service's
        // status composition, which must never run under
        // clientSocketsLock.
        if (refusedFull) {
            reportRelayClientFull()
            return
        }
        if (replaced != null && replaced !== socket) closeQuietly(replaced)
        // A client actually registering proves the relay path
        // recovered; clear the dead-socket (or relay-full)
        // warning instead of letting it stand for the rest of
        // the test now that recoveries clear only their own
        // subsystem. This used to run in the accept loop, where
        // a connection the relay then refused — a ghost from a
        // dead generation, or one past the cap — cleared the
        // warning beside a relay that had taken nobody new.
        clearRelayClientWarning(
            "Wi-Fi Direct relay is accepting clients again."
        )
        armSocketTimeout(socket)
        try {
            val input = DataInputStream(socket.getInputStream())
            while (isCurrentServer(generation) && !socket.isClosed) {
                val frame = readFrame(input) ?: break
                // Deliver locally first, then relay to every OTHER
                // client. The sender already has the frame, so it is
                // excluded — otherwise it would receive its own frame
                // back and the protocol layer would see a duplicate.
                deliverFrame(frame, key)
                // The group may have dropped while this frame was
                // being read: relaying it now would write a
                // dead group's frame to whatever clients the map
                // holds for the next group.
                if (!isCurrentServer(generation)) break
                for ((otherKey, otherSocket) in clientSockets) {
                    if (otherKey == key) continue
                    if (!writeFrame(otherSocket, frame)) {
                        clientSockets.remove(otherKey, otherSocket)
                        closeQuietly(otherSocket)
                    }
                }
            }
        } catch (_: SocketTimeoutException) {
            // Half-open link (see armSocketTimeout): the client
            // vanished without a FIN — out of range, battery dead —
            // and this reader would otherwise block forever while
            // broadcasts keep writing into the dead socket and
            // reporting success. Closing it here makes the client's
            // own uplink retry reconnect when it comes back.
            // Only while this reader's server is still the live
            // one: a timeout surfacing after a drop or role flip
            // describes a socket that no longer exists, and the
            // group-drop / moot clear already ran, so reporting
            // it would strand the warning beside the new role —
            // or beside a new group this phone owns again, where
            // running/grouped/isGroupOwner all pass again and
            // only the generation tells the reader is stale.
            if (isCurrentServer(generation)) {
                relayClientWarningStanding = true
                onError(
                    "relay-client",
                    "Wi-Fi Direct client sent nothing for " +
                        "${SOCKET_READ_TIMEOUT_MS / 1000} s; closing " +
                        "the dead socket so it can reconnect."
                )
            }
        } catch (_: IOException) {
            // Client went away; the finally block cleans up.
        } finally {
            // By (key, socket): a replacement registered under this
            // key while this reader was exiting must survive it.
            clientSockets.remove(key, socket)
            closeQuietly(socket)
        }
    }

    // ---- Sockets: uplink (client) -----------------------------------------

    private fun connectUplink(address: InetAddress) {
        // Idempotent per group owner (see uplinkAddress): a repeat
        // connection broadcast for the group we are already in —
        // or already connecting to — must not spawn a second
        // uplink socket.
        val existing = uplinkSocket
        if (existing != null && !existing.isClosed && uplinkAddress == address) {
            return
        }
        // A live uplink to a DIFFERENT group owner is stale (the
        // group changed under us): close it so its reader exits
        // instead of delivering frames from the old group.
        if (existing != null && uplinkAddress != address) {
            closeUplink(existing)
        }
        if (!uplinkConnecting.compareAndSet(false, true)) return
        uplinkAddress = address
        val thread = Thread({
            var socket: Socket? = null
            try {
                val connected = Socket().apply {
                    // 5s connect timeout: a GO that never answers
                    // must not block this thread forever.
                    connect(InetSocketAddress(address, PORT), CONNECT_TIMEOUT_MS)
                }
                socket = connected
                armSocketTimeout(connected)
                uplinkSocket = connected
                uplinkRetryAttempts.set(0)
                uplinkGaveUp = false
                uplinkOut = DataOutputStream(connected.getOutputStream())
                // Connect phase over: from here the existing-socket
                // check above is the duplicate guard, and a group
                // change must be free to start a fresh uplink.
                uplinkConnecting.set(false)
                // The group may have changed while this connect was
                // in flight (up to CONNECT_TIMEOUT_MS): the
                // connection broadcast for the new group already
                // called connectUplink, but the connecting flag
                // above made that call return without doing
                // anything, and nothing would ever call it again.
                // Entering the reader loop here would keep a live
                // uplink to the OLD group owner — broadcasts would
                // write into the wrong group, or fail against a
                // dead socket with no retry to the new owner — so
                // unicast, which rides Wi-Fi Direct only in this
                // build, stayed dead until STOP/START while the
                // status still claimed the mesh was grouped. Skip
                // the reader instead: the finally block closes this
                // socket and connects to the current group owner.
                // Inference from the code, not a phone measurement.
                if (running && grouped && !isGroupOwner &&
                    groupOwnerAddress == address
                ) {
                    Log.i(TAG, "Wi-Fi Direct uplink connected to GO $address:$PORT.")
                    // A connected uplink proves this path recovered:
                    // clear any stale error the retry chain (or its
                    // give-up) put on the status screen, like the
                    // relay server does when it listens again. Only
                    // here, inside the still-current-group check: a
                    // stale connect closed by the finally block must
                    // not claim a recovery that never happened.
                    uplinkWarningStanding = false
                    onStatus("uplink", "Wi-Fi Direct uplink connected to the group owner.")
                    val input = DataInputStream(connected.getInputStream())
                    while (running && !connected.isClosed) {
                        val frame = readFrame(input) ?: break
                        deliverFrame(
                            frame,
                            connected.remoteSocketAddress?.toString(),
                        )
                    }
                }
            } catch (_: SocketTimeoutException) {
                // Half-open link (see armSocketTimeout): the group
                // owner vanished without a FIN, so without a read
                // timeout this reader blocked forever, uplinkSocket
                // stayed non-null, broadcasts wrote into the dead
                // socket and reported success, and nothing ever
                // reconnected — Wi-Fi Direct dead until STOP/START
                // erased the queued messages, while the status still
                // claimed a formed group. The finally block below
                // closes the socket and runs the uplink retry.
                // Only while still a client of this owner: a
                // failure surfacing after a group drop or role
                // flip (closeUplink closing the socket under the
                // reader is the ordinary case) describes a
                // socket that no longer exists, and the moot
                // clear already ran, so reporting it would
                // strand the warning beside the new role.
                if (running && grouped && !isGroupOwner &&
                    groupOwnerAddress == address
                ) {
                    reportUplinkError(
                        "Wi-Fi Direct group owner sent nothing for " +
                            "${SOCKET_READ_TIMEOUT_MS / 1000} s; " +
                            "closing the dead uplink and reconnecting."
                    )
                }
            } catch (e: IOException) {
                if (running && grouped && !isGroupOwner &&
                    groupOwnerAddress == address
                ) {
                    reportUplinkError("Wi-Fi Direct uplink to GO failed: ${e.message}")
                }
            } finally {
                // Only a failed connect still holds the connecting
                // flag; a connected reader cleared it above and
                // must not clear a newer connect's flag here.
                if (socket == null) uplinkConnecting.set(false)
                // Close only our own socket: if a newer uplink has
                // replaced it, that one stays up.
                closeUplink(socket)
                // Retry the uplink while we are still a client of
                // this group. This covers the group-formation race
                // (both phones get the connection broadcast at
                // about the same moment; the client can connect
                // before the group owner's relay server is
                // listening and be refused) and a reader that ends
                // because the group owner closed the socket. The
                // old code called scheduleReconnect here, which
                // only re-forms a group — grouped is still true,
                // so it discovered peers, created nothing, and
                // unicast (Wi-Fi Direct only in this build) stayed
                // dead until STOP/START. A clean reader exit
                // scheduled nothing at all. Inference from the
                // code, not a phone measurement.
                val currentOwner = groupOwnerAddress
                if (running && grouped && !isGroupOwner &&
                    currentOwner != null && uplinkSocket == null
                ) {
                    if (currentOwner == address) {
                        scheduleUplinkRetry(address)
                    } else {
                        // The group changed while this attempt was
                        // in flight and its connectUplink call was
                        // turned away by the connecting flag (see
                        // the stale-connect check above): start the
                        // uplink to the current owner now, or nobody
                        // ever does.
                        connectUplink(currentOwner)
                    }
                }
            }
        }, "rmp-wd-uplink")
        thread.isDaemon = true
        thread.start()
    }

    /**
     * Retries the client uplink to [address] with backoff while this
     * phone is still a client of that group. One retry chain at a
     * time; the attempt counter resets on a successful connect, so
     * a group that forms cleanly never carries old failures. Pauses
     * loudly after [MAX_UPLINK_RETRY_ATTEMPTS] — a group owner that
     * never accepts a socket is a real failure the field test must
     * record, not a silent retry loop — until the next broadcast
     * restarts it with a fresh budget (see uplinkGaveUp).
     */
    private fun scheduleUplinkRetry(address: InetAddress) {
        if (!running || !grouped || isGroupOwner) return
        if (groupOwnerAddress != address) return
        if (!uplinkRetryScheduled.compareAndSet(false, true)) return
        val attempt = uplinkRetryAttempts.incrementAndGet()
        if (attempt > MAX_UPLINK_RETRY_ATTEMPTS) {
            uplinkRetryScheduled.set(false)
            // Not terminal for the group: the next broadcast
            // restarts the uplink with a fresh budget (see
            // uplinkGaveUp), so a relay server that comes back
            // after this chain gave up is reconnected to without
            // STOP/START erasing the queued messages.
            uplinkGaveUp = true
            reportUplinkError(
                "Wi-Fi Direct uplink to the group owner failed " +
                    "$MAX_UPLINK_RETRY_ATTEMPTS times; pausing " +
                    "until the next broadcast restarts it."
            )
            return
        }
        // 1s, 2s, 4s ... capped: the first retry only has to
        // outlast the group owner's relay server starting to
        // listen, so it comes quickly.
        val delay = minOf(
            UPLINK_RETRY_INITIAL_DELAY_MS * (1L shl (attempt - 1)),
            UPLINK_RETRY_MAX_DELAY_MS,
        )
        val posted = worker?.postDelayed(
            {
                uplinkRetryScheduled.set(false)
                if (running && grouped && !isGroupOwner &&
                    groupOwnerAddress == address && uplinkSocket == null
                ) {
                    connectUplink(address)
                }
            },
            delay,
        )
        if (posted != true) uplinkRetryScheduled.set(false)
    }

    /** Closes the current uplink, or [only] when given and still current. */
    private fun closeUplink(only: Socket? = null) {
        if (only != null && uplinkSocket !== only) {
            closeQuietly(only)
            return
        }
        try {
            uplinkOut?.close()
        } catch (_: IOException) {
        }
        uplinkOut = null
        closeQuietly(uplinkSocket)
        uplinkSocket = null
        uplinkAddress = null
    }

    /** Closes the group-owner side only: relay server + client sockets. */
    private fun closeRelayServer() {
        // Invalidate the relay-server thread first: closing its
        // socket below makes accept() throw, and the generation
        // check is how it knows that was a stop, not a failure
        // to retry (or report) — including when a new group has
        // already restarted the transport. The bump and the
        // clear run under clientSocketsLock so an accepted
        // client registering concurrently (see serveClient)
        // either lands in the map before the clear and is
        // closed here, or sees the new generation and refuses
        // to register at all.
        val staleClients: List<Socket>
        synchronized(clientSocketsLock) {
            serverGeneration.incrementAndGet()
            staleClients = clientSockets.values.toList()
            clientSockets.clear()
        }
        staleClients.forEach { closeQuietly(it) }
        try {
            serverSocket?.close()
        } catch (_: IOException) {
        }
        serverSocket = null
        serverThread = null
    }

    private fun closeAllSockets() {
        closeRelayServer()
        closeUplink()
    }

    private fun closeQuietly(socket: Socket?) {
        // Stop the writer first: closing the socket unblocks a
        // writer wedged in write(), and interrupting releases one
        // idle in queue.take(), so no writer thread outlives its
        // socket. (A writer reporting its own write failure lands
        // here too; interrupting itself is harmless.)
        if (socket != null) socketWriters.remove(socket)?.stop()
        try {
            socket?.close()
        } catch (_: IOException) {
        }
    }

    /**
     * Bound how long a socket read may wait for the peer. A peer
     * that walks out of range or loses power sends no FIN, so the
     * TCP connection is half-open: reads block forever, writes keep
     * succeeding into the send buffer, and the transport reports
     * frames handed off to a phone that is gone — no retry chain
     * ever runs because nothing ever fails. The mesh beacons every
     * ~30 s in both directions (the group owner writes beacons to
     * its clients, a client writes them up the uplink), so 90 s of
     * silence is three missed beacons — the same horizon at which
     * the neighbor entry expires — and can only mean a dead link.
     * The read then throws SocketTimeoutException, the reader
     * closes the socket (which also unblocks any writer wedged on
     * it), and the existing retry chains reconnect. TCP keepalive
     * is armed as a second, slower witness for a peer that stops
     * acknowledging altogether. Inference from the socket contract
     * and the beacon cadence, not a phone measurement.
     */
    private fun armSocketTimeout(socket: Socket) {
        try {
            socket.soTimeout = SOCKET_READ_TIMEOUT_MS
            socket.keepAlive = true
        } catch (_: IOException) {
            // A socket that refuses these options still works; it
            // just keeps the old unbounded-read behaviour.
        }
    }

    // ---- Framing: 4-byte big-endian length + bytes -------------------------
    //
    // Same framing as the Python LoopbackTCP transport: DataInputStream
    // / DataOutputStream are big-endian by contract, so readInt /
    // writeInt produce exactly the ">I" prefix struct.pack uses.
    // A length larger than maxPayloadBytes is a protocol violation
    // (or a corrupt stream): the connection is dropped, never trusted.

    @Throws(IOException::class)
    private fun readFrame(input: DataInputStream): ByteArray? {
        val length = try {
            input.readInt()
        } catch (e: SocketTimeoutException) {
            // Not a clean end of stream: the peer went silent past
            // the read timeout (see armSocketTimeout). The caller
            // reports and reconnects; swallowing it as EOF here
            // would close the socket silently.
            throw e
        } catch (_: IOException) {
            return null // Stream ended; the caller closes the socket.
        }
        if (length < 0 || length > maxPayloadBytes) {
            throw IOException("Invalid frame length $length; closing connection.")
        }
        val frame = ByteArray(length)
        input.readFully(frame)
        return frame
    }

    /**
     * Hand [data] to [socket]'s writer queue. Returns true when the
     * frame was queued ("handed to the socket" — not delivered, the
     * same honesty broadcast() already claims); false when the
     * socket is closed or its queue is full, which the caller treats
     * like the failed synchronous write this replaced: remove and
     * close that socket, keep serving the others.
     *
     * The queue is the fix for a stall with no timeout: a TCP write
     * blocks until the send buffer drains, and a peer that walked
     * out of range stops acknowledging, so the buffer fills and the
     * write blocks — on the beacon thread (stalling BLE beacons
     * too, same thread), on the group owner's broadcast loop
     * (starving every later client), and on a relay reader
     * (starving frames from the healthy client behind it). The
     * only release was the 90 s read timeout closing the socket.
     * One writer thread per socket also keeps frames whole and in
     * order: broadcasts and the relay enqueue from different
     * threads, and two unsynchronized length-prefix + payload
     * writes could interleave on the wire, after which the peer
     * reads a garbage length and drops the connection. Inference
     * from the socket contract, not a phone measurement.
     */
    private fun writeFrame(socket: Socket, data: ByteArray): Boolean {
        if (socket.isClosed) return false
        val fresh = SocketWriter(socket)
        val writer = socketWriters.putIfAbsent(socket, fresh) ?: fresh
        if (writer === fresh) writer.start()
        // Copy: the same array is offered to every client socket,
        // and the caller owes no promise not to reuse it.
        return writer.offer(data.copyOf())
    }

    /**
     * The single writer for one socket: drains its bounded queue in
     * order, framing each packet. A write failure closes the socket
     * so its reader exits and the existing cleanup/retry chains run
     * (uplink retry for a client, removal for a relay client) —
     * the asynchronous equivalent of writeFrame returning false.
     */
    private inner class SocketWriter(private val socket: Socket) {
        private val queue =
            ArrayBlockingQueue<ByteArray>(MAX_SOCKET_WRITE_QUEUE)
        @Volatile
        private var stopped = false
        private val thread = Thread({
            try {
                val out = DataOutputStream(socket.getOutputStream())
                while (!stopped) {
                    val data = queue.take()
                    out.writeInt(data.size)
                    out.write(data)
                    out.flush()
                }
            } catch (_: InterruptedException) {
                // closeQuietly stopped this writer; the socket is
                // being closed by the same path.
            } catch (_: IOException) {
                if (!stopped) closeQuietly(socket)
            }
        }, "rmp-wd-writer").apply { isDaemon = true }

        fun start() = thread.start()

        fun offer(data: ByteArray): Boolean = !stopped && queue.offer(data)

        fun stop() {
            stopped = true
            thread.interrupt()
        }
    }

    companion object {
        private const val TAG = "RmpWifiDirect"

        /** TCP port the group owner listens on (Wi-Fi Direct convention). */
        const val PORT: Int = 8888

        /** Spacing between failed-restart retries (one beacon round). */
        const val RESTART_RETRY_MS: Long = 30_000L

        /** Connect timeout for the client uplink socket. */
        const val CONNECT_TIMEOUT_MS: Int = 5_000

        /**
         * Read timeout on the uplink and relay-client sockets:
         * three missed 30 s beacon rounds (see armSocketTimeout).
         */
        const val SOCKET_READ_TIMEOUT_MS: Int = 90_000

        /**
         * Frames queued per socket before that peer counts as
         * wedged and is refused/closed (see writeFrame). A beacon
         * round is a beacon plus a few route updates; 32 is far
         * above a burst, and a peer that cannot drain 32 frames is
         * gone or stuck — refusing it beats queueing without bound
         * or blocking the beacon thread on its send buffer.
         */
        const val MAX_SOCKET_WRITE_QUEUE: Int = 32

        /**
         * Relay clients the group owner serves at once. Each
         * registered client holds a reader thread, a writer
         * thread with its own bounded queue, and a slot in every
         * broadcast and relay fan-out, and the relay socket
         * listens on every interface — without a cap, anything
         * that can reach this phone could grow all of that
         * without bound (the BLE side already caps its GATT
         * client links). 32 is far above a Wi-Fi Direct group's
         * realistic client count and the two-phone field test,
         * with headroom for stale reconnect entries waiting out
         * the 90 s read timeout; a reconnect under an already
         * registered key replaces its entry and is never refused.
         * Refusals are reported once per full episode.
         */
        const val MAX_RELAY_CLIENTS: Int = 32

        /** How long to discover peers before creating our own group. */
        const val DISCOVERY_WINDOW_MS: Long = 8_000L

        /**
         * How long one create/connect attempt may stay unconfirmed
         * before it is abandoned and retried (see beginForming).
         * Generous on purpose: joining a group can wait on a human
         * accepting the invitation on the other phone.
         */
        const val FORMING_TIMEOUT_MS: Long = 45_000L

        /** First reconnect delay; doubled on each attempt up to the cap. */
        const val RECONNECT_INITIAL_DELAY_MS: Long = 2_000L

        /** Maximum delay between reconnect attempts. */
        const val RECONNECT_MAX_DELAY_MS: Long = 32_000L

        /** Pause reconnecting after this many attempts (next broadcast restarts). */
        const val MAX_RECONNECT_ATTEMPTS: Int = 5

        /** First client-uplink retry delay; doubled up to the cap. */
        const val UPLINK_RETRY_INITIAL_DELAY_MS: Long = 1_000L

        /** Maximum delay between client-uplink retries. */
        const val UPLINK_RETRY_MAX_DELAY_MS: Long = 15_000L

        /** Pause uplink retries after this many tries (next broadcast restarts). */
        const val MAX_UPLINK_RETRY_ATTEMPTS: Int = 12

        /** First relay-server retry delay; doubled up to the cap. */
        const val SERVER_RETRY_INITIAL_DELAY_MS: Long = 1_000L

        /** Maximum delay between relay-server retries. */
        const val SERVER_RETRY_MAX_DELAY_MS: Long = 15_000L

        /** Pause relay-server retries after this many tries (next broadcast restarts). */
        const val MAX_SERVER_ATTEMPTS: Int = 12

        /** First group-owner-address re-query delay; doubled up to the cap. */
        const val CONNECTION_INFO_RETRY_INITIAL_DELAY_MS: Long = 1_000L

        /** Maximum delay between group-owner-address re-queries. */
        const val CONNECTION_INFO_RETRY_MAX_DELAY_MS: Long = 15_000L

        /** Pause address re-queries after this many tries (next broadcast restarts). */
        const val MAX_CONNECTION_INFO_ATTEMPTS: Int = 12

        /** Interval between lone-group-owner checks. */
        const val ALONE_CHECK_MS: Long = 15_000L

        /**
         * Consecutive zero-client checks before a lone group owner
         * dissolves its group (3 x 15 s = ~45 s alone, plus jitter).
         */
        const val ALONE_CHECKS_BEFORE_DISSOLVE: Int = 3

        /** Random extra delay before dissolving, to break symmetry. */
        const val ALONE_DISSOLVE_JITTER_MS: Long = 20_000L
    }
}
