// ResilientMesh Protocol (RMP) — v0.6: foreground mesh service (Android).
//
// Owns the MeshNode and the radios. The service is foreground so the
// mesh keeps relaying with the screen off (a background service is
// killed minutes after the app leaves the foreground, and background
// BLE scans are paused by the system — without this, the mesh would
// silently stop whenever the user locks the phone). Foreground state
// alone does not keep the CPU awake, though: in deep sleep the
// beacon thread and every transport retry timer stop, beacons miss
// their 30 s cadence, and each phone's neighbor entry expires after
// ~90 s — two locked phones forget each other and queued packets
// are never retried, so field test 6 (screen off) failed by design.
// A partial wake lock is therefore held for exactly as long as the
// mesh runs (acquired on a successful start, released on a failed
// start and on destroy; the system also releases it if the process
// dies). The cost is battery — the CPU never deep-sleeps while the
// mesh runs — which is the honest price of a relay that must beacon
// every 30 s, and what field test 8 measures. Inference from the
// Android power-management contract, not a phone measurement.
//
// Wiring (read before changing):
// - TransportManager owns the two radios (BLE + Wi-Fi Direct).
//   MeshNode starts each transport itself in its init, so the service
//   intentionally does NOT call TransportManager.start(): calling it
//   would start each radio twice (harmless — both transports guard
//   double-start — but confusing). The manager is used here as the
//   owner of the radios and for permissions/status only.
// - If one radio fails to start inside MeshNode's init, the node
//   still runs degraded on the other radio and records the failure
//   in transportStartFailures; the service surfaces it in lastError
//   and the notification (degraded, honestly, never silently — a
//   phone that cannot advertise BLE can still carry unicast over
//   Wi-Fi Direct, and killing the whole mesh for it would fail the
//   field test on hardware that could have passed). The constructor
//   throws only when no radio could start: the service catches it,
//   stops everything, and reports the failure. The service stays
//   alive in that failed state
//   (instance set, node null, lastError shown by the UI) and the next
//   start command retries: a first tap with Bluetooth off must not
//   wedge the app until a force-stop — turning Bluetooth on and
//   tapping START MESH again has to work.
// - Identity is loaded from the app's private files dir, or generated
//   and saved there (same PEM format as the Python reference, so an
//   identity file can move between the Python node and the phone).
//   The node is told that path, so a key rotation re-saves the new
//   identity over it instead of STOP/START resurrecting the retired
//   key.
// - The store-and-forward queue persists to a JSON file in the same
//   private files dir (the Python reference's store format), so
//   queued packets survive STOP/START and process death instead of
//   being erased with the in-memory queue. Still never run on a
//   phone — inference from the code, not a phone measurement.
// - Inbox/neighbor state is polled by MainActivity (every 2 s). The
//   service also exposes a listener list for delivered messages so a
//   future UI can react immediately instead of polling.
//
// Compiles (assembleDebug verified 2026-12-08) but has not run on a
// real phone yet. See android/BUILD.md.
package br.dev.scorpioncode.rmp.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import br.dev.scorpioncode.rmp.Identity
import br.dev.scorpioncode.rmp.MeshNode
import br.dev.scorpioncode.rmp.PacketStore
import br.dev.scorpioncode.rmp.RmpPacket
import br.dev.scorpioncode.rmp.transport.TransportManager
import java.nio.file.Paths

class MeshService : Service() {

    private var transports: TransportManager? = null
    private var node: MeshNode? = null

    /** Last fatal error starting the mesh (empty when healthy). Shown in the UI. */
    @Volatile
    var lastError: String = ""
        private set

    // True when this instance could not go foreground (see onCreate):
    // it must not start the radios and must not be restarted sticky.
    @Volatile
    private var foregroundFailed = false

    // Held while the mesh runs (see the header): without it the CPU
    // deep-sleeps with the screen off and beaconing stops.
    private var wakeLock: PowerManager.WakeLock? = null

    // The last warning each radio subsystem reported, keyed by
    // "radio/subsystem" ("ble/advertising", "wifi-direct/relay",
    // ...), plus the wake-lock warning when the lock could not be
    // held. lastError is composed from these (see
    // composeLastError) instead of being one string every callback
    // overwrites: the radios fail and recover independently, and
    // with a single string a recovery on one radio erased the
    // other radio's still-standing warning — the Wi-Fi Direct
    // group forming (an onStatus seconds into every start) wiped
    // a BLE warning reported moments earlier, e.g. a granted MTU
    // too small for full-size frames or a failed subscription, so
    // whether the field test recorded that limit depended on which
    // radio happened to report last. One warning per radio still
    // had the same hole one level down: the subsystems inside a
    // radio also fail and recover independently, so the BLE scan
    // restarting erased a standing advertising failure (this phone
    // invisible to discovery, status line healthy) and the Wi-Fi
    // Direct group forming erased a standing relay-server failure
    // (no client could connect, status line healthy). The
    // wake-lock warning had the same hole: it was written once at
    // start and the first radio callback after it overwrote it, so
    // a screen-off failure could read as a radio failure. A
    // subsystem's own recovery still clears its own warning, like
    // before. Inference from the code, not a phone measurement.
    private val radioWarnings =
        java.util.concurrent.ConcurrentHashMap<String, String>()

    @Volatile
    private var wakeLockWarning: String = ""

    // Radios whose failed first start has since recovered, by
    // radio name ("ble", "wifi-direct"). The node's
    // transportStartFailures is a construction-time snapshot, but
    // a radio that failed its first start now stays armed and
    // retries (Bluetooth switched on, a permission granted), so
    // the degraded-start warning must clear when that radio
    // reports its restart — otherwise the status line and notice
    // claim DEGRADED, and tell the tester to STOP/START, beside a
    // radio that is already back. Recorded on the whole-radio
    // onStatus whenever it arrives (it can race node
    // construction), cleared per start attempt. Inference from
    // the code, not a phone measurement.
    private val recoveredStartFailures =
        java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    // Which start attempt radio reports belong to. A retry replaces
    // the radios, and stopping (or a failed start) tears them down,
    // but radio callbacks are asynchronous: a report from the
    // previous attempt can still arrive after the retry has begun
    // or after STOP. Unguarded, a stale onError wrote its warning
    // into the new attempt (or overwrote the FAILED record of the
    // attempt that just died, and re-posted the notification of a
    // mesh the tester had stopped), and a stale onStatus cleared a
    // warning the new attempt's radio had just reported. Each
    // startMesh claims a fresh generation for its manager's
    // callbacks; a failed start and onDestroy advance it again, so
    // reports from a dead attempt are dropped. Inference from the
    // code, not a phone measurement.
    private val reportGeneration =
        java.util.concurrent.atomic.AtomicInteger(0)

    /** Rebuild [lastError] from every warning still standing. */
    private fun composeLastError(): String =
        (listOf(degradedWarning()) +
            radioWarnings.entries.sortedBy { it.key }.map { it.value } +
            wakeLockWarning)
            .filter { it.isNotEmpty() }
            .distinct()
            .joinToString(" ")
            .also { lastError = it }

    override fun onCreate() {
        super.onCreate()
        // Publish the instance before starting the mesh, and keep it
        // published when starting fails: the UI reads lastError from
        // the instance, so a failed start that never set it showed
        // "Mesh stopped" with no reason.
        instance = this
        try {
            createNotificationChannel()
            startForeground(NOTIFICATION_ID, buildNotification("starting…"))
            lastFailure = ""
        } catch (e: Exception) {
            // Going foreground can be refused: on Android 14 the
            // connectedDevice type requires a granted Bluetooth /
            // nearby-Wi-Fi permission at this moment, so a sticky
            // restart after the tester revoked one in Settings (or
            // any start the system will not foreground) throws here.
            // Unguarded, that crashed the app before lastError could
            // say why — and a sticky restart would crash-loop. Stop
            // promptly instead: stopSelf() inside the
            // startForegroundService window is the documented escape
            // from ForegroundServiceDidNotStartInTimeException. The
            // reason survives in lastFailure, because onDestroy is
            // about to unpublish this instance and the UI would
            // otherwise fall back to "Mesh stopped" with no cause.
            // Inference from the Android 14 foreground-service
            // contract, not a phone measurement.
            Log.e(TAG, "could not start foreground service", e)
            foregroundFailed = true
            lastError = "Could not start the foreground service " +
                "(${e.message ?: e.toString()}). Check the Bluetooth " +
                "and nearby-devices permissions, then tap START MESH again."
            lastFailure = lastError
            stopSelf()
            return
        }
        // The mesh itself starts in onStartCommand, not here: that
        // way every start command (first tap, retry after a failed
        // start, system restart) goes through the same path.
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Start (or retry after a failed start) whenever there is no
        // live node. Without the retry, a failed first start (e.g.
        // Bluetooth off) left this service running with no node, and
        // tapping START MESH again only delivered another start
        // command that did nothing — the only way out was force-stop.
        if (foregroundFailed) {
            // No foreground state, no radios: without it the system
            // kills the service minutes after the screen locks and
            // throttles BLE scans, so a mesh started here would die
            // silently instead of failing loudly in the UI. And not
            // sticky: restarting an instance that cannot go
            // foreground only repeats the refusal.
            return START_NOT_STICKY
        }
        if (node == null) {
            startMesh()
        }
        // START_STICKY: if the system kills the service, it restarts
        // it — a mesh that silently stays dead after a kill is worse
        // than one that restarts and re-announces itself.
        return START_STICKY
    }

    override fun onDestroy() {
        // Reports from the radios being torn down must not re-post
        // the notification or rewrite lastError after STOP (see
        // reportGeneration).
        reportGeneration.incrementAndGet()
        try {
            node?.stop()
        } catch (e: Exception) {
            Log.e(TAG, "error stopping node", e)
        }
        transports?.stop()
        releaseWakeLock()
        node = null
        transports = null
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startMesh() {
        // Transports report partial failures through onError during
        // MeshNode's init (a GATT server that would not open, an
        // advertising or scan start that threw and is retrying) and
        // then "start" successfully, so the degraded-start warning
        // is empty — those reports land in radioWarnings and are
        // composed into lastError below, beside the warning,
        // instead of being overwritten by it. A later recovery
        // (onStatus) clears only the recovering subsystem's
        // warning: every other subsystem's warning, a
        // degraded-start warning and the wake-lock warning all
        // stay standing (see radioWarnings).
        // A retry replaces the previous attempt's radios (already
        // stopped on failure; stopping again is harmless).
        runCatching { transports?.stop() }
        // Claim this attempt's generation after stopping the old
        // radios: their late reports carry the old generation and
        // are dropped instead of polluting this attempt (see
        // reportGeneration). The warning state is cleared only
        // now, for the same reason: a report fired while the old
        // radios were stopping above still carried the then-live
        // generation and wrote into radioWarnings, and clearing
        // before the stop would have let that stale warning ride
        // into this attempt.
        val generation = reportGeneration.incrementAndGet()
        lastError = ""
        radioWarnings.clear()
        wakeLockWarning = ""
        recoveredStartFailures.clear()
        val manager = TransportManager(
            applicationContext,
            onError = { radio, subsystem, msg ->
                if (generation != reportGeneration.get()) {
                    Log.i(TAG, "dropping stale radio report: $msg")
                } else {
                    Log.e(TAG, msg)
                    // A whole-radio report (Bluetooth or Wi-Fi
                    // switched off, or the transport could not
                    // restart when it came back) supersedes that
                    // radio's subsystem warnings: they describe a
                    // radio that no longer exists, and the restart
                    // resets the transports' failure flags, so a
                    // subsystem that comes back healthy reports
                    // nothing and its old warning would stand for
                    // the rest of the test — a recovered radio
                    // recorded as broken. A subsystem still broken
                    // after the restart re-reports itself during
                    // startInternal, before the whole-radio
                    // recovery clears only its own warning. The
                    // other radio's warnings are untouched.
                    // Inference from the code, not a phone
                    // measurement.
                    if (subsystem == "bluetooth" || subsystem == "wifi") {
                        radioWarnings.keys.removeAll {
                            it.startsWith("$radio/")
                        }
                    }
                    radioWarnings["$radio/$subsystem"] = msg
                    updateNotification("error: ${composeLastError()}")
                }
            },
            onStatus = { radio, subsystem, msg ->
                if (generation != reportGeneration.get()) {
                    Log.i(TAG, "dropping stale radio report: $msg")
                } else {
                    // This subsystem recovered: clear its stale
                    // warning so the status stops claiming its
                    // failure — and only its warning (see
                    // radioWarnings). A whole-radio recovery also
                    // retires that radio's degraded-start warning
                    // (see recoveredStartFailures).
                    Log.i(TAG, msg)
                    if (subsystem == "bluetooth" || subsystem == "wifi") {
                        recoveredStartFailures.add(radio)
                    }
                    radioWarnings.remove("$radio/$subsystem")
                    composeLastError()
                    runningNotificationText()?.let { updateNotification(it) }
                }
            },
        )
        transports = manager
        try {
            // minSdk is 33 because Ed25519/X25519 only exist in
            // java.security from Android 13, so a supported phone
            // should always pass this probe. It stays as a guard
            // against a broken provider: without it the start dies
            // inside identity generation with "Ed25519
            // KeyPairGenerator not available", which reads like a
            // radio failure. Name the real cause instead.
            // (Inference from the platform API levels, not a phone
            // measurement.)
            val missingCrypto = br.dev.scorpioncode.rmp.Crypto
                .missingPlatformAlgorithms()
            check(missingCrypto.isEmpty()) {
                "This phone's Android does not provide the " +
                    "cryptography RMP needs (missing: " +
                    "${missingCrypto.joinToString(", ")}), even though " +
                    "RMP requires Android 13 (API 33) or newer. Record " +
                    "this phone's Android version and model in the " +
                    "test record instead of debugging discovery."
            }
            val identityPath = Paths.get(filesDir.absolutePath, IDENTITY_FILE)
            val identity = loadOrCreateIdentity(identityPath)
            val meshNode = MeshNode(
                identity = identity,
                identityPath = identityPath,
                // Queued packets survive STOP/START and process
                // death (see the header); a corrupt store file
                // starts empty instead of failing the start.
                store = PacketStore(
                    path = Paths.get(filesDir.absolutePath, STORE_FILE),
                ),
                // MeshNode starts each transport in its init; the
                // manager is the owner, not the starter (see header).
                transports = listOf(manager.ble, manager.wifiDirect),
                onMessage = { packet -> onDelivered(packet) },
            )
            node = meshNode
            meshNode.startBeaconing()
            // Keep the CPU awake while the mesh runs (see header).
            // A refusal does not kill the mesh — it still works with
            // the screen on — but it must be named, or a screen-off
            // failure reads as a radio failure.
            wakeLockWarning = if (acquireWakeLock()) {
                ""
            } else {
                "Could not hold a wake lock: the mesh works with " +
                    "the screen on, but beaconing stops when the " +
                    "phone deep-sleeps, so neighbors expire while " +
                    "locked. Record this in the test record."
            }
            // One radio down at start: the mesh runs degraded on the
            // other, and lastError carries the warning the UI shows
            // next to the running status (see MainActivity.refresh).
            // The failed radio stays armed and retries by itself,
            // which the warning says; its recovery clears the
            // warning (see recoveredStartFailures). A
            // partial failure reported during construction rides
            // beside it in radioWarnings instead of being
            // overwritten by it (see composeLastError).
            composeLastError()
            if (lastError.isNotEmpty()) {
                Log.e(TAG, lastError)
                updateNotification("DEGRADED: $lastError")
            } else {
                updateNotification("running as ${meshNode.shortId} — 0 neighbors")
            }
            Log.i(TAG, "mesh started as ${meshNode.nodeId}")
        } catch (e: Exception) {
            // No radio could start (Bluetooth off and Wi-Fi Direct
            // unavailable, permissions missing). Stop everything so
            // no radio is left running half-started, and report it:
            // the UI shows lastError instead of a fake "running". The
            // service stays alive with node == null, so fixing the
            // cause and tapping START MESH again retries through
            // onStartCommand instead of needing a force-stop.
            Log.e(TAG, "mesh failed to start", e)
            val failure = e.message ?: e.toString()
            // Retire this attempt's generation before stopping its
            // radios: a report fired while (or after) stopping
            // would otherwise recompose lastError from the cleared
            // warnings and overwrite the FAILED record — the
            // failure that killed the start is the record (see
            // reportGeneration).
            reportGeneration.incrementAndGet()
            node = null
            radioWarnings.clear()
            wakeLockWarning = ""
            lastError = failure
            // No mesh, no wake lock: a failed start must not keep
            // the CPU awake (and drain the battery) for nothing.
            releaseWakeLock()
            runCatching { manager.stop() }
            transports = null
            updateNotification("FAILED: $lastError")
        }
    }

    /**
     * Hold a partial wake lock so beaconing and the transport retry
     * timers keep running with the screen off (see the header).
     * No timeout: the mesh is meant to run overnight (field test 8),
     * and the lock's lifetime is tied to the mesh — released on a
     * failed start and in onDestroy, and by the system if the
     * process dies. Returns false when the lock could not be held.
     */
    private fun acquireWakeLock(): Boolean {
        if (wakeLock?.isHeld == true) return true
        return try {
            val power = getSystemService(PowerManager::class.java)
                ?: return false
            val lock = power.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "rmp:mesh",
            )
            lock.setReferenceCounted(false)
            lock.acquire()
            wakeLock = lock
            lock.isHeld
        } catch (e: Exception) {
            Log.e(TAG, "could not acquire wake lock", e)
            wakeLock = null
            false
        }
    }

    private fun releaseWakeLock() {
        try {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        } catch (e: Exception) {
            Log.w(TAG, "wake lock release failed", e)
        }
        wakeLock = null
    }

    /**
     * The degraded-start warning for the live node, or "" when every
     * radio started (or no node is live yet, or every radio that
     * failed its first start has since recovered — see
     * [recoveredStartFailures]).
     */
    private fun degradedWarning(): String {
        val failures = node?.transportStartFailures.orEmpty()
            .filter { failure ->
                recoveredStartFailures.none { radio ->
                    failure.startsWith("$radio:")
                }
            }
        if (failures.isEmpty()) return ""
        return "Running degraded — a radio failed to start " +
            "(${failures.joinToString("; ")}). The other radio still " +
            "carries the mesh. Fix the cause: the failed radio " +
            "retries every ~30 s and recovers without STOP/START."
    }

    private fun loadOrCreateIdentity(path: java.nio.file.Path): Identity {
        return try {
            Identity.load(path)
        } catch (e: java.nio.file.NoSuchFileException) {
            // No identity yet: a first run generates one. Only a
            // missing file is created. An existing file that cannot
            // be loaded -- corrupt, or past the identity size cap
            // and therefore never even examined -- is an error the
            // start reports (SPEC section 3), never silently
            // overwritten with a fresh identity and a different
            // node_id: the keys in it may be the only copy, and the
            // file stays intact for the owner to inspect or restore.
            Log.w(TAG, "creating new identity (none found)", e)
            Identity.generate().also { it.save(path) }
        }
    }

    /**
     * The notification text for a live node: DEGRADED with every
     * warning still standing, or the plain running line. Null when
     * no node is live. Every path that refreshes the notice for a
     * running mesh goes through here — onDelivered used to post
     * the plain running line unconditionally, so the first message
     * delivered on a degraded mesh erased the DEGRADED warning
     * from the notice even though the radio was still down (the
     * status screen kept it; the notice, which is what a tester
     * with the screen locked sees, did not).
     */
    private fun runningNotificationText(): String? {
        val live = node ?: return null
        val standing = composeLastError()
        return if (standing.isNotEmpty()) {
            "DEGRADED: $standing"
        } else {
            "running as ${live.shortId} — ${live.presence.all().size} neighbors"
        }
    }

    private fun onDelivered(packet: RmpPacket) {
        synchronized(listeners) {
            for (listener in listeners) {
                try {
                    listener(packet)
                } catch (e: Exception) {
                    Log.e(TAG, "message listener failed", e)
                }
            }
        }
        runningNotificationText()?.let { updateNotification(it) }
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "ResilientMesh",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps the mesh radios running while the screen is off."
        }
        getSystemService(NotificationManager::class.java)
            ?.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        // Tapping the notice opens the field-test screen. The
        // notice is what a tester with the screen locked sees
        // (running / DEGRADED / FAILED), and the standard Android
        // expectation is that tapping it opens the app; without a
        // content intent the tap did nothing, so the tester had
        // to unlock and hunt for the app (until this build, under
        // the Android default icon) to read the warning the
        // notice was showing. CLEAR_TOP + SINGLE_TOP reuse the
        // existing screen instead of stacking a second copy of it
        // over the first. Inference from the notification
        // contract, not a phone measurement.
        val openIntent = Intent(
            this,
            br.dev.scorpioncode.rmp.ui.MainActivity::class.java,
        ).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or
                PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ResilientMesh")
            .setContentText(text)
            // Long warnings (DEGRADED names the radio and the
            // fix) do not fit one line: expanded, the notice
            // shows the whole text instead of truncating the
            // part the tester must record.
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setSmallIcon(br.dev.scorpioncode.rmp.R.drawable.ic_stat_mesh)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        // Best-effort, never a crash: this runs inside radio
        // callbacks (onError/onStatus on binder and receiver
        // threads) and the delivery path (onDelivered, called by
        // the node's callback drainer after routing finished, on
        // no particular thread and under no node lock). A notification
        // failure escaping from here would abort whatever the
        // callback was about to do next — e.g. the BLE receiver
        // reports "Bluetooth was turned off" via onError BEFORE
        // stopping the transport cleanly, so a throw here left the
        // radio spinning on dead APIs (and crashed the main thread
        // the receiver runs on). The notice is a status mirror; the
        // UI reads the same state from lastError, so losing one
        // update loses nothing the field test records.
        try {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIFICATION_ID, buildNotification(text))
        } catch (e: Exception) {
            Log.w(TAG, "notification update failed", e)
        }
    }

    companion object {
        private const val TAG = "RmpMeshService"
        private const val CHANNEL_ID = "rmp_mesh"
        private const val NOTIFICATION_ID = 1
        private const val IDENTITY_FILE = "identity.pem"
        private const val STORE_FILE = "store.json"

        /**
         * The live service, or null when it is not created. After a
         * failed start the service stays alive with [currentNode]
         * null and [lastError] set, so the UI can show why and a
         * retry can go through onStartCommand.
         */
        @Volatile
        var instance: MeshService? = null
            private set

        /**
         * Why the last service instance could not go foreground
         * (empty when the last start reached foreground state).
         * Kept outside the instance because that failure stops the
         * service: by the time the UI polls, the instance is gone
         * and this is the only record of the cause.
         */
        @Volatile
        var lastFailure: String = ""
            private set

        /** The live node, or null when the mesh is not running. */
        val currentNode: MeshNode?
            get() = instance?.node

        private val listeners = mutableListOf<(RmpPacket) -> Unit>()

        /** Register for delivered messages (MainActivity uses polling instead). */
        fun addMessageListener(listener: (RmpPacket) -> Unit) {
            synchronized(listeners) { listeners.add(listener) }
        }

        fun removeMessageListener(listener: (RmpPacket) -> Unit) {
            synchronized(listeners) { listeners.remove(listener) }
        }

        fun start(context: Context) {
            val intent = Intent(context, MeshService::class.java)
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, MeshService::class.java))
        }
    }
}
