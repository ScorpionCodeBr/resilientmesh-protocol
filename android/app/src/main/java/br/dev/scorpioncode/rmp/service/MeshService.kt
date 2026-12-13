// ResilientMesh Protocol (RMP) — v0.6: foreground mesh service (Android).
//
// Owns the MeshNode and the radios. The service is foreground so the
// mesh keeps relaying with the screen off (a background service is
// killed minutes after the app leaves the foreground, and background
// BLE scans are paused by the system — without this, the mesh would
// silently stop whenever the user locks the phone).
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
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import br.dev.scorpioncode.rmp.Identity
import br.dev.scorpioncode.rmp.MeshNode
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

    override fun onCreate() {
        super.onCreate()
        // Publish the instance before starting the mesh, and keep it
        // published when starting fails: the UI reads lastError from
        // the instance, so a failed start that never set it showed
        // "Mesh stopped" with no reason.
        instance = this
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification("starting…"))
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
        if (node == null) {
            startMesh()
        }
        // START_STICKY: if the system kills the service, it restarts
        // it — a mesh that silently stays dead after a kill is worse
        // than one that restarts and re-announces itself.
        return START_STICKY
    }

    override fun onDestroy() {
        try {
            node?.stop()
        } catch (e: Exception) {
            Log.e(TAG, "error stopping node", e)
        }
        transports?.stop()
        node = null
        transports = null
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startMesh() {
        lastError = ""
        // A retry replaces the previous attempt's radios (already
        // stopped on failure; stopping again is harmless).
        runCatching { transports?.stop() }
        val manager = TransportManager(
            applicationContext,
            onError = { msg ->
                Log.e(TAG, msg)
                lastError = msg
                updateNotification("error: $msg")
            },
            onStatus = { msg ->
                // A radio that was toggled off came back and its
                // transport restarted itself: clear the stale error
                // so the notification stops claiming failure — but
                // keep a degraded-start warning: the radio that
                // failed at start is still down, and clearing its
                // warning because the other radio recovered would
                // hide exactly what the field test must record.
                Log.i(TAG, msg)
                lastError = degradedWarning()
                node?.let {
                    updateNotification(
                        "running as ${it.shortId} — " +
                            "${it.presence.all().size} neighbors"
                    )
                }
            },
        )
        transports = manager
        try {
            val identity = loadOrCreateIdentity()
            val meshNode = MeshNode(
                identity = identity,
                // MeshNode starts each transport in its init; the
                // manager is the owner, not the starter (see header).
                transports = listOf(manager.ble, manager.wifiDirect),
                onMessage = { packet -> onDelivered(packet) },
            )
            node = meshNode
            meshNode.startBeaconing()
            // One radio down at start: the mesh runs degraded on the
            // other, and lastError carries the warning the UI shows
            // next to the running status (see MainActivity.refresh).
            // The failed radio does not retry by itself — fixing the
            // cause takes a STOP/START, which the warning says.
            lastError = degradedWarning()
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
            lastError = e.message ?: e.toString()
            node = null
            runCatching { manager.stop() }
            transports = null
            updateNotification("FAILED: $lastError")
        }
    }

    /**
     * The degraded-start warning for the live node, or "" when every
     * radio started (or no node is live yet).
     */
    private fun degradedWarning(): String {
        val failures = node?.transportStartFailures.orEmpty()
        if (failures.isEmpty()) return ""
        return "Running degraded — a radio failed to start " +
            "(${failures.joinToString("; ")}). The other radio still " +
            "carries the mesh. Fix the cause, then STOP and START " +
            "the mesh to retry the failed radio."
    }

    private fun loadOrCreateIdentity(): Identity {
        val path = Paths.get(filesDir.absolutePath, IDENTITY_FILE)
        return try {
            Identity.load(path)
        } catch (e: Exception) {
            // No identity yet, or the file is corrupt: generate a new
            // one. A corrupt file is replaced, never reused — an
            // identity nobody can sign with is worse than a new one.
            Log.w(TAG, "creating new identity (none found or unreadable)", e)
            Identity.generate().also { it.save(path) }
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
        updateNotification(
            "running as ${node?.shortId} — ${node?.presence?.all()?.size ?: 0} neighbors"
        )
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "ResilientMesh",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps the mesh radios running while the screen is off."
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ResilientMesh")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true)
            .build()

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java)
            .notify(NOTIFICATION_ID, buildNotification(text))
    }

    companion object {
        private const val TAG = "RmpMeshService"
        private const val CHANNEL_ID = "rmp_mesh"
        private const val NOTIFICATION_ID = 1
        private const val IDENTITY_FILE = "identity.pem"

        /**
         * The live service, or null when it is not created. After a
         * failed start the service stays alive with [currentNode]
         * null and [lastError] set, so the UI can show why and a
         * retry can go through onStartCommand.
         */
        @Volatile
        var instance: MeshService? = null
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
