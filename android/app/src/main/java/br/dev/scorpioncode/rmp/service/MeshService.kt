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
// - If a radio fails to start inside MeshNode's init, the constructor
//   throws after the other radio already started: the service catches
//   it, stops everything, and reports the failure instead of running
//   degraded in silence.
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
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification("starting…"))
        startMesh()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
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
        instance = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startMesh() {
        val manager = TransportManager(applicationContext) { msg ->
            Log.e(TAG, msg)
            lastError = msg
            updateNotification("error: $msg")
        }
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
            instance = this
            meshNode.startBeaconing()
            updateNotification("running as ${meshNode.shortId} — 0 neighbors")
            Log.i(TAG, "mesh started as ${meshNode.nodeId}")
        } catch (e: Exception) {
            // A radio failed to start (Bluetooth off, permissions
            // missing, Wi-Fi Direct unavailable). Stop everything so
            // no radio is left running half-started, and report it:
            // the UI shows lastError instead of a fake "running".
            Log.e(TAG, "mesh failed to start", e)
            lastError = e.message ?: e.toString()
            runCatching { manager.stop() }
            updateNotification("FAILED: $lastError")
        }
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

        /** The running service, or null when the mesh is not running. */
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
