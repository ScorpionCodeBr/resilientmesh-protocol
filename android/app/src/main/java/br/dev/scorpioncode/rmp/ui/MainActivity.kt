// ResilientMesh Protocol (RMP) — v0.6: one-screen field-test UI.
//
// This is a test tool, not a finished messenger: one screen with
// neighbors, inbox, a text field, and an SOS button — enough to run a
// field test between two or three phones (see docs/FIELD_TEST.md).
//
// How it works:
// - Requests the runtime permissions both radios need, then starts
//   MeshService (foreground service — the radios live there, not
//   here, so the mesh keeps running when this screen is closed).
// - Polls the live node every 2 s (Handler on the main thread) and
//   redraws neighbors + inbox. Polling, not LiveData: the node is
//   plain Kotlin with mutable lists, and polling is honest about
//   that — no reactive wrapper pretending to be real-time.
// - Send: unicast TEXT to the selected neighbor (auto-encrypted when
//   the neighbor's key was learned from its beacon), or SOS broadcast
//   to everyone in range. SOS has no location in v0.6 (no GPS wired
//   in yet — see FIELD_TEST.md). Sends run on a single background
//   thread, never on the main thread: a unicast also rides Wi-Fi
//   Direct in this build, and writing its socket from a click handler
//   is a networking operation on the main thread, which Android
//   refuses with NetworkOnMainThreadException (and a slow or dead
//   peer could block the UI even where the write is allowed).
//
// Compiles (assembleDebug verified 2026-12-08 with Android SDK
// platform 34, AGP 8.3.2) but has not run on a real phone yet.
// See android/BUILD.md and docs/FIELD_TEST.md.
package br.dev.scorpioncode.rmp.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import br.dev.scorpioncode.rmp.BROADCAST_DESTINATION
import br.dev.scorpioncode.rmp.PacketType
import br.dev.scorpioncode.rmp.R
import br.dev.scorpioncode.rmp.RmpPacket
import br.dev.scorpioncode.rmp.service.MeshService
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var statusView: TextView
    private lateinit var neighborsView: TextView
    private lateinit var inboxView: TextView
    private lateinit var destinationSpinner: Spinner
    private lateinit var messageInput: EditText
    private lateinit var sendButton: Button
    private lateinit var sosButton: Button
    private lateinit var startStopButton: Button

    private val refreshHandler = Handler(Looper.getMainLooper())
    private val refreshTask = object : Runnable {
        override fun run() {
            refresh()
            refreshHandler.postDelayed(this, REFRESH_MS)
        }
    }

    // One thread, so sends keep tap order. Daemon: a queued send must
    // never keep the process alive on its own (the foreground service
    // is what keeps the mesh alive).
    private val sendExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "rmp-ui-send").apply { isDaemon = true }
    }

    private var destinations: List<String> = listOf(BROADCAST_DESTINATION)
    private var destinationLabels: List<String> = emptyList()

    private val permissionRequest =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
            // A denied radio permission blocks the start only when
            // it leaves NEITHER radio able to run: denying location
            // on Android 12 (Wi-Fi Direct's permission there) or
            // nearby Wi-Fi on Android 13+ used to refuse the whole
            // mesh even though BLE held every permission it needs
            // and could still prove discovery and SOS — while a
            // radio that fails to start for any other reason already
            // degrades to the surviving radio instead of killing the
            // mesh. So with one radio fully permitted the mesh starts
            // degraded and the status line names the radio that
            // could not start. A denied notification permission never
            // blocks — it only hides the foreground-service notice
            // (including its DEGRADED / FAILED text), and the tester
            // is told the notice will stay hidden.
            val radioDenied = granted.any { (permission, ok) ->
                permission != Manifest.permission.POST_NOTIFICATIONS && !ok
            }
            val anyRadioPermitted = try {
                br.dev.scorpioncode.rmp.transport.TransportManager(this)
                    .hasAnyRadioPermissions()
            } catch (e: Exception) {
                false
            }
            if (!radioDenied || anyRadioPermitted) {
                startMesh()
                if (radioDenied) {
                    Toast.makeText(
                        this,
                        "A radio permission was denied: the mesh starts " +
                            "degraded on the radio that has permission. " +
                            "The status line names the radio that is down.",
                        Toast.LENGTH_LONG,
                    ).show()
                }
                if (granted[Manifest.permission.POST_NOTIFICATIONS] == false) {
                    Toast.makeText(
                        this,
                        "Notifications denied: the mesh runs, but its " +
                            "foreground-service notice stays hidden.",
                        Toast.LENGTH_LONG,
                    ).show()
                }
            } else {
                Toast.makeText(
                    this,
                    "Permissions denied: the mesh cannot use the radios without them.",
                    Toast.LENGTH_LONG,
                ).show()
                refresh()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        statusView = findViewById(R.id.status_text)
        neighborsView = findViewById(R.id.neighbors_text)
        inboxView = findViewById(R.id.inbox_text)
        destinationSpinner = findViewById(R.id.destination_spinner)
        messageInput = findViewById(R.id.message_input)
        sendButton = findViewById(R.id.send_button)
        sosButton = findViewById(R.id.sos_button)
        startStopButton = findViewById(R.id.start_stop_button)

        // The status view is height-capped in the layout so several
        // standing radio warnings cannot push the send controls off
        // screen; the movement method is what makes the capped view
        // actually scrollable instead of just clipped.
        statusView.movementMethod =
            android.text.method.ScrollingMovementMethod.getInstance()
        sendButton.setOnClickListener { sendMessage() }
        sosButton.setOnClickListener { sendSos() }
        startStopButton.setOnClickListener { toggleMesh() }
        refresh()
    }

    override fun onResume() {
        super.onResume()
        refreshHandler.post(refreshTask)
    }

    override fun onPause() {
        refreshHandler.removeCallbacks(refreshTask)
        super.onPause()
    }

    override fun onDestroy() {
        // shutdown(), not shutdownNow(): a send already queued still
        // runs to completion — rotating the phone must not eat a
        // message the tester just sent. Its callback checks
        // isDestroyed before touching this screen again.
        sendExecutor.shutdown()
        super.onDestroy()
    }

    private fun toggleMesh() {
        // Key the toggle on the live node, not on the service
        // instance: after a failed start (e.g. Bluetooth off) the
        // service stays alive with no node so the UI can show the
        // error, and the button reads START MESH — tapping it must
        // retry the start, not stop the service.
        if (MeshService.currentNode != null) {
            MeshService.stop(this)
            Toast.makeText(this, "Mesh stopping…", Toast.LENGTH_SHORT).show()
        } else {
            requestPermissionsThenStart()
        }
        refreshHandler.postDelayed({ refresh() }, 500)
    }

    private fun requestPermissionsThenStart() {
        // The permission list lives on the transports; the service
        // owns them, so ask for the list through a fresh
        // TransportManager built only for this query. Building it
        // does not start any radio.
        val radioPermissions = try {
            br.dev.scorpioncode.rmp.transport.TransportManager(this).requiredPermissions()
        } catch (e: Exception) {
            emptyList()
        }
        // Android 13+ hides the foreground-service notification
        // unless POST_NOTIFICATIONS is granted at runtime; the
        // manifest declaration alone never prompts. Without asking,
        // the notice that carries the running / DEGRADED / FAILED
        // state stayed invisible and the field-test script had to
        // send the tester to Settings to allow it by hand. It is
        // requested together with the radio permissions, but denying
        // it does not block the start (see permissionRequest).
        val needed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            radioPermissions + Manifest.permission.POST_NOTIFICATIONS
        } else {
            radioPermissions
        }
        val missing = needed.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            startMesh()
        } else {
            permissionRequest.launch(missing.toTypedArray())
        }
    }

    private fun startMesh() {
        try {
            MeshService.start(this)
        } catch (e: Exception) {
            // Android 12+ forbids starting a foreground service from
            // the background: starting it from this visible activity
            // is the legal path, so a failure here is a real problem.
            Toast.makeText(this, "Could not start mesh: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun sendMessage() {
        val node = MeshService.currentNode ?: run {
            Toast.makeText(this, "Mesh is not running.", Toast.LENGTH_SHORT).show()
            return
        }
        val text = messageInput.text.toString().trim()
        if (text.isEmpty()) return
        val destination = destinations.getOrNull(destinationSpinner.selectedItemPosition)
            ?: BROADCAST_DESTINATION
        // Off the main thread (see the header): sendText writes the
        // Wi-Fi Direct socket synchronously, and Android throws
        // NetworkOnMainThreadException for networking on the main
        // thread — writeFrame catches only IOException, so the
        // exception used to reach this click handler and every
        // unicast from this screen failed with a toast before a
        // byte left the phone. The result comes back on the main
        // thread; the input is cleared only if it still holds the
        // sent text, so a next message typed meanwhile survives.
        sendExecutor.execute {
            var queued = false
            val failure = try {
                // The mesh may have been stopped while this send sat
                // in the queue: sending on a stopped node hands the
                // frame to no radio and would still look like success.
                check(MeshService.currentNode === node) {
                    "mesh stopped before the send ran"
                }
                val packet = node.sendText(destination, text)
                // Reached no known neighbor: the packet is queued in
                // store-and-forward, not transmitted. Clearing the
                // input silently read as a successful send in the
                // field-test record; say it is queued instead (it
                // still goes out when a neighbor appears, so the
                // input is cleared either way — retyping it would
                // only duplicate the queued copy).
                queued = node.isQueued(packet.packetId)
                null
            } catch (e: Exception) {
                e
            }
            runOnUiThread {
                if (failure == null) {
                    if (!isDestroyed &&
                        messageInput.text.toString().trim() == text
                    ) {
                        messageInput.setText("")
                    }
                    if (queued) {
                        Toast.makeText(
                            applicationContext,
                            "No neighbor reached — message queued, " +
                                "it will go out when one appears.",
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                } else {
                    Toast.makeText(
                        applicationContext,
                        "Send failed: ${failure.message}",
                        Toast.LENGTH_LONG,
                    ).show()
                }
                if (!isDestroyed) refresh()
            }
        }
    }

    private fun sendSos() {
        val node = MeshService.currentNode ?: run {
            Toast.makeText(this, "Mesh is not running.", Toast.LENGTH_SHORT).show()
            return
        }
        // Same main-thread rule as sendMessage: the SOS broadcast
        // also writes the Wi-Fi Direct socket synchronously.
        sendExecutor.execute {
            var queued = false
            val failure = try {
                check(MeshService.currentNode === node) {
                    "mesh stopped before the send ran"
                }
                val packet = node.sendSos("SOS — help needed")
                // Same honesty rule as sendMessage: an SOS that
                // reached no known neighbor is queued, not sent, and
                // "SOS broadcast sent" would falsify the test record.
                queued = node.isQueued(packet.packetId)
                null
            } catch (e: Exception) {
                e
            }
            runOnUiThread {
                if (failure == null) {
                    Toast.makeText(
                        applicationContext,
                        if (queued) {
                            "SOS queued — no neighbor reached yet; " +
                                "it will go out when one appears."
                        } else {
                            "SOS broadcast sent."
                        },
                        Toast.LENGTH_LONG,
                    ).show()
                } else {
                    Toast.makeText(
                        applicationContext,
                        "SOS failed: ${failure.message}",
                        Toast.LENGTH_LONG,
                    ).show()
                }
                if (!isDestroyed) refresh()
            }
        }
    }

    private fun refresh() {
        val service = MeshService.instance
        val node = MeshService.currentNode
        if (service == null || node == null) {
            // A service that could not go foreground stopped itself,
            // so there is no instance left to read lastError from;
            // lastFailure carries that cause across the destroy.
            val failure = service?.lastError?.ifEmpty { null }
                ?: MeshService.lastFailure.ifEmpty { null }
            statusView.text = if (failure != null) {
                "Mesh failed: $failure"
            } else {
                "Mesh stopped. Tap START to run the mesh."
            }
            startStopButton.text = "START MESH"
            neighborsView.text = "—"
            inboxView.text = "—"
            destinations = listOf(BROADCAST_DESTINATION)
            destinationLabels = emptyList()
            sendButton.isEnabled = false
            sosButton.isEnabled = false
            return
        }
        startStopButton.text = "STOP MESH"
        sendButton.isEnabled = true
        sosButton.isEnabled = true
        // One snapshot of each list per refresh: deliveries land on
        // radio threads while this runs on the main thread, so the
        // count and the listing below must come from the same copy
        // (node.inbox is a snapshot; presence.all() already was).
        val inbox = node.inbox
        val neighbors = node.presence.all()
        statusView.text = "Node ${node.shortId} — ${node.nodeId.take(8)}…\n" +
            "Inbox: ${inbox.size} messages" +
            // The inbox keeps the newest 1,000 delivered messages;
            // past that the oldest are dropped and counted. Say so
            // on the status line, or a long (or flooded) test reads
            // a silently shortened history as the whole record.
            if (node.inboxDropped > 0) {
                " (${node.inboxDropped} oldest dropped — inbox full)"
            } else {
                ""
            } +
            " — neighbors: ${neighbors.size}" +
            // Queued = stored here, reached nobody yet. Showing the
            // count lets the tester record "sent too early, queued,
            // delivered on discovery" instead of guessing.
            " — queued: ${node.store.size()}" +
            // A radio that failed at start (or died later) leaves the
            // mesh degraded on the other radio: say so on the running
            // screen, or a field test reads a one-radio failure as a
            // whole-mesh failure.
            if (service.lastError.isNotEmpty()) {
                "\nWarning: ${service.lastError}"
            } else {
                ""
            } +
            // A neighbor whose clock is far ahead of this phone's
            // has every beacon rejected as future-dated and never
            // appears above, while this phone appears normally on
            // it: discovery looks one-way with no radio cause. Name
            // the clock skew on the status line so the test record
            // reads a wrong clock, not a discovery failure.
            if (node.lastBeaconWarning.isNotEmpty()) {
                "\nWarning: ${node.lastBeaconWarning}"
            } else {
                ""
            }

        val newDestinations = listOf(BROADCAST_DESTINATION) + neighbors.map { it.nodeId }
        val labels = listOf("Everyone (broadcast)") +
            neighbors.map { "${it.name.ifEmpty { "node" }} (${it.nodeId.take(8)})" }
        // Rebuild the spinner only when the destination list actually
        // changed, and restore the selection by destination identity,
        // not by position: when a neighbor expires, positions shift,
        // so keeping the old position would silently retarget the
        // next message to a different neighbor (or keep a unicast
        // selected after its neighbor vanished). A vanished selected
        // neighbor falls back to broadcast, visibly. Rebuilding the
        // adapter on every 2 s refresh could also disturb an open
        // dropdown while the tester is choosing.
        if (labels != destinationLabels || newDestinations != destinations) {
            val previousDestination =
                destinations.getOrNull(destinationSpinner.selectedItemPosition)
            destinations = newDestinations
            destinationLabels = labels
            val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, labels)
            adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
            destinationSpinner.adapter = adapter
            val restored = previousDestination?.let { destinations.indexOf(it) } ?: 0
            destinationSpinner.setSelection(if (restored >= 0) restored else 0)
        }

        neighborsView.text = if (neighbors.isEmpty()) {
            "No neighbors discovered yet.\nBeacons arrive every ~30 s."
        } else {
            // Cap the listing: the neighbor table legitimately
            // holds up to 256 entries (DEFAULT_MAX_NEIGHBORS), and
            // this TextView is wrap_content above the weighted
            // inbox — an uncapped list (a crowded room, or forged
            // beacons filling the table) grows past the screen and
            // pushes the destination spinner, the message input
            // and the SEND/SOS buttons off the bottom, so the
            // tester cannot send at all. The full count stays on
            // the status line and every neighbor stays selectable
            // in the spinner; only the listing is capped, like the
            // inbox listing below. Inference from the layout, not
            // a phone measurement.
            val shown = neighbors.take(MAX_NEIGHBORS_SHOWN)
            val lines = shown.joinToString("\n") {
                "${it.name.ifEmpty { "node" }} — ${it.nodeId.take(12)}… (beacon #${it.counter})"
            }
            if (neighbors.size > shown.size) {
                lines + "\n… and ${neighbors.size - shown.size} more " +
                    "(all selectable above the message box)"
            } else {
                lines
            }
        }

        inboxView.text = if (inbox.isEmpty()) {
            "Inbox empty."
        } else {
            inbox.takeLast(20).reversed().joinToString("\n\n") { packet ->
                formatPacket(node, packet)
            }
        }
    }

    private fun formatPacket(node: br.dev.scorpioncode.rmp.MeshNode, packet: RmpPacket): String {
        val from = packet.origin.take(8)
        return when (packet.type) {
            PacketType.TEXT -> {
                val text = try {
                    node.decryptText(packet)
                } catch (e: Exception) {
                    "(could not decrypt: ${e.message})"
                }
                "TEXT from $from: $text"
            }
            PacketType.SOS -> {
                val text = packet.payload["text"] as? String ?: ""
                "SOS from $from: $text"
            }
            PacketType.LOCATION -> {
                val lat = packet.payload["latitude"]
                val lon = packet.payload["longitude"]
                "LOCATION from $from: $lat, $lon"
            }
            PacketType.BROADCAST -> {
                val text = packet.payload["text"] as? String ?: ""
                // The core only delivers an official announcement
                // signed by a trusted key (SPEC section 9), so an
                // official claim in the inbox is authentic; a plain
                // broadcast must not borrow the label.
                if (packet.payload["official"] == true) {
                    "OFFICIAL ANNOUNCEMENT: $text"
                } else {
                    "BROADCAST from $from: $text"
                }
            }
            else -> "${packet.type} from $from"
        }
    }

    companion object {
        private const val REFRESH_MS = 2000L

        // Neighbors listed on screen before the "… and N more"
        // line (see refresh): enough for the two-or-three-phone
        // test with room to spare, small enough that the send
        // controls stay on screen however full the table gets.
        private const val MAX_NEIGHBORS_SHOWN = 8
    }
}
