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
//   in yet — see FIELD_TEST.md).
//
// Compiles (assembleDebug verified 2026-12-08 with Android SDK
// platform 34, AGP 8.3.2) but has not run on a real phone yet.
// See android/BUILD.md and docs/FIELD_TEST.md.
package br.dev.scorpioncode.rmp.ui

import android.content.pm.PackageManager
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

    private var destinations: List<String> = listOf(BROADCAST_DESTINATION)
    private var destinationLabels: List<String> = emptyList()

    private val permissionRequest =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
            if (granted.values.all { it }) {
                startMesh()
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
        val needed = try {
            br.dev.scorpioncode.rmp.transport.TransportManager(this).requiredPermissions()
        } catch (e: Exception) {
            emptyList()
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
        try {
            if (destination == BROADCAST_DESTINATION) {
                node.sendText(BROADCAST_DESTINATION, text)
            } else {
                node.sendText(destination, text)
            }
            messageInput.setText("")
        } catch (e: Exception) {
            Toast.makeText(this, "Send failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
        refresh()
    }

    private fun sendSos() {
        val node = MeshService.currentNode ?: run {
            Toast.makeText(this, "Mesh is not running.", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            node.sendSos("SOS — help needed")
            Toast.makeText(this, "SOS broadcast sent.", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "SOS failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
        refresh()
    }

    private fun refresh() {
        val service = MeshService.instance
        val node = MeshService.currentNode
        if (service == null || node == null) {
            statusView.text = if (service?.lastError?.isNotEmpty() == true) {
                "Mesh failed: ${service.lastError}"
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
        statusView.text = "Node ${node.shortId} — ${node.nodeId.take(8)}…\n" +
            "Inbox: ${node.inbox.size} messages — neighbors: ${node.presence.all().size}" +
            // A radio that failed at start (or died later) leaves the
            // mesh degraded on the other radio: say so on the running
            // screen, or a field test reads a one-radio failure as a
            // whole-mesh failure.
            if (service.lastError.isNotEmpty()) {
                "\nWarning: ${service.lastError}"
            } else {
                ""
            }

        val neighbors = node.presence.all()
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
            neighbors.joinToString("\n") {
                "${it.name.ifEmpty { "node" }} — ${it.nodeId.take(12)}… (beacon #${it.counter})"
            }
        }

        inboxView.text = if (node.inbox.isEmpty()) {
            "Inbox empty."
        } else {
            node.inbox.takeLast(20).reversed().joinToString("\n\n") { packet ->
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
                "BROADCAST from $from: $text"
            }
            else -> "${packet.type} from $from"
        }
    }

    companion object {
        private const val REFRESH_MS = 2000L
    }
}
