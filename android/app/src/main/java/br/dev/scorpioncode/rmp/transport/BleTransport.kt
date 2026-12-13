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
import android.util.Log
import androidx.core.content.ContextCompat
import br.dev.scorpioncode.rmp.RmpTransport
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * BLE transport for RMP.
 *
 * @param context Any context; the application context is kept, so
 *   passing an Activity does not leak it.
 * @param onError Best-effort error sink. The [RmpTransport] interface
 *   has no error callback, so failures that happen after [start]
 *   (advertising dropped, a GATT link died) are reported here instead
 *   of being swallowed. Defaults to logging only.
 */
class BleTransport(
    context: Context,
    private val onError: (String) -> Unit = { Log.e(TAG, it) },
    private val onStatus: (String) -> Unit = { Log.i(TAG, it) },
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

    private val appContext: Context = context.applicationContext
    private val bluetoothManager: BluetoothManager? =
        appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager?.adapter

    @Volatile
    private var onReceive: ((ByteArray) -> Unit)? = null

    @Volatile
    private var running = false

    // True from a successful start() until stop(): the transport is
    // wanted. Bluetooth being switched off stops the radio work but
    // keeps this set (and the state receiver registered), so turning
    // Bluetooth back on restarts BLE by itself. Without it, toggling
    // Bluetooth during a field test killed BLE for good while the
    // node and UI still claimed the mesh was running — the only
    // recovery was STOP/START, and nothing said so.
    @Volatile
    private var desiredRunning = false

    @Volatile
    private var receiverRegistered = false

    // Duty-cycle clock. BLE scanning is the hungriest radio job here,
    // so scanning runs in bursts instead of continuously.
    private var workerThread: HandlerThread? = null
    private var worker: Handler? = null

    // Peers we connected to as a GATT client (central), keyed by address.
    private val clientGatts = ConcurrentHashMap<String, BluetoothGatt>()
    // Negotiated ATT MTU per connected peer; default 23 until
    // onMtuChanged reports the real value.
    private val peerMtu = ConcurrentHashMap<String, Int>()
    // Peers subscribed to our GATT server characteristic (peripheral).
    private val subscribers = ConcurrentHashMap<String, BluetoothDevice>()
    // Peers whose CCCD subscription write is waiting for the MTU
    // exchange to finish (see onServicesDiscovered): the Android
    // GATT client allows only one outstanding operation per
    // connection, so the subscription must not be written while
    // requestMtu is still pending.
    private val pendingSubscriptions =
        java.util.Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())

    private var gattServer: BluetoothGattServer? = null
    private var serverCharacteristic: BluetoothGattCharacteristic? = null

    // Last beacon bytes placed in the scan response, so advertising is
    // only restarted when the beacon actually changes.
    private var lastBeacon: ByteArray? = null

    private val bluetoothOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(
                BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR
            )
            if (state == BluetoothAdapter.STATE_OFF && running) {
                // The radio vanished under us. Stop the radio work
                // cleanly instead of spinning on dead APIs, but stay
                // desired (receiver kept registered): STATE_ON below
                // restarts BLE without the user touching the app.
                onError(
                    "Bluetooth was turned off; BLE transport paused " +
                        "until Bluetooth is turned back on."
                )
                stopInternal()
            } else if (state == BluetoothAdapter.STATE_ON &&
                desiredRunning && !running
            ) {
                try {
                    startInternal()
                    onStatus("Bluetooth is back on; BLE transport restarted.")
                } catch (e: Exception) {
                    stopInternal()
                    onError("BLE transport could not restart: ${e.message}")
                }
            }
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
            Log.i(TAG, "BLE advertising started.")
        }

        override fun onStartFailure(errorCode: Int) {
            // Advertising failures are NOT retried in a loop: error
            // codes such as ADVERTISE_FAILED_TOO_MANY_ADVERTISERS mean
            // another app owns the advertiser, and retrying would
            // burn battery for nothing. Report loudly instead.
            val reason = when (errorCode) {
                ADVERTISE_FAILED_ALREADY_STARTED -> "already started"
                ADVERTISE_FAILED_DATA_TOO_LARGE -> "advertise data too large"
                ADVERTISE_FAILED_FEATURE_UNSUPPORTED -> "advertising unsupported"
                ADVERTISE_FAILED_INTERNAL_ERROR -> "internal error"
                ADVERTISE_FAILED_TOO_MANY_ADVERTISERS -> "too many advertisers"
                else -> "unknown error $errorCode"
            }
            onError("BLE advertising failed: $reason.")
        }
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device ?: return
            // Tiny frames arrive in the scan response service data.
            val beacon = result.scanRecord?.getServiceData(SERVICE_PARCEL_UUID)
            if (beacon != null && beacon.isNotEmpty()) {
                onReceive?.invoke(beacon.copyOf())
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
            onError("BLE scan failed with error code $errorCode.")
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(
            device: BluetoothDevice, status: Int, newState: Int
        ) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                subscribers.remove(device.address)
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
            // A peer wrote a full frame to our characteristic. The
            // frame is delivered exactly as received; the protocol
            // layer above decides what it means.
            if (characteristic.uuid == FRAME_CHARACTERISTIC_UUID) {
                onReceive?.invoke(value.copyOf())
            }
            if (responseNeeded) {
                // VERIFY IN ANDROID STUDIO: sendResponse signature on
                // API 34 — (device, requestId, status, offset, value)
                // with status BluetoothGatt.GATT_SUCCESS. If the peer
                // used WRITE_TYPE_DEFAULT it waits for this response;
                // never answering it stalls the peer's next write.
                gattServer?.sendResponse(
                    device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value
                )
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
            // way" bug.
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
                gattServer?.sendResponse(
                    device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value
                )
            }
        }
    }

    private val gattClientCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(
            gatt: BluetoothGatt, status: Int, newState: Int
        ) {
            val address = gatt.device.address
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                // Discover services first; nothing can be written
                // until the peer's service table is known.
                gatt.discoverServices()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                clientGatts.remove(address)
                peerMtu.remove(address)
                pendingSubscriptions.remove(address)
                gatt.close()
            }
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) return
            val service = gatt.getService(SERVICE_UUID) ?: run {
                // Not an RMP peer (or its service vanished). Drop the
                // link instead of holding a useless connection.
                gatt.disconnect()
                return
            }
            val characteristic =
                service.getCharacteristic(FRAME_CHARACTERISTIC_UUID) ?: run {
                    gatt.disconnect()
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
            // "BLE works one way" failure. Subscribe from
            // onMtuChanged instead; only when requestMtu itself is
            // refused outright (no exchange will happen) is it safe
            // to subscribe immediately.
            if (gatt.requestMtu(REQUESTED_MTU)) {
                pendingSubscriptions.add(gatt.device.address)
            } else {
                peerMtu[gatt.device.address] = DEFAULT_MTU
                subscribeToPeer(gatt)
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            // Store the MTU the peer actually granted. broadcast()
            // refuses frames larger than mtu - 3 (ATT opcode + handle)
            // for that peer instead of silently truncating them.
            if (status == BluetoothGatt.GATT_SUCCESS) {
                peerMtu[gatt.device.address] = mtu
            } else {
                peerMtu[gatt.device.address] = DEFAULT_MTU
            }
            // The MTU exchange is done, so the GATT client is free
            // for the next operation: now write the CCCD subscription
            // that onServicesDiscovered deferred.
            if (pendingSubscriptions.remove(gatt.device.address)) {
                subscribeToPeer(gatt)
            }
        }

        // Subscribe to the peer's notifications so frames flow
        // peer -> us as well as us -> peer. Call only when no other
        // GATT operation is outstanding on this connection.
        @SuppressLint("MissingPermission")
        private fun subscribeToPeer(gatt: BluetoothGatt) {
            val characteristic = gatt.getService(SERVICE_UUID)
                ?.getCharacteristic(FRAME_CHARACTERISTIC_UUID) ?: return
            gatt.setCharacteristicNotification(characteristic, true)
            val cccd = characteristic.getDescriptor(CCCD_UUID) ?: return
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            if (!gatt.writeDescriptor(cccd)) {
                onError(
                    "BLE subscription write to ${gatt.device.address} " +
                        "was refused; frames from that peer may not " +
                        "arrive over BLE."
                )
            }
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            // API 33+ overload: the value arrives as a parameter.
            // (On older APIs the deprecated one-argument overload
            // below is called instead.)
            if (characteristic.uuid == FRAME_CHARACTERISTIC_UUID) {
                onReceive?.invoke(value.copyOf())
            }
        }

        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            // Pre-API 33 overload: the value must be read off the
            // characteristic. Deprecated in API 33 because reading
            // shared mutable state is not memory-safe; kept because
            // minSdk is 26.
            if (characteristic.uuid == FRAME_CHARACTERISTIC_UUID) {
                characteristic.value?.let { onReceive?.invoke(it.copyOf()) }
            }
        }
    }

    /**
     * Runtime permissions this transport needs on this device.
     * Android 12 (API 31) split Bluetooth into BLUETOOTH_SCAN,
     * BLUETOOTH_CONNECT and BLUETOOTH_ADVERTISE; below API 31 the old
     * BLUETOOTH / BLUETOOTH_ADMIN permissions apply and scanning needs
     * ACCESS_FINE_LOCATION. The UI must request these and receive the
     * grant BEFORE calling [start]; [start] throws SecurityException
     * if they are missing instead of failing silently mid-scan.
     */
    fun requiredPermissions(): List<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
            )
        } else {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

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
    @SuppressLint("MissingPermission")
    override fun start(onReceive: (ByteArray) -> Unit) {
        if (running) return
        this.onReceive = onReceive
        desiredRunning = true
        registerStateReceiver()
        try {
            startInternal()
        } catch (e: Exception) {
            // A failed FIRST start must not auto-restart later: the
            // caller (MeshService) reports the failure and owns the
            // retry, and the node this callback feeds may not exist.
            // Auto-restart is only for a radio toggled off after a
            // successful start.
            desiredRunning = false
            stopInternal()
            unregisterStateReceiver()
            this.onReceive = null
            throw e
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
        // isMultipleAdvertisementSupported is false on phones whose
        // controller cannot advertise at all. Checking it up front
        // turns a silent no-peers-ever failure into a loud error.
        if (!adapter.isMultipleAdvertisementSupported) {
            throw IllegalStateException(
                "This phone does not support BLE advertising; " +
                    "it can scan but no peer will ever discover it."
            )
        }
        val advertiser = adapter.bluetoothLeAdvertiser
            ?: throw IllegalStateException(
                "BluetoothLeAdvertiser is null even though Bluetooth " +
                    "is on; the BLE stack is not usable."
            )
        val scanner = adapter.bluetoothLeScanner
            ?: throw IllegalStateException(
                "BluetoothLeScanner is null even though Bluetooth is " +
                    "on; the BLE stack is not usable."
            )

        running = true
        startGattServer()
        startAdvertising(advertiser, beacon = null)
        val thread = HandlerThread("rmp-ble").apply { start() }
        workerThread = thread
        worker = Handler(thread.looper)
        // First scan window starts immediately; the duty-cycle loop
        // below keeps it going.
        startScanWindow(scanner)
    }

    /**
     * Stops advertising, scanning, the GATT server and every GATT
     * client connection, and shuts down the worker thread. Safe to
     * call twice and safe to call when never started.
     */
    @SuppressLint("MissingPermission")
    override fun stop() {
        desiredRunning = false
        stopInternal()
        unregisterStateReceiver()
        onReceive = null
    }

    @SuppressLint("MissingPermission")
    private fun stopInternal() {
        running = false
        worker?.removeCallbacksAndMessages(null)
        workerThread?.quitSafely()
        workerThread = null
        worker = null
        try {
            adapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback)
        } catch (_: Exception) {
            // Already stopped or Bluetooth died; stop() must not throw.
        }
        try {
            adapter?.bluetoothLeScanner?.stopScan(scanCallback)
        } catch (_: Exception) {
        }
        clientGatts.values.forEach { gatt ->
            try {
                gatt.disconnect()
                gatt.close()
            } catch (_: Exception) {
            }
        }
        clientGatts.clear()
        peerMtu.clear()
        pendingSubscriptions.clear()
        subscribers.clear()
        try {
            gattServer?.close()
        } catch (_: Exception) {
        }
        gattServer = null
        serverCharacteristic = null
        lastBeacon = null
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
     *    MTU minus 3 bytes).
     * A frame larger than [maxPayloadBytes] is refused outright.
     */
    @SuppressLint("MissingPermission")
    override fun broadcast(data: ByteArray): Boolean {
        if (!running) return false
        if (data.size > maxPayloadBytes) return false
        var handedOff = false
        if (data.size <= MAX_BEACON_BYTES) {
            // Restart advertising only when the beacon bytes changed:
            // every restart re-registers with the controller.
            if (!data.contentEquals(lastBeacon)) {
                val advertiser = adapter?.bluetoothLeAdvertiser
                if (advertiser != null) {
                    startAdvertising(advertiser, beacon = data)
                    handedOff = true
                }
            } else {
                handedOff = true
            }
        }
        // GATT server side: notify subscribed peers.
        val characteristic = serverCharacteristic
        val server = gattServer
        if (characteristic != null && server != null) {
            for (device in subscribers.values) {
                if (notifyPeer(server, characteristic, device, data)) {
                    handedOff = true
                }
            }
        }
        // GATT client side: write to each connected peer.
        for ((address, gatt) in clientGatts) {
            val mtu = peerMtu[address] ?: DEFAULT_MTU
            if (data.size > mtu - ATT_HEADER_BYTES) continue
            val service = gatt.getService(SERVICE_UUID) ?: continue
            val characteristic =
                service.getCharacteristic(FRAME_CHARACTERISTIC_UUID) ?: continue
            if (writeCharacteristic(gatt, characteristic, data)) {
                handedOff = true
            }
        }
        return handedOff
    }

    @SuppressLint("MissingPermission")
    private fun startGattServer() {
        val manager = bluetoothManager ?: return
        val server = manager.openGattServer(appContext, gattServerCallback)
            ?: run {
                onError("Could not open the GATT server.")
                return
            }
        val characteristic = BluetoothGattCharacteristic(
            FRAME_CHARACTERISTIC_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        // The CCCD (0x2902) is what lets peers subscribe to
        // notifications. A characteristic without it can never notify.
        characteristic.addDescriptor(
            BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or
                    BluetoothGattDescriptor.PERMISSION_WRITE,
            )
        )
        val service = BluetoothGattService(
            SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY
        ).apply { addCharacteristic(characteristic) }
        server.addService(service)
        gattServer = server
        serverCharacteristic = characteristic
    }

    @SuppressLint("MissingPermission")
    private fun startAdvertising(
        advertiser: BluetoothLeAdvertiser,
        beacon: ByteArray?,
    ) {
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
        lastBeacon = beacon?.copyOf()
        try {
            advertiser.stopAdvertising(advertiseCallback)
        } catch (_: Exception) {
        }
        advertiser.startAdvertising(settings, advertiseData, scanResponse, advertiseCallback)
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
        try {
            scanner.startScan(listOf(filter), settings, scanCallback)
        } catch (e: Exception) {
            onError("BLE scan could not start: ${e.message}")
            return
        }
        // Duty cycle: SCAN_WINDOW_MS on, SCAN_REST_MS off. Two reasons:
        // battery (the radio is the expensive part), and Android 7+
        // throttles apps that start/stop scans more than 5 times in
        // 30 seconds — one start per 30-second cycle stays under it.
        worker?.postDelayed(
            {
                if (!running) return@postDelayed
                try {
                    scanner.stopScan(scanCallback)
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
        if (clientGatts.containsKey(device.address)) return
        if (clientGatts.size >= MAX_GATT_CONNECTIONS) return
        // autoConnect = false: we want a connection now, not a
        // background auto-connect that lingers. TRANSPORT_LE forces
        // the LE transport on dual-mode phones; without it Android may
        // try Bluetooth Classic first.
        val gatt = device.connectGatt(
            appContext, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE
        ) ?: return
        clientGatts[device.address] = gatt
        peerMtu[device.address] = DEFAULT_MTU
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

        /** MTU requested from every peer (512-byte frames need it). */
        const val REQUESTED_MTU: Int = 512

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
    }
}
