package br.dev.scorpioncode.rmp

import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.system.exitProcess

// ---------------------------------------------------------------------------
// Interop harness: one Kotlin MeshNode driven over stdin/stdout as
// JSON lines, so the Python test suite (tests/test_kt_interop.py)
// can put this node in a simulated mesh with Python reference nodes
// and exchange real frames with it. Frames travel as hex strings;
// every response carries the node's inbox/neighbors/routes/pending
// snapshot plus the frames its capture transport emitted while
// handling the command ("outbox" for broadcasts, "directed_outbox"
// as {target, frame} for routed unicast), which the driver delivers
// to the other nodes. This mirrors impl-js/interop-harness.mjs and
// impl-rs/src/bin/interop-harness.rs command for command, so the
// same driver patterns exercise every implementation.
//
// This file lives in the :core "interop" source set, not in main:
// the harness is test plumbing for a desktop JVM and must not ship
// in the Android app. Build and run it with:
//
//   ./gradlew :core:compileInteropKotlin
//   java -cp core/build/classes/kotlin/interop:\
//core/build/classes/kotlin/main:<kotlin-stdlib.jar> \
//     br.dev.scorpioncode.rmp.InteropHarnessKt [name] [identityPath] [storePath]
//
// (On this project's VM, ~/workspace/.toolchain/build-rmp.sh
// :core:compileInteropKotlin does the build; the Python suite
// locates java and kotlin-stdlib itself.) The optional paths wire
// persistence, "-" skips one: an identity PEM is loaded when it
// exists and generated+saved on first run (rotation re-saves over
// it), and the store-and-forward queue persists to the store JSON,
// so a file written by one implementation can load in another.
//
// Commands (one JSON object per line):
//   {"cmd":"info"}
//   {"cmd":"beacon"}
//   {"cmd":"receive","frame":"<hex>","from_node":"<node_id, optional>"}
//     (from_node names the delivering neighbor, when the driver
//     knows it, so ACKs can route back along breadcrumbs; "from"
//     is accepted as an alias, as the Rust harness spells it)
//   {"cmd":"send_text","destination":"<node_id>","text":"...",
//    "recipient_enc_key":"<hex, optional>"}
//   {"cmd":"send_sos","text":"..."}
//   {"cmd":"send_payment","destination":"<node_id>","amount":1500,
//    "currency":"BRL","memo":"...","valid_days":7}
//    (currency/memo/valid_days optional; a signed promise, not money)
//   {"cmd":"advertise_routes"}  (full route-table advertisement)
//   {"cmd":"prune_neighbors"}  (expire silent neighbors, retract routes)
//   {"cmd":"set_max_frame","bytes":200}  (cap frames: oversized
//     packets fragment, exactly like a LoRa-sized transport)
//   {"cmd":"set_transmit","reached":0}  (nobody in range: sends queue)
//   {"cmd":"retry_pending"}  (retry the store-and-forward queue)
//   {"cmd":"rotate"} / {"cmd":"revoke_self","reason":"compromised"}
//   {"cmd":"revoke_local","node_id":"..."}
//   {"cmd":"trust_official","signing_pubkey":"<hex>"}
//   {"cmd":"resolve","node_id":"..."}  (rotation-chain resolution)
//   {"cmd":"quit"}
//
// Simulation only: the capture transport is not a radio. It
// reports every broadcast as handed to the medium and every
// directed send as handed to its next hop (the driver is the
// medium), so originated packets are handed to the driver instead
// of being queued — unless set_transmit says nobody is in range,
// when they queue in store-and-forward. Whether a broadcast counts
// as "reached" for queueing still follows MeshNode's own rule (a
// known neighbor must exist), exactly as on a real transport.
// ---------------------------------------------------------------------------

/**
 * The fake radio: captures every frame the node transmits instead
 * of putting it on the air, so the driver can deliver it. Directed
 * sends (routed unicast, SPEC section 4.7) are captured separately
 * with their target, so the driver can tell a routed send from a
 * flood and deliver it to the named next hop only.
 */
private class CaptureTransport : RmpTransport {
    override val name: String = "interop-capture"

    // Wi-Fi Direct-sized by default; set_max_frame shrinks it to
    // LoRa size (200) to exercise fragmentation.
    override var maxPayloadBytes: Int = 1_000_000

    override val supportsUnicast: Boolean = true

    /** False simulates nobody in range: every send is refused. */
    var reached: Boolean = true

    val outbox = mutableListOf<String>()
    val directedOutbox = mutableListOf<Map<String, JsonValue>>()

    override fun start(onReceive: (ByteArray) -> Unit) {
        // Nothing to start: frames arrive through the receive
        // command, which calls MeshNode.receive directly.
    }

    override fun stop() {}

    override fun broadcast(data: ByteArray): Boolean {
        if (!reached || data.size > maxPayloadBytes) return false
        outbox += data.toHex()
        return true
    }

    override fun unicast(data: ByteArray, targetNodeId: String): Boolean {
        if (!reached || data.size > maxPayloadBytes) return false
        directedOutbox += linkedMapOf<String, JsonValue>(
            "target" to targetNodeId,
            "frame" to data.toHex(),
        )
        return true
    }

    fun clear() {
        outbox.clear()
        directedOutbox.clear()
    }
}

private fun strictHexToBytes(hex: String, what: String): ByteArray {
    require(hex.length % 2 == 0 && hex.all {
        it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
    }) { "$what must be an even-length hex string" }
    return hex.hexToBytes()
}

@Suppress("UNCHECKED_CAST")
private fun parseCommand(line: String): Map<String, JsonValue> {
    val parsed = JsonParser.parse(line)
    require(parsed is Map<*, *>) { "command must be a JSON object" }
    return parsed as Map<String, JsonValue>
}

private fun Map<String, JsonValue>.reqString(key: String): String =
    this[key] as? String ?: throw IllegalArgumentException("missing string field: $key")

private fun Map<String, JsonValue>.optString(key: String): String? =
    this[key] as? String

private fun Map<String, JsonValue>.optLong(key: String): Long? =
    when (val value = this[key]) {
        is Long -> value
        is Int -> value.toLong()
        is Double -> value.toLong()
        else -> null
    }

private fun Map<String, JsonValue>.optDouble(key: String): Double? =
    when (val value = this[key]) {
        is Double -> value
        is Long -> value.toDouble()
        is Int -> value.toDouble()
        else -> null
    }

/**
 * The readable text of an inbox packet, or null when this node
 * cannot read it — the same rule the JavaScript node's inbox
 * applies: plain TEXT and SOS/BROADCAST payloads carry their text;
 * an encrypted TEXT is decrypted only when addressed to this node
 * (or a retired alias), and a decryption failure reads as null,
 * never as an error that would hide the rest of the snapshot.
 */
private fun readableText(node: MeshNode, packet: RmpPacket): String? =
    when (packet.type) {
        PacketType.TEXT ->
            if (packet.payload["encrypted"] != true) {
                packet.payload["text"] as? String
            } else if (
                packet.destination == node.nodeId ||
                packet.destination in node.oldNodeIds
            ) {
                runCatching { node.decryptText(packet) }.getOrNull()
            } else {
                null
            }
        PacketType.SOS, PacketType.BROADCAST ->
            packet.payload["text"] as? String
        else -> null
    }

private fun snapshot(
    node: MeshNode,
    transport: CaptureTransport,
    extra: Map<String, JsonValue> = emptyMap(),
): Map<String, JsonValue> {
    val snap = linkedMapOf<String, JsonValue>(
        "node_id" to node.nodeId,
        "signing_pubkey" to node.signingPubkey.toHex(),
        "encryption_pubkey" to node.encryptionPubkey.toHex(),
        "neighbors" to node.neighbors.sorted(),
        "routes" to node.allRoutes().map { route ->
            linkedMapOf<String, JsonValue>(
                "destination" to route.destination,
                "next_hop" to route.nextHop,
                "metric" to route.metric,
                "seqno" to route.seqno,
            )
        },
        "inbox" to node.inbox.map { packet ->
            linkedMapOf<String, JsonValue>(
                "packet_id" to packet.packetId,
                "type" to packet.type.wireName,
                "origin" to packet.origin,
                "destination" to packet.destination,
                "text" to readableText(node, packet),
            )
        },
        "pending" to node.pending.size,
        "payment_dropped" to node.paymentDropped,
        "official_dropped" to node.officialDropped,
        "old_node_ids" to node.oldNodeIds,
        "revoked_self" to node.isRevokedSelf,
        "outbox" to transport.outbox.toList(),
        "directed_outbox" to transport.directedOutbox.toList(),
    )
    snap.putAll(extra)
    return snap
}

fun main(args: Array<String>) {
    val name = args.getOrNull(0) ?: "kt-node"
    fun pathArg(index: Int): Path? =
        args.getOrNull(index)?.takeIf { it != "-" }?.let { Paths.get(it) }
    val identityPath = pathArg(1)
    val storePath = pathArg(2)
    // Refuse before either file is touched: the store would
    // quarantine the identity PEM as corrupt JSON (MeshNode
    // refuses the same combination, but only after PacketStore
    // construction here would already have moved the file).
    require(
        identityPath == null || storePath == null ||
            !sameFilePath(identityPath, storePath),
    ) {
        "identityPath and storePath must be different files"
    }

    val identity = when {
        identityPath == null -> Identity.generate(name)
        Files.exists(identityPath) -> Identity.load(identityPath, name)
        else -> Identity.generate(name).also { it.save(identityPath) }
    }
    val transport = CaptureTransport()
    val node = MeshNode(
        identity = identity,
        transports = listOf(transport),
        store = storePath?.let { PacketStore(path = it) },
        identityPath = identityPath,
    )

    val reader = BufferedReader(InputStreamReader(System.`in`, Charsets.UTF_8))
    val out = PrintWriter(System.out, true, Charsets.UTF_8)
    while (true) {
        val line = reader.readLine() ?: break
        if (line.isBlank()) continue
        transport.clear()
        var quit = false
        val response: Map<String, JsonValue> = try {
            val command = parseCommand(line)
            when (val cmd = command.reqString("cmd")) {
                "info" -> snapshot(node, transport)
                "beacon" -> {
                    node.sendBeacon()
                    snapshot(node, transport, mapOf("status" to "sent"))
                }
                "receive" -> snapshot(
                    node, transport,
                    mapOf(
                        "status" to node.receive(
                            strictHexToBytes(command.reqString("frame"), "frame"),
                            command.optString("from_node")
                                ?: command.optString("from"),
                        ),
                    ),
                )
                "send_text" -> {
                    val packet = node.sendText(
                        command.reqString("destination"),
                        command.reqString("text"),
                        command.optString("recipient_enc_key")
                            ?.let { strictHexToBytes(it, "recipient_enc_key") },
                    )
                    snapshot(
                        node, transport,
                        mapOf(
                            "status" to "sent",
                            "packet_id" to packet.packetId,
                            "encrypted" to (packet.payload["encrypted"] == true),
                        ),
                    )
                }
                "send_sos" -> {
                    val packet = node.sendSos(command.reqString("text"))
                    snapshot(
                        node, transport,
                        mapOf("status" to "sent", "packet_id" to packet.packetId),
                    )
                }
                "send_payment" -> {
                    val packet = node.sendPaymentIntent(
                        command.reqString("destination"),
                        command.optLong("amount")
                            ?: throw IllegalArgumentException(
                                "missing integer field: amount",
                            ),
                        command.optString("currency") ?: "BRL",
                        command.optString("memo") ?: "",
                        command.optDouble("valid_days") ?: 7.0,
                    )
                    snapshot(
                        node, transport,
                        mapOf("status" to "sent", "packet_id" to packet.packetId),
                    )
                }
                "advertise_routes" -> snapshot(
                    node, transport,
                    mapOf(
                        "status" to "advertised",
                        "frames" to node.advertiseRoutes(),
                    ),
                )
                "prune_neighbors" -> snapshot(
                    node, transport,
                    mapOf(
                        "status" to "pruned",
                        "removed" to node.pruneNeighbors(),
                    ),
                )
                "set_max_frame" -> {
                    val bytes = command.optLong("bytes")
                        ?: throw IllegalArgumentException(
                            "missing integer field: bytes",
                        )
                    require(bytes in 1..Int.MAX_VALUE) {
                        "bytes must be positive, got $bytes"
                    }
                    transport.maxPayloadBytes = bytes.toInt()
                    snapshot(node, transport, mapOf("status" to "set"))
                }
                "set_transmit" -> {
                    val reached = command.optLong("reached")
                        ?: throw IllegalArgumentException(
                            "missing integer field: reached",
                        )
                    transport.reached = reached > 0
                    snapshot(node, transport, mapOf("status" to "set"))
                }
                "retry_pending" -> {
                    val sentByDestination = node.retryPending()
                    snapshot(
                        node, transport,
                        mapOf(
                            "status" to "retried",
                            "sent" to sentByDestination.values.flatten(),
                            "sent_by_destination" to sentByDestination,
                        ),
                    )
                }
                "rotate", "rotate_identity" -> {
                    val oldNodeId = node.nodeId
                    node.rotateIdentity()
                    snapshot(
                        node, transport,
                        mapOf("status" to "rotated", "old_node_id" to oldNodeId),
                    )
                }
                "revoke_self" -> {
                    node.revokeSelf(command.optString("reason") ?: "compromised")
                    snapshot(node, transport, mapOf("status" to "revoked"))
                }
                "revoke_local" -> snapshot(
                    node, transport,
                    mapOf(
                        "status" to if (
                            node.revokeLocal(
                                command.reqString("node_id"),
                                command.optString("reason") ?: "blocked",
                            )
                        ) {
                            "blocked"
                        } else {
                            "already"
                        },
                    ),
                )
                "trust_official" -> {
                    val hex = command.optString("signing_pubkey")
                        ?: command.optString("pubkey")
                        ?: throw IllegalArgumentException(
                            "missing string field: signing_pubkey",
                        )
                    node.trustOfficialKey(strictHexToBytes(hex, "signing_pubkey"))
                    snapshot(node, transport, mapOf("status" to "trusted"))
                }
                "resolve" -> {
                    val nodeId = command.reqString("node_id")
                    snapshot(
                        node, transport,
                        mapOf(
                            "resolved" to node.resolve(nodeId),
                            "revoked" to node.isRevoked(nodeId),
                        ),
                    )
                }
                "quit" -> {
                    quit = true
                    snapshot(node, transport, mapOf("status" to "bye"))
                }
                else -> snapshot(
                    node, transport,
                    mapOf("error" to "unknown cmd: $cmd"),
                )
            }
        } catch (error: Exception) {
            // The driver asserts on "error"; the stack trace goes
            // to stderr so a harness bug is debuggable without
            // corrupting the JSON-lines stdout.
            error.printStackTrace()
            snapshot(
                node, transport,
                mapOf("error" to (error.message ?: error.toString())),
            )
        }
        out.println(CanonicalJson.dumps(response))
        out.flush()
        if (quit) break
    }
    node.stop()
    exitProcess(0)
}
