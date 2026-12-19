package br.dev.scorpioncode.rmp

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

// ---------------------------------------------------------------------------
// RMP node: a participant in the mesh network (SPEC, section 7).
//
// The node brings all the pieces together: Identity (who I am),
// Router (what to do with each packet that arrives), PacketStore
// (packets kept for delivery later), and transports (where packets go
// out — real radios behind `RmpTransport`, never the simulated medium
// of the Python reference).
//
// Transport mapping (the Python node chose the encoding by profile
// name; here only `maxPayloadBytes` is visible, so the rule is by
// size): a transport with `maxPayloadBytes <= 200` is LoRa-like —
// packets go as CBOR and are fragmented when they still do not fit.
// Any larger transport carries the JSON encoding. A frame that does
// not fit a transport is skipped for that transport, never cut.
//
// `RmpTransport.broadcast` reports only "handed to the radio", not
// who received the frame, so "reached" (used by store-and-forward)
// is approximated as the known direct neighbors when at least one
// transport accepted the frame: a broadcast goes to every peer in
// range, and the neighbor set is what this node knows is in range.
//
// Threading: one re-entrant lock guards the node's mutable state,
// the router's included (the router shares it). State is decided
// and recorded under the lock, but no transport call ever runs
// under it: the three emission primitives (`broadcastSafely`,
// `unicastSafely`, the peer-handle send in `directedSend`) drop the
// lock for the call and take it back after (see `emitOutsideLock`),
// so a synchronous transport delivering straight into a neighbor's
// `receive` can never wait on a lock this thread holds — two nodes
// relaying to each other on two threads cannot deadlock. The
// reliable sender never holds the lock while waiting for ACKs
// either, so ACKs can arrive mid-send. The application callback
// follows the same rule: delivery records its state under the lock
// and only queues `onMessage`, and the queue drains after the
// receive cascade ends, under no lock at all (see
// `drainCallbacks`) — so a callback that throws cannot abort a
// relay, and one that blocks cannot stall a radio thread.
// ---------------------------------------------------------------------------

/**
 * True when two paths name the same file (identical spellings,
 * ./x vs x, symlinks, hardlinks); a not-yet-created path compares
 * by normalized absolute spelling.
 */
internal fun sameFilePath(a: Path, b: Path): Boolean {
    try {
        if (Files.exists(a) && Files.exists(b) && Files.isSameFile(a, b)) {
            return true
        }
    } catch (e: Exception) {
        // Fall through to spelling comparison.
    }
    fun resolved(p: Path): Path = try {
        p.toRealPath()
    } catch (e: Exception) {
        p.toAbsolutePath().normalize()
    }
    return resolved(a) == resolved(b)
}

/** How many completed fragmented packets a node remembers (to answer a late duplicate fragment with a full ACK). Each entry holds one SHA-256 per fragment chunk, so the table costs at most 256 x 128 x 32 bytes of hashes in the worst case. */
const val MAX_COMPLETED_FRAGMENTS = 256

/** How many relayed fragmented packets a node keeps in the relay
 * repair cache (see `rememberRelayRepair`): verified unicast
 * packets this node reassembled and relayed, kept briefly so a
 * fragment lost downstream can be re-emitted when the
 * destination's signed ACK says it is missing and the sender's
 * resend arrives. Past the cap the oldest entry is evicted first;
 * a valid signed packet flood from many origins can therefore
 * evict entries, which is an honest limit of the repair, never a
 * correctness problem — an evicted packet's resend behaves
 * exactly as it did before the cache existed. The same value in
 * every implementation, and deliberately not a node option. */
const val MAX_RELAY_REPAIR_PACKETS = 32

/** How many reassembled encoded packet bytes the relay repair
 * cache holds in total (see [MAX_RELAY_REPAIR_PACKETS]). One
 * fragmented packet is at most 128 x 118 = 15,104 bytes, so 32
 * maximum packets are 483,328 bytes: the byte cap is the fixed
 * memory bound behind the count cap, not a second tuning knob. */
const val MAX_RELAY_REPAIR_BYTES = 512_000

/** How long a relay repair cache entry lives from completion, in
 * milliseconds, on the presence monotonic clock (the clock the
 * control-frame budget already uses). Destination partials
 * themselves expire after 60 s, so 120 s covers the sender's
 * resend rounds with room to spare without holding relayed
 * packets for the whole run. Expiry is a lazy purge on fragment
 * and ACK handling. */
const val RELAY_REPAIR_TTL_MS = 120_000L

/** How many times one relay re-emits one fragment of one cached
 * packet. The default sender makes 3 attempts (2 resends), so 4
 * covers a 4-5 attempt sender; a sender configured for more
 * resend rounds than that gets at most 4 relay repairs per
 * fragment per relay. There is no time cooldown — retry spacing
 * is a deployment parameter (0.2 s by default in simulation,
 * seconds on a real LoRa link), so a fixed cooldown would either
 * block honest retries or be meaningless. This hard cap, the
 * signed-evidence gate and the control-frame budget (every repair
 * emission is charged to it) are the bound: a replayed genuine
 * fragment plus a replayed stale partial ACK can draw at most
 * one genuine fragment out per fragment in, at most 4 times. */
const val MAX_RELAY_REPAIRS_PER_FRAGMENT = 4

/** How many distinct rotation announcements a node remembers (with the best TTL forwarded, for flood deduplication). */
const val MAX_SEEN_ROTATIONS = 256

/** How many distinct revocations a node remembers (same purpose). */
const val MAX_SEEN_REVOCATIONS = 256

/** Default global control-frame emission budget: how many
 * attacker-triggerable control frames (generated ACKs, forwarded
 * ACKs, forwarded rotation announcements, forwarded
 * revocations and relay fragment repairs) a node emits per [DEFAULT_CONTROL_FRAME_WINDOW_MS]
 * window before suppressing further ones (see
 * `tryConsumeControlFrameBudget`). One maximum-size fragmented
 * packet (128 fragments) legitimately draws up to 128 partial
 * ACKs, so 256 is two maximum-size packets per minute — far
 * above honest traffic, while an attacker who can trigger
 * control emissions at will is capped at about 4.3 frames per
 * second instead of flooding every radio in range. Own
 * originated rotation/revocation frames, beacons, periodic route
 * updates and packets/fragments are not covered: they are this
 * node's own scheduled or originated traffic. Triggered route
 * updates are NOT in that class — a current neighbor alternating
 * a destination between finite and infinite metric with a rising
 * sequence number qualifies as new/retracted every time, so a
 * neighbor can make this node emit them at will — but they get
 * their own budget below instead of sharing this one, so a route
 * flood can never suppress ACKs or rotation/revocation
 * forwarding. */
const val DEFAULT_CONTROL_FRAME_BUDGET = 256

/** Default window for the control-frame emission budget (millis).
 * The triggered-route budget below slides over this same window
 * (the node's `controlFrameWindowMs`): one window length to tune,
 * two separate counts. */
const val DEFAULT_CONTROL_FRAME_WINDOW_MS = 60_000L

/** Default triggered-route emission budget: how many triggered
 * route-update frames (a new or retracted route advertised onward
 * because a neighbor's update changed the table, plus
 * neighbor-expiry retractions) a node emits per
 * [DEFAULT_CONTROL_FRAME_WINDOW_MS] window before suppressing
 * further ones (see `advertiseEntries`). Separate from
 * [DEFAULT_CONTROL_FRAME_BUDGET] on purpose: sharing one budget
 * let a flip-flopping neighbor burn it in milliseconds and then
 * suppress ACKs and rotation/revocation forwarding for the rest
 * of the window, and legitimate convergence on joining a large
 * mesh (roughly 100-165 triggered frames in the first minute at
 * 200 nodes, inference from the SPEC simulation) would eat a
 * budget sized for two maximum-size fragmented packets. The own
 * periodic advertisement stays exempt and is the declared safety
 * net for live routes. Honest residuals: a suppressed retraction
 * is not repaired by the periodic (live routes only), so a stale
 * downstream copy lives until route expiry (90 s by default); a
 * full-table triggered convergence is throttled to this many
 * frames per window and finishes via the periodic — delay, not
 * loss, for live routes; inbound cost is still one signature
 * verification per neighbor route frame; and a malicious neighbor
 * can still lie within budget — this limits volume, not truth. */
const val DEFAULT_TRIGGERED_ROUTE_BUDGET = 256

/** How many triggered route-update emissions one destination may
 * draw per window, fixed (not a node option). This is the cap that
 * matches the attack's exact shape: one neighbor flip-flopping one
 * destination 1000 times drew 1000 victim emissions before, and
 * draws 4 now, while a legitimate new -> retract -> new -> retract
 * still passes whole, frozen clock included. Without it the
 * aggregate budget alone let that one destination starve every
 * legitimate update in the route domain for the window. */
const val MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION = 4

/** How many fragment return paths a node remembers for routed ACKs
 * (see `rememberBreadcrumb`): (packet_id, destination) -> the
 * neighbor that delivered the completing fragment of the first
 * verified reassembly of that packet. The destination is part of
 * the key: a packet_id is only unique per origin, so the same id
 * addressed elsewhere is a different packet with a different
 * return path. Recording only a verified completion matters:
 * fragments are unauthenticated, so recording the first fragment
 * let one forged fragment naming a learned packet_id plant the
 * return path at the attacker, and every genuine ACK was then
 * unicast to a reachable wrong neighbor — the flood fallback
 * never fired and the ACK died there. */
const val MAX_ACK_BREADCRUMBS = 256

/** How many packets this node remembers originating (see `noteSent`):
 * an ACK signed by that packet's destination ends here even when
 * the packet was sent best-effort and has no tracker entry — the
 * node is the ACK's final recipient, so it must not forward it. An
 * ACK for the same packet_id signed by a different destination is
 * another origin's packet (an id is only unique per origin) and is
 * relayed like any other ACK. ACKs arrive within seconds
 * of the send, so 1,000 entries is ample; an evicted entry only
 * means a very late ACK is forwarded once, like any relayed ACK. */
const val MAX_SENT_PACKETS = 1000

/** How many partial-ACK bitmaps a node remembers (see
 * `rememberLastAck`): (packet_id, total) -> the fragment indices
 * last ACKed, so a duplicate fragment does not trigger a repeat
 * ACK. The total is part of the key: the same id with a different
 * fragment count is a different packet, and its first partial ACK
 * must not be suppressed by the other packet's. The entry
 * is dropped when the packet completes, but a packet that never
 * completes (its reassembly expires after 60 s) left its entry
 * behind forever, so incomplete packets accumulated one entry each
 * for the whole run. Past the cap the oldest entry is evicted; the
 * only cost is one repeat partial ACK if that packet's fragments
 * ever arrive again. */
const val MAX_LAST_ACK_SENT = 256

/** How many delivered messages the inbox keeps (see `deliver`).
 * The other tables in the node are capped — neighbors, routes, seen
 * ids, sent ids — but the inbox was not: a long field test, or many
 * fake identities each staying under the per-origin rate limit
 * (30/min), grew it without bound, and the field-test screen copies
 * it every 2 s, so memory and the copy both grew for the whole run.
 * Past the cap the oldest message is dropped and counted in
 * `inboxDropped`, so the record can say messages were dropped
 * instead of silently showing a shorter history. The newest are
 * kept: in an emergency the latest SOS matters most, and
 * `onMessage` still fires for every delivery, so an application
 * that persists messages loses nothing. */
const val MAX_INBOX_MESSAGES = 1000

/** How many encoded bytes of delivered messages the inbox keeps
 * (see `deliver`). The count cap alone does not bound memory:
 * [MAX_INBOX_MESSAGES] packets at the [MAX_PACKET_BYTES] frame cap
 * would be 1000 x 1 MB of retained packets. This byte budget caps
 * the total encoded size instead, so a flood of large packets
 * cannot grow the inbox past a fixed memory bound. Past either
 * cap the oldest message is evicted first and counted in
 * `inboxDropped`, and `onMessage` still fires for every delivery,
 * so an application that persists messages loses nothing. The
 * just-delivered message is always kept, even when it alone
 * exceeds a tiny configured budget: dropping the newest SOS to
 * satisfy a byte cap would defeat the inbox's purpose. */
const val MAX_INBOX_BYTES = 8_000_000

/** How many delivered payment intents a node remembers for
 * replay-by-rewrap dedup (see `deliver`). Packet-id dedup cannot
 * catch the same signed intent wrapped in a NEW packet — a fresh
 * packet id, re-signed by the payer — so delivery also remembers
 * each verified intent's (payer, intent_id) and refuses to deliver
 * it twice: the payee must never see one promise as two. Past the
 * cap the oldest remembered intent is evicted (FIFO); the honest
 * limit is that an intent replayed after eviction would deliver
 * again, which is why the cap is far larger than the inbox cap —
 * a promise record is two short strings, not a whole packet. */
const val MAX_DELIVERED_PAYMENT_INTENTS = 10000

/** How many neighbors learned from packets alone a node remembers
 * (see `noteNeighbor`). A beacon neighbor is bounded by the
 * presence table (256) and expires after 90 s of silence, but a
 * neighbor learned only because it handed this node a packet was
 * in neither table: it never expired and nothing capped it, so
 * every distinct sender that ever spoke — a peer that walked out
 * of range hours ago, or many fake identities each sending one
 * valid packet — stayed a "current neighbor" for the whole run.
 * That stale set is what the queued-send retry and the
 * reached-neighbors approximation in [MeshNode.transmit] read, so
 * a packet for a long-gone peer could count as handed to a
 * neighbor and leave the store-and-forward queue without reaching
 * anyone. Packet-heard neighbors now expire on the same silence
 * horizon as beacon neighbors, and past this cap the
 * longest-silent one is forgotten first (its next packet simply
 * re-teaches it, with the usual new-neighbor retry). Mirrors
 * `MAX_HEARD_NEIGHBORS` in the Python reference. */
const val MAX_HEARD_NEIGHBORS = 256

/** How many learned X25519 contact keys a node remembers (see
 * `rememberContactKey`). A beacon neighbor's key expires with the
 * neighbor, but a rotation announcement is flooded and carries the
 * new key for a node that may never have been a neighbor here -- and
 * that key was in no expiry and nothing capped it, so every distinct
 * identity that ever rotated (or many fake identities rotating once
 * each) left one entry for the whole run, even after the rotation
 * registry itself evicted the rotation. Past this cap (the rotation
 * registry's own size) the least recently learned-or-used key that
 * does not belong to a current beacon neighbor is forgotten first,
 * so a flood of rotation-only keys cannot evict a neighbor in range
 * and silently downgrade its messages to plaintext; a forgotten
 * distant key is re-learned from that node's next beacon in range.
 * Mirrors `MAX_CONTACT_KEYS` in the Python reference. */
const val MAX_CONTACT_KEYS = 1024

/** How many peer-handle bindings a node remembers (see
 * `bindPeer`): (transport, radio handle) -> node_id, learned only
 * from a verified presence beacon that arrived on that handle.
 * Real radios report an opaque handle (a BLE device address, a
 * socket peer), never a node_id, so this table is what lets a
 * routed packet or an ACK be directed at the next hop on Android
 * instead of flooding. Bounded like the neighbor table it mirrors
 * (256) and expiring on the same silence horizon: a binding whose
 * beacon stopped arriving is forgotten with the neighbor, and a
 * missing binding is harmless — the send floods, as before. */
const val MAX_PEER_BINDINGS = 256

/** Largest payment-intent amount this node will originate, in
 * integer cents (10^15 cents). A local bound, checked before the
 * intent is signed, sent or queued: an unbounded amount is a
 * promise nobody can settle, and every implementation must refuse
 * the same values so an intent one node originates is never one
 * another node would have refused to create. */
const val MAX_PAYMENT_AMOUNT_CENTS = 1_000_000_000_000_000L

/** Largest payment-intent memo this node will originate, in UTF-8
 * bytes (not characters: a memo of multibyte characters reaches
 * the bound sooner). Checked before signing/sending/queueing, so
 * an oversized memo never occupies the store-and-forward queue. */
const val MAX_PAYMENT_MEMO_BYTES = 1000

/** A unicast destination is a node id: exactly 64 lowercase hex
 * characters. The broadcast destination "*" is not a unicast
 * destination and is refused by the unicast send APIs. */
private val UNICAST_DESTINATION_REGEX = Regex("^[0-9a-f]{64}$")

/** A payment currency code: 3 to 8 uppercase letters or digits. */
private val PAYMENT_CURRENCY_REGEX = Regex("^[A-Z0-9]{3,8}$")

/**
 * Refuse a malformed unicast [destination] before any key lookup,
 * signing, sending or queueing: a destination that can never be a
 * node id would otherwise sit in the store-and-forward queue until
 * expiry, occupying a slot a deliverable packet could have used.
 * The offending value is not echoed in the message — it may be
 * arbitrarily long.
 */
private fun requireUnicastDestination(destination: String) {
    require(UNICAST_DESTINATION_REGEX.matches(destination)) {
        "destination must be exactly 64 lowercase hex characters"
    }
}

// ---------------------------------------------------------------------------
// Canonical packet fields and payload schema (mirrors
// `_packet_schema_valid`/`_payload_schema_valid` in the Python
// reference): a valid signature proves WHO signed a packet, not
// that its fields mean anything. Without this gate a signed packet
// with a non-canonical id/timestamp/destination, a
// type/destination mismatch (a unicast SOS, a broadcast TEXT), or a
// payload whose fields have the wrong types or out-of-range values
// was delivered to the application, relayed and stored like a
// genuine message — and remembered by deduplication, so it could
// also block a later genuine packet reusing its id. The check runs
// in `handlePacket`, before the revoked check, the neighbor note
// and the router (dedup, rate limit, delivery, relay, store), so a
// malformed packet is simply "invalid": not delivered, not stored,
// not relayed, not remembered. It mirrors what the send APIs create
// — including the bare `{"text": ...}` TEXT payload older
// senders/tests use alongside `{"encrypted": false, "text": ...}` —
// and the payment bounds `sendPaymentIntent` enforces at creation.
// Extra payload fields are tolerated — a newer sender may add
// some — but the fields this version reads must have the types and
// ranges the send APIs produce. A field that is present with a
// null value is not the same as an absent field with a default:
// `{"note": null}` is malformed, a missing `note` is "".
// ---------------------------------------------------------------------------

/** A canonical packet_id: exactly 32 lowercase hex characters. */
private val PACKET_ID_REGEX = Regex("^[0-9a-f]{32}$")

/** ISO 8601 UTC with a "T" separator: the spellings the four
 * implementations produce (`+00:00` from Python/Rust/Kotlin, `Z`
 * from JavaScript), with or without fractional seconds. A naive
 * timestamp or a non-zero offset is not UTC, however parseable;
 * the calendar validity (February 30th) is checked separately in
 * [timestampSchemaValid]. */
private val TIMESTAMP_REGEX =
    Regex("""^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|\+00:00|\+0000|\+00)$""")

/** The encrypted-TEXT envelope fields (see `textPayload`). */
private val ENVELOPE_FIELDS = listOf("ephemeral_pubkey", "nonce", "ciphertext")

/**
 * True when [timestamp] is a canonical UTC spelling (see
 * [TIMESTAMP_REGEX]) naming a real calendar instant, as Python's
 * `datetime.fromisoformat` judges it after the same pattern: year
 * 0001-9999, a day that exists in its month (leap years counted),
 * hour 00-23, minute and second 00-59 (no leap second). Checked
 * field by field instead of with `OffsetDateTime.parse`, which
 * accepts a proleptic year 0000 Python rejects.
 */
private fun timestampSchemaValid(timestamp: String): Boolean {
    if (!TIMESTAMP_REGEX.matches(timestamp)) return false
    // The pattern fixes every field's position and width.
    val year = timestamp.substring(0, 4).toInt()
    val month = timestamp.substring(5, 7).toInt()
    val day = timestamp.substring(8, 10).toInt()
    val hour = timestamp.substring(11, 13).toInt()
    val minute = timestamp.substring(14, 16).toInt()
    val second = timestamp.substring(17, 19).toInt()
    if (year < 1 || month !in 1..12 || hour > 23 || minute > 59 || second > 59) {
        return false
    }
    val leapYear = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
    val daysInMonth = when (month) {
        2 -> if (leapYear) 29 else 28
        4, 6, 9, 11 -> 30
        else -> 31
    }
    return day in 1..daysInMonth
}

/** A finite WGS84 coordinate: an integer or float (never a
 * Boolean, which is not a coordinate) inside [low, high]. NaN and
 * the infinities — which CBOR can carry even though JSON cannot
 * spell them — are refused, as is a huge integer: converting it to
 * a Double cannot overflow, it just lands outside the range. */
private fun coordinateInRange(value: JsonValue, low: Double, high: Double): Boolean {
    val number = when (value) {
        is Long, is Int -> (value as Number).toDouble()
        is Double -> value
        is Float -> value.toDouble()
        else -> return false
    }
    return number.isFinite() && number in low..high
}

/** The UTF-8 byte length of [text], or null when it has no UTF-8
 * spelling (an unpaired surrogate, which a JSON `\uXXXX` escape can
 * carry and Python's `memo.encode("utf-8")` refuses — the lenient
 * `toByteArray` would silently count a replacement character
 * instead). */
private fun utf8ByteLength(text: String): Int? =
    try {
        Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .encode(CharBuffer.wrap(text))
            .remaining()
    } catch (e: CharacterCodingException) {
        null
    }

/** The payload shape for [packet]'s type (see the block comment
 * above). ACK is the reserved packet type (SPEC section 2): no API
 * creates one, so only its unicast destination is checked (in
 * [packetSchemaValid]). */
private fun payloadSchemaValid(packet: RmpPacket): Boolean {
    val payload = packet.payload
    return when (packet.type) {
        PacketType.TEXT -> {
            val encrypted = if ("encrypted" in payload) payload["encrypted"] else false
            when {
                encrypted !is Boolean -> false
                encrypted ->
                    // The envelope XOR plaintext: an encrypted packet
                    // carrying readable text as well is ambiguous
                    // about which one the recipient should trust.
                    "text" !in payload &&
                        ENVELOPE_FIELDS.all { payload[it] is String }
                else ->
                    payload["text"] is String &&
                        ENVELOPE_FIELDS.none { it in payload }
            }
        }
        PacketType.SOS -> {
            val hasLatitude = "latitude" in payload
            val hasLongitude = "longitude" in payload
            payload["text"] is String &&
                hasLatitude == hasLongitude &&
                (!hasLatitude || (
                    coordinateInRange(payload["latitude"], -90.0, 90.0) &&
                        coordinateInRange(payload["longitude"], -180.0, 180.0)
                    ))
        }
        PacketType.LOCATION ->
            coordinateInRange(payload["latitude"], -90.0, 90.0) &&
                coordinateInRange(payload["longitude"], -180.0, 180.0) &&
                ("note" !in payload || payload["note"] is String)
        PacketType.BROADCAST ->
            payload["text"] is String &&
                ("official" !in payload || payload["official"] is Boolean)
        PacketType.PAYMENT_INTENT -> {
            val intent = payload["intent"] as? Map<*, *> ?: return false
            // The creation bounds exactly (`sendPaymentIntent`):
            // amount an integer in 1..10^15 (a float spelling of a
            // whole number is not an integer amount), currency
            // [A-Z0-9]{3,8}, memo at most 1000 UTF-8 bytes. The
            // intent's own signature, payer/payee and expiry stay
            // the delivery gate's business (`paymentIntentVerifies`).
            val amount = when (val rawAmount = intent["amount"]) {
                is Long -> rawAmount
                is Int -> rawAmount.toLong()
                else -> return false
            }
            val currency = intent["currency"] as? String ?: return false
            val memo = when {
                "memo" !in intent -> ""
                intent["memo"] is String -> intent["memo"] as String
                else -> return false
            }
            val memoBytes = utf8ByteLength(memo) ?: return false
            amount in 1..MAX_PAYMENT_AMOUNT_CENTS &&
                PAYMENT_CURRENCY_REGEX.matches(currency) &&
                memoBytes <= MAX_PAYMENT_MEMO_BYTES
        }
        PacketType.ACK -> true
    }
}

/** Canonical packet fields, type/destination consistency, payload
 * schema and TTL proof for a received packet (see the block comment
 * above). The ttl_proof is part of this gate: a copy whose TTL was
 * inflated without advancing the hash chain (or whose proof is the
 * wrong length, or whose TTL is out of range) is "invalid" here —
 * before dedup, delivery, relay, store, neighbor recording and the
 * rate-limit budget — and is not remembered, so the genuine copy
 * still processes when it arrives. */
private fun packetSchemaValid(packet: RmpPacket): Boolean {
    if (!PACKET_ID_REGEX.matches(packet.packetId)) return false
    if (!packet.ttlProofValid()) return false
    // The origin is a node id, like a unicast destination.
    if (!UNICAST_DESTINATION_REGEX.matches(packet.origin)) return false
    if (packet.destination != BROADCAST_DESTINATION &&
        !UNICAST_DESTINATION_REGEX.matches(packet.destination)
    ) {
        return false
    }
    if (packet.type == PacketType.SOS || packet.type == PacketType.BROADCAST) {
        if (packet.destination != BROADCAST_DESTINATION) return false
    } else if (packet.destination == BROADCAST_DESTINATION) {
        // TEXT, LOCATION, PAYMENT_INTENT (and the reserved ACK) are
        // unicast; a broadcast copy would be delivered to every
        // node as if addressed to it.
        return false
    }
    if (!timestampSchemaValid(packet.timestamp)) return false
    return payloadSchemaValid(packet)
}

/**
 * True when [packet]'s signed timestamp is more than
 * [MAX_FUTURE_SKEW_S] seconds ahead of this node's clock (exactly
 * that far ahead is still accepted). Such a packet is "invalid"
 * in `handlePacket`, before dedup, neighbor recording, store,
 * relay and inbox — the same verdict as a schema-malformed
 * packet, for every packet type including an official BROADCAST:
 * a sender whose clock runs far ahead (or who future-dates on
 * purpose) must not plant a packet that every node remembers,
 * relays and shows. There is deliberately NO lower bound: an old
 * packet is exactly what store-and-forward exists to deliver, so
 * a packet signed days ago still arrives. Call only after
 * [packetSchemaValid]: the canonical spelling it guarantees is
 * what lets the fields be read at fixed positions here (the
 * fractional part is normalized to microseconds, the precision
 * every implementation signs).
 */
/** [packet]'s signed timestamp in epoch microseconds. Call only
 * after [packetSchemaValid] (see [packetTimestampTooFarFuture]). */
private fun packetTimestampMicros(packet: RmpPacket): Long {
    val timestamp = packet.timestamp
    val fraction = if (timestamp[19] == '.') {
        timestamp.substring(20).takeWhile { it.isDigit() }
    } else {
        ""
    }
    val normalized = timestamp.substring(0, 19) +
        "." + fraction.padEnd(6, '0').take(6) + "+00:00"
    return timestampToMicros(normalized)
}

private fun packetTimestampTooFarFuture(packet: RmpPacket): Boolean {
    val limitMicros =
        (System.currentTimeMillis() + (MAX_FUTURE_SKEW_S * 1000).toLong()) * 1000L
    return packetTimestampMicros(packet) > limitMicros
}

/**
 * True when [packet]'s signed timestamp is fresh: at most
 * [MAX_FUTURE_SKEW_S] seconds old and at most that far in the
 * future. Freshness is not a delivery condition — an old packet
 * still delivers (store-and-forward) — it only gates learning the
 * origin as a direct neighbor from an unrelayed copy: a replayed
 * old packet at full TTL proves its origin sent it once, not that
 * the origin is in radio range now. Call only after
 * [packetSchemaValid].
 */
private fun packetTimestampFresh(packet: RmpPacket): Boolean {
    val skewMicros = (MAX_FUTURE_SKEW_S * 1_000_000).toLong()
    val nowMicros = System.currentTimeMillis() * 1000L
    val packetMicros = packetTimestampMicros(packet)
    return packetMicros >= nowMicros - skewMicros &&
        packetMicros <= nowMicros + skewMicros
}

/**
 * One store-and-forward queue entry, as [MeshNode.pending]
 * snapshots it. [relay] distinguishes a packet this node
 * originated (retried at its stored TTL) from one it was
 * relaying (retried with one hop spent, as it would have gone
 * out); it is derived from the packet's origin, not stored — a
 * packet whose origin is this node (current id or a retired
 * alias) was originated here (mirrors the Rust node's
 * `PendingEntry`).
 */
data class PendingEntry(val packet: RmpPacket, val relay: Boolean)

class MeshNode(
    // var, not val: key rotation (v0.7, see `rotateIdentity`) swaps
    // the whole identity for a fresh one.
    var identity: Identity,
    val transports: List<RmpTransport> = emptyList(),
    val onMessage: ((RmpPacket) -> Unit)? = null,
    // Injected for tests (a table sharing the test clock); the
    // Python reference has the same parameter. Null creates the
    // node's own table, capped by `maxNeighbors` below. The
    // readable non-null table is the `presence` property.
    presence: NeighborTable? = null,
    store: PacketStore? = null,
    // Where the current identity persists (the PEM file the caller
    // loaded it from), so `rotateIdentity` can re-save the new
    // identity over it; null keeps rotation in-memory only.
    val identityPath: Path? = null,
    // Injected for tests (a table sharing the test clock); the
    // Python reference has the same parameter.
    routeTable: RouteTable? = null,
    val maxInboxMessages: Int = MAX_INBOX_MESSAGES,
    val maxInboxBytes: Int = MAX_INBOX_BYTES,
    val maxLastAckSent: Int = MAX_LAST_ACK_SENT,
    val maxCompletedFragments: Int = MAX_COMPLETED_FRAGMENTS,
    val maxSeenRotations: Int = MAX_SEEN_ROTATIONS,
    val maxSeenRevocations: Int = MAX_SEEN_REVOCATIONS,
    val maxAckBreadcrumbs: Int = MAX_ACK_BREADCRUMBS,
    val maxSentPackets: Int = MAX_SENT_PACKETS,
    val maxSeenAcks: Int = MAX_SEEN_ACKS,
    // Reliable sends tracked at once (mirrors
    // `maxTrackedPackets` in the JavaScript node,
    // `max_tracked_packets` in the Python node and
    // `NodeOptions.max_tracked_packets` in the Rust node):
    // past this cap the oldest tracked send is evicted, so a
    // deployment sending many long messages at once can raise
    // it and a small-memory one can shrink it.
    val maxTrackedPackets: Int = MAX_TRACKED_PACKETS,
    // Deduplication table cap (mirrors `maxSeenPackets` in the
    // JavaScript node, `max_seen_packets` in the Python node
    // and `NodeOptions.max_seen_packets` in the Rust node):
    // how many (packet_id, origin) pairs are remembered before
    // the oldest is forgotten and a very old copy would be
    // processed again, so a busy deployment can raise it and a
    // small-memory one can shrink it.
    val maxSeenPackets: Int = MAX_SEEN_IDS,
    val maxHeardNeighbors: Int = MAX_HEARD_NEIGHBORS,
    val maxContactKeys: Int = MAX_CONTACT_KEYS,
    val maxPeerBindings: Int = MAX_PEER_BINDINGS,
    val maxRotations: Int = DEFAULT_MAX_ROTATIONS,
    val maxRevocations: Int = DEFAULT_MAX_REVOCATIONS,
    // The beacon-neighbor table cap, expiry and minimum
    // accepted-beacon gap as node options (mirrors
    // `maxNeighbors`/`neighborExpiryMs`/`minBeaconGapMs` in
    // the JavaScript node, `max_neighbors`/
    // `neighbor_expiry_s`/`min_beacon_gap_s` in the Python
    // node and `NodeOptions.max_neighbors`/
    // `neighbor_expiry_ms`/`min_beacon_gap_ms` in the Rust
    // node): a deployment can shrink the cap, tune how long a
    // neighbor survives silence, or tune the beacon rate limit
    // (0 disables it) without building a whole NeighborTable
    // just to set three numbers. Null keeps the defaults; with
    // an injected `presence` table these belong on that table,
    // so passing both is refused instead of one silently
    // winning (the JavaScript node's store/maxPending rule).
    // The readable effective values are the
    // `maxNeighbors`/`neighborExpiryMs`/`minBeaconGapMs`
    // properties.
    maxNeighbors: Int? = null,
    neighborExpiryMs: Long? = null,
    minBeaconGapMs: Long? = null,
    // The route-table caps and expiry as node options
    // (mirrors `maxRoutes`/`maxSeenDestinations`/
    // `routeExpiryMs` in the JavaScript node,
    // `max_routes`/`max_seen_destinations`/`route_expiry_s`
    // in the Python node and `NodeOptions.max_routes`/
    // `max_seen_destinations`/`route_expiry_ms` in the Rust
    // node): a deployment can shrink the caps or tune how
    // long a route lives without a refresh without building
    // a whole RouteTable just to set three numbers. Null
    // keeps the defaults; with an injected `routeTable` the
    // caps and expiry belong on that table, so passing both
    // is refused instead of one silently winning (the
    // `maxNeighbors` rule above). The readable effective
    // values are the `maxRoutes`/`maxSeenDestinations`/
    // `routeExpiryMs` properties.
    maxRoutes: Int? = null,
    maxSeenDestinations: Int? = null,
    routeExpiryMs: Long? = null,
    // The store-and-forward queue cap and expiry as node options
    // (mirrors `maxPending`/`storeMaxAgeSeconds` in the
    // JavaScript node and `NodeOptions.max_pending`/
    // `store_max_age_seconds` in the Rust node): a small-memory
    // deployment can shrink them without building a whole
    // PacketStore just to set two numbers. Null keeps the
    // defaults; with an injected `store` the cap and expiry
    // belong on that store, so passing both is refused instead
    // of one silently winning (the `maxNeighbors` rule above).
    // The readable effective values are the
    // `maxPending`/`storeMaxAgeSeconds` properties.
    maxPending: Int? = null,
    storeMaxAgeSeconds: Int? = null,
    // Per-origin packet rate limiter (SPEC, section 4.5); injected
    // for tests (a limiter sharing the test clock). The Python
    // reference has the same parameter.
    rateLimiter: RateLimiter? = null,
    // Official keys trusted from construction (mirrors the
    // JavaScript node's `trustedOfficialKeys` option and the
    // Python node's `trusted_official_keys`): a deployment that
    // knows its official channel up front does not need a
    // separate `trustOfficialKey` call per key before the first
    // announcement can arrive. Each key is validated exactly as
    // `trustOfficialKey` validates it (raw 32-byte Ed25519 public
    // key); duplicates collapse in the set, as repeated trust
    // calls do. The readable set (hex) is the
    // `trustedOfficialKeys` property.
    trustedOfficialKeys: Collection<ByteArray> = emptyList(),
    // The per-origin rate-limiter parameters as node options
    // (mirrors `rateLimitPackets`/`rateLimitWindowMs`/
    // `rateLimitBlockMs`/`rateLimitMaxTrackedOrigins` in the
    // JavaScript node and the `NodeOptions.rate_limit_*` fields
    // in the Rust node): a deployment can tune the DoS budget
    // without building a whole RateLimiter just to set four
    // numbers. Null keeps the defaults; with an injected
    // `rateLimiter` the parameters belong on that limiter, so
    // passing both is refused instead of one silently winning
    // (the `maxNeighbors` rule above). The readable effective
    // values are the `rateLimitPackets`/`rateLimitWindowMs`/
    // `rateLimitBlockMs`/`rateLimitMaxTrackedOrigins`
    // properties.
    rateLimitPackets: Int? = null,
    rateLimitWindowMs: Long? = null,
    rateLimitBlockMs: Long? = null,
    rateLimitMaxTrackedOrigins: Int? = null,
    // The fragment-reassembly DoS limits as node options
    // (mirrors `reassemblyMaxConcurrent`/
    // `reassemblyMaxTotalBytes`/`reassemblyTimeoutMs` in the
    // JavaScript node, `reassembly_max_concurrent`/
    // `reassembly_max_total_bytes`/`reassembly_timeout_s` in
    // the Python node and the `NodeOptions.reassembly_*`
    // fields in the Rust node): a small-memory deployment can
    // shrink the caps or tune how long an incomplete
    // reassembly is held without building a whole
    // FragmentReassembler just to set three numbers. Null
    // keeps the defaults; no node takes an injected
    // reassembler, so there is no both-passed case to refuse.
    // The readable effective values are the
    // `reassemblyMaxConcurrent`/`reassemblyMaxTotalBytes`/
    // `reassemblyTimeoutMs` properties.
    reassemblyMaxConcurrent: Int? = null,
    reassemblyMaxTotalBytes: Int? = null,
    reassemblyTimeoutMs: Long? = null,
    // The global control-frame emission budget (see
    // DEFAULT_CONTROL_FRAME_BUDGET): how many
    // attacker-triggerable control frames — generated ACKs
    // (partial, complete and reset), forwarded ACKs, forwarded
    // rotation announcements and forwarded revocations — this
    // node emits inside one sliding window before suppressing
    // further ones, so fragment-ACK generation and
    // rotation/revocation flooding cannot be turned into an
    // unbounded transmission amplifier. One logical frame
    // counts once, however many transports carry it, and a
    // unicast attempt with a flood fallback is still one.
    // Suppression leaves no state that blocks a later retry
    // (see `tryConsumeControlFrameBudget` and its callers).
    val controlFrameBudget: Int = DEFAULT_CONTROL_FRAME_BUDGET,
    val controlFrameWindowMs: Long = DEFAULT_CONTROL_FRAME_WINDOW_MS,
    // The separate triggered-route emission budget (see
    // DEFAULT_TRIGGERED_ROUTE_BUDGET; mirrors
    // `triggered_route_budget` in the Python node,
    // `triggeredRouteBudget` in the JavaScript node and
    // `NodeOptions.triggered_route_budget` in the Rust node):
    // how many triggered route-update frames this node emits
    // inside one `controlFrameWindowMs` sliding window before
    // suppressing further ones. Only the budget is an option:
    // the window is the control window above, and the
    // per-destination cap is the fixed
    // MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION. The local
    // route table is always applied; only emission is
    // suppressed, and the periodic advertisement stays exempt.
    val triggeredRouteBudget: Int = DEFAULT_TRIGGERED_ROUTE_BUDGET,
) {
    init {
        require(maxInboxMessages >= 1) {
            "maxInboxMessages must be >= 1, got $maxInboxMessages"
        }
        require(maxInboxBytes >= 1) {
            "maxInboxBytes must be >= 1, got $maxInboxBytes"
        }
        require(maxLastAckSent >= 1) {
            "maxLastAckSent must be >= 1, got $maxLastAckSent"
        }
        // The dedup/remember table caps as node options (mirrors
        // the Python max_completed_fragments/max_seen_rotations/
        // max_seen_revocations/max_ack_breadcrumbs/
        // max_sent_packets/max_seen_acks, the JavaScript camelCase
        // options and the Rust NodeOptions fields): a small-memory
        // deployment can shrink them, and a test can reach
        // eviction without flooding hundreds of entries.
        require(maxCompletedFragments >= 1) {
            "maxCompletedFragments must be >= 1, got $maxCompletedFragments"
        }
        require(maxSeenRotations >= 1) {
            "maxSeenRotations must be >= 1, got $maxSeenRotations"
        }
        require(maxSeenRevocations >= 1) {
            "maxSeenRevocations must be >= 1, got $maxSeenRevocations"
        }
        require(maxAckBreadcrumbs >= 1) {
            "maxAckBreadcrumbs must be >= 1, got $maxAckBreadcrumbs"
        }
        require(maxSentPackets >= 1) {
            "maxSentPackets must be >= 1, got $maxSentPackets"
        }
        require(maxSeenAcks >= 1) {
            "maxSeenAcks must be >= 1, got $maxSeenAcks"
        }
        require(maxTrackedPackets >= 1) {
            "maxTrackedPackets must be >= 1, got $maxTrackedPackets"
        }
        require(maxSeenPackets >= 1) {
            "maxSeenPackets must be >= 1, got $maxSeenPackets"
        }
        require(maxHeardNeighbors >= 1) {
            "maxHeardNeighbors must be >= 1, got $maxHeardNeighbors"
        }
        require(maxContactKeys >= 1) {
            "maxContactKeys must be >= 1, got $maxContactKeys"
        }
        require(maxPeerBindings >= 1) {
            "maxPeerBindings must be >= 1, got $maxPeerBindings"
        }
        require(maxRotations >= 1) {
            "maxRotations must be >= 1, got $maxRotations"
        }
        require(maxRevocations >= 1) {
            "maxRevocations must be >= 1, got $maxRevocations"
        }
        require(maxNeighbors == null || maxNeighbors >= 1) {
            "maxNeighbors must be >= 1, got $maxNeighbors"
        }
        require(neighborExpiryMs == null || neighborExpiryMs > 0) {
            "neighborExpiryMs must be > 0, got $neighborExpiryMs"
        }
        require(minBeaconGapMs == null || minBeaconGapMs >= 0) {
            "minBeaconGapMs must be >= 0, got $minBeaconGapMs"
        }
        require(
            presence == null ||
                (maxNeighbors == null && neighborExpiryMs == null &&
                    minBeaconGapMs == null),
        ) {
            "maxNeighbors/neighborExpiryMs/minBeaconGapMs belong " +
                "on the NeighborTable passed as presence"
        }
        require(maxRoutes == null || maxRoutes >= 1) {
            "maxRoutes must be >= 1, got $maxRoutes"
        }
        require(maxSeenDestinations == null || maxSeenDestinations >= 1) {
            "maxSeenDestinations must be >= 1, got $maxSeenDestinations"
        }
        require(routeExpiryMs == null || routeExpiryMs > 0) {
            "routeExpiryMs must be > 0, got $routeExpiryMs"
        }
        require(
            routeTable == null ||
                (maxRoutes == null && maxSeenDestinations == null &&
                    routeExpiryMs == null),
        ) {
            "maxRoutes/maxSeenDestinations/routeExpiryMs belong " +
                "on the RouteTable passed as routeTable"
        }
        require(maxPending == null || maxPending >= 1) {
            "maxPending must be >= 1, got $maxPending"
        }
        require(storeMaxAgeSeconds == null || storeMaxAgeSeconds > 0) {
            "storeMaxAgeSeconds must be > 0, got $storeMaxAgeSeconds"
        }
        require(
            store == null ||
                (maxPending == null && storeMaxAgeSeconds == null),
        ) {
            "maxPending/storeMaxAgeSeconds belong on the " +
                "PacketStore passed as store"
        }
        // One file cannot be both identity and queue: the store
        // would quarantine the PEM as corrupt JSON (or overwrite
        // it on save), and the next start would silently mint a
        // new identity under a different node_id. Same-file
        // covers identical spellings, ./x vs x, symlinks and
        // hardlinks; a not-yet-created path compares by
        // normalized absolute spelling.
        require(
            identityPath == null || store?.path == null ||
                !sameFilePath(identityPath, store.path),
        ) {
            "identityPath and the store path must be different " +
                "files — pointing both at one file would destroy " +
                "the identity"
        }
        for (key in trustedOfficialKeys) {
            require(key.size == 32) {
                "official key must be the raw 32-byte Ed25519 public key"
            }
        }
        // Validation mirrors Limits.kt: a budget and a
        // tracked-origin cap of at least 1, a window above 0,
        // and a block of 0 allowed (drop without block).
        require(rateLimitPackets == null || rateLimitPackets >= 1) {
            "rateLimitPackets must be >= 1, got $rateLimitPackets"
        }
        require(rateLimitWindowMs == null || rateLimitWindowMs > 0) {
            "rateLimitWindowMs must be > 0, got $rateLimitWindowMs"
        }
        require(rateLimitBlockMs == null || rateLimitBlockMs >= 0) {
            "rateLimitBlockMs must be >= 0, got $rateLimitBlockMs"
        }
        require(
            rateLimitMaxTrackedOrigins == null ||
                rateLimitMaxTrackedOrigins >= 1,
        ) {
            "rateLimitMaxTrackedOrigins must be >= 1, " +
                "got $rateLimitMaxTrackedOrigins"
        }
        require(
            rateLimiter == null ||
                (rateLimitPackets == null && rateLimitWindowMs == null &&
                    rateLimitBlockMs == null &&
                    rateLimitMaxTrackedOrigins == null),
        ) {
            "rateLimitPackets/rateLimitWindowMs/rateLimitBlockMs/" +
                "rateLimitMaxTrackedOrigins belong on the " +
                "RateLimiter passed as rateLimiter"
        }
        require(
            reassemblyMaxConcurrent == null ||
                reassemblyMaxConcurrent >= 1,
        ) {
            "reassemblyMaxConcurrent must be >= 1, " +
                "got $reassemblyMaxConcurrent"
        }
        require(
            reassemblyMaxTotalBytes == null ||
                reassemblyMaxTotalBytes >= 1,
        ) {
            "reassemblyMaxTotalBytes must be >= 1, " +
                "got $reassemblyMaxTotalBytes"
        }
        require(reassemblyTimeoutMs == null || reassemblyTimeoutMs > 0) {
            "reassemblyTimeoutMs must be > 0, got $reassemblyTimeoutMs"
        }
        require(controlFrameBudget >= 1) {
            "controlFrameBudget must be >= 1, got $controlFrameBudget"
        }
        require(controlFrameWindowMs > 0) {
            "controlFrameWindowMs must be > 0, got $controlFrameWindowMs"
        }
        require(triggeredRouteBudget >= 1) {
            "triggeredRouteBudget must be >= 1, got $triggeredRouteBudget"
        }
    }

    /** Neighbors discovered by signed presence beacon: direct
     * radio range, with expiry. The injected table when one was
     * passed, otherwise the node's own, capped by the
     * `maxNeighbors` constructor option. */
    val presence: NeighborTable = presence ?: NeighborTable(
        maxNeighbors = maxNeighbors ?: DEFAULT_MAX_NEIGHBORS,
        minBeaconGapS = (minBeaconGapMs ?: 500L) / 1000.0,
        expiryOverrideMs = neighborExpiryMs ?: DEFAULT_NEIGHBOR_EXPIRY_MS,
    )

    /** The effective beacon-neighbor table cap: the
     * `maxNeighbors` constructor option, or the injected table's
     * own cap when `presence` was passed in. Read from the
     * table, so it never disagrees with the table in use. */
    val maxNeighbors: Int get() = presence.maxNeighbors

    /** The effective neighbor expiry, in milliseconds: how long
     * a neighbor survives silence. The `neighborExpiryMs`
     * constructor option, or the injected table's own expiry
     * when `presence` was passed in. Read from the table, so it
     * never disagrees with the table in use. */
    val neighborExpiryMs: Long get() = presence.expiryMs

    /** The effective minimum gap, in milliseconds, between two
     * accepted beacons from the same sender (the beacon rate
     * limit; 0 disables it). The `minBeaconGapMs` constructor
     * option, or the injected table's own gap when `presence`
     * was passed in. Read from the table, so it never disagrees
     * with the table in use. */
    val minBeaconGapMs: Long
        get() = (presence.minBeaconGapS * 1000).toLong()

    /** The effective route-table cap: the `maxRoutes`
     * constructor option, or the injected table's own cap when
     * `routeTable` was passed in. Read from the table, so it
     * never disagrees with the table in use. */
    val maxRoutes: Int get() = routes.maxRoutes

    /** The effective source-table cap (highest sequence number
     * remembered per destination): the `maxSeenDestinations`
     * constructor option, or the injected table's own cap when
     * `routeTable` was passed in. Read from the table, so it
     * never disagrees with the table in use. */
    val maxSeenDestinations: Int get() = routes.maxSeenDestinations

    /** The effective route expiry, in milliseconds: how long
     * a route lives without a refresh. The `routeExpiryMs`
     * constructor option, or the injected table's own expiry
     * when `routeTable` was passed in. Read from the table,
     * so it never disagrees with the table in use. */
    val routeExpiryMs: Long get() = routes.expiryMs

    /** The effective store-and-forward queue cap: the
     * `maxPending` constructor option, or the injected store's
     * own cap when `store` was passed in. Read from the store,
     * so it never disagrees with the store in use. */
    val maxPending: Int get() = store.maxPackets

    /** The effective store-and-forward queue expiry, in
     * seconds: the `storeMaxAgeSeconds` constructor option, or
     * the injected store's own expiry when `store` was passed
     * in. Read from the store, so it never disagrees with the
     * store in use. */
    val storeMaxAgeSeconds: Int get() = store.maxAgeSeconds

    /** The effective per-origin packet budget: the
     * `rateLimitPackets` constructor option, or the injected
     * limiter's own budget when `rateLimiter` was passed in
     * (mirrors `rateLimitPackets` in the JavaScript node).
     * Read from the limiter, so it never disagrees with the
     * limiter in use. */
    val rateLimitPackets: Int get() = rateLimiter.maxPackets

    /** The effective rate-limit window, in milliseconds: the
     * `rateLimitWindowMs` constructor option, or the injected
     * limiter's own window when `rateLimiter` was passed in
     * (mirrors `rateLimitWindowMs` in the JavaScript node).
     * Read from the limiter. */
    val rateLimitWindowMs: Long get() = rateLimiter.windowMs

    /** The effective rate-limit block, in milliseconds: the
     * `rateLimitBlockMs` constructor option, or the injected
     * limiter's own block when `rateLimiter` was passed in
     * (mirrors `rateLimitBlockMs` in the JavaScript node).
     * Read from the limiter. */
    val rateLimitBlockMs: Long get() = rateLimiter.blockMs

    /** The effective cap on origins the rate limiter tracks:
     * the `rateLimitMaxTrackedOrigins` constructor option, or
     * the injected limiter's own cap when `rateLimiter` was
     * passed in (mirrors `rateLimitMaxTrackedOrigins` in the
     * JavaScript node). Read from the limiter. */
    val rateLimitMaxTrackedOrigins: Int
        get() = rateLimiter.maxTrackedSenders

    /** The effective cap on simultaneous incomplete
     * reassemblies: the `reassemblyMaxConcurrent` constructor
     * option (mirrors `reassemblyMaxConcurrent` in the
     * JavaScript node). Read from the reassembler, so it never
     * disagrees with the one in use. */
    val reassemblyMaxConcurrent: Int get() = reassembler.maxConcurrent

    /** The effective cap on total bytes held across
     * incomplete reassemblies: the `reassemblyMaxTotalBytes`
     * constructor option (mirrors `reassemblyMaxTotalBytes`
     * in the JavaScript node). Read from the reassembler. */
    val reassemblyMaxTotalBytes: Int get() = reassembler.maxTotalBytes

    /** The effective incomplete-reassembly lifetime, in
     * milliseconds: the `reassemblyTimeoutMs` constructor
     * option (mirrors `reassemblyTimeoutMs` in the JavaScript
     * node). Read from the reassembler. */
    val reassemblyTimeoutMs: Long get() = reassembler.timeoutMs

    val nodeId: String get() = identity.nodeId
    val shortId: String get() = identity.shortId

    /**
     * This node's raw 32-byte Ed25519 public key — the value others
     * pass to [trustOfficialKey] / [revokeOther] and the key [nodeId]
     * is derived from. Changes on rotation. A copy: mutating it
     * changes nothing.
     */
    val signingPubkey: ByteArray get() = identity.publicKeyBytes.copyOf()

    /**
     * This node's raw 32-byte X25519 public key — what a peer needs
     * for manual E2EE key exchange when no beacon has carried it
     * yet. Changes on rotation. A copy.
     */
    val encryptionPubkey: ByteArray
        get() = identity.encryptionPublicKeyBytes.copyOf()

    // Messages delivered to this node, oldest first. Written by
    // `deliver` on radio threads under the node lock; read through
    // the `inbox` snapshot below, never directly.
    private val inboxBacking = mutableListOf<RmpPacket>()

    // Encoded size of each inbox packet, parallel to
    // `inboxBacking` (same index, same lock): recorded at delivery
    // so eviction never re-encodes a packet under the node lock,
    // and the byte accounting cannot drift if a caller mutates a
    // delivered packet's payload map through the snapshot.
    private val inboxByteSizes = mutableListOf<Int>()

    /**
     * Messages delivered to this node, oldest first — a snapshot
     * copy taken under the node lock.
     *
     * This used to expose the live mutable list: `deliver` appends
     * on BLE/Wi-Fi Direct callback threads while the field-test UI
     * polls and iterates the inbox on the main thread every 2 s,
     * so a message arriving mid-refresh could throw
     * ConcurrentModificationException and crash the app at the exact
     * moment the field test was succeeding. A snapshot cannot be
     * modified by a later delivery; callers that need a consistent
     * count and listing take one snapshot and use it for both.
     */
    val inbox: List<RmpPacket>
        get() = lock.withLock { inboxBacking.toList() }

    /** Delivered messages dropped because the inbox was full
     * (oldest first — see [MAX_INBOX_MESSAGES] and
     * [MAX_INBOX_BYTES]). Written under the
     * node lock on radio threads; volatile so the field-test screen
     * reads the current count. */
    @Volatile
    var inboxDropped: Int = 0
        private set

    /** Total encoded bytes of the messages currently in the inbox
     * (the sum of each delivered packet's encoded length — see
     * [MAX_INBOX_BYTES]). Written under the node lock on radio
     * threads; volatile like [inboxDropped] so the field-test
     * screen can read the current total. It can exceed
     * `maxInboxBytes` only when the single newest message alone
     * is larger than the configured budget, which is always kept. */
    @Volatile
    var inboxBytes: Int = 0
        private set

    /** Official announcements NOT delivered locally because the
     * signing key is not on this node's trust list (SPEC section
     * 9). Still relayed — a downstream node may trust a different
     * official — but never shown as official here. Volatile like
     * [inboxDropped] so the field-test screen can read it. */
    @Volatile
    var officialDropped: Int = 0
        private set

    /** Payment intents NOT delivered locally because the intent
     * itself failed verification (see `paymentIntentVerifies`):
     * malformed fields, payer/payee not matching the packet,
     * expired, or a signature that does not verify against the
     * packet origin's key. Still relayed — the payee's gate is the
     * one that decides, and a relay must not censor a packet it
     * cannot settle anyway — but never shown here as a valid
     * promise to pay. Volatile like [officialDropped] so the
     * field-test screen can read it. */
    @Volatile
    var paymentDropped: Int = 0
        private set

    // (payer, intent_id) of every payment intent already delivered
    // here, oldest first — the replay-by-rewrap dedup record (see
    // MAX_DELIVERED_PAYMENT_INTENTS). Only intents that passed
    // verification are recorded, so a forged copy arriving first
    // cannot block the genuine intent. Written by `deliver` under
    // the node lock, like `inboxBacking`; never read directly.
    private val deliveredPaymentIntents =
        LinkedHashSet<Pair<String, String>>()

    /** Verified payment intents NOT delivered again because the
     * same (payer, intent_id) was already delivered here — the
     * same signed promise rewrapped in a new packet. Counted
     * apart from [paymentDropped]: the intent is genuine, it is
     * just not a second promise. Still relayed, like every
     * delivery-gate refusal. Volatile like [paymentDropped] so
     * the field-test screen can read it. */
    @Volatile
    var paymentDuplicates: Int = 0
        private set

    /** Transport emissions skipped because the packet has no
     * spelling for that transport (see [transmit]): counted per
     * skipped transport per attempt, so one unencodable packet
     * retried on two radios counts twice a sweep. Never a delivery
     * and never a crash — the count is how the record says a
     * stranger's packet could not be re-encoded here, instead of
     * the skip vanishing silently. A spelling that encodes LOSSY
     * counts exactly like one that throws (see [cborWireBytes]):
     * both are "no spelling for that transport", and one counter
     * for the two keeps the record readable -- the packet itself
     * is queued or dropped by the caller's logic either way, so
     * nothing is decided by telling them apart here. Written
     * under the node lock;
     * volatile like [inboxDropped] so the field-test screen can
     * read it. */
    @Volatile
    var encodeFailures: Int = 0
        private set

    /** Nodes we have heard something from (kept in sync with [presence]). */
    val neighbors = mutableSetOf<String>()

    // Neighbors learned from packets alone (no accepted beacon
    // yet), node_id -> last-heard time on the presence clock,
    // longest-silent first. Bounded and expiring (see
    // MAX_HEARD_NEIGHBORS); an accepted beacon moves the neighbor
    // under the presence table's own expiry and drops it here.
    private val heardNeighbors = LinkedHashMap<String, Long>()

    /** Ed25519 public keys (hex) of official channels this node trusts. Configured out of band — the protocol does not decide on its own whom to trust. Seeded by the `trustedOfficialKeys` constructor option. */
    val trustedOfficialKeys: MutableSet<String> =
        trustedOfficialKeys.map { it.toHex() }.toMutableSet()

    val store: PacketStore = store ?: PacketStore(
        maxAgeSeconds = storeMaxAgeSeconds ?: DEFAULT_MAX_AGE_SECONDS,
        maxPackets = maxPending ?: DEFAULT_MAX_PACKETS,
    )

    // The one node lock, shared with the router (see the file
    // header). Re-entrant, and a ReentrantLock rather than a monitor
    // because `emitOutsideLock` must drop every hold this thread has
    // on it around a transport call and restore them after — a
    // monitor cannot be released that way.
    private val lock = ReentrantLock()

    // Deliveries recorded but not yet announced to `onMessage`, in
    // the order they were recorded. A delivery appends here inside
    // the same critical section that writes the inbox, so queue
    // order is inbox order even with several radio threads
    // delivering at once; the callbacks themselves run later, under
    // no lock (see `drainCallbacks`). Guarded by its own small
    // monitor, never the node lock: the drainer must be able to take
    // the next packet without waiting for a receive, and a receive
    // must never wait for a callback. The monitor is only ever held
    // to move a packet or the drainer flag — never across a callback
    // and never while taking the node lock — so the one nesting that
    // exists (node lock, then this monitor, at delivery) cannot
    // invert. Unbounded on purpose: a cap would have to drop a
    // notification the inbox caps promise is always fired (see
    // MAX_INBOX_MESSAGES), so an application that parks its callback
    // forever while frames keep arriving grows this queue — the
    // honest limit of notifying exactly once without backpressure
    // on routing. Deliveries are still rate-limited per origin
    // before they reach it.
    private val callbackQueue = ArrayDeque<QueuedDelivery>()
    private val callbackQueueLock = Any()

    /** One recorded delivery awaiting its callback. [ready] turns
     * true when the cascade that recorded it ends; the drainer only
     * ever takes a ready head, so a delivery is never announced
     * mid-cascade by another thread that happened to finish first,
     * and never overtaken by a later one. Guarded by
     * `callbackQueueLock`. */
    private class QueuedDelivery(val packet: RmpPacket, var ready: Boolean)

    /** One thread's outermost receive cascade on this node: how deep
     * it is, and the deliveries it has recorded, so its end can make
     * exactly those ready. Only that thread ever touches it. */
    private class DeliveryCascade {
        var depth = 0
        val queued = mutableListOf<QueuedDelivery>()
    }

    // The one thread draining `callbackQueue` right now, or null.
    // Guarded by `callbackQueueLock`; see `drainCallbacks` for why
    // there is exactly one drainer rather than one callback per
    // receiving thread.
    private var callbackDrainer: Thread? = null

    // This thread's receive cascade on THIS node, if it is in one
    // (`receive`, or a direct `router.handle`, including the frames
    // a synchronous transport relays straight back in on the same
    // thread). Per thread and per node, because a cascade is a call
    // stack, not node state: another radio thread's cascade ending
    // must not fire this thread's half-routed deliveries, and this
    // thread being deep in a neighbor's cascade says nothing about
    // this node. A cascade's deliveries become ready only when its
    // outermost call ends (see `inDeliveryCascade`).
    private val deliveryCascade = ThreadLocal<DeliveryCascade>()

    // X25519 public keys learned from beacons and rotation
    // announcements, by node_id: the automatic E2EE key exchange
    // (v0.5). A beacon neighbor's key is removed when the neighbor
    // expires (see pruneNeighbors); a rotation-only key has no
    // neighbor to expire with, so the table is bounded and
    // least-recently learned-or-used first (see MAX_CONTACT_KEYS).
    // Insertion-ordered for oldest-first eviction.
    private val contactKeys = LinkedHashMap<String, ByteArray>()

    /** Learned contact keys currently remembered (diagnostics/tests). */
    internal val contactKeyCount: Int
        get() = lock.withLock { contactKeys.size }

    // Peer-handle bindings (see MAX_PEER_BINDINGS): one entry per
    // (transport index, handle), insertion-ordered for
    // oldest-first eviction. The transport is named by its index
    // in [transports], not by name: two transports could share a
    // name, and the same handle string on two radios is two
    // different peers. Guarded by the node lock.
    private data class PeerBinding(
        val transportIndex: Int,
        val handle: String,
        val nodeId: String,
        val lastSeenMs: Long,
    )

    private val peerBindings = LinkedHashMap<Pair<Int, String>, PeerBinding>()

    /** Peer-handle bindings currently remembered (diagnostics/tests). */
    internal val peerBindingCount: Int
        get() = lock.withLock {
            prunePeerBindingsLocked(presence.now())
            peerBindings.size
        }

    // Counter of the beacons this node sent (starts at 1, strictly
    // increasing; restarts at 1 if the node restarts).
    private var beaconCounter = 0

    /**
     * Why a neighbor's beacons are being rejected for a reason the
     * operator can fix (empty when none). A phone whose clock is
     * more than the 300 s skew guard ahead of this one has every
     * beacon rejected as future-dated: it never appears as a
     * neighbor here, while this phone appears normally on it, so
     * discovery looks one-way with no radio cause. The rejection
     * used to be silent; the warning names the clock skew so the
     * field test records a wrong clock, not a discovery failure.
     * Cleared when that neighbor's beacon is accepted again (the
     * clock was fixed). Inference from the code, not a phone
     * measurement.
     */
    @Volatile
    var lastBeaconWarning: String = ""
        private set
    private var beaconWarningNode: String? = null
    // One stop flag per beaconing generation, captured by its thread
    // (the Python reference does the same with a fresh Event per
    // start). A single shared boolean was a resurrection bug:
    // stopBeaconing() joins for only 2 s, so a thread stuck longer
    // than that inside a radio call (a binder call that ignores the
    // interrupt) outlived the stop -- and the next startBeaconing()
    // reset the shared flag to false, reviving the old thread
    // beside the new one: two beacon streams, the counter advancing
    // twice as fast, duplicate route advertisements and queued
    // retries every round, for the rest of the field test. With a
    // per-generation flag the old thread sees its own flag set and
    // exits after its current round, whatever a later start does.
    // Inference from the code, not a phone measurement.
    private var beaconStop: java.util.concurrent.atomic.AtomicBoolean? = null
    private var beaconThread: Thread? = null

    // Fragments of large packets arriving over LoRa are reassembled
    // here, before the router sees anything, under the
    // `reassembly*` options above.
    private val reassembler = FragmentReassembler(
        maxConcurrent = reassemblyMaxConcurrent ?: DEFAULT_MAX_CONCURRENT,
        maxTotalBytes = reassemblyMaxTotalBytes ?: DEFAULT_MAX_TOTAL_BYTES,
        timeoutMs = reassemblyTimeoutMs ?: DEFAULT_TIMEOUT_MS,
    )

    // ACKs for fragmented packets this node sent reliably: which
    // fragments the receiver confirmed.
    private val ackTracker = AckTracker(maxTracked = maxTrackedPackets)

    /** True when a tracked reliable send has its complete ACK
     * (diagnostics/tests). */
    internal fun trackedAckComplete(packetId: String): Boolean =
        ackTracker.isComplete(packetId)

    // ACK frames already seen, as (packet_id, signed total,
    // bitmap hex, signer pubkey hex) -> the best (highest) TTL at
    // which the ACK was forwarded or remembered here (flood
    // deduplication). A copy at or below that TTL is a duplicate;
    // a strictly higher-TTL copy is forwarded again, because the
    // unsigned TTL lets a deflated-but-not-spent copy arrive
    // first (re-emitted at TTL 2 by anyone who heard the genuine
    // ACK, or delivered by a long honest detour) — marking it
    // plainly seen made the later healthy TTL-5 exact copy read
    // as a duplicate of a frame that only ever went one more hop,
    // so nodes beyond the next hop never got it. The bounded
    // price is at most 4 forwards per frame per node (the TTL 2,
    // 3, 4, 5 staircase), each charged to the control-frame
    // budget; inflating the unsigned TTL straight to 5 in one
    // shot was already possible. The signer is part of the key,
    // so a forged ACK signed with an attacker's own key cannot
    // deduplicate-block the genuine ACK (see handleAck). The
    // signed total is part of it too: the bitmap is
    // ceil(total / 8) bytes, so a genuinely signed partial ACK
    // for total 8 holding fragments 0..4 carries the same single
    // bitmap byte as the complete ACK for total 5 holding 0..4
    // (likewise their empty-bitmap resets). Fragments are
    // unauthenticated and the packet_id and destination travel in
    // cleartext, so anyone can have the destination itself sign
    // that total-8 partial by sending it forged fragments naming
    // the victim's id, and an id is only unique per origin, so a
    // same-id packet of another size reaches the same place
    // honestly too. Without the total, the decoy forwarded first
    // at full TTL was the deduplication entry for the genuine
    // complete ACK at the same TTL, and the sender never
    // confirmed a delivered message.
    private data class SeenAckKey(
        val packetId: String,
        val total: Int,
        val bitmapHex: String,
        val signerPubkeyHex: String,
    )

    private val seenAcks = LinkedHashMap<SeenAckKey, Int>()

    /** The one deduplication key for [ack], for every site that
     * remembers or looks an ACK up (originated and relayed). */
    private fun seenAckKey(ack: Ack): SeenAckKey = SeenAckKey(
        ack.packetId, ack.total, ack.bitmap().toHex(), ack.signerPubkey.toHex(),
    )

    // Fragmented packets already completed and delivered here, as
    // (packet_id, total) -> the SHA-256 of each chunk, in index
    // order. A late duplicate fragment addressed to this node (the
    // sender never saw our "complete" ACK) gets a full ACK back
    // instead of starting a new reassembly — but only when its
    // chunk really is a chunk of the completed packet. The id
    // alone does not prove that: an id is only unique per origin,
    // so another origin's packet reusing it, addressed here, is a
    // different packet. Answering its fragments from this table
    // swallowed them all and signed a complete ACK for a message
    // never delivered (same fragment count), or answered with the
    // wrong total so the sender reported failure for a reachable
    // destination (different count). A fragment with the same id
    // addressed elsewhere is a different packet passing through:
    // it is reassembled and relayed, never answered from this table.
    private val completedFragments = LinkedHashMap<Pair<String, Int>, List<ByteArray>>()

    // Relay fragment repair cache (see MAX_RELAY_REPAIR_PACKETS and
    // `rememberRelayRepair`). The origin is part of the key because
    // a packet_id is only unique per origin; a fragment or an ACK
    // does not carry the origin, so lookups scan the bounded table
    // (at most 32 entries) and the chunk hash or the ACK signer
    // decides which entry, if any, they name. Insertion-ordered:
    // eviction is oldest first, and an existing entry is never
    // refreshed or reset.
    private data class RelayRepairKey(
        val packetId: String,
        val origin: String,
        val destination: String,
        val ttlVersion: Int,
        val total: Int,
    )

    private class RelayRepairEntry(
        /** The verified packet as received, at [ttlVersion]: the
         * only bytes a repair is ever built from, never air bytes. */
        val packet: RmpPacket,
        /** SHA-256 of each upstream chunk, in index order. */
        val chunkHashes: List<ByteArray>,
        val total: Int,
        val destination: String,
        val ttlVersion: Int,
        /** Reassembled encoded packet bytes, for the byte cap. */
        val encodedBytes: Int,
        /** Completion time on the presence monotonic clock. */
        val createdAtMs: Long,
    ) {
        /** Fragment indices the last signed ACK heard for this
         * packet said the destination lacks (see
         * `recordRelayRepairEvidence`); empty until such an ACK
         * arrives, so a duplicate fragment alone repairs nothing. */
        var missing: Set<Int> = emptySet()

        /** Repair emissions so far, per fragment index. */
        val repairCounts = IntArray(total)
    }

    private val relayRepairCache = LinkedHashMap<RelayRepairKey, RelayRepairEntry>()

    // Last bitmap ACKed per (packet_id, total), so a duplicate
    // fragment does not trigger a repeat ACK with the same
    // information. Bounded (see MAX_LAST_ACK_SENT) and dropped on
    // completion: an incomplete packet's reassembly expires, but
    // this entry used to stay for the whole run. Insertion-ordered
    // for oldest-first eviction.
    private val lastAckSent = LinkedHashMap<Pair<String, Int>, Set<Int>>()

    /** Partial-ACK bitmaps currently remembered (diagnostics/tests). */
    internal val lastAckSentCount: Int
        get() = lock.withLock { lastAckSent.size }

    // Fragment return paths for routed ACKs (v0.7, see
    // `rememberBreadcrumb`): (packet_id, destination) -> the
    // neighbor that delivered the completing fragment of the first
    // verified reassembly of that packet. The destination sends
    // each ACK to the neighbor that delivered the triggering
    // fragment, and each relay forwards it to its breadcrumb
    // neighbor, so an ACK travels back along the fragments' actual
    // path instead of flooding.
    private val ackBreadcrumbs = LinkedHashMap<Pair<String, String>, String>()

    // Packets this node originated (see `noteSent`), as packet_id
    // -> the destinations they were sent to: an ACK signed by one
    // of those destinations ends here, even a late one for a
    // best-effort packet with no tracker entry — this node is the
    // ACK's final recipient, so it must not forward it onward. The
    // destination matters: an id is only unique per origin, so an
    // ACK for the same id signed by another destination answers
    // another origin's packet and must be relayed, not eaten here.
    private val sentPacketIds = LinkedHashMap<String, MutableSet<String>>()

    /** Originated packets currently remembered (diagnostics/tests). */
    internal val sentPacketCount: Int
        get() = lock.withLock { sentPacketIds.size }

    // Key rotations and revocations this node knows about (v0.7, see
    // Rotation.kt): which old addresses moved where, and which keys
    // are dead. A node that never hears a rotation keeps using the
    // old address — which still works, because the rotated node keeps
    // it as an alias (see `rotateIdentity`).
    val keyRegistry = KeyRegistry(maxRotations, maxRevocations)

    // True once this node's own identity was revoked (see
    // `revokeSelf`): a revoked node stops sending.
    @Volatile
    private var revokedSelf = false

    // Addresses this node retired by rotation (kept as router
    // aliases, so packets addressed to them are still delivered).
    // Linked: retirement order for the public `oldNodeIds` snapshot.
    private val oldNodeIdsBacking = LinkedHashSet<String>()

    // Rotations this node already announced (its own history, so it
    // can prove the chain if asked).
    private val rotationHistoryBacking = ArrayList<RotationAnnouncement>()

    // Rotation/revocation frames already seen, as
    // (old_node_id, new_node_id) / node_id -> the best (highest)
    // TTL at which the frame was forwarded or remembered here
    // (flood deduplication, like ACKs above, with the same
    // better-TTL exception and the same bounded price: at most 4
    // budget-charged forwards per frame per node, the TTL 2, 3,
    // 4, 5 staircase, when inflating straight to 5 in one shot
    // was already possible). A deflated TTL-2 copy first must not
    // make the healthy TTL-5 exact copy a duplicate, or nodes
    // beyond the next hop never learn the rotation or revocation.
    private val seenRotations = LinkedHashMap<Pair<String, String>, Int>()
    private val seenRevocations = LinkedHashMap<String, Int>()

    // Emission times (presence monotonic clock, millis) of the
    // control frames counted against `controlFrameBudget`,
    // oldest first. Only actual emissions are recorded — a
    // suppressed frame, a duplicate, or a frame whose TTL is
    // spent records nothing, so suppression never extends its
    // own window. Bounded by the budget itself: entries older
    // than the window are pruned on every attempt.
    private val controlFrameEmissions = ArrayDeque<Long>()

    // Emission times of the triggered route-update frames counted
    // against `triggeredRouteBudget`, oldest first, and the same
    // times split per destination for
    // MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION. Only frames
    // actually emitted are recorded, in either: a suppressed frame
    // counts for nobody, so suppression never extends its own
    // window and a destination whose frame lost the aggregate race
    // keeps its full per-destination allowance. The map is bounded
    // by construction — only emitted entries are recorded, at most
    // MAX_ROUTES_PER_UPDATE destinations per budgeted frame — and
    // expired times (and emptied destinations) are pruned on every
    // triggered attempt.
    private val triggeredRouteEmissions = ArrayDeque<Long>()
    private val triggeredRouteEmissionsByDestination =
        HashMap<String, ArrayDeque<Long>>()

    /** Drop emission times the sliding window has moved past.
     * Shared by the control and triggered-route budgets, which
     * slide over the same `controlFrameWindowMs`. Caller holds
     * the lock. */
    private fun pruneEmissionWindow(emissions: ArrayDeque<Long>, now: Long) {
        while (emissions.isNotEmpty() &&
            now - emissions.first() >= controlFrameWindowMs
        ) {
            emissions.removeFirst()
        }
    }

    /**
     * Charge one attacker-triggerable control-frame emission
     * against the global budget (see
     * [DEFAULT_CONTROL_FRAME_BUDGET]). Returns true when the
     * caller may emit — the emission is then counted, once for
     * the one logical frame however many transports carry it
     * (a unicast attempt with a flood fallback is still one).
     * Returns false when the sliding window already holds
     * `controlFrameBudget` emissions: the caller must emit
     * nothing and leave no state that blocks a later retry —
     * no last-ACK bitmap update, no seen-set entry — so the
     * same trigger can succeed once the window slides past the
     * oldest emission. Local application of a rotation or
     * revocation is never gated by this; only its forwarding
     * is.
     */
    private fun tryConsumeControlFrameBudget(): Boolean =
        lock.withLock {
            val now = presence.now()
            pruneEmissionWindow(controlFrameEmissions, now)
            if (controlFrameEmissions.size >= controlFrameBudget) {
                false
            } else {
                controlFrameEmissions.addLast(now)
                true
            }
        }

    // The per-origin rate limiter (SPEC section 4.5): the
    // injected one, or the node's own built from the
    // `rateLimit*` options above. Kept on the node (the router
    // holds the same object) so the effective parameters are
    // readable through the `rateLimit*` properties.
    val rateLimiter: RateLimiter = rateLimiter ?: RateLimiter(
        maxPackets = rateLimitPackets ?: DEFAULT_MAX_PACKETS_PER_ORIGIN,
        windowMs = rateLimitWindowMs ?: DEFAULT_RATE_WINDOW_MS,
        blockMs = rateLimitBlockMs ?: DEFAULT_RATE_BLOCK_MS,
        maxTrackedSenders = rateLimitMaxTrackedOrigins
            ?: DEFAULT_MAX_TRACKED_SENDERS,
    )

    val router = Router(
        nodeId = nodeId,
        deliverFn = ::deliver,
        transmitFn = ::transmit,
        store = this.store,
        rateLimiter = this.rateLimiter,
        maxSeenPackets = maxSeenPackets,
        lock = lock,
        inCascade = { block -> inDeliveryCascade(block) },
    )

    // Distance-vector routes (v0.7, see Routing.kt): destination ->
    // next hop, sequence number, metric. A unicast packet with a
    // known route is sent to its next hop instead of flooded;
    // without a route it floods as before.
    val routes = routeTable ?: RouteTable(
        nodeId,
        expiryMs = routeExpiryMs ?: DEFAULT_ROUTE_EXPIRY_MS,
        maxRoutes = maxRoutes ?: DEFAULT_MAX_ROUTES,
        maxSeenDestinations =
            maxSeenDestinations ?: DEFAULT_MAX_SEEN_DESTINATIONS,
    )

    /**
     * Transports that failed to start, as "name: reason" — empty when
     * every transport started. A node with one failed transport and
     * one working transport still runs, degraded on the working one
     * (see init); the caller must surface this, never hide it. This
     * is the construction-time snapshot: a transport that retries
     * its failed start ([RmpTransport.retriesFailedStart]) may
     * recover later, and the caller clears its warning then.
     */
    val transportStartFailures: List<String>

    init {
        // Wire every transport's onReceive to receive(): a frame that
        // arrives on any radio is handed to this node. The
        // sender-aware start reports who sent each frame when the
        // transport knows it (v0.7, routed ACKs): a node_id from a
        // transport that knows identities, an opaque peer handle
        // from a real radio (resolved through the binding table,
        // see `receiveFromTransport`), or null from a transport
        // that cannot report senders — ACKs flood there.
        //
        // One transport failing to start must not kill the others:
        // on a phone whose BLE cannot advertise (a permanent hardware
        // limit on some cheap phones) or with Bluetooth off, the
        // all-or-nothing start left Wi-Fi Direct — the only unicast
        // radio in the Android build — never even attempted, and the
        // whole mesh failed on a phone that could still have carried
        // messages. So a failed transport is recorded in
        // [transportStartFailures] and the node runs degraded on the
        // survivors; construction throws only when every transport
        // failed (a node with no radio at all is not a mesh node).
        val failures = mutableListOf<String>()
        var started = 0
        var firstFailure: Exception? = null
        for ((index, transport) in transports.withIndex()) {
            try {
                transport.startWithSender { raw, from ->
                    if (transport.reportsPeerHandles) {
                        receiveFromTransport(index, raw, from)
                    } else {
                        receive(raw, from)
                    }
                }
                started += 1
            } catch (e: Exception) {
                if (firstFailure == null) firstFailure = e
                failures += "${transport.name}: ${e.message ?: e.toString()}"
                // A transport that threw may be half-started; make
                // sure it is fully stopped so it cannot deliver
                // frames into a node that believes it is down —
                // unless it retries its failed start itself: that
                // transport is armed, not half-started, and stopping
                // it here disarmed the retry, so a radio down at
                // first start (Bluetooth off, a permission denied)
                // stayed down after the cause was fixed and only
                // STOP/START — erasing queued messages — brought it
                // back. It stays armed beside the surviving radio;
                // node.stop() (or the caller abandoning the node)
                // still stops it for good.
                if (!transport.retriesFailedStart) {
                    runCatching { transport.stop() }
                }
            }
        }
        transportStartFailures = failures
        if (transports.isNotEmpty() && started == 0) {
            throw IllegalStateException(
                "No transport could start: ${failures.joinToString("; ")}",
                firstFailure,
            )
        }
    }

    /** Stop beaconing and stop every transport. Safe to call twice. */
    fun stop() {
        stopBeaconing()
        for (transport in transports) {
            try {
                transport.stop()
            } catch (e: Exception) {
                // A failing transport must not stop the others.
            }
        }
    }

    // -- identity ---------------------------------------------------------

    /** Follow the rotation chain from `nodeId` to the current address (v0.7, see `Rotation.kt`). Returns `nodeId` unchanged when no rotation is known — including for the broadcast destination `"*"`. */
    fun resolve(nodeId: String): String = keyRegistry.resolve(nodeId)

    /** The nodeId [oldNodeId] rotated to, or null when unknown (mirrors the Rust node's `rotation_for`). One hop only — [resolve] follows the whole chain. */
    fun rotationFor(oldNodeId: String): String? = keyRegistry.rotationFor(oldNodeId)

    /** True once this node's own identity was revoked: it stops sending, and there is no un-revoke (mirrors the Rust node's `is_revoked_self`). */
    val isRevokedSelf: Boolean get() = revokedSelf

    /** Addresses this node retired by rotation, oldest first, kept as delivery aliases (mirrors the Rust node's `old_node_ids`). A snapshot: mutating it changes nothing. */
    val oldNodeIds: List<String>
        get() = lock.withLock { oldNodeIdsBacking.toList() }

    /** Rotations this node already announced, oldest first (mirrors the Rust node's `rotation_history`). A snapshot. */
    val rotationHistory: List<RotationAnnouncement>
        get() = lock.withLock { rotationHistoryBacking.toList() }

    /**
     * Retire this node's key and move to a fresh one (v0.7, SPEC
     * section 4.6). Generates a new identity, announces the move —
     * signed with the OLD key, so anyone can verify the old owner
     * authorized it — and switches to the new key. The announcement
     * also carries the new X25519 key, so peers encrypt to it at
     * once. The old address stays valid as a router alias, so packets
     * addressed to it are still delivered, and the beacon counter
     * restarts at 1 (the new identity announces itself like a
     * restarted node). Returns the announcement that was broadcast.
     */
    fun rotateIdentity(): RotationAnnouncement {
        lock.withLock {
            check(!revokedSelf) { "cannot rotate a revoked identity" }
            val oldIdentity = identity
            val newIdentity = Identity.generate(oldIdentity.name)
            val announcement = RotationAnnouncement.create(oldIdentity, newIdentity)
            check(keyRegistry.applyRotation(announcement) == "applied") {
                "own rotation was rejected by the registry"
            }
            oldNodeIdsBacking.add(oldIdentity.nodeId)
            // The retired address is still this node, never a neighbor.
            neighbors.remove(oldIdentity.nodeId)
            heardNeighbors.remove(oldIdentity.nodeId)
            presence.remove(oldIdentity.nodeId)
            contactKeys.remove(oldIdentity.nodeId)
            removePeerBindingsFor(oldIdentity.nodeId)
            router.addAlias(oldIdentity.nodeId)
            identity = newIdentity
            router.nodeId = newIdentity.nodeId
            // The route table moves to the new address too (see
            // `RouteTable.reidentify`).
            routes.reidentify(newIdentity.nodeId)
            // With an identityPath, the file must name the CURRENT
            // identity: saved before the announcement goes out, so a
            // restart after a crash here comes back as the new
            // address instead of resurrecting the retired key the
            // announcement just told peers to stop using (the alias
            // itself is not persisted, as in the JavaScript/Rust
            // nodes). A save failure throws with the rotation
            // applied locally but not yet announced; the caller
            // decides whether to retry by re-beaconing from the new
            // identity. Without this, MeshService loaded identity.pem
            // at start but a rotation never reached the file, so
            // STOP/START silently undid it.
            identityPath?.let { newIdentity.save(it) }
            beaconCounter = 0
            rotationHistoryBacking.add(announcement)
            // Originated here at full TTL: remembered at that TTL,
            // so a returning copy never re-forwards.
            rememberRotation(
                announcement.oldNodeId to announcement.newNodeId,
                announcement.ttl,
            )
            broadcastRaw(announcement.toBytes())
            return announcement
        }
    }

    /**
     * Revoke this node's own key (v0.7, SPEC section 4.6). Broadcasts
     * a self-signed revocation ("this key must stop working") and
     * stops sending: after this, [sendText] and friends refuse, and
     * other nodes drop this node's packets. A revocation is permanent
     * — there is no un-revoke. Returns the revocation that was
     * broadcast.
     */
    fun revokeSelf(reason: String = "compromised"): Revocation {
        lock.withLock {
            check(!revokedSelf) { "identity already revoked" }
            val revocation = Revocation.create(identity, identity.publicKeyBytes, reason)
            check(keyRegistry.applyRevocation(revocation) == "applied") {
                "own revocation was rejected by the registry"
            }
            trustedOfficialKeys.remove(identity.publicKeyBytes.toHex())
            revokedSelf = true
            // Originated here at full TTL (see rotateIdentity).
            rememberRevocation(revocation.nodeId, revocation.ttl)
            broadcastRaw(revocation.toBytes())
            return revocation
        }
    }

    /**
     * Revoke another node's key with this node's signature (the
     * official-channel path of v0.7, SPEC section 4.6). The frame
     * counts only at nodes that trust this key as an official key;
     * elsewhere it is an untrusted revoker's frame and is ignored.
     * Applied locally too — an official does not keep hearing a key
     * it just revoked. Revoking this node's own key is [revokeSelf].
     * Returns the revocation that was broadcast. Mirrors
     * `revoke_other`/`revokeOther` in the Python, JavaScript and
     * Rust nodes.
     */
    fun revokeOther(
        revokedPubkey: ByteArray,
        reason: String = "revoked by official",
    ): Revocation {
        if (revokedPubkey.contentEquals(identity.publicKeyBytes)) {
            return revokeSelf(reason)
        }
        lock.withLock {
            check(!revokedSelf) { "cannot send: this identity was revoked" }
            val revocation = Revocation.create(identity, revokedPubkey, reason)
            // Locally this node's own signature is trusted by
            // definition.
            val trusted = trustedOfficialKeyBytes() + identity.publicKeyBytes
            val result = keyRegistry.applyRevocation(revocation, trusted)
            check(result == "applied" || result == "duplicate") {
                "own revocation was rejected by the registry"
            }
            if (result == "applied") {
                neighbors.remove(revocation.nodeId)
                heardNeighbors.remove(revocation.nodeId)
                contactKeys.remove(revocation.nodeId)
                presence.remove(revocation.nodeId)
                removePeerBindingsFor(revocation.nodeId)
                // Routes via the revoked node are dropped silently,
                // as when a revocation arrives from the mesh.
                routes.removeVia(revocation.nodeId)
                trustedOfficialKeys.remove(revokedPubkey.toHex())
            }
            // Originated here at full TTL (see rotateIdentity).
            rememberRevocation(revocation.nodeId, revocation.ttl)
            broadcastRaw(revocation.toBytes())
            return revocation
        }
    }

    /**
     * Block `nodeId` on this node only (v0.7, SPEC section 4.6). A
     * local trust decision — no signature, no broadcast: this node
     * drops the node's packets and forgets it as a neighbor, but
     * nobody else is told. Returns true when newly blocked.
     */
    fun revokeLocal(nodeId: String, reason: String = "blocked"): Boolean {
        lock.withLock {
            val blocked = keyRegistry.revokeLocal(nodeId, reason)
            if (blocked) {
                neighbors.remove(nodeId)
                heardNeighbors.remove(nodeId)
                contactKeys.remove(nodeId)
                presence.remove(nodeId)
                removePeerBindingsFor(nodeId)
                // Routes via the blocked node are dropped silently
                // (a local decision: no retraction is advertised).
                routes.removeVia(nodeId)
            }
            return blocked
        }
    }

    /** True when [nodeId] is dead here: signed revocation, local block, or it rotated into a revoked id. A revoked id never comes back. */
    fun isRevoked(nodeId: String): Boolean = keyRegistry.isRevoked(nodeId)

    /** The signed revocation that killed [nodeId], or null when it is not revoked that way (a local block has none; mirrors the Rust node's `revocation_for`). */
    fun revocationFor(nodeId: String): Revocation? = keyRegistry.revocationFor(nodeId)

    /**
     * Fraction of [nodeId]'s beacons received over the last
     * LINK_QUALITY_WINDOW expected beacons (1.0 = every beacon
     * arrived), or null when the neighbor is unknown. A fresh
     * neighbor measures 1.0: a new link is assumed good until
     * proven otherwise (see Presence.kt).
     */
    fun linkQuality(nodeId: String): Double? = presence.linkQuality(nodeId)

    /**
     * The live route to [destination], or null when unknown,
     * expired, or the destination is this node itself (mirrors
     * the Rust node's `route_to`). The destination follows the
     * rotation chain first (SPEC section 4.6): a retired address
     * uses the route to the current one. Broadcasts never route,
     * so the broadcast destination returns null.
     */
    fun routeTo(destination: String): Route? {
        if (destination == BROADCAST_DESTINATION) return null
        return routeToInternal(destination)
    }

    /**
     * All live routes, sorted by destination (mirrors the Rust
     * node's `routes`; named [allRoutes] here because [routes] is
     * the route table itself). Expired routes are pruned first,
     * silently — no retraction is advertised. The returned list is
     * a snapshot. An empty list means unicast floods.
     */
    fun allRoutes(): List<Route> = routes.allRoutes()

    /**
     * This node's router sequence number, advertised with its own
     * route at metric 0 (mirrors the Rust node's `own_seqno`). It
     * starts at 1 and changes only when the origin must override
     * stale information about itself (SPEC section 4.7) — never
     * periodically — so a peer's route to this node carries exactly
     * this value.
     */
    val ownSeqno: Int get() = routes.ownSeqno

    /**
     * Live beacon neighbors, sorted by nodeId (mirrors the Rust
     * node's `neighbors`; named [neighborInfos] here because
     * [neighbors] is the heard-from set). Expired neighbors are
     * pruned first — with the same key/route cleanup and
     * retractions as [pruneNeighbors] — so a neighbor silent past
     * the expiry horizon is never listed as current. The returned
     * list and its entries are snapshot copies. Neighbors heard
     * from packets alone (no accepted beacon yet) are not listed;
     * they are in [heardNeighbors].
     */
    fun neighborInfos(): List<NeighborInfo> {
        pruneNeighbors()
        return presence.all()
            .sortedBy { it.nodeId }
            .map { it.copy(encryptionPubkey = it.encryptionPubkey.copyOf()) }
    }

    /**
     * Node ids heard from directly by packet alone (no accepted
     * beacon yet), sorted — mirrors the JavaScript node's
     * `heardNeighbors` and the Rust node's `heard_neighbors`.
     * Expired entries are pruned first, as in [neighborInfos], so a
     * sender silent past the horizon is never listed as current.
     * Beacon neighbors are not listed here; they are in
     * [neighborInfos]. A snapshot. (The plain [neighbors] set mixes
     * both kinds and prunes nothing, so it can list a long-gone
     * peer.)
     */
    fun heardNeighbors(): List<String> {
        pruneNeighbors()
        return lock.withLock { heardNeighbors.keys.sorted() }
    }

    private fun officialKeyHex(pubkey: ByteArray): String {
        // The raw 32-byte Ed25519 public key, as the Rust node's
        // [u8; 32] parameter enforces by type. Returns hex, the
        // set's storage form.
        require(pubkey.size == 32) {
            "official key must be the raw 32-byte Ed25519 public key"
        }
        return pubkey.toHex()
    }

    /**
     * Trust an official key (raw Ed25519 public key), configured
     * out of band: its announcements are delivered as official
     * here, its revocations count, and if it rotates, the trust
     * moves to the new key when the announcement arrives.
     * Idempotent, like the Rust node.
     */
    fun trustOfficialKey(pubkey: ByteArray) {
        lock.withLock { trustedOfficialKeys.add(officialKeyHex(pubkey)) }
    }

    /** Stop trusting an official key locally. Removing a key that was never trusted is harmless. */
    fun removeTrustedOfficialKey(pubkey: ByteArray) {
        lock.withLock { trustedOfficialKeys.remove(officialKeyHex(pubkey)) }
    }

    /** True when [pubkey] is a trusted official key here. */
    fun isTrustedOfficial(pubkey: ByteArray): Boolean =
        officialKeyHex(pubkey) in trustedOfficialKeys

    /**
     * Every trusted official key, sorted, as raw 32-byte keys
     * (mirrors the Rust node's `trusted_official_keys` query; the
     * set holds hex, so this is the raw-key snapshot — mutating
     * it changes nothing). Rotation moves trust to the new key,
     * revocation removes it.
     */
    fun allTrustedOfficialKeys(): List<ByteArray> =
        lock.withLock {
            trustedOfficialKeys.sorted().map { it.hexToBytes() }
        }

    // -- sending (application) ------------------------------------------------

    /**
     * The cheap half of the send-size gate: refuse, before anything
     * is encrypted, copied or signed, a message whose caller-supplied
     * text ALONE is already past [cap]. The measure is the sum of
     * [String.length] -- UTF-16 units, read in O(1) per string --
     * and it is a true lower bound on the encoded CBOR packet, so it
     * can never refuse a deliverable message: a valid character is
     * at least as many UTF-8 bytes as UTF-16 units (1 unit is 1-3
     * bytes, a surrogate pair is 2 units and 4 bytes), a lone
     * surrogate encodes as the one-byte replacement the platform
     * UTF-8 encoder writes for it -- exactly its one unit, never
     * less -- an encrypted text rides as ciphertext no shorter than
     * its plaintext, and the packet around the text only adds bytes.
     * What passes here can still be past the cap once encoded
     * (multibyte text, headers); [createPacket] judges that exactly.
     * The refusal names the at-least size and the cap, and never
     * echoes the text.
     */
    private fun requireSendTextWithinCap(cap: Int, vararg texts: String) {
        val atLeast = texts.sumOf { it.length.toLong() }
        if (atLeast > cap) {
            throw IllegalArgumentException(
                "packet too large to send: at least $atLeast bytes encoded, " +
                    "at most $cap bytes",
            )
        }
    }

    /** The exact half of the send-size gate, on an encoded size. */
    private fun requireEncodedWithinCap(encodedBytes: Int, cap: Int) {
        if (encodedBytes > cap) {
            throw IllegalArgumentException(
                "packet too large to send: $encodedBytes bytes encoded, " +
                    "at most $cap bytes",
            )
        }
    }

    private fun createPacket(
        type: PacketType,
        destination: String,
        payload: Map<String, JsonValue>,
        cap: Int = MAX_PACKET_BYTES,
    ): RmpPacket {
        // A revoked node cannot send (see `revokeSelf`). The
        // destination follows the rotation chain first (v0.7): a
        // message to an old address goes to the current one.
        check(!revokedSelf) { "cannot send: this identity was revoked" }
        // The TTL hash-chain seed is drawn before signing: at TTL 5
        // the ttl_proof is the seed, and the packet_id the signature
        // covers is its commitment step^6(seed), derived by the
        // constructor from the proof.
        val seed = ByteArray(TTL_PROOF_BYTES).also {
            java.security.SecureRandom().nextBytes(it)
        }
        val packet = RmpPacket(
            type = type,
            origin = nodeId,
            originPubkey = identity.publicKeyBytes,
            destination = keyRegistry.resolve(destination),
            payload = payload,
            ttlProof = seed,
        )
        // The exact send-size gate, before signing: the encoded CBOR
        // packet -- the compact encoding every transport falls back
        // to, never larger than the JSON spelling here -- measured
        // with a full-size (64-byte) placeholder signature, exactly
        // as Beacon.create fits its frame. The default cap is the
        // receiver cap (SPEC 2.2, MAX_PACKET_BYTES), profile-
        // independent: a packet every receiver must drop unread is
        // refused here with its size and the cap, instead of being
        // signed, transmitted into the void or stored until expiry
        // as if it might still deliver. Never truncated, and nothing
        // is stored or marked seen on a refusal -- this runs before
        // `send`. A reliable LoRa send passes the smaller fragmented
        // cap (see sendTextReliable). Exactly the cap is accepted:
        // the receiver refuses only past it.
        requireEncodedWithinCap(packet.copy(signature = ByteArray(64)).toCbor().size, cap)
        return packet.sign { identity.sign(it) }
    }

    /**
     * Originate a packet: mark it seen (so it is not reprocessed
     * when it comes back through the mesh) and transmit it.
     *
     * When nobody at all was reached (no neighbor in range, every
     * radio refused the frame), the packet is stored for
     * store-and-forward (SPEC section 4.3) instead of vanishing:
     * the origin is the one node that knows for certain the message
     * went nowhere, and a relay can only store what it heard. The
     * stored copy is retried when the destination (or, for a
     * broadcast/SOS, any neighbor) appears. When at least one
     * neighbor was reached the origin does NOT store: the relay
     * that heard it owns the retry, and an origin copy would linger
     * in the queue long after delivery, evicting packets that
     * still need it.
     */
    private fun send(packet: RmpPacket): Set<String> {
        noteSent(packet.packetId, packet.destination)
        router.markSeen(packet.packetId)
        val reached = transmit(packet)
        if (reached.isEmpty()) {
            store.add(packet)
        }
        return reached
    }

    /** Remember that this node originated `packetId` for
     * `destination` (v0.7, routed ACKs — see `handleAck`): an ACK
     * signed by that destination for a packet this node sent ends
     * here, even when the packet was sent best-effort and has no
     * tracker entry. Without this, the origin would forward its own
     * packets' ACKs onward like a relay — the ACK would flood the
     * neighborhood again after already arriving. The destination is
     * remembered with the id because an id is only unique per
     * origin: an ACK for the same id signed by a different
     * destination answers another origin's packet, and eating it
     * here would leave that sender reporting failure for a
     * delivered message. Bounded (oldest entries evicted first); a
     * forgotten packet only means a very late ACK is forwarded
     * once, which is harmless. */
    private fun noteSent(packetId: String, destination: String) {
        lock.withLock {
            sentPacketIds.getOrPut(packetId) { HashSet() }.add(destination)
            while (sentPacketIds.size > maxSentPackets) {
                sentPacketIds.remove(sentPacketIds.keys.first())
            }
        }
    }

    private fun textPayload(text: String, encryptTo: ByteArray?): Map<String, JsonValue> {
        if (encryptTo != null) {
            val envelope = Crypto.encryptFor(encryptTo, text.toByteArray(Charsets.UTF_8))
            return linkedMapOf<String, JsonValue>(
                "encrypted" to true,
                "ephemeral_pubkey" to envelope.ephemeralPubkey.toBase64(),
                "nonce" to envelope.nonce.toBase64(),
                "ciphertext" to envelope.ciphertext.toBase64(),
            )
        }
        return linkedMapOf("encrypted" to false, "text" to text)
    }

    /**
     * The X25519 key to encrypt a message to `destination` with. An
     * explicit key (out-of-band exchange, v0.1) always wins. When none
     * is given, the key learned from the destination's beacon is used
     * (automatic E2EE, v0.5). The destination follows the rotation
     * chain first (v0.7): a key learned under an old address still
     * encrypts for the current one. Returns null when no key is
     * known: the message then travels readable (signed, but not
     * confidential).
     */
    private fun encryptionKeyFor(destination: String, encryptTo: ByteArray?): ByteArray? =
        encryptTo ?: lock.withLock {
            val resolved = keyRegistry.resolve(destination)
            val key = contactKeys.remove(resolved)
            if (key != null) {
                // Using a key refreshes its place, so a distant
                // contact this node actually writes to is not the
                // one a rotation flood evicts (see MAX_CONTACT_KEYS).
                contactKeys[resolved] = key
            }
            key
        }

    /**
     * Remember a learned X25519 key (bounded, see [MAX_CONTACT_KEYS]).
     * Learning a key again -- a neighbor's next beacon round --
     * refreshes its place. Past the cap the least recently
     * learned-or-used key that is not a current beacon neighbor's is
     * forgotten first: evicting a neighbor in range would silently
     * downgrade its next message to plaintext, and a rotation flood
     * must not be able to do that. Only when every remembered key
     * belongs to a current neighbor (a cap smaller than the neighbor
     * table) is the oldest of those forgotten; its next beacon
     * re-teaches it. Caller holds the node lock (receive does).
     */
    private fun rememberContactKey(nodeId: String, key: ByteArray) {
        contactKeys.remove(nodeId)
        contactKeys[nodeId] = key
        while (contactKeys.size > maxContactKeys) {
            val victim = contactKeys.keys.firstOrNull { it !in presence }
                ?: contactKeys.keys.first()
            contactKeys.remove(victim)
        }
    }

    /**
     * Send a text message to a node (best-effort: no ACK, no
     * retransmission — see [sendTextReliable] for the reliable variant).
     * Encrypts automatically when the destination's key was learned
     * from its beacon and no explicit key is given.
     */
    fun sendText(destination: String, text: String, encryptTo: ByteArray? = null): RmpPacket {
        requireUnicastDestination(destination)
        requireSendTextWithinCap(MAX_PACKET_BYTES, text)
        val payload = textPayload(text, encryptionKeyFor(destination, encryptTo))
        val packet = createPacket(PacketType.TEXT, destination, payload)
        send(packet)
        return packet
    }

    /**
     * Send a text message with ACK and retransmission (v0.4, SPEC
     * section 6.6). Returns `(packet, result)`. Only fragmented
     * unicast packets over a LoRa-like transport take the reliable
     * path; anything else is sent best-effort exactly like [sendText],
     * and the result says so.
     */
    fun sendTextReliable(
        destination: String,
        text: String,
        encryptTo: ByteArray? = null,
        maxAttempts: Int = DEFAULT_MAX_ATTEMPTS,
        ackWaitS: Double = DEFAULT_ACK_WAIT_S,
    ): Pair<RmpPacket, DeliveryResult> {
        requireUnicastDestination(destination)
        // The cap this send will actually meet in `sendReliable`,
        // judged before encrypting or signing. That path fragments
        // only when a LoRa-like transport exists AND the packet does
        // not fit one of its frames -- and a packet that fits one
        // such frame is at most MAX_FRAGMENT_BYTES bytes, far inside
        // the fragmented cap, so with a LoRa-like transport present
        // the fragmented cap refuses exactly the packets the
        // fragmented path would refuse and no single-frame packet.
        // Without one the send is best-effort under the receiver cap,
        // like `sendText`. A LoRa frame smaller than the default may
        // still carry less than the fragmented cap; `fragmentBytes`
        // refuses that inside the cap, before anything is marked.
        val cap = if (transports.any { it.maxPayloadBytes <= MAX_FRAGMENT_BYTES }) {
            MAX_FRAGMENTED_PACKET_BYTES
        } else {
            MAX_PACKET_BYTES
        }
        requireSendTextWithinCap(cap, text)
        val payload = textPayload(text, encryptionKeyFor(destination, encryptTo))
        val packet = createPacket(PacketType.TEXT, destination, payload, cap)
        return packet to sendReliable(packet, maxAttempts = maxAttempts, ackWaitS = ackWaitS)
    }

    /**
     * Reliably send an already built (signed) packet. The tracker
     * entry is created *before* the first transmission: ACKs can
     * arrive while the sender is still transmitting.
     */
    fun sendReliable(
        packet: RmpPacket,
        maxAttempts: Int = DEFAULT_MAX_ATTEMPTS,
        ackWaitS: Double = DEFAULT_ACK_WAIT_S,
    ): DeliveryResult {
        val lora = transports.firstOrNull { it.maxPayloadBytes <= MAX_FRAGMENT_BYTES }
        // A hand-built packet meets the same gate an originated one
        // met in `createPacket`, on the exact frame that carries it
        // whole: the receiver cap when no LoRa-like transport takes
        // it, the fragmented cap when it actually fragments below.
        // There is no cheap text pre-check here -- the packet is
        // already built and signed, and its payload strings are not
        // its encoded size (an encrypted text is base64 in the
        // payload and raw bytes on the wire, so a length sum could
        // refuse a deliverable packet). One spelling judges it,
        // before anything is stored, marked seen or tracked -- and
        // it is the FAITHFUL spelling, never the CBOR form alone
        // (see `faithfulFrame`): a hand-built packet carrying a
        // signed extra field used to track fragments of a CBOR
        // frame that dropped it, which the destination had to
        // reject whole, then queue the same impossibility. It
        // fragments its JSON spelling instead, as the Rust node
        // does. A packet no spelling carries whole -- a free-form
        // packet_id is not the hash-chain commitment, so no decoder
        // accepts it; raw bytes in the payload have no signing form
        // -- is refused plainly here, not transmitted to nobody and
        // queued to be retried until expiry. Size is judged below
        // on that same frame, so a faithful packet past a cap is
        // still refused with its size and the cap named.
        val encoded = faithfulFrame(packet)
            ?: throw IllegalArgumentException(
                "packet has no wire spelling that carries it whole; nothing was sent",
            )
        // The fragment header carries the packet_id and destination
        // as raw bytes, so both must be in canonical hex form to
        // fragment at all. A packet that cannot -- a free-form
        // destination still has a faithful JSON spelling -- goes
        // best-effort at the receiver's bound, never fragmented
        // under a header that names some other packet.
        val fragmentable = PACKET_ID_REGEX.matches(packet.packetId) &&
            (packet.destination == BROADCAST_DESTINATION ||
                UNICAST_DESTINATION_REGEX.matches(packet.destination))
        if (lora == null || !fragmentable) {
            requireEncodedWithinCap(encoded.size, MAX_PACKET_BYTES)
            send(packet)
            return DeliveryResult(
                packet.packetId, false, 0, 0,
                note = if (lora == null) {
                    "no LoRa transport: sent best-effort, delivery unknown"
                } else {
                    "packet_id or destination is not canonical hex: " +
                        "sent best-effort, delivery unknown"
                },
            )
        }
        if (!needsFragmentation(encoded, lora.maxPayloadBytes)) {
            send(packet)
            return DeliveryResult(
                packet.packetId, false, 0, 0,
                note = "packet fits one LoRa frame: sent best-effort, delivery unknown",
            )
        }
        // The fragmented path, actually taken: past what 128
        // fragments carry the refusal is the send gate's (size and
        // cap), early and clear, not a fragment count discovered
        // after copying. `fragmentBytes` holds the same cap for
        // every other caller.
        requireEncodedWithinCap(encoded.size, MAX_FRAGMENTED_PACKET_BYTES)
        val fragments = fragmentBytes(encoded, packet.packetId, lora.maxPayloadBytes, destination = packet.destination, ttl = packet.ttl)
        val total = fragments.size
        // The reliable LoRa path originates the packet here, not via
        // `send`: note it as sent (see `noteSent`), so ACKs for it
        // end here even after the tracker entry is forgotten.
        noteSent(packet.packetId, packet.destination)
        router.markSeen(packet.packetId)
        // The destination is recorded so the tracker can authenticate
        // the ACKs (v0.7): only the destination's signature counts.
        ackTracker.expect(packet.packetId, total, packet.destination)
        var fragmentsSent = 0
        var attemptsUsed = 0
        try {
            for (attempt in 1..maxAttempts) {
                // A complete ACK may have arrived during the wait
                // after the last round: this round transmits
                // nothing, so it is not an attempt.
                if (ackTracker.isComplete(packet.packetId)) break
                attemptsUsed = attempt
                // An evicted tracker entry also reads as nothing
                // missing, but it is not the stale union below:
                // with no entry no ACK can ever be recorded, so
                // stop here exactly as before instead of
                // retransmitting into a tracker that cannot hear.
                if (packet.packetId !in ackTracker) break
                var missing = ackTracker.missing(packet.packetId)
                if (missing.isEmpty()) {
                    // Every index was confirmed held by some partial
                    // ACK, yet no single complete ACK arrived (SPEC
                    // section 6.6: delivery is that complete ACK,
                    // never the union of partials). The confirmations
                    // are stale: a forged fragment can poison the
                    // destination's reassembly, the destination
                    // discards it and answers with an empty-bitmap
                    // reset, and that one reset can be lost on the
                    // air -- "a lost ACK is harmless" -- after which
                    // the only unconfirmed fragment, resent alone,
                    // completes the union while the destination
                    // holds almost nothing. Clear the confirmations
                    // locally, as the lost reset would have, and
                    // retransmit every fragment: a normal attempt,
                    // still bounded by the same budget, instead of
                    // stopping with attempts unused.
                    ackTracker.clearConfirmations(packet.packetId)
                    missing = (0 until total).toList()
                }
                transmitFragments(
                    transports.indexOfFirst { it === lora },
                    lora, fragments, missing, packet.destination,
                )
                fragmentsSent += missing.size
                if (ackTracker.isComplete(packet.packetId)) break
                // Wait for ACKs before the next round. No pause after
                // the last attempt: there is no next round.
                if (attempt < maxAttempts) {
                    Thread.sleep((ackWaitS * 1000 * (1 shl (attempt - 1))).toLong())
                }
            }
            if (ackTracker.isComplete(packet.packetId)) {
                return DeliveryResult(packet.packetId, true, attemptsUsed, fragmentsSent)
            }
            val missing = ackTracker.missing(packet.packetId)
            // Give up: keep the packet in store-and-forward so a later
            // retryPending() can try again when the destination
            // reappears, instead of dropping it silently.
            val stored = store.add(packet)
            // The note names the attempts actually used, never the
            // budget: a send can stop before the budget (an evicted
            // tracker entry), and a full union of partials with no
            // complete ACK is not "0 fragments unconfirmed" success
            // in disguise -- it is exactly the stale-confirmation
            // case above, out of attempts. An evicted entry keeps
            // the plain note: nothing was confirmed held, the
            // tracker simply no longer knows the packet.
            val note = if (packet.packetId in ackTracker && missing.isEmpty()) {
                "gave up after $attemptsUsed attempts; every fragment was confirmed held but no complete ACK arrived"
            } else {
                "gave up after $attemptsUsed attempts; ${missing.size} of $total fragments unconfirmed"
            }
            return DeliveryResult(
                packet.packetId, false, attemptsUsed, fragmentsSent,
                missing = missing, stored = stored,
                note = note,
            )
        } finally {
            ackTracker.forget(packet.packetId)
        }
    }

    /** Transmit only the selected fragments on one transport. */
    private fun transmitFragments(transportIndex: Int, transport: RmpTransport, fragments: List<ByteArray>, indices: List<Int>, destination: String) {
        // Routed fragments (v0.7): when a route to `destination` is
        // known, each fragment is unicast to the next hop instead of
        // broadcast; a fragment whose next hop is unreachable falls
        // back to broadcasting, like in `transmit`. Without a route
        // the fragments flood as before. The ACKs that answer them
        // route back along the fragments' return path (breadcrumbs,
        // v0.7 — see `handleAck` and SPEC section 6.6).
        val route = routeToInternal(destination)
        for (index in indices) {
            if (route != null && canDirect(transport)) {
                if (directedSend(transportIndex, transport, fragments[index], route.nextHop)) continue
            }
            broadcastSafely(transport, fragments[index])
        }
    }

    /** Send a location (latitude/longitude) to a node. */
    fun sendLocation(destination: String, latitude: Double, longitude: Double, note: String = ""): RmpPacket {
        requireUnicastDestination(destination)
        // Reject coordinates the wire format itself cannot carry
        // (NaN/Infinity are malformed JSON, SPEC section 2.2) or
        // that are outside WGS84, instead of minting a packet
        // every receiver must drop — or worse, delivering
        // nonsense.
        require(coordinateInRange(latitude, -90.0, 90.0)) {
            "latitude out of range: $latitude"
        }
        require(coordinateInRange(longitude, -180.0, 180.0)) {
            "longitude out of range: $longitude"
        }
        requireSendTextWithinCap(MAX_PACKET_BYTES, note)
        val packet = createPacket(
            PacketType.LOCATION,
            destination,
            linkedMapOf<String, JsonValue>("latitude" to latitude, "longitude" to longitude, "note" to note),
        )
        send(packet)
        return packet
    }

    /** Send an SOS as broadcast: every node receives and relays it. */
    fun sendSos(message: String, latitude: Double? = null, longitude: Double? = null): RmpPacket {
        requireSendTextWithinCap(MAX_PACKET_BYTES, message)
        val payload = LinkedHashMap<String, JsonValue>()
        payload["text"] = message
        if (latitude != null && longitude != null) {
            payload["latitude"] = latitude
            payload["longitude"] = longitude
        }
        val packet = createPacket(PacketType.SOS, BROADCAST_DESTINATION, payload)
        send(packet)
        return packet
    }

    /**
     * Send a BROADCAST packet: every node receives and relays it.
     * A plain broadcast ([official] false, the default) claims
     * nothing and is delivered without any trust list. With
     * [official] true this node's key claims the official channel
     * (SPEC section 9): receivers deliver it as an official
     * announcement only when this key is on their trusted-official
     * list, and otherwise count and drop it locally while still
     * relaying it. Signing the claim does not make it official;
     * the receivers' trust lists decide. Like an SOS, a broadcast
     * that reaches nobody is queued and retried when a neighbor
     * appears.
     */
    fun sendBroadcast(text: String, category: String = "alert", official: Boolean = false): RmpPacket {
        // Text and category together: either alone can carry the
        // packet past the cap, and the category is caller text too.
        requireSendTextWithinCap(MAX_PACKET_BYTES, text, category)
        val packet = createPacket(
            PacketType.BROADCAST,
            BROADCAST_DESTINATION,
            linkedMapOf<String, JsonValue>(
                "text" to text, "category" to category, "official" to official,
            ),
        )
        send(packet)
        return packet
    }

    /**
     * Send an official announcement signed with this node's key
     * (SPEC section 9; see [sendBroadcast]). Delivered as official
     * only at nodes that trust this key out of band.
     */
    fun sendOfficialAnnouncement(text: String, category: String = "alert"): RmpPacket =
        sendBroadcast(text, category, official = true)

    /**
     * Send a signed payment intent to [payee] (SPEC section 8;
     * mirrors `rmp/payment.py` `create_intent`).
     *
     * Honesty first: a signed intent is a promise, NOT money. It
     * is not settlement, not proof of balance, and it does not
     * stop the same money being promised twice while offline
     * (double-spending) — no offline protocol can. What the
     * signature proves is WHO promised WHAT to WHOM, so the intent
     * can be carried through the mesh and handed to a real
     * settlement system later, and fraud leaves cryptographic
     * proof. The intent is signed twice over: its own Ed25519
     * signature covers the commitment (the eight fields below, as
     * canonical JSON), and the packet signature covers the
     * transport, like every packet.
     *
     * [amountCents] is integer cents (1500 = 15.00), between 1
     * and [MAX_PAYMENT_AMOUNT_CENTS]; [currency] is 3 to 8
     * uppercase letters or digits; [memo] is at most
     * [MAX_PAYMENT_MEMO_BYTES] UTF-8 bytes; [validDays] is how
     * long the promise stays valid. All of these, and the payee
     * being a node id (exactly 64 lowercase hex characters), are
     * checked before anything is signed, sent or queued.
     * Like a text, an intent that reaches nobody is queued
     * store-and-forward and retried when a neighbor appears.
     */
    fun sendPaymentIntent(
        payee: String,
        amountCents: Long,
        currency: String = "BRL",
        memo: String = "",
        validDays: Double = 7.0,
    ): RmpPacket {
        requireUnicastDestination(payee)
        require(amountCents in 1..MAX_PAYMENT_AMOUNT_CENTS) {
            "amountCents must be between 1 and $MAX_PAYMENT_AMOUNT_CENTS, got $amountCents"
        }
        // Lengths first: a giant currency never reaches the regex
        // and a giant memo is never copied into UTF-8 bytes to be
        // measured (its UTF-16 length is already a lower bound on
        // its UTF-8 size, see requireSendTextWithinCap). The memo
        // bound keeps the whole intent far inside the receiver cap;
        // `createPacket` still judges the encoded packet exactly,
        // the same gate as every other send.
        require(currency.length in 3..8 && PAYMENT_CURRENCY_REGEX.matches(currency)) {
            "currency must be 3 to 8 uppercase letters or digits"
        }
        require(
            memo.length <= MAX_PAYMENT_MEMO_BYTES &&
                memo.toByteArray(Charsets.UTF_8).size <= MAX_PAYMENT_MEMO_BYTES,
        ) {
            "memo must be at most $MAX_PAYMENT_MEMO_BYTES UTF-8 bytes"
        }
        require(validDays.isFinite() && validDays > 0) {
            "validDays must be positive and finite, got $validDays"
        }
        // The destination follows the rotation chain (v0.7), as in
        // `createPacket`; resolve once here so the intent's payee
        // and the packet destination are the same address — the
        // delivery gate requires exactly that match.
        val resolvedPayee = keyRegistry.resolve(payee)
        val createdAt = System.currentTimeMillis() / 1000.0
        // The eight signed fields. Types matter for the canonical
        // JSON spelling every implementation must reproduce:
        // amount is a Long (integer spelling, no ".0"), the
        // timestamps are Doubles (Python float spelling).
        val fields = linkedMapOf<String, JsonValue>(
            "intent_id" to UUID.randomUUID().toString().replace("-", ""),
            "payer" to nodeId,
            "payee" to resolvedPayee,
            "amount" to amountCents,
            "currency" to currency,
            "memo" to memo,
            "created_at" to createdAt,
            "expires_at" to createdAt + validDays * 86400.0,
        )
        val intent = LinkedHashMap<String, JsonValue>(fields)
        intent["signature"] = identity.sign(
            CanonicalJson.dumps(fields).toByteArray(Charsets.UTF_8),
        ).toBase64()
        val packet = createPacket(
            PacketType.PAYMENT_INTENT,
            resolvedPayee,
            linkedMapOf<String, JsonValue>("intent" to intent),
        )
        send(packet)
        return packet
    }

    /** Decrypt the text of an encrypted TEXT packet, addressed to this node. */
    fun decryptText(packet: RmpPacket): String {
        val payload = packet.payload
        if (payload["encrypted"] != true) return payload["text"] as? String ?: ""
        val envelope = Envelope(
            ephemeralPubkey = (payload["ephemeral_pubkey"] as String).base64ToBytes(),
            nonce = (payload["nonce"] as String).base64ToBytes(),
            ciphertext = (payload["ciphertext"] as String).base64ToBytes(),
        )
        return Crypto.decryptWith(identity.encryptionKeyPair.private, envelope).toString(Charsets.UTF_8)
    }

    // -- receiving -------------------------------------------------------

    /**
     * Receive raw bytes from a transport and hand them to the router.
     * Returns the router's decision ("delivered", "relayed",
     * "stored", "duplicate", "invalid", "dropped"), "fragment" when a
     * fragment arrived but the packet is not complete yet, "ack" when
     * an ACK frame arrived, "beacon" when a presence beacon arrived,
     * "route-update" when a route advertisement arrived, "rotation"
     * when a key rotation arrived, "revocation" when a key revocation
     * arrived, or "revoked" when a packet from a revoked origin was
     * dropped. A raw frame longer than [MAX_PACKET_BYTES] is
     * "invalid" before any parsing or verification (SPEC 2.2).
     *
     * Locking: this method holds the node's lock while it decides
     * what a frame means, but never while a frame is on the air.
     * Every emission funnels into the three transport primitives,
     * and each drops the lock for the transport call itself (see
     * `emitOutsideLock`): a broadcast can deliver synchronously
     * into a neighbor's `receive`, so holding the lock across it
     * let two nodes relaying to each other on two threads deadlock
     * on each other's lock — first seen with route updates (v0.7:
     * two beacon threads advertising to each other deadlocked the
     * `:core` test run, so advertisements were moved outside the
     * lock then), and closed for relays and every other emission
     * by the primitive-level rule. What makes dropping the lock
     * safe is the order every path already keeps: deduplication is
     * written, the control-frame budget is charged and repair
     * counts are incremented BEFORE the emission they guard, so a
     * concurrent copy arriving mid-emission reads as a duplicate,
     * never as a second flood or a second charge; what runs after
     * an emission only records its outcome (store-and-forward on
     * the reached set, a retry's removal), and the store keeps the
     * better-TTL copy whichever thread lands first. `onMessage`
     * never runs inside any of this either: a delivery queues it,
     * and the queue drains once the outermost receive on this
     * thread is over (see `drainCallbacks`), so by the time the
     * application hears about a packet its relay has already left,
     * and a callback that throws or blocks can neither abort that
     * relay nor hold the node lock against another radio thread.
     * A callback queued behind an earlier delivery — one still
     * being routed on another thread, or one whose callback is
     * still running — fires when the queue reaches it, which can be
     * after this call returns; a callback with none ahead of it has
     * fired by the time this call returns.
     */
    fun receive(raw: ByteArray, fromNode: String? = null): String =
        receiveInternal(raw, fromNode, transportIndex = null, peerHandle = null)

    /**
     * A frame arrived on a peer-handle transport (a real radio):
     * [peerHandle] is the immediate peer's radio address, not a
     * node_id. It is resolved to a node_id only through a binding
     * learned from that peer's verified beacon (see `bindPeer`);
     * an unbound handle resolves to null, so the frame is handled
     * exactly like one from an unknown sender and the handle string
     * never leaks into neighbor, breadcrumb or route state. A
     * beacon frame additionally carries the handle into
     * [handleBeacon], which binds it if — and only if — the beacon
     * is accepted.
     */
    private fun receiveFromTransport(transportIndex: Int, raw: ByteArray, peerHandle: String?): String =
        receiveInternal(raw, fromNode = null, transportIndex = transportIndex, peerHandle = peerHandle)

    private fun receiveInternal(
        raw: ByteArray,
        fromNode: String?,
        transportIndex: Int?,
        peerHandle: String?,
    ): String = inDeliveryCascade {
        receiveFrame(raw, fromNode, transportIndex, peerHandle)
    }

    /** One frame, decided and routed; [receiveInternal] owns the cascade around it. */
    private fun receiveFrame(
        raw: ByteArray,
        fromNode: String?,
        transportIndex: Int?,
        peerHandle: String?,
    ): String {
        // Receiver packet-size cap (SPEC 2.2, see MAX_PACKET_BYTES):
        // any raw frame over the cap is malformed, rejected with
        // the same "invalid" verdict as an unparseable frame,
        // before any parsing or signature verification — the size
        // alone decides, so an oversized frame costs no decode
        // work and delivers, relays and stores nothing.
        if (raw.size > MAX_PACKET_BYTES) return "invalid"
        var routeChanged: List<RouteEntry> = emptyList()
        val result = lock.withLock {
            // Resolve the radio handle inside the lock, against the
            // binding table as it stands when the frame is handled.
            val sender = fromNode ?: if (transportIndex != null && peerHandle != null) {
                resolvePeerHandle(transportIndex, peerHandle)
            } else {
                null
            }
            if (isAck(raw)) {
                handleAck(raw)
                "ack"
            } else if (isBeacon(raw)) {
                handleBeacon(raw, transportIndex, peerHandle)
                "beacon"
            } else if (isRouteUpdate(raw)) {
                routeChanged = handleRouteUpdate(raw)
                "route-update"
            } else if (isRotation(raw)) {
                handleRotation(raw)
                "rotation"
            } else if (isRevocation(raw)) {
                handleRevocation(raw)
                "revocation"
            } else if (isFragment(raw)) {
                handleFragment(raw, sender)
            } else {
                val packet = try {
                    RmpPacket.fromBytes(raw)
                } catch (e: IllegalArgumentException) {
                    null
                }
                if (packet == null) "invalid" else handlePacket(packet, sender)
            }
        }
        // Triggered updates are advertised AFTER releasing the lock
        // (see the locking note above): advertising broadcasts, and
        // the neighbor's reply to it would need this lock back.
        if (routeChanged.isNotEmpty()) advertiseEntries(routeChanged, triggered = true)
        return result
    }

    private fun noteNeighbor(fromNode: String?) {
        // This node is never its own neighbor: a relayed copy of
        // its own packet (or one addressed to a retired alias)
        // coming back must not record it as a peer in range. A
        // sender with no accepted beacon is remembered with its
        // last-heard time, bounded and expiring like a beacon
        // neighbor (see MAX_HEARD_NEIGHBORS); a beacon neighbor's
        // expiry is the presence table's job, so it is not tracked
        // here.
        if (fromNode.isNullOrEmpty() || fromNode == nodeId) return
        if (lock.withLock { fromNode in oldNodeIdsBacking }) return
        val isNew = lock.withLock {
            val fresh = fromNode !in neighbors
            neighbors.add(fromNode)
            if (fromNode !in presence) {
                // Refresh moves the entry to the newest place, so
                // the cap below forgets the longest-silent sender
                // first.
                heardNeighbors.remove(fromNode)
                heardNeighbors[fromNode] = presence.now()
                while (heardNeighbors.size > maxHeardNeighbors) {
                    val forgotten = heardNeighbors.keys.first()
                    heardNeighbors.remove(forgotten)
                    neighbors.remove(forgotten)
                }
            }
            fresh
        }
        if (isNew) {
            // Both sweeps in one batch: one save for the neighbor's
            // arrival, not one per sweep (see PacketStore.batch).
            store.batch {
                router.retryPending(fromNode)
                // A new neighbor is also the first chance to hand over a
                // broadcast/SOS stored when nobody was in range.
                router.retryPending(BROADCAST_DESTINATION)
            }
        }
    }

    private fun handlePacket(packet: RmpPacket, fromNode: String? = null): String {
        // A packet whose canonical fields or payload schema are
        // malformed is "invalid" before anything else (see
        // `packetSchemaValid`): before the router, so it is never
        // remembered by deduplication and cannot poison a later
        // genuine packet reusing its id, never charged to the
        // origin's rate-limit budget, and the sender is not recorded
        // as a neighbor on its say-so.
        if (!packetSchemaValid(packet)) return "invalid"
        // A packet signed more than MAX_FUTURE_SKEW_S ahead of
        // this clock is "invalid" too (see
        // `packetTimestampTooFarFuture`), at the same point and
        // with the same no-trace guarantee as the schema gate:
        // not remembered by deduplication, so a genuine packet
        // reusing its id still delivers, and its sender is not
        // recorded as a neighbor. Old packets have no lower
        // bound — store-and-forward delivers them however old.
        if (packetTimestampTooFarFuture(packet)) return "invalid"
        // Packets from a revoked origin are dropped before anything
        // else (v0.7): not delivered, not relayed, not stored — and
        // the sender is not recorded as a neighbor, so nothing stored
        // for it is retried either.
        if (keyRegistry.isRevoked(packet.origin)) return "revoked"
        // A neighbor is a node in direct radio range, so the packet
        // origin is not automatically one: a relayed packet's origin
        // may be several hops away, and an unverified packet's
        // origin may be forged outright. Both used to be recorded
        // here — permanently, since such entries are not in the
        // presence table and expiry never removed them — so a queued
        // packet for a distant origin counted as delivered the
        // moment any broadcast was accepted, a forged packet could
        // trigger store-and-forward retries naming any victim, and
        // a relayed copy of this node's own packet recorded this
        // node as its own neighbor. Record the sender the transport
        // reports (the Python reference's rule — on Android, the
        // node_id a verified beacon bound to the radio handle the
        // frame arrived on); where no sender is known, only an
        // unrelayed packet — full TTL with a valid ttl_proof (the
        // proof cannot be inflated back to TTL 5), signature
        // verified, origin consistent with its key, and a fresh
        // timestamp (age and future skew both within
        // MAX_FUTURE_SKEW_S, so a replayed old packet does not
        // teach a neighbor that is no longer in range) — proves
        // its origin is the direct sender. Beacons remain the
        // neighbor source the field test reads. Inference from the
        // code, not a phone measurement.
        val directSender = fromNode ?: packet.origin.takeIf {
            packet.ttl == DEFAULT_TTL &&
                packetTimestampFresh(packet) &&
                Crypto.nodeIdFromPublicKey(packet.originPubkey) == packet.origin &&
                packet.verify()
        }
        // One batch for the whole frame: a new neighbor's discovery
        // sweeps and this packet's own routing store are one
        // whole-file save, not the sweep's exit save plus a second
        // rewrite outside any batch (see PacketStore.batch). The
        // batch is per thread and holds no lock, the sweeps nest
        // inside it, and every transmission still runs outside it
        // (the sweep's and the router's), so mail a synchronous
        // reply stores mid-transmission is durable at once in that
        // reply frame's own save, never owed to this exit. A crash
        // mid-frame leaves the pre-frame file, the batch's stated
        // argument: nothing stored before the frame is lost, a
        // packet the sweep delivered may be retried, and this
        // packet -- stored last, after its transmission -- is
        // durable at the exit, before receive returns or any
        // delivery callback fires. An exception still saves what
        // the frame already did, in the batch's finally.
        return store.batch {
            noteNeighbor(directSender)
            router.handle(packet)
        }
    }

    // -- presence beacons (v0.5, SPEC section 4.4) --------------------------

    /**
     * Announce this node to direct neighbors: a signed beacon with
     * this node's X25519 public key, broadcast on all transports.
     * Returns the beacon that was sent (with its counter, so tests can
     * track it). A revoked node cannot beacon (see `revokeSelf`).
     */
    fun sendBeacon(): Beacon {
        check(!revokedSelf) { "cannot beacon: this identity was revoked" }
        pruneNeighbors()
        val beacon = lock.withLock {
            // At MAX_WIRE_COUNTER the next counter resets to 1, never
            // wraps: wrapping negative made Beacon.create throw
            // inside the beacon thread's one try block, which also
            // carries periodic routes and queue retries, so the node
            // went permanently silent on all three until restart.
            // Receivers already accept a lower counter carrying a
            // newer signed timestamp as a restart, so the reset is a
            // defined path, not new semantics. (Two thousand years
            // of 30 s beacons away; a pathological interval or a test
            // harness is how it is ever reached. If the wall clock
            // has not moved since the cap beacon, that one reset
            // beacon reads as a replay and the next, newer-stamped
            // one is the restart -- one beacon lost, never silence.)
            beaconCounter = if (beaconCounter >= MAX_WIRE_COUNTER) 1 else beaconCounter + 1
            Beacon.create(identity, beaconCounter)
        }
        broadcastRaw(beacon.toBytes())
        return beacon
    }

    /**
     * Send a beacon now and then every `intervalS` seconds, in the
     * background (daemon thread). Calling it twice does nothing the
     * second time; [stopBeaconing] ends it. A failed beacon never
     * kills the node: it is skipped and the next one is still sent.
     *
     * The first beacon goes out immediately, not after one interval:
     * waiting a full 30 s before the first announcement meant a
     * freshly started phone could not be discovered at all during
     * that window, and with the BLE scan duty cycle (10 s on, 20 s
     * off) plus GATT connection setup, a link that formed just after
     * a scheduled beacon then waited another whole interval for the
     * next one -- field-test discovery (test 1: neighbor listed
     * within 60 s, failure at 90 s) could read as a radio failure
     * while the mesh was only waiting for its own timer. Inference
     * from the code, not a phone measurement.
     */
    fun startBeaconing(intervalS: Double = DEFAULT_BEACON_INTERVAL_S) {
        lock.withLock {
            if (beaconThread?.isAlive == true) return
            val stop = java.util.concurrent.atomic.AtomicBoolean(false)
            beaconStop = stop
            val thread = Thread({
                while (!stop.get()) {
                    try {
                        sendBeacon()
                        // Routes are refreshed on the same
                        // schedule as presence (v0.7): a full
                        // advertisement each round, so neighbors
                        // and routes expire together.
                        advertiseRoutes()
                        // Queued packets get a retry on the same
                        // round (see
                        // retryQueuedForKnownNeighbors): the radio
                        // path can come back while the destination
                        // is already a known neighbor, and no
                        // new-neighbor event will ever fire to
                        // retry them.
                        retryQueuedForKnownNeighbors()
                    } catch (e: Exception) {
                        // Skip a failed beacon; the next one is still sent.
                    }
                    // Stopped during the round (the interrupt may
                    // have been swallowed by a radio call that
                    // ignores it): leave now instead of sleeping a
                    // whole interval first.
                    if (stop.get()) break
                    try {
                        Thread.sleep((intervalS * 1000).toLong())
                    } catch (e: InterruptedException) {
                        break
                    }
                }
            }, "rmp-beacon")
            thread.isDaemon = true
            beaconThread = thread
            thread.start()
        }
    }

    fun stopBeaconing() {
        val thread: Thread?
        lock.withLock {
            // Set only this generation's flag (see beaconStop): a
            // thread that outlives the join below must still exit,
            // and a later start must not revive it.
            beaconStop?.set(true)
            beaconStop = null
            thread = beaconThread
            beaconThread = null
        }
        thread?.interrupt()
        thread?.join(2000)
    }

    /**
     * Remove neighbors silent for longer than the expiry time — and
     * drop their learned encryption keys with them, so automatic
     * encryption stops for a node that is gone. Routes via a removed
     * neighbor are dropped too, and a retraction is advertised for
     * each of them, so downstream nodes drop their copy at once
     * instead of waiting for expiry. Returns the removed node_ids.
     * Also keeps the plain `neighbors` set in sync with the presence
     * table. Neighbors learned from packets alone expire on the
     * same silence horizon (see [MAX_HEARD_NEIGHBORS]): without
     * this they stayed "current" forever, so the queued-send retry
     * and the reached-neighbors approximation kept treating a
     * long-gone peer as in range.
     */
    fun pruneNeighbors(now: Long? = null): List<String> {
        val current = now ?: presence.now()
        val removed = ArrayList(presence.prune(current))
        val retracted = ArrayList<RouteEntry>()
        lock.withLock {
            val expiredHeard = heardNeighbors
                .filter { current - it.value > presence.expiryMs }
                .keys.toList()
            for (nodeId in expiredHeard) {
                heardNeighbors.remove(nodeId)
                if (nodeId !in removed) removed.add(nodeId)
            }
            prunePeerBindingsLocked(current)
            for (nodeId in removed) {
                neighbors.remove(nodeId)
                heardNeighbors.remove(nodeId)
                contactKeys.remove(nodeId)
                removePeerBindingsFor(nodeId)
                for (route in routes.removeVia(nodeId)) {
                    retracted.add(RouteEntry(route.destination, INFINITY_METRIC, route.seqno))
                }
            }
        }
        if (retracted.isNotEmpty()) advertiseEntries(retracted, triggered = true)
        return removed
    }

    /**
     * The X25519 public key learned from `nodeId`'s beacon, or null
     * when the node was never discovered (or has expired). Expired
     * neighbors are pruned first, as in the JavaScript and Rust
     * nodes, so a gone neighbor's key is forgotten here even when
     * no beacon round has pruned it yet; a rotation-learned contact
     * key survives pruning. The id is not resolved through the
     * rotation chain (as in Rust). The returned array is a copy.
     */
    fun knownEncryptionKey(nodeId: String): ByteArray? {
        pruneNeighbors()
        return lock.withLock { contactKeys[nodeId]?.copyOf() }
    }

    private fun handleBeacon(
        raw: ByteArray,
        transportIndex: Int? = null,
        peerHandle: String? = null,
    ) {
        val beacon = try {
            Beacon.fromBytes(raw)
        } catch (e: IllegalArgumentException) {
            return
        }
        // A revoked node stays silent here too: its beacons are
        // ignored, so it cannot rejoin the neighbor table (v0.7).
        if (keyRegistry.isRevoked(beacon.nodeId)) return
        // This node is never its own neighbor: an echoed copy of
        // its own beacon (current id or a retired alias) must not
        // list it in its own neighbor table or destination choices.
        if (beacon.nodeId == nodeId ||
            lock.withLock { beacon.nodeId in oldNodeIdsBacking }
        ) return
        pruneNeighbors()
        val result = presence.update(beacon)
        if (result == "future-timestamp") {
            val skewMinutes = Math.round(
                (beacon.timestampUs / 1_000_000.0 -
                    System.currentTimeMillis() / 1000.0) / 60.0
            )
            beaconWarningNode = beacon.nodeId
            lastBeaconWarning =
                "A neighbor's clock is about $skewMinutes minutes " +
                    "ahead of this phone's clock, so its beacons are " +
                    "being rejected and it will not appear as a " +
                    "neighbor. Set both phones to automatic date " +
                    "and time, then wait for the next beacon round."
            return
        }
        if (result != "accepted") return
        if (beaconWarningNode == beacon.nodeId) {
            beaconWarningNode = null
            lastBeaconWarning = ""
        }
        val isNew = lock.withLock {
            val fresh = beacon.nodeId !in neighbors
            neighbors.add(beacon.nodeId)
            // The presence table governs this neighbor's expiry now.
            heardNeighbors.remove(beacon.nodeId)
            rememberContactKey(beacon.nodeId, beacon.encryptionPubkey)
            // Bind the radio handle this beacon arrived on to the
            // beacon's node_id — only here, on an accepted (hence
            // signature-verified, non-replayed) beacon, and before
            // the new-neighbor retries below, so a queued packet
            // retried by this beacon can already go directed. A
            // forged, replayed, rate-limited, future-dated or stale beacon
            // returned above and binds nothing; no other frame type
            // binds either, so an unverified frame cannot plant a
            // binding and divert directed traffic to its sender.
            if (transportIndex != null && peerHandle != null) {
                bindPeer(transportIndex, peerHandle, beacon.nodeId)
            }
            fresh
        }
        if (isNew) {
            // One batch for both sweeps, as in noteNeighbor.
            store.batch {
                router.retryPending(beacon.nodeId)
                router.retryPending(BROADCAST_DESTINATION)
            }
        }
    }

    // -- distance-vector routing (v0.7, SPEC section 4.7) -----------------

    /**
     * Advertise the full route table to direct neighbors: this node's
     * own route (metric 0, its own sequence number) plus every route
     * it knows, in frames of at most MAX_ROUTES_PER_UPDATE entries
     * each. Returns the number of frames sent. Expired routes are
     * pruned first (silently — no retraction: expiry is lazy and
     * symmetric). A revoked node cannot advertise (see `revokeSelf`).
     *
     * The entries are built under the lock, but the broadcast
     * happens AFTER releasing it: advertising delivers synchronously
     * to neighbors, and a neighbor's advertisement back to this node
     * would need this lock — holding it across the broadcast
     * deadlocks two nodes advertising to each other at once (the
     * beacon thread advertises every round, so this is not rare:
     * it deadlocked the `:core` test run). See `receive`.
     */
    fun advertiseRoutes(): Int {
        check(!revokedSelf) { "cannot advertise routes: this identity was revoked" }
        val entries = lock.withLock {
            routes.prune()
            val entries = ArrayList<RouteEntry>()
            entries.add(RouteEntry(nodeId, 0, routes.ownSeqno))
            for (route in routes.allRoutes()) {
                entries.add(RouteEntry(route.destination, route.metric, route.seqno))
            }
            entries
        }
        return advertiseEntries(entries)
    }

    /**
     * Broadcast route-update frames for `entries` (chunked to
     * MAX_ROUTES_PER_UPDATE per frame). Must be called WITHOUT
     * holding the node's lock (see `advertiseRoutes`) — the
     * triggered planning below takes it briefly, and the
     * broadcast itself runs after it is released either way.
     *
     * With [triggered] (a neighbor's update changed the table, or
     * neighbor-expiry retractions) the emission is budgeted, in
     * this order: entries whose destination already drew
     * [MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION] triggered
     * emissions inside the window are filtered out; the rest are
     * chunked exactly as the periodic chunks them (the
     * wide-encoding split included); one [triggeredRouteBudget]
     * slot is reserved per frame; and only then are that frame's
     * destinations recorded. A suppressed frame therefore counts
     * for nobody — no aggregate slot, no per-destination time — so
     * the same change can go out once the window slides. The local
     * table was already applied by the caller and is never gated
     * here: only emission is suppressed. The periodic
     * advertisement ([advertiseRoutes]) stays exempt, the declared
     * safety net that carries live routes a spent budget delayed.
     * Returns the number of frames actually broadcast.
     */
    private fun advertiseEntries(
        entries: List<RouteEntry>,
        triggered: Boolean = false,
    ): Int {
        val raws = if (triggered) {
            // Planned whole under the lock — filter, chunk, reserve
            // and record are one decision, so two threads triggered
            // at once cannot both spend the last slot or both pass
            // a destination at its cap. Signing under the lock calls
            // no transport and no callback; the broadcast below runs
            // after the lock is released.
            lock.withLock {
                val now = presence.now()
                pruneEmissionWindow(triggeredRouteEmissions, now)
                val byDestination = triggeredRouteEmissionsByDestination
                for (times in byDestination.values) {
                    pruneEmissionWindow(times, now)
                }
                byDestination.entries.removeAll { it.value.isEmpty() }
                val allowed = entries.filter { entry ->
                    (byDestination[entry.destination]?.size ?: 0) <
                        MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION
                }
                val planned = ArrayList<ByteArray>()
                for ((chunk, raw) in chunkRouteEntries(allowed)) {
                    if (triggeredRouteEmissions.size >= triggeredRouteBudget) {
                        continue // suppressed: counts for nobody
                    }
                    triggeredRouteEmissions.addLast(now)
                    for (destination in chunk.map { it.destination }.distinct()) {
                        byDestination.getOrPut(destination) { ArrayDeque() }
                            .addLast(now)
                    }
                    planned.add(raw)
                }
                planned
            }
        } else {
            chunkRouteEntries(entries).map { it.second }
        }
        for (raw in raws) broadcastRaw(raw)
        return raws.size
    }

    /** [entries] as signed route-update frames, at most
     * MAX_ROUTES_PER_UPDATE entries each, each frame paired with
     * the entries it carries. */
    private fun chunkRouteEntries(
        entries: List<RouteEntry>,
    ): List<Pair<List<RouteEntry>, ByteArray>> {
        val frames = ArrayList<Pair<List<RouteEntry>, ByteArray>>()
        var i = 0
        while (i < entries.size) {
            var chunk = entries.subList(i, minOf(i + MAX_ROUTES_PER_UPDATE, entries.size))
            var raw = encodeRouteUpdate(
                RouteUpdate(
                    signerPubkey = identity.publicKeyBytes,
                    entries = chunk,
                ).sign(identity.signingKeyPair.private, identity.publicKeyBytes),
            )
            // A sender never emits a control frame over the
            // 200-byte cap (SPEC 6.3): two entries usually fit, but
            // large seqnos learned from a peer widen each entry's
            // CBOR integers until the pair does not. Split such a
            // pair into single-entry frames (one entry always fits)
            // instead of emitting a frame every peer must reject.
            if (raw.size > MAX_ROUTE_UPDATE_BYTES && chunk.size > 1) {
                chunk = chunk.subList(0, 1)
                raw = encodeRouteUpdate(
                    RouteUpdate(
                        signerPubkey = identity.publicKeyBytes,
                        entries = chunk,
                    ).sign(identity.signingKeyPair.private, identity.publicKeyBytes),
                )
            }
            frames.add(chunk to raw)
            i += chunk.size
        }
        return frames
    }

    /**
     * A route-update frame arrived: verify it (signature, sender is
     * a current neighbor — see `Routing.kt`), apply each entry to the
     * route table, and return the entries that changed (a NEW route
     * gained, or a route lost to a retraction). The caller advertises
     * just those entries onward (a triggered update) AFTER releasing
     * the lock — never here: advertising broadcasts, and this method
     * runs under the node's lock (see `receive`). A better path to a
     * known destination rides the next periodic advertisement
     * instead (damped, see `Routing.kt`). A malformed, forged, or
     * out-of-neighborhood update is ignored silently. Route updates
     * are never relayed as frames: each node advertises its *own*
     * table, so an update only ever travels one hop.
     */
    private fun handleRouteUpdate(raw: ByteArray): List<RouteEntry> {
        val update = try {
            decodeRouteUpdate(raw)
        } catch (e: IllegalArgumentException) {
            return emptyList()
        }
        val senderId = Crypto.nodeIdFromPublicKey(update.signerPubkey)
        // A revoked node stays silent here too: its updates are
        // ignored, so it cannot inject routes (v0.7).
        if (keyRegistry.isRevoked(senderId)) return emptyList()
        // Only a direct neighbor may advertise routes: an update is
        // accepted only from a node in the presence table.
        if (senderId !in presence) return emptyList()
        if (!update.verify(senderId)) return emptyList()
        // The cost of the link this update arrived on, from the
        // beacons measured from this neighbor (ETX-like, v0.7): a
        // lossy direct link costs more than a clean two-hop path, so
        // the table prefers the clean path. Unknown neighbors cannot
        // reach this code (only current neighbors may advertise), so
        // the quality is always measured — null still falls back to
        // LINK_COST inside linkCostForQuality.
        val linkCost = linkCostForQuality(presence.linkQuality(senderId))
        val changed = ArrayList<RouteEntry>()
        for (entry in update.entries) {
            if (entry.destination == nodeId) continue // never route to self via a neighbor
            val before = routes.lookup(entry.destination)
            val result = routes.update(
                entry.destination, senderId, entry.seqno, entry.metric,
                linkCost = linkCost,
            )
            val after = routes.lookup(entry.destination)
            if (result == "accepted" && after != null) {
                if (before == null) {
                    changed.add(RouteEntry(entry.destination, after.metric, after.seqno))
                }
            } else if (result == "retracted" && before != null) {
                // Propagate the retraction downstream: the route is
                // gone here too, so neighbors must drop their copy.
                changed.add(RouteEntry(entry.destination, INFINITY_METRIC, entry.seqno))
            }
        }
        return changed
    }

    // -- key rotation and revocation (v0.7, SPEC section 4.6) -------------

    /** Remember a rotation at the best TTL forwarded/remembered
     * here. The map is insertion-ordered, so updating an existing
     * entry to a better TTL does not refresh its eviction order. */
    private fun rememberRotation(key: Pair<String, String>, ttl: Int) {
        seenRotations[key] = ttl
        while (seenRotations.size > maxSeenRotations) {
            seenRotations.remove(seenRotations.keys.first())
        }
    }

    /** Revocation twin of [rememberRotation]: best TTL stored,
     * eviction order not refreshed by an update. */
    private fun rememberRevocation(nodeId: String, ttl: Int) {
        seenRevocations[nodeId] = ttl
        while (seenRevocations.size > maxSeenRevocations) {
            seenRevocations.remove(seenRevocations.keys.first())
        }
    }

    private fun trustedOfficialKeyBytes(): Set<ByteArray> =
        trustedOfficialKeys.map { it.hexToBytes() }.toSet()

    /**
     * A rotation frame arrived: verify it, record it, and flood it
     * onward — unless a copy at least as healthy already went out
     * here, or its TTL is spent. A strictly higher-TTL exact copy
     * re-floods (see `seenRotations`). A malformed or forged
     * rotation is ignored silently.
     * When applied, the learned X25519 key moves to the new address
     * (the announcement carries the new key, so automatic E2EE keeps
     * working), and a rotated *official* key moves the trust with it.
     */
    private fun handleRotation(raw: ByteArray) {
        val announcement = try {
            RotationAnnouncement.fromBytes(raw)
        } catch (e: IllegalArgumentException) {
            return
        }
        val key = announcement.oldNodeId to announcement.newNodeId
        val bestSeenTtl = seenRotations[key]
        if (bestSeenTtl != null && announcement.ttl <= bestSeenTtl) return
        // Unseen, or strictly healthier than anything forwarded
        // here: either way the copy runs the normal path below —
        // the registry apply and, for a duplicate, the
        // exact-signed-fields match — so a higher TTL never
        // forwards a frame those checks reject.
        // Remembered for flood deduplication only once the registry
        // accepts it (applied, or a duplicate already recorded):
        // remembering first let a forged copy racing ahead of the
        // genuine announcement poison the seen set, so the genuine
        // rotation was dropped as a duplicate and never applied or
        // flooded here. A rejected frame is forgotten at once.
        val result = keyRegistry.applyRotation(announcement)
        if (result != "applied" && result != "duplicate") return
        if (result == "duplicate" &&
            keyRegistry.rotationFor(announcement.oldNodeId) !=
            announcement.newNodeId
        ) {
            // A conflicting second rotation for the same old key:
            // the registry keeps the first, and this node does
            // not forward a rotation it did not apply — a
            // downstream node that never saw the first would
            // apply the second and the mesh would diverge.
            // Remembered at the maximum TTL, though never
            // forwarded, so no later copy at any TTL re-opens it.
            rememberRotation(key, MAX_KEY_FRAME_TTL)
            return
        }
        if (result == "duplicate") {
            // The registry answers "duplicate" before verifying,
            // and the recorded (old, new) pair alone does not
            // identify the genuine frame: a thief holding the old
            // key can sign a second valid rotation naming the same
            // pair with the THIEF's X25519 key, and flooding it
            // would make downstream nodes encrypt to the thief.
            // Only an exact copy of the recorded signed fields
            // (TTL may differ) falls through, as the retry of a
            // budget-suppressed forwarding; anything else --
            // forged, or genuine with different signed fields --
            // is neither forwarded nor remembered, so it cannot
            // block the genuine copy's retry. A node whose FIRST
            // copy is the thief's still applies it (SPEC section
            // 4.6 honest limit; the defense is revocation).
            val known = keyRegistry.recordedRotation(announcement.oldNodeId)
            val same = known != null &&
                known.oldPubkey.contentEquals(announcement.oldPubkey) &&
                known.newPubkey.contentEquals(announcement.newPubkey) &&
                known.newEncPubkey.contentEquals(announcement.newEncPubkey) &&
                known.timestampUs == announcement.timestampUs &&
                known.signature.contentEquals(announcement.signature)
            if (!same) return
        }
        if (result == "applied") {
            // The announcement carries the new X25519 key: peers
            // encrypt to it immediately, even if they never saw
            // the node's new beacon. The old address's key is
            // dropped with the move. Local application happens
            // even when the forwarding below is suppressed by
            // the control-frame budget.
            contactKeys.remove(announcement.oldNodeId)
            // The old address's handle binding is stale; the new
            // address binds from its own next beacon. The
            // announcement itself binds nothing: it floods, so
            // the handle it arrived on may be a relay's, not the
            // rotated node's.
            removePeerBindingsFor(announcement.oldNodeId)
            rememberContactKey(announcement.newNodeId, announcement.newEncPubkey)
            if (announcement.oldPubkey.toHex() in trustedOfficialKeys) {
                trustedOfficialKeys.remove(announcement.oldPubkey.toHex())
                trustedOfficialKeys.add(announcement.newPubkey.toHex())
            }
        }
        // A registry duplicate that reaches here is a copy whose
        // earlier forwarding was suppressed by the control-frame
        // budget, whose seen entry was evicted, or a strictly
        // higher-TTL exact copy than the best forwarded here (the
        // deflated-first case): it attempts forwarding again,
        // exactly like the first copy did.
        if (announcement.ttl <= 1) {
            // Spent TTL: applied locally, NOT remembered as seen.
            // The TTL is unsigned, so anyone who heard the genuine
            // announcement can re-emit the exact signed fields at
            // TTL 1 (a long honest path delivers such a copy too);
            // remembering it made the healthy-TTL exact copy read
            // as a duplicate of a frame never emitted here, and
            // downstream kept encrypting to the retired key (SPEC
            // section 4.6).
            return
        }
        if (!tryConsumeControlFrameBudget()) {
            // Suppressed: no seen entry created and no stored best
            // TTL raised, so a later copy retries the forwarding
            // once the budget window slides.
            return
        }
        rememberRotation(key, announcement.ttl)
        broadcastRaw(announcement.forwarded().toBytes())
    }

    /**
     * A revocation frame arrived: verify it (self-signed or by a
     * trusted official key), record it permanently, drop the node
     * locally, and flood it onward — unless a copy at least as
     * healthy already went out here, or its TTL is spent. A
     * strictly higher-TTL exact copy re-floods (see
     * `seenRevocations`). A malformed, forged, or untrusted
     * revocation is ignored silently. A revocation of this node's own key stops
     * this node from sending, like [revokeSelf].
     */
    private fun handleRevocation(raw: ByteArray) {
        val revocation = try {
            Revocation.fromBytes(raw)
        } catch (e: IllegalArgumentException) {
            return
        }
        val bestSeenTtl = seenRevocations[revocation.nodeId]
        if (bestSeenTtl != null && revocation.ttl <= bestSeenTtl) return
        // Unseen, or strictly healthier than anything forwarded
        // here: the copy runs the normal path below — the registry
        // apply and, for a duplicate, the exact-signed-fields
        // match — so a higher TTL never forwards a frame those
        // checks reject.
        // Remembered only once the registry accepts it, like
        // rotations above: the revoked nodeId is public, so
        // remembering first let anyone pre-poison the seen set with
        // a forged revocation naming the victim -- the genuine
        // revocation of a compromised key then read as a duplicate
        // and was never applied or flooded here.
        val result = keyRegistry.applyRevocation(revocation, trustedOfficialKeyBytes())
        if (result != "applied" && result != "duplicate") return
        if (result == "duplicate") {
            // The registry answers "duplicate" before verifying.
            // Only a duplicate copy of the recorded revocation
            // itself (same signed fields; TTL may differ hop to
            // hop) falls through, as the retry of a
            // budget-suppressed forwarding. A mismatch is neither
            // forwarded nor remembered, forged or genuine:
            // remembering a different genuine revocation of the
            // same key (the thief can sign one with another
            // reason) made the recorded copy read as seen, so no
            // revocation ever flooded from this relay.
            val known = keyRegistry.revocationFor(revocation.nodeId)
            val same = known != null &&
                known.pubkey.contentEquals(revocation.pubkey) &&
                known.revokerPubkey.contentEquals(revocation.revokerPubkey) &&
                known.reason == revocation.reason &&
                known.timestampUs == revocation.timestampUs &&
                known.signature.contentEquals(revocation.signature)
            if (!same) return
        }
        if (result == "applied") {
            // Local application happens even when the forwarding
            // below is suppressed by the control-frame budget.
            neighbors.remove(revocation.nodeId)
            heardNeighbors.remove(revocation.nodeId)
            contactKeys.remove(revocation.nodeId)
            presence.remove(revocation.nodeId)
            removePeerBindingsFor(revocation.nodeId)
            // Routes via the revoked node are dropped (silently:
            // the revocation itself already floods, and it says
            // nothing about routes — the next periodic
            // advertisement simply omits them).
            routes.removeVia(revocation.nodeId)
            trustedOfficialKeys.remove(revocation.pubkey.toHex())
            if (revocation.nodeId == nodeId) {
                revokedSelf = true
            }
        }
        // A registry duplicate that reaches here is a copy whose
        // earlier forwarding was suppressed by the control-frame
        // budget, whose seen entry was evicted, or a strictly
        // higher-TTL exact copy than the best forwarded here (the
        // deflated-first case): it attempts forwarding again,
        // exactly like the first copy did.
        if (revocation.ttl <= 1) {
            // Spent TTL: applied locally, NOT remembered, like
            // rotations above -- sharper here, since the unsigned
            // TTL let the thief re-emit a stolen key's genuine
            // revocation at TTL 1 and suppress its flood at this
            // relay with one frame (SPEC section 4.6).
            return
        }
        if (!tryConsumeControlFrameBudget()) {
            // Suppressed: no seen entry created and no stored best
            // TTL raised, so a later copy retries the forwarding
            // once the budget window slides.
            return
        }
        rememberRevocation(revocation.nodeId, revocation.ttl)
        broadcastRaw(revocation.forwarded().toBytes())
    }

    // -- ACKs (v0.4, SPEC section 6.6) ---------------------------------------

    /**
     * Broadcast on one transport, treating a throw as a refusal.
     * A radio can start healthy and start throwing later — its
     * permission revoked in Settings mid-test, or the Bluetooth
     * stack dying under it (SecurityException / IllegalStateException
     * out of the Android radio APIs). Uncaught, that throw escaped
     * [transmit]: the surviving radio was never attempted, the send
     * failed on screen instead of riding the other radio, the packet
     * was never stored for store-and-forward, and on the relay path
     * it crashed the thread that received the frame. A refused frame
     * is an ordinary outcome here; a throwing radio must not be
     * worse than a refusing one. Inference from the Android radio
     * contract, not a phone measurement.
     */
    private fun broadcastSafely(transport: RmpTransport, raw: ByteArray): Boolean =
        emitOutsideLock { runCatching { transport.broadcast(raw) }.getOrDefault(false) }

    /** Unicast on one transport, treating a throw as a refusal (see [broadcastSafely]). */
    private fun unicastSafely(transport: RmpTransport, raw: ByteArray, targetNodeId: String): Boolean =
        emitOutsideLock { runCatching { transport.unicast(raw, targetNodeId) }.getOrDefault(false) }

    /**
     * Run one transport call with the node lock fully dropped, then
     * take back exactly the holds this thread had. This is the only
     * door frames leave through ([broadcastSafely], [unicastSafely]
     * and the peer-handle send in [directedSend] are the three
     * transport calls in the node), so the rule "no transport call
     * under the node lock" holds by construction, not by each
     * caller remembering it — relays, ACKs, control floods, repair
     * fragments, beacons, route updates and retries all inherit it.
     * A synchronous transport delivers into the neighbor's
     * `receive` on this thread, and that neighbor may relay straight
     * back here: with the lock dropped, the returning frame simply
     * takes it, and two nodes emitting to each other on two threads
     * hold nothing the other needs, so the AB-BA deadlock cannot
     * form. The sub-component tables (store, presence, routes,
     * registry, reassembler, tracker, rate limiter) keep their own
     * monitors, but none of them calls out to a transport or back
     * into the node while holding one, so no other lock is held
     * across an emission either. Callers must keep the order the
     * `receive` locking note states: seen/budget/counts first,
     * emission second, outcome recording last — the state a caller
     * reads after the lock comes back may have moved, and every
     * current caller is written for that (a duplicate is a
     * duplicate, the store keeps the better copy, a retry claims
     * its packet before transmitting, a partial ACK reserves its
     * bitmap before emitting).
     */
    private fun <T> emitOutsideLock(emit: () -> T): T {
        val holds = lock.holdCount
        if (holds == 0) return emit()
        repeat(holds) { lock.unlock() }
        try {
            return emit()
        } finally {
            repeat(holds) { lock.lock() }
        }
    }

    /**
     * Run one receive cascade — a `receive`, or a direct
     * `router.handle`, plus everything a synchronous transport
     * relays back into this node on the same thread — and announce
     * the deliveries it recorded only when the outermost cascade
     * ends. Nesting is real, not theoretical: relaying drops the
     * node lock for the transport call, so a neighbor can relay a
     * new packet straight back in here while the outer frame is
     * still mid-relay, its store-and-forward outcome not yet
     * recorded. Firing a callback at that nested return would run
     * application code inside a half-finished cascade; counting the
     * depth per thread defers every delivery of the cascade to its
     * end, in the order they were recorded. Readiness is per
     * delivery, not just per thread: the queue is the node's, so
     * without it another radio thread finishing first would drain
     * this cascade's deliveries while their relay was still on the
     * air. A delivery becomes ready here, at its own cascade's end,
     * and the drainer never takes an unready head or steps around
     * one — which is also what keeps the order the inbox order when
     * cascades overlap, at the price of a notification waiting on
     * an earlier cascade stuck in a transport. Routing never waits:
     * only the announcement does. All of it runs in the `finally`,
     * so a delivery recorded before a later step threw is still
     * announced exactly once, and because each callback is isolated
     * the drain cannot replace the exception on its way out.
     */
    private fun <T> inDeliveryCascade(block: () -> T): T {
        val cascade = deliveryCascade.get()
            ?: DeliveryCascade().also { deliveryCascade.set(it) }
        cascade.depth += 1
        try {
            return block()
        } finally {
            cascade.depth -= 1
            if (cascade.depth == 0) {
                deliveryCascade.remove()
                synchronized(callbackQueueLock) {
                    for (delivery in cascade.queued) delivery.ready = true
                }
                drainCallbacks()
            }
        }
    }

    /**
     * Announce every queued delivery to `onMessage`, under no lock.
     *
     * One serialized drainer per node, decided over letting each
     * receiving thread fire its own callbacks concurrently.
     * Concurrent callbacks would make the order the application sees
     * a scheduling accident — two radio threads could announce in
     * the opposite order to the inbox, and a re-entrant callback
     * would recurse into the application for the delivery it just
     * caused — and every application would need its own lock around
     * whatever the callback touches, on a phone where the callback
     * writes a screen and a disk. One drainer keeps the promise
     * simple enough to state: callbacks fire one at a time, exactly
     * once per delivery, in the order the deliveries were recorded,
     * and the callback may call straight back into the node (a
     * delivery it causes queues behind it instead of recursing).
     * The cost is head-of-line: a slow callback delays the
     * notifications behind it. It delays nothing else — the drainer
     * holds no node lock and no queue monitor while a callback runs,
     * so receives and relays on other threads proceed at full speed
     * and only append to the queue; a thread that finds a drainer
     * already at work returns at once instead of waiting for it.
     *
     * The drainer is whichever thread ends a cascade first, so no
     * thread is created and no callback outlives the node on a
     * background thread of ours: with nothing ahead of it, a
     * delivery is announced before the receive that recorded it
     * returns. Each callback is isolated: the packet is already in
     * the inbox and its relay already left, so a callback that
     * throws must cost only its own notification — never the relay
     * (the Python reference isolates it the same way), never the
     * queued callbacks behind it, and never the receive that
     * happened to drain. An `Error` is not swallowed; it escapes
     * with the rest of the queue intact and the drainer flag
     * cleared, so the next cascade announces what is left.
     *
     * Taking the head and clearing the drainer flag are one critical
     * section, and a cascade marks its deliveries ready before it
     * calls this, so no ready delivery can be stranded: either a
     * drainer already at work sees it ready on its next pass, or it
     * had already cleared the flag in that same critical section
     * and the cascade that queued the delivery becomes the drainer.
     */
    private fun drainCallbacks() {
        val callback = onMessage ?: return
        // Defensive: a cascade normally ends with the lock already
        // released (emissions drop it, `receive` and `handle` release
        // it before returning). If a future caller ever enters a
        // cascade already holding it, the queue waits for the next
        // cascade that ends free rather than running application
        // code under the node lock — the one thing this exists to
        // prevent.
        if (lock.isHeldByCurrentThread) return
        val me = Thread.currentThread()
        synchronized(callbackQueueLock) {
            if (callbackDrainer != null) return
            callbackDrainer = me
        }
        try {
            while (true) {
                val packet = synchronized(callbackQueueLock) {
                    // Only a ready head: an unready one is a delivery
                    // whose cascade is still routing, and stepping
                    // around it would announce out of inbox order.
                    val next = callbackQueue.firstOrNull()
                        ?.takeIf { it.ready }
                        ?.also { callbackQueue.removeFirst() }
                    if (next == null) callbackDrainer = null
                    next?.packet
                } ?: return
                try {
                    callback(packet)
                } catch (e: Exception) {
                    // Isolated per callback (see above): the delivery
                    // stands, the queue behind it still fires.
                }
            }
        } finally {
            synchronized(callbackQueueLock) {
                if (callbackDrainer == me) callbackDrainer = null
            }
        }
    }

    // -- peer-handle bindings (Android radios) ------------------------------
    //
    // A real radio reports who sent a frame as an opaque handle and
    // can send to one handle directly, but it never knows a
    // node_id. The node owns the mapping, learned only from an
    // accepted presence beacon (see handleBeacon): the beacon's
    // signature proves the node_id, and the handle it arrived on
    // is the immediate peer that sent it, so directed traffic for
    // that node_id goes back to that peer. Everything above this
    // layer — breadcrumbs, routes, ACK next hops — keeps working
    // in node_id terms; only the last step resolves a node_id to
    // (transport, handle). No binding, or a directed send the
    // radio refuses, falls back to flooding exactly as before.

    /** Forget bindings silent longer than the neighbor expiry. Caller holds the node lock. */
    private fun prunePeerBindingsLocked(now: Long) {
        val expired = peerBindings.values
            .filter { now - it.lastSeenMs > presence.expiryMs }
            .map { it.transportIndex to it.handle }
        for (key in expired) peerBindings.remove(key)
    }

    /**
     * Bind [handle] on transport [transportIndex] to [nodeId],
     * refreshing an existing binding. One handle names one node
     * and one node has one handle per transport: a handle that
     * beacons as a different node (the radio address was reused,
     * or the phone behind it rotated) drops its old node, and a
     * node that beacons from a new handle on the same transport
     * (a new radio address) drops its old handle — either stale
     * entry would direct traffic at a peer that no longer answers
     * for that node_id, where the flood fallback never fires.
     * The same node may still hold one binding per transport
     * (BLE and Wi-Fi Direct at once). Past the cap the
     * least-recently refreshed binding is forgotten first; its
     * next beacon re-teaches it. Caller holds the node lock.
     */
    private fun bindPeer(transportIndex: Int, handle: String, nodeId: String) {
        if (handle.isEmpty() || nodeId == this.nodeId) return
        val now = presence.now()
        prunePeerBindingsLocked(now)
        val stale = peerBindings.values.filter {
            (it.transportIndex == transportIndex && it.handle == handle) ||
                (it.transportIndex == transportIndex && it.nodeId == nodeId)
        }.map { it.transportIndex to it.handle }
        for (key in stale) peerBindings.remove(key)
        peerBindings[transportIndex to handle] =
            PeerBinding(transportIndex, handle, nodeId, now)
        while (peerBindings.size > maxPeerBindings) {
            peerBindings.remove(peerBindings.keys.first())
        }
    }

    /** The node_id bound to [handle] on one transport, or null. Caller holds the node lock. */
    private fun resolvePeerHandle(transportIndex: Int, handle: String): String? {
        prunePeerBindingsLocked(presence.now())
        return peerBindings[transportIndex to handle]?.nodeId
    }

    /** The handle bound to [nodeId] on one transport, or null. */
    private fun peerHandleFor(transportIndex: Int, nodeId: String): String? =
        lock.withLock {
            prunePeerBindingsLocked(presence.now())
            peerBindings.values.firstOrNull {
                it.transportIndex == transportIndex && it.nodeId == nodeId
            }?.handle
        }

    /** Forget every binding for [nodeId] (revoked, rotated away, expired). Caller holds the node lock, or takes it here. */
    private fun removePeerBindingsFor(nodeId: String) {
        lock.withLock {
            val keys = peerBindings.values
                .filter { it.nodeId == nodeId }
                .map { it.transportIndex to it.handle }
            for (key in keys) peerBindings.remove(key)
        }
    }

    /** True when [transport] can address one peer directly, by node_id or by bound handle. */
    private fun canDirect(transport: RmpTransport): Boolean =
        transport.supportsUnicast || transport.reportsPeerHandles

    /**
     * Send [raw] to [targetNodeId] on one transport only: by
     * node_id where the transport knows identities, else by the
     * handle a verified beacon bound to that node_id on this
     * transport. False when the transport cannot direct, no
     * binding exists, or the radio refuses — the caller floods.
     * The binding lookup releases the node lock before the radio
     * call, like every other transmission here.
     */
    private fun directedSend(
        transportIndex: Int,
        transport: RmpTransport,
        raw: ByteArray,
        targetNodeId: String,
    ): Boolean {
        if (transport.reportsPeerHandles) {
            val handle = peerHandleFor(transportIndex, targetNodeId) ?: return false
            return emitOutsideLock {
                runCatching { transport.unicastToPeer(raw, handle) }
                    .getOrDefault(false)
            }
        }
        if (!transport.supportsUnicast) return false
        return unicastSafely(transport, raw, targetNodeId)
    }

    /** Transmit raw bytes (an ACK frame or a beacon) on all transports that can carry them. */
    private fun broadcastRaw(raw: ByteArray) {
        for (transport in transports) {
            if (raw.size > transport.maxPayloadBytes) continue
            broadcastSafely(transport, raw)
        }
    }

    /**
     * Transmit raw bytes (an ACK frame) to one node only, on the
     * transports that can carry them and support directed
     * transmission (by node_id, or by the handle bound to that
     * node_id). Returns true when at least one transport handed
     * the frame to the radio for that peer. A transport without
     * directed transmission — or without a binding for the target
     * — is skipped here (it would broadcast instead); the caller
     * falls back to flooding when nothing was reached.
     */
    private fun unicastRaw(raw: ByteArray, targetNodeId: String): Boolean {
        var reached = false
        for ((index, transport) in transports.withIndex()) {
            if (raw.size > transport.maxPayloadBytes) continue
            if (!canDirect(transport)) continue
            if (directedSend(index, transport, raw, targetNodeId)) reached = true
        }
        return reached
    }

    /** Remember an ACK at the best TTL forwarded/remembered here
     * (see [rememberRotation]: an update does not refresh the
     * insertion-ordered eviction order). */
    private fun rememberAck(key: SeenAckKey, ttl: Int) {
        seenAcks[key] = ttl
        while (seenAcks.size > maxSeenAcks) {
            seenAcks.remove(seenAcks.keys.first())
        }
    }

    /** Remember the return path for one fragmented packet (v0.7,
     * routed ACKs — see `Ack.kt`): `fromNode` is the neighbor that
     * delivered the completing fragment of the first verified
     * reassembly of `packetId` addressed to `destination`, so an
     * ACK for that packet can be unicast back toward the origin
     * instead of flooded. The destination is part of the key — an
     * id is only unique per origin, and the ACK's signer names its
     * destination, so the same id addressed elsewhere keeps its own
     * return path instead of inheriting this one's neighbor (a
     * unicast to the wrong neighbor that happens to be reachable
     * never falls back to flooding, and the ACK dies there). First
     * verified completion wins: later copies of the packet arrive
     * from other neighbors (including downstream relays), but the
     * first verified path back to the origin is kept. The table is
     * bounded (oldest entries evicted first); a missing entry is
     * harmless — the ACK falls back to flooding. */
    private fun rememberBreadcrumb(packetId: String, destination: String, fromNode: String) {
        val key = packetId to destination
        if (key !in ackBreadcrumbs) {
            ackBreadcrumbs[key] = fromNode
            while (ackBreadcrumbs.size > maxAckBreadcrumbs) {
                ackBreadcrumbs.remove(ackBreadcrumbs.keys.first())
            }
        }
    }

    /** The breadcrumb neighbor for an ACK signed by [signerId], or
     * null when this node has no return path for it and the ACK must
     * flood. The exact key first: the signer is the destination the
     * packet carried. On a miss, the packet may have been built for
     * a retired address and confirmed by the destination's current
     * key (SPEC sections 4.6, 6.6), so the breadcrumb sits under the
     * old id while the ACK names a later one — scan for the same
     * packet_id whose stored destination's recorded chain holds the
     * signer. The scan checks at most the newest
     * [MAX_ACK_BREADCRUMBS] entries against the chain (the whole
     * table at the default cap; a deployment that raised the cap
     * still walks past its older entries to reach them, but runs
     * no chain query for one, and an older path it skips only
     * floods). Pure
     * airtime saving: the flood fallback is unchanged, and a relay
     * that never learned the rotation simply floods. When same-id
     * entries on that chain name different neighbors — two origins
     * reusing the id for two addresses of one destination — there is
     * no one return path to trust, and a unicast to a reachable wrong
     * neighbor would never fall back, so that ambiguity floods too.
     * Caller holds the node lock (receive does) and has verified the
     * signer signature. */
    private fun breadcrumbFor(packetId: String, signerId: String): String? {
        ackBreadcrumbs[packetId to signerId]?.let { return it }
        val skip = (ackBreadcrumbs.size - MAX_ACK_BREADCRUMBS).coerceAtLeast(0)
        val neighbors = ackBreadcrumbs.entries.drop(skip)
            .filter { (key, _) ->
                key.first == packetId && signerId in keyRegistry.chainIds(key.second)
            }
            .map { it.value }
            .toSet()
        return neighbors.singleOrNull()
    }

    /** True when [destination] is this node: its current id, or an
     * address it retired by rotation and keeps as a delivery alias
     * (SPEC section 4.6). Fragment handling confirms an alias only
     * on completion and on reset, never with partial ACKs (see
     * `handleFragment`), so the two questions — "current id?" and
     * "addressed here?" — stay visibly different at every site. */
    private fun addressedHere(destination: String?): Boolean =
        destination != null &&
            (destination == nodeId || lock.withLock { destination in oldNodeIdsBacking })

    /**
     * Emit one generated ACK (partial, complete or reset),
     * charged against the control-frame budget: fragments are
     * unauthenticated, so anyone can make this node sign ACKs
     * by sending fragments addressed to it, and that emission
     * must be bounded like forwarded control frames. Returns
     * false when the budget suppressed the ACK — nothing was
     * emitted or remembered, so the caller must not record
     * last-ACK state either, and a later fragment can draw the
     * same ACK once the window slides.
     */
    private fun sendAck(ack: Ack, nextHop: String? = null): Boolean {
        if (!tryConsumeControlFrameBudget()) return false
        // The ACK is signed with this node's identity key (v0.7):
        // only the destination can produce an ACK the sender trusts.
        val signed = ack.sign(identity.signingKeyPair.private, identity.publicKeyBytes)
        // Originated here at full TTL: remembered at that TTL, so
        // a returning copy never re-forwards.
        rememberAck(seenAckKey(signed), signed.ttl)
        // Routed ACKs (v0.7): when `nextHop` is given — the neighbor
        // that delivered the fragment this ACK answers — the ACK is
        // unicast to that neighbor instead of broadcast, and each
        // relay forwards it along its own breadcrumb (see
        // `handleAck`). A unicast that reaches nobody falls back to
        // flooding, so a dead next hop costs airtime, never delivery.
        // Without `nextHop` the ACK floods as before.
        val raw = encodeAck(signed)
        if (nextHop != null) {
            if (unicastRaw(raw, nextHop)) return true
            // Next hop unreachable: fall back to flooding below.
        }
        broadcastRaw(raw)
        return true
    }

    private fun handleAck(raw: ByteArray) {
        val ack = try {
            decodeAck(raw)
        } catch (e: IllegalArgumentException) {
            return
        }
        // Verification happens BEFORE the ACK is remembered (v0.7):
        // a forged ACK for a packet this node sent is dropped without
        // touching the flood deduplication, so it cannot block the
        // genuine ACK with the same bitmap from being accepted later.
        // A relay does not know the destination, so it cannot verify
        // against it — but it verifies the signature against the
        // signer key in the frame (Ack.verifySigner) and deduplicates
        // per signer and signed total (see seenAcks: the same bitmap
        // bytes under another total are a different signed frame).
        // Remembering first under (packet_id, bitmap)
        // alone let a forged ACK injected mid-path — signed with the
        // attacker's own key, or carrying the destination's public
        // key with a garbage signature — poison the relay's seen
        // set, so the genuine ACK read as a duplicate and was eaten
        // here, and the sender reported failure for a delivered
        // message. Now the garbage-signature copy is dropped
        // unremembered, the own-key forgery is a different
        // deduplication entry from the genuine ACK (and still dies
        // at the origin, the trust boundary), and genuine copies —
        // same signer, same total, same bitmap — still deduplicate
        // as before.
        if (ack.packetId in ackTracker &&
            ackTracker.record(ack) { keyRegistry.chainIds(it) }
        ) {
            // I originated the packet and the ACK is genuine (signed
            // by its destination or a key that destination verifiably
            // rotated to, right fragment count — see AckTracker): it
            // ends here. An ACK the tracker rejects is NOT eaten: an id
            // is only unique per origin, so it may answer another
            // origin's packet reusing this id for a different
            // destination — that ACK still has somewhere to go, and
            // it falls through to the relay path below (a forgery
            // signed with the attacker's own key is deduplicated
            // under that key and dies at the genuine origin; a
            // garbage signature is dropped by verifySigner).
            return
        }
        // The ACK's signer is the destination it answers for, or a
        // key that destination rotated to.
        val signerId = Crypto.nodeIdFromPublicKey(ack.signerPubkey)
        val sentDestinations = sentPacketIds[ack.packetId] ?: emptySet()
        if (signerId in sentDestinations) {
            // I originated this packet best-effort to that
            // destination (no tracker entry, or the tracker already
            // rejected the ACK above): the ACK ends here too — this
            // node is its final recipient, so forwarding it would
            // flood the neighborhood again after it already arrived.
            // The same id signed by a different destination is
            // another origin's packet and is relayed below. This
            // exact match runs before the signature check, as it
            // always did: it writes no state, so a garbage-signature
            // copy is merely eaten and the genuine ACK still records
            // in the tracker above.
            return
        }
        if (!ack.verifySigner()) return // forged signature: neither remembered nor forwarded
        if (sentDestinations.any { signerId in keyRegistry.chainIds(it) }) {
            // The same ending, widened to a retired address: the
            // packet went to an id whose recorded chain holds the
            // signer, so the destination's current key is answering
            // for a packet this node originated. Unlike the exact
            // match above, this runs only after verifySigner: the
            // widening must not let an unverified frame naming a
            // chain key be eaten here on the chain's say-so. Id reuse
            // by another origin to the same destination was already
            // eaten by the exact shortcut; this adds only that same
            // destination's own later keys.
            return
        }
        // Signed evidence for the relay repair cache, recorded
        // only now that the signer signature verifies — and before
        // the deduplication, spent-TTL and budget returns below,
        // because a spent or duplicate copy is still the
        // destination's signed statement of what it holds. An ACK
        // that ended at this node above (own tracked or originated
        // packet) never reaches this: the cache never holds own
        // packets.
        recordRelayRepairEvidence(ack, signerId)
        val key = seenAckKey(ack)
        // The signature was verified above, before this check, so
        // a strictly higher-TTL copy that falls through here is
        // already known genuine under its signer; a copy at or
        // below the best TTL forwarded here is a duplicate.
        val bestSeenTtl = seenAcks[key]
        if (bestSeenTtl != null && ack.ttl <= bestSeenTtl) return
        if (ack.ttl <= 1) {
            // Spent TTL: not forwarded, NOT remembered, like
            // rotations and revocations above. The TTL is unsigned,
            // so anyone who heard the genuine ACK can re-emit its
            // exact signed fields at TTL 1 (a long honest path
            // delivers such a copy too); remembering it made the
            // healthy-TTL exact copy read as a duplicate of an ACK
            // never emitted here, so the sender never learned of
            // the delivery -- and for an empty-bitmap reset, never
            // retransmitted everything (SPEC section 2). The honest
            // cost: a spent copy is signature-verified again on
            // every arrival, since no seen entry short-circuits it,
            // and a relay that only ever sees spent copies still
            // forwards none of them -- that is what the TTL means.
            return
        }
        if (!tryConsumeControlFrameBudget()) {
            // Suppressed by the control-frame budget: no seen
            // entry created and no stored best TTL raised, so a
            // later copy of this ACK retries the forwarding once
            // the budget window slides.
            return
        }
        rememberAck(key, ack.ttl)
        // Routed ACKs (v0.7): when this node relayed fragments of
        // the packet, its breadcrumb says which neighbor sent them,
        // and the ACK is unicast to that neighbor — back along the
        // fragments' actual path, one transmission per hop instead of
        // one broadcast per node in range. A unicast that reaches
        // nobody, or a packet with no breadcrumb, falls back to
        // flooding as before. An ACK that arrives by flood is
        // converted back to a unicast here whenever a breadcrumb
        // exists, so one failed hop does not make the rest of the
        // path flood.
        val forwarded = encodeAck(ack.forwarded())
        val nextHop = breadcrumbFor(ack.packetId, signerId)
        if (nextHop != null) {
            if (unicastRaw(forwarded, nextHop)) return
            // Next hop unreachable: fall back to flooding below.
        }
        broadcastRaw(forwarded)
    }

    // -- fragments (v0.4 ACKs) ------------------------------------------------

    private fun rememberCompleted(packetId: String, total: Int, chunks: List<ByteArray>) {
        // Only the chunk hashes are kept: they are what lets
        // handleFragment tell a duplicate of this packet from a
        // different packet reusing its id.
        completedFragments.remove(packetId to total)
        completedFragments[packetId to total] = chunks.map {
            java.security.MessageDigest.getInstance("SHA-256").digest(it)
        }
        while (completedFragments.size > maxCompletedFragments) {
            completedFragments.remove(completedFragments.keys.first())
        }
    }

    /** Remember the partial bitmap just ACKed (bounded, oldest
     * evicted first — see MAX_LAST_ACK_SENT). Re-ACKing a packet
     * refreshes its place, so an actively arriving packet is not
     * evicted by newer incomplete ones. Keyed by (packetId, total):
     * the same id with a different fragment count is a different
     * packet, and its first partial ACK must not be suppressed as a
     * repeat of this one's. Caller holds the node lock (receive
     * does). */
    private fun rememberLastAck(packetId: String, total: Int, received: Set<Int>) {
        lock.withLock {
            lastAckSent.remove(packetId to total)
            lastAckSent[packetId to total] = received
            while (lastAckSent.size > maxLastAckSent) {
                lastAckSent.remove(lastAckSent.keys.first())
            }
        }
    }

    /** Empty-bitmap ACK: reassembly failed verification and was
     * discarded -- retransmit everything (see AckTracker). */
    private fun sendResetAck(fragment: Fragment, fromNode: String?) {
        lock.withLock { lastAckSent.remove(fragment.packetId to fragment.total) }
        sendAck(Ack(fragment.packetId, fragment.total, emptySet()), nextHop = fromNode)
    }

    // -- relay fragment repair ------------------------------------------------
    //
    // A fragment lost downstream of a relay used to be
    // unrecoverable: the relay's reassembly was deleted at
    // completion, the sender resent only the fragment the signed
    // partial ACK said was missing, and that one fragment never
    // reassembled at the relay again, so the destination waited
    // for a fragment nobody would ever send it. The hybrid here
    // changes no wire format: the signed ACK is the evidence of
    // what the destination lacks (a duplicate same-version
    // fragment in a flood is normal and proves nothing was lost),
    // and the sender's resend is the timing (partial ACKs arrive
    // during the downstream burst saying "not yet arrived", and
    // after the burst no new ACK comes unless something reaches
    // the destination, so there is no timer to repair on).
    // Broadcasts get no cache and no new behavior; destination
    // behavior is unchanged. Honest limits: recovery needs a
    // signed partial or reset ACK to have reached this relay and a
    // later copy of the missing fragment to arrive while the entry
    // lives (120 s, 32 entries, oldest first). If every downstream
    // fragment was lost, no ACK exists and this never fires; if the
    // entry expired or was evicted, the resend reassembles into
    // the router's duplicate and dies there, as before.

    /** Drop repair entries older than [RELAY_REPAIR_TTL_MS].
     * Lazy, on fragment and ACK handling; caller holds the node
     * lock (receive does). */
    private fun purgeExpiredRelayRepairs() {
        val now = presence.now()
        val expired = relayRepairCache.entries
            .filter { now - it.value.createdAtMs > RELAY_REPAIR_TTL_MS }
            .map { it.key }
        for (key in expired) relayRepairCache.remove(key)
    }

    /**
     * Cache one just-completed fragmented packet for relay repair,
     * when it is a verified unicast packet passing through this
     * node: addressed elsewhere (not this node, not a retired
     * alias of it, not broadcast), originated elsewhere, with a
     * transmission left to relay it with (TTL at least 2 — a TTL-1
     * relay copy is dropped by the router anyway), origin not
     * revoked, origin matching its key, signature verified, and
     * the same schema and future-timestamp gates the breadcrumb
     * applies, so a signed packet the router is about to refuse
     * as invalid cannot evict a genuine entry on its way in. The
     * fragment header's TTL already equals the packet's TTL
     * (enforced in `handleFragment` before this point).
     *
     * Called BEFORE the packet is handed to the router, because
     * transmission is synchronous in simulation and the
     * destination's partial ACKs arrive back during this node's
     * own downstream burst — an entry created after routing would
     * miss the very evidence it exists for. The caller deletes the
     * entry this returns when the router's result is not relayed
     * or stored. An entry already cached under the same key is
     * kept untouched (null is returned): its evidence and repair
     * counters must not reset.
     */
    private fun rememberRelayRepair(
        packet: RmpPacket,
        total: Int,
        chunks: List<ByteArray>,
        encodedBytes: Int,
    ): Pair<RelayRepairKey, RelayRepairEntry>? {
        if (packet.destination == nodeId ||
            packet.destination == BROADCAST_DESTINATION ||
            packet.destination in oldNodeIdsBacking ||
            packet.origin == nodeId ||
            packet.origin in oldNodeIdsBacking ||
            packet.ttl < 2 ||
            chunks.size != total ||
            !packetSchemaValid(packet) ||
            packetTimestampTooFarFuture(packet) ||
            keyRegistry.isRevoked(packet.origin) ||
            Crypto.nodeIdFromPublicKey(packet.originPubkey) != packet.origin ||
            !packet.verify()
        ) {
            return null
        }
        val key = RelayRepairKey(
            packet.packetId, packet.origin, packet.destination, packet.ttl, total,
        )
        if (key in relayRepairCache) return null
        val entry = RelayRepairEntry(
            packet = packet,
            chunkHashes = chunks.map {
                java.security.MessageDigest.getInstance("SHA-256").digest(it)
            },
            total = total,
            destination = packet.destination,
            ttlVersion = packet.ttl,
            encodedBytes = encodedBytes,
            createdAtMs = presence.now(),
        )
        relayRepairCache[key] = entry
        // The caps are enforced only once the router keeps the
        // entry (`trimRelayRepairCache`): evicting here would let
        // a copy that dies as a duplicate -- the normal echo of
        // every flood -- or a rate-limited packet push an honest
        // entry out without ever being relayed.
        return key to entry
    }

    /** Evict oldest repair entries until the count and byte caps
     * hold; runs after routing, not at creation (see above). */
    private fun trimRelayRepairCache() {
        while (relayRepairCache.size > MAX_RELAY_REPAIR_PACKETS ||
            (relayRepairCache.size > 1 &&
                relayRepairCache.values.sumOf { it.encodedBytes } > MAX_RELAY_REPAIR_BYTES)
        ) {
            relayRepairCache.remove(relayRepairCache.keys.first())
        }
    }

    /**
     * Record one verified signed ACK as repair evidence: for every
     * cached entry the ACK names — same packet_id, the signer is
     * the entry's destination or a key that destination verifiably
     * rotated to, same fragment count — the missing
     * set becomes what that ACK says. The chain matters here for
     * the same reason it matters at the origin: a packet built for
     * a retired address is reset or confirmed by the destination's
     * current key, and evidence this relay refused to hear would
     * leave the sender's full retransmission consumed by the cache
     * below with nothing missing — delivered nowhere, confirmed
     * never. A relay that never learned the rotation records
     * nothing, as before. A complete ACK clears it; an
     * empty-bitmap reset makes every index missing (the destination
     * discarded its reassembly, the sender will resend everything,
     * and each late fragment can repair its downstream twin); a
     * partial ACK overwrites it with the bitmap's complement — the
     * last signed statement heard. A replayed stale ACK can
     * therefore only cause bounded, capped, budget-charged
     * re-emissions of genuine fragments. Caller holds the node
     * lock and has verified the signer signature.
     */
    private fun recordRelayRepairEvidence(ack: Ack, signerId: String) {
        purgeExpiredRelayRepairs()
        for (entry in relayRepairCache.values) {
            if (entry.packet.packetId != ack.packetId ||
                entry.total != ack.total ||
                signerId !in keyRegistry.chainIds(entry.destination)
            ) {
                continue
            }
            entry.missing = when {
                ack.isComplete() -> emptySet()
                ack.received.isEmpty() -> (0 until entry.total).toSet()
                else -> ack.missing().toSet()
            }
        }
    }

    /**
     * Answer one late fragment from the relay repair cache.
     * Returns true when the fragment is a known duplicate of a
     * packet this node already relayed — unicast, addressed
     * elsewhere, matching an entry on (packet_id, destination,
     * TTL version, total) with the chunk hash the verified packet
     * had at that index — and is consumed here, whatever happens
     * next: it must never start a new partial. A chunk-hash
     * mismatch is not a hit: false is returned, the fragment falls
     * through to normal reassembly, and the entry is NOT deleted,
     * so a forged fragment cannot evict the cache.
     *
     * The downstream twin is re-emitted only when the signed
     * evidence says this index is missing and its repair count is
     * under the cap, built from the cached verified packet, never
     * from air bytes: the forwarded version (TTL-1, proof advanced
     * — the exact `forwarded()` the router used), encoded and
     * fragmented exactly as the normal fragmented transmit path
     * does for each fragmenting transport (LoRa-like,
     * `maxPayloadBytes <= MAX_FRAGMENT_BYTES`, where the packet
     * still does not fit one frame). A transport whose downstream
     * fragment count differs from the cached total emits nothing —
     * the index mapping would be a guess; in practice the CBOR TTL
     * and proof sizes are constant, so the counts match. One
     * logical repair is one control-frame budget charge, across
     * transports; a denied charge emits nothing and increments
     * nothing, so a later resend can try again. The count is
     * incremented before transmitting (synchronous re-entrancy:
     * the destination's ACK can arrive back mid-emission), then
     * the fragment goes out the way the normal path would send it:
     * routed unicast to the next hop when a route is known, flood
     * fallback when the directed send reaches nobody, flood when
     * no route is known.
     */
    private fun handleRelayRepairFragment(fragment: Fragment): Boolean {
        val destination = fragment.destination ?: return false
        if (destination == nodeId ||
            destination == BROADCAST_DESTINATION ||
            destination in oldNodeIdsBacking
        ) {
            return false
        }
        val ttl = fragment.ttl ?: return false
        val hash = java.security.MessageDigest
            .getInstance("SHA-256").digest(fragment.data)
        val entry = relayRepairCache.values.firstOrNull {
            it.packet.packetId == fragment.packetId &&
                it.destination == destination &&
                it.ttlVersion == ttl &&
                it.total == fragment.total &&
                fragment.index < it.chunkHashes.size &&
                hash.contentEquals(it.chunkHashes[fragment.index])
        } ?: return false
        // A known duplicate of a relayed packet: consumed here.
        if (fragment.index !in entry.missing ||
            entry.repairCounts[fragment.index] >= MAX_RELAY_REPAIRS_PER_FRAGMENT
        ) {
            return true
        }
        val forwarded = entry.packet.forwarded()
        val emissions = ArrayList<Triple<Int, RmpTransport, ByteArray>>()
        for ((transportIndex, transport) in transports.withIndex()) {
            if (transport.maxPayloadBytes > MAX_FRAGMENT_BYTES) continue
            // No faithful CBOR spelling on this transport -- none at
            // all, or a lossy one the destination must reject (see
            // `cborWireBytes`): no repair there, exactly as the
            // normal fragmented path emits nothing there. Not
            // counted in `encodeFailures`, as the throw it replaces
            // never was: that counter records transmit attempts.
            val raw = encodeForTransport(forwarded, transport) ?: continue
            if (raw.size <= transport.maxPayloadBytes) continue
            val fragments = try {
                fragmentBytes(
                    raw, forwarded.packetId, transport.maxPayloadBytes,
                    destination = forwarded.destination, ttl = forwarded.ttl,
                )
            } catch (e: IllegalArgumentException) {
                continue // this transport cannot carry it fragmented
            }
            if (fragments.size != entry.total) continue
            emissions.add(Triple(transportIndex, transport, fragments[fragment.index]))
        }
        if (emissions.isEmpty()) return true
        if (!tryConsumeControlFrameBudget()) return true
        entry.repairCounts[fragment.index] += 1
        val route = routeFor(forwarded)
        for ((transportIndex, transport, raw) in emissions) {
            if (route != null && canDirect(transport) &&
                directedSend(transportIndex, transport, raw, route.nextHop)
            ) {
                continue
            }
            broadcastSafely(transport, raw)
        }
        return true
    }

    private fun handleFragment(raw: ByteArray, fromNode: String? = null): String {
        val fragment = try {
            decodeFragment(raw)
        } catch (e: IllegalArgumentException) {
            return "fragment" // corrupt fragment: silently ignored
        }
        purgeExpiredRelayRepairs()
        // No breadcrumb is recorded here: a fragment is
        // unauthenticated (CRC32 only) and its packet_id and
        // destination travel in cleartext, so recording the return
        // path from the first fragment let one forged fragment
        // naming a learned id plant that path at the attacker —
        // every genuine ACK was then unicast to a reachable wrong
        // neighbor, the flood fallback never fired, and the sender
        // reported failure for a delivered message. The breadcrumb
        // is recorded below, only once a reassembly completes and
        // verifies (see `rememberBreadcrumb`).
        // This node may already have this packet: the fragment is a
        // resend whose "complete" ACK was lost. Answer with a full
        // ACK instead of starting a new reassembly — but only when
        // the fragment is addressed here AND its chunk is really a
        // chunk of the completed packet. The same id addressed
        // elsewhere is a different packet passing through (an id is
        // only unique per origin): answering it from this table
        // signed a complete ACK this node had no right to sign and
        // swallowed every fragment, so the packet was never
        // reassembled or relayed onward. The same id addressed
        // here, from another origin, is a different packet too: its
        // chunks differ, so it falls through to reassembly —
        // answering it signed a complete ACK for a message never
        // delivered when the fragment count happened to match, and
        // answered with the completed packet's total, which the
        // sender's tracker rightly ignored, when it did not. A
        // mismatching chunk also drops the entry: a different
        // packet with this id is arriving, and a later chunk that
        // happens to match the completed packet's (the same text at
        // the same position) must not draw a complete ACK
        // mid-stream and swallow that fragment. A genuine duplicate
        // arriving after that reassembles and is confirmed by the
        // router's duplicate decision below.
        // Addressed here includes a retired alias (SPEC sections
        // 4.6, 6.6): a packet built for the old address completes
        // and is confirmed below, signed by the current key, so its
        // late duplicate re-draws that same complete ACK from the
        // chunk hashes. The hash match is what authorizes the ACK,
        // exactly as for the current id — the unauthenticated header
        // only says which table to ask.
        if (addressedHere(fragment.destination)) {
            val chunkHashes = lock.withLock {
                completedFragments[fragment.packetId to fragment.total]
            }
            if (chunkHashes != null) {
                val hash = java.security.MessageDigest
                    .getInstance("SHA-256").digest(fragment.data)
                if (fragment.index < chunkHashes.size &&
                    hash.contentEquals(chunkHashes[fragment.index])
                ) {
                    sendAck(
                        Ack(fragment.packetId, fragment.total, (0 until fragment.total).toSet()),
                        nextHop = fromNode,
                    )
                    return "fragment"
                }
                lock.withLock {
                    completedFragments.remove(fragment.packetId to fragment.total)
                }
            }
        }
        // A late duplicate of a packet this node already relayed
        // is answered from the relay repair cache before the
        // reassembler (see `handleRelayRepairFragment`): consumed
        // there, and re-emitted downstream only on signed evidence
        // that the destination lacks it.
        if (handleRelayRepairFragment(fragment)) return "fragment"
        val completedWithChunks = reassembler.addWithChunks(raw)
        val completed = completedWithChunks?.first
        if (completed == null) {
            // Partial: if this fragment is for us, ACK what we hold —
            // but only when the bitmap changed, so a duplicate
            // fragment does not trigger a repeat ACK. The ACK goes
            // straight back to the neighbor that delivered this
            // fragment (the first step of the return path). The
            // snapshot is this destination's partial, not a same-id
            // packet addressed elsewhere that this node is relaying.
            // The CURRENT id only, deliberately: a retired alias
            // draws no partial ACKs (SPEC sections 4.6, 6.6).
            // Fragments are unauthenticated, and a sender who missed
            // the rotation — the usual reason a packet still carries
            // the old address — cannot verify a partial signed by
            // the current key against the destination it built for,
            // so its node would forward each one onward like a relay:
            // up to a flood per fragment, for information nobody can
            // use. An alias is confirmed on completion and reset on
            // failure, one frame each; its loss recovery stays coarse
            // — full retransmission rounds, no partial-ACK repair.
            if (fragment.destination == nodeId) {
                val snapshot = reassembler.snapshot(
                    fragment.packetId, ttl = fragment.ttl,
                    total = fragment.total, destination = fragment.destination,
                )
                if (snapshot != null) {
                    val (total, received) = snapshot
                    // The bitmap is reserved BEFORE the emission, in
                    // the same critical section that checks it: the
                    // ACK leaves outside the lock, so a duplicate
                    // fragment arriving on another thread mid-emission
                    // must already read this bitmap as ACKed, never
                    // draw a second ACK and a second budget charge
                    // for it. A budget-suppressed ACK rolls its own
                    // reservation back — only its own, never a newer
                    // bitmap another thread reserved meanwhile — so
                    // suppression still leaves no last-ACK state and
                    // the next fragment re-draws the ACK once the
                    // window slides.
                    val reserved = lock.withLock {
                        if (lastAckSent[fragment.packetId to total] == received) {
                            false
                        } else {
                            rememberLastAck(fragment.packetId, total, received)
                            true
                        }
                    }
                    if (reserved &&
                        !sendAck(Ack(fragment.packetId, total, received), nextHop = fromNode)
                    ) {
                        lock.withLock {
                            if (lastAckSent[fragment.packetId to total] == received) {
                                lastAckSent.remove(fragment.packetId to total)
                            }
                        }
                    }
                }
            }
            return "fragment"
        }
        // The packet completed (or failed verification below): the
        // partial-ACK bitmap has done its job either way. Dropping
        // it here is what keeps completed packets from accumulating
        // one entry each; a late duplicate fragment is answered
        // from completedFragments, not from this table.
        if (fragment.destination == nodeId) {
            lock.withLock { lastAckSent.remove(fragment.packetId to fragment.total) }
        }
        val packet = try {
            RmpPacket.fromBytes(completed)
        } catch (e: IllegalArgumentException) {
            // Unparseable reassembly addressed to us (forged fragment):
            // ask for a full retransmission instead of leaving the
            // sender believing its partial bitmaps. A retired alias
            // resets too: it sent no partials to disbelieve, but the
            // one signed reset is what tells a sender who knows the
            // chain that nothing here survived, instead of silence.
            if (addressedHere(fragment.destination)) sendResetAck(fragment, fromNode)
            return "invalid"
        }
        // The fragment header's TTL is never rewritten in transit,
        // so a completed reassembly whose header TTL disagrees with
        // the packet's own TTL is not the version it claims to be:
        // invalid, with the poisoned-reassembly treatment — no
        // delivery, relay, store or breadcrumb, and a signed
        // empty-bitmap reset when it was addressed here with hops
        // left. A legacy fragment (no header TTL) disagrees too:
        // null is not the packet's TTL.
        if (fragment.ttl != packet.ttl) {
            if (addressedHere(packet.destination) && packet.ttl > 0) {
                sendResetAck(fragment, fromNode)
            }
            return "invalid"
        }
        // Routed ACKs (v0.7): remember the return path, but only
        // now — the reassembly completed, so the packet itself can
        // be verified. `fromNode` delivered the completing fragment
        // of a packet that proves its origin, so it is on a real
        // path back toward that origin; a forged fragment (or a
        // poisoned reassembly) records nothing, however early it
        // arrived. The key is the packet's own destination, not the
        // fragment header's claim. Recorded BEFORE routing: relaying
        // can deliver synchronously, so the destination's first ACK
        // can arrive back here while this node is still relaying
        // the fragments onward. The destination itself needs no
        // breadcrumb (it answers each ACK straight to the delivering
        // neighbor), a broadcast has no ACK to route, and a packet
        // this node originated needs none either — its ACKs end in
        // the tracker. A schema-malformed packet records nothing
        // either (see `packetSchemaValid`): it is invalid and not
        // remembered, so its id cannot plant the return path a
        // later genuine packet reusing that id would inherit. A
        // future-dated packet records nothing either, for the
        // same reason (see `packetTimestampTooFarFuture`).
        if (fromNode != null && fromNode != nodeId &&
            packetSchemaValid(packet) &&
            !packetTimestampTooFarFuture(packet) &&
            lock.withLock { fromNode !in oldNodeIdsBacking } &&
            packet.destination != nodeId &&
            packet.destination != BROADCAST_DESTINATION &&
            lock.withLock { packet.destination !in oldNodeIdsBacking } &&
            packet.origin != nodeId &&
            lock.withLock { packet.origin !in oldNodeIdsBacking } &&
            !keyRegistry.isRevoked(packet.origin) &&
            packet.ttl in 1..DEFAULT_TTL &&
            Crypto.nodeIdFromPublicKey(packet.originPubkey) == packet.origin &&
            packet.verify() &&
            ackTracker.destination(packet.packetId) != packet.destination
        ) {
            rememberBreadcrumb(packet.packetId, packet.destination, fromNode)
        }
        if (addressedHere(packet.destination) &&
            !(packet.ttl in 1..DEFAULT_TTL &&
                Crypto.nodeIdFromPublicKey(packet.originPubkey) == packet.origin &&
                packet.verify())
        ) {
            // Poisoned reassembly: never ACK or remember a completion
            // before verification -- that reported "delivered" for a
            // message dropped here. Signed empty-bitmap reset instead
            // (a TTL-0 dead copy gets no reset), for a retired alias
            // as for the current id: the reset is signed by the
            // current key, and a sender who knows the chain hears it.
            if (packet.ttl > 0) sendResetAck(fragment, fromNode)
            return handlePacket(packet, fromNode)
        }
        if (addressedHere(packet.destination) && packet.ttl > 0) {
            // Route first, then confirm: the sender stops
            // retransmitting as soon as a complete ACK arrives and
            // counts it as delivery, so the ACK must mean the packet
            // was actually delivered here — not merely reassembled
            // and verified. The router can still drop a verified
            // packet addressed to this node: the origin crossed its
            // rate-limit budget (SPEC 4.5), or its key was revoked.
            // ACKing before routing told the sender "delivered" for
            // a message dropped here, and remembering the completion
            // made every retransmission draw the same complete ACK,
            // so the loss was permanent and invisible. A duplicate
            // was delivered by its first copy (a rate-limited or
            // TTL-0 copy is never remembered), so it confirms too.
            // A retired alias takes this same path: the router
            // already delivered it here, and the one complete ACK,
            // signed by the current key, is what a sender who knows
            // the rotation chain can finally confirm — where this
            // node used to deliver in silence and the sender
            // retransmitted everything, reported failure, and stored
            // a message that had arrived. A sender who never learned
            // the rotation still cannot verify that ACK against the
            // address it built for: delivery without confirmation,
            // declared, with no re-announcement to rescue it.
            // Anything else gets the empty-bitmap reset, like a
            // poisoned reassembly: the sender retransmits, and if
            // the drop persists it gives up honestly and stores the
            // packet instead of reporting a delivery that never
            // happened.
            val result = handlePacket(packet, fromNode)
            if (result == "delivered" || result == "duplicate") {
                // The completed-fragment memory stays even when
                // the budget suppresses this complete ACK: the
                // sender's retransmitted fragment re-draws the
                // ACK from that memory once the window slides.
                rememberCompleted(packet.packetId, fragment.total, completedWithChunks!!.second)
                sendAck(Ack(packet.packetId, fragment.total, (0 until fragment.total).toSet()), nextHop = fromNode)
            } else {
                sendResetAck(fragment, fromNode)
            }
            return result
        }
        // A TTL-0 completion addressed here is a copy that died en
        // route (v0.8: with fragment versioning the lowest version
        // usually completes first — it has the most copies in
        // flight — and remembering it would make every later, live
        // version look like a duplicate fragment of a packet already
        // had). It is dropped by the router below without being
        // remembered or ACKed, so a later live version is still
        // accepted.
        // Relay repair: a verified unicast packet passing through
        // is cached BEFORE the router transmits it, because
        // transmission is synchronous in simulation and the
        // destination's partial ACKs arrive back during this
        // node's own downstream burst (see `rememberRelayRepair`;
        // it refuses everything else, the TTL-0 copy above
        // included). When the router did not relay or store the
        // packet — invalid, rate-limited, revoked, duplicate,
        // dropped — the entry just created is deleted again, and
        // only that entry, never a pre-existing one.
        val created = rememberRelayRepair(
            packet, fragment.total, completedWithChunks.second, completed.size,
        )
        val result = handlePacket(packet, fromNode)
        if (created != null) {
            if (result == "relayed" || result == "stored") {
                trimRelayRepairCache()
            } else if (relayRepairCache[created.first] === created.second) {
                relayRepairCache.remove(created.first)
            }
        }
        return result
    }

    /**
     * The encoded size a delivered packet charges against the
     * inbox byte budget ([MAX_INBOX_BYTES]): the length of the
     * frame that carries it whole ([faithfulFrame] -- CBOR when
     * that spelling is faithful, JSON when only it is). Measuring
     * the CBOR form alone undercharged exactly the packets it
     * drops content from: a signed extra field of half a megabyte
     * charged the few hundred bytes that survived the transcode,
     * so the byte budget bounded the spelling, not the packet
     * held. Size is not capped here -- a broadcast delivered
     * locally whose re-spelling grows past the receiver cap still
     * charges what it holds. Some delivered packets have no CBOR
     * form — a canonical timestamp spelling the CBOR encoder's
     * parser rejects (`+0000`, `+00`) still delivers over JSON —
     * and measuring must never break a delivery the router already
     * accepted, so a packet neither encoding can spell charges
     * nothing (the count cap still bounds it). The size is recorded
     * at delivery, so the same measure is subtracted when the
     * packet is evicted and the running total stays consistent.
     */
    private fun encodedPacketBytes(packet: RmpPacket): Int =
        faithfulFrame(packet)?.size ?: 0

    private fun deliver(packet: RmpPacket) {
        // An official announcement (BROADCAST marked official) is
        // delivered only when its signing key is on this node's
        // trust list (SPEC section 9): anyone can sign a packet
        // claiming to be official, and showing it as an official
        // announcement is exactly the fake-announcement attack the
        // channel exists to stop. An untrusted official claim is
        // counted and not delivered — relaying is the router's
        // separate decision and continues, because a downstream
        // node may trust a different official key. Mirrors
        // rmp/node.py Node._deliver.
        // The claim is truthiness, not just `true`, as defense in
        // depth: the schema gate already refuses a non-Boolean
        // `official` before routing, but this gate stands on its
        // own, like the origin check below.
        val officialClaim = packet.payload["official"]
        val claimsOfficial = officialClaim != null &&
            officialClaim != false &&
            officialClaim != 0L && officialClaim != 0.0 &&
            officialClaim != ""
        if (packet.type == PacketType.BROADCAST &&
            claimsOfficial &&
            !(packet.originPubkey.toHex() in trustedOfficialKeys &&
                Crypto.nodeIdFromPublicKey(packet.originPubkey) == packet.origin &&
                packet.verify())
        ) {
            officialDropped += 1
            return
        }
        // A payment intent is delivered only when the intent's own
        // signature verifies (SPEC section 8): the packet signature
        // proves the origin sent these bytes, but only the intent
        // signature proves the payer committed to this amount, this
        // payee and this expiry — a relay (or a buggy sender) must
        // not be able to put a promise in the inbox that the payer
        // never made. An intent that fails is counted and not
        // delivered — relaying is the router's separate decision
        // and continues, because the payee's gate decides there.
        // Even a verified intent is only a signed promise: not
        // money, not settlement, not proof of balance, and no
        // protection against the same money being promised twice
        // offline (see `sendPaymentIntent`).
        if (packet.type == PacketType.PAYMENT_INTENT &&
            !paymentIntentVerifies(packet)
        ) {
            paymentDropped += 1
            return
        }
        // Replay-by-rewrap dedup: a verified intent is delivered
        // only the first time its (payer, intent_id) is seen here.
        // Packet-id dedup upstream cannot catch the same signed
        // intent wrapped in a new packet (fresh packet id, packet
        // re-signed by the payer), and without this the payee
        // would see one promise as two. Only verified intents are
        // recorded — the check above already returned for a forged
        // or expired copy, so a forgery arriving first cannot
        // block the genuine intent. A duplicate is counted apart
        // from paymentDropped and not delivered (no inbox entry,
        // no onMessage); relaying is the router's separate
        // decision and continues. Verification guarantees payer ==
        // packet.origin and a non-empty string intent_id, so the
        // key extraction below cannot miss on a verified intent.
        val paymentKey = if (packet.type == PacketType.PAYMENT_INTENT) {
            val intentId = (packet.payload["intent"] as? Map<*, *>)
                ?.get("intent_id") as? String
            intentId?.let { packet.origin to it }
        } else {
            null
        }
        // The inbox is capped by count (MAX_INBOX_MESSAGES) and by
        // total encoded bytes (MAX_INBOX_BYTES): past either cap
        // the oldest message is dropped and counted, never the new
        // one — and onMessage fires either way. The byte size is
        // measured before the lock so encoding a large packet does
        // not hold it. The dedup record is checked and written in
        // the same critical section, so two radio threads carrying
        // the same rewrapped intent cannot both deliver it.
        val packetBytes = encodedPacketBytes(packet)
        lock.withLock {
            if (paymentKey != null) {
                if (!deliveredPaymentIntents.add(paymentKey)) {
                    paymentDuplicates += 1
                    return
                }
                while (deliveredPaymentIntents.size >
                    MAX_DELIVERED_PAYMENT_INTENTS
                ) {
                    val oldest = deliveredPaymentIntents.iterator()
                    oldest.next()
                    oldest.remove()
                }
            }
            inboxBacking.add(packet)
            inboxByteSizes.add(packetBytes)
            inboxBytes += packetBytes
            // Evict oldest first until both caps hold. The byte
            // cap never evicts the last remaining message: the
            // just-delivered newest is kept even when it alone
            // exceeds a tiny configured budget.
            while (inboxBacking.size > maxInboxMessages ||
                (inboxBytes > maxInboxBytes && inboxBacking.size > 1)
            ) {
                inboxBacking.removeAt(0)
                inboxBytes -= inboxByteSizes.removeAt(0)
                inboxDropped += 1
            }
            // Queue the notification; never run it here. The caller
            // still holds the node lock and has not relayed yet (the
            // router delivers at step 3 and relays at step 4), so an
            // inline callback that threw aborted the relay of a
            // packet already in this inbox, and one that blocked
            // held the lock against every other radio thread.
            // Appending inside this same critical section is what
            // makes queue order inbox order and keeps a refused
            // delivery (the payment-duplicate return above, the
            // gates before it) from ever being announced;
            // `drainCallbacks` fires it after the cascade, under no
            // lock.
            if (onMessage != null) {
                // Ready at once only with no cascade around it, which
                // no current path does — delivery is reached through
                // `receive` or `router.handle`, and both run one.
                val cascade = deliveryCascade.get()
                val delivery = QueuedDelivery(packet, ready = cascade == null)
                synchronized(callbackQueueLock) { callbackQueue.addLast(delivery) }
                cascade?.queued?.add(delivery)
            }
        }
    }

    /**
     * True when [packet]'s payment intent is well-formed, current
     * and really signed by the payer (SPEC section 8; the delivery
     * gate in `deliver`). Every field is checked exactly, never
     * coerced: the intent must be an object with a non-empty
     * `intent_id`, `payer` equal to the packet origin and `payee`
     * equal to the packet destination (an intent promising someone
     * else, carried in a packet addressed here, is not a promise
     * to this node), a positive integer `amount` in cents, a
     * non-empty `currency`, a string `memo` (missing means "",
     * as in the Python `from_dict`), finite `created_at` /
     * `expires_at` with the expiry still in the future, and a
     * canonical-base64 64-byte Ed25519 `signature` that verifies
     * against the packet origin's key over the canonical JSON of
     * the other eight fields. The signed bytes are rebuilt from
     * the values as received — an integer timestamp keeps its
     * integer spelling, a float its float spelling — so the check
     * reproduces exactly what the payer signed, in either wire
     * encoding. This proves who promised what; it does not prove
     * balance, settle anything, or stop double-promising offline.
     */
    private fun paymentIntentVerifies(packet: RmpPacket): Boolean {
        // The router already rejects a packet whose origin is not
        // the hash of its key; checked again here, like the
        // official gate, so the gate stands on its own: without it
        // an attacker could name a victim as payer/origin while
        // signing with the attacker's own key.
        if (Crypto.nodeIdFromPublicKey(packet.originPubkey) != packet.origin) return false
        val rawIntent = packet.payload["intent"] as? Map<*, *> ?: return false
        @Suppress("UNCHECKED_CAST")
        val intent = rawIntent as Map<String, JsonValue>
        val intentId = intent["intent_id"] as? String ?: return false
        if (intentId.isEmpty()) return false
        if (intent["payer"] != packet.origin) return false
        if (intent["payee"] != packet.destination) return false
        val amount = intent["amount"]
        val amountOk = when (amount) {
            is Long -> amount > 0
            is Int -> amount > 0
            else -> false
        }
        if (!amountOk) return false
        val currency = intent["currency"] as? String ?: return false
        if (currency.isEmpty()) return false
        val memo = when {
            !intent.containsKey("memo") -> ""
            intent["memo"] is String -> intent["memo"] as String
            else -> return false
        }
        val createdAt = intent["created_at"]
        val expiresAt = intent["expires_at"]
        fun finiteNumber(value: JsonValue): Boolean = when (value) {
            is Long, is Int -> true
            is Double -> value.isFinite()
            is Float -> value.isFinite()
            else -> false
        }
        if (!finiteNumber(createdAt) || !finiteNumber(expiresAt)) return false
        val expiresAtSeconds = (expiresAt as Number).toDouble()
        if (expiresAtSeconds <= System.currentTimeMillis() / 1000.0) return false
        val signatureText = intent["signature"] as? String ?: return false
        val signature = try {
            // Canonical base64 only (see `base64ToBytes`): a second
            // spelling of the same signature bytes is malformed.
            signatureText.base64ToBytes()
        } catch (e: IllegalArgumentException) {
            return false
        }
        if (signature.size != 64) return false
        val fields = linkedMapOf<String, JsonValue>(
            "intent_id" to intentId,
            "payer" to packet.origin,
            "payee" to packet.destination,
            "amount" to amount,
            "currency" to currency,
            "memo" to memo,
            "created_at" to createdAt,
            "expires_at" to expiresAt,
        )
        return Crypto.verifySignatureQuiet(
            packet.originPubkey,
            signature,
            CanonicalJson.dumps(fields).toByteArray(Charsets.UTF_8),
        )
    }

    // -- transmission (the router calls this) ---------------------------------

    /**
     * The route to `destination`, or null when it must flood. The
     * destination follows the rotation chain first (v0.7): a packet
     * to a retired address uses the route to the current one.
     * Returns null for this node itself (no route to self).
     */
    private fun routeToInternal(destination: String): Route? {
        val resolved = keyRegistry.resolve(destination)
        if (resolved == nodeId) return null
        return routes.lookup(resolved)
    }

    /**
     * The route to use for `packet`, or null when it must flood.
     * Broadcasts and packets for this node never route. The
     * destination follows the rotation chain first (v0.7): a packet
     * to a retired address uses the route to the current one.
     */
    private fun routeFor(packet: RmpPacket): Route? {
        if (packet.destination == BROADCAST_DESTINATION) return null
        return routeToInternal(packet.destination)
    }

    /** One transmission's faithful spellings, each judged at most
     * once: proving a near-cap packet's CBOR -- encode, decode, the
     * signing bytes -- once per transport multiplied a hostile
     * packet's cost by the radios present, for byte-identical
     * answers (the Python `_transmit` shares its CBOR judgment the
     * same way). Lazy, so a packet whose JSON fits every transport
     * it meets never pays a CBOR encode at all. */
    private class Spellings(private val packet: RmpPacket) {
        private var jsonJudged = false
        private var json: ByteArray? = null
        private var cborJudged = false
        private var cbor: ByteArray? = null

        fun json(): ByteArray? {
            if (!jsonJudged) {
                json = jsonWireBytes(packet)
                jsonJudged = true
            }
            return json
        }

        fun cbor(): ByteArray? {
            if (!cborJudged) {
                cbor = cborWireBytes(packet)
                cborJudged = true
            }
            return cbor
        }
    }

    /**
     * The wire bytes for [packet] on one transport, or null when
     * the packet has no faithful spelling for it. LoRa-like
     * transports (200 bytes or less) always get CBOR. The others
     * keep JSON when it fits their cap, and fall back to CBOR when
     * JSON does not fit but CBOR does: an encrypted unicast is
     * ~687 bytes as JSON — over BLE's 512-byte cap — and ~263 as
     * CBOR, so with JSON-or-nothing it could never ride BLE and
     * depended entirely on Wi-Fi Direct group formation, the field
     * test's flakiest step. The receiver auto-detects the encoding
     * and the signature verifies in both (SPEC section 2.2), so
     * this is a transcode, not a format change. When neither fits
     * the transport, faithful CBOR is returned anyway: it is the
     * smaller refusal, and on LoRa-like transports it is what
     * fragmentation splits.
     *
     * Only a FAITHFUL spelling is ever returned ([jsonWireBytes] /
     * [cborWireBytes]): re-encoding a received packet can throw (a
     * junk-base64 envelope, a `+0000` timestamp) and, worse, can
     * succeed LOSSY -- a payload extra field dropped, a `Z`
     * timestamp re-spelled -- producing a frame whose signature no
     * receiver can verify while the transport still reports the
     * destination reached. Both are null here, a property of the
     * packet, never a frame worth emitting and never a crash for
     * the callback that delivered it: the caller skips this
     * transport, tries the others, and the router stores the packet
     * when nobody was reached, exactly as for an unreachable
     * destination -- a packet LoRa cannot spell may still leave
     * over Wi-Fi later, so it is queued, not discarded, and the
     * queue's own door refuses only a packet no encoding spells
     * inside the receiver cap at all. A packet with no faithful
     * JSON (a non-finite float, a re-spelling past the receiver
     * cap) is tried as CBOR on every transport, since receivers
     * auto-detect the encoding. Mirrors `_encode_for_profile` in
     * the Python reference, LoRa's CBOR-only rule included: a
     * JSON-only packet is not fragmented onto LoRa here, it waits
     * for a radio that can carry its JSON (the reliable send of a
     * packet this node was handed is the one path that fragments
     * the faithful spelling itself, see `sendReliable`).
     */
    private fun encodeForTransport(
        packet: RmpPacket,
        transport: RmpTransport,
        spellings: Spellings = Spellings(packet),
    ): ByteArray? {
        if (transport.maxPayloadBytes <= MAX_FRAGMENT_BYTES) return spellings.cbor()
        val json = spellings.json()
        return if (json != null && json.size <= transport.maxPayloadBytes) {
            json
        } else {
            spellings.cbor()
        }
    }

    /**
     * Transmit a packet on all of this node's transports. Returns the
     * node_ids that received the packet — approximated as the known
     * direct neighbors when at least one transport accepted the frame
     * (see the file header: the transport API cannot report
     * recipients). The router uses this to decide whether it needs to
     * store the packet for later.
     *
     * Distance-vector routing (v0.7, SPEC section 4.7): when a route
     * to the destination is known, the packet is sent directly to
     * its next hop (one transmission per hop) on transports that
     * support directed transmission, instead of flooded — including
     * packets that need fragmentation over LoRa (routed fragments):
     * each fragment is unicast to the next hop, and a relay
     * reassembles, then re-fragments and routes onward. When the
     * directed transmission fails — the next hop is unreachable —
     * the packet (or that fragment) falls back to flooding on that
     * transport with its TTL and ttl_proof UNCHANGED: the hop
     * budget is authenticated by the hash chain, so hops spent
     * walking toward a dead next hop cannot be refunded — no relay
     * can restart the TTL, and inflating it would fail proof
     * verification at every receiver. A detour longer than the
     * remaining TTL therefore does not deliver on this attempt;
     * the stored copy retries when a path exists again. TTL 5
     * caps how far any flood can reach from the origin.
     * Broadcasts, SOS and packets with no known route
     * flood exactly as before. A transport without directed
     * transmission broadcasts, and `reached` is the neighbors as
     * before. A peer-handle transport (a real radio) directs by
     * the handle bound to the next hop's node_id; with no binding
     * the directed send fails and the flood fallback above runs
     * unchanged.
     *
     * A packet one transport cannot fragment — past the
     * [MAX_FRAGMENTED_PACKET_BYTES] fragmented cap, or inside it
     * but past what a smaller custom frame's shrunken chunks carry
     * in 128 fragments — skips that transport only, exactly like a
     * frame that does not fit (mirrors the Python `_transmit`,
     * which catches the fragment failure per profile): the other
     * transports are still tried, and the caller's existing
     * reached/store logic decides the outcome unchanged (an
     * originated packet nobody reached, or a unicast whose
     * destination was not reached, is stored; a relayed broadcast
     * is not, as before).
     * A general send under the receiver cap therefore never throws
     * for being too big for LoRa, and neither does relaying or
     * retrying a large received packet onto a LoRa-like transport;
     * only a reliable LoRa send, which exists to fragment, refuses
     * such a packet up front (see `sendReliable`), and
     * [fragmentBytes] itself still refuses.
     *
     * A packet with no spelling for one transport skips that
     * transport the same way, counted in [encodeFailures]. Such
     * packets really arrive, validly signed and past every intake
     * gate: a canonical `+0000` timestamp (or a fraction past nine
     * digits) the CBOR encoder's parser rejects, or an encrypted
     * envelope whose strings are not base64 — the schema gate
     * checks the envelope's shape, not its alphabet, and the
     * origin signed exactly those strings. Re-encoding one for a
     * LoRa-like transport, or for the CBOR fallback when its JSON
     * does not fit a smaller frame, used to throw straight out of
     * `receive`: with the fragmenting radio listed first the
     * packet never reached the Wi-Fi radio that could carry its
     * JSON whole, with Wi-Fi first it went out and the receive
     * still threw, and either way deduplication had already
     * remembered it, so the genuine copy arriving again read as a
     * duplicate — a stranger's packet lost, and a radio callback
     * crashed, by one spelling. Now that transport is skipped,
     * nothing partial is transmitted, nobody is counted reached
     * there, and the caller's existing reached/store logic decides
     * the rest unchanged, exactly as for a packet too big to
     * fragment: a unicast no transport could spell is stored and
     * retried until expiry (a restart may have a radio that can
     * carry its JSON; this node cannot know the packet is
     * undeliverable everywhere, only unspellable here), a broadcast
     * was already delivered locally and is simply not relayed on
     * that radio. A spelling that encodes LOSSY is the same skip,
     * counted the same way (see [encodeForTransport]): emitting it
     * counted a destination reached with a frame every receiver
     * drops as invalid, and the packet left store-and-forward
     * without arriving anywhere -- silent loss, where the throw at
     * least announced itself. A packet no encoding spells inside
     * the receiver cap at all is refused by the queue's door,
     * counted there, never retried until expiry. Originated
     * packets never meet any of this: the send gate encodes their
     * CBOR before signing, so a packet this node minted always has
     * both spellings, faithful.
     *
     * One asymmetry the caller should know: after a failed unicast
     * the flood fallback may or may not have reached the next hop —
     * the transport API cannot report recipients — so the next hop is
     * NOT counted as reached. The router then stores the packet
     * instead of silently losing it (the Python reference knows the
     * actual recipients from its simulated medium; this port does
     * not). If the flood did reach the next hop, the stored copy is
     * a harmless duplicate: the destination already saw the
     * packet_id, so a later retry is dropped as a duplicate.
     */
    fun transmit(packet: RmpPacket): Set<String> {
        val reached = HashSet<String>()
        val route = routeFor(packet)
        // One judgment per encoding for the whole transmission,
        // however many radios it meets (see Spellings).
        val spellings = Spellings(packet)
        for ((transportIndex, transport) in transports.withIndex()) {
            val isLoraLike = transport.maxPayloadBytes <= MAX_FRAGMENT_BYTES
            // No faithful spelling for this transport (see the
            // docstring above): skip it, counted, never throw out of
            // a relay, a retry or a receive and never emit a frame
            // every receiver must drop — the other transports are
            // still tried, and a packet whose JSON another radio can
            // carry whole still goes out there whatever order the
            // radios are listed in.
            val raw = encodeForTransport(packet, transport, spellings)
            if (raw == null) {
                lock.withLock { encodeFailures += 1 }
                continue
            }
            val fragmented = isLoraLike && raw.size > transport.maxPayloadBytes
            var fallbackNextHop: String? = null
            if (route != null && !fragmented && canDirect(transport)) {
                if (directedSend(transportIndex, transport, raw, route.nextHop)) {
                    reached.add(route.nextHop)
                    continue // delivered to the next hop: next transport
                }
                // Next hop unreachable: fall back to flooding below
                // with the TTL and ttl_proof unchanged (the hop
                // budget cannot be restarted) — but do not count
                // the next hop as reached (see the docstring above).
                fallbackNextHop = route.nextHop
            }
            if (raw.size <= transport.maxPayloadBytes) {
                if (broadcastSafely(transport, raw)) {
                    lock.withLock {
                        reached.addAll(neighbors)
                        fallbackNextHop?.let { reached.remove(it) }
                    }
                }
            } else if (isLoraLike) {
                // LoRa frames are only 200 bytes: a CBOR packet that
                // still does not fit is split into fragments — each
                // fragment fits the frame, and the receiver
                // reassembles before routing.
                // Routed fragments (v0.7): when a route is known,
                // each fragment is unicast to the next hop; a
                // fragment whose next hop is unreachable falls back
                // to broadcasting, like a single-frame packet.
                // Too big to fragment for this transport (see the
                // docstring above): skip it, never throw out of a
                // general send, a relay or a retry — the packet may
                // still ride another transport, and the caller's
                // reached/store logic decides the rest. Every refusal
                // `fragmentBytes` makes is an IllegalArgumentException
                // (the size cap, the fragment count, a malformed id),
                // as on the relay-repair path.
                val fragments = try {
                    fragmentBytes(raw, packet.packetId, transport.maxPayloadBytes, destination = packet.destination, ttl = packet.ttl)
                } catch (e: IllegalArgumentException) {
                    continue // this transport cannot carry it fragmented
                }
                var anyUnicastOk = false
                var anyBroadcastOk = false
                for (frag in fragments) {
                    if (route != null && canDirect(transport)) {
                        if (directedSend(transportIndex, transport, frag, route.nextHop)) {
                            anyUnicastOk = true
                            continue
                        }
                        // Next hop unreachable: broadcast this
                        // fragment exactly as it is — the header
                        // TTL is never rewritten, and the packet
                        // inside keeps its remaining TTL and proof.
                        if (broadcastSafely(transport, frag)) anyBroadcastOk = true
                        continue
                    }
                    if (broadcastSafely(transport, frag)) anyBroadcastOk = true
                }
                if (anyUnicastOk) reached.add(route!!.nextHop)
                if (anyBroadcastOk) lock.withLock {
                    reached.addAll(neighbors)
                    // The broadcast fallback may or may not have
                    // reached the next hop: do not count it (see the
                    // docstring above).
                    route?.let { reached.remove(it.nextHop) }
                    fallbackNextHop?.let { reached.remove(it) }
                }
            }
            // Otherwise the transport cannot carry this packet: skip it.
        }
        return reached
    }

    // -- store-and-forward ---------------------------------------------------

    /**
     * True while [packetId] sits in this node's store-and-forward
     * queue: the send reached no known neighbor (or a relay copy is
     * still waiting for its destination), so it has NOT left this
     * phone yet and will be retried when a neighbor appears. The
     * field-test UI asks this right after sending, because clearing
     * the input / claiming "SOS sent" for a queued packet reads as a
     * successful transmission in the test record when nothing was
     * transmitted at all. Only this node's own packet counts:
     * another origin's stored packet reusing the id is not this send.
     */
    fun isQueued(packetId: String): Boolean = store.contains(packetId, nodeId)

    /**
     * Snapshot of the store-and-forward queue, oldest first.
     * Reading prunes expired entries (and rewrites the store file
     * when it does), as `store.size()` does. A snapshot: mutating
     * it changes nothing (mirrors the Rust node's `pending` and
     * the JavaScript node's `pending`).
     */
    val pending: List<PendingEntry>
        get() = lock.withLock {
            store.allPending().map { packet ->
                PendingEntry(
                    packet = packet,
                    relay = packet.origin != nodeId &&
                        packet.origin !in oldNodeIdsBacking,
                )
            }
        }

    /**
     * Queued packets evicted to make room (oldest first) since this
     * node was created. Expiry does not count here, so a shortened
     * queue is never read as the whole record.
     */
    /**
     * The store-and-forward queue's last save failure, or null
     * when the last save landed (mirrors the Rust node's
     * `store_error`). The in-memory queue still holds the
     * packets; only a restart would lose them, so the
     * field-test screen can say the queue is not surviving a
     * restart. Cleared by the next successful save.
     */
    val storeError: String?
        get() = store.lastSaveError

    val pendingDropped: Int
        get() = store.evicted

    /** Retry all stored packets, for every destination that has something pending. Returns {destination: [delivered packet_ids]}. */
    fun retryPending(): Map<String, List<String>> =
        // One batch over every destination (each router sweep
        // nests inside it), so retrying the whole queue is one
        // save, not one per destination -- see PacketStore.batch.
        store.batch {
            val result = LinkedHashMap<String, List<String>>()
            for (destination in store.destinations()) {
                val delivered = router.retryPending(destination)
                if (delivered.isNotEmpty()) result[destination] = delivered
            }
            result
        }

    /**
     * Retry queued packets whose path may exist again.
     *
     * The other retry triggers fire only when a NEW neighbor
     * appears (see `noteNeighbor` / `handleBeacon`). That misses
     * the ordinary field-test order: the destination is discovered
     * first (its beacons arrive over BLE), a send is queued
     * because the radio that can carry the frame is not up yet
     * (the Wi-Fi Direct group has not converged, or the frame does
     * not fit the BLE link), and then that radio comes back. The
     * destination never becomes "new" again, so nothing ever
     * retransmitted the queued packet — it sat in the store until
     * expiry (or a STOP/START erased it, the queue being in
     * memory on Android) while the screen had promised it would
     * go out. Inference from the code, not a phone measurement.
     *
     * Called once per beacon round. Only destinations with a
     * plausible path are retried — the destination itself is a
     * current neighbor, a broadcast with any neighbor present, or
     * a route whose next hop is a current neighbor — so a packet
     * for an absent destination is not re-flooded every round for
     * up to 24 h. A destination with no path yet is still retried
     * the moment it (or a neighbor) first appears, by the triggers
     * above. Mirrors `_retry_queued_for_known_neighbors` in the
     * Python reference.
     */
    private fun retryQueuedForKnownNeighbors() {
        if (store.size() == 0) return
        // Snapshot under the lock, retry outside it: transmitting
        // can deliver synchronously to a neighbor whose reply
        // needs this node's lock back (see `receive`).
        val known = lock.withLock { neighbors.toSet() }
        if (known.isEmpty()) return
        // One batch for the round, like retryPending above: the
        // transmissions still run outside it (and outside every
        // lock), only the saves coalesce.
        store.batch {
            for (destination in store.destinations()) {
                val resolved = keyRegistry.resolve(destination)
                if (destination == BROADCAST_DESTINATION || resolved in known) {
                    router.retryPending(destination)
                    continue
                }
                val route = routeToInternal(destination)
                if (route != null && route.nextHop in known) {
                    router.retryPending(destination)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Routing: controlled flooding (SPEC, section 4). Kept in this file
// because it only exists to serve MeshNode.
// ---------------------------------------------------------------------------

/** How many (packet_id, origin) pairs we remember for
 * deduplication by default (the node's `maxSeenPackets`
 * option). */
const val MAX_SEEN_IDS = 10_000

class Router(
    var nodeId: String,
    private val deliverFn: (RmpPacket) -> Unit,
    private val transmitFn: (RmpPacket) -> Set<String>,
    val store: PacketStore? = null,
    // Per-origin DoS defense (SPEC, section 4.5 — see Limits.kt).
    val rateLimiter: RateLimiter = RateLimiter(),
    // Deduplication table cap (see MAX_SEEN_IDS).
    val maxSeenPackets: Int = MAX_SEEN_IDS,
    // The owning node's lock, shared: router state and node state
    // are decided in one critical section, and the node's
    // emission primitives drop this one lock around a transport
    // call (see `emitOutsideLock` in MeshNode) — a separate router
    // monitor held across `transmitFn` would deadlock two nodes
    // relaying to each other exactly like the node lock did. A
    // standalone router keeps its own.
    internal val lock: ReentrantLock = ReentrantLock(),
    // The owning node's receive cascade (see `inDeliveryCascade` in
    // MeshNode): `handle` is public, so a packet handed straight to
    // the router is a delivery path of its own, and its queued
    // callback must drain when that call ends instead of waiting for
    // some later frame to arrive. A standalone router has no
    // application callback to drain and runs the block as it stands.
    internal val inCascade: ((() -> String) -> String) = { block -> block() },
) {
    init {
        require(maxSeenPackets >= 1) {
            "maxSeenPackets must be >= 1, got $maxSeenPackets"
        }
    }

    // Deduplication keys are (packet_id, origin) pairs: a packet_id
    // is only unique per origin (the origin chooses it), so keying on
    // the id alone let any node that learned a packet's id — it
    // travels in cleartext — race a validly signed packet of its own
    // reusing that id ahead of the genuine one, and the genuine
    // packet then read as a duplicate here and was neither delivered
    // nor relayed. A forged copy claiming the genuine origin still
    // cannot poison the entry: only verified packets are remembered.
    private val seen = ArrayDeque<Pair<String, String>>()
    private val seenSet = HashSet<Pair<String, String>>()
    // Best (highest) TTL at which each seen packet was processed. A
    // packet is normally processed once — but in a flooding mesh a node
    // can first hear it via a long detour (low TTL left) and only later
    // via the short path. If the later copy has MORE hops left, the
    // node processes it again (relays it further) instead of discarding
    // it as a duplicate; otherwise a branch of the flood dies early and
    // nodes behind it never get the packet (found by the scale
    // simulation — docs/ROUTING_AT_SCALE.md). The application still
    // receives each packet only once (see `handle`). Entries are pruned
    // together with `seen`.
    private val bestTtl = HashMap<Pair<String, String>, Int>()

    // Old addresses of this node (after a key rotation, v0.7 — see
    // `addAlias`): packets addressed to a retired node_id are still
    // delivered here, so a peer that missed the rotation announcement
    // keeps reaching the node.
    private val aliases = HashSet<String>()

    // Stored packets a retry is transmitting right now, by
    // (packet_id, origin). Transmissions run outside the lock, so
    // two threads retrying at once (two new neighbors, a beacon
    // round beside a receive) would otherwise both snapshot the
    // same queue entry and put the same packet on the air twice;
    // the first thread claims it under the lock, the others skip
    // it — the entry stays queued unless the claiming retry
    // reaches its destination, so a skipped packet is never lost,
    // only not duplicated. A transmission that comes back into
    // this node on the same thread finds its own claim and skips
    // it the same way.
    private val retriesInFlight = HashSet<Pair<String, String>>()

    /** Accept packets addressed to `nodeId` as if they were for this node (a retired address after a key rotation). */
    fun addAlias(nodeId: String) {
        lock.withLock { aliases.add(nodeId) }
    }

    /**
     * Process a received packet. Returns what was done: "duplicate"
     * (already seen with as many or more hops left), "invalid",
     * "rate_limited" (the origin crossed its packet budget — the
     * DoS defense, SPEC section 4.5; dropped, not relayed),
     * "delivered", "relayed", "stored", "dropped" (TTL exhausted — a
     * TTL-0 copy is dropped without being remembered, so a later live
     * copy of the same packet is still processed; a TTL-1 copy that is
     * not for this node has no transmission left to relay it with, so
     * it is dropped remembered but neither transmitted nor stored).
     */
    fun handle(packet: RmpPacket): String =
        inCascade { lock.withLock { handleLocked(packet) } }

    private fun handleLocked(packet: RmpPacket): String {
        // 0. TTL proof: an inflated TTL (or an out-of-range TTL, or
        // a wrong-length proof) is invalid before deduplication —
        // not remembered, so it cannot poison the genuine copy, and
        // never delivered, relayed, stored or charged to the
        // origin's budget. `handlePacket`'s schema gate already
        // checks this; the router stands on its own for direct
        // callers. A genuine TTL-0 copy passes here and is dropped
        // unremembered below.
        if (!packet.ttlProofValid()) return "invalid"
        // 1. Deduplication: a packet is processed once per TTL level.
        // A copy with no more hops left than the best copy already
        // processed is a duplicate. A copy with MORE hops left is
        // processed again (relayed further) — a node that first heard
        // the packet via a long detour must not let that stale copy
        // starve the nodes behind it. A packet this node originated
        // (markSeen, no best TTL recorded) is always a duplicate.
        val key = packet.packetId to packet.origin
        val best = bestTtl[key]
        if (key in seenSet && (best == null || packet.ttl <= best)) return "duplicate"

        // A copy that arrives with no hops left is dropped WITHOUT being
        // remembered: a dead copy must not poison a later live copy.
        if (packet.ttl == 0) return "dropped"

        // 2. Basic validity: TTL within limits and origin consistent.
        if (packet.ttl < 0 || packet.ttl > DEFAULT_TTL) return "invalid"
        if (Crypto.nodeIdFromPublicKey(packet.originPubkey) != packet.origin) return "invalid"
        if (!packet.verify()) return "invalid"

        // 2b. Per-origin rate limit (DoS defense, SPEC section 4.5 —
        // see Limits.kt). Only validly signed packets reach this
        // point, so the origin is trustworthy — a forged packet fails
        // verification first and never counts against (or for)
        // anyone's budget. A packet over the limit is dropped
        // silently: no delivery, no relay, no store-and-forward, no
        // reply. A copy that only improves the TTL of a packet
        // already processed is not charged again: the origin already
        // paid for this packet once. This check was missing in the
        // Kotlin core — the Python reference had it since v0.7, so
        // the field-test phones accepted a flooding peer's packets
        // without bound.
        val alreadySeen = key in seenSet
        if (!alreadySeen && rateLimiter.check(packet.origin) != "ok") {
            return "rate_limited"
        }

        // From here the packet is processed: record the best TTL and
        // remember it, so a worse copy is a duplicate and a better copy
        // is processed again (but the application still gets it once).
        bestTtl[key] = packet.ttl
        remember(key)

        val isMine = packet.destination == nodeId || packet.destination in aliases
        val isBroadcast = packet.destination == BROADCAST_DESTINATION

        // 3. Local delivery (unicast to me, or broadcast/SOS to everyone).
        // Only the first processed copy is delivered.
        if ((isMine || isBroadcast) && !alreadySeen) deliverFn(packet)

        // 4. Relay, if there is anywhere to send it.
        if (isMine) return "delivered" // reached its destination; no need to go on

        // TTL is the maximum number of transmissions, so the last
        // one a TTL-1 copy was allowed is the one that brought it
        // here (in practice ttl == 1; a TTL-0 copy was dropped
        // above). Relaying it would emit a TTL-0 copy every receiver
        // drops without delivery — dead traffic that could even be
        // reported "relayed" when the destination was in range — and
        // storing it could only retry that same dead copy. So neither
        // transmit nor store it: a broadcast was delivered locally
        // above and has no hops left to relay, a unicast for someone
        // else is dropped. The packet stays remembered with its best
        // TTL (above), so a later copy with more hops left is still
        // processed and relayed.
        if (packet.ttl <= 1) return if (isBroadcast) "delivered" else "dropped"

        // Outside any batch this thread has open, as the retry
        // sweep's transmission already was: a received frame now
        // runs in one batch (see handlePacket), and a synchronous
        // transport can bring a reply back into this node on this
        // thread -- a packet that reply stores is new mail, durable
        // at once, not at the outer frame's exit (see
        // PacketStore.outsideBatch). With no store or no batch open
        // this is the transmission exactly as before.
        val reached = store?.outsideBatch { transmitFn(packet.forwarded()) }
            ?: transmitFn(packet.forwarded())

        // 5. Store-and-forward: specific destination nobody reached.
        if (!isBroadcast && store != null && packet.destination !in reached) {
            if (store.add(packet) || store.contains(packet.packetId, packet.origin)) {
                return "stored"
            }
            // The queue refused it and holds no copy: no receiver
            // could ever accept a spelling of this packet this node
            // can produce (see `hasWireSpelling` -- a literal-UTF-8
            // packet inside the cap whose canonical re-spelling
            // grows past it while its CBOR drops signed content), so
            // "stored" would promise a retry that will never happen.
            // Dropped, counted by the store; the next packet is
            // handled exactly as before. A broadcast in the same
            // shape was already delivered locally above and ends
            // "relayed" with nothing emitted, as an unencodable
            // broadcast always did.
            return "dropped"
        }
        return "relayed"
    }

    /**
     * Retry delivering the stored packets for `destination`. Returns
     * the packet_ids delivered.
     *
     * A packet this node originated (current id or a retired alias)
     * was stored before any successful transmission, so it goes out
     * at its stored TTL and proof, exactly as it would have live:
     * spending a hop here shrank its radius by one, and a node at
     * exactly the TTL limit never got it (the queued SOS was even
     * deleted after the short retry). A relay copy goes out
     * forwarded — one hop spent, proof advanced — as it would have
     * when it was heard, so a relay copy at TTL 1 or less has no
     * transmission left and is removed without being transmitted or
     * reported delivered. This mirrors the JavaScript and Rust nodes.
     */
    fun retryPending(destination: String): List<String> {
        val store = this.store ?: return emptyList()
        // One batch for the whole sweep, the pendingFor prune
        // included: markAttempt and remove per packet used to be
        // two whole-file rewrites per packet, quadratic in the
        // queue (see PacketStore.batch for the measured cost and
        // the durability argument -- a crash mid-sweep leaves the
        // pre-sweep file, delivered packets may be retried,
        // nothing stored before the sweep is lost). The batch
        // holds no lock, and the transmission itself runs outside
        // it below, so locking here is exactly what it was: the
        // router lock in short windows, never across a transport
        // call, the store's lock per method.
        return store.batch { retryPendingBatched(store, destination) }
    }

    private fun retryPendingBatched(store: PacketStore, destination: String): List<String> {
        val delivered = ArrayList<String>()
        for (packet in store.pendingFor(destination)) {
            val relay = lock.withLock { packet.origin != nodeId && packet.origin !in aliases }
            if (relay && packet.ttl <= 1) {
                // A relay copy at TTL 1 or less can never deliver:
                // forwarding it would spend its last hop on a TTL-0
                // copy every receiver drops without delivery. The
                // router no longer stores such a copy, but a store
                // file written by an older version (or edited by
                // hand) can still hold one. Remove it honestly —
                // never transmitted, never reported delivered —
                // instead of retrying a dead packet until expiry.
                // Own copies are untouched: an own TTL-1 copy still
                // goes out at TTL 1 below and can deliver.
                store.remove(packet.packetId, packet.origin)
                continue
            }
            val claim = packet.packetId to packet.origin
            if (!lock.withLock { retriesInFlight.add(claim) }) continue
            try {
                store.markAttempt(packet.packetId, packet.origin)
                // Outside the batch, as it is outside every lock: a
                // synchronous transport can bring a reply back into
                // this node on this thread, and a packet that reply
                // stores must reach the file at once, not at the
                // sweep's exit (see PacketStore.outsideBatch).
                val reached = store.outsideBatch {
                    transmitFn(if (relay) packet.forwarded() else packet)
                }
                // A broadcast has no single destination to reach: reaching
                // any neighbor hands it to the mesh (which floods it on),
                // so the stored copy has done its job.
                if (destination in reached ||
                    (destination == BROADCAST_DESTINATION && reached.isNotEmpty())
                ) {
                    store.remove(packet.packetId, packet.origin)
                    delivered.add(packet.packetId)
                }
            } finally {
                lock.withLock { retriesInFlight.remove(claim) }
            }
        }
        return delivered
    }

    /**
     * Mark a packet as seen (used for packets this node itself
     * originated). [origin] defaults to this node — the originated
     * packet's origin; the deduplication key is the
     * (packet_id, origin) pair, like in [handle].
     */
    fun markSeen(packetId: String, origin: String = nodeId) =
        lock.withLock { remember(packetId to origin) }

    private fun remember(key: Pair<String, String>) {
        if (key in seenSet) return // already recorded (better-TTL re-processing)
        if (seen.size == maxSeenPackets) {
            val oldest = seen.removeFirst()
            seenSet.remove(oldest)
            bestTtl.remove(oldest)
        }
        seen.addLast(key)
        seenSet.add(key)
    }

    /** How many distinct packets this node has seen (useful for debugging). */
    fun seenCount(): Int = lock.withLock { seenSet.size }
}

// ---------------------------------------------------------------------------
// Store-and-forward: keep packets to deliver later (SPEC, section 4.3).
//
// Mirrors `rmp/store.py` `PacketStore`, including the on-disk format
// when a path is given: one JSON object keyed by "origin:packet_id"
// (a packet_id is only unique per origin), each value
// {destination, packet, stored_at, attempts} with `packet` the
// packet's JSON dict ([RmpPacket.toDict]) and `stored_at` in epoch
// seconds (a JSON number, as Python's `time.time()` writes it; the
// entry keeps milliseconds internally, so a file written here loads
// in Python and one written by Python — or by the JavaScript/Rust
// stores — loads here). Loading rekeys from the stored packet
// itself, so a file written before the key carried the origin (bare
// packet_id keys) still loads. With no path the queue is in memory
// only, exactly as the reference's `PacketStore()`.
//
// Semantics, as in the reference: entries expire after
// [PacketStore.maxAgeSeconds] (24 h default) and the queue holds at
// most [PacketStore.maxPackets] (500 default) and
// [PacketStore.maxBytes] of encoded JSON packets (8,000,000
// default -- the count cap alone allowed 500 maximum-size packets,
// ~500 MB rewritten whole on every change), oldest evicted first
// past either cap and the just-stored packet always kept, even
// alone past the byte cap; expiry is lazy (pruned on add/pendingFor/allPending/
// destinations/size, not on contains) and also applied on load,
// where already-expired entries are dropped (not counted as
// evictions), a future stored_at is clamped to now so it cannot
// evade expiry (a surviving clamp is written back during load,
// so a shutdown with no mutating call cannot leave the future
// value on disk for the next restart to re-clamp), and both caps
// are enforced keeping the newest
// entries (cap evictions on load count in `evicted`; a valid
// pre-upgrade queue past the byte cap but within the store-file
// load cap loads and trims once, it is never quarantined for its
// size; a file past that load cap is refused untouched -- see
// [PacketStore.loadCapBytes]). Saved
// files are owner-only where POSIX modes exist. A copy of a stored
// packet with more TTL left replaces the stored one, keeping the
// original stored_at and attempt count; a copy with as much or less
// changes nothing. A file that exists but does not parse as a
// JSON object is corrupt (an empty file counts): it is quarantined
// — renamed to "<path>.corrupt" (".corrupt.1", ".corrupt.2", ...
// when taken) so the next save cannot overwrite the evidence —
// the store starts empty, and the failure is recorded in
// [PacketStore.lastLoadError] / [PacketStore.quarantinedPath]
// instead of crashing the node. A valid JSON object loads even
// when some entries are malformed; an entry that is not a
// well-formed stored packet is dropped on load
// rather than crashing a later retry — the one place this is
// stricter than the reference, which keeps such an entry until it
// is touched (the JavaScript and Rust stores do the same). A
// packet no faithful spelling inside the receiver cap carries --
// a queue written before the send-size caps can hold one -- is
// dropped on load too, counted in `undeliverableDropped` and
// written out of the file during that load, so it neither retries
// forever nor, as the protected newest entry, evicts the honest
// mail beside it (see load for the either-encoding measure); `add`,
// the queue's only other door, refuses one the same way. The
// stored destination is likewise taken from the packet itself on
// load and on a higher-TTL replacement, where the reference keeps
// the entry's original field. Saves are atomic (a fresh temp file
// in the same directory, fsynced, then renamed over the target —
// the [Identity.save] pattern), rewritten on every real change --
// a retry sweep's (and one received frame's) changes coalesced
// into one rewrite at its exit ([PacketStore.batch], whose
// durability argument is recorded there), and a truly TTL-only
// better copy requesting no rewrite at all (see [PacketStore.add]),
// each rewrite joined from the entries' cached texts so
// only a changed entry is re-spelled: simple and robust at this
// scale, and no longer quadratic in the queue.
//
// This is NOT a guaranteed mailbox: stored packets expire and the
// oldest are discarded when full. "Try again later" beats "lose
// the message"; nobody should count on delivery without an ACK.
// ---------------------------------------------------------------------------

/** How long a stored packet stays valid (24h) and how many packets fit in storage. */
const val DEFAULT_MAX_AGE_SECONDS = 24 * 3600
const val DEFAULT_MAX_PACKETS = 500

/** How many encoded JSON packet bytes the store-and-forward queue
 * holds in total: the same memorable bound as [MAX_INBOX_BYTES].
 * Eight maximum-size packets or 500 ordinary ones, whichever cap
 * lands first, so the whole-file rewrite on every change is
 * bounded near 8 MB instead of ~500 MB. A store option only, not
 * a node option, in all four implementations. */
const val DEFAULT_MAX_STORE_BYTES = 8_000_000

/** One queued entry as cap enforcement reads it: its key, when it
 * was stored and the bytes it charges. Internal so the tests can
 * hold [storeCapVictims] against the naive loop it replaced. */
internal class StoreCapRow(
    val key: Pair<String, String>,
    val storedAtMs: Long,
    val bytes: Int,
)

/**
 * The keys cap enforcement drops, in the order it drops them:
 * exactly the evictions the one-at-a-time loop made -- rescan for
 * the oldest unprotected entry (stored_at, ties earliest
 * inserted), drop it, repeat while either cap is exceeded and
 * more than one entry remains -- chosen in one sort instead of
 * refiltering and rescanning the whole queue per victim. On load
 * the file cap admits tens of thousands of minimal packets
 * against a 500-packet queue, and that loop was quadratic in the
 * excess (measured Dec/2026 on the JVM, shared loaded machine,
 * main-thread CPU, simulation only: loading 5,000 / 10,000 /
 * 20,000 valid minimal packets took about 0.72 / 2.8 / 9.8 s of
 * CPU while parsing the 20,000-entry file took about 0.08 s --
 * the excess growing with the square, at startup, before the
 * node answers anything; sorted once, the same loads took
 * about 0.12 / 0.20 / 0.41 s of CPU -- linear in the file,
 * some 24 times less at 20,000 entries, the rest being the
 * parse and the per-packet re-spelling the load cap already
 * bounds). Victims are the loop's
 * order and the count is where the loop stopped: one entry left,
 * both caps holding, or only the protected entry un-dropped.
 * [rows] are in insertion order, [totalBytes] their exact byte
 * sum, and the caps arrive already coerced to at least 0. A test
 * holds survivors, order and count against the naive loop.
 */
internal fun storeCapVictims(
    rows: List<StoreCapRow>,
    countCap: Int,
    byteCap: Long,
    totalBytes: Long,
    protected: Pair<String, String>?,
): List<Pair<String, String>> {
    if (rows.size <= 1 || (rows.size <= countCap && totalBytes <= byteCap)) {
        return emptyList()
    }
    val order = rows.indices
        .filter { rows[it].key != protected }
        .sortedWith(Comparator { a, b ->
            val byAge = rows[a].storedAtMs.compareTo(rows[b].storedAtMs)
            if (byAge != 0) byAge else a - b
        })
    val victims = ArrayList<Pair<String, String>>()
    var remaining = rows.size
    var bytes = totalBytes
    for (index in order) {
        if (remaining <= 1 || (remaining <= countCap && bytes <= byteCap)) break
        victims.add(rows[index].key)
        bytes -= rows[index].bytes
        remaining -= 1
    }
    return victims
}

class PacketStore(
    val maxAgeSeconds: Int = DEFAULT_MAX_AGE_SECONDS,
    val maxPackets: Int = DEFAULT_MAX_PACKETS,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    // The JSON file the queue persists to, or null for in memory
    // only (the default). Last, so existing positional callers keep
    // their meaning; new callers pass it by name.
    val path: Path? = null,
    // The byte budget (see [DEFAULT_MAX_STORE_BYTES]). Last, like
    // `path`, so existing positional callers keep their meaning.
    // No constructor refusal, exactly as `maxPackets` has none
    // here (the node refuses a maxPending below 1; a directly
    // built store does not): a cap below 1 is coerced to 0 where
    // it is enforced, and the newest packet is still kept alone,
    // so a zero or negative budget means "the newest only", never
    // a crash and never an unbounded queue.
    val maxBytes: Int = DEFAULT_MAX_STORE_BYTES,
) {
    // Deliberately not a data class: a changed entry is built
    // fresh (a higher-TTL replacement, a clamped stored_at on
    // load), so its cached serialization below starts empty by
    // construction instead of a copy() silently carrying the old
    // entry's text over to different fields.
    private class Entry(
        val destination: String,
        val packet: RmpPacket,
        val storedAtMs: Long,
        // The packet's encoded JSON size, cached in memory only:
        // the file format is unchanged, so old files load and the
        // size is re-measured from the packet itself.
        val bytes: Int,
        var attempts: Int = 0,
    ) {
        // This entry's exact JSON text in the store file (see
        // entryText), filled on the first save that includes it
        // and reused by every later save. Re-spelling every entry
        // on every save was most of a save's cost at the caps
        // (measured Dec/2026 on the reference machine, not a
        // phone: a small packet stored at the byte cap cost
        // ~52 ms of CPU, and 500 ordinary entries ~12 ms for a
        // ~0.4 MB file -- the packet dict, the string escapes and
        // the stored_at float repr, redone for entries that had
        // not changed). The only field that ever changes in place
        // is attempts, and markAttempt clears this with it; every
        // other change builds a fresh Entry (above), and a removed
        // or evicted entry takes its text with it. In memory only,
        // like bytes: the file format is unchanged, a loaded entry
        // re-spells once on its first save, and the text is the
        // uncached serializer's own output, so the file stays
        // byte-identical (proved against an independent oracle in
        // the tests). A stored packet is treated as immutable, as
        // the cached byte count already treated it: mutating its
        // arrays or payload map from outside after storing it is
        // misuse no accounting here ever promised to follow.
        var serialized: String? = null
    }

    // Keyed by (origin, packet_id): a packet_id is only unique per
    // origin, so keying on the id alone let a packet from another
    // origin reusing the id replace (or block) the stored genuine
    // one — the retry then sent the wrong packet, or never sent the
    // genuine one.
    private val entries = LinkedHashMap<Pair<String, String>, Entry>()

    // Sum of the entries' cached sizes. Long, not Int: the cap is
    // 8 MB, but a pre-upgrade file can sum ~500 MB (or more, hand
    // grown) before load trims it, and the accounting must not
    // wrap on the way there.
    private var totalBytes: Long = 0

    // One thread's open batch (see batch): how deep it is nested,
    // and whether a mutation inside it is owed a save at the
    // outermost exit. Per thread, never shared: a batch holds no
    // lock, so the retry sweep that runs inside one transmits
    // with the store's lock as free as it always was, another
    // thread's mutations save at once as they always did, and a
    // second retry round is never parked behind the first.
    private class BatchState(var depth: Int = 0, var dirty: Boolean = false)

    private val batchState = ThreadLocal<BatchState>()

    /**
     * Whole-file saves that reached the rewrite (a path is set,
     * no refusal, the queue spelled) since this store was
     * created. Internal, for the tests: a retry sweep's cost is
     * proved by counting saves, not by timing one on a shared
     * machine. Written only under this store's lock (or in init).
     */
    @Volatile
    internal var wholeFileSaves: Int = 0
        private set

    /**
     * Most bytes the store file may hold and still be read at
     * load: `4 * maxBytes + 1,000,000 + 65,536`, so 33,065,536 at
     * the default budget, the same rule in all four
     * implementations. It follows the effective budget actually
     * enforced -- a [maxBytes] below 1 is coerced to 0 where the
     * caps are applied, so it is coerced the same way here, and a
     * negative budget still gets the 1,065,536 floor, never a cap
     * below it. Long, not Int: four times a large Int budget
     * overflows Int.
     *
     * An honest file holds at most [maxBytes] of encoded packets
     * plus much smaller bookkeeping (a key, destination,
     * stored_at and attempts per entry) -- except that a single
     * newest packet larger than the whole budget is kept alone,
     * so the 1,000,000 term ([MAX_PACKET_BYTES], the wire cap)
     * allows one maximum wire packet even under a tiny custom
     * budget, and 64 KiB is bookkeeping slack; without that term
     * the cap could refuse the store's own file. A packet handed
     * to the store API directly, past the wire cap, is not
     * covered (SPEC 4.3). A legacy pre-upgrade queue
     * within the cap still loads and trims to the caps exactly as
     * before. Past the cap the file is not read at all -- without
     * this bound a hand-grown or hostile file was an unbounded
     * startup parse and memory cost, paid whole before any cap
     * could trim it. A file of exactly this many bytes loads; one
     * byte more is refused untouched (see load).
     */
    val loadCapBytes: Long =
        4L * maxBytes.coerceAtLeast(0) + MAX_PACKET_BYTES + 65_536L

    /**
     * Most entries the store file may carry and still be parsed
     * at load, the same two rules in all four implementations:
     * [loadCapTopLevelEntries] members in the top-level object
     * (`4 * maxPackets + 512`) and [loadCapTotalEntries]
     * container entries in total (`1,040 * maxPackets + 65,536`
     * -- every object member and array item at every level, the
     * top level included). Both follow the effective packet cap
     * actually enforced, coerced to at least 0 as the caps coerce
     * it, and both are Long: 1,040 times a large Int cap
     * overflows Int.
     *
     * The byte cap alone still admitted a cap-sized file of tiny
     * tokens, parsed whole at startup before any cap could trim
     * it (measured Dec/2026 on the JVM, shared loaded machine,
     * main-thread CPU, simulation only, not a phone: a
     * 33,065,527-byte file of 2,848,053 tiny members took about
     * 1.15 s of CPU and some 340 MB of heap to load, one
     * 16,500,000-item array about 1.50 s and some 325 MB, both
     * to start empty, one run each; refused inside the parser
     * they take some 25-50 ms and 65-110 ms of CPU warm, about
     * 65 MB of heap, most of it the read and decode of a file
     * the byte cap already bounds, and an honest 500-packet
     * queue loaded in the same some 20-30 ms either way). So
     * the caps live inside the hand parser ([JsonParser.parseWithEntryCaps]), aborting
     * at the first entry past one, entries charged as encountered
     * -- a repeated key counts, though a duplicate within the
     * caps still quarantines as malformed, as it always did.
     *
     * An honest file never meets them: it holds at most
     * [maxPackets] entries (one lone newest packet under a cap
     * coerced to 0, far under the 512 floor), and one stored
     * entry is its top-level member, four bookkeeping fields and
     * a packet of at most the wire's 1,024 container entries --
     * 1,029 against the 1,040 charged per packet, with 64K of
     * slack besides. A packet handed to the store API directly,
     * past the wire caps, is not covered, exactly as under
     * [loadCapBytes]. The multiples leave room for a queue
     * written under a larger cap to load and trim once, but only
     * so far, and the break is declared: shrink the packet cap
     * past what these multiples admit and the file is refused
     * intact -- not quarantined, not trimmed to the cap, no later
     * save overwriting it (see load) -- recoverable by raising
     * the cap again. Exactly either cap loads; one entry more is
     * refused. The byte cap is judged first, before a byte is
     * read, so a file past both is refused for its size.
     */
    val loadCapTopLevelEntries: Long =
        4L * maxPackets.coerceAtLeast(0) + 512L

    /** The total-entry half of [loadCapTopLevelEntries]. */
    val loadCapTotalEntries: Long =
        1_040L * maxPackets.coerceAtLeast(0) + 65_536L

    /**
     * Encoded JSON bytes currently queued (the sum charged
     * against [maxBytes]). Reading prunes expired entries first,
     * as [size] does, so the total never counts a packet the
     * queue no longer holds.
     */
    val storedBytes: Long
        @Synchronized get() {
            prune()
            return totalBytes
        }

    /**
     * The size a packet charges against the byte budget: its
     * encoded JSON length, in all four implementations, because
     * the store file is JSON -- deliberately not the inbox's
     * CBOR-preferred measure. `dumpsSpaced` spells what Python's
     * `json.dumps(sort_keys=True)` spells (sorted keys, ", " and
     * ": " separators, ASCII escapes, Python float repr), so the
     * same packet charges the same bytes here as in the reference.
     *
     * Throws [IllegalArgumentException] for a packet JSON cannot
     * spell (a wrong-length ttl_proof, raw bytes in the payload):
     * nothing unmeasurable is ever stored, and no stored entry
     * silently charges 0. A packet the node stores always
     * measures -- a relay copy verified first, which needs the
     * same JSON spelling for its signature, and an originated
     * packet was signed over it -- so this refuses only direct
     * misuse, before any mutation, instead of the old behavior
     * (kept in memory, then poisoning every later save, whose
     * `toDict` threw the same way and was recorded).
     */
    private fun encodedStoreBytes(packet: RmpPacket): Int =
        packet.toJsonBytes().size

    /** The size the store charges and whether any receiver could
     * accept the packet, from one JSON judgment in the ordinary
     * case: a faithful JSON spelling IS [RmpPacket.toJsonBytes]
     * (see [jsonWireBytes]), so its length is the charged size and
     * no CBOR encode is owed. Only a packet with no JSON spelling
     * pays the plain encoding -- which still throws for a packet
     * that cannot be JSON-encoded at all, as [add] always did --
     * and the CBOR judgment. Mirrors the Python store's
     * `_encoded_size_and_deliverable`. */
    private fun encodedSizeAndDeliverable(packet: RmpPacket): Pair<Int, Boolean> {
        val raw = jsonWireBytes(packet)
        if (raw != null) return raw.size to true
        return encodedStoreBytes(packet) to (cborWireBytes(packet) != null)
    }

    /** Insert or replace an entry, keeping [totalBytes] exact. */
    private fun putEntry(key: Pair<String, String>, entry: Entry) {
        entries.put(key, entry)?.let { totalBytes -= it.bytes }
        totalBytes += entry.bytes
    }

    /** Remove an entry if present, keeping [totalBytes] exact. */
    private fun removeEntry(key: Pair<String, String>) {
        entries.remove(key)?.let { totalBytes -= it.bytes }
    }

    /**
     * Evict oldest first until both caps hold -- never one
     * eviction only, because one large packet can put the queue
     * many packets past the byte cap. Oldest is by stored_at,
     * ties in insertion order, as the count cap always read it.
     * The [protected] entry (the one just added or replaced, or
     * the newest on load) is never the one dropped, and
     * enforcement stops at one entry: the newest packet is kept
     * even when it alone exceeds the cap, exactly as the inbox
     * keeps the just-delivered message. Evictions count in
     * [evicted]. There is no per-origin quota: a flood of large
     * packets evicts honest queued mail faster than the count
     * cap did, the same trust model as before, declared rather
     * than smuggled into a new rule here. The victims are chosen
     * in one sort ([storeCapVictims], which records why and what
     * the rescan per victim cost on load); a queue already
     * within both caps -- the ordinary add -- pays only the two
     * comparisons below, as it always did. Survivors keep their
     * insertion order: removal from the linked map moves nothing
     * else.
     */
    private fun evictPastCaps(protected: Pair<String, String>?) {
        val countCap = maxPackets.coerceAtLeast(0)
        val byteCap = maxBytes.coerceAtLeast(0).toLong()
        if (entries.size <= 1 ||
            (entries.size <= countCap && totalBytes <= byteCap)
        ) {
            return
        }
        val victims = storeCapVictims(
            entries.map { (key, entry) ->
                StoreCapRow(key, entry.storedAtMs, entry.bytes)
            },
            countCap, byteCap, totalBytes, protected,
        )
        for (victim in victims) removeEntry(victim)
        evicted += victims.size
    }

    /**
     * Queued packets evicted to make room (oldest first) since this
     * store was created. Expiry does not count here; the node's
     * `pendingDropped` reads this (mirrors the JavaScript/Rust
     * stores' `evicted`).
     */
    @Volatile
    var evicted: Int = 0
        private set

    /**
     * Packets dropped as undeliverable since this store was
     * created: no faithful spelling of them inside the
     * [MAX_PACKET_BYTES] receiver cap exists (see
     * [hasWireSpelling]) -- past the cap in both encodings, or
     * past it as JSON while the CBOR form drops signed content or
     * cannot be produced at all. Both of the queue's doors judge
     * it, as in the Python and Rust stores: load drops one a queue
     * written before the send-size caps still holds, and [add]
     * refuses one handed to it -- which a node path really can do,
     * because the receiver cap bounds the frame that ARRIVED, not
     * this node's re-spelling of it (a literal-UTF-8 packet inside
     * the cap re-spells to ASCII escapes far past it). Counted
     * apart from [evicted] — nothing was dropped to make room, and
     * a queue shortened by this cleanup must not read as cap
     * pressure — and apart from expiry and malformed entries,
     * which stay uncounted as before. Named for the verdict, not
     * the size: a small packet whose only spellings are lossy or
     * malformed is undeliverable without being oversized.
     */
    @Volatile
    var undeliverableDropped: Int = 0
        private set

    /**
     * The last save failure, if the file could not be written (the
     * in-memory queue still holds the packets; only a restart would
     * lose them). A store mutation never throws for I/O, in any
     * implementation: the packet was already relayed or queued by
     * the caller, the node's receive/send paths return statuses,
     * not errors, and run on radio callback threads — an exception
     * escaping `add` there would kill the callback that was
     * delivering a packet and protect nothing. So the failure is
     * recorded here for the caller to surface instead of vanishing
     * (the Rust store's `last_save_error` approach), the in-memory
     * queue stays authoritative, and the next successful save
     * persists everything and clears it. Nothing retries the save
     * until that next mutation, and a restart before it loses the
     * in-memory queue: this error is the only signal.
     */
    @Volatile
    var lastSaveError: String? = null
        private set

    /**
     * Why the store file found at load was not loaded, or null
     * when the file was missing (first run) or loaded cleanly.
     * Set whenever load found corruption — the file existed but
     * did not parse as a JSON object (an empty file counts) —
     * whether or not the quarantine rename below succeeded, and
     * likewise for an unreadable file, a PEM identity file, a
     * file past [loadCapBytes] (naming its size and the cap) or
     * past an entry cap (naming the cap), so
     * the caller can surface that queued packets may have been
     * lost instead of the store silently starting empty.
     */
    @Volatile
    var lastLoadError: String? = null
        private set

    /**
     * Where a corrupt store file was quarantined at load
     * ("<path>.corrupt", or ".corrupt.1", ".corrupt.2", ... when
     * that name was taken), or null when no corruption was found
     * or the rename failed. The quarantined file is never touched
     * again: saves write a fresh file at [path], so the corrupt
     * bytes survive for inspection instead of being overwritten
     * by the next save.
     */
    @Volatile
    var quarantinedPath: String? = null
        private set

    // The file at `path` is a PEM identity file, not a queue:
    // never quarantine or overwrite it (see load).
    private var foreignFile: Boolean = false

    // The file at `path` was past loadCapBytes at load, and this
    // is the size measured then: it was never read, so never
    // quarantine or overwrite it either (see load). Kept apart
    // from foreignFile so a refused save names the real reason,
    // never the PEM one.
    private var oversizedFileBytes: Long? = null

    // The file at `path` was past an entry cap at load, in the
    // words that name which cap and its size: the parse aborted
    // inside it, so its content was never examined whole and it
    // is never quarantined or overwritten either (see load) --
    // the byte cap's mechanism, kept apart from it so a refused
    // save names the real reason.
    private var entryCappedFile: String? = null

    init {
        if (path != null) load()
    }

    /**
     * Run [block] with this thread's saves coalesced: a mutation
     * inside (add, remove, markAttempt, a prune a read triggers)
     * changes the in-memory queue at once and marks the batch
     * dirty instead of rewriting the whole file, and the
     * outermost exit writes it once, atomically, exactly as one
     * mutation's save always did -- also when [block] throws, so
     * an exception mid-sweep still persists what the sweep
     * already did before it propagates. A batch that changed
     * nothing writes nothing. Batches nest by depth; only the
     * outermost exit saves. Returns [block]'s value.
     *
     * This exists for the retry sweep, the one store path no rate
     * limit bounds: retrying a full queue did two whole-file
     * rewrites per packet (markAttempt, then remove), quadratic
     * in the queue and seconds of CPU at the caps (measured
     * Dec/2026 on the reference machine, not a phone) -- a
     * user-visible stall in exactly the moment the store exists
     * for. Inside a batch the same sweep is one save.
     *
     * Durability, stated plainly: a crash (or a killed process)
     * mid-batch leaves the file as it was before the batch. No
     * packet stored before the batch is lost, which is the
     * guarantee that matters; a packet the sweep delivered may be
     * retried after a restart -- at-least-once, and deduplication
     * already handles copies -- and the sweep's attempt
     * increments may be lost with it (an attempt is still
     * recorded before its transmission, it is only durable at
     * the exit). What a batch never does is defer a packet that
     * arrives from outside it: the state is per thread, so a
     * receive on a radio callback thread saves at once, and every
     * transmission runs outside its batch (the sweep's and the
     * router's -- see outsideBatch), so even a synchronous
     * transport delivering a reply back into this node on the
     * batch's own thread stores that packet durably in the reply
     * frame's own save, not at the outer exit. One received packet
     * frame runs in one batch for the same reason a sweep does
     * (see handlePacket).
     *
     * Coalescing, not a transaction: there is no isolation and no
     * rollback. Reads inside see the mutations, another thread
     * sees them too and its own save writes them out with its
     * change (more durable, never less; the exit save then
     * rewrites the same queue once more), and no lock is held
     * across [block] -- the store's lock is taken per method and
     * for the exit save, the same windows as before, so a batch
     * can neither deadlock a transmission nor park another
     * thread behind one. A failed exit save lands in
     * [lastSaveError] like any save, and the next mutation
     * retries it; the dirty mark is not kept past the exit.
     */
    fun <T> batch(block: () -> T): T {
        val state = batchState.get() ?: BatchState().also { batchState.set(it) }
        state.depth += 1
        try {
            return block()
        } finally {
            state.depth -= 1
            if (state.depth == 0) {
                // Cleared before the save, so the save itself is
                // not deferred by the batch it is closing, and a
                // pooled thread carries no state into its next job.
                batchState.remove()
                // save() expects this store's lock, as every
                // synchronized mutation held it; it never throws,
                // so an exception out of the block still propagates
                // as itself after the queue is written.
                if (state.dirty) synchronized(this) { save() }
            }
        }
    }

    /**
     * Run [block] as if this thread had no batch open, then put
     * the batch back. The retry sweep transmits through here: a
     * transmission can deliver synchronously to a neighbor whose
     * reply comes back into this node on the same thread, and a
     * packet that reply stores is new mail, not sweep bookkeeping
     * -- it must reach the file at once, not wait for a sweep
     * that may crash first. A save in there writes the sweep's
     * mutations so far with it (more durable, never less); the
     * batch stays dirty, so its exit still writes the final
     * queue once. With no batch open this is just [block].
     */
    internal fun <T> outsideBatch(block: () -> T): T {
        val saved = batchState.get() ?: return block()
        batchState.remove()
        try {
            return block()
        } finally {
            batchState.set(saved)
        }
    }

    // -- persistence ----------------------------------------------------

    private fun load() {
        val file = path ?: return
        // Missing file: first run, a clean empty start — no error,
        // no quarantine.
        if (!Files.exists(file)) return
        // The length, before a single byte is read: past the load
        // cap the file is refused untouched -- not read, not
        // parsed, not quarantined or renamed, and no later save
        // overwrites it (see save) -- because its content was
        // never examined, so it is neither known corrupt nor
        // known ours to replace; it may be a queue written under
        // a far larger budget, recoverable by raising this one.
        // Exactly the cap loads. Within it, load is unchanged.
        val fileBytes = try {
            Files.size(file)
        } catch (e: Exception) {
            // Unmeasurable is unreadable, not corrupt: the same
            // recorded empty start as a failed read below.
            lastLoadError = "could not read store file: ${e.message ?: e}"
            return
        }
        if (fileBytes > loadCapBytes) {
            oversizedFileBytes = fileBytes
            lastLoadError = "store file is $fileBytes bytes, past the $loadCapBytes-byte load cap — refusing to read or touch it; move or shrink it, or raise the store byte budget"
            return
        }
        val text = try {
            // readAllBytes + String, not Files.readString: the same
            // one-code-path rule as Identity.load (readString is a
            // Java 11 API Android only provides from API 33).
            String(Files.readAllBytes(file), Charsets.UTF_8)
        } catch (e: Exception) {
            // Unreadable is not corrupt: the path may be a
            // directory or lack permission, and quarantining would
            // rename something that was never a store file.
            // Record it and start empty, as in the JavaScript
            // store; only content that was read and does not
            // parse is quarantined.
            lastLoadError = "could not read store file: ${e.message ?: e}"
            return
        }
        if (text.trimStart().startsWith("-----BEGIN ")) {
            // A PEM identity file pointed at by mistake (the same
            // path given for identity and store): not a corrupt
            // queue, so no quarantine — and save must never
            // overwrite it either.
            foreignFile = true
            lastLoadError = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
            return
        }
        val data = try {
            // The entry caps, inside the parser (see
            // loadCapTopLevelEntries): the byte cap above was
            // judged first, before reading, and a file within
            // both caps parses exactly as it always did.
            JsonParser.parseWithEntryCaps(
                text, loadCapTopLevelEntries, loadCapTotalEntries,
            )
        } catch (e: JsonEntryCapExceeded) {
            // Past an entry cap is not corrupt: the parse stopped
            // at the first entry past it, so the file was never
            // examined whole -- it may be a queue written under a
            // far larger packet cap. Refused intact, as past the
            // byte cap: empty start, no quarantine or rename, and
            // no later save overwrites it (see save). Malformed
            // within the caps still quarantines below.
            entryCappedFile = e.message
            lastLoadError = "store file carries ${e.message} — refusing to touch it; move or shrink it, or raise the store packet cap"
            return
        } catch (e: Exception) {
            // The file exists but does not parse (an empty file
            // counts): corrupt. Quarantine it and start empty
            // instead of crashing the node — and instead of the
            // next save silently overwriting the evidence.
            quarantine(file, e.message ?: e.toString())
            return
        }
        if (data !is Map<*, *>) {
            // Valid JSON, but not a store object: corrupt the same
            // way, quarantined the same way.
            quarantine(file, "store file is not a JSON object")
            return
        }
        for (rawEntry in data.values) {
            // Rekey from the stored packet itself: files written
            // before the key carried the origin used the bare
            // packet_id, and the packet dict names its origin. The
            // packet is validated with the wire layer's exact-type
            // rules; an entry that is not a stored packet (bad
            // packet, no stored_at, negative attempts) is dropped
            // here, not left to crash a retry.
            val entry = rawEntry as? Map<*, *> ?: continue
            val storedAtSeconds = when (val raw = entry["stored_at"]) {
                is Long -> raw.toDouble()
                is Int -> raw.toDouble()
                is Double -> raw
                else -> continue
            }
            if (!storedAtSeconds.isFinite()) continue
            val attempts = when (val raw = entry["attempts"]) {
                is Long -> if (raw in 0..Int.MAX_VALUE.toLong()) raw.toInt() else continue
                is Int -> if (raw >= 0) raw else continue
                else -> continue
            }
            @Suppress("UNCHECKED_CAST")
            val packetDict = entry["packet"] as? Map<String, JsonValue> ?: continue
            val packet = try {
                RmpPacket.fromDict(packetDict)
            } catch (e: Exception) {
                continue
            }
            // Measured from the packet itself (the file carries no
            // size); an entry JSON cannot re-spell is dropped like
            // any other malformed entry, never stored unmeasured
            // and never a crash out of construction.
            val (bytes, deliverable) = try {
                encodedSizeAndDeliverable(packet)
            } catch (e: Exception) {
                continue
            }
            // A packet no receiver could ever accept is dropped
            // here, counted in `undeliverableDropped`, never queued
            // again: a queue written before the send-size caps (or
            // edited by hand) can hold one with no faithful spelling
            // inside the receiver cap, and keeping it was not neutral
            // -- every retry re-encoded megabytes only for each
            // transport to refuse the frame (or, worse, to emit a
            // lossy CBOR frame the destination dropped as invalid
            // while the retry counted it delivered and deleted it),
            // and as the newest entry past the byte budget it was
            // the protected one, so load evicted the honest queued
            // mail beside it and kept the undeliverable packet alone.
            // The measure is the faithful spelling, not one encoding
            // and not a length: a packet whose JSON spelling fits
            // the cap is kept without a CBOR encode (a canonical
            // `+0000` timestamp has no CBOR spelling here and still
            // delivers over JSON), a near-cap encrypted packet past
            // the cap as base64 JSON is kept on its faithful CBOR
            // (judging the stored JSON alone would delete honest
            // mail), and a packet past the cap as JSON whose CBOR
            // fits only by dropping a signed extra field is dropped
            // -- that CBOR verifies nowhere, however comfortably it
            // fits. Exactly the cap, in either encoding, is kept:
            // the receiver refuses only past it. The fragmented cap
            // is deliberately not judged here: the queue carries no
            // reliable-send intent (the tracker is in memory only),
            // and a packet past what LoRa fragments carry still
            // rides a larger radio whole, so dropping it would
            // delete deliverable mail -- on a fragmenting radio
            // alone it simply never goes out, never counts as
            // reached, and expires, as a large received packet
            // always did.
            if (!deliverable) {
                undeliverableDropped += 1
                continue
            }
            // A repeated rekeyed entry overwrites in place, keeping
            // the first insertion position (the reference's dict),
            // and putEntry un-accounts the entry it replaced.
            putEntry(
                packet.origin to packet.packetId,
                Entry(
                    destination = packet.destination,
                    packet = packet,
                    storedAtMs = Math.round(storedAtSeconds * 1000.0),
                    bytes = bytes,
                    attempts = attempts,
                ),
            )
        }
        // The file is not trusted to respect this store's limits: it
        // may have been written by a store with a larger cap or a
        // longer expiry, or edited by hand. Enforce both here, so
        // load never resurrects more than the queue can hold.
        val now = clockMs()
        val expiryCutoffMs = now - maxAgeSeconds * 1000L
        val clampedKeys = mutableSetOf<Pair<String, String>>()
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val mutableEntry = iterator.next()
            val entry = mutableEntry.value
            when {
                // Already expired at load: dropped, not evicted --
                // expiry never counts in `evicted`. Compared
                // against the cutoff rather than by subtraction, so
                // a stored_at far in the past (even one that
                // saturated to Long.MIN_VALUE above) cannot wrap
                // the age negative and survive.
                entry.storedAtMs < expiryCutoffMs -> {
                    totalBytes -= entry.bytes
                    iterator.remove()
                }
                // A future stored_at would evade expiry until that
                // future time plus the full max age; clamp it to
                // now, so the entry ages from load like any other.
                entry.storedAtMs > now -> {
                    // A fresh entry, not a mutated one: its cached
                    // serialization starts empty (see Entry).
                    mutableEntry.setValue(
                        Entry(entry.destination, entry.packet, now, entry.bytes, entry.attempts),
                    )
                    clampedKeys.add(mutableEntry.key)
                }
            }
        }
        // Both caps, keeping the newest: the same eviction loop
        // add runs, protecting the newest entry by stored_at (on
        // a tie the later-inserted one, the more recent arrival
        // when the timestamps cannot tell them apart), so a single
        // newest packet larger than the whole byte cap loads alone
        // instead of being dropped. Survivors keep their original
        // insertion order, and cap evictions count in `evicted`.
        // Within the byte and entry caps no size check quarantines
        // an oversized queue: a legitimate pre-upgrade file parses
        // whole once and trims here. A file past any of them never
        // reaches this point (see the checks at the top of load),
        // so that one-time parse is bounded too.
        val newest = entries.entries.withIndex()
            .maxWithOrNull(
                compareBy<IndexedValue<Map.Entry<Pair<String, String>, Entry>>> {
                    it.value.value.storedAtMs
                }.thenBy { it.index },
            )
            ?.value?.key
        evictPastCaps(newest)
        if (undeliverableDropped > 0 || clampedKeys.any { it in entries }) {
            // A surviving clamp must reach the file during load,
            // before construction returns: clamping only in
            // memory left the future stored_at on disk whenever
            // no mutating call happened before shutdown, so every
            // restart re-clamped it to that restart's now and the
            // entry never expired. Writing the normalized queue
            // back here makes the entry age from this load across
            // restarts. A clamped entry the cap just evicted
            // needs no write, and a clean load that clamped
            // nothing must not rewrite the file at all. An
            // undeliverable drop reaches the file the same way and for
            // the same reason: dropped only in memory, the
            // undeliverable megabytes stayed on disk whenever no
            // mutating call happened before shutdown, re-parsed and
            // re-dropped at every restart; written back here, the
            // packet is gone from the file too, the honest entries
            // beside it exactly as they loaded. save()
            // never throws; a failure lands in lastSaveError and
            // the in-memory queue still holds the clamp.
            save()
        }
    }

    /**
     * Record a corrupt store file and move it aside: renamed to
     * "<path>.corrupt", or ".corrupt.1", ".corrupt.2", ... — the
     * first free name, so an earlier quarantine is never
     * overwritten either. [lastLoadError] is set either way; if
     * the rename itself fails the store still starts empty and
     * [quarantinedPath] stays null (the next save may then
     * overwrite the corrupt file, but the recorded error says
     * corruption was found). Never throws: load runs in init, on
     * the node's construction path.
     */
    private fun quarantine(file: Path, error: String) {
        lastLoadError = error
        try {
            var candidate = file.resolveSibling(file.fileName.toString() + ".corrupt")
            var suffix = 1
            while (Files.exists(candidate)) {
                candidate = file.resolveSibling(
                    file.fileName.toString() + ".corrupt." + suffix,
                )
                suffix += 1
            }
            // No REPLACE_EXISTING: a name that appeared since the
            // check fails the rename rather than clobbering it.
            Files.move(file, candidate)
            quarantinedPath = candidate.toString()
        } catch (e: Exception) {
            quarantinedPath = null
        }
    }

    /**
     * One entry's exact JSON text in the store file, spelled by
     * the same [CanonicalJson.dumps] the whole file always went
     * through and then cached on the entry (see [Entry.serialized]
     * for when the cache is dropped). Canonical spelling sorts
     * keys at every level and depends on nothing outside the
     * value, so an entry spelled alone is character for character
     * what spelling the whole store put in its place.
     */
    private fun entryText(entry: Entry): String =
        entry.serialized ?: CanonicalJson.dumps(
            linkedMapOf<String, JsonValue>(
                "destination" to entry.destination,
                "packet" to entry.packet.toDict(),
                // Epoch seconds as a JSON number, as Python
                // writes it; milliseconds internally.
                "stored_at" to entry.storedAtMs / 1000.0,
                "attempts" to entry.attempts,
            ),
        ).also { entry.serialized = it }

    /**
     * The whole store file's text: the entries' cached texts
     * joined under their "origin:packet_id" keys, keys sorted by
     * code point and escaped exactly as [CanonicalJson.dumps] of
     * the whole map sorted and escaped them, compact separators
     * included -- byte-identical to the uncached serializer, an
     * empty queue included ("{}"). Building the keyed map first,
     * in entry order, keeps even a crafted key collision (an
     * origin or packet_id carrying a ":", direct API misuse)
     * resolving the way it always did: the later entry wins the
     * one file key. Callers hold this store's lock.
     */
    private fun serializeStore(): String {
        val byKey = LinkedHashMap<String, String>()
        for ((key, entry) in entries) {
            byKey["${key.first}:${key.second}"] = entryText(entry)
        }
        // Near the file's size, so an 8 MB queue is not re-copied
        // at every doubling; bounded, so a hand-grown queue past
        // the caps does not demand its whole size up front.
        val out = StringBuilder(
            minOf(totalBytes + 65_536L, 16_777_216L).coerceAtLeast(16L).toInt(),
        )
        out.append('{')
        byKey.keys.sortedWith(::compareCodePoints).forEachIndexed { i, key ->
            if (i > 0) out.append(',')
            CanonicalJson.writeString(out, key)
            out.append(':')
            out.append(byKey[key])
        }
        out.append('}')
        return out.toString()
    }

    /**
     * Rewrite the file from the in-memory queue -- or, inside this
     * thread's batch, mark it dirty and leave the rewrite to the
     * batch's exit (see [batch]). Never throws: a failure lands
     * in [lastSaveError] (see there for why). Callers hold this
     * store's lock (every synchronized method does, the batch
     * exit takes it for its save; [load] runs in init, before the
     * store is shared).
     */
    private fun save() {
        // Inside this thread's batch a mutation owes one save at
        // the outermost exit, not a rewrite of its own (see
        // batch). Checked before the path, so an in-memory store
        // batches the same way and its exit save is the no-op
        // below.
        batchState.get()?.let {
            it.dirty = true
            return
        }
        val file = path ?: return
        if (foreignFile) {
            lastSaveError = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
            return
        }
        oversizedFileBytes?.let { fileBytes ->
            // Never read at load, so never ours to replace: the
            // in-memory queue stays authoritative and every save
            // refuses with this reason of its own, until the
            // operator moves or shrinks the file (or raises the
            // budget) and restarts.
            lastSaveError = "store file is $fileBytes bytes, past the $loadCapBytes-byte load cap — refusing to overwrite it; move or shrink it, or raise the store byte budget"
            return
        }
        entryCappedFile?.let { capped ->
            // Never examined whole at load, so never ours to
            // replace, exactly as past the byte cap above: the
            // in-memory queue stays authoritative and every save
            // refuses naming the entry cap, until the operator
            // moves or shrinks the file (or raises the packet
            // cap) and restarts.
            lastSaveError = "store file carries $capped — refusing to overwrite it; move or shrink it, or raise the store packet cap"
            return
        }
        try {
            // The same JSON object Python's json.dumps writes
            // (sorted keys here; Python preserves insertion order
            // — both load either), joined from the entries' cached
            // texts: byte-identical to spelling the whole queue
            // again, at the cost of the entries that changed.
            val bytes = serializeStore().toByteArray(Charsets.UTF_8)
            wholeFileSaves += 1
            val dir = file.toAbsolutePath().parent
            Files.createDirectories(dir)
            val tmp = Files.createTempFile(dir, file.fileName.toString() + ".", ".tmp")
            try {
                // Owner-only before any content is written: the
                // queue holds other people's packets, so it is not
                // world-readable just because the umask allows it.
                restrictPermissions(tmp)
                FileChannel.open(tmp, StandardOpenOption.WRITE).use { channel ->
                    val buffer = ByteBuffer.wrap(bytes)
                    while (buffer.hasRemaining()) {
                        channel.write(buffer)
                    }
                    channel.force(true)
                }
                try {
                    Files.move(
                        tmp, file,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                } catch (e: AtomicMoveNotSupportedException) {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING)
                }
            } finally {
                // No-op after a successful move (the temp name is
                // gone); removes the partial temp file after a
                // failed save.
                runCatching { Files.deleteIfExists(tmp) }
            }
            // The move normally carries the temp file's owner-only
            // mode over; restate it on the final name in case the
            // filesystem did not preserve it.
            restrictPermissions(file)
            lastSaveError = null
        } catch (e: Exception) {
            lastSaveError = e.message ?: e.toString()
        }
    }

    /**
     * Best-effort owner-only permissions (rw-------) on a store
     * file. Fully qualified names, so no import outside this class
     * changes. A non-POSIX filesystem (or Android storage that does
     * not expose POSIX modes) throws here; that must never fail
     * the save itself, so every failure is swallowed.
     */
    private fun restrictPermissions(file: Path) {
        try {
            Files.setPosixFilePermissions(
                file,
                java.nio.file.attribute.PosixFilePermissions
                    .fromString("rw-------"),
            )
        } catch (e: Exception) {
            // Best effort only; see above.
        }
    }

    // -- operations -------------------------------------------------------

    /**
     * True when two packets are equal in every field except ttl
     * and ttl_proof -- [RmpPacket.equals] with exactly those two
     * left out, arrays by content. This is what a genuine copy of
     * one packet looks like (relaying spends a hop and advances the
     * proof, nothing else moves); an id reused for different
     * content fails it on whichever field moved.
     */
    private fun sameExceptTtl(a: RmpPacket, b: RmpPacket): Boolean =
        a.type == b.type && a.origin == b.origin &&
            a.originPubkey.contentEquals(b.originPubkey) &&
            a.destination == b.destination && a.payload == b.payload &&
            a.packetId == b.packetId && a.timestamp == b.timestamp &&
            (a.signature == null) == (b.signature == null) &&
            (a.signature == null || a.signature.contentEquals(b.signature))

    /**
     * Store a packet to try delivering later. Returns true when the
     * store changed: a new packet, or a stored packet replaced by a
     * better copy. Returns false when nothing changed (already stored
     * with as much or more TTL left).
     *
     * A copy of an already-stored packet with more hops left replaces
     * the stored one. The first copy a relay hears can arrive via a
     * long detour (little TTL left); a later copy via the short path
     * has more hops left, and retrying the stale copy would travel
     * fewer hops than the packet still has. The original storage time
     * and the attempt count are kept: the expiry still runs from
     * when the packet was first stored, and retries already made
     * still count. Copies of one packet differ only in TTL and
     * ttl_proof (the packetId, origin, payload and signature are
     * the same), so replacing the payload is safe. A packet from a DIFFERENT
     * origin reusing the same packetId is a different packet: it
     * gets its own entry and can neither replace nor block this one
     * (the id travels in cleartext, so anyone can reuse it).
     *
     * A truly TTL-only replacement requests no save. The router
     * deliberately does not charge a better-TTL copy to the origin's
     * rate limit again (the origin already paid for this packet
     * once), so saving here let an uncharged frame buy the store's
     * most expensive operation -- the whole file rewritten and
     * fsynced, flash wear included on a phone. When the stored
     * packet is equal to the new one except ttl and ttl_proof and
     * the encoded size is unchanged, the entry is updated in memory
     * only (a fresh entry, so no cached text spells the stale copy)
     * and the improvement rides the next real save, whoever's it
     * is: alone in a batch it is not even a dirty mark, with a real
     * mutation it is in that one save. Durability, stated plainly:
     * the old entry is already durable, so a crash or kill before
     * that save loses only the TTL improvement, never mail, and the
     * reloaded queue is the pre-improvement one intact. The rate
     * limiter is not charged either -- the fix removes the cost,
     * not the exemption. Anything else is a real mutation and saves
     * exactly as before: an id reused for a different destination,
     * payload, signature or encoded size, and this call's own prune
     * or eviction side effects (an expiry pruned above saved before
     * the replacement, so reload keeps it gone and the old TTL
     * intact). The store's lock covers the deferred entry like any
     * other, so another thread reads the improved copy whole, never
     * torn, and its save persists it.
     */
    @Synchronized
    fun add(packet: RmpPacket): Boolean {
        prune()
        val key = packet.origin to packet.packetId
        val existing = entries[key]
        if (existing != null && packet.ttl <= existing.packet.ttl) return false
        // Measured before any mutation (see encodedStoreBytes), so
        // a packet that cannot be JSON-encoded at all throws with
        // the queue untouched, as it always did -- and judged for
        // deliverability in the same breath. The queue's other
        // door, the same rule as load (see `undeliverableDropped`):
        // a packet no receiver could accept a spelling of -- handed
        // in past the caps, or received in a compact spelling this
        // node cannot reproduce inside the receiver cap -- is
        // refused counted, with the queue untouched, instead of
        // retried until expiry or counted delivered on a lossy
        // frame. A better-TTL copy in that shape is refused too:
        // the copy already queued was deliverable when it entered,
        // and swapping it for an impossibility would lose mail a
        // retry could still carry.
        val (bytes, deliverable) = encodedSizeAndDeliverable(packet)
        if (!deliverable) {
            undeliverableDropped += 1
            return false
        }
        if (existing != null) {
            // Re-accounted: the key is only (origin,
            // packet_id), so an id-reusing better copy can swap a
            // small packet for a maximum-size one, and the loop
            // evicts the oldest OTHER entries -- the replaced entry
            // keeps its original stored_at and may itself be the
            // oldest, so it is the protected one.
            // A fresh entry keeping the original stored_at and
            // attempts: its cached serialization starts empty, so
            // the better copy can never be saved as the stale
            // one's text (see Entry).
            // Truly TTL-only (see above): equal except ttl and
            // ttl_proof, the entry's destination the packet's own,
            // and the encoded size -- so the byte accounting and
            // both caps -- unchanged. Anything the comparison cannot
            // prove equal (a payload value with no structural
            // equality, say) reads as different and saves, the safe
            // side.
            val ttlOnly = bytes == existing.bytes &&
                existing.destination == packet.destination &&
                sameExceptTtl(existing.packet, packet)
            putEntry(
                key,
                Entry(
                    destination = packet.destination,
                    packet = packet,
                    storedAtMs = existing.storedAtMs,
                    bytes = bytes,
                    attempts = existing.attempts,
                ),
            )
            val evictedBefore = evicted
            evictPastCaps(key)
            // No save requested for the improvement alone -- not
            // even a batch's dirty mark, since save() is what marks
            // it. An eviction is a real mutation and still saves;
            // with the size and count unchanged the caps that held
            // before still hold, so that guard is for the invariant,
            // not a path a TTL-only copy can reach.
            if (!ttlOnly || evicted != evictedBefore) save()
            return true
        }
        putEntry(
            key,
            Entry(packet.destination, packet, clockMs(), bytes),
        )
        evictPastCaps(key)
        save()
        return true
    }

    // Oldest first by stored_at, ties in insertion order (the sort
    // is stable), in all four implementations. Map order alone is
    // not that order: this store saves canonical JSON with sorted
    // keys, so a reloaded queue iterated by "origin:packet_id" --
    // random packet ids, not age -- and a hand-edited or foreign
    // file can list entries in any order at all. Sorting on read
    // (the queue holds at most a few hundred entries) makes the
    // documented order hold however the entries arrived, while a
    // same-timestamp tie keeps the order they arrived in, exactly
    // as eviction reads it.
    private fun oldestFirst(): List<Entry> =
        entries.values.sortedBy { it.storedAtMs }

    /** Stored packets for a destination, oldest first. */
    @Synchronized
    fun pendingFor(destination: String): List<RmpPacket> {
        prune()
        return oldestFirst().filter { it.destination == destination }.map { it.packet }
    }

    /** All stored packets (any destination), oldest first. */
    @Synchronized
    fun allPending(): List<RmpPacket> {
        prune()
        return oldestFirst().map { it.packet }
    }

    private fun keysFor(packetId: String, origin: String?): List<Pair<String, String>> =
        if (origin != null) {
            val key = origin to packetId
            if (key in entries) listOf(key) else emptyList()
        } else {
            entries.keys.filter { it.second == packetId }
        }

    /**
     * Record that we tried to deliver this packet once more. With
     * [origin], only that origin's packet; without, every stored
     * packet carrying this id (callers that know the packet pass
     * its origin — see [Router.retryPending]).
     */
    @Synchronized
    fun markAttempt(packetId: String, origin: String? = null) {
        val keys = keysFor(packetId, origin)
        for (key in keys) {
            entries[key]?.let {
                it.attempts += 1
                // The one in-place field change: the cached text
                // spells the old count, so it goes with it.
                it.serialized = null
            }
        }
        if (keys.isNotEmpty()) save()
    }

    /**
     * Remove a packet (delivered, or we gave up on it). With
     * [origin], only that origin's packet — delivering one origin's
     * packet must not drop another origin's packet that reuses the
     * id; without, every stored packet carrying this id.
     */
    @Synchronized
    fun remove(packetId: String, origin: String? = null): Boolean {
        val keys = keysFor(packetId, origin)
        for (key in keys) removeEntry(key)
        if (keys.isNotEmpty()) {
            save()
            return true
        }
        return false
    }

    @Synchronized
    fun size(): Int {
        prune()
        return entries.size
    }

    @Synchronized
    operator fun contains(packetId: String): Boolean =
        entries.keys.any { it.second == packetId }

    /** True when the packet from [origin] with this id is stored
     * (another origin's packet reusing the id does not count). */
    @Synchronized
    fun contains(packetId: String, origin: String): Boolean =
        (origin to packetId) in entries

    /** Destinations with packets awaiting delivery. */
    @Synchronized
    fun destinations(): Set<String> {
        prune()
        return entries.values.map { it.destination }.toSet()
    }

    private fun prune() {
        val now = clockMs()
        val expired = entries.filter { now - it.value.storedAtMs > maxAgeSeconds * 1000L }.keys.toList()
        for (key in expired) removeEntry(key)
        if (expired.isNotEmpty()) save()
    }
}
