// ResilientMesh Protocol (RMP) — JavaScript node.
//
// An independent node built on the wire layer in rmp.mjs, mirroring
// the Python reference node's core behavior (rmp/node.py,
// rmp/router.py, rmp/presence.py, rmp/routing.py, rmp/limits.py)
// closely enough to join a mesh with it in simulation: signed
// presence beacons, neighbor discovery with the X25519 key for
// automatic end-to-end encryption, controlled-flooding relay with
// deduplication, Babel-inspired distance-vector routing,
// per-origin rate limiting, fragment reassembly on receive, and a
// store-and-forward queue (store.mjs).
//
// Transport is the caller's (transport.mjs provides an emulated
// medium and real loopback TCP): the caller sets
// `node.transmit = (frame) => reachedCount` (broadcast one frame to
// the neighbors in range; return how many neighbors it reached,
// or false/0 when it reached nobody) and feeds every received frame
// to `node.receive(frame, fromNode)` — fromNode naming the
// neighbor that delivered the frame, when the transport knows it
// (the emulated medium and linkNodes() do; without it, ACKs flood
// exactly as before routed ACKs existed). A transport that can
// address one named neighbor also sets
// `node.transmitTo = (frame, nodeId) => reachedCount`, which is
// what routed unicast and routed ACKs send through; a
// broadcast-only transport leaves it unset and both flood, as
// before. Both callbacks receive a second/third `meta` argument
// ({packetId}) naming the frame for delivery records; ignoring it
// is fine. linkNodes() wires nodes together in-memory for tests
// and simulation. There is no radio here and no claim about radio
// behavior: frames crossing between nodes in the tests are
// simulation, not a field test.
//
// Key rotation and revocation (SPEC section 4.6) are handled like
// the Python reference: a signed rotation moves peers to the new
// address and encryption key (the retired address stays a delivery
// alias on the rotated node), a self- or trusted-official-signed
// revocation drops that origin's packets and beacons network-wide,
// and both frames flood once with TTL 5. A forged copy never poisons
// the flood deduplication: a frame is remembered only once the
// registry accepts it.
//
// Fragmentation and reliable delivery (SPEC sections 6.5-6.6) work
// like the Python reference: with `maxFrameBytes` set (200 for a
// LoRa-sized frame), an oversized packet is fragmented on send and
// on relay; the destination answers fragments addressed to it with
// signed bitmap ACKs — partial while incomplete, complete only
// after the reassembled packet verifies AND is delivered, an
// empty-bitmap reset when verification or delivery fails — and
// `sendTextReliable` resends only the unconfirmed fragments —
// unless partials union to cover every index with no complete
// ACK (a lost reset), when the stale confirmations are cleared
// and every fragment is retransmitted inside the same budget.
// ACKs route back along the fragments' return path (routed-ACK
// breadcrumbs, SPEC section 6.6, mirroring rmp/node.py): the
// destination answers each fragment directly to the neighbor
// that delivered it, and each relay forwards the ACK to the
// neighbor that delivered the completing fragment of its first
// verified reassembly of that packet — recorded only then,
// never from a lone unauthenticated fragment, whose cleartext
// packet_id could plant the return path at an attacker. The
// table is bounded (256 entries, first verified completion
// wins, keyed by packet_id + destination); a missing breadcrumb,
// an unknown delivering neighbor, a broadcast-only transport or
// a directed send that reaches nobody falls back to flooding,
// with per-signer deduplication unchanged. A fragment lost
// downstream of a relay is repaired by that relay: it keeps a
// bounded cache of the verified unicast packets it relayed
// (32 entries, 512,000 encoded bytes, 120 s), records what the
// destination's signed ACKs say is missing, and when a genuine
// copy of a missing fragment arrives again — the sender's
// resend, which alone could never reassemble there — re-emits
// that fragment's downstream twin from the cached verified
// packet, at most four repairs per fragment, each charged to
// the control-frame budget. No signed evidence, no repair, so
// duplicate flood copies are never amplified; a forged chunk
// draws nothing. Recovery still needs a signed partial or
// reset ACK to have reached the relay and the resend to arrive
// while the entry lives, and broadcasts get no cache.
// Reassembly carries the reference's DoS limits
// (16 concurrent partials, 1 MB held, 60 s expiry on the node's
// clock). Transports live in transport.mjs (emulated medium and
// real loopback TCP, SPEC section 6). A packet addressed to a
// retired alias is confirmed on completion or reset only, signed
// with the current key, and never with partial ACKs: fragments
// are unauthenticated, and a sender who missed the rotation would
// reject and forward every partial from the unknown signer, so
// alias loss recovery stays coarse full retransmission. A sender
// who knows the recorded rotation chain accepts an ACK signed by
// any key in that chain (every link is signed by the previous
// key, so this trusts no key the destination itself did not name);
// a sender who never learned the rotation gets delivery without
// confirmation. There is no rotation re-announcement mechanism.
//
// Distance-vector routing (SPEC section 4.7, routing.mjs) works
// like the Python reference: the full table is advertised signed
// to direct neighbors in frames of at most 2 entries, on the beacon
// schedule (startBeaconing) and via advertiseRoutes(); an update
// counts only from a presence-table neighbor with a valid
// signature; triggered updates carry only NEW routes and
// retractions (damped), under a separate triggered-route budget
// with a per-destination cap (see TRIGGERED_ROUTE_BUDGET; the own
// periodic advertisement stays exempt); a lost neighbor drops its
// routes and retracts them once, through that same triggered path;
// a unicast packet (or fragment) with a known route goes
// directed to the next hop through transmitTo, and a
// failed directed send falls back to flooding with the packet's
// remaining TTL and ttl_proof unchanged — the hash chain makes
// the TTL unforgeable, so hops already spent stay spent. Link
// cost is ETX-like from the beacon reception ratio. A
// broadcast-only transport (no transmitTo)
// cannot send directed, so its unicast floods even with a route
// known.
//
// Persistence (identity.mjs, store.mjs) mirrors the Python
// reference's file formats: pass `identityPath` and/or `storePath`
// (or an Identity / PacketStore object, as the Python Node takes)
// and the identity (two PKCS#8 PEM blocks, mode 0600) and the
// store-and-forward queue (JSON keyed by origin:packet_id, 24 h
// expiry, 500-packet cap) survive a restart — a file written by
// Python loads here and vice versa. Without paths both live in
// memory, as before. What does NOT persist, here or in the
// reference: inbox, neighbors, route table, seen/dedup ids and
// the rotation/revocation registry — a restarted node relearns
// them from beacons and frames, and a revocation it applied (or
// suffered) before the restart must be heard again. Honest limit:
// no radio.
//
// Node.js standard library only, like the wire layer.

import {
  createCipheriv,
  createHash,
  createDecipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
} from "node:crypto";

import {
  CborFloat,
  FragmentReassembler,
  MAX_CONTROL_FRAME_BYTES,
  MAX_FRAGMENT_BYTES,
  MAX_FRAGMENTED_PACKET_BYTES,
  MAX_WIRE_COUNTER,
  Packet,
  REASSEMBLY_MAX_CONCURRENT,
  REASSEMBLY_MAX_TOTAL_BYTES,
  REASSEMBLY_TIMEOUT_MS,
  ackSigningBytes,
  boundedErrorToken,
  canonicalJson,
  decodeAck,
  decodeBase64Canonical,
  decodeBeacon,
  decodeCbor,
  decodeFragment,
  decodeRevocation,
  decodeRotation,
  encodeAck,
  encodeBeacon,
  encodeCbor,
  encodePacket,
  encodeRevocation,
  encodeRotation,
  fragmentBytes,
  microsToIso,
  nodeIdFromPublicKey,
  ttlChainFromSeed,
  ttlProofValid,
  verifySignature,
} from "./rmp.mjs";

import {
  DEFAULT_MAX_ROUTES,
  DEFAULT_MAX_SEEN_DESTINATIONS,
  DEFAULT_ROUTE_EXPIRY_MS,
  DEFAULT_ROUTE_UPDATE_INTERVAL_MS,
  INFINITY_METRIC,
  LINK_QUALITY_WINDOW,
  MAX_ROUTES_PER_UPDATE,
  RouteTable,
  decodeRouteUpdate,
  encodeRouteUpdate,
  linkCostForQuality,
  routeUpdateSigningBytes,
  signRouteUpdate,
} from "./routing.mjs";

import { realpathSync, statSync } from "node:fs";
import { resolve as resolvePath } from "node:path";

import { Identity, loadOrCreateIdentity } from "./identity.mjs";
import { PacketStore } from "./store.mjs";

// True when two paths name the same file: identical spellings,
// "./x" vs "x", symlinks and hardlinks. A not-yet-created path
// still compares by resolved spelling, so pointing identityPath
// and storePath at one fresh file is caught before any write.
function sameFilePath(a, b) {
  if (!a || !b) return false;
  try {
    const sa = statSync(a);
    const sb = statSync(b);
    if (sa.dev === sb.dev && sa.ino === sb.ino) return true;
  } catch {
    // One side does not exist yet; fall through to spelling.
  }
  const norm = (p) => {
    let resolved;
    try {
      resolved = realpathSync(p);
    } catch {
      resolved = resolvePath(p);
    }
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  return norm(a) === norm(b);
}

// Re-exported so a caller wiring persistence needs one import:
// new MeshNode({ identity: Identity.load(path), store: new
// PacketStore({ path }) }), or the identityPath/storePath options.
export { Identity, PacketStore };

export const DEFAULT_TTL = 5;
export const BROADCAST_DESTINATION = "*";
export const MAX_NEIGHBORS = 256;
// Neighbors learned from packets alone (no accepted beacon yet):
// at most this many are remembered, longest-silent forgotten
// first, expiring on the beacon silence horizon (SPEC section
// 4.2; rmp/node.py MAX_HEARD_NEIGHBORS).
export const MAX_HEARD_NEIGHBORS = 256;
export const NEIGHBOR_EXPIRY_MS = 90_000; // 3 missed 30 s beacon rounds
// Minimum gap between accepted beacons from one node (SPEC 4.4).
export const MIN_BEACON_GAP_MS = 500;
const MAX_TRACKED_BEACON_SENDERS = 1_024;
// Timestamp freshness window (300 s): a packet signed more than
// this far in the future is not credible and is "invalid" (see
// _handlePacket), and a presence beacon older than this is
// "stale-timestamp" (see _handleBeacon). Exactly at the edge is
// accepted in both directions. Old packets are NOT rejected:
// store-and-forward means a packet may legitimately arrive days
// after it was signed.
export const MAX_FUTURE_SKEW_MS = 300_000;
export const MAX_INBOX_MESSAGES = 1_000;
// Inbox byte budget: the count cap alone would allow 1,000
// delivered packets of up to 1 MB each (MAX_PACKET_BYTES), so
// this byte cap bounds the memory the inbox can hold. Past
// either cap the oldest entries are evicted first and counted
// in inboxDropped; onMessage still fires for every delivery,
// and the just-delivered newest entry is always kept, even
// when it alone exceeds a tiny configured byte cap.
export const MAX_INBOX_BYTES = 8_000_000;
// Delivered payment intents remembered for replay-by-rewrap
// dedup (see _deliver): packet dedup is keyed by packet_id, so
// the same signed intent rewrapped in a fresh packet would
// otherwise be delivered again. At most this many delivered
// (payer, intent_id) keys are kept, oldest forgotten first.
export const MAX_DELIVERED_PAYMENT_INTENTS = 10_000;
// Receiver packet-size cap: a raw frame longer than this is
// rejected as "invalid" at the receive() entry, before any
// parsing or signature verification, so an oversized frame costs
// no decode/verify work and is never delivered or relayed.
export const MAX_PACKET_BYTES = 1_000_000;
export const MAX_PENDING_PACKETS = 500;
export const MAX_SEEN_PACKETS = 10_000;
// Per-origin packet budget defaults (SPEC section 4.5): 30 valid
// packets per minute, then a 5-minute block, tracking at most
// 1,024 origins, as in rmp/limits.py. All four are constructor
// options (rateLimitPackets/rateLimitWindowMs/rateLimitBlockMs/
// rateLimitMaxTrackedOrigins), as the Python/Kotlin nodes take a
// configured RateLimiter.
export const RATE_LIMIT_PACKETS = 30;
export const RATE_LIMIT_WINDOW_MS = 60_000;
export const RATE_LIMIT_BLOCK_MS = 300_000;
export const MAX_TRACKED_ORIGINS = 1_024;
// Global control-frame emission budget: attacker-triggerable
// control emissions only — generated ACKs (partial, complete and
// reset), forwarded ACKs, forwarded rotation/revocation
// announcements, and relay repair fragments (one charge per
// logical repair, however it is transmitted). Own originated
// rotation/revocation, beacons and other packets/fragments
// are not covered; triggered route updates have their own
// separate budget below (a neighbor can make this node emit
// them, so they are not exempt — only the own periodic route
// advertisement is). One max-size fragmented
// packet (128 fragments) legitimately draws
// up to 128 partial ACKs, so the default 256 is two max packets
// per minute; attacker-triggered control emissions are capped
// at ~4.3/s. The controlFrameBudget/controlFrameWindowMs
// constructor options tune it.
export const CONTROL_FRAME_BUDGET = 256;
export const CONTROL_FRAME_WINDOW_MS = 60_000;
// Separate triggered-route emission budget (SPEC sections 4.5
// and 4.7): a current neighbor alternating a destination
// between finite and infinite with rising sequence numbers
// qualifies as new/retracted every time, so triggered route
// updates — and neighbor-expiry retractions, which share the
// path — are capped at 256 frames per control window, counted
// per transmitted frame in a sliding window over the node's
// clock, exactly like the control budget but never sharing it:
// a route flood must not suppress ACKs or rotation/revocation
// forwarding, and a control flood must not suppress routes.
// The triggeredRouteBudget constructor option tunes the frame
// count; the window is controlFrameWindowMs. On top of the
// aggregate, one destination may appear in at most
// TRIGGERED_ROUTE_PER_DESTINATION_CAP triggered frames per
// window (a fixed constant, not an option): that preserves a
// legitimate new -> retract -> new -> retract, even on a frozen
// clock, while one flip-flopping destination can neither flood
// the mesh nor starve legitimate updates about other
// destinations. Only emitted frames count, for either cap: a
// suppressed frame leaves no state behind. The local route
// table is always applied — only emission is suppressed — and
// the own periodic advertisement stays exempt, the declared
// safety net that re-advertises live routes (a suppressed
// retraction is not repaired by it: the stale downstream copy
// lives at most the route expiry). This limits volume, not
// truth: a malicious neighbor can still lie within budget.
export const TRIGGERED_ROUTE_BUDGET = 256;
export const TRIGGERED_ROUTE_PER_DESTINATION_CAP = 4;
const MAX_BEACON_NAME_LEN = 32;
// Key registry bounds (SPEC section 4.6, rmp/rotation.py + rmp/node.py).
export const MAX_ROTATIONS = 1_024;
export const MAX_REVOCATIONS = 1_024;
export const MAX_CONTACT_KEYS = 1_024;
const MAX_SEEN_ROTATIONS = 256;
// Fragment ACK bounds (SPEC section 6.6, rmp/ack.py + rmp/node.py).
export const MAX_TRACKED_PACKETS = 64;
const MAX_SEEN_ACKS = 1_000;
const MAX_COMPLETED_FRAGMENTS = 256;
export const MAX_LAST_ACK_SENT = 256;
const MAX_SENT_PACKETS = 1_000;
// Fragment return paths remembered for routed ACKs (rmp/node.py
// MAX_ACK_BREADCRUMBS): (packet_id, destination) -> the neighbor
// that delivered the completing fragment of the first verified
// reassembly. The destination is part of the key: a packet_id is
// only unique per origin, so the same id addressed elsewhere is
// a different packet with a different return path.
export const MAX_ACK_BREADCRUMBS = 256;
// Relay fragment repair bounds (SPEC sections 6.5-6.6; the same
// values in every implementation, and deliberately no
// constructor options): a relay remembers at most this many
// verified unicast packets it relayed, holding at most this many
// reassembled encoded packet bytes across them (one packet is at
// most 128 fragments of 118 bytes = 15,104 bytes, so 32 largest
// packets are 483,328 bytes and the byte cap is the backstop if
// those bounds ever move), each entry living 120 s from
// completion on the node's clock — the clock the control-frame
// budget and presence already use — and re-emits one fragment at
// most four times per entry (the default sender makes 3 attempts
// / 2 resends, so this also covers a 4-5 attempt sender). Every
// repair is charged to the control-frame budget above, because
// an attacker can trigger one by replaying a genuine fragment.
// There is no time cooldown: retry spacing is a deployment
// parameter (0.2 s by default in simulation, seconds on a real
// LoRa link), so a fixed cooldown would either block honest
// retries or mean nothing; the per-fragment cap, the budget and
// the signed-ACK evidence gate are the bound.
export const MAX_RELAY_REPAIR_PACKETS = 32;
export const MAX_RELAY_REPAIR_BYTES = 512_000;
export const RELAY_REPAIR_TTL_MS = 120_000;
export const MAX_RELAY_REPAIRS_PER_FRAGMENT = 4;
export const DEFAULT_MAX_ATTEMPTS = 3;
const MAX_SEEN_REVOCATIONS = 256;
const MAX_RESOLVE_HOPS = 16;
const MAX_REASON_LEN = 32;
// Local unicast/payment validation bounds: a malformed
// destination or an unbounded payment field is rejected before
// any key lookup, send, or store-and-forward queueing, so bad
// local input never occupies the store. A unicast destination
// is exactly a node id (64 lowercase hex chars); "*" is only
// for the broadcast APIs (sendSos/sendBroadcast).
export const MAX_PAYMENT_AMOUNT_CENTS = 1_000_000_000_000_000;
export const MAX_PAYMENT_MEMO_BYTES = 1000;
const UNICAST_DESTINATION_RE = /^[0-9a-f]{64}$/;
const PAYMENT_CURRENCY_RE = /^[A-Z0-9]{3,8}$/;

function validateUnicastDestination(destination, what = "destination") {
  if (
    typeof destination !== "string" ||
    !UNICAST_DESTINATION_RE.test(destination)
  )
    throw new TypeError(
      `${what} must be exactly 64 lowercase hex characters`,
    );
}

// Originated-packet send-size caps, judged on the FAITHFUL wire
// spelling (encodePacket in rmp.mjs: the compact CBOR form for
// an ordinary originated packet, the JSON form when CBOR would
// not carry it whole -- a lone surrogate in the text, which
// UTF-8 spells as U+FFFD, is the originated case, and measuring
// the lossy CBOR there admitted a packet whose only faithful
// spelling was past the cap). An
// oversized send is refused with a clear RangeError
// naming the size and the cap: never truncated, which would
// silently corrupt the message, and never accepted and then
// dropped or stored, which would lose it silently and pollute
// store-and-forward with a packet nobody can ever receive.
// The general cap is MAX_PACKET_BYTES (1,000,000 bytes, SPEC
// section 2.2's receiver cap and the Wi-Fi Direct/loopback max
// payload), profile-independent: past it every receiver refuses
// the frame unread. A reliable send that will actually take the
// fragmented LoRa path is capped at MAX_FRAGMENTED_PACKET_BYTES
// (15,104 = 128 x 118, SPEC section 6.5) instead; a reliable
// send that stays best-effort (a broadcast, or a packet fitting
// one frame) keeps the general cap. Which cap applies can
// therefore depend on the encoded size itself, so the gates
// below take a capForSize function rather than one number.
//
// Two stages. The cheap stage runs before any encryption,
// copying or signing and judges a lower bound alone: the sum of
// the user strings' .length. A .length counts UTF-16 code
// units, and code units never outnumber the UTF-8 bytes those
// strings encode to — ASCII is one for one, the rest of the BMP
// is 2-3 bytes per unit, an astral character 4 bytes per pair,
// and even a lone surrogate, which Buffer's UTF-8 encoding
// spells as the 3-byte U+FFFD, is 1 unit for 3 bytes. Plain
// text rides as those UTF-8 bytes and encrypted text as a
// ciphertext of exactly them plus the tag, so the encoded
// packet is never smaller than the bound: a bound already over
// the cap refuses a giant input at once, and the bound can
// never refuse a deliverable packet. (The reliable cap is safe
// the same way: a bound over both the frame size and 15,104
// puts the packet on the fragmented path over its cap, and a
// bound over 1,000,000 is over every cap.) The exact stage, in
// _createPacket, encodes the faithful spelling with a
// placeholder 64-byte signature and measures it before signing,
// so a packet
// whose overhead alone crosses the cap is refused with its true
// encoded size. Either refusal stores and marks nothing.
function refuseOversizedPacket(size, cap, atLeast = false) {
  throw new RangeError(
    `packet would be ${atLeast ? "at least " : ""}${size} bytes ` +
      `encoded, over the ${cap}-byte limit; shorten the message`,
  );
}

function checkSendLowerBound(strings, capForSize = () => MAX_PACKET_BYTES) {
  let lowerBound = 0;
  for (const value of strings)
    if (typeof value === "string") lowerBound += value.length;
  const cap = capForSize(lowerBound);
  if (lowerBound > cap) refuseOversizedPacket(lowerBound, cap, true);
}

function checkEncodedPacketSize(size, capForSize = () => MAX_PACKET_BYTES) {
  const cap = capForSize(size);
  if (size > cap) refuseOversizedPacket(size, cap);
}

// The cap a reliable send answers to, mirroring sendReliable's
// own path condition exactly: a broadcast, or a packet fitting
// one frame of maxFrameBytes, is sent best-effort under the
// general cap; anything else takes the fragmented LoRa path
// and answers to the fragment cap.
function reliableCapFor(destination, maxFrameBytes) {
  return (size) =>
    destination === BROADCAST_DESTINATION || size <= maxFrameBytes
      ? MAX_PACKET_BYTES
      : MAX_FRAGMENTED_PACKET_BYTES;
}

// Fit a signed control frame's free-text field (beacon name,
// revocation reason) inside the 200-byte control-frame limit
// (SPEC 6.3) BEFORE signing, since the signature covers the text:
// whole characters only (never half a multibyte character), at
// most maxChars of them, dropping trailing characters until the
// signing bytes plus the frame's unsigned overhead (the entries
// the signature does not cover) fit. A character cap alone does
// not bound the frame — 32 four-byte characters are 128 bytes.
function fitSignedText(text, maxChars, signingBytesFor, frameOverhead) {
  // At most two UTF-16 units per character, so the first
  // 2 x maxChars units already hold every character that can
  // survive: a giant name or reason is never spread whole just
  // to keep its first characters.
  const chars = [...String(text).slice(0, 2 * maxChars)].slice(0, maxChars);
  while (
    chars.length > 0 &&
    signingBytesFor(chars.join("")).length + frameOverhead >
      MAX_CONTROL_FRAME_BYTES
  )
    chars.pop();
  return chars.join("");
}

// The payment bounds sendPaymentIntent enforces at creation,
// shared with the receive-side schema gate below so a packet
// carrying an intent outside them is malformed on arrival too
// (rmp/payment.py validate_payment_fields). A float-spelled
// amount arrives as a CborFloat and is not an integer amount,
// however integral its value; a big integer (JSON/CBOR integers
// past the safe range decode as BigInt) is compared exactly,
// never rounded through a JS number. The memo bound is in UTF-8
// bytes, and a memo with a lone surrogate has no UTF-8 spelling
// at all — TextEncoder would silently substitute U+FFFD, so it
// is refused outright, as Python's strict encode refuses it.
function paymentAmountValid(amount) {
  if (typeof amount === "bigint")
    return amount >= 1n && amount <= BigInt(MAX_PAYMENT_AMOUNT_CENTS);
  return (
    Number.isInteger(amount) &&
    amount >= 1 &&
    amount <= MAX_PAYMENT_AMOUNT_CENTS
  );
}

function paymentCurrencyValid(currency) {
  return typeof currency === "string" && PAYMENT_CURRENCY_RE.test(currency);
}

function paymentMemoValid(memo) {
  if (typeof memo !== "string") return false;
  // UTF-16 code units never outnumber UTF-8 bytes (see the
  // send-size gates above), so a memo already over the byte cap
  // in units is over it in bytes too — refused on its length
  // alone, before the surrogate walk and the encode below.
  if (memo.length > MAX_PAYMENT_MEMO_BYTES) return false;
  for (let i = 0; i < memo.length; i++) {
    const code = memo.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = memo.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++; // a well-formed surrogate pair
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return new TextEncoder().encode(memo).length <= MAX_PAYMENT_MEMO_BYTES;
}

// Canonical packet fields and payload schema (adversarial
// findings F1/F2, mirroring rmp/node.py _packet_schema_valid /
// _payload_schema_valid): a valid signature proves WHO signed a
// packet, not that its fields mean anything. Without this gate
// a signed packet with a non-canonical id/timestamp/destination,
// a type/destination mismatch (a unicast SOS, a broadcast
// TEXT), or a payload whose fields have the wrong types or
// out-of-range values was delivered to the application, relayed
// and stored like a genuine message — and remembered by
// deduplication, so it could also block a later genuine packet
// reusing its id. The check runs first in _handlePacket, before
// revocation, neighbor noting, deduplication, the rate limit,
// delivery, relay and store, so a malformed packet is simply
// "invalid": not delivered, not stored, not relayed, not
// remembered, not charged to the origin's budget. The gate
// also authenticates the TTL: the ttl_proof hash chain must
// check out against the signed packet_id (ttlProofValid), so a
// copy whose TTL was inflated past the hops it really has left
// is "invalid" here too — before deduplication, delivery,
// relay, store, neighbor noting and the rate budget, and never
// remembered, so the genuine copy still arrives after it. It
// mirrors what the send APIs create — including the bare
// {"text": ...} TEXT payload older senders use alongside
// {"encrypted": false, "text": ...} — and extra payload fields
// are tolerated, as a newer sender may add some.
const PACKET_ID_RE = /^[0-9a-f]{32}$/;
// ISO 8601 UTC with a "T" separator: the spellings the four
// implementations produce (+00:00 from Python/Rust/Kotlin, Z
// from JavaScript), with or without fractional seconds. A naive
// timestamp or a non-zero offset is not UTC, however parseable;
// the calendar validity (February 30th) is checked below.
const TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|\+00:00|\+0000|\+00)$/;
const ENVELOPE_FIELDS = ["ephemeral_pubkey", "nonce", "ciphertext"];

function isPlainObject(value) {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    !(value instanceof Uint8Array) &&
    !(value instanceof Map) &&
    !(value instanceof CborFloat)
  );
}

// A real calendar instant, not just the right shape: month and
// day must exist in the given year (leap years included) and
// the time must be a time of day. Date.parse/Date.UTC normalize
// February 30th into March instead of rejecting it, so the
// fields are checked directly, as Python's fromisoformat does.
function timestampValid(timestamp) {
  if (typeof timestamp !== "string") return false;
  const match = TIMESTAMP_RE.exec(timestamp);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (year < 1 || month < 1 || month > 12) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [
    31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
  ];
  return day >= 1 && day <= daysInMonth[month - 1];
}

// Nanoseconds since the epoch for a schema-valid timestamp, as a
// BigInt so the fractional seconds compare exactly at the
// freshness edge (exactly +300 s accepted, anything past it
// rejected). Parsed from the fields directly: Date.parse cannot
// read every spelling TIMESTAMP_RE accepts (the "+00" offset is
// NaN there) and truncates the fraction to milliseconds, which
// would blur that edge. Call only after timestampValid passes.
function timestampNs(timestamp) {
  const match = TIMESTAMP_RE.exec(timestamp);
  const date = new Date(0);
  date.setUTCFullYear(
    Number(match[1]),
    Number(match[2]) - 1,
    Number(match[3]),
  );
  date.setUTCHours(Number(match[4]), Number(match[5]), Number(match[6]), 0);
  const digits = match[7] ? match[7].slice(1) : "";
  const fraction = digits.padEnd(9, "0").slice(0, 9);
  // A nonzero digit past nanosecond precision still puts the
  // instant past a whole-nanosecond edge; rounding it up by
  // 1 ns keeps that comparison exact instead of truncating
  // the packet onto the edge.
  const beyondNs = /[1-9]/.test(digits.slice(9)) ? 1n : 0n;
  return BigInt(date.getTime()) * 1_000_000n + BigInt(fraction) + beyondNs;
}

// A _now() reading (milliseconds) as BigInt nanoseconds, split
// so the whole milliseconds convert exactly: nowMs * 1_000_000
// as a float would round at this magnitude and blur the
// exactly-+300 s edge timestampNs preserves.
function nowNs(nowMs) {
  const wholeMs = Math.floor(nowMs);
  return (
    BigInt(wholeMs) * 1_000_000n +
    BigInt(Math.round((nowMs - wholeMs) * 1_000_000))
  );
}

// A finite WGS84 coordinate inside [low, high]. Coordinates
// arrive as a JS number (integer spelling), a CborFloat (float
// spelling, NaN and Infinity included) or a BigInt (an integer
// past the safe range, refused by exact comparison rather than
// by rounding it through a number). A boolean is none of those
// in JavaScript, so it needs no special case here.
function coordinateInRange(value, low, high) {
  if (value instanceof CborFloat) value = value.value;
  if (typeof value === "bigint")
    return value >= BigInt(low) && value <= BigInt(high);
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= low &&
    value <= high
  );
}

// The payload shape for packet.type (see the block comment
// above). The fields this version reads must have the types and
// ranges the send APIs produce; a field with a default
// (encrypted, note, official, memo) counts as that default only
// when absent — present and null is malformed, not a second
// spelling of absent. ACK is the reserved packet type (SPEC
// section 2): no API creates one, so only its unicast
// destination is checked (in packetSchemaValid).
function payloadSchemaValid(packet) {
  const payload = packet.payload;
  if (!isPlainObject(payload)) return false;
  switch (packet.type) {
    case "TEXT": {
      const encrypted = "encrypted" in payload ? payload.encrypted : false;
      if (typeof encrypted !== "boolean") return false;
      if (encrypted) {
        // The envelope XOR plaintext: an encrypted packet
        // carrying readable text as well is ambiguous about
        // which one the recipient should trust.
        return (
          !("text" in payload) &&
          ENVELOPE_FIELDS.every(
            (field) => typeof payload[field] === "string",
          )
        );
      }
      return (
        typeof payload.text === "string" &&
        !ENVELOPE_FIELDS.some((field) => field in payload)
      );
    }
    case "SOS": {
      if (typeof payload.text !== "string") return false;
      const hasLatitude = "latitude" in payload;
      const hasLongitude = "longitude" in payload;
      if (hasLatitude !== hasLongitude) return false;
      return (
        !hasLatitude ||
        (coordinateInRange(payload.latitude, -90, 90) &&
          coordinateInRange(payload.longitude, -180, 180))
      );
    }
    case "LOCATION":
      return (
        coordinateInRange(payload.latitude, -90, 90) &&
        coordinateInRange(payload.longitude, -180, 180) &&
        typeof ("note" in payload ? payload.note : "") === "string"
      );
    case "BROADCAST":
      return (
        typeof payload.text === "string" &&
        typeof ("official" in payload ? payload.official : false) ===
          "boolean"
      );
    case "PAYMENT_INTENT": {
      const intent = payload.intent;
      if (!isPlainObject(intent)) return false;
      // The creation bounds exactly; the intent's own signature,
      // payer/payee and expiry stay the delivery gate's business
      // (_paymentIntentValid).
      return (
        paymentAmountValid(intent.amount) &&
        paymentCurrencyValid(intent.currency) &&
        paymentMemoValid("memo" in intent ? intent.memo : "")
      );
    }
    default:
      return packet.type === "ACK";
  }
}

// Canonical packet fields, type/destination consistency and
// payload schema for a received packet (see the block comment
// above). The origin and a unicast destination are node ids:
// exactly 64 lowercase hex characters, the same shape
// validateUnicastDestination enforces on local sends.
function packetSchemaValid(packet) {
  if (
    typeof packet.packet_id !== "string" ||
    !PACKET_ID_RE.test(packet.packet_id)
  )
    return false;
  if (
    typeof packet.origin !== "string" ||
    !UNICAST_DESTINATION_RE.test(packet.origin)
  )
    return false;
  if (
    packet.destination !== BROADCAST_DESTINATION &&
    (typeof packet.destination !== "string" ||
      !UNICAST_DESTINATION_RE.test(packet.destination))
  )
    return false;
  if (packet.type === "SOS" || packet.type === "BROADCAST") {
    if (packet.destination !== BROADCAST_DESTINATION) return false;
  } else if (packet.destination === BROADCAST_DESTINATION) {
    // TEXT, LOCATION, PAYMENT_INTENT (and the reserved ACK) are
    // unicast; a broadcast copy would be delivered to every node
    // as if addressed to it.
    return false;
  }
  if (!timestampValid(packet.timestamp)) return false;
  // The TTL is authenticated, not merely in range: an inflated
  // or out-of-range TTL has no valid proof (see above).
  if (!ttlProofValid(packet.packet_id, packet.ttl, packet.ttl_proof))
    return false;
  return payloadSchemaValid(packet);
}

// Whether a fragment header can carry this packet's identity at
// all: the packet_id as 16 raw bytes and a unicast destination
// as 32 (SPEC 6.5), so both must be the canonical hex forms a
// received or originated packet always has. A hand-built packet
// with a free-form destination still has a faithful JSON
// spelling a large-frame profile sends whole, but fragmenting
// it wrote a truncated hex decode into every header -- frames
// no decoder accepts, counted reached (measured Dec/2026,
// simulation). Such a packet is simply one a fragmenting
// profile cannot carry: queued honestly, never fragmented.
function fragmentable(packet) {
  return (
    typeof packet.packet_id === "string" &&
    PACKET_ID_RE.test(packet.packet_id) &&
    (packet.destination === BROADCAST_DESTINATION ||
      (typeof packet.destination === "string" &&
        UNICAST_DESTINATION_RE.test(packet.destination)))
  );
}

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const E2EE_INFO = Buffer.from("rmp-v1-e2ee", "utf8");

function rawPublicKey(keyObject) {
  return keyObject.export({ format: "der", type: "spki" }).subarray(-32);
}

function x25519PublicKey(raw) {
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(raw)]),
    format: "der",
    type: "spki",
  });
}

// X25519 ephemeral + HKDF-SHA256 (salt empty, which is the RFC 5869
// zero salt the Python reference's salt=None means) +
// ChaCha20-Poly1305 with the 16-byte tag appended to the ciphertext,
// exactly as rmp/crypto.py encrypt_for.
function encryptFor(recipientPubkey, text) {
  const ephemeral = generateKeyPairSync("x25519");
  const shared = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: x25519PublicKey(recipientPubkey),
  });
  const key = Buffer.from(
    hkdfSync("sha256", shared, Buffer.alloc(0), E2EE_INFO, 32),
  );
  const nonce = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, {
    authTagLength: 16,
  });
  const ciphertext = Buffer.concat([
    cipher.update(text, "utf8"),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  return {
    encrypted: true,
    ephemeral_pubkey: rawPublicKey(ephemeral.publicKey).toString("base64"),
    nonce: nonce.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

function asKeyBytes(value, what) {
  let bytes = null;
  if (value instanceof Uint8Array) bytes = Buffer.from(value);
  else if (typeof value === "string" && /^[0-9a-fA-F]{64}$/.test(value))
    bytes = Buffer.from(value, "hex");
  if (bytes === null || bytes.length !== 32)
    throw new TypeError(`${what} must be a 32-byte X25519 public key`);
  return bytes;
}

export class MeshNode {
  // Persistence options (identity.mjs, store.mjs), mirroring how
  // the Python Node takes an Identity and a PacketStore:
  //   identityPath — PEM identity file: loaded when it exists (an
  //     invalid file throws, never a silent fresh identity),
  //     generated and saved on first run; rotateIdentity() saves
  //     the new identity over it, so a restart comes back as the
  //     current address, not the retired one.
  //   identity — an Identity object instead of a path (the caller
  //     owns saving it; rotation then replaces node.identity and
  //     nothing is written).
  //   storePath — JSON store-and-forward file: loaded when it
  //     exists (corrupt/unreadable starts empty), rewritten
  //     atomically on every queue change.
  //   store — a PacketStore object instead of a path (its own
  //     caps/clock govern; maxPending/storeMaxAgeSeconds then
  //     belong on the store, not here).
  //   storeMaxAgeSeconds — queue expiry for a store this node
  //     creates (default 24 h, as in rmp/store.py).
  // With none of them, identity and queue live in memory only.
  constructor(options = {}) {
    const {
      name = "",
      now = () => Date.now(),
      transmit = null,
      transmitTo = null,
      onMessage = null,
      maxNeighbors = MAX_NEIGHBORS,
      neighborExpiryMs = NEIGHBOR_EXPIRY_MS,
      minBeaconGapMs = MIN_BEACON_GAP_MS,
      maxHeardNeighbors = MAX_HEARD_NEIGHBORS,
      maxInbox = MAX_INBOX_MESSAGES,
      maxInboxBytes = MAX_INBOX_BYTES,
      maxLastAckSent = MAX_LAST_ACK_SENT,
      maxCompletedFragments = MAX_COMPLETED_FRAGMENTS,
      maxSeenRotations = MAX_SEEN_ROTATIONS,
      maxSeenRevocations = MAX_SEEN_REVOCATIONS,
      maxAckBreadcrumbs = MAX_ACK_BREADCRUMBS,
      maxSentPackets = MAX_SENT_PACKETS,
      maxSeenAcks = MAX_SEEN_ACKS,
      maxTrackedPackets = MAX_TRACKED_PACKETS,
      maxSeenPackets = MAX_SEEN_PACKETS,
      maxContactKeys = MAX_CONTACT_KEYS,
      maxRotations = MAX_ROTATIONS,
      maxRevocations = MAX_REVOCATIONS,
      maxRoutes = DEFAULT_MAX_ROUTES,
      maxSeenDestinations = DEFAULT_MAX_SEEN_DESTINATIONS,
      routeExpiryMs = DEFAULT_ROUTE_EXPIRY_MS,
      rateLimitPackets = RATE_LIMIT_PACKETS,
      rateLimitWindowMs = RATE_LIMIT_WINDOW_MS,
      rateLimitBlockMs = RATE_LIMIT_BLOCK_MS,
      rateLimitMaxTrackedOrigins = MAX_TRACKED_ORIGINS,
      controlFrameBudget = CONTROL_FRAME_BUDGET,
      controlFrameWindowMs = CONTROL_FRAME_WINDOW_MS,
      triggeredRouteBudget = TRIGGERED_ROUTE_BUDGET,
      reassemblyMaxConcurrent = REASSEMBLY_MAX_CONCURRENT,
      reassemblyMaxTotalBytes = REASSEMBLY_MAX_TOTAL_BYTES,
      reassemblyTimeoutMs = REASSEMBLY_TIMEOUT_MS,
      maxPending = null,
      maxFrameBytes = null,
      trustedOfficialKeys = [],
      identity = null,
      identityPath = null,
      store = null,
      storePath = null,
      storeMaxAgeSeconds = null,
    } = options;
    for (const [what, cap] of [
      ["maxNeighbors", maxNeighbors],
      ["maxHeardNeighbors", maxHeardNeighbors],
      ["maxInbox", maxInbox],
      ["maxInboxBytes", maxInboxBytes],
      ["maxLastAckSent", maxLastAckSent],
      ["maxCompletedFragments", maxCompletedFragments],
      ["maxSeenRotations", maxSeenRotations],
      ["maxSeenRevocations", maxSeenRevocations],
      ["maxAckBreadcrumbs", maxAckBreadcrumbs],
      ["maxSentPackets", maxSentPackets],
      ["maxSeenAcks", maxSeenAcks],
      ["maxTrackedPackets", maxTrackedPackets],
      ["maxSeenPackets", maxSeenPackets],
      ["maxContactKeys", maxContactKeys],
      ["maxRotations", maxRotations],
      ["maxRevocations", maxRevocations],
      ["maxRoutes", maxRoutes],
      ["maxSeenDestinations", maxSeenDestinations],
      ["rateLimitPackets", rateLimitPackets],
      ["rateLimitMaxTrackedOrigins", rateLimitMaxTrackedOrigins],
      ["controlFrameBudget", controlFrameBudget],
      ["triggeredRouteBudget", triggeredRouteBudget],
      ["reassemblyMaxConcurrent", reassemblyMaxConcurrent],
      ["reassemblyMaxTotalBytes", reassemblyMaxTotalBytes],
      ["reassemblyTimeoutMs", reassemblyTimeoutMs],
    ]) {
      if (!Number.isInteger(cap) || cap < 1)
        throw new TypeError(`${what} must be a positive integer`);
    }
    // Rate-limiter validation mirrors rmp/limits.py RateLimiter
    // (packets >= 1 and tracked senders >= 1 above, window > 0,
    // block >= 0 — a zero block is allowed there and here), in
    // whole milliseconds as in the Kotlin limiter.
    if (!Number.isInteger(rateLimitWindowMs) || rateLimitWindowMs <= 0)
      throw new TypeError("rateLimitWindowMs must be a positive integer");
    // Control-frame budget window, validated like the rate-limit
    // window above (budget >= 1 in the caps loop, window > 0).
    if (!Number.isInteger(controlFrameWindowMs) || controlFrameWindowMs <= 0)
      throw new TypeError("controlFrameWindowMs must be a positive integer");
    // Route expiry (how long a route lives without a refresh),
    // validated like the rate-limit window above, in whole
    // milliseconds as in the Kotlin/Rust nodes (Python takes
    // route_expiry_s in seconds).
    if (!Number.isInteger(routeExpiryMs) || routeExpiryMs <= 0)
      throw new TypeError("routeExpiryMs must be a positive integer");
    // Neighbor expiry (how long a neighbor survives silence),
    // validated like the route expiry above, in whole
    // milliseconds as in the Kotlin/Rust nodes (Python takes
    // neighbor_expiry_s in seconds).
    if (!Number.isInteger(neighborExpiryMs) || neighborExpiryMs <= 0)
      throw new TypeError("neighborExpiryMs must be a positive integer");
    // Minimum accepted-beacon gap (the beacon rate limit, SPEC
    // 4.4), in whole milliseconds as in the Kotlin/Rust nodes
    // (Python takes min_beacon_gap_s in seconds); 0 disables it.
    if (!Number.isInteger(minBeaconGapMs) || minBeaconGapMs < 0)
      throw new TypeError("minBeaconGapMs must be a non-negative integer");
    if (!Number.isInteger(rateLimitBlockMs) || rateLimitBlockMs < 0)
      throw new TypeError("rateLimitBlockMs must be a non-negative integer");
    if (maxPending !== null && (!Number.isInteger(maxPending) || maxPending < 1))
      throw new TypeError("maxPending must be a positive integer");
    if (identity !== null && identityPath !== null)
      throw new TypeError("pass identity or identityPath, not both");
    if (identity !== null && !(identity instanceof Identity))
      throw new TypeError("identity must be an Identity");
    if (
      identityPath !== null &&
      (typeof identityPath !== "string" || identityPath.length === 0)
    )
      throw new TypeError("identityPath must be a non-empty string or null");
    if (store !== null && storePath !== null)
      throw new TypeError("pass store or storePath, not both");
    if (store !== null && !(store instanceof PacketStore))
      throw new TypeError("store must be a PacketStore");
    if (
      storePath !== null &&
      (typeof storePath !== "string" || storePath.length === 0)
    )
      throw new TypeError("storePath must be a non-empty string or null");
    if (
      sameFilePath(identityPath, storePath) ||
      (store !== null && sameFilePath(identityPath, store.path))
    )
      // One file cannot be both: the store would quarantine the
      // PEM as corrupt JSON (or overwrite it on save), and the
      // next start would silently mint a new identity under a
      // different node_id.
      throw new TypeError(
        "identityPath and storePath must be different files — " +
          "pointing both at one file would destroy the identity",
      );
    if (
      storeMaxAgeSeconds !== null &&
      !(typeof storeMaxAgeSeconds === "number" && storeMaxAgeSeconds > 0)
    )
      throw new TypeError("storeMaxAgeSeconds must be a positive number");
    if (store !== null && (maxPending !== null || storeMaxAgeSeconds !== null))
      throw new TypeError(
        "maxPending/storeMaxAgeSeconds belong on the PacketStore passed as store",
      );
    this._now = now;
    this.transmit = transmit;
    // Directed send to one named neighbor, for routed unicast
    // (SPEC section 4.7): (frame, nodeId, meta) => reached count.
    // Null on a broadcast-only transport: unicast then floods.
    this.transmitTo = transmitTo;
    this.onMessage = onMessage;
    this.maxNeighbors = maxNeighbors;
    this.neighborExpiryMs = neighborExpiryMs;
    this.minBeaconGapMs = minBeaconGapMs;
    this.maxHeardNeighbors = maxHeardNeighbors;
    this.maxInbox = maxInbox;
    this.maxInboxBytes = maxInboxBytes;
    // Table caps the other nodes take as constructor options too
    // (Python max_last_ack_sent/max_contact_keys, the registry's
    // max_rotations/max_revocations, the route table's
    // max_routes/max_seen_destinations; Rust NodeOptions carries
    // all six): a small-memory deployment can shrink them, and a
    // test can reach eviction without flooding a thousand entries.
    this.maxLastAckSent = maxLastAckSent;
    // Dedup/remember table caps, readable like the caps above
    // (Python max_completed_fragments/max_seen_rotations/
    // max_seen_revocations/max_ack_breadcrumbs/max_sent_packets/
    // max_seen_acks; Kotlin and Rust carry the same six).
    this.maxCompletedFragments = maxCompletedFragments;
    this.maxSeenRotations = maxSeenRotations;
    this.maxSeenRevocations = maxSeenRevocations;
    this.maxAckBreadcrumbs = maxAckBreadcrumbs;
    this.maxSentPackets = maxSentPackets;
    this.maxSeenAcks = maxSeenAcks;
    // Reliable sends tracked at once (Python max_tracked_packets;
    // Kotlin and Rust carry the same cap): past it the oldest
    // tracked send is evicted, so a deployment sending many long
    // messages at once can raise it and a small-memory one can
    // shrink it.
    this.maxTrackedPackets = maxTrackedPackets;
    // Deduplication table cap (Python max_seen_packets; Kotlin
    // and Rust carry the same cap): how many (origin, packet_id)
    // pairs are remembered before the oldest is forgotten and a
    // very old copy would be processed again, so a busy
    // deployment can raise it and a small-memory one can shrink
    // it.
    this.maxSeenPackets = maxSeenPackets;
    this.maxContactKeys = maxContactKeys;
    this.maxRotations = maxRotations;
    this.maxRevocations = maxRevocations;
    this.maxRoutes = maxRoutes;
    this.maxSeenDestinations = maxSeenDestinations;
    this.routeExpiryMs = routeExpiryMs;
    // Per-origin rate limiter (SPEC section 4.5), readable like
    // the table caps above.
    this.rateLimitPackets = rateLimitPackets;
    this.rateLimitWindowMs = rateLimitWindowMs;
    this.rateLimitBlockMs = rateLimitBlockMs;
    this.rateLimitMaxTrackedOrigins = rateLimitMaxTrackedOrigins;
    // Global control-frame emission budget (see
    // CONTROL_FRAME_BUDGET), readable like the caps above.
    this.controlFrameBudget = controlFrameBudget;
    this.controlFrameWindowMs = controlFrameWindowMs;
    // Separate triggered-route budget (see TRIGGERED_ROUTE_BUDGET),
    // readable like the control budget above; its window is
    // controlFrameWindowMs.
    this.triggeredRouteBudget = triggeredRouteBudget;
    // Fragment-reassembly DoS limits (SPEC section 6.5),
    // readable like the caps above: simultaneous incomplete
    // reassemblies, total bytes held across them, and the
    // incomplete lifetime. Validated as positive integers in
    // the caps loop above, as the reassembler itself requires.
    this.reassemblyMaxConcurrent = reassemblyMaxConcurrent;
    this.reassemblyMaxTotalBytes = reassemblyMaxTotalBytes;
    this.reassemblyTimeoutMs = reassemblyTimeoutMs;
    // Largest frame the caller's transport carries (200 for LoRa);
    // null means frames are unbounded and packets go out whole.
    // Oversized packets fragment when this is set (SPEC 6.5).
    if (
      maxFrameBytes !== null &&
      (!Number.isInteger(maxFrameBytes) || maxFrameBytes < 1)
    )
      throw new TypeError("maxFrameBytes must be a positive integer or null");
    this.maxFrameBytes = maxFrameBytes;

    this.identityPath = identityPath;
    const identityObject =
      identity ??
      (identityPath !== null
        ? loadOrCreateIdentity(identityPath, name)
        : Identity.generate(name));
    this.name = name !== "" ? name : identityObject.name;
    identityObject.name = this.name;
    this._adoptIdentity(identityObject);

    // The store-and-forward queue (store.mjs): persistent when a
    // path/store is given, in memory otherwise. Loaded packets
    // are retried by the usual triggers (a new neighbor's beacon,
    // the beacon-round retry, retryPending()) — constructing the
    // node does not transmit.
    this.store =
      store ??
      new PacketStore({
        path: storePath,
        maxPackets: maxPending ?? MAX_PENDING_PACKETS,
        ...(storeMaxAgeSeconds !== null
          ? { maxAgeSeconds: storeMaxAgeSeconds }
          : {}),
        now: this._now,
      });
    this.maxPending = this.store.maxPackets;

    this.inbox = []; // {packet, text} — text is the readable text or null
    // Encoded byte size of each inbox entry's packet, parallel
    // to inbox, and their running total: the byte budget above
    // is enforced against inboxBytes on every delivery.
    this._inboxEntryBytes = [];
    this.inboxBytes = 0;
    this.inboxDropped = 0;
    // Official announcements NOT delivered locally because the
    // signing key is not on this node's trust list (SPEC section
    // 9). Still relayed — a downstream node may trust a different
    // official — but never shown as official here. Counted so the
    // drop is visible, never silent.
    this.officialDropped = 0;
    // Payment intents NOT delivered locally because the intent
    // itself failed verification (bad/missing intent signature,
    // payer/payee not matching the packet, expired, malformed
    // fields — see _deliver). Still relayed, like an untrusted
    // official claim: the destination is the node that decides,
    // and a relay must not silently eat a packet addressed
    // elsewhere. Counted so the drop is visible, never silent.
    this.paymentDropped = 0;
    // Authentic payment intents NOT delivered again because the
    // same (payer, intent_id) was already delivered here — the
    // replay-by-rewrap case, where a fresh packet_id slips past
    // packet dedup carrying an intent this node already handed
    // to the application. Counted so the suppression is visible,
    // never silent. The keys themselves, insertion-ordered and
    // capped at MAX_DELIVERED_PAYMENT_INTENTS (oldest forgotten
    // first), live in _deliveredPaymentIntents; only an intent
    // that passed verification is recorded there, so a forged
    // first copy cannot block the genuine one.
    this.paymentDuplicates = 0;
    // Packets dropped because no receiver could ever accept the
    // copy this node would send: no CBOR and no JSON spelling at
    // all (see encodePacket in rmp.mjs: a lossy CBOR form is no
    // spelling, however cleanly it encodes), no faithful
    // spelling inside the 1,000,000-byte receiver cap (a compact
    // raw-UTF-8 JSON frame
    // inside the cap whose canonical spelling escapes its way
    // past it, or a queue entry written before the send-size
    // caps), or a packet that reached nobody and cannot be stored
    // either because the store file is JSON and it has no JSON
    // spelling. Counted once per drop so the loss is visible,
    // never silent, and never reported relayed, stored or sent.
    // A packet merely too big for the one fragmenting profile
    // wired in is NOT this: it queues honestly (see
    // _transmitPacket).
    this.undeliverableDropped = 0;
    this._deliveredPaymentIntents = new Set();
    this.neighbors = new Map(); // nodeId -> neighbor record (see _handleBeacon)
    // Arrival time of the last ACCEPTED beacon per sender (the
    // SPEC 4.4 rate limiter), longest-silent first, capped at
    // MAX_TRACKED_BEACON_SENDERS. Only an accepted beacon writes
    // here: a forged, replayed, future-dated, stale or table-full frame
    // must not renew the claimed sender's window, or a flood of
    // forgeries naming a victim would suppress its genuine
    // beacons (the node_id is unauthenticated until the signature
    // verifies).
    this._lastAcceptedBeacon = new Map();
    // Neighbors learned from packets alone (no accepted beacon
    // yet), nodeId -> last-heard ms, longest-silent first. Bounded
    // and expiring (see MAX_HEARD_NEIGHBORS); an accepted beacon
    // moves the neighbor under the beacon table's own expiry and
    // drops it here (rmp/node.py _heard_neighbors).
    this._heardNeighbors = new Map();
    // Set when a neighbor's beacon is rejected as future-dated (its
    // clock far ahead of this one's): discovery then looks one-way
    // with no radio cause, so the rejection names the skew and the
    // fix instead of staying silent. Cleared when that neighbor's
    // beacon is accepted again. Same contract as the Python
    // reference's last_beacon_warning.
    this.lastBeaconWarning = "";
    this._beaconWarningNode = null;

    this._beaconCounter = 0;
    this._beaconTimer = null;
    // Distance-vector routes (SPEC section 4.7, routing.mjs):
    // destination -> next hop, sequence number, metric. A unicast
    // packet with a known route is sent to its next hop instead of
    // flooded; without a route it floods as before.
    this.routes = new RouteTable(this.nodeId, {
      now: this._now,
      expiryMs: routeExpiryMs,
      maxRoutes,
      maxSeenDestinations,
    });
    // Sequence number of the route-update frames this node sends
    // (one per frame, never reused): delivery records name frames
    // by packetId, so a reused id would make two frames look like
    // one transmission when control traffic is counted.
    this._routeFrameSeq = 0;
    this._seen = new Map(); // "origin:packet_id" -> best TTL processed, or null if originated here
    this._rate = new Map(); // origin -> {arrivals: [ms], blockedUntil: ms}
    // Emission times (node clock) of covered control frames in
    // the current sliding window; only actual emissions count.
    this._controlFrameEmissions = [];
    // Emission times of triggered route frames in the current
    // sliding window, and the same times grouped by destination
    // for the per-destination cap. Only emitted frames are
    // recorded, so the map is bounded by construction (at most
    // two destinations per emitted frame in the window) and
    // expired entries are pruned on each triggered attempt.
    this._triggeredRouteEmissions = [];
    this._triggeredRouteDestinationEmissions = new Map();
    this._reassembler = new FragmentReassembler({
      maxConcurrent: reassemblyMaxConcurrent,
      maxTotalBytes: reassemblyMaxTotalBytes,
      timeoutMs: reassemblyTimeoutMs,
      now: this._now,
    });
    this._linkedPeers = new Set();
    this._retrying = false;
    // Application callbacks waiting for the outermost receive()
    // on this node to leave (see receive and
    // _drainMessageCallbacks): [{callback, entry}], delivery
    // order. _receiveDepth counts this node's receive() frames on
    // the stack — a synchronous transport re-enters it whenever a
    // neighbor answers during a relay — and
    // _drainingMessageCallbacks marks a drain already running, so
    // a callback that receives again joins that drain's queue
    // instead of recursing into a second one.
    this._messageCallbackQueue = [];
    this._receiveDepth = 0;
    this._drainingMessageCallbacks = false;
    // Key registry (SPEC section 4.6): rotations old id -> new id,
    // signed revocations, unsigned local blocks, learned contact
    // keys, retired own addresses kept as delivery aliases, and the
    // trusted official signing keys (hex) whose revocations count.
    this._rotations = new Map();
    this._revocations = new Map(); // nodeId -> revocation object
    this._localBlocks = new Set();
    this._contactKeys = new Map(); // nodeId -> X25519 public key
    this._aliases = new Set();
    this._rotationHistory = []; // own announced rotations, oldest first
    // Key -> best TTL forwarded/remembered (see _rememberSeen).
    this._seenRotations = new Map();
    this._seenRevocations = new Map();
    this._revokedSelf = false;
    // Fragment ACK state (SPEC section 6.6): packets sent reliably
    // and what their destination confirmed, ACKs already forwarded,
    // completed packets' chunk hashes (late-duplicate full ACKs),
    // the last partial bitmap ACKed per packet, packets this
    // node originated (their ACKs end here), and fragment return
    // paths for routed ACKs (breadcrumbs: "packet_id:destination"
    // -> the neighbor that delivered the completing fragment of
    // the first verified reassembly; the destination sends each
    // ACK to the neighbor that delivered the triggering fragment
    // and each relay forwards it to its breadcrumb neighbor, so
    // an ACK travels back along the fragments' actual path
    // instead of flooding).
    this._ackTracker = new Map(); // packet_id -> {total, received:Set, destination, complete}
    this._seenAcks = new Map(); // "packet_id:total:bitmapHex:signerHex" -> best TTL
    this._completedFragments = new Map(); // "packet_id:total" -> [chunk hashes]
    this._lastAckSent = new Map(); // "packet_id:total" -> received key
    this._sentPacketIds = new Map(); // packet_id -> Set of destinations
    this._ackBreadcrumbs = new Map(); // "packet_id:destination" -> neighbor nodeId
    // Relay repair cache (see MAX_RELAY_REPAIR_PACKETS): verified
    // unicast packets this node relayed, oldest first, keyed by
    // "packet_id:origin:destination:ttl:total" — the origin is in
    // the key because an id is only unique per origin, so lookups
    // from a fragment or an ACK, which do not carry the origin,
    // scan the bounded table (at most 32 kept entries). An entry
    // holds the verified received packet, the SHA-256 of each
    // upstream chunk in index order, the total, the destination,
    // the TTL version, the encoded byte count, when it was
    // created on the node's clock, the missing-fragment evidence
    // the destination's signed ACKs last stated, and the repair
    // count per fragment index.
    this._relayRepairCache = new Map();
    this.trustedOfficialKeys = new Set(
      [...trustedOfficialKeys].map((key) =>
        asKeyBytes(key, "trustedOfficialKeys").toString("hex"),
      ),
    );
  }

  // -- identity ------------------------------------------------------

  // Point the node at an identity object: the signing/encryption
  // keys and the node_id derived from them. Used at construction
  // and by rotateIdentity().
  _adoptIdentity(identity) {
    this.identity = identity;
    this._signingPrivateKey = identity.signingPrivateKey;
    this._encryptionPrivateKey = identity.encryptionPrivateKey;
    this.signingPubkey = identity.signingPubkey;
    this.encryptionPubkey = identity.encryptionPubkey;
    this.nodeId = identity.nodeId;
  }

  // Snapshot of the store-and-forward queue: [{packet, relay}],
  // oldest first. relay is derived, not stored: a packet whose
  // origin is this node (current id or a retired alias) was
  // originated here and retries at its stored TTL; any other
  // origin's packet is a relay copy and retries with one hop
  // spent. Reading prunes expired entries (and rewrites the store
  // file when it does), as the reference's len() does.
  get pending() {
    return this.store.allPending().map((packet) => ({
      packet,
      relay:
        packet.origin !== this.nodeId && !this._aliases.has(packet.origin),
    }));
  }

  // Queued packets evicted to make room (oldest first) since this
  // node was created. Expiry does not count here.
  // The store-and-forward queue's last save failure, or null
  // when the last save landed (mirrors the Rust node's
  // store_error). The in-memory queue still holds the packets;
  // only a restart would lose them. Cleared by the next
  // successful save.
  get storeError() {
    return this.store.lastSaveError;
  }

  get pendingDropped() {
    return this.store.evicted;
  }

  get shortId() {
    return this.nodeId.slice(0, 8);
  }

  // True once this node's own identity was revoked: it stops
  // sending, and there is no un-revoke (mirrors the Rust node's
  // is_revoked_self).
  get isRevokedSelf() {
    return this._revokedSelf;
  }

  // Addresses this node retired by rotation, oldest first, kept
  // as delivery aliases (mirrors the Rust node's old_node_ids).
  // A snapshot: mutating it changes nothing.
  get oldNodeIds() {
    return [...this._aliases];
  }

  // Rotations this node already announced, oldest first (mirrors
  // the Rust node's rotation_history). A snapshot.
  get rotationHistory() {
    return [...this._rotationHistory];
  }

  // nodeId plus every successor the recorded, signature-verified
  // rotations name for it, oldest first — the same walk resolve()
  // makes, with the same bounds: at most MAX_RESOLVE_HOPS hops,
  // and a cycle stops at the last id reached. Just [nodeId] when
  // no rotation is known, including the broadcast destination.
  // ACK acceptance needs the whole chain, not only its end: a
  // genuine ACK signed by an intermediate key, before a second
  // rotation the sender already learned, is still the
  // destination answering (see _handleAck).
  _chainIds(nodeId) {
    const chain = [nodeId];
    const seen = new Set(chain);
    for (let hop = 0; hop < MAX_RESOLVE_HOPS; hop++) {
      const next = this._rotations.get(chain.at(-1))?.new_node_id;
      if (next === undefined || seen.has(next)) break;
      seen.add(next);
      chain.push(next);
    }
    return chain;
  }

  // Follow the rotation chain from nodeId to the current address
  // (SPEC section 4.6). Unchanged when no rotation is known —
  // including the broadcast destination. A cycle or a chain longer
  // than MAX_RESOLVE_HOPS stops at the last id reached.
  resolve(nodeId) {
    return this._chainIds(nodeId).at(-1);
  }

  // True when nodeId is dead here: signed revocation, local block,
  // or it rotated into a revoked id. A revoked id never comes back.
  isRevoked(nodeId) {
    if (this._revocations.has(nodeId) || this._localBlocks.has(nodeId))
      return true;
    const resolved = this.resolve(nodeId);
    return this._revocations.has(resolved) || this._localBlocks.has(resolved);
  }

  // The nodeId oldNodeId rotated to, or null when unknown
  // (mirrors the Rust node's rotation_for). One hop only —
  // resolve() follows the whole chain.
  rotationFor(oldNodeId) {
    return this._rotations.get(oldNodeId)?.new_node_id ?? null;
  }

  // The signed revocation that killed nodeId, or null when it is
  // not revoked that way (a local block has none; mirrors the
  // Rust node's revocation_for).
  revocationFor(nodeId) {
    return this._revocations.get(nodeId) ?? null;
  }

  // Validate an official key argument: the raw 32-byte Ed25519
  // public key (Buffer/Uint8Array or 64-char hex, as the
  // constructor's trustedOfficialKeys accepts), as the Rust
  // node's [u8; 32] parameter enforces by type. Returns hex,
  // the set's storage form.
  _officialKeyHex(pubkey) {
    let bytes = null;
    if (pubkey instanceof Uint8Array) bytes = Buffer.from(pubkey);
    else if (typeof pubkey === "string" && /^[0-9a-fA-F]{64}$/.test(pubkey))
      bytes = Buffer.from(pubkey, "hex");
    if (bytes === null || bytes.length !== 32)
      throw new TypeError(
        "official key must be the raw 32-byte Ed25519 public key",
      );
    return bytes.toString("hex");
  }

  // Trust an official key (raw Ed25519 public key), configured
  // out of band: its announcements are delivered as official
  // here, its revocations count, and if it rotates, the trust
  // moves to the new key when the announcement arrives.
  // Idempotent, like the Rust node.
  trustOfficialKey(pubkey) {
    this.trustedOfficialKeys.add(this._officialKeyHex(pubkey));
  }

  // Stop trusting an official key locally. Removing a key that
  // was never trusted is harmless.
  removeTrustedOfficialKey(pubkey) {
    this.trustedOfficialKeys.delete(this._officialKeyHex(pubkey));
  }

  // True when pubkey is a trusted official key here.
  isTrustedOfficial(pubkey) {
    return this.trustedOfficialKeys.has(this._officialKeyHex(pubkey));
  }

  // Every trusted official key, sorted, as raw 32-byte keys
  // (mirrors the Rust node's trusted_official_keys query; the
  // set attribute holds hex, so this is the raw-key snapshot —
  // mutating it changes nothing). Rotation moves trust to the
  // new key, revocation removes it.
  allTrustedOfficialKeys() {
    return [...this.trustedOfficialKeys]
      .sort()
      .map((hex) => Buffer.from(hex, "hex"));
  }

  // Block nodeId on this node only (no signature, no broadcast):
  // its packets and beacons are dropped and it is forgotten as a
  // neighbor, but nobody else is told. Returns true when newly
  // blocked, false when already blocked or revoked.
  revokeLocal(nodeId) {
    if (this.isRevoked(nodeId)) return false;
    this._localBlocks.add(nodeId);
    this.neighbors.delete(nodeId);
    this._heardNeighbors.delete(nodeId);
    this._contactKeys.delete(nodeId);
    // Routes via the blocked node are dropped silently (a local
    // decision: no retraction is advertised).
    this.routes.removeVia(nodeId);
    return true;
  }

  _rememberContactKey(nodeId, key) {
    this._contactKeys.delete(nodeId); // refresh moves it to newest
    this._contactKeys.set(nodeId, Buffer.from(key));
    while (this._contactKeys.size > this.maxContactKeys) {
      // A current neighbor's key is never evicted by a rotation
      // flood; only when every remembered key is a neighbor's does
      // the oldest go (rmp/node.py _remember_contact_key).
      let victim = null;
      for (const known of this._contactKeys.keys()) {
        if (!this.neighbors.has(known)) {
          victim = known;
          break;
        }
      }
      this._contactKeys.delete(victim ?? this._contactKeys.keys().next().value);
    }
  }

  // Retire this node's key and move to a fresh one (SPEC section
  // 4.6): the announcement is signed with the OLD key and carries
  // the new X25519 key, so peers follow and keep encrypting. The
  // old address stays a delivery alias and the beacon counter
  // restarts. Returns the announcement frame that was broadcast.
  rotateIdentity() {
    if (this._revokedSelf) throw new Error("cannot rotate a revoked identity");
    const newIdentity = Identity.generate(this.name);
    const fields = {
      old_pubkey: this.signingPubkey,
      new_pubkey: newIdentity.signingPubkey,
      new_enc_pubkey: newIdentity.encryptionPubkey,
      timestamp_us: Math.floor(this._now()) * 1000,
      ttl: DEFAULT_TTL,
    };
    const signingBytes = encodeCbor(
      new Map([
        [1, "RMP-ROTATE"],
        [2, fields.old_pubkey],
        [3, fields.new_pubkey],
        [4, fields.new_enc_pubkey],
        [5, fields.timestamp_us],
      ]),
    );
    const frame = encodeRotation({
      ...fields,
      signature: cryptoSign(null, signingBytes, this._signingPrivateKey),
    });
    const oldNodeId = this.nodeId;
    const announcement = decodeRotation(frame);
    if (this._applyRotation(announcement) !== "applied")
      throw new Error("own rotation was rejected by the registry");
    this._aliases.add(oldNodeId);
    this.neighbors.delete(oldNodeId);
    this._heardNeighbors.delete(oldNodeId);
    this._contactKeys.delete(oldNodeId);
    // The route table moves to the new address too: updates about
    // the old address are still ignored as self-routes.
    this.routes.reidentify(newIdentity.nodeId);
    this._adoptIdentity(newIdentity);
    // With an identityPath, the file must name the CURRENT
    // identity: saved before the announcement goes out, so a
    // restart after a crash here comes back as the new address
    // (peers that missed the announcement still reach the retired
    // one only while this process keeps it as an alias — the
    // alias itself is not persisted, as in the reference). A save
    // failure throws with the rotation applied locally but not
    // yet announced; the caller decides whether to retry the
    // announcement by re-beaconing from the new identity.
    if (this.identityPath !== null) newIdentity.save(this.identityPath);
    this._rotationHistory.push(announcement);
    this._beaconCounter = 0;
    this._rememberSeen(
      this._seenRotations,
      `${oldNodeId}:${this.nodeId}`,
      this.maxSeenRotations,
      announcement.ttl,
    );
    this._transmitFrame(frame);
    return frame;
  }

  _createRevocation(pubkey, reason) {
    const fields = {
      pubkey,
      revoker_pubkey: this.signingPubkey,
      timestamp_us: Math.floor(this._now()) * 1000,
      ttl: DEFAULT_TTL,
    };
    const signingBytesFor = (text) =>
      encodeCbor(
        new Map([
          [1, "RMP-REVOKE"],
          [2, fields.pubkey],
          [3, fields.revoker_pubkey],
          [4, text],
          [5, fields.timestamp_us],
        ]),
      );
    // Frame overhead past the signing bytes: the ttl entry
    // (key + one-byte value) and the signature entry
    // (key + two-byte header + 64 bytes).
    fields.reason = fitSignedText(reason, MAX_REASON_LEN, signingBytesFor, 69);
    const signingBytes = signingBytesFor(fields.reason);
    return encodeRevocation({
      ...fields,
      signature: cryptoSign(null, signingBytes, this._signingPrivateKey),
    });
  }

  // Revoke this node's own key (SPEC section 4.6): broadcasts a
  // self-signed revocation and stops sending/beaconing. Permanent —
  // there is no un-revoke. Returns the revocation frame broadcast.
  revokeSelf(reason = "compromised") {
    if (this._revokedSelf) throw new Error("identity already revoked");
    const frame = this._createRevocation(this.signingPubkey, reason);
    const revocation = decodeRevocation(frame);
    if (this._applyRevocation(revocation) !== "applied")
      throw new Error("own revocation was rejected by the registry");
    this.trustedOfficialKeys.delete(this.signingPubkey.toString("hex"));
    this._revokedSelf = true;
    this._rememberSeen(
      this._seenRevocations,
      this.nodeId,
      this.maxSeenRevocations,
      revocation.ttl,
    );
    this._transmitFrame(frame);
    return frame;
  }

  // Revoke another node's key with this node's signature (the
  // official-channel path of SPEC section 4.6): the frame counts
  // only at nodes that trust this key as an official key. Applied
  // locally too — an official does not keep hearing a key it just
  // revoked. Returns the revocation frame broadcast.
  revokeOther(pubkey, reason = "revoked by official") {
    const target = asKeyBytes(pubkey, "pubkey");
    if (target.equals(this.signingPubkey)) return this.revokeSelf(reason);
    if (this._revokedSelf)
      throw new Error("cannot send: this identity was revoked");
    const frame = this._createRevocation(target, reason);
    const revocation = decodeRevocation(frame);
    // Locally this node's own signature is trusted by definition.
    const trusted = new Set(this.trustedOfficialKeys);
    trusted.add(this.signingPubkey.toString("hex"));
    const result = this._applyRevocation(revocation, trusted);
    if (result !== "applied" && result !== "duplicate")
      throw new Error("own revocation was rejected by the registry");
    if (result === "applied") {
      this.neighbors.delete(revocation.node_id);
      this._heardNeighbors.delete(revocation.node_id);
      this._contactKeys.delete(revocation.node_id);
      // Routes via the revoked node are dropped silently, as when
      // a revocation arrives from the mesh.
      this.routes.removeVia(revocation.node_id);
      this.trustedOfficialKeys.delete(target.toString("hex"));
    }
    this._rememberSeen(
      this._seenRevocations,
      revocation.node_id,
      this.maxSeenRevocations,
      revocation.ttl,
    );
    this._transmitFrame(frame);
    return frame;
  }

  // Control-frame seen tables (rotations, revocations, ACKs)
  // store the best (highest) TTL at which a frame was forwarded
  // or remembered, like the packet router's better-TTL dedup.
  // The TTL is unsigned and decreased by forwarders, so a
  // deflated-but-not-spent copy can arrive first -- re-emitted
  // by anyone who heard the genuine frame, or delivered by a
  // long honest detour -- be forwarded one last hop, and, under
  // plain seen-set dedup, make the later healthy exact copy
  // read as a duplicate, so nodes beyond the next hop never got
  // the frame. A copy is therefore a duplicate only when its
  // TTL is at or below the stored best; a strictly higher-TTL
  // copy falls through the handler's normal path (registry
  // apply plus the exact-signed-fields match for rotations and
  // revocations, signature verification for ACKs), so a
  // higher-TTL copy that fails those checks is never forwarded.
  // Spent-TTL (<= 1) copies are still never remembered, and a
  // budget-suppressed forward neither adds an entry nor raises
  // the stored best, so a later copy retries when the window
  // slides. The bounded price: at most 4 forwards per frame per
  // node (the TTL 2, 3, 4, 5 staircase), each charged to the
  // control-frame budget -- decode rejects any ACK, rotation or
  // revocation TTL outside 0..5 (rmp.mjs), so no inflated copy
  // extends the staircase or floods past the TTL-5 radius;
  // inflating a copy to 5 in one shot was already possible.
  _seenDuplicate(table, key, ttl) {
    return table.has(key) && ttl <= table.get(key);
  }

  _rememberSeen(table, key, cap, ttl) {
    if (table.has(key)) {
      // Raise the stored best without refreshing the entry's
      // eviction order: setting an existing Map key keeps its
      // place, so a replayed staircase cannot keep an old entry
      // alive past the cap.
      if (ttl > table.get(key)) table.set(key, ttl);
      return;
    }
    table.set(key, ttl);
    while (table.size > cap) table.delete(table.keys().next().value);
  }

  // Spend one unit of the global control-frame budget for one
  // logical covered emission (see CONTROL_FRAME_BUDGET): true
  // when the frame may go out — counted once here, however many
  // transports/profiles it then crosses (a unicast that falls
  // back to flooding is still one) — false when the sliding
  // window over the node's clock is already full. A suppressed
  // emission counts nothing and callers must leave no state
  // behind that would block a later retry (no seen-set entry,
  // no last-ACK-sent update), so a duplicate copy arriving
  // after the window advances can still draw/forward the frame.
  _spendControlFrameBudget() {
    return this._spendWindowBudget(
      this._controlFrameEmissions,
      this.controlFrameBudget,
      this._now(),
    );
  }

  // Drop emission times at or before the sliding window's edge
  // (the control window, shared plumbing for both budgets), in
  // place, so callers keep the same list.
  _pruneEmissionWindow(emissions, nowMs) {
    const cutoff = nowMs - this.controlFrameWindowMs;
    for (let i = emissions.length - 1; i >= 0; i--)
      if (emissions[i] <= cutoff) emissions.splice(i, 1);
    return emissions;
  }

  // Spend one unit of a sliding-window emission budget: true
  // (and the emission recorded at nowMs) when the window has
  // room, false — counting nothing — when it is already full.
  _spendWindowBudget(emissions, budget, nowMs) {
    this._pruneEmissionWindow(emissions, nowMs);
    if (emissions.length >= budget) return false;
    emissions.push(nowMs);
    return true;
  }

  // Registry rules (rmp/rotation.py KeyRegistry): first valid
  // announcement wins, a revoked key cannot rotate, far-future
  // announcements are not credible.
  _applyRotation(announcement) {
    if (this._rotations.has(announcement.old_node_id)) return "duplicate";
    if (!announcement.verify()) return "bad-signature";
    if (announcement.timestamp_us > (this._now() + MAX_FUTURE_SKEW_MS) * 1000)
      return "future-timestamp";
    if (this.isRevoked(announcement.old_node_id)) return "revoked-origin";
    while (this._rotations.size >= this.maxRotations)
      this._rotations.delete(this._rotations.keys().next().value);
    // The whole signed announcement is kept, not just the new
    // id: first valid wins must pin the signed fields -- above
    // all the new X25519 key (see _handleRotation).
    this._rotations.set(announcement.old_node_id, announcement);
    return "applied";
  }

  _applyRevocation(revocation, trusted = this.trustedOfficialKeys) {
    if (this._revocations.has(revocation.node_id)) return "duplicate";
    if (!revocation.verify(trusted)) return "bad-signature";
    if (revocation.timestamp_us > (this._now() + MAX_FUTURE_SKEW_MS) * 1000)
      return "future-timestamp";
    while (this._revocations.size >= this.maxRevocations)
      this._revocations.delete(this._revocations.keys().next().value);
    this._revocations.set(revocation.node_id, revocation);
    return "applied";
  }

  _handleRotation(frame) {
    let announcement;
    try {
      announcement = decodeRotation(frame);
    } catch {
      return "invalid";
    }
    const key = `${announcement.old_node_id}:${announcement.new_node_id}`;
    if (this._seenDuplicate(this._seenRotations, key, announcement.ttl))
      return "rotation";
    const result = this._applyRotation(announcement);
    // Remembered for flood deduplication only once accepted, so a
    // forged copy racing ahead cannot poison the seen set and block
    // the genuine announcement (rmp/node.py _handle_rotation).
    if (result !== "applied" && result !== "duplicate") return "invalid";
    if (
      result === "duplicate" &&
      this._rotations.get(announcement.old_node_id)?.new_node_id !==
        announcement.new_node_id
    ) {
      // A conflicting second rotation for the same old key: the
      // registry keeps the first, and this node does not forward
      // a rotation it did not apply — a downstream node that
      // never saw the first would apply the second and the mesh
      // would diverge. Remembered at the maximum TTL, and decode
      // rejects anything higher, so no later copy re-opens it.
      this._rememberSeen(
        this._seenRotations,
        key,
        this.maxSeenRotations,
        DEFAULT_TTL,
      );
      return "rotation";
    }
    if (result === "duplicate") {
      // The registry answers "duplicate" before verifying, and
      // the recorded (old, new) pair alone does not identify the
      // genuine frame: a thief holding the old key can sign a
      // second valid rotation naming the same pair with the
      // THIEF's X25519 key, and flooding it would make downstream
      // nodes encrypt to the thief. Only an exact copy of the
      // recorded signed fields (TTL may differ) falls through, as
      // the retry of a budget-suppressed forwarding; anything
      // else -- forged, or genuine with different signed fields --
      // is neither forwarded nor remembered, so it cannot block
      // the genuine copy's retry. A node whose FIRST copy is the
      // thief's still applies it (SPEC section 4.6 honest limit).
      const known = this._rotations.get(announcement.old_node_id);
      const same =
        known &&
        known.old_pubkey.equals(announcement.old_pubkey) &&
        known.new_pubkey.equals(announcement.new_pubkey) &&
        known.new_enc_pubkey.equals(announcement.new_enc_pubkey) &&
        known.timestamp_us === announcement.timestamp_us &&
        known.signature.equals(announcement.signature);
      if (!same) return "invalid";
    }
    if (result === "applied") {
      // Local application happens even when forwarding below is
      // suppressed by the control-frame budget.
      this._contactKeys.delete(announcement.old_node_id);
      this._rememberContactKey(announcement.new_node_id, announcement.new_enc_pubkey);
      // A rotated official key moves the trust with it.
      const oldHex = announcement.old_pubkey.toString("hex");
      if (this.trustedOfficialKeys.delete(oldHex))
        this.trustedOfficialKeys.add(announcement.new_pubkey.toString("hex"));
    }
    if (announcement.ttl <= 1) {
      // Spent TTL: applied locally, NOT remembered as seen. The
      // TTL is unsigned, so anyone who heard the genuine
      // announcement can re-emit the exact signed fields at TTL 1
      // (a long honest path delivers such a copy too);
      // remembering it made the healthy-TTL exact copy read as a
      // duplicate of a frame never emitted here, and downstream
      // kept encrypting to the retired key (SPEC section 4.6).
      return "rotation";
    }
    // Forwarding is a covered control emission. When the budget
    // is exhausted, emit nothing, do not mark the announcement
    // seen and do not raise a stored best TTL: a later copy (a
    // registry duplicate, not seen at this TTL) attempts
    // forwarding again once the budget allows.
    if (!this._spendControlFrameBudget()) return "rotation";
    this._rememberSeen(
      this._seenRotations,
      key,
      this.maxSeenRotations,
      announcement.ttl,
    );
    this._transmitFrame(encodeRotation({ ...announcement, ttl: announcement.ttl - 1 }));
    return "rotation";
  }

  _handleRevocation(frame) {
    let revocation;
    try {
      revocation = decodeRevocation(frame);
    } catch {
      return "invalid";
    }
    if (
      this._seenDuplicate(
        this._seenRevocations,
        revocation.node_id,
        revocation.ttl,
      )
    )
      return "revocation";
    const result = this._applyRevocation(revocation);
    if (result !== "applied" && result !== "duplicate") return "invalid";
    if (result === "duplicate") {
      // The registry answers "duplicate" before verifying. Only
      // a duplicate copy of the recorded revocation itself
      // (same signed fields; TTL may differ hop to hop) falls
      // through, as the retry of a budget-suppressed forwarding.
      // A mismatch is neither forwarded nor remembered, forged
      // or genuine: remembering a different genuine revocation
      // of the same key (the thief can sign one with another
      // reason) made the recorded copy read as seen, so no
      // revocation ever flooded from this relay.
      const known = this._revocations.get(revocation.node_id);
      const same =
        known &&
        known.pubkey.equals(revocation.pubkey) &&
        known.revoker_pubkey.equals(revocation.revoker_pubkey) &&
        known.reason === revocation.reason &&
        known.timestamp_us === revocation.timestamp_us &&
        known.signature.equals(revocation.signature);
      if (!same) return "revocation";
    }
    if (result === "applied") {
      // Local application happens even when forwarding below is
      // suppressed by the control-frame budget.
      this.neighbors.delete(revocation.node_id);
      this._heardNeighbors.delete(revocation.node_id);
      this._contactKeys.delete(revocation.node_id);
      // Routes via the revoked node are dropped (silently: the
      // revocation itself already floods, and it says nothing about
      // routes — the next periodic advertisement simply omits them).
      this.routes.removeVia(revocation.node_id);
      this.trustedOfficialKeys.delete(revocation.pubkey.toString("hex"));
      if (revocation.node_id === this.nodeId) this._revokedSelf = true;
    }
    if (revocation.ttl <= 1) {
      // Spent TTL: applied locally, NOT remembered, like
      // rotations above -- sharper here, since the unsigned TTL
      // let the thief re-emit a stolen key's genuine revocation
      // at TTL 1 and suppress its flood at this relay with one
      // frame (SPEC section 4.6).
      return "revocation";
    }
    // Forwarding is a covered control emission. When the budget
    // is exhausted, emit nothing, do not mark the revocation
    // seen and do not raise a stored best TTL: a later copy (a
    // registry duplicate, not seen at this TTL) attempts
    // forwarding again once the budget allows.
    if (!this._spendControlFrameBudget()) return "revocation";
    this._rememberSeen(
      this._seenRevocations,
      revocation.node_id,
      this.maxSeenRevocations,
      revocation.ttl,
    );
    this._transmitFrame(encodeRevocation({ ...revocation, ttl: revocation.ttl - 1 }));
    return "revocation";
  }

  // -- transport -----------------------------------------------------

  // Broadcast one frame through the caller's transmit callback.
  // Returns how many neighbors it reached: the callback's numeric
  // return, 1 for a truthy/undefined return, 0 when there is no
  // callback, it returns false/0/null, or it throws (a transport
  // that throws reached nobody the caller can count on). meta
  // names the frame ({packetId}) for delivery records.
  _transmitFrame(frame, meta = null) {
    if (typeof this.transmit !== "function") return 0;
    let result;
    try {
      result = this.transmit(frame, meta);
    } catch {
      return 0;
    }
    if (typeof result === "number") return Math.max(0, result);
    if (result === false || result === null) return 0;
    return 1;
  }

  // Send one frame to a single named neighbor through the caller's
  // directed callback, with the same reached-count contract. No
  // directed callback reaches 0 — but callers only attempt a
  // directed send when one exists, so a broadcast-only transport
  // floods with the packet's TTL untouched.
  _transmitFrameTo(frame, targetNodeId, meta = null) {
    if (typeof this.transmitTo !== "function") return 0;
    let result;
    try {
      result = this.transmitTo(frame, targetNodeId, meta);
    } catch {
      return 0;
    }
    if (typeof result === "number") return Math.max(0, result);
    if (result === false || result === null) return 0;
    return 1;
  }

  // The route to destination, or null when it must flood. The
  // destination follows the rotation chain first (SPEC section
  // 4.6): a packet to a retired address uses the route to the
  // current one. Returns null for this node itself (no route to
  // self).
  _routeTo(destination) {
    const resolved = this.resolve(destination);
    if (resolved === this.nodeId || this._aliases.has(resolved))
      return null;
    return this.routes.lookup(resolved, this._now());
  }

  // The route to use for packet, or null when it must flood.
  // Broadcasts and packets for this node never route (they are
  // delivered locally or flooded by design). Returns null when no
  // route is known — the packet then floods as before — and when
  // the transport cannot address one peer (no transmitTo).
  _routeFor(packet) {
    if (packet.destination === BROADCAST_DESTINATION) return null;
    if (typeof this.transmitTo !== "function") return null;
    return this._routeTo(packet.destination);
  }

  // Transmit a packet, fragmenting it when it exceeds the frame cap
  // (SPEC section 6.5): the faithful spelling is split as it
  // stands -- CBOR for an ordinary packet, JSON for one whose
  // CBOR form would drop signed content, never a re-encode of
  // the form the whole-frame path already refused -- every fragment
  // carries the destination (unicast) and this version's TTL, and
  // the receiver reassembles before routing. Returns how many
  // neighbors the transmission reached (the best fragment count).
  //
  // Distance-vector routing (SPEC section 4.7): when a route to the
  // destination is known, the packet is sent directly to its next
  // hop (one transmission per hop) instead of flooded — including
  // packets that need fragmentation: each fragment is unicast to
  // the next hop, and a relay reassembles, then re-fragments and
  // routes onward. When the directed transmission reaches nobody —
  // the next hop is out of range, offline, or the frame was lost —
  // the packet (or that fragment) falls back to flooding with its
  // TTL and ttl_proof unchanged: the proof chain cannot be
  // rewound, so hops spent walking toward a dead next hop stay
  // spent and the flood routes around it with what is left. TTL 5
  // still caps how far a packet can travel from its origin.
  // Broadcasts, SOS and packets with no known route flood exactly
  // as before.
  // Returns how many neighbors the transmission reached, or null
  // when the packet can never go out at all — no faithful wire
  // spelling inside MAX_PACKET_BYTES, the cap every receiver
  // enforces before parsing (a lossy CBOR form inside the cap
  // whose faithful JSON is past it included). Null is deliberately
  // not 0: 0 means "deliverable, but nobody heard it (or this
  // profile cannot carry it)", which queues honestly, while a
  // null packet queued would be retried and re-encoded until
  // expiry and, on a large-frame transport that reports the
  // write, counted reached by a peer that dropped it unread.
  // Callers drop a null honestly and count it
  // (undeliverableDropped); nothing partial is ever emitted,
  // because the whole encoding is judged before any frame goes
  // out. The cap is the general one, not the 15,104-byte
  // fragmented one: a deliverable packet too big for fragments
  // still belongs to a large-frame profile (the catch below).
  _transmitPacket(packet) {
    const raw = encodePacket(packet, MAX_PACKET_BYTES);
    if (raw === null) return null;
    const meta = { packetId: packet.packet_id };
    if (this.maxFrameBytes === null || raw.length <= this.maxFrameBytes) {
      const route = this._routeFor(packet);
      if (route) {
        const reached = this._transmitFrameTo(raw, route.nextHop, meta);
        if (reached > 0) return reached;
        // Next hop unreachable: flood the same copy, TTL and
        // proof exactly as they are.
      }
      return this._transmitFrame(raw, meta);
    }
    if (!fragmentable(packet)) return 0; // see fragmentable above
    let fragments;
    try {
      fragments = fragmentBytes(raw, packet.packet_id, {
        maxBytes: this.maxFrameBytes,
        destination: packet.destination,
        ttl: packet.ttl,
      });
    } catch {
      // This profile cannot carry the packet: a faithful
      // spelling past the 15,104-byte fragment cap — or, on a smaller custom
      // frame, one whose smaller chunks no longer fit 128
      // fragments. The general send cap is profile-independent
      // (1,000,000 bytes), so a perfectly deliverable packet can
      // simply be too big for this one profile, and fragmentBytes
      // itself still refuses it. Skip the profile and reach
      // nobody here, exactly as the Python node's _transmit
      // catches the fragment failure per profile: the caller's
      // existing reached/store logic decides the rest — an
      // originated send or a unicast relay is queued honestly, a
      // retry leaves it queued, a broadcast relay keeps the
      // relay rule (delivered locally, not stored) — and no throw
      // ever escapes a general send, receive() or a retry over a
      // packet one profile cannot fragment. This node carries one
      // profile at a time (maxFrameBytes plus the transmit
      // callbacks), so there is no second profile to try here;
      // the stored packet goes out when a large-frame profile is
      // the one wired in.
      return 0;
    }
    return this._transmitFragments(
      packet,
      fragments,
      fragments.map((_, index) => index),
    );
  }

  // Transmit the selected fragments of packet, routing each one
  // (SPEC sections 4.7/6.5): with a known route each fragment is
  // unicast to the next hop; a fragment whose next hop is
  // unreachable floods exactly as it is — the fragment header
  // TTL is the packet version's TTL and is never rewritten, so
  // the flooded copy is the same reassembly version as the
  // directed one. Without a route the fragments flood as
  // before. Returns the best reached count over the fragments
  // sent.
  _transmitFragments(packet, fragments, indices) {
    const route = this._routeFor(packet);
    const meta = { packetId: packet.packet_id };
    let reached = 0;
    for (const index of indices) {
      const fragment = fragments[index];
      if (route) {
        const directed = this._transmitFrameTo(fragment, route.nextHop, meta);
        if (directed > 0) {
          reached = Math.max(reached, directed);
          continue;
        }
        // Next hop unreachable: flood the same fragment.
      }
      reached = Math.max(reached, this._transmitFrame(fragment, meta));
    }
    return reached;
  }

  // Remember a packet this node originated, so an ACK signed by its
  // destination ends here even without a tracker entry (bounded).
  _noteSent(packetId, destination) {
    let destinations = this._sentPacketIds.get(packetId);
    if (!destinations) {
      destinations = new Set();
      this._sentPacketIds.set(packetId, destinations);
      while (this._sentPacketIds.size > this.maxSentPackets)
        this._sentPacketIds.delete(this._sentPacketIds.keys().next().value);
    }
    destinations.add(destination);
  }

  // -- presence beacons (SPEC section 4.4) ---------------------------

  sendBeacon() {
    if (this._revokedSelf)
      throw new Error("cannot beacon: this identity was revoked");
    this.pruneNeighbors();
    // A counter that would pass the wire cap (SPEC 4.4) resets to
    // 1 instead of wrapping or throwing: receivers already accept
    // a lower counter with a newer signed timestamp as a restart,
    // so the node stays visible on a defined path. At the default
    // interval the cap is some two thousand years away; this only
    // keeps a pathological interval or a driven counter honest.
    this._beaconCounter =
      this._beaconCounter >= MAX_WIRE_COUNTER ? 1 : this._beaconCounter + 1;
    const fields = {
      signing_pubkey: this.signingPubkey,
      encryption_pubkey: this.encryptionPubkey,
      counter: this._beaconCounter,
      timestamp_us: Math.floor(this._now()) * 1000,
    };
    // The signature covers keys 1-6 as canonical CBOR, as in
    // rmp/presence.py Beacon.signing_bytes. The name is fitted to
    // the 200-byte frame before signing (frame overhead past the
    // signing bytes is the signature entry: key + two-byte header
    // + 64 bytes), so a long multibyte name still beacons.
    const signingBytesFor = (name) =>
      encodeCbor(
        new Map([
          [1, "RMP-BEACON"],
          [2, fields.signing_pubkey],
          [3, fields.encryption_pubkey],
          [4, fields.counter],
          [5, fields.timestamp_us],
          [6, name],
        ]),
      );
    fields.name = fitSignedText(
      this.name,
      MAX_BEACON_NAME_LEN,
      signingBytesFor,
      67,
    );
    const signingBytes = signingBytesFor(fields.name);
    const frame = encodeBeacon({
      ...fields,
      signature: cryptoSign(null, signingBytes, this._signingPrivateKey),
    });
    // Beacons are presence, not messages: never queued, never relayed.
    this._transmitFrame(frame, {
      packetId: `beacon:${this.nodeId}:${fields.counter}`,
    });
    return frame;
  }

  // Send a beacon now and then every intervalMs, in the background:
  // each round beacons, advertises the full route table (routes
  // are refreshed on the same schedule as presence, so neighbors
  // and routes expire together), and retries queued packets whose
  // path may exist again. Calling it twice does nothing the second
  // time; stopBeaconing() ends it. A failed round never kills the
  // node: it is skipped and the next one is still sent. The first
  // beacon goes out immediately, not after one interval — a
  // freshly started node must be discoverable at once. The timer
  // is unref'd, so beaconing alone never keeps a process alive.
  startBeaconing(intervalMs = DEFAULT_ROUTE_UPDATE_INTERVAL_MS) {
    if (this._beaconTimer !== null) return;
    const round = () => {
      try {
        this.sendBeacon();
        this.advertiseRoutes();
        this._retryQueuedForKnownNeighbors();
      } catch {
        // A failed beacon round is skipped; the next still sends.
      }
    };
    round();
    this._beaconTimer = setInterval(round, intervalMs);
    this._beaconTimer.unref?.();
  }

  stopBeaconing() {
    if (this._beaconTimer !== null) clearInterval(this._beaconTimer);
    this._beaconTimer = null;
  }

  // Remove neighbors silent for longer than the expiry horizon —
  // and drop their learned encryption keys with them, so automatic
  // encryption stops for a node that is gone. Routes via a removed
  // neighbor are dropped too, and a retraction is advertised for
  // each of them, so downstream nodes drop their copy at once
  // instead of waiting for expiry. Returns the removed node_ids.
  pruneNeighbors(nowMs = this._now()) {
    const removed = [];
    for (const [nodeId, info] of this.neighbors) {
      if (nowMs - info.lastSeenMs > this.neighborExpiryMs) {
        this.neighbors.delete(nodeId);
        this._contactKeys.delete(nodeId);
        removed.push(nodeId);
      }
    }
    // Packet-heard neighbors expire on the same silence horizon:
    // without this they stayed "current" forever, so the
    // queued-send retry kept treating a long-gone peer as in
    // range (rmp/node.py prune_neighbors). Their learned keys and
    // routes go with them, as a beacon neighbor's do.
    for (const [nodeId, lastHeardMs] of this._heardNeighbors) {
      if (nowMs - lastHeardMs > this.neighborExpiryMs) {
        this._heardNeighbors.delete(nodeId);
        if (!removed.includes(nodeId)) {
          this._contactKeys.delete(nodeId);
          removed.push(nodeId);
        }
      }
    }
    const retracted = [];
    for (const nodeId of removed)
      for (const route of this.routes.removeVia(nodeId))
        retracted.push({
          destination: route.destination,
          metric: INFINITY_METRIC,
          seqno: route.seqno,
        });
    if (retracted.length > 0)
      this._advertiseEntries(retracted, true, nowMs);
    return removed;
  }

  // The fraction of nodeId's beacons received over the last
  // LINK_QUALITY_WINDOW expected beacons (1.0 = every beacon
  // arrived, 0.0625 = 1 of the last 16 did), or null when the
  // neighbor is unknown. This is the ETX-like link-quality
  // measurement (SPEC section 4.7): the beacon counter is strictly
  // increasing, so a gap between two accepted beacons means
  // beacons were lost on that link — no extra traffic is needed to
  // measure it. A fresh neighbor measures 1.0 (one beacon received,
  // none missed yet): a new link is assumed good until proven
  // otherwise.
  // Live beacon neighbors, sorted by nodeId (mirrors the Rust
  // node's neighbors(); named neighborInfos here because
  // `neighbors` is the live table itself). Expired neighbors are
  // pruned first — with the same key/route cleanup and
  // retractions as pruneNeighbors — so a neighbor silent past the
  // expiry horizon is never listed as current. The returned array
  // and its entries are snapshot copies: mutating them (or their
  // keys/reception) does not touch the table.
  neighborInfos() {
    this.pruneNeighbors();
    return [...this.neighbors.values()]
      .sort((x, y) => (x.nodeId < y.nodeId ? -1 : x.nodeId > y.nodeId ? 1 : 0))
      .map((info) => ({
        ...info,
        signingPubkey: Buffer.from(info.signingPubkey),
        encryptionPubkey: Buffer.from(info.encryptionPubkey),
        reception: [...info.reception],
      }));
  }

  // Node ids heard from directly by packet alone (no accepted
  // beacon yet), sorted. Expired entries are pruned first, as in
  // neighborInfos, so a sender silent past the horizon is never
  // listed as current. Beacon neighbors are not listed here;
  // they are in neighborInfos. A snapshot.
  get heardNeighbors() {
    this.pruneNeighbors();
    return [...this._heardNeighbors.keys()].sort();
  }

  linkQuality(nodeId) {
    const info = this.neighbors.get(nodeId);
    if (!info || !info.reception || info.reception.length === 0)
      return null;
    const received = info.reception.filter(Boolean).length;
    return received / info.reception.length;
  }

  // The X25519 key learned from a beacon or a rotation
  // announcement, following the rotation chain first, or null. A
  // neighbor's key is forgotten when the neighbor expires; a
  // rotation-learned key is a contact key and stays (bounded,
  // oldest forgotten first), as in the Python reference.
  // All live routes, sorted by destination (mirrors the Rust
  // node's routes(); named allRoutes here because `routes` is the
  // route table itself). Expired routes are pruned first, silently
  // — no retraction is advertised. The returned array is a
  // snapshot: mutating it does not touch the table. An empty array
  // means unicast floods.
  allRoutes() {
    return this.routes.allRoutes(this._now());
  }

  // The live route to destination, or null when unknown, expired,
  // or the destination is this node itself (mirrors the Rust
  // node's route_to). The destination follows the rotation chain
  // first (SPEC section 4.6). Broadcasts never route, so the
  // broadcast destination returns null.
  routeTo(destination) {
    if (destination === BROADCAST_DESTINATION) return null;
    return this._routeTo(destination);
  }

  // This node's router sequence number, advertised with its own
  // route at metric 0 (mirrors the Rust node's own_seqno). It
  // starts at 1 and changes only when the origin must override
  // stale information about itself (SPEC section 4.7) — never
  // periodically — so a peer's route to this node carries exactly
  // this value.
  get ownSeqno() {
    return this.routes.ownSeqno;
  }

  knownEncryptionKey(nodeId) {
    this.pruneNeighbors();
    const resolved = this.resolve(nodeId);
    const info = this.neighbors.get(resolved);
    if (info) return Buffer.from(info.encryptionPubkey);
    const key = this._contactKeys.get(resolved);
    if (!key) return null;
    this._rememberContactKey(resolved, key); // using it refreshes its place
    return Buffer.from(key);
  }

  _handleBeacon(frame) {
    let beacon;
    try {
      beacon = decodeBeacon(frame);
    } catch {
      return "invalid";
    }
    // The decoder already held the counter to 1..MAX_WIRE_COUNTER;
    // the same bound at the presence door keeps the table honest
    // whatever built the beacon object.
    if (
      beacon.counter < 1 ||
      beacon.counter > MAX_WIRE_COUNTER ||
      beacon.timestamp_us <= 0
    )
      return "invalid";
    // The neighbor table's own name bound: the wire decoder caps
    // only the whole frame at 200 bytes, so a directly assembled,
    // genuinely signed beacon can still carry a name over 32
    // characters inside one frame. Counted in code points
    // ([...name].length), as the sender fits it — a surrogate
    // pair is one character — and refused here, before the rate
    // limit and before verification, changing nothing: no
    // neighbor entry, no rate-limiter clock advance, so the
    // sender's next honest beacon is accepted at once. Exactly
    // 32 is accepted. The status stays "invalid", this node's
    // documented receive() vocabulary for a malformed frame,
    // rather than a new word no caller knows.
    if ([...beacon.name].length > MAX_BEACON_NAME_LEN) return "invalid";
    if (beacon.node_id === this.nodeId || this._aliases.has(beacon.node_id))
      return "beacon"; // own echo (current or retired alias), not a neighbor
    if (this.isRevoked(beacon.node_id)) return "dropped";
    const nowMs = this._now();
    // Rate limit before verification (SPEC 4.4), measured from
    // the last ACCEPTED beacon of the claimed sender. Only an
    // accepted beacon advances that clock (below), so a flood of
    // forgeries naming a victim cannot suppress its genuine
    // beacons.
    const lastAccepted = this._lastAcceptedBeacon.get(beacon.node_id);
    if (lastAccepted !== undefined && nowMs - lastAccepted < this.minBeaconGapMs)
      return "invalid";
    if (!beacon.verify()) return "invalid";
    // Freshness guard: a beacon signed more than 300 s ago
    // (strictly before now - MAX_FUTURE_SKEW_MS; exactly at the
    // edge is accepted) is stale presence, not a neighbor in
    // range now — a replayed old frame must not resurrect one.
    // Rejected here, after signature verification and alongside
    // the future guard below, changing nothing: no neighbor
    // entry and no advance of the rate-limiter clock (only an
    // accepted beacon writes _lastAcceptedBeacon), so the
    // sender's next fresh beacon is accepted at once.
    if (beacon.timestamp_us < (nowMs - MAX_FUTURE_SKEW_MS) * 1000)
      return "stale-timestamp";
    // Clock-skew guard: a beacon from the far future is not credible.
    // The signature already verified, so this is a real neighbor with
    // a wrong clock, not a forgery: name the skew (lastBeaconWarning)
    // instead of rejecting silently.
    if (beacon.timestamp_us > (nowMs + MAX_FUTURE_SKEW_MS) * 1000) {
      const skewMinutes = Math.round(
        (beacon.timestamp_us / 1_000_000 - nowMs / 1000) / 60,
      );
      this._beaconWarningNode = beacon.node_id;
      this.lastBeaconWarning =
        `A neighbor's clock is about ${skewMinutes} minutes ` +
        "ahead of this phone's clock, so its beacons are " +
        "being rejected and it will not appear as a neighbor. " +
        "Set both phones to automatic date and time, then " +
        "wait for the next beacon round.";
      return "invalid";
    }
    this.pruneNeighbors(nowMs);
    const existing = this.neighbors.get(beacon.node_id);
    // A beacon signed BEFORE the last accepted one is a replay,
    // whatever its counter: without this, a captured pre-restart
    // frame (high counter, old timestamp) and the post-restart
    // frame (counter 1, newer timestamp) ping-pong — each
    // re-accepted in turn inside the 300 s window — and a ghost
    // neighbor outlives the 90 s expiry. An equal timestamp
    // stays allowed (two beacons can share a millisecond), and
    // the refusal changes nothing: no lastSeen refresh, no
    // rate-limiter advance. Honest limits: a genuine clock set
    // backwards waits for the entry to expire, and a withheld
    // frame delivered once, inside the window, still counts.
    if (existing && beacon.timestamp_us < existing.timestampUs)
      return "invalid";
    // The counter is strictly increasing per node; anything else
    // is a replay of an old frame — with the restart exception
    // (SPEC 4.4): a lower counter with a NEWER signed timestamp
    // was signed after the last accepted beacon, so it is the
    // same node announcing a new incarnation (its counter reset
    // on restart), not a replay. An equal counter is never a
    // restart — the restarted sequence passes below the old
    // counter first.
    const restarted =
      existing !== undefined &&
      beacon.counter < existing.counter &&
      beacon.timestamp_us > existing.timestampUs;
    if (existing && beacon.counter <= existing.counter && !restarted)
      return "invalid";
    if (!existing && this.neighbors.size >= this.maxNeighbors)
      return "dropped"; // table full: strangers wait, neighbors stay
    // Link-quality measurement: the counter gap since the last
    // accepted beacon is the beacons this link lost. The window
    // keeps the last LINK_QUALITY_WINDOW expected beacons (missed
    // ones first, then this one received); a huge gap only fills
    // the window once — older misses fell off it anyway. A fresh
    // or restarted neighbor starts with one received beacon
    // (assumed good): the old incarnation's misses say nothing
    // about this link now.
    let reception;
    if (existing && !restarted) {
      reception = [...(existing.reception ?? [true])];
      const missed = beacon.counter - existing.counter - 1;
      for (let i = 0; i < Math.min(missed, LINK_QUALITY_WINDOW); i++)
        reception.push(false);
      reception.push(true);
      reception = reception.slice(-LINK_QUALITY_WINDOW);
    } else {
      reception = [true];
    }
    this.neighbors.delete(beacon.node_id); // refresh moves it to newest
    this.neighbors.set(beacon.node_id, {
      nodeId: beacon.node_id,
      signingPubkey: Buffer.from(beacon.signing_pubkey),
      encryptionPubkey: Buffer.from(beacon.encryption_pubkey),
      name: beacon.name,
      counter: beacon.counter,
      timestampUs: beacon.timestamp_us,
      lastSeenMs: nowMs,
      reception,
    });
    if (this._beaconWarningNode === beacon.node_id) {
      this._beaconWarningNode = null;
      this.lastBeaconWarning = "";
    }
    // Accepted: this beacon — and only an accepted one —
    // advances the rate-limiter clock. Refreshing moves the
    // sender to the newest place, so the cap forgets the
    // longest-silent sender first.
    this._lastAcceptedBeacon.delete(beacon.node_id);
    this._lastAcceptedBeacon.set(beacon.node_id, nowMs);
    while (this._lastAcceptedBeacon.size > MAX_TRACKED_BEACON_SENDERS)
      this._lastAcceptedBeacon.delete(
        this._lastAcceptedBeacon.keys().next().value,
      );
    this._rememberContactKey(beacon.node_id, beacon.encryption_pubkey);
    // The beacon table governs this neighbor's expiry now. A
    // sender already known by packet alone is not new: its
    // arrival already triggered the retry below (rmp/node.py
    // _handle_beacon).
    const wasHeard = this._heardNeighbors.delete(beacon.node_id);
    // A new neighbor is the first chance to hand over whatever was
    // stored while nobody was in range (flooding: any neighbor can
    // carry it onward). A restarted neighbor is not new — it was
    // already in the table — so it does not retrigger the retry.
    if (!existing && !wasHeard) this.retryPending();
    return "beacon";
  }

  // -- distance-vector routing (SPEC section 4.7) ---------------------

  // Advertise the full route table to direct neighbors: this
  // node's own route (metric 0, its own sequence number) plus
  // every route it knows, in frames of at most
  // MAX_ROUTES_PER_UPDATE entries each. Returns the number of
  // frames sent. Expired routes are pruned first (silently — no
  // retraction: expiry is lazy and symmetric, so a retraction
  // would add traffic for no new information). A revoked node
  // cannot advertise (see revokeSelf).
  advertiseRoutes() {
    if (this._revokedSelf)
      throw new Error("cannot advertise routes: this identity was revoked");
    const nowMs = this._now();
    this.routes.prune(nowMs);
    const entries = [
      { destination: this.nodeId, metric: 0, seqno: this.routes.ownSeqno },
      ...this.routes
        .allRoutes(nowMs)
        .map((route) => ({
          destination: route.destination,
          metric: route.metric,
          seqno: route.seqno,
        })),
    ];
    return this._advertiseEntries(entries);
  }

  // Send entries ({destination, metric, seqno}) to direct
  // neighbors as signed route-update frames, at most
  // MAX_ROUTES_PER_UPDATE entries per frame and never over the
  // 200-byte control-frame limit (SPEC 6.3): two entries with
  // large seqnos encode past 200 bytes, so chunks are also cut
  // by encoded size (signing bytes plus the signature entry:
  // key + two-byte header + 64 bytes). Returns the number of
  // frames sent. An empty list sends nothing.
  //
  // With triggered set (a neighbor's update changed the table,
  // or a neighbor expired), the separate triggered-route budget
  // applies (see TRIGGERED_ROUTE_BUDGET), in this order: entries
  // whose destination already reached the per-destination cap
  // in the window are filtered out, the rest are chunked exactly
  // as the periodic path chunks them, one aggregate unit is
  // reserved per frame before it goes out, and only an emitted
  // frame's destinations are recorded — a suppressed frame
  // counts for nobody, so it cannot block a later retry once
  // the window advances. Callers have already applied the local
  // table state; suppression here never undoes it. The own
  // periodic advertisement passes triggered unset and stays
  // exempt.
  _advertiseEntries(entries, triggered = false, nowMs = this._now()) {
    if (triggered) {
      for (const [destination, emissions] of this
        ._triggeredRouteDestinationEmissions) {
        this._pruneEmissionWindow(emissions, nowMs);
        if (emissions.length === 0)
          this._triggeredRouteDestinationEmissions.delete(destination);
      }
      entries = entries.filter(
        (entry) =>
          (this._triggeredRouteDestinationEmissions.get(entry.destination)
            ?.length ?? 0) < TRIGGERED_ROUTE_PER_DESTINATION_CAP,
      );
    }
    let frames = 0;
    let chunk = [];
    const flush = () => {
      if (triggered)
        // Re-checked per frame, not only at the filter above:
        // delivery on a simulated medium can be synchronous, so
        // a cascade re-entering this node between chunks must
        // not push a later chunk's destination past the cap.
        chunk = chunk.filter(
          (entry) =>
            (this._triggeredRouteDestinationEmissions.get(entry.destination)
              ?.length ?? 0) < TRIGGERED_ROUTE_PER_DESTINATION_CAP,
        );
      if (chunk.length === 0) return;
      if (
        triggered &&
        !this._spendWindowBudget(
          this._triggeredRouteEmissions,
          this.triggeredRouteBudget,
          nowMs,
        )
      ) {
        chunk = []; // suppressed: counts for nobody
        return;
      }
      if (triggered)
        // Recorded on the granted slot, before transmission, so
        // a synchronous cascade re-entering this node already
        // sees this frame counted in both windows.
        for (const entry of chunk) {
          const emissions =
            this._triggeredRouteDestinationEmissions.get(entry.destination) ??
            [];
          emissions.push(nowMs);
          this._triggeredRouteDestinationEmissions.set(
            entry.destination,
            emissions,
          );
        }
      const update = signRouteUpdate(chunk, this.signingPubkey, (bytes) =>
        cryptoSign(null, bytes, this._signingPrivateKey),
      );
      this._transmitFrame(encodeRouteUpdate(update), {
        packetId: `route:${this.nodeId}:${this._routeFrameSeq}`,
      });
      this._routeFrameSeq += 1;
      frames += 1;
      chunk = [];
    };
    for (const entry of entries) {
      if (
        chunk.length === MAX_ROUTES_PER_UPDATE ||
        (chunk.length > 0 &&
          routeUpdateSigningBytes(this.signingPubkey, [...chunk, entry])
            .length +
            67 >
            MAX_CONTROL_FRAME_BYTES)
      )
        flush();
      chunk.push(entry);
    }
    flush();
    return frames;
  }

  // A route-update frame arrived: verify it (signature, sender is
  // a current neighbor — see routing.mjs), apply each entry to the
  // route table, and — when the table changed — advertise just the
  // changed entries onward (a triggered update, like Babel's):
  // neighbors learn the better route at once instead of waiting
  // for the next periodic advertisement. A malformed, forged, or
  // out-of-neighborhood update is ignored silently. Route updates
  // are never relayed as frames: each node advertises its own
  // table, so an update only ever travels one hop.
  _handleRouteUpdate(frame) {
    let update;
    try {
      update = decodeRouteUpdate(frame);
    } catch {
      return "route-update";
    }
    const senderId = nodeIdFromPublicKey(update.signer_pubkey);
    // A revoked node stays silent here too: its updates are
    // ignored, so it cannot inject routes.
    if (this.isRevoked(senderId)) return "route-update";
    // Only a direct neighbor may advertise routes: an update is
    // accepted only from a node in the presence table (proven
    // nearby by its signed beacons).
    if (!this.neighbors.has(senderId)) return "route-update";
    if (!update.verify(senderId)) return "route-update";
    const changed = [];
    // The cost of the link this update arrived on, from the
    // beacons measured from this neighbor (ETX-like): a lossy
    // direct link costs more than a clean two-hop path, so the
    // table prefers the clean path. Unknown neighbors cannot reach
    // this code (only current neighbors may advertise), so the
    // quality is always measured — null still falls back to
    // LINK_COST inside linkCostForQuality.
    const linkCost = linkCostForQuality(this.linkQuality(senderId));
    const nowMs = this._now();
    for (const entry of update.entries) {
      if (entry.destination === this.nodeId) continue; // never route to self
      const before = this.routes.lookup(entry.destination, nowMs);
      const result = this.routes.update(
        entry.destination,
        senderId,
        entry.seqno,
        entry.metric,
        { nowMs, linkCost },
      );
      const after = this.routes.lookup(entry.destination, nowMs);
      if (result === "accepted" && after) {
        // Triggered update only when the route is NEW: a better
        // path to a known destination (a new next hop or a lower
        // metric) rides the next periodic advertisement instead.
        // During convergence a node can improve the same route many
        // times; advertising every improvement would re-flood the
        // mesh for each one. Reachability still converges in one
        // triggered round; only the metric takes a few periodic
        // rounds to settle.
        if (!before)
          changed.push({
            destination: entry.destination,
            metric: after.metric,
            seqno: after.seqno,
          });
      } else if (result === "retracted" && before) {
        // Propagate the retraction downstream: the route is gone
        // here too, so neighbors must drop their copy.
        changed.push({
          destination: entry.destination,
          metric: INFINITY_METRIC,
          seqno: entry.seqno,
        });
      }
    }
    if (changed.length > 0) this._advertiseEntries(changed, true, nowMs);
    return "route-update";
  }

  // -- sending -------------------------------------------------------

  // The common originated-packet path, and the exact stage of
  // the send-size caps (see checkSendLowerBound): every send API
  // passes here, payment intents included, so no API can mint a
  // packet past its cap. capForSize is the general 1,000,000
  // bytes unless a reliable send names its own path-dependent
  // cap. A payload with no CBOR spelling (a plain TEXT whose
  // text is not a string, say) is refused by the encode itself
  // instead of going out as a JSON packet every receiver's
  // schema gate drops.
  _createPacket(type, destination, payload, capForSize = undefined) {
    if (this._revokedSelf)
      throw new Error("cannot send: this identity was revoked");
    // The TTL chain is drawn before signing: the seed's sixth
    // step becomes the signed packet_id commitment, and the
    // seed itself rides unsigned as the TTL-5 ttl_proof.
    const { packet_id, ttl_proof } = ttlChainFromSeed(randomBytes(16));
    const packet = new Packet({
      type,
      packet_id,
      origin: this.nodeId,
      origin_pubkey: this.signingPubkey,
      destination: this.resolve(destination),
      ttl: DEFAULT_TTL,
      timestamp: microsToIso(Math.floor(this._now()) * 1000),
      payload,
      // A placeholder of the real signature's length, so the
      // spelling measured below is byte-for-byte the size the
      // signed packet will be: signing swaps 64 bytes for 64
      // bytes (the same base64 length in JSON).
      signature: Buffer.alloc(64),
      ttl_proof,
    });
    // Exact size, before signing: over the cap is refused with
    // the true encoded size of the faithful spelling -- the one
    // that will actually travel, so a text CBOR cannot carry
    // whole (a lone surrogate) answers to its JSON size, never
    // to a compact form no receiver could verify -- and nothing
    // has been stored, marked seen or transmitted yet.
    const spelling = encodePacket(packet);
    if (spelling === null)
      throw new Error(
        "packet has no wire spelling that carries it whole; nothing was sent",
      );
    checkEncodedPacketSize(spelling.length, capForSize);
    packet.signature = cryptoSign(
      null,
      packet.signingBytes(),
      this._signingPrivateKey,
    );
    return packet;
  }

  // Originate a packet: mark it seen before transmitting (a copy
  // coming back through the mesh is a duplicate), and store it for
  // store-and-forward when the transmission reached nobody — the
  // origin is the one node that knows for certain it went nowhere.
  _send(packet) {
    this._remember(packet.origin, packet.packet_id, null);
    this._noteSent(packet.packet_id, packet.destination);
    const reached = this._transmitPacket(packet);
    if (reached === 0) this._queuePending(packet);
    // Null cannot be an originated packet (its faithful spelling
    // was measured inside the cap before signing) and the
    // hand-built reliable path refuses it before here, so this is
    // a guard, not a path: counted, never queued to fail forever.
    else if (reached === null) this.undeliverableDropped += 1;
    return packet;
  }

  // Send a text message. Encrypted end to end when the recipient's
  // X25519 key is known — explicitly via options.recipientEncKey
  // (Buffer/Uint8Array/hex, out-of-band exchange) or learned from
  // the destination's beacon — and readable (signed, not
  // confidential) otherwise. options.encrypt === false forces the
  // readable form.
  sendText(destination, text, options = {}) {
    validateUnicastDestination(destination);
    // Cheap stage first: a giant text is refused on its length
    // alone, before the key lookup and any encryption.
    checkSendLowerBound([text]);
    return this._send(
      this._createPacket(
        "TEXT",
        destination,
        this._textPayload(destination, text, options),
      ),
    );
  }

  // Send a location (latitude/longitude) to a node, mirroring
  // rmp/node.py send_location. The note defaults to "" exactly as
  // in the reference, so the payload shape matches on the wire.
  sendLocation(destination, latitude, longitude, note = "") {
    validateUnicastDestination(destination);
    // Reject coordinates the wire format itself cannot carry
    // (NaN/Infinity are malformed JSON, SPEC section 2.2) or that
    // are outside WGS84, instead of minting a packet every
    // receiver must drop — or worse, delivering nonsense. The
    // typeof guard matters: coordinateInRange also accepts the
    // BigInt/CborFloat wire spellings, but the local API takes a
    // JS number, as in sendPaymentIntent.
    if (
      typeof latitude !== "number" ||
      !coordinateInRange(latitude, -90, 90)
    )
      throw new TypeError(
        `latitude out of range: ${boundedErrorToken(latitude)}`,
      );
    if (
      typeof longitude !== "number" ||
      !coordinateInRange(longitude, -180, 180)
    )
      throw new TypeError(
        `longitude out of range: ${boundedErrorToken(longitude)}`,
      );
    checkSendLowerBound([note]);
    return this._send(
      this._createPacket("LOCATION", destination, {
        latitude,
        longitude,
        note,
      }),
    );
  }

  // SOS is a broadcast: every node delivers and relays it. The
  // optional coordinates ride along for the rescue, as in
  // rmp/node.py send_sos: both or neither.
  sendSos(text, latitude = null, longitude = null) {
    checkSendLowerBound([text]);
    const payload = { text };
    if (latitude !== null && longitude !== null) {
      payload.latitude = latitude;
      payload.longitude = longitude;
    }
    return this._send(
      this._createPacket("SOS", BROADCAST_DESTINATION, payload),
    );
  }

  // Send a BROADCAST packet, mirroring rmp/node.py send_broadcast:
  // every node receives and relays it. A plain broadcast
  // (official=false, the default) claims nothing and is delivered
  // without any trust list. With official=true this node's key
  // claims the official channel (SPEC section 9): receivers deliver
  // it as an official announcement only when this key is on their
  // trusted-official list, and otherwise count and drop it locally
  // while still relaying it. Signing the claim does not make it
  // official; the receivers' trust lists decide. Like an SOS, a
  // broadcast that reaches nobody is queued and retried when a
  // neighbor appears.
  sendBroadcast(text, category = "alert", official = false) {
    // Both user strings ride in the packet, so both count
    // toward the bound: a small text under a giant category is
    // the same undeliverable packet. Official announcements
    // come through here too.
    checkSendLowerBound([text, category]);
    return this._send(
      this._createPacket("BROADCAST", BROADCAST_DESTINATION, {
        text,
        category,
        official,
      }),
    );
  }

  // Send an official announcement signed with this node's key
  // (SPEC section 9; see sendBroadcast). Delivered as official
  // only at nodes that trust this key out of band.
  sendOfficialAnnouncement(text, category = "alert") {
    return this.sendBroadcast(text, category, true);
  }

  // Send a PAYMENT_INTENT packet to payee, mirroring
  // rmp/payment.py create_intent + PaymentIntent.to_packet: the
  // intent is signed by this node (the payer) over the canonical
  // JSON of its eight fields, then wrapped in a packet addressed
  // to the payee and signed again as a packet (the packet's
  // signature proves the transport, the intent's proves the
  // commitment). amountCents is an integer number of cents
  // (1500 = 15.00 of the currency) — integers avoid float
  // rounding on money amounts. The intent expires validDays
  // after creation (default 7).
  //
  // Honesty, as in rmp/payment.py: a signed intent is a signed
  // PROMISE to pay, nothing more. It is not money, not
  // settlement, not proof of balance, and it does not stop the
  // same payer promising the same money twice while offline
  // (double-spending cannot be prevented without a ledger or
  // consensus). What the signature gives is proof of WHO
  // promised WHAT, so a queue of intents can be settled — or
  // pursued as fraud — by a real settlement system later.
  //
  // Like a text, an intent that reaches nobody is queued in
  // store-and-forward and retried when a neighbor appears.
  sendPaymentIntent(
    payee,
    amountCents,
    currency = "BRL",
    memo = "",
    validDays = 7,
  ) {
    validateUnicastDestination(payee, "payee");
    // The local API takes a JS number; a BigInt amount is only
    // a wire spelling the receive gate compares exactly.
    if (typeof amountCents !== "number" || !paymentAmountValid(amountCents))
      throw new TypeError(
        `amountCents must be an integer from 1 to ${MAX_PAYMENT_AMOUNT_CENTS}`,
      );
    if (!paymentCurrencyValid(currency))
      throw new TypeError("currency must match ^[A-Z0-9]{3,8}$");
    if (!paymentMemoValid(memo))
      throw new TypeError(
        `memo must be a string of at most ${MAX_PAYMENT_MEMO_BYTES} UTF-8 bytes`,
      );
    if (
      typeof validDays !== "number" ||
      !Number.isFinite(validDays) ||
      validDays <= 0
    )
      throw new TypeError("validDays must be a positive finite number");
    if (this._revokedSelf)
      throw new Error("cannot send: this identity was revoked");
    const createdAt = this._now() / 1000;
    const fields = {
      intent_id: randomUUID().replaceAll("-", ""),
      payer: this.nodeId,
      // The resolved address, so intent.payee is the packet's
      // destination even when payee named a retired (rotated)
      // address — receivers check the two match (see _deliver).
      payee: this.resolve(payee),
      amount: amountCents,
      currency,
      memo,
      created_at: createdAt,
      expires_at: createdAt + validDays * 86400,
    };
    const intent = {
      ...fields,
      signature: cryptoSign(
        null,
        Buffer.from(canonicalJson(fields), "utf8"),
        this._signingPrivateKey,
      ).toString("base64"),
    };
    // The memo is already bounded above (1,000 UTF-8 bytes, a
    // giant one refused on its length alone), and the packet
    // still passes _createPacket's exact send-size gate like
    // every other originated packet.
    return this._send(
      this._createPacket("PAYMENT_INTENT", fields.payee, { intent }),
    );
  }

  // Send a text with ACK and retransmission (SPEC section 6.6,
  // rmp/node.py send_text_reliable). Async because attempts wait
  // `ackWaitMs` (doubled each round) for ACKs to travel; on the
  // synchronous in-memory link they arrive during transmission.
  // Resolves to {packet, result} where result is
  // {packetId, delivered, attempts, fragmentsSent, missing, stored,
  // note}. Only a fragmented unicast packet takes the reliable
  // path; anything else is sent best-effort and the result says so.
  async sendTextReliable(destination, text, options = {}) {
    validateUnicastDestination(destination);
    // The size cap follows the path this send will actually
    // take (see reliableCapFor), judged with the same frame
    // size sendReliable will use: a text that can only go
    // fragmented is refused past 15,104 encoded bytes here —
    // cheaply on its length, then exactly in _createPacket —
    // instead of after encrypting, signing and copying it into
    // fragments nobody may send, while a text fitting one
    // (possibly large) frame keeps the general cap.
    const { maxFrameBytes = this.maxFrameBytes ?? MAX_FRAGMENT_BYTES } =
      options;
    const capForSize = reliableCapFor(destination, maxFrameBytes);
    checkSendLowerBound([text], capForSize);
    const packet = this._createPacket(
      "TEXT",
      destination,
      this._textPayload(destination, text, options),
      capForSize,
    );
    const result = await this.sendReliable(packet, options);
    return { packet, result };
  }

  _textPayload(destination, text, options = {}) {
    const explicit = options.recipientEncKey ?? options.encryptTo ?? null;
    const key =
      options.encrypt === false
        ? null
        : explicit !== null
          ? asKeyBytes(explicit, "recipientEncKey")
          : destination === BROADCAST_DESTINATION
            ? null
            : this.knownEncryptionKey(destination);
    return key ? encryptFor(key, text) : { encrypted: false, text };
  }

  async sendReliable(packet, options = {}) {
    const {
      maxAttempts = DEFAULT_MAX_ATTEMPTS,
      ackWaitMs = 200,
      maxFrameBytes = this.maxFrameBytes ?? MAX_FRAGMENT_BYTES,
    } = options;
    // The faithful spelling, fragmented as it stands: a
    // hand-built packet whose CBOR form would drop a signed
    // extra field (or respell its timestamp) fragments its JSON
    // form instead of tracking fragments the destination must
    // reject whole, and one no spelling carries whole -- a
    // free-form packet_id no decoder's ttl_proof check accepts,
    // a non-finite extra field -- is refused plainly here,
    // before anything is sent, tracked, marked or stored,
    // instead of emitting dead fragments and queueing the
    // packet to be retried until expiry (measured Dec/2026,
    // simulation: seven such fragments, then stored).
    const encoded = encodePacket(packet);
    if (encoded === null)
      throw new Error(
        "packet has no wire spelling that carries it whole; nothing was sent",
      );
    // A hand-built packet answers to the same path-dependent cap
    // as one sendTextReliable created, judged on its true
    // encoded size before anything is sent, marked or stored:
    // past 15,104 bytes on the fragmented path (or past
    // 1,000,000 best-effort) is refused, never fragmented into
    // a refusal later and never queued undeliverable. A packet a
    // fragment header cannot name (see fragmentable) never takes
    // the fragmented path, so the general cap is its cap however
    // small this frame is: a large-frame profile can still send
    // its JSON whole.
    const canFragment = fragmentable(packet);
    checkEncodedPacketSize(
      encoded.length,
      canFragment
        ? reliableCapFor(packet.destination, maxFrameBytes)
        : () => MAX_PACKET_BYTES,
    );
    if (
      packet.destination === BROADCAST_DESTINATION ||
      encoded.length <= maxFrameBytes ||
      !canFragment
    ) {
      this._send(packet);
      return {
        packetId: packet.packet_id,
        delivered: false,
        attempts: 0,
        fragmentsSent: 0,
        missing: [],
        stored: false,
        note:
          packet.destination === BROADCAST_DESTINATION
            ? "broadcast: sent best-effort, delivery unknown"
            : encoded.length <= maxFrameBytes
              ? "packet fits one frame: sent best-effort, delivery unknown"
              : "packet_id or destination is not canonical hex: sent best-effort, delivery unknown",
      };
    }
    const fragments = fragmentBytes(encoded, packet.packet_id, {
      maxBytes: maxFrameBytes,
      destination: packet.destination,
      ttl: packet.ttl,
    });
    const total = fragments.length;
    // The tracker entry exists before the first transmission: ACKs
    // can arrive synchronously while transmitting.
    this._remember(packet.origin, packet.packet_id, null);
    this._noteSent(packet.packet_id, packet.destination);
    while (this._ackTracker.size >= this.maxTrackedPackets)
      this._ackTracker.delete(this._ackTracker.keys().next().value);
    const tracker = {
      total,
      received: new Set(),
      destination: packet.destination,
      complete: false,
    };
    this._ackTracker.set(packet.packet_id, tracker);
    let fragmentsSent = 0;
    let attemptsUsed = 0;
    try {
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        // A complete ACK can arrive during the wait below: it
        // ends the send without counting a round that would
        // transmit nothing.
        if (tracker.complete) break;
        let missing = [];
        for (let i = 0; i < total; i++)
          if (!tracker.received.has(i)) missing.push(i);
        if (missing.length === 0) {
          // Every index was confirmed held at some point, yet no
          // complete ACK arrived, so the confirmations cannot
          // all describe the version the destination now holds —
          // for example a poisoned reassembly was discarded, its empty-
          // bitmap reset was lost on the air, and the partial
          // ACKs of the two versions union to cover everything
          // while no version ever verified. SPEC section 6.6
          // makes a lost ACK harmless and delivery a single
          // complete ACK, never that union, so the confirmations
          // are stale — clear them locally, exactly as the lost
          // reset would have, and retransmit every fragment as
          // a normal attempt inside the existing budget. An
          // evicted tracker is not this case: the closure still
          // holds its confirmations (missing never conflates
          // evicted with union-full here), but ACKs no longer
          // reach it, so it gives up as before rather than being
          // resurrected into the tracker table.
          if (this._ackTracker.get(packet.packet_id) !== tracker) break;
          tracker.received.clear();
          missing = [...Array(total).keys()];
        }
        attemptsUsed = attempt;
        // Routed fragments (SPEC section 4.7): each missing
        // fragment is unicast to the next hop when a route is
        // known, flooding unchanged when it is unreachable.
        this._transmitFragments(packet, fragments, missing);
        fragmentsSent += missing.length;
        if (tracker.complete) break;
        if (attempt < maxAttempts && ackWaitMs > 0)
          await new Promise((resolve) =>
            setTimeout(resolve, ackWaitMs * 2 ** (attempt - 1)),
          );
      }
      if (tracker.complete)
        return {
          packetId: packet.packet_id,
          delivered: true,
          attempts: attemptsUsed,
          fragmentsSent,
          missing: [],
          stored: false,
          note: "",
        };
      const missing = [];
      for (let i = 0; i < total; i++)
        if (!tracker.received.has(i)) missing.push(i);
      // Give up cleanly: store-and-forward keeps the packet for a
      // later retryPending() instead of dropping it silently.
      const stored = this._queuePending(packet) === true;
      return {
        packetId: packet.packet_id,
        delivered: false,
        attempts: attemptsUsed,
        fragmentsSent,
        missing,
        stored,
        note:
          missing.length === 0
            ? `gave up after ${attemptsUsed} attempts; every fragment was confirmed held but no complete ACK arrived`
            : `gave up after ${attemptsUsed} attempts; ${missing.length} of ${total} fragments unconfirmed`,
      };
    } finally {
      this._ackTracker.delete(packet.packet_id);
    }
  }

  // Decrypt an encrypted TEXT packet addressed to this node (throws
  // when it was not encrypted for this node or was altered), or
  // return the readable text of a plain one. Mirrors
  // rmp/node.py Node.decrypt_text.
  decryptText(packet) {
    const payload = packet.payload;
    if (!payload.encrypted)
      return typeof payload.text === "string" ? payload.text : "";
    const ephemeral = Buffer.from(payload.ephemeral_pubkey, "base64");
    const nonce = Buffer.from(payload.nonce, "base64");
    const ciphertext = Buffer.from(payload.ciphertext, "base64");
    if (ephemeral.length !== 32 || nonce.length !== 12 || ciphertext.length < 16)
      throw new Error("encrypted TEXT envelope has invalid field lengths");
    const shared = diffieHellman({
      privateKey: this._encryptionPrivateKey,
      publicKey: x25519PublicKey(ephemeral),
    });
    const key = Buffer.from(
      hkdfSync("sha256", shared, Buffer.alloc(0), E2EE_INFO, 32),
    );
    const decipher = createDecipheriv("chacha20-poly1305", key, nonce, {
      authTagLength: 16,
    });
    decipher.setAuthTag(ciphertext.subarray(-16));
    return Buffer.concat([
      decipher.update(ciphertext.subarray(0, -16)),
      decipher.final(),
    ]).toString("utf8");
  }

  // -- receiving -----------------------------------------------------

  // Feed one received frame (JSON packet, CBOR packet, beacon or
  // fragment), with fromNode naming the neighbor that delivered
  // it when the transport knows it (null/omitted when it cannot:
  // ACKs then flood, as before routed ACKs). The sender identity
  // is what ACK routing needs and nothing else — it is not
  // neighbor discovery; beacons alone teach neighbors and keys.
  // Returns what was done, with the Python router's
  // vocabulary: "delivered", "relayed", "stored", "duplicate",
  // "invalid", "dropped", "rate_limited", "revoked", plus "beacon"
  // for an accepted presence beacon, "rotation"/"revocation" for
  // accepted key announcements, "ack" for a fragment ACK recorded
  // or relayed, "route-update" for a route advertisement (applied
  // or silently ignored), "stale-timestamp" for a presence
  // beacon signed more than 300 s ago, and "fragment" for a
  // fragment whose packet is not complete yet. A raw frame
  // longer than MAX_PACKET_BYTES is "invalid" before any parsing or
  // verification. Malformed or forged frames are dropped silently
  // — no reply, so as not to inform an attacker.
  //
  // Application code never runs inside the protocol cascade:
  // delivery records the inbox and queues onMessage (see
  // _deliver), and the queue drains here, synchronously, when the
  // OUTERMOST receive() on this node leaves — after the relay and
  // any ACK are already on the wire, before this call returns, so
  // a caller still observes the callback as having run. A nested
  // receive() (a synchronous transport delivering a neighbor's
  // answer during this node's own relay) queues behind what is
  // already waiting and drains nothing on its way out. The drain
  // sits in the finally, so a delivery is never stranded in the
  // queue by a failure later in the cascade, and it cannot throw
  // (see _drainMessageCallbacks), so it never masks that failure
  // or changes the result below.
  receive(frame, fromNode = null) {
    this._receiveDepth += 1;
    try {
      // One store batch for the whole frame: a new neighbor's
      // discovery sweep and the routing store that follows it used
      // to rewrite the whole queue file once each, so one received
      // frame could pay two full-file saves. Every frame type runs
      // through here -- beacon, fragment, ACK, route, rotation,
      // revocation and packet alike -- and a nested receive() (a
      // synchronous transport feeding a neighbor's answer back
      // during this node's own relay) joins the same batch by
      // depth, so the outermost frame pays at most one save, at
      // its exit. Transmit order is untouched (a save transmits
      // nothing; the sweep still goes out before the relay), the
      // batch's finally saves on the exception path before the
      // exception propagates, and the callback drain below stays
      // outside the batch, so application code still observes the
      // frame's mutations already on disk -- and a packet a
      // callback itself queues saves as its own action. Durability,
      // plainly: a crash mid-frame leaves the pre-frame file, as a
      // crash mid-sweep always did; no packet stored before the
      // frame is lost, and a packet this frame stored is durable
      // when receive() returns, the window being one synchronous
      // cascade.
      return this.store.batch(() => this._receiveFrame(frame, fromNode));
    } finally {
      this._receiveDepth -= 1;
      if (this._receiveDepth === 0) this._drainMessageCallbacks();
    }
  }

  _receiveFrame(frame, fromNode = null) {
    if (
      !(frame instanceof Uint8Array) ||
      frame.length === 0 ||
      frame.length > MAX_PACKET_BYTES
    )
      return "invalid";
    frame = Buffer.from(frame);
    const sender =
      typeof fromNode === "string" && fromNode !== "" ? fromNode : null;
    if (frame[0] === 0x7b) return this._receivePacketBytes(frame, sender); // "{": JSON
    // Control frames fit 200 bytes (SPEC 6.3), so a longer frame
    // can only be a packet: skip the classification decode and go
    // straight to the packet decoder, so large junk pays one CBOR
    // decode, not one per frame type it is checked against. An
    // oversized control frame lands there too and is rejected —
    // its marker string is not a packet version.
    if (frame.length > MAX_CONTROL_FRAME_BYTES)
      return this._receivePacketBytes(frame, sender);
    let marker;
    try {
      const decoded = decodeCbor(frame);
      if (!(decoded instanceof Map)) return "invalid";
      marker = decoded.get(1);
    } catch {
      return "invalid";
    }
    if (marker === "RMP-BEACON") return this._handleBeacon(frame);
    if (marker === "RMP-FRAG") return this._handleFragment(frame, sender);
    if (marker === "RMP-ROTATE") return this._handleRotation(frame);
    if (marker === "RMP-REVOKE") return this._handleRevocation(frame);
    if (marker === "RMP-ACK") return this._handleAck(frame);
    // Route updates (SPEC section 4.7): signed route advertisements
    // from a direct neighbor. They are never relayed either — a
    // node only learns routes from its own neighbors.
    if (marker === "RMP-ROUTE") return this._handleRouteUpdate(frame);
    if (typeof marker === "string" && marker.startsWith("RMP-"))
      return "dropped"; // a frame type this node does not handle
    return this._receivePacketBytes(frame, sender);
  }

  // -- fragment ACKs (SPEC section 6.6) ------------------------------

  // Remember the return path for one fragmented packet (routed
  // ACKs, SPEC section 6.6): fromNode delivered the completing
  // fragment of the first verified reassembly of packetId
  // addressed to destination, so an ACK for that packet can be
  // unicast back toward the origin instead of flooded. The
  // destination is part of the key — an id is only unique per
  // origin, and the ACK's signer names its destination, so the
  // same id addressed elsewhere keeps its own return path
  // instead of inheriting this one's neighbor (a unicast to the
  // wrong neighbor that happens to be reachable never falls back
  // to flooding, and the ACK dies there). First verified
  // completion wins: later copies arrive from other neighbors
  // (including downstream relays), but the first verified path
  // back to the origin is kept. Bounded, oldest evicted first;
  // a missing entry is harmless — the ACK falls back to flooding.
  _rememberBreadcrumb(packetId, destination, fromNode) {
    const key = `${packetId}:${destination}`;
    if (!this._ackBreadcrumbs.has(key)) {
      this._ackBreadcrumbs.set(key, fromNode);
      while (this._ackBreadcrumbs.size > this.maxAckBreadcrumbs)
        this._ackBreadcrumbs.delete(this._ackBreadcrumbs.keys().next().value);
    }
  }

  // The return-path neighbor for an ACK, or null to flood. The
  // exact (packet_id, signer) entry wins first, as before. On a
  // miss, the signer may be a later key of the destination the
  // breadcrumb was recorded for — the packet was addressed to a
  // retired alias and the ACK is signed with the current key — so
  // a bounded scan of the newest entries (at most
  // MAX_ACK_BREADCRUMBS, the table's own default bound, however
  // large a cap was configured — the oldest entries of a larger
  // table are the ones a return path is least likely to need)
  // looks for the same packet_id whose stored destination's
  // recorded rotation chain contains the signer. Pure airtime
  // saving: no match floods exactly as before. Matches naming
  // different neighbors also flood: the same id addressed to two
  // addresses of one chain is two packets (an id is only unique
  // per origin, and a verified packet reusing a learned id can
  // plant the second entry), and a unicast to a reachable wrong
  // neighbor never falls back, so guessing could lose an ACK the
  // flood would have delivered.
  _breadcrumbNextHop(packetId, signerId) {
    const exact = this._ackBreadcrumbs.get(`${packetId}:${signerId}`);
    if (exact !== undefined) return exact;
    const prefix = `${packetId}:`;
    let nextHop = null;
    const entries = [...this._ackBreadcrumbs];
    for (const [key, neighbor] of entries.slice(-MAX_ACK_BREADCRUMBS)) {
      if (!key.startsWith(prefix)) continue;
      const destination = key.slice(prefix.length);
      if (!this._chainIds(destination).includes(signerId)) continue;
      if (nextHop !== null && nextHop !== neighbor) return null;
      nextHop = neighbor;
    }
    return nextHop;
  }

  // -- relay fragment repair (SPEC sections 6.5-6.6) ----------------
  //
  // A fragment lost downstream of a relay used to be
  // unrecoverable: the relay's partial was deleted when its
  // reassembly completed, the destination's signed partial ACK
  // made the sender resend only the missing fragment, and that
  // lone fragment never reassembled at the relay again, so the
  // packet died one hop short however often the sender retried.
  // The repair is a hybrid, with no wire-format change. Repairing
  // on the ACK alone cannot work: partial ACKs arrive during the
  // downstream burst, when they say "not yet arrived", not
  // "lost", and after the burst no new ACK comes unless something
  // reaches the destination — there is no timer to repair on.
  // Repairing on every late fragment cannot either: in a flood,
  // duplicate same-version fragments from other relays are
  // normal, and re-emitting on each would multiply flood traffic
  // with no evidence anything was lost. So the signed ACK is the
  // evidence of what the destination lacks, and the sender's
  // resend is the timing.
  //
  // Honest limits: recovery needs a signed partial or reset ACK
  // to have reached this relay and a later copy of the missing
  // fragment to arrive while the entry lives (120 s, 32 entries,
  // oldest evicted first). If every downstream fragment was
  // lost, no ACK exists and this never fires; if the entry
  // expired or was evicted, the resend reassembles into the
  // router's duplicate and dies there, as before; destination
  // partials themselves expire after 60 s, which bounds the
  // useful window further. A sender configured for more resend
  // rounds than the cap gets at most four relay repairs per
  // fragment per relay. A replayed genuine fragment plus a
  // replayed stale partial ACK can draw capped, budget-charged
  // re-emissions of genuine fragments (one fragment in, at most
  // one fragment out, at most four per fragment); forged chunks
  // draw nothing. A flood of valid signed packets from many
  // origins can evict entries oldest-first. Broadcasts get no
  // cache and no new behavior, and the destination is unchanged.

  // Drop repair entries older than RELAY_REPAIR_TTL_MS. Lazy,
  // on fragment and ACK handling — the only events that can use
  // an entry — so no timer runs for the cache.
  _purgeRelayRepairCache() {
    const nowMs = this._now();
    for (const [key, entry] of this._relayRepairCache)
      if (nowMs - entry.createdAtMs > RELAY_REPAIR_TTL_MS)
        this._relayRepairCache.delete(key);
  }

  // Remember one fragmented unicast packet this node is about to
  // relay, or return null when it gets no entry: addressed to
  // this node or a retired alias of it, a broadcast, originated
  // here or by an alias, fewer than two hops left (a TTL-1 relay
  // copy is dropped by the router anyway), a revoked origin, or
  // a packet that does not verify (packet.verify() also checks
  // the origin against its key and the ttl_proof). The caller
  // has already enforced that the fragment-header TTL is the
  // packet's TTL. An entry already held for the same key is kept
  // untouched and null is returned, so a duplicate completion
  // can neither reset the repair counters nor be deleted by the
  // caller when the router answers "duplicate".
  //
  // The entry is created BEFORE the packet goes to the router,
  // because transmission is synchronous in simulation and the
  // destination's partial ACKs arrive back during this node's
  // own downstream burst: an entry created afterward would have
  // missed the only evidence there is. The caller deletes the
  // entry returned here when the router does not relay or store
  // the packet, and enforces the caps only once the entry is
  // kept, so a duplicate, rate-limited or otherwise dropped
  // completion cannot evict an honest entry on its way through.
  _createRelayRepairEntry(packet, completed, total) {
    if (
      packet.destination === this.nodeId ||
      this._aliases.has(packet.destination) ||
      packet.destination === BROADCAST_DESTINATION ||
      packet.origin === this.nodeId ||
      this._aliases.has(packet.origin) ||
      packet.ttl < 2 ||
      this.isRevoked(packet.origin) ||
      !packet.verify()
    )
      return null;
    const key =
      `${packet.packet_id}:${packet.origin}:${packet.destination}` +
      `:${packet.ttl}:${total}`;
    if (this._relayRepairCache.has(key)) return null;
    const entry = {
      packet,
      packetId: packet.packet_id,
      origin: packet.origin,
      destination: packet.destination,
      ttl: packet.ttl,
      total,
      chunkHashes: completed.chunks.map((chunk) =>
        createHash("sha256").update(chunk).digest(),
      ),
      encodedBytes: completed.packet.length,
      createdAtMs: this._now(),
      missing: new Set(),
      repairs: new Array(total).fill(0),
    };
    this._relayRepairCache.set(key, entry);
    return { key, entry };
  }

  // Evict repair entries oldest first until the count and byte
  // caps both hold (see MAX_RELAY_REPAIR_PACKETS).
  _enforceRelayRepairCaps() {
    let bytes = 0;
    for (const entry of this._relayRepairCache.values())
      bytes += entry.encodedBytes;
    while (
      this._relayRepairCache.size > MAX_RELAY_REPAIR_PACKETS ||
      bytes > MAX_RELAY_REPAIR_BYTES
    ) {
      const [key, oldest] = this._relayRepairCache.entries().next().value;
      this._relayRepairCache.delete(key);
      bytes -= oldest.encodedBytes;
    }
  }

  // Record one verified signed ACK as missing-fragment evidence
  // on every repair entry it names: the packet_id, the signer in
  // the destination's recorded rotation chain, and the signed
  // total. The chain matters here for the same reason it matters
  // at the origin: a packet cached under a retired address is
  // reset or confirmed under the current key, and evidence this
  // relay refused to hear would leave the sender's whole
  // retransmission consumed by this cache as known duplicates
  // with nothing missing — nothing repaired downstream, and a
  // poisoned alias packet could never complete through a relay
  // that had already carried it. A relay that never learned the
  // rotation records nothing, as before. A complete ACK clears
  // the missing set; an empty-bitmap reset means the destination
  // discarded its reassembly, so every index is missing and each
  // fragment of the sender's full retransmission can repair its
  // downstream twin; a partial ACK's missing set is the bitmap's
  // complement. Each ACK overwrites the last: it is the last
  // signed statement heard, and a replayed stale ACK can only
  // cause bounded, capped, budget-charged re-emissions of
  // genuine fragments. The caller runs this only after the
  // signer signature verifies, and before the deduplication,
  // spent-TTL and budget returns — a spent or duplicate copy is
  // still signed evidence.
  _noteRelayRepairEvidence(ack, signerId) {
    for (const entry of this._relayRepairCache.values()) {
      if (
        entry.packetId !== ack.packet_id ||
        entry.total !== ack.total ||
        !this._chainIds(entry.destination).includes(signerId)
      )
        continue;
      if (ack.received.length === ack.total) {
        entry.missing.clear();
      } else if (ack.received.length === 0) {
        entry.missing = new Set([...Array(entry.total).keys()]);
      } else {
        const received = new Set(ack.received);
        entry.missing = new Set(
          [...Array(entry.total).keys()].filter(
            (index) => !received.has(index),
          ),
        );
      }
    }
  }

  // A unicast fragment addressed elsewhere, checked against the
  // repair cache before the reassembler. True when it is a known
  // duplicate of a packet this node already relayed — an entry
  // matches on (packet_id, destination, TTL, total) and the
  // chunk's SHA-256 is the cached chunk hash at that index — and
  // is consumed here: it never starts a new partial, whatever
  // happens next. The repair itself fires only when signed
  // evidence says the index is missing downstream and its repair
  // count is under the cap, so duplicate flood copies and
  // replays after a complete ACK draw nothing. A chunk-hash
  // mismatch is not a hit: false is returned, the fragment falls
  // through to normal reassembly, and the entry is NOT deleted —
  // a forged fragment must not be able to evict the cache. The
  // table is scanned because a fragment does not carry the
  // origin; if more than one entry holds this genuine chunk, the
  // first one with evidence and repairs left answers, still at
  // most one fragment out for the one that arrived.
  _repairLateFragment(fragment) {
    if (fragment.destination === null) return false; // broadcast header
    const hash = createHash("sha256").update(fragment.chunk).digest();
    const matches = [];
    for (const entry of this._relayRepairCache.values())
      if (
        entry.packetId === fragment.packet_id &&
        entry.destination === fragment.destination &&
        entry.ttl === fragment.ttl &&
        entry.total === fragment.total &&
        entry.chunkHashes[fragment.index]?.equals(hash)
      )
        matches.push(entry);
    if (matches.length === 0) return false;
    const entry = matches.find(
      (candidate) =>
        candidate.missing.has(fragment.index) &&
        candidate.repairs[fragment.index] < MAX_RELAY_REPAIRS_PER_FRAGMENT,
    );
    if (entry) this._emitRelayRepair(entry, fragment.index);
    return true;
  }

  // Re-emit one missing fragment's downstream twin, built from
  // the CACHED verified packet, never from air bytes: the
  // forwarded version (one hop spent, proof advanced — the exact
  // forwarded() the router used), encoded and fragmented exactly
  // as the normal fragmented transmit path does for this node's
  // one transport profile. Nothing is emitted when the transport
  // does not fragment (no maxFrameBytes), when the packet has no
  // faithful fragmentable spelling, or when the downstream
  // fragment count differs from the cached total — the index
  // mapping would be a guess (in practice the TTL and proof
  // sizes are constant in either encoding, so the counts match,
  // a JSON-spelled packet's twin included: the repair fragments
  // the same faithful spelling the relay sent, never the lossy
  // CBOR form of it). The repair is charged to the
  // control-frame budget, one charge for the one logical repair;
  // a denied charge emits nothing and does not increment the
  // count, so a later resend can try again. The count increments
  // BEFORE transmitting, because transmission is synchronous in
  // simulation and a re-entrant copy must see it spent. The one
  // fragment then goes out the way the normal path would send it
  // (_transmitFragments): routed unicast to the next hop when a
  // route is known, flood fallback when the directed send reaches
  // nobody, flood when there is no route.
  _emitRelayRepair(entry, index) {
    if (this.maxFrameBytes === null) return;
    const forwarded = entry.packet.forwarded();
    const raw = encodePacket(forwarded, MAX_PACKET_BYTES);
    if (raw === null || !fragmentable(forwarded)) return;
    let fragments;
    try {
      fragments = fragmentBytes(raw, forwarded.packet_id, {
        maxBytes: this.maxFrameBytes,
        destination: forwarded.destination,
        ttl: forwarded.ttl,
      });
    } catch {
      return; // more fragments than the limit
    }
    if (fragments.length !== entry.total) return;
    if (!this._spendControlFrameBudget()) return;
    entry.repairs[index] += 1;
    this._transmitFragments(forwarded, fragments, [index]);
  }

  // Sign and send an ACK for a fragmented packet addressed to
  // this node. Remembered first, under the same signed-total
  // key the relay path looks up, so the copy that comes back
  // through the flood is not forwarded again by this node --
  // and an ACK this node originated for one total never
  // suppresses a same-bitmap ACK for another.
  // Routed ACKs: when nextHop is given — the neighbor that
  // delivered the fragment this ACK answers — the ACK is unicast
  // to that neighbor instead of broadcast, and each relay
  // forwards it along its own breadcrumb (see _handleAck). A
  // unicast that reaches nobody (next hop out of range, offline,
  // frame lost, or a broadcast-only transport with no
  // transmitTo) falls back to flooding, so a dead next hop costs
  // airtime, never delivery. Without nextHop the ACK floods.
  // A generated ACK is a covered control emission (one count,
  // unicast-with-flood-fallback included): when the budget is
  // exhausted nothing is signed, remembered or emitted and
  // false is returned, so the caller leaves its last-ACK-sent
  // tracking untouched and a later duplicate fragment can draw
  // the ACK again. Returns true when the ACK was emitted.
  _sendAck(packetId, total, received, nextHop = null) {
    if (!this._spendControlFrameBudget()) return false;
    const ack = {
      packet_id: packetId,
      total,
      received,
      ttl: DEFAULT_TTL,
      signer_pubkey: this.signingPubkey,
    };
    ack.signature = cryptoSign(
      null,
      ackSigningBytes(ack),
      this._signingPrivateKey,
    );
    const frame = encodeAck(ack);
    const bitmap = decodeAck(frame).bitmap;
    this._rememberSeen(
      this._seenAcks,
      `${packetId}:${total}:${bitmap.toString("hex")}:${this.signingPubkey.toString("hex")}`,
      this.maxSeenAcks,
      ack.ttl,
    );
    const meta = { packetId };
    if (nextHop !== null && this._transmitFrameTo(frame, nextHop, meta) > 0)
      return true;
    // No next hop, or it was unreachable: flood as before.
    this._transmitFrame(frame, meta);
    return true;
  }

  _sendResetAck(fragment, fromNode = null) {
    // Empty bitmap: "my reassembly failed verification and was
    // discarded — retransmit everything" (rmp/node.py). Signed
    // like any ACK, so only the real destination can reset a
    // sender's tracker, and sent back to the delivering neighbor
    // like any ACK. A budget-suppressed reset leaves the
    // last-ACK-sent tracking untouched, like a suppressed
    // partial ACK. An alias reset forgets no bitmap: an alias
    // sent no partial, and a same-id current-address packet's
    // entry is not this packet's to drop.
    if (
      this._sendAck(fragment.packet_id, fragment.total, [], fromNode) &&
      fragment.destination === this.nodeId
    )
      this._lastAckSent.delete(`${fragment.packet_id}:${fragment.total}`);
  }

  // An ACK arrived: record it when it answers a packet this node
  // sent reliably, then forward it onward once — along its
  // breadcrumb when this node relayed the packet's fragments
  // (unicast to the neighbor that delivered them, back along
  // the fragments' actual path, one transmission per hop),
  // flooding when no breadcrumb exists or the unicast reaches
  // nobody, exactly as before. An ACK that arrives by flood is
  // converted back to a unicast here whenever a breadcrumb
  // exists, so one failed hop does not make the rest of the
  // path flood. Forwarding stops when this node
  // originated the packet (its final recipient) or its TTL is
  // spent. Verification happens before remembering, so a forged ACK
  // cannot poison the flood deduplication and block the genuine
  // one: a relay verifies the signature against the signer key in
  // the frame and deduplicates per signer and signed total (the
  // bitmap alone does not name an ACK: it is ceil(total / 8)
  // bytes, so a total-8 partial holding 0..4 and the total-5
  // complete ACK carry the same 0x1f byte, and forged
  // unauthenticated fragments under a cleartext id make the real
  // destination sign the decoy); the origin additionally
  // requires the signer to be in the packet destination's
  // recorded rotation chain (see _chainIds) — the packet may
  // have been built to a retired alias and answered, on
  // completion or reset, with the current key, or answered by an
  // intermediate key before a later rotation. Every chain link
  // is signed by the previous key, so this trusts no key the
  // destination did not itself name; a stolen chain key can forge
  // confirmation, never content, the same class as a stolen
  // destination key today, and revocation changes nothing here
  // (an exact ACK from a revoked destination already recorded).
  // Completion
  // needs a single complete ACK — a union of partial bitmaps can
  // cover every index while no version ever verified — and an
  // empty bitmap is the destination's reset, clearing every
  // confirmation. Forwarding is a covered control emission
  // (one count, unicast-with-flood-fallback included); a
  // budget-suppressed forward emits nothing, is not remembered
  // and does not raise a stored best TTL, so a later copy can
  // still be forwarded once the budget allows; a spent-TTL copy
  // is likewise unremembered, and a strictly higher-TTL copy
  // past a deflated forward is forwarded again (see
  // _rememberSeen), so neither can block the healthy copy of
  // the same signed fields. A verified ACK for a packet this
  // node relayed is also recorded as missing-fragment evidence
  // on its repair-cache entry (see _noteRelayRepairEvidence),
  // after the signature verifies and before those returns, so a
  // spent, duplicate or budget-suppressed copy still teaches the
  // relay what the destination lacks; an ACK that ends here
  // touches no entry, and the cache never holds own packets.
  // Returns "ack"
  // when recorded or relayed, "dropped" for a
  // duplicate/forged/spent/budget-suppressed ACK, "invalid"
  // when malformed.
  _handleAck(frame) {
    let ack;
    try {
      ack = decodeAck(frame);
    } catch {
      return "invalid";
    }
    this._purgeRelayRepairCache();
    const signerId = nodeIdFromPublicKey(ack.signer_pubkey);
    // Verified at most once: the tracker, the chain-widened
    // sent-ids shortcut and the relay path below all ask the same
    // question of the same signed fields.
    let signerVerified = null;
    const verifySigner = () => (signerVerified ??= ack.verifySigner());
    const tracker = this._ackTracker.get(ack.packet_id);
    // Id and signed total first, then the chain, then the
    // signature under the signer the frame names. Fail-closed
    // without a destination: a tracker that does not know whom it
    // is waiting for confirms nothing, as before.
    if (
      tracker &&
      ack.total === tracker.total &&
      tracker.destination &&
      this._chainIds(tracker.destination).includes(signerId) &&
      verifySigner()
    ) {
      if (ack.received.length === 0) {
        tracker.received.clear();
        tracker.complete = false;
      } else if (ack.received.length === ack.total) {
        tracker.received = new Set(ack.received);
        tracker.complete = true;
      } else {
        for (const index of ack.received) tracker.received.add(index);
      }
      return "ack"; // originated here and genuine: it ends here
    }
    // An ACK the tracker rejects may answer another origin's packet
    // reusing this id for a different destination — relayed below.
    // But one signed by a destination this node sent the id to ends
    // here even best-effort: this node is its final recipient. The
    // exact match keeps its old order, before verification — it
    // writes no state, so a garbage-signature copy is merely eaten
    // and the genuine ACK still records above. The chain-widened
    // match (a later key of a destination this id was sent to)
    // ends here only once the signature verifies under that
    // signer, so widening the shortcut never widens what an
    // unverified frame can suppress. Id reuse by another origin
    // to the same destination was already eaten by the exact
    // shortcut; the widening adds only that destination's own
    // later keys.
    const sentDestinations = this._sentPacketIds.get(ack.packet_id);
    if (sentDestinations?.has(signerId)) return "ack";
    if (!verifySigner()) return "dropped"; // forged: unremembered
    if (
      sentDestinations &&
      [...sentDestinations].some(
        (destination) =>
          destination &&
          this._chainIds(destination).includes(signerId),
      )
    )
      return "ack";
    // Signed evidence for the repair cache, never before the
    // signature verifies and before the deduplication, spent-TTL
    // and budget returns below.
    this._noteRelayRepairEvidence(ack, signerId);
    const key = `${ack.packet_id}:${ack.total}:${ack.bitmap.toString("hex")}:${ack.signer_pubkey.toString("hex")}`;
    if (this._seenDuplicate(this._seenAcks, key, ack.ttl)) return "dropped";
    if (ack.ttl <= 1) {
      // Spent TTL: no emission and NOT remembered, like rotations
      // and revocations. The TTL is unsigned, so anyone who heard
      // the genuine ACK can re-emit its exact signed fields at
      // TTL 1 (a long honest path delivers such a copy too);
      // remembering it made the healthy copy read as a duplicate
      // of a frame never emitted here, so the sender never learned
      // of the delivery -- and for an empty-bitmap reset, never
      // retransmitted everything (SPEC section 6.6). The honest
      // cost is only re-verifying each replayed spent copy (the
      // signature check above already runs before the seen set):
      // it writes no state, spends no control-frame budget and
      // emits nothing, so it cannot amplify.
      return "dropped"; // last hop: no emission, nothing spent
    }
    if (!this._spendControlFrameBudget()) return "dropped"; // best TTL unraised
    this._rememberSeen(this._seenAcks, key, this.maxSeenAcks, ack.ttl);
    const forwarded = encodeAck({ ...ack, ttl: ack.ttl - 1 });
    const meta = { packetId: ack.packet_id };
    // The ACK's signer is the destination it answers for, which
    // is the breadcrumb key's second half — or a later key of
    // that destination, when the packet went to a retired alias
    // (see _breadcrumbNextHop).
    const nextHop = this._breadcrumbNextHop(ack.packet_id, signerId);
    if (nextHop !== null && this._transmitFrameTo(forwarded, nextHop, meta) > 0)
      return "ack";
    // No breadcrumb, or the next hop was unreachable: flood.
    this._transmitFrame(forwarded, meta);
    return "ack";
  }

  _handleFragment(frame, fromNode = null) {
    let fragment;
    try {
      fragment = decodeFragment(frame);
    } catch {
      return "invalid"; // corrupt fragment: silently ignored
    }
    this._purgeRelayRepairCache();
    // No breadcrumb is recorded here: a fragment is
    // unauthenticated (CRC32 only) and its packet_id and
    // destination travel in cleartext, so recording the return
    // path from the first fragment let one forged fragment
    // naming a learned id plant that path at the attacker —
    // every genuine ACK was then unicast to a reachable wrong
    // neighbor, the flood fallback never fired, and the sender
    // reported failure for a delivered message. The breadcrumb
    // is recorded below, only once a reassembly completes and
    // verifies (see _rememberBreadcrumb).
    // A retired alias is mine for completion, not for partials:
    // the completed-duplicate full ACK below, every reset and the
    // route-then-confirm complete ACK treat current-or-alias as
    // addressed here, signed with the current key, while the
    // partial branch answers the current address only (see there).
    const mine =
      fragment.destination === this.nodeId ||
      this._aliases.has(fragment.destination);
    // Already have this packet? A resend whose complete ACK was
    // lost gets a full ACK instead of a new reassembly — but only
    // when the chunk really is a chunk of the completed packet
    // (the same id from another origin is a different packet; a
    // mismatching chunk drops the entry so a later coincidental
    // match cannot draw a complete ACK mid-stream).
    if (mine) {
      const key = `${fragment.packet_id}:${fragment.total}`;
      const chunkHashes = this._completedFragments.get(key);
      if (chunkHashes) {
        const hash = createHash("sha256").update(fragment.chunk).digest();
        if (chunkHashes[fragment.index]?.equals(hash)) {
          this._sendAck(
            fragment.packet_id,
            fragment.total,
            [...Array(fragment.total).keys()],
            fromNode,
          );
          return "fragment";
        }
        this._completedFragments.delete(key);
      }
    }
    // Relay repair, before the reassembler: a genuine copy of a
    // fragment of a packet this node already relayed is consumed
    // here — repairing its downstream twin when the destination's
    // signed ACKs said that index is missing, drawing nothing
    // otherwise — instead of starting a partial that, for a lone
    // resend, could never complete (see _repairLateFragment). A
    // chunk that does not match the cache falls through unchanged.
    if (!mine && this._repairLateFragment(fragment)) return "fragment";
    let completed;
    try {
      completed = this._reassembler.addWithChunks(frame);
    } catch {
      return "invalid";
    }
    if (completed === null) {
      // Partial: ACK what this version holds, only when the bitmap
      // changed, so a duplicate fragment draws no repeat ACK. The
      // ACK goes straight back to the neighbor that delivered
      // this fragment (the first step of the return path). A
      // budget-suppressed ACK does not update the last-ACK-sent
      // tracking, so a later duplicate fragment draws it again
      // once the budget allows. The current address only, never a
      // retired alias: fragments are unauthenticated, and the
      // likely-unknown signer makes a sender who missed the
      // rotation reject and forward each partial — up to one flood
      // per fragment, drawn by forged fragments naming the alias
      // as easily as by genuine ones. Alias loss recovery stays
      // coarse: full retransmission rounds, confirmed or reset
      // once a reassembly completes, so a lossy alias packet may
      // never complete within the attempts where a current-address
      // one would. That is the declared price, in every
      // implementation.
      if (fragment.destination === this.nodeId) {
        const snapshot = this._reassembler.snapshot(fragment.packet_id, {
          total: fragment.total,
          destination: fragment.destination,
          ttl: fragment.ttl,
        });
        if (snapshot) {
          const key = `${fragment.packet_id}:${snapshot.total}`;
          const receivedKey = snapshot.received.join(",");
          if (this._lastAckSent.get(key) !== receivedKey) {
            const emitted = this._sendAck(
              fragment.packet_id,
              snapshot.total,
              snapshot.received,
              fromNode,
            );
            if (emitted) {
              this._lastAckSent.delete(key);
              this._lastAckSent.set(key, receivedKey);
              while (this._lastAckSent.size > this.maxLastAckSent)
                this._lastAckSent.delete(this._lastAckSent.keys().next().value);
            }
          }
        }
      }
      return "fragment";
    }
    // Current address only: an alias sent no partial, so it has
    // no bitmap here to drop — and must not drop a same-id
    // current-address packet's.
    if (fragment.destination === this.nodeId)
      this._lastAckSent.delete(`${fragment.packet_id}:${fragment.total}`);
    let packet;
    try {
      packet = Packet.fromBytes(completed.packet);
    } catch {
      // Unparseable reassembly addressed here: a forged fragment
      // (valid CRC, wrong bytes) can do this — reset, so the sender
      // retransmits everything instead of trusting partial bitmaps.
      if (mine) this._sendResetAck(fragment, fromNode);
      return "invalid";
    }
    // The fragment header TTL names the packet version being
    // reassembled and is never rewritten in transit, so a
    // completed packet whose own TTL differs from the header's
    // is not the version the fragments claimed: invalid, with
    // no delivery, relay, store or breadcrumb — the header
    // is unauthenticated and must not lend the packet a version
    // it does not carry. A header without a TTL (the legacy
    // shape) mismatches too, as in the other implementations.
    // Addressed here with hops left, it draws the same
    // empty-bitmap reset as a poisoned reassembly, so the
    // sender retransmits the genuine version; a TTL-0 mismatch
    // is a dead copy and draws nothing. An invalid ttl_proof
    // is the same: "invalid" before any of that, exactly as
    // the schema gate answers a whole packet. Current address or
    // retired alias alike, judged on the packet's own destination:
    // this reset was the one alias answer this node used to withhold.
    if (
      fragment.ttl !== packet.ttl ||
      !ttlProofValid(packet.packet_id, packet.ttl, packet.ttl_proof)
    ) {
      if (
        (packet.destination === this.nodeId ||
          this._aliases.has(packet.destination)) &&
        packet.ttl > 0
      )
        this._sendResetAck(fragment, fromNode);
      return "invalid";
    }
    // Routed ACKs: remember the return path, but only now — the
    // reassembly completed, so the packet itself can be verified.
    // fromNode delivered the completing fragment of a packet that
    // proves its origin, so it is on a real path back toward that
    // origin; a forged fragment (or a poisoned reassembly)
    // records nothing, however early it arrived. The key is the
    // packet's own destination, not the fragment header's claim.
    // Recorded BEFORE routing: relaying is synchronous on the
    // in-memory link and the emulated medium, so the
    // destination's first ACK can arrive back here while this
    // node is still relaying the fragments onward. The
    // destination itself needs no breadcrumb (it answers each
    // ACK straight to the delivering neighbor), a broadcast has
    // no ACK to route, and a packet this node originated (or
    // tracks reliably for this destination) needs none either —
    // its ACKs end here. packet.verify() also checks the origin
    // against its key, as the reference's explicit check does.
    if (
      fromNode !== null &&
      fromNode !== this.nodeId &&
      !this._aliases.has(fromNode) &&
      packet.destination !== this.nodeId &&
      packet.destination !== BROADCAST_DESTINATION &&
      !this._aliases.has(packet.destination) &&
      packet.origin !== this.nodeId &&
      !this._aliases.has(packet.origin) &&
      !this.isRevoked(packet.origin) &&
      packet.ttl > 0 &&
      packet.ttl <= DEFAULT_TTL &&
      packet.verify() &&
      this._ackTracker.get(packet.packet_id)?.destination !==
        packet.destination
    )
      this._rememberBreadcrumb(packet.packet_id, packet.destination, fromNode);
    // The signature is verified on the reassembled packet, never on
    // a single fragment. A completion addressed here is confirmed
    // only after the router delivered it (or a first copy did): a
    // verified packet can still be dropped here — rate limit,
    // revoked origin — and confirming it would report a delivery
    // that never happened. Anything else gets the reset. A TTL-0
    // completion is a dead copy, not a poisoning: no ACK, no reset,
    // not remembered, so a later live version still arrives. The
    // completed-fragment memory below stays even when the complete
    // ACK is budget-suppressed: a duplicate fragment re-draws it.
    const addressedHere =
      packet.destination === this.nodeId ||
      this._aliases.has(packet.destination);
    if (addressedHere && packet.ttl > 0) {
      const result = this._handlePacket(packet, fromNode);
      if (result === "delivered" || result === "duplicate") {
        const key = `${packet.packet_id}:${fragment.total}`;
        this._completedFragments.delete(key);
        this._completedFragments.set(
          key,
          completed.chunks.map((chunk) =>
            createHash("sha256").update(chunk).digest(),
          ),
        );
        while (this._completedFragments.size > this.maxCompletedFragments)
          this._completedFragments.delete(
            this._completedFragments.keys().next().value,
          );
        this._sendAck(
          packet.packet_id,
          fragment.total,
          [...Array(fragment.total).keys()],
          fromNode,
        );
      } else {
        this._sendResetAck(fragment, fromNode);
      }
      return result;
    }
    // The repair-cache entry is created BEFORE the router runs:
    // relaying is synchronous in simulation, so the destination's
    // partial ACKs arrive back during this node's own downstream
    // burst and must find the entry already there (see
    // _createRelayRepairEntry). Only a packet the router actually
    // relayed or stored keeps its entry, with the caps enforced
    // then; an invalid, rate-limited, revoked, duplicate or
    // dropped completion deletes the entry just created here —
    // never a pre-existing one, which _createRelayRepairEntry
    // leaves untouched and does not return.
    const repair = this._createRelayRepairEntry(
      packet,
      completed,
      fragment.total,
    );
    const result = this._handlePacket(packet, fromNode);
    if (repair !== null) {
      if (result === "relayed" || result === "stored")
        this._enforceRelayRepairCaps();
      else if (this._relayRepairCache.get(repair.key) === repair.entry)
        this._relayRepairCache.delete(repair.key);
    }
    return result;
  }

  _receivePacketBytes(frame, fromNode = null) {
    let packet;
    try {
      packet = Packet.fromBytes(frame);
    } catch {
      return "invalid";
    }
    return this._handlePacket(packet, fromNode);
  }

  // Record that fromNode spoke to us directly (SPEC section 4.2;
  // rmp/node.py _note_neighbor). A neighbor that (re)appears is a
  // chance to deliver what was stored for it. This node is never
  // its own neighbor: a relayed copy of its own packet (or one
  // addressed to a retired alias) coming back must not record it
  // as a peer in range. A sender with no accepted beacon is
  // remembered with its last-heard time, bounded and expiring
  // like a beacon neighbor; a beacon neighbor's expiry is the
  // beacon table's job, so it is not tracked here. Only the
  // transport-reported sender counts — a relayed packet's origin
  // may be several hops away and an unverified origin may be
  // forged, so neither teaches a neighbor.
  _noteNeighbor(fromNode) {
    if (!fromNode || fromNode === this.nodeId) return;
    if (this._aliases.has(fromNode)) return;
    const isNew =
      !this.neighbors.has(fromNode) && !this._heardNeighbors.has(fromNode);
    if (!this.neighbors.has(fromNode)) {
      // Refresh moves the entry to the newest place, so the cap
      // below forgets the longest-silent sender first.
      this._heardNeighbors.delete(fromNode);
      this._heardNeighbors.set(fromNode, this._now());
      while (this._heardNeighbors.size > this.maxHeardNeighbors)
        this._heardNeighbors.delete(this._heardNeighbors.keys().next().value);
    }
    if (isNew)
      // Stored packets for this neighbor, plus broadcasts/SOS
      // stored when nobody was in range (the reference retries
      // exactly those two destinations).
      this._retryPending(
        (packet) =>
          packet.destination === fromNode ||
          packet.destination === BROADCAST_DESTINATION,
      );
  }

  // Controlled flooding, mirroring rmp/router.py Router.handle —
  // including its order of checks, which is load-bearing:
  // deduplication first, then the TTL-0 drop WITHOUT remembering (a
  // dead copy must not poison a later live copy of the same packet),
  // then validity, then the per-origin rate limit, and only then is
  // the packet remembered.
  _handlePacket(packet, fromNode = null) {
    // A packet whose canonical fields or payload schema are
    // malformed, or whose ttl_proof does not authenticate its
    // TTL, is "invalid" before any of that (see
    // packetSchemaValid): before revocation and the router, so
    // it is never remembered by deduplication and cannot poison
    // a later genuine packet reusing its id, never charged to
    // the origin's rate-limit budget, and the sender is not
    // recorded as a neighbor on its say-so.
    if (!packetSchemaValid(packet)) return "invalid";
    // Timestamp freshness: a packet signed more than 300 s in
    // the future (strictly past now + MAX_FUTURE_SKEW_MS;
    // exactly at the edge is accepted) is "invalid", the same
    // result as a schema-invalid packet, and rejected here —
    // before revocation, neighbor noting, deduplication, the
    // rate limit, delivery, relay and store — so it leaves no
    // trace and cannot poison a later genuine packet reusing
    // its id. Every packet type is covered, official BROADCAST
    // included. There is no matching age limit: an old packet
    // is exactly what store-and-forward delivers, so a packet
    // signed days ago still arrives.
    if (
      timestampNs(packet.timestamp) >
      nowNs(this._now()) + BigInt(MAX_FUTURE_SKEW_MS) * 1_000_000n
    )
      return "invalid";
    // Packets from a revoked origin are dropped before anything
    // else: not delivered, not relayed, not stored (SPEC 4.6) —
    // and the sender is not recorded as a neighbor, so nothing
    // stored for it is retried either.
    if (this.isRevoked(packet.origin)) return "revoked";
    this._noteNeighbor(fromNode);
    const key = `${packet.origin}:${packet.packet_id}`;
    const alreadySeen = this._seen.has(key);
    const bestTtl = this._seen.get(key);
    // A copy with more hops left than the best copy already
    // processed is processed again (relayed further): hearing a
    // packet first via a long detour must not starve the nodes
    // behind this one. The application still gets it only once.
    // A packet originated here (best TTL null) is always a duplicate.
    if (alreadySeen && (bestTtl === null || packet.ttl <= bestTtl))
      return "duplicate";
    if (packet.ttl === 0) return "dropped";
    if (packet.ttl < 0 || packet.ttl > DEFAULT_TTL) return "invalid";
    if (!packet.verify()) return "invalid"; // origin/key mismatch, bad signature or bad ttl_proof
    // Only validly signed packets count against an origin's budget,
    // and a better-TTL copy of an already-processed packet is not
    // charged again: the origin already paid for it once.
    if (!alreadySeen && !this._rateCheck(packet.origin))
      return "rate_limited";
    this._remember(packet.origin, packet.packet_id, packet.ttl);

    const isMine =
      packet.destination === this.nodeId ||
      this._aliases.has(packet.destination);
    const isBroadcast = packet.destination === BROADCAST_DESTINATION;
    // _deliver answers true (in the inbox), false (a local policy
    // drop — untrusted official, failing or duplicate intent —
    // whose relay is still this router's separate decision), or
    // null (no wire spelling at all). A null packet is dropped
    // whole and counted: it cannot be relayed or stored either,
    // and reporting it delivered would be a lie about an inbox
    // that never got it. It stays remembered above, so replaying
    // it costs a deduplication hit, not another encode.
    let local = false;
    if ((isMine || isBroadcast) && !alreadySeen) {
      local = this._deliver(packet);
      if (local === null) {
        this.undeliverableDropped += 1;
        return "dropped";
      }
    }
    if (isMine) return "delivered"; // reached its destination; no relay
    // TTL is the maximum number of transmissions, and a TTL-0
    // copy is dropped without delivery, so a copy with at most
    // one hop left can never deliver onward: spending that hop
    // would leave TTL 0. Do not transmit or store the dead copy
    // (and never report it relayed or stored as if it could
    // still arrive). It stays remembered above at its best TTL,
    // so a later copy with more hops left still relays. A
    // broadcast was already delivered locally above; a unicast
    // for someone else is honestly dropped here.
    if (packet.ttl <= 1) return isBroadcast ? "delivered" : "dropped";

    // Relay the flooded copy with one hop spent and the proof
    // advanced one step.
    const forwarded = packet.forwarded();
    const reached = this._transmitPacket(forwarded);
    // Store-and-forward: a unicast relay that reached nobody is
    // kept for the next neighbor. (The transmit contract reports
    // how many neighbors were reached, not which, so "somebody
    // heard it" is where this node's responsibility ends; the
    // Python router can also store when the destination itself was
    // not among those reached.) Broadcasts are not stored by a
    // relay — the origin stores its own when nobody heard it.
    if (reached === null) {
      // No spelling, or a re-encoding past the receiver cap (see
      // _transmitPacket): nothing was emitted, nothing is stored
      // for a retry that could only fail the same way, and the
      // drop is counted. A broadcast already in this node's inbox
      // was honestly delivered here — the frame that arrived was
      // inside the cap; only its onward copy is not.
      this.undeliverableDropped += 1;
      return local === true ? "delivered" : "dropped";
    }
    if (!isBroadcast && reached === 0) {
      if (this._queuePending(packet) === null) {
        // Reached nobody and unstoreable (no JSON spelling for
        // the store file): dropped and counted, never "stored".
        this.undeliverableDropped += 1;
        return "dropped";
      }
      return "stored";
    }
    return "relayed";
  }

  // Whether a PAYMENT_INTENT packet's intent may be delivered:
  // payload.intent is a plain object whose payer is the packet
  // origin and whose payee is the packet destination, the amount
  // is a positive safe integer of cents, the intent has not
  // expired on this node's clock, and its Ed25519 signature
  // (canonical base64, 64 bytes) verifies against the origin
  // key over the canonical JSON of the eight intent fields —
  // the same bytes sendPaymentIntent / rmp/payment.py sign. A
  // missing memo counts as "" when rebuilding those bytes,
  // matching PaymentIntent.from_dict's default. The timestamps
  // arrive as CborFloat wrappers off the wire (a float spelling
  // is signed content, so the wrapper is kept for the signing
  // bytes and only unwrapped for the finite/expiry checks).
  _paymentIntentValid(packet) {
    const intent = packet.payload?.intent;
    if (!isPlainObject(intent)) return false;
    const memo = intent.memo === undefined ? "" : intent.memo;
    const createdAt =
      intent.created_at instanceof CborFloat
        ? intent.created_at.value
        : intent.created_at;
    const expiresAt =
      intent.expires_at instanceof CborFloat
        ? intent.expires_at.value
        : intent.expires_at;
    if (
      typeof intent.intent_id !== "string" ||
      intent.intent_id.length === 0 ||
      intent.payer !== packet.origin ||
      intent.payee !== packet.destination ||
      !Number.isSafeInteger(intent.amount) ||
      intent.amount <= 0 ||
      typeof intent.currency !== "string" ||
      intent.currency.length === 0 ||
      typeof memo !== "string" ||
      typeof createdAt !== "number" ||
      !Number.isFinite(createdAt) ||
      typeof expiresAt !== "number" ||
      !Number.isFinite(expiresAt) ||
      expiresAt <= this._now() / 1000
    )
      return false;
    let signature;
    try {
      signature = decodeBase64Canonical(intent.signature, "intent signature");
    } catch {
      return false;
    }
    if (signature.length !== 64) return false;
    const fields = {
      intent_id: intent.intent_id,
      payer: intent.payer,
      payee: intent.payee,
      amount: intent.amount,
      currency: intent.currency,
      memo,
      created_at: intent.created_at,
      expires_at: intent.expires_at,
    };
    return verifySignature(
      packet.origin_pubkey,
      Buffer.from(canonicalJson(fields), "utf8"),
      signature,
    );
  }

  // True when the packet lands in the inbox, false for a local
  // policy drop below, null when it has no wire spelling at all
  // (the caller counts and drops it whole; see _handlePacket).
  _deliver(packet) {
    // An official announcement (BROADCAST marked official) is
    // delivered only when its signing key is on this node's trust
    // list (SPEC section 9): anyone can sign a packet claiming to
    // be official, and showing it as an official announcement is
    // exactly the fake-announcement attack the channel exists to
    // stop. An untrusted official claim is counted and not
    // delivered — relaying is the router's separate decision and
    // continues, because a downstream node may trust a different
    // official key. Mirrors rmp/node.py Node._deliver.
    if (
      packet.type === "BROADCAST" &&
      packet.payload.official &&
      !(
        this.trustedOfficialKeys.has(packet.origin_pubkey.toString("hex")) &&
        packet.verify()
      )
    ) {
      this.officialDropped += 1;
      return false;
    }
    // A payment intent is delivered only when the INTENT itself
    // verifies (see _paymentIntentValid): the packet signature
    // alone proves who sent the packet, not that the named payer
    // promised the named amount to this payee — anyone can wrap
    // a forged or tampered intent in a packet they sign
    // themselves. A failing intent is counted and not delivered;
    // relaying is the router's separate decision and continues
    // unchanged, because the destination decides, not the relay.
    // Even a valid intent is only a signed promise — not money,
    // settlement, proof of balance or double-spend protection
    // (see sendPaymentIntent).
    if (packet.type === "PAYMENT_INTENT") {
      if (!this._paymentIntentValid(packet)) {
        this.paymentDropped += 1;
        return false;
      }
      // Replay-by-rewrap dedup: packet dedup is keyed by
      // packet_id, so the same signed intent rewrapped in a
      // fresh packet (new packet_id, validly signed by the
      // payer) reaches delivery again. The application must
      // still see each intent only once, so an authentic intent
      // whose (payer, intent_id) was already delivered here is
      // counted and not delivered again; relaying is the
      // router's separate decision and continues unchanged. The
      // key is recorded only AFTER authenticity passes — a
      // forged first copy must not block the genuine one — and
      // payer is the packet origin at this point, because
      // _paymentIntentValid requires the two to match. The
      // remembered set is capped, oldest forgotten first, so a
      // flood of distinct intents cannot grow it without bound.
      const intentKey = `${packet.origin}\0${packet.payload.intent.intent_id}`;
      if (this._deliveredPaymentIntents.has(intentKey)) {
        this.paymentDuplicates += 1;
        return false;
      }
      this._deliveredPaymentIntents.add(intentKey);
      while (
        this._deliveredPaymentIntents.size > MAX_DELIVERED_PAYMENT_INTENTS
      )
        this._deliveredPaymentIntents.delete(
          this._deliveredPaymentIntents.values().next().value,
        );
    }
    let text = null;
    if (packet.type === "TEXT") {
      if (!packet.payload.encrypted)
        text = typeof packet.payload.text === "string" ? packet.payload.text : null;
      else if (
        packet.destination === this.nodeId ||
        this._aliases.has(packet.destination)
      ) {
        try {
          text = this.decryptText(packet);
        } catch {
          text = null; // delivered, but not readable by this node
        }
      }
    } else if (
      (packet.type === "SOS" || packet.type === "BROADCAST") &&
      typeof packet.payload.text === "string"
    ) {
      text = packet.payload.text;
    }
    const entry = { packet, text };
    // The byte budget charges the wire spelling; a packet with
    // none is not delivered at a silent zero bytes, and its
    // re-encode failure must not throw out of receive() either.
    const wire = encodePacket(packet);
    if (wire === null) return null;
    const entryBytes = wire.length;
    this.inbox.push(entry);
    this._inboxEntryBytes.push(entryBytes);
    this.inboxBytes += entryBytes;
    // Evict oldest first past either cap; the byte cap never
    // evicts the last remaining entry, so the just-delivered
    // newest message is kept even alone over a tiny byte cap.
    while (
      this.inbox.length > this.maxInbox ||
      (this.inboxBytes > this.maxInboxBytes && this.inbox.length > 1)
    ) {
      this.inbox.shift();
      this.inboxBytes -= this._inboxEntryBytes.shift();
      this.inboxDropped += 1;
    }
    // Queue the application callback; never call it here. This
    // runs before the router's relay decision (and, for a
    // reassembled packet, before the complete ACK), so calling
    // application code now would let its exception kill the
    // relay and its slowness delay every node downstream. The
    // state above is already recorded, so the message is this
    // node's whatever the callback later does. The handler is
    // captured as it stands at delivery: replacing or clearing
    // onMessage during the cascade that follows neither loses
    // this delivery's callback nor hands it to a handler that
    // was not installed when the message arrived. Delivery is
    // only reached through receive(), whose outermost exit
    // drains the queue (see _drainMessageCallbacks).
    if (this.onMessage)
      this._messageCallbackQueue.push({ callback: this.onMessage, entry });
    return true;
  }

  // Run every queued onMessage callback, in delivery order, each
  // exactly once. An entry leaves the queue BEFORE its callback
  // runs and each callback is isolated in its own try/catch: an
  // application exception is swallowed — the entry is already in
  // the inbox, so nothing is lost — and it can neither replay
  // that callback, eat the ones behind it, nor escape into
  // receive()'s caller. Reentrancy is allowed: a callback may
  // send, or feed another frame to receive(), and any delivery
  // that causes joins this same queue, behind what was already
  // waiting. The draining flag makes the receive() exit inside
  // such a callback return at once instead of recursing, so this
  // one loop picks the new entry up after the running callback
  // returns and the stack stays flat however long the chain runs.
  // Synchronous by design, as the callback always was: no
  // microtask, so a caller of receive() still observes the
  // callback as having run when receive() returns. The honest
  // limit of that choice on a single thread: a slow callback no
  // longer delays this node's relay or the nodes downstream of
  // it, but it still delays the outermost receive()'s return and
  // everything else sharing the stack — in a one-process
  // synchronous transport, that includes the peers an upstream
  // broadcast loop has not reached yet. An async handler is not
  // awaited either, as it never was: only its synchronous
  // exception is isolated, a later rejection stays the
  // application's.
  _drainMessageCallbacks() {
    if (this._drainingMessageCallbacks) return;
    this._drainingMessageCallbacks = true;
    try {
      while (this._messageCallbackQueue.length > 0) {
        const { callback, entry } = this._messageCallbackQueue.shift();
        try {
          // Called as the node's own callback, as this.onMessage
          // was, so a handler that reads `this` still sees the node.
          callback.call(this, entry);
        } catch {
          // Application bug, not a protocol failure: see above.
        }
      }
    } finally {
      this._drainingMessageCallbacks = false;
    }
  }

  // -- deduplication and rate limiting -------------------------------

  _remember(origin, packetId, bestTtl) {
    const key = `${origin}:${packetId}`;
    if (this._seen.has(key)) {
      // A better-TTL copy raises the recorded best; an originated
      // packet (null) stays a permanent duplicate.
      const current = this._seen.get(key);
      if (current !== null && bestTtl !== null && bestTtl > current)
        this._seen.set(key, bestTtl);
      return;
    }
    while (this._seen.size >= this.maxSeenPackets)
      this._seen.delete(this._seen.keys().next().value); // oldest forgotten
    this._seen.set(key, bestTtl);
  }

  // Sliding-window budget per origin (rmp/limits.py): the packet
  // that crosses the budget blocks the origin, and blocked packets
  // are not counted, so the window is not extended forever.
  _rateCheck(origin) {
    const nowMs = this._now();
    let entry = this._rate.get(origin);
    if (entry && nowMs < entry.blockedUntil) {
      this._rate.delete(origin); // still active: refresh its place
      this._rate.set(origin, entry);
      return false;
    }
    if (!entry) {
      while (this._rate.size >= this.rateLimitMaxTrackedOrigins) {
        // Forget the least recently active origin that is not
        // blocked; a block is the limiter's whole answer to a
        // flooder and must not be evictable by fresh identities.
        let victim = null;
        for (const [candidate, state] of this._rate) {
          if (nowMs >= state.blockedUntil) {
            victim = candidate;
            break;
          }
        }
        this._rate.delete(victim ?? this._rate.keys().next().value);
      }
      entry = { arrivals: [], blockedUntil: 0 };
    } else {
      this._rate.delete(origin);
    }
    this._rate.set(origin, entry);
    entry.arrivals = entry.arrivals.filter(
      (t) => t > nowMs - this.rateLimitWindowMs,
    );
    if (entry.arrivals.length >= this.rateLimitPackets) {
      entry.blockedUntil = nowMs + this.rateLimitBlockMs;
      return false;
    }
    entry.arrivals.push(nowMs);
    return true;
  }

  // -- store-and-forward ---------------------------------------------

  // Queue a packet in store-and-forward (store.mjs: cap, expiry,
  // higher-TTL copy replaces, JSON persistence when a path was
  // given). Returns whether the store changed, as the reference's
  // PacketStore.add does.
  _queuePending(packet) {
    try {
      return this.store.add(packet);
    } catch {
      // The store file is JSON and this packet has no JSON
      // spelling (a NaN/Infinity field its faithful CBOR dict
      // form carried): store.add refuses it by throwing
      // from its measurement, before mutating anything. Null,
      // not false — false is "already stored as well or better",
      // which is a queue that holds the packet; this queue never
      // will, and the caller must not report it stored.
      return null;
    }
  }

  // True while packetId sits in this node's store-and-forward
  // queue as this node's own packet: the send reached nobody, so
  // it has NOT left this node yet and will be retried when a
  // neighbor appears. Another origin's stored packet reusing the
  // id is not this send (rmp/node.py is_queued).
  isQueued(packetId) {
    return this.store.contains(packetId, this.nodeId);
  }

  // Retry every stored packet (called when a new neighbor's beacon
  // arrives, and callable directly). Originated packets go out at
  // their stored TTL; relayed packets go out with one hop spent,
  // as they would have — except a relay copy with at most one hop
  // left, which can never deliver onward and is removed unsent
  // (see _retryPending). Each attempt is counted in the store
  // before transmitting, as the reference's router marks it,
  // and the whole sweep persists in one atomic save at its exit
  // (PacketStore.batch) instead of rewriting the queue file
  // twice per packet; a packet that reaches at least one
  // neighbor leaves the store. Returns the packet_ids that
  // reached at least one neighbor; the rest stay queued.
  retryPending() {
    return this._retryPending(() => true);
  }

  _retryPending(worthRetrying) {
    if (this._retrying) return [];
    this._retrying = true;
    try {
      // One batch for the whole sweep, the expiry prune inside
      // allPending() included: unbatched, marking and removing
      // each packet rewrote the whole queue file twice per
      // packet, quadratic in queue size. The attempt is still
      // counted in memory before its transmission; it is only
      // durable at the sweep's exit, so a crash mid-sweep leaves
      // the pre-sweep file — delivered packets may be retried
      // after restart (at-least-once, deduplication handles the
      // copies), attempt increments may be lost, and no packet
      // stored before the sweep is lost. A synchronous delivery
      // that queues something back into this store mid-sweep is
      // coalesced into the same save.
      return this.store.batch(() => this._retrySweep(worthRetrying));
    } finally {
      this._retrying = false;
    }
  }

  _retrySweep(worthRetrying) {
    const sent = [];
    for (const packet of this.store.allPending()) {
      if (!worthRetrying(packet)) continue;
      const relay =
        packet.origin !== this.nodeId && !this._aliases.has(packet.origin);
      if (relay && packet.ttl <= 1) {
        // A relay copy with at most one hop left can never
        // deliver onward: spending that hop would leave TTL 0
        // (or less), which every receiver drops without
        // delivery. The router no longer stores such a copy,
        // but a legacy or hand-edited store file can still hold
        // one. Remove it honestly — no transmission, and its id
        // never joins the sent list — instead of sending a dead
        // copy and reporting success, or retrying it until
        // expiry. Own and alias copies are unchanged: an own
        // TTL-1 packet still goes out at TTL 1 and can deliver
        // to a neighbor in range.
        this.store.remove(packet.packet_id, packet.origin);
        continue;
      }
      const outgoing = relay ? packet.forwarded() : packet;
      this.store.markAttempt(packet.packet_id, packet.origin);
      const reached = this._transmitPacket(outgoing);
      if (reached === null) {
        // Undeliverable in the queue (see _transmitPacket): an
        // entry written before the send-size caps, handed to the
        // store directly, or one whose re-encoding crosses the
        // receiver cap. Removed on this first retry and counted
        // — never transmitted whole for a peer to drop unread,
        // never in the sent list, never re-encoded on every
        // sweep until expiry. The store's load gate already
        // drops the persisted oversized case; this is the same
        // rule for a queue that never went through a load.
        this.store.remove(packet.packet_id, packet.origin);
        this.undeliverableDropped += 1;
      } else if (reached > 0) {
        this.store.remove(packet.packet_id, packet.origin);
        sent.push(packet.packet_id);
      }
    }
    return sent;
  }

  // Retry queued packets whose path may exist again, on the beacon
  // schedule. The other retry triggers fire only when a NEW
  // neighbor appears; that misses the ordinary order where the
  // destination is discovered first, a send queues because the
  // path is not up yet, and then the path comes back — the
  // destination never becomes "new" again. Only destinations with
  // a plausible path are retried — the destination itself is a
  // current neighbor, a broadcast with any neighbor present, or a
  // route whose next hop is a current neighbor — so a packet for
  // an absent destination is not re-flooded every round.
  _retryQueuedForKnownNeighbors() {
    // Current neighbors are the beacon table plus the
    // packet-heard set, as in the reference's plain neighbors
    // set: a destination heard from by packet alone has a
    // plausible path too.
    const known = new Set([
      ...this.neighbors.keys(),
      ...this._heardNeighbors.keys(),
    ]);
    if (this.store.size === 0 || known.size === 0) return [];
    return this._retryPending((packet) => {
      if (packet.destination === BROADCAST_DESTINATION) return true;
      if (known.has(this.resolve(packet.destination))) return true;
      const route = this._routeTo(packet.destination);
      return route !== null && known.has(route.nextHop);
    });
  }
}

// Wire two nodes together in-memory: each one's transmit delivers
// the frame to the other (and to any other linked peer, naming
// the delivering neighbor so ACKs can route back) and reports
// how many peers it reached, and transmitTo delivers to the one
// linked peer with that node_id (routed unicast and routed
// ACKs), reaching nobody
// when that peer is not linked. This is the simulated medium for
// tests — synchronous, lossless, no radio. It owns both nodes'
// transmit callbacks; setting transmit manually afterwards
// replaces the broadcast half of the link (replace transmitTo too,
// or routed sends still follow the old link).
export function linkNodes(a, b) {
  a._linkedPeers.add(b);
  b._linkedPeers.add(a);
  for (const node of [a, b]) {
    node.transmit = (frame) => {
      let reached = 0;
      for (const peer of node._linkedPeers) {
        peer.receive(frame, node.nodeId);
        reached += 1;
      }
      return reached;
    };
    node.transmitTo = (frame, targetNodeId) => {
      for (const peer of node._linkedPeers) {
        if (peer.nodeId === targetNodeId) {
          peer.receive(frame, node.nodeId);
          return 1;
        }
      }
      return 0;
    };
  }
}

export function unlinkNodes(a, b) {
  a._linkedPeers.delete(b);
  b._linkedPeers.delete(a);
}
