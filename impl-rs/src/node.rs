//! ResilientMesh Protocol (RMP) — Rust node.
//!
//! An independent node built on the wire layer in `lib.rs`, mirroring
//! the JavaScript node's scope (`impl-js/node.mjs`) and the Python
//! reference node's core behavior (`rmp/node.py`, `rmp/router.py`,
//! `rmp/presence.py`, `rmp/limits.py`) closely enough to join a mesh
//! with them in simulation: signed presence beacons, neighbor
//! discovery with the X25519 key for automatic end-to-end
//! encryption, controlled-flooding relay with deduplication,
//! per-origin rate limiting, fragment reassembly on receive,
//! store-and-forward, and distance-vector
//! routing (SPEC section 4.7, mirroring `rmp/routing.py`): signed
//! route-update frames from direct neighbors only, Babel's
//! feasibility condition, ETX-like link costs from the beacon
//! reception ratio, damped triggered updates, one-shot retractions,
//! and routed unicast to the next hop with a flood fallback; and
//! key rotation and revocation (SPEC section 4.6, mirroring
//! `rmp/rotation.py`): a bounded key registry (first valid
//! announcement wins, a revoked key cannot rotate, chains resolve
//! to the current address), flooded rotation/revocation frames
//! deduplicated only once accepted, retired addresses kept as
//! delivery aliases, official-key trust moving on rotation, and
//! packets, beacons and route updates from revoked keys dropped
//! before routing.
//!
//! Transport is deliberately not included: the caller sets
//! `node.transmit` to a callback that broadcasts one frame to the
//! neighbors in range and returns how many neighbors it reached
//! (0 when it reached nobody), optionally sets `node.transmit_to`
//! to a callback that sends one frame to a single named neighbor
//! (the directed send routed unicast uses; without it, or when it
//! refuses, unicast floods as before), and feeds every received
//! frame to `node.receive(frame)` — or `node.receive_from(frame,
//! Some(sender_id))` when the transport knows which neighbor
//! handed it over, which is what lets ACKs travel back along the
//! fragments' return path instead of flooding. There is no radio here and no claim about
//! radio behavior: frames crossing between nodes in the tests are
//! simulation, not a field test. Unlike the JavaScript node there
//! is no in-memory link helper: Rust's ownership rules make the
//! synchronous re-entrant delivery it relies on a poor fit, so
//! simulation wiring (capturing transmitted frames and delivering
//! them to the next node) lives in the tests and the interop
//! harness instead.
//!
//! Where the JavaScript node and the Python reference/SPEC differ,
//! this node follows Python/SPEC: a restarted node's beacon (lower
//! counter, newer signed timestamp) is accepted instead of reading
//! as a replay, and beacons arriving less than 0.5 s after the last
//! *accepted* beacon from the same node are dropped before
//! verification (SPEC section 4.4; only an accepted beacon advances
//! that clock, so forged frames naming a victim cannot suppress its
//! genuine beacons). Two JavaScript choices are kept because they
//! follow from the transmit contract: the callback reports how many
//! neighbors were reached, not which, so a relay stores a unicast
//! packet only when it reached nobody (the Python router also
//! stores when the destination itself was not among those reached),
//! and a neighbor's learned X25519 key is forgotten with the
//! neighbor entry on expiry. `receive` also keeps the JavaScript
//! status vocabulary (`invalid`/`dropped` for a rejected beacon),
//! where Python's `Node.receive` returns `"beacon"` either way.
//!
//! Fragmentation and reliable delivery follow the Python
//! reference: a packet that does not fit the frame cap
//! (`NodeOptions::max_frame_bytes`, unbounded by default so the
//! historical whole-packet behavior is preserved;
//! `send_text_reliable` always fragments at the 200-byte LoRa cap)
//! is split into fragments carrying the destination and the TTL
//! version, the destination answers with signed bitmap ACKs
//! (partial bitmaps claim held bytes only; a complete ACK is sent
//! only after the reassembled packet verifies and is actually
//! delivered, and a poisoned reassembly draws a signed
//! empty-bitmap reset instead), the sender resends only missing
//! fragments, and ACKs route back along the fragments' return
//! path (breadcrumbs recorded only from a verified reassembly)
//! with a flood fallback. One deliberate API difference from
//! Python: the transmit callback cannot re-enter this node, so
//! ACKs cannot arrive while `send_text_reliable` is transmitting
//! the way they do on the Python simulated medium. The reliable
//! send is therefore non-blocking — it transmits the first round,
//! returns a pending `DeliveryResult`, and the caller drives the
//! remaining rounds (and the give-up) with `poll_reliable` after
//! feeding received ACK frames to `receive`/`receive_from`.
//! A fragment lost downstream of a relay is repaired by that
//! relay: a bounded cache (`MAX_RELAY_REPAIR_PACKETS` entries,
//! `MAX_RELAY_REPAIR_BYTES` reassembled bytes, `RELAY_REPAIR_TTL_MS`
//! lifetime) keeps each verified fragmented unicast packet it
//! relayed, the destination's signed ACKs say which fragments it
//! lacks, and a later copy of a lacking fragment -- the sender's
//! resend of only the missing ones, which could never reassemble
//! at the relay again -- draws the downstream twin rebuilt from
//! the cached verified packet, at most
//! `MAX_RELAY_REPAIRS_PER_FRAGMENT` times per fragment. No signed
//! evidence, no re-emission: duplicate copies a flood normally
//! produces draw nothing, and a forged chunk draws nothing either.
//!
//! Attacker-triggerable control emissions — generated ACKs,
//! forwarded ACKs, forwarded rotation/revocation frames, and
//! relay repair emissions —
//! share one sliding-window budget
//! (`NodeOptions::control_frame_budget` per
//! `control_frame_window_ms`), so a fragment-ACK or
//! rotation-flood amplification cannot make this node emit
//! control frames without bound. A suppressed emission leaves
//! no dedup or last-ACK state behind, so a later retry can
//! still go out once the window allows; local application of a
//! rotation/revocation is never suppressed. Own originated
//! rotation/revocation frames, beacons, periodic route updates
//! and packets/fragments are not charged to that budget; a relay
//! repair emission is, since a replayed fragment can trigger it.
//! Triggered route updates are NOT self-originated in that sense
//! -- a current neighbor alternating a destination between a
//! finite metric and a retraction qualifies on every frame -- so
//! they carry their own separate sliding-window budget
//! (`NodeOptions::triggered_route_budget` frames per
//! `control_frame_window_ms`, neighbor-expiry retractions
//! included) plus a fixed per-destination cap
//! (`TRIGGERED_ROUTE_PER_DESTINATION_CAP` emissions per window).
//! Separate, so a route flip-flop can never spend the budget
//! ACKs and rotation/revocation forwarding live on, and capped
//! per destination, so one flipping destination cannot starve
//! the legitimate updates behind it. The local route table is
//! always applied; only the emission is ever suppressed, a
//! suppressed frame counts against nobody, and the own periodic
//! advertisement stays exempt as the declared safety net for
//! live routes. Honest limits: a suppressed retraction is not
//! repaired by the periodic round (live routes only), so a stale
//! downstream copy can live until route expiry; the inbound cost
//! of one signature verification per neighbor route frame is not
//! capped here; and a malicious neighbor can still lie inside
//! the budget -- this limits volume, not truth.
//!
//! Persistence mirrors the Python reference's file formats
//! ([`crate::identity`], [`crate::store`]): pass
//! `NodeOptions::identity_path` and/or `store_path` (or an
//! `Identity` / `PacketStore` object, as the Python Node takes)
//! and the identity (two PKCS#8 PEM blocks, mode 0600) and the
//! store-and-forward queue (JSON keyed by `origin:packet_id`, 24 h
//! expiry, 500-packet cap) survive a restart — a file written by
//! Python loads here and vice versa. Without paths both live in
//! memory, as before. What does NOT persist, here or in the
//! reference: inbox, neighbors, route table, seen/dedup ids, ACK
//! tables and the rotation/revocation registry — a restarted
//! node relearns them from beacons and frames, the own route
//! sequence number restarts at 1, and a revocation it applied (or
//! suffered) before the restart must be heard again. One writer
//! per file: there is no locking, here or in the reference.
//!
//! Honest limits of this round: no radio (see above).
//! One limit is inherited from the Python reference unchanged:
//! fragments carry no origin, so a revoked node's fragments still
//! cost reassembly slots until the reassembled packet is dropped
//! (bounded by the reassembly caps). A reliable send to a
//! retired address is delivered through the alias and confirmed
//! on completion or reset only, signed with the current key and
//! never with partial ACKs, so a sender who knows the rotation
//! chain is confirmed while a sender who never learned the
//! rotation gets delivery without confirmation — and, if it
//! auto-encrypted to the retired X25519 key, delivery of
//! ciphertext the rotated node can no longer decrypt. The alias
//! itself dies at restart. Route updates are never relayed either:
//! each node advertises its own table, so an update travels one
//! hop. As in Python, a route update is authenticated to the
//! neighbor that sent it, not to the route's origin, so a lying
//! neighbor can blackhole routed traffic (packets stay end-to-end
//! signed, so it cannot forge or read them).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::identity::{load_or_create_identity, Identity};
use crate::store::{PacketStore, DEFAULT_MAX_AGE_SECONDS};

use crate::{
    canonical_json, decode_ack, decode_base64_canonical, decode_beacon, decode_cbor,
    decode_fragment, decode_revocation, decode_rotation, decode_route_update, encode_ack,
    encode_base64, encode_beacon, encode_revocation, encode_rotation, encode_route_update,
    fragment_bytes, iso_to_micros, micros_to_iso, needs_fragmentation, node_id_from_public_key,
    to_hex, ttl_chain_packet_id, verify_signature, Ack, Beacon, Fragment, FragmentReassembler,
    Packet, Revocation, Rotation, RouteEntry, RouteUpdate, Value, MAX_ACK_TTL,
    MAX_CONCURRENT_REASSEMBLIES, MAX_FRAGMENT_BYTES, MAX_FRAGMENTED_PACKET_BYTES,
    MAX_REASSEMBLED_BYTES, MAX_WIRE_COUNTER,
    REASSEMBLY_TIMEOUT_MS,
};
pub use crate::{
    MAX_BEACON_BYTES, MAX_REVOCATION_BYTES, MAX_ROTATION_BYTES, MAX_ROUTE_UPDATE_BYTES,
};

/// True when two paths name the same file: identical spellings,
/// `./x` vs `x`, symlinks and (on Unix) hardlinks. A
/// not-yet-created path still compares by absolutized spelling,
/// so pointing identity_path and store_path at one fresh file is
/// caught before any write.
fn same_file_path(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    fn resolved(path: &Path) -> PathBuf {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            return canonical;
        }
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        };
        // Lexical normalization: drop `.`, resolve `..` against
        // the components already seen.
        let mut out = PathBuf::new();
        for component in absolute.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    out.pop();
                }
                other => out.push(other.as_os_str()),
            }
        }
        out
    }
    resolved(a) == resolved(b)
}

pub const DEFAULT_TTL: i32 = 5;
pub const BROADCAST_DESTINATION: &str = "*";
pub const MAX_NEIGHBORS: usize = 256;
/// Neighbors learned from packets alone (no accepted beacon yet):
/// at most this many are remembered, longest-silent forgotten
/// first, expiring on the beacon silence horizon (SPEC section
/// 4.2; `rmp/node.py` MAX_HEARD_NEIGHBORS).
pub const MAX_HEARD_NEIGHBORS: usize = 256;
pub const NEIGHBOR_EXPIRY_MS: i64 = 90_000; // 3 missed 30 s beacon rounds
pub const MAX_FUTURE_SKEW_MS: i64 = 300_000;
/// Oldest a presence beacon may be when received: a beacon
/// signed more than this long ago is stale presence, not a
/// neighbor in range now, and is rejected as
/// `ReceiveStatus::StaleTimestamp`. (Packets have no such age
/// limit — store-and-forward delivery of old packets is the
/// point of the mesh; only their future skew is bounded, by
/// `MAX_FUTURE_SKEW_MS`.)
pub const MAX_BEACON_AGE_MS: i64 = 300_000;
/// Minimum gap between accepted beacons from one node (SPEC 4.4).
pub const MIN_BEACON_GAP_MS: i64 = 500;
pub const MAX_INBOX_MESSAGES: usize = 1_000;
/// Inbox byte budget: the count cap alone (`MAX_INBOX_MESSAGES`)
/// would allow 1,000 packets of up to `MAX_PACKET_BYTES` each
/// (about 1 GB) to sit in memory, so the delivered packets kept
/// in the inbox are also bounded by their total encoded size.
/// Past either cap the oldest entries are evicted and counted in
/// `inbox_dropped`; the message callback still fires for every
/// delivery, even one whose arrival evicts an older entry.
pub const MAX_INBOX_BYTES: usize = 8_000_000;
/// Delivered payment intents remembered for replay-by-rewrap
/// deduplication, keyed by (payer, intent_id): packet-level
/// dedup cannot catch the same signed intent wrapped in a fresh
/// packet, so delivery remembers the intent itself. Oldest
/// delivered intents are forgotten first (FIFO) past this cap.
pub const MAX_DELIVERED_PAYMENT_INTENTS: usize = 10_000;
/// Receiver packet-size cap: a frame longer than this many bytes
/// is rejected as malformed (`ReceiveStatus::Invalid`) at the
/// receive entry, before any parsing or signature verification,
/// so an oversized frame costs the receiver no decode work. The
/// originated send APIs refuse at the same bound, measured on
/// the encoded CBOR packet (SPEC section 2.2): a sender must
/// never mint, sign, store or transmit a packet every receiver
/// is required to drop. Refusal is a clear error naming the size
/// and the cap — never truncation, never accept-and-drop. The
/// one tighter path is reliable fragmented delivery, capped at
/// `MAX_FRAGMENTED_PACKET_BYTES` (see `send_text_reliable`).
pub const MAX_PACKET_BYTES: usize = 1_000_000;
pub const MAX_PENDING_PACKETS: usize = crate::store::DEFAULT_MAX_PACKETS;
pub const MAX_SEEN_PACKETS: usize = 10_000;
// Per-origin packet budget defaults (SPEC section 4.5): 30 valid
// packets per minute, then a 5-minute block, tracking at most
// 1,024 origins, as in rmp/limits.py. All four are NodeOptions
// fields (rate_limit_packets/rate_limit_window_ms/
// rate_limit_block_ms/rate_limit_max_tracked_origins), as the
// Python/Kotlin nodes take a configured RateLimiter.
pub const RATE_LIMIT_PACKETS: usize = 30;
pub const RATE_LIMIT_WINDOW_MS: i64 = 60_000;
pub const RATE_LIMIT_BLOCK_MS: i64 = 300_000;
pub const MAX_TRACKED_ORIGINS: usize = 1_024;
// Global control-frame emission budget defaults: attacker-
// triggerable control emissions (generated partial/complete/
// reset ACKs, forwarded ACKs, forwarded rotation announcements,
// forwarded revocations and relay repair emissions) are capped
// per sliding window, so
// fragment-ACK generation and rotation/revocation flooding
// cannot amplify without bound. One maximum-size fragmented
// packet (128 fragments) legitimately draws up to 128 partial
// ACKs, so 256 per minute allows two maximum packets' worth of
// ACKs per minute while capping attacker-triggered control
// emissions at about 4.3 per second. Both are NodeOptions
// fields (control_frame_budget/control_frame_window_ms).
pub const CONTROL_FRAME_BUDGET: usize = 256;
pub const CONTROL_FRAME_WINDOW_MS: i64 = 60_000;
const MAX_TRACKED_BEACON_SENDERS: usize = 1_024;
const MAX_BEACON_NAME_LEN: usize = 32;
/// Largest frame any control type (beacon, fragment, ACK, route
/// update, rotation, revocation) may occupy: one 200-byte LoRa
/// frame (SPEC 6.3). Each control decoder enforces its own
/// MAX_*_BYTES cap of the same value before decoding; this is
/// the shared bound receive classification checks first.
const MAX_CONTROL_FRAME_BYTES: usize = 200;
// Distance-vector routing (SPEC section 4.7, rmp/routing.py).
/// Cost of one perfect link, in metric units (Babel's units).
pub const LINK_COST: i64 = 256;
/// Beacons in the link-quality window: a link delivering 1 in 16
/// is the worst the window can measure.
pub const LINK_QUALITY_WINDOW: usize = 16;
/// Largest cost one link may have: `LINK_COST * LINK_QUALITY_WINDOW`.
pub const MAX_LINK_COST: i64 = LINK_COST * LINK_QUALITY_WINDOW as i64; // 4096
/// Metric that means "no route" — a retraction (Babel's infinity).
pub const INFINITY_METRIC: i64 = 65_535;
/// Largest metric a stored route may have: a finite advertisement
/// whose total (advertised metric plus this node's link cost)
/// reaches `INFINITY_METRIC` is too far and is never stored.
pub const MAX_ROUTE_METRIC: i64 = INFINITY_METRIC - 1;
/// How long a route lives without a refresh (3 advertisement
/// rounds, the same horizon as neighbor expiry).
pub const ROUTE_EXPIRY_MS: i64 = 90_000;
/// Largest route table. When full, new destinations are ignored;
/// existing routes are never evicted for a stranger.
pub const MAX_ROUTES: usize = 1_024;
/// Largest source table (highest sequence number remembered per
/// destination). Past the cap the oldest entry with no live route
/// is evicted; an entry backing a live route never is.
pub const MAX_SEEN_DESTINATIONS: usize = 1_024;
/// Routes one update frame carries at most: 2 entries are 192
/// bytes and fit a 200-byte LoRa frame; 3 are 231 and do not.
pub const MAX_ROUTES_PER_UPDATE: usize = 2;
/// Triggered route-update frames this node emits per
/// `control_frame_window_ms` sliding window at most, by
/// default (the `NodeOptions::triggered_route_budget` option):
/// new/retracted-route updates a neighbor's frame triggered,
/// plus neighbor-expiry retractions. Deliberately a budget of
/// its own, never the control-frame budget: a neighbor
/// alternating one destination between finite and infinity
/// qualifies for a triggered update on every frame, and sharing
/// would let that flip-flop suppress ACKs and
/// rotation/revocation forwarding for the whole window, while
/// legitimate large-mesh convergence (roughly 100-165 triggered
/// frames in a joining node's first minute at 200 nodes, by
/// simulation inference) needs room a budget sized for two
/// maximum fragmented packets per minute does not have. 256
/// frames a minute covers that convergence; a full-table
/// (1,024-route) triggered convergence past it is throttled,
/// with the rest riding the exempt periodic advertisement --
/// delay, not loss, for live routes.
pub const TRIGGERED_ROUTE_BUDGET: usize = 256;
// The triggered-route budget slides over the node's
// `control_frame_window_ms` (60 s by default): one window length
// to tune, the same plumbing as the control budget, as in every
// other implementation. Only the aggregate count is its own
// option; an emission stops counting exactly one window after
// it went out.
/// Triggered emissions naming one destination per
/// `control_frame_window_ms` window at most. Fixed, not a node
/// option. Four preserves an honest new -> retract -> new ->
/// retract sequence, a frozen clock included, while turning a
/// 1,000-frame alternating flood for one destination into 4
/// emissions here and at most 4 downstream, and leaving the
/// aggregate budget to the legitimate destinations behind it.
pub const TRIGGERED_ROUTE_PER_DESTINATION_CAP: usize = 4;
// Fragment ACKs and retransmission (SPEC section 6.6, rmp/ack.py
// and rmp/node.py): every table below is bounded, oldest entries
// evicted first, so a flood of fragments or ACKs cannot grow
// memory without limit.
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;
pub const DEFAULT_ACK_WAIT_MS: i64 = 200;
pub const MAX_TRACKED_PACKETS: usize = 64;
pub const MAX_SEEN_ACKS: usize = 1_000;
pub const MAX_ACK_BREADCRUMBS: usize = 256;
pub const MAX_SENT_PACKETS: usize = 1_000;
pub const MAX_COMPLETED_FRAGMENTS: usize = 256;
pub const MAX_LAST_ACK_SENT: usize = 256;
// Relay fragment repair: a relay that reassembled and relayed a
// fragmented unicast packet keeps it briefly, so a fragment lost
// on its own downstream transmission can be re-emitted when the
// destination's signed ACKs say it is lacking and the sender's
// resend of that fragment comes back through. Every bound below
// is identical in all four implementations and none is a node
// option. One packet is at most 128 chunks of 118 bytes (15,104
// bytes), so 32 maximum packets are 483,328 bytes and the byte
// cap is the belt to the count cap's suspenders. The per-fragment
// cap covers a sender configured for more than the default three
// attempts; there is no time cooldown, because retry spacing is a
// deployment parameter (0.2 s by default in simulation, seconds
// over real LoRa hops), so a fixed cooldown would either block
// honest retries or mean nothing -- the hard cap, the
// control-frame budget and the signed-evidence gate are the bound.
pub const MAX_RELAY_REPAIR_PACKETS: usize = 32;
pub const MAX_RELAY_REPAIR_BYTES: usize = 512_000;
pub const RELAY_REPAIR_TTL_MS: i64 = 120_000;
pub const MAX_RELAY_REPAIRS_PER_FRAGMENT: usize = 4;
// Key rotation and revocation (SPEC section 4.6, rmp/rotation.py
// and rmp/node.py): every cap below is the Python reference's.
/// Longest revocation reason, in characters: a short label
/// ("compromised", "lost", "retired"), not a paragraph.
pub const MAX_REASON_LEN: usize = 32;
/// Maximum hops a rotation/revocation frame travels (the same
/// bound as packet TTL and ACK TTL).
pub const MAX_KEY_FRAME_TTL: i32 = 5;
/// Rotations the key registry keeps; past the cap the oldest
/// entry is forgotten first ("resolve stops here" — packets to
/// the old id still reach the node through its alias).
pub const DEFAULT_MAX_ROTATIONS: usize = 1_024;
/// Revocations the key registry keeps; past the cap the oldest
/// entry is forgotten first. Forgetting one means accepting the
/// revoked key again, but 1,024 is far above any realistic
/// revocation count in a mesh, and unbounded growth is a DoS
/// vector of its own.
pub const DEFAULT_MAX_REVOCATIONS: usize = 1_024;
/// Hops of rotation the resolver follows before giving up (a
/// cycle or an absurd chain resolves to the last id reached).
pub const MAX_RESOLVE_HOPS: usize = 16;
/// Distinct rotation announcements remembered for flood
/// deduplication (a copy is forwarded only at a TTL better
/// than the best already forwarded for that frame).
pub const MAX_SEEN_ROTATIONS: usize = 256;
/// Distinct revocations remembered for flood deduplication.
pub const MAX_SEEN_REVOCATIONS: usize = 256;
/// Learned X25519 contact keys remembered (from beacons and
/// rotation announcements). Past the cap the least recently
/// learned-or-used key that is not a current beacon neighbor's
/// is forgotten first, so a rotation flood cannot evict a
/// neighbor in range and silently downgrade its messages to
/// plaintext; a forgotten distant key is re-learned from that
/// node's next beacon in range.
pub const MAX_CONTACT_KEYS: usize = 1_024;
/// Largest payment-intent amount, in cents, this node will sign
/// locally. A larger amount is rejected before anything is
/// stored or sent, so a malformed local request cannot occupy
/// the store-and-forward queue.
pub const MAX_PAYMENT_AMOUNT_CENTS: i64 = 1_000_000_000_000_000;
/// Longest payment-intent memo, in UTF-8 bytes, this node will
/// sign locally.
pub const MAX_PAYMENT_MEMO_BYTES: usize = 1000;

const E2EE_INFO: &[u8] = b"rmp-v1-e2ee";

/// A node-level failure: randomness unavailable, an envelope that
/// does not decrypt for this node, an unencodable packet. Wire
/// malformation on receive is not an error — it is a status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeError(pub String);

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for NodeError {}

pub type NodeResult<T> = std::result::Result<T, NodeError>;

fn fail<T>(message: impl Into<String>) -> NodeResult<T> {
    Err(NodeError(message.into()))
}

/// Exactly `len` lowercase hex characters — the canonical
/// spelling of a packet id (32) or a node id (64).
fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A unicast destination is a node id: exactly 64 lowercase hex
/// characters. The broadcast destination `"*"` is not a unicast
/// destination and is rejected here; broadcasts go through
/// `send_broadcast`/`send_sos`. Callers validate before any
/// store, send, or key lookup, so a malformed destination never
/// occupies the store-and-forward queue.
fn validate_unicast_destination(destination: &str) -> NodeResult<()> {
    if lower_hex(destination, 64) {
        Ok(())
    } else {
        fail("destination must be exactly 64 lowercase hex characters")
    }
}

// The send-size caps, in two stages. Stage one, here: the
// caller-supplied strings alone, in exact UTF-8 bytes (`str::len`
// is already bytes, so this copies and scans nothing). Every one
// of those bytes reaches the encoded packet at least once —
// plain text and notes travel as themselves, and an encrypted
// text's ciphertext is the plaintext plus a tag — so a sum past
// the cap proves the packet past it too, and a giant input is
// refused before it is encrypted, copied into a payload or
// signed. Stage two, in `create_packet`, measures the exact
// encoded CBOR. The error says "at least" because stage one
// knows only the floor, and it names that floor and the cap.
fn refuse_oversized_inputs(inputs: &[&str], cap: usize) -> NodeResult<()> {
    let floor = inputs
        .iter()
        .fold(0usize, |total, input| total.saturating_add(input.len()));
    if floor > cap {
        return fail(format!(
            "packet is at least {floor} bytes, over the {cap}-byte send cap; \
             nothing was sent"
        ));
    }
    Ok(())
}

// Stage two's verdict on an exact encoded length, shared by
// `create_packet` (originated packets, before signing) and
// `send_reliable` (a hand-built packet, already signed by
// whoever built it).
fn refuse_oversized_encoded(encoded_len: usize, cap: usize) -> NodeResult<()> {
    if encoded_len > cap {
        return fail(format!(
            "packet is {encoded_len} bytes encoded, over the {cap}-byte send cap; \
             nothing was sent"
        ));
    }
    Ok(())
}

// Canonical packet fields and payload schema (adversarial
// findings F1/F2, mirroring `rmp/node.py`
// `_packet_schema_valid`/`_payload_schema_valid`): a valid
// signature proves WHO signed a packet, not that its fields mean
// anything. Without this gate a signed packet with a
// non-canonical id/timestamp/destination, a type/destination
// mismatch (a unicast SOS, a broadcast TEXT), or a payload whose
// fields have the wrong types or out-of-range values was
// delivered to the application, relayed and stored like a
// genuine message — and remembered by deduplication, so it
// could also block a later genuine packet reusing its id. The
// check runs at the top of `handle_packet`, before the revoked
// check, neighbor noting, deduplication, rate limiting,
// delivery, relay and store, so a malformed packet is simply
// invalid: not delivered, not stored, not relayed, not
// remembered. It mirrors what the send APIs create — including
// the bare `{"text": ...}` TEXT payload older senders use
// alongside `{"encrypted": false, "text": ...}` — and the
// payment bounds `send_payment_intent` enforces at creation.

/// ISO 8601 UTC with a `T` separator: the spellings the four
/// implementations produce (`+00:00` from Python/Rust/Kotlin, `Z`
/// from JavaScript, plus the `+0000`/`+00` spellings the Python
/// pattern accepts), with or without fractional seconds of any
/// length. A naive timestamp or a non-zero offset is not UTC,
/// however parseable. Calendar validity (February 30th, hour
/// 24) is `iso_to_micros`'s, over the normalized spelling; the
/// year-zero spelling it would accept is refused first, as
/// Python's `datetime` has no year zero.
fn timestamp_schema_valid(timestamp: &str) -> bool {
    let bytes = timestamp.as_bytes();
    if bytes.len() < 20 {
        return false; // 19 date-time characters plus at least "Z"
    }
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !digits.iter().all(|&i| bytes[i].is_ascii_digit())
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || &timestamp[..4] == "0000"
    {
        return false;
    }
    let mut pos = 19;
    let mut normalized_end = 19;
    if bytes[pos] == b'.' {
        pos += 1;
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return false; // a bare "." is not a fraction
        }
        // `iso_to_micros` reads at most six fractional digits;
        // further digits cannot change calendar validity.
        normalized_end = start + (pos - start).min(6);
    }
    if !matches!(&timestamp[pos..], "Z" | "+00:00" | "+0000" | "+00") {
        return false;
    }
    iso_to_micros(&format!("{}Z", &timestamp[..normalized_end])).is_ok()
}

/// Whether a schema-valid packet timestamp is dated more than
/// `MAX_FUTURE_SKEW_MS` ahead of `now_ms` (strictly more:
/// exactly at the bound is accepted). The accepted spellings
/// `iso_to_micros` alone cannot read (`+0000`/`+00`, a fraction
/// longer than six digits) are normalized exactly as
/// `timestamp_schema_valid` normalizes them, and a non-zero
/// sub-microsecond fraction still counts, so a timestamp a
/// hair past the bound is future-dated, not rounded into
/// acceptance. There is deliberately no matching age check:
/// an old packet is store-and-forward traffic and is
/// delivered however old it is.
fn packet_timestamp_future(timestamp: &str, now_ms: i64) -> bool {
    if timestamp.len() < 20 {
        return true; // unreachable past the schema gate; fail closed
    }
    let bytes = timestamp.as_bytes();
    let mut pos = 19;
    let mut normalized_end = 19;
    let mut sub_micro_nonzero = false;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        normalized_end = start + (pos - start).min(6);
        if pos - start > 6 {
            sub_micro_nonzero = timestamp[start + 6..pos].bytes().any(|b| b != b'0');
        }
    }
    let Ok(timestamp_us) = iso_to_micros(&format!("{}Z", &timestamp[..normalized_end])) else {
        return true; // unreachable past the schema gate; fail closed
    };
    let limit_us = now_ms.saturating_add(MAX_FUTURE_SKEW_MS) as i128 * 1000;
    timestamp_us > limit_us || (timestamp_us == limit_us && sub_micro_nonzero)
}

/// A finite WGS84 coordinate inside `[low, high]`: an integer or
/// a float (a bool is its own `Value` variant here, never a
/// coordinate). NaN and the infinities fail the finite check,
/// and a huge integer is refused by comparison, not conversion.
fn coordinate_in_range(value: Option<&Value>, low: f64, high: f64) -> bool {
    match value {
        Some(Value::Int(value)) => *value >= low as i128 && *value <= high as i128,
        Some(Value::Float(value)) => value.is_finite() && low <= *value && *value <= high,
        _ => false,
    }
}

/// The payload shape for `packet.packet_type` (see the block
/// comment above). Extra fields are tolerated — a newer sender
/// may add some — but the fields this version reads must have
/// the types and ranges the send APIs produce. ACK is the
/// reserved packet type (SPEC section 2): no API creates one,
/// so only its unicast destination is checked (in
/// `packet_schema_valid`).
/// The control-frame marker (key 1) of a frame that could be a
/// control frame, or `None` when it cannot be one. A frame over
/// MAX_CONTROL_FRAME_BYTES is never a control frame (SPEC 6.3)
/// and is answered `None` WITHOUT decoding it, so large junk
/// reaches the packet decoder exactly once; only a frame that
/// fits the cap pays the classification decode. `None` also
/// covers undecodable bytes and CBOR without a text key 1 —
/// those are the packet decoder's to reject.
fn control_marker(frame: &[u8]) -> Option<String> {
    if frame.len() > MAX_CONTROL_FRAME_BYTES {
        return None;
    }
    match decode_cbor(frame) {
        Ok(decoded) => match decoded.get_int_key(1) {
            Some(Value::Text(marker)) => Some(marker.clone()),
            _ => None,
        },
        Err(_) => None,
    }
}

fn payload_schema_valid(packet: &Packet) -> bool {
    if !matches!(packet.payload, Value::Map(_)) {
        return false;
    }
    let payload = &packet.payload;
    let text_field = |key: &str| matches!(payload.get_text_key(key), Some(Value::Text(_)));
    match packet.packet_type.as_str() {
        "TEXT" => {
            let encrypted = match payload.get_text_key("encrypted") {
                None => false,
                Some(Value::Bool(encrypted)) => *encrypted,
                Some(_) => return false,
            };
            const ENVELOPE_FIELDS: [&str; 3] = ["ephemeral_pubkey", "nonce", "ciphertext"];
            if encrypted {
                // The envelope XOR plaintext: an encrypted packet
                // carrying readable text as well is ambiguous
                // about which one the recipient should trust.
                payload.get_text_key("text").is_none()
                    && ENVELOPE_FIELDS.iter().all(|field| text_field(field))
            } else {
                text_field("text")
                    && ENVELOPE_FIELDS
                        .iter()
                        .all(|field| payload.get_text_key(field).is_none())
            }
        }
        "SOS" => {
            if !text_field("text") {
                return false;
            }
            let latitude = payload.get_text_key("latitude");
            let longitude = payload.get_text_key("longitude");
            if latitude.is_none() != longitude.is_none() {
                return false;
            }
            latitude.is_none()
                || (coordinate_in_range(latitude, -90.0, 90.0)
                    && coordinate_in_range(longitude, -180.0, 180.0))
        }
        "LOCATION" => {
            coordinate_in_range(payload.get_text_key("latitude"), -90.0, 90.0)
                && coordinate_in_range(payload.get_text_key("longitude"), -180.0, 180.0)
                && matches!(payload.get_text_key("note"), None | Some(Value::Text(_)))
        }
        "BROADCAST" => {
            text_field("text")
                && matches!(
                    payload.get_text_key("official"),
                    None | Some(Value::Bool(_))
                )
        }
        "PAYMENT_INTENT" => {
            let Some(intent) = payload.get_text_key("intent") else {
                return false;
            };
            if !matches!(intent, Value::Map(_)) {
                return false;
            }
            // The creation bounds exactly: amount an integer in
            // 1..=10^15, currency [A-Z0-9]{3,8}, memo at most
            // 1000 UTF-8 bytes (absent counts as ""). The
            // intent's own signature, payer/payee and expiry
            // stay the delivery gate's business
            // (`payment_intent_deliverable`).
            let amount_valid = matches!(
                intent.get_text_key("amount"),
                Some(Value::Int(amount))
                    if (1..=MAX_PAYMENT_AMOUNT_CENTS as i128).contains(amount)
            );
            let currency_valid = matches!(
                intent.get_text_key("currency"),
                Some(Value::Text(currency))
                    if (3..=8).contains(&currency.len())
                        && currency
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            );
            let memo_valid = match intent.get_text_key("memo") {
                None => true,
                Some(Value::Text(memo)) => memo.len() <= MAX_PAYMENT_MEMO_BYTES,
                Some(_) => false,
            };
            amount_valid && currency_valid && memo_valid
        }
        "ACK" => true,
        _ => false,
    }
}

/// Canonical packet fields, type/destination consistency,
/// payload schema and the TTL hash-chain proof for a received
/// packet (see the block comment above). The proof check sits
/// in this gate, before deduplication, neighbor noting, the
/// rate-limit budget, delivery, relay and store: a copy with an
/// inflated TTL is simply invalid and is never remembered, so
/// it cannot poison the genuine copy behind it. A genuine
/// TTL-0 copy passes here (its proof authenticates TTL 0) and
/// is dropped unremembered by the router, as before.
fn packet_schema_valid(packet: &Packet) -> bool {
    if !lower_hex(&packet.packet_id, 32) || !lower_hex(&packet.origin, 64) {
        return false;
    }
    if !packet.ttl_proof_valid() {
        return false;
    }
    if packet.destination != BROADCAST_DESTINATION && !lower_hex(&packet.destination, 64) {
        return false;
    }
    match packet.packet_type.as_str() {
        "SOS" | "BROADCAST" => {
            if packet.destination != BROADCAST_DESTINATION {
                return false;
            }
        }
        "TEXT" | "LOCATION" | "PAYMENT_INTENT" | "ACK" => {
            // Unicast types (and the reserved ACK): a broadcast
            // copy would be delivered to every node as if
            // addressed to it.
            if packet.destination == BROADCAST_DESTINATION {
                return false;
            }
        }
        _ => return false,
    }
    timestamp_schema_valid(&packet.timestamp) && payload_schema_valid(packet)
}

fn random_bytes<const N: usize>() -> NodeResult<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|e| NodeError(format!("system randomness unavailable: {e}")))?;
    Ok(bytes)
}

/// What `receive` did with a frame, in the Python router's
/// vocabulary plus `Beacon`/`Fragment`, as in the JavaScript node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveStatus {
    Delivered,
    Relayed,
    Stored,
    Duplicate,
    Invalid,
    Dropped,
    RateLimited,
    Beacon,
    Fragment,
    RouteUpdate,
    Ack,
    /// A key-rotation frame arrived (applied, duplicate, or
    /// rejected — the Python node's `"rotation"` either way).
    Rotation,
    /// A key-revocation frame arrived (the Python node's
    /// `"revocation"` either way).
    Revocation,
    /// A packet from a revoked origin, dropped before routing:
    /// not delivered, not relayed, not stored.
    Revoked,
    /// A presence beacon signed more than `MAX_BEACON_AGE_MS`
    /// ago: stale presence, rejected after signature
    /// verification with no state changed — no neighbor entry
    /// and no advance of the accepted-beacon rate-limit clock.
    StaleTimestamp,
}

impl ReceiveStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReceiveStatus::Delivered => "delivered",
            ReceiveStatus::Relayed => "relayed",
            ReceiveStatus::Stored => "stored",
            ReceiveStatus::Duplicate => "duplicate",
            ReceiveStatus::Invalid => "invalid",
            ReceiveStatus::Dropped => "dropped",
            ReceiveStatus::RateLimited => "rate_limited",
            ReceiveStatus::Beacon => "beacon",
            ReceiveStatus::Fragment => "fragment",
            ReceiveStatus::RouteUpdate => "route-update",
            ReceiveStatus::Ack => "ack",
            ReceiveStatus::Rotation => "rotation",
            ReceiveStatus::Revocation => "revocation",
            ReceiveStatus::Revoked => "revoked",
            ReceiveStatus::StaleTimestamp => "stale-timestamp",
        }
    }
}

/// A neighbor learned from its signed presence beacon. The X25519
/// key goes with the entry: an expired neighbor's key is forgotten,
/// so automatic encryption stops for a node that is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub node_id: String,
    pub signing_pubkey: [u8; 32],
    pub encryption_pubkey: [u8; 32],
    pub name: String,
    pub counter: i128,
    pub timestamp_us: i128,
    pub last_seen_ms: i64,
    /// Reception of the last `LINK_QUALITY_WINDOW` expected beacons
    /// (true = received, false = missed, oldest first): the
    /// ETX-like link-quality measurement (SPEC sections 4.4/4.7).
    /// A fresh neighbor starts with one received beacon, assumed
    /// good until its beacons prove otherwise.
    pub reception: VecDeque<bool>,
}

/// One delivered packet. `text` is the readable text — decrypted
/// when the packet was encrypted for this node — or `None` when
/// there is none to show (an encrypted broadcast, a payload type
/// without text, an envelope this node cannot open).
#[derive(Debug, Clone, PartialEq)]
pub struct InboxEntry {
    pub packet: Packet,
    pub text: Option<String>,
}

/// One store-and-forward queue entry, as [`MeshNode::pending`]
/// snapshots it. `relay` distinguishes a packet this node
/// originated (retried at its stored TTL) from one it was
/// relaying (retried with one hop spent, as it would have gone
/// out); it is derived from the packet's origin, not stored — a
/// packet whose origin is this node (current id or a retired
/// alias) was originated here.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingEntry {
    pub packet: Packet,
    pub relay: bool,
}

/// How `send_text` should treat confidentiality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption<'a> {
    /// Encrypt when the recipient's X25519 key is known from its
    /// beacon; readable (signed, not confidential) otherwise.
    Auto,
    /// Force the readable form even when a key is known.
    Plain,
    /// Encrypt to an explicit out-of-band X25519 public key, which
    /// always wins over a learned one.
    To(&'a [u8; 32]),
}

/// The outcome of a reliable send (`MeshNode::send_text_reliable`
/// / `send_reliable` / `poll_reliable`), mirroring
/// `rmp/ack.py DeliveryResult`. `delivered` is true only when a
/// single complete signed ACK from the destination arrived — the
/// destination sends one only after the reassembled packet
/// verified and was delivered, so this is the delivery signal,
/// never the union of partial bitmaps. When false, `missing`
/// lists the fragments still unconfirmed and `stored` says
/// whether the packet was kept in store-and-forward. A result
/// with a non-empty `note` saying it is awaiting ACKs is pending:
/// drive it with `poll_reliable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryResult {
    pub packet_id: String,
    pub delivered: bool,
    /// Rounds actually transmitted (1 = first try only; 0 = sent
    /// best-effort without fragments to retransmit).
    pub attempts: usize,
    /// Fragments transmitted across all attempts.
    pub fragments_sent: usize,
    pub missing: Vec<usize>,
    pub stored: bool,
    pub note: String,
}

/// How a reliable send retries: at most `max_attempts` rounds
/// (first try plus resends of only the missing fragments), waiting
/// `ack_wait_ms` for ACKs after the first round, doubled each
/// round (the Python reference's defaults: 3 attempts, 0.2 s).
/// Deployments over real LoRa hops should raise the wait — one hop
/// takes 0.5-2 s (inference from the Python reference, not a radio
/// measurement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliableOptions {
    pub max_attempts: usize,
    pub ack_wait_ms: i64,
}

impl Default for ReliableOptions {
    fn default() -> ReliableOptions {
        ReliableOptions {
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            ack_wait_ms: DEFAULT_ACK_WAIT_MS,
        }
    }
}

// (packet_id, total) -> SHA-256 of each completed chunk.
type CompletedFragments = Vec<((String, usize), Vec<[u8; 32]>)>;

// One ACK flood-deduplication identity: (packet_id, signed
// total, bitmap, signer key) -- see the `seen_acks` field for
// why every part belongs in the key.
type SeenAckKey = (String, i128, Vec<u8>, Vec<u8>);

// Sender-side state of one reliable send in flight: the packet
// (kept for store-and-forward on give-up), its fragment frames,
// and what the destination has confirmed. `complete` is set only
// by a single complete ACK; partial bitmaps only grow `received`,
// and an empty-bitmap reset clears both.
struct ReliableState {
    packet: Packet,
    fragments: Vec<Vec<u8>>,
    destination: String,
    total: usize,
    received: BTreeSet<usize>,
    complete: bool,
    attempts: usize,
    fragments_sent: usize,
    max_attempts: usize,
    ack_wait_ms: i64,
    last_attempt_ms: i64,
}

impl ReliableState {
    fn missing(&self) -> Vec<usize> {
        (0..self.total)
            .filter(|index| !self.received.contains(index))
            .collect()
    }

    fn result(&self, delivered: bool, stored: bool, note: String) -> DeliveryResult {
        DeliveryResult {
            packet_id: self.packet.packet_id.clone(),
            delivered,
            attempts: self.attempts,
            fragments_sent: self.fragments_sent,
            missing: if delivered {
                Vec::new()
            } else {
                self.missing()
            },
            stored,
            note,
        }
    }

    fn pending_result(&self) -> DeliveryResult {
        self.result(
            false,
            false,
            "awaiting ACKs: feed received frames to receive/receive_from, \
             then poll_reliable drives the next round"
                .to_string(),
        )
    }
}

// One relay repair cache entry: a verified fragmented unicast
// packet this node relayed (or stored), kept so a fragment lost
// downstream can be re-emitted from the cached verified packet --
// never from air bytes. The key is (packet_id, origin,
// destination, TTL version, total), all read off `packet` plus
// `total`: an id is only unique per origin, so the origin belongs
// in the key, and lookups scan the bounded table because a
// fragment or an ACK does not carry the origin. `missing` is the
// last signed statement heard from the destination (empty until
// one arrives, cleared by a complete ACK); `repair_counts` is
// per fragment index and never resets while the entry lives.
struct RelayRepairEntry {
    packet: Packet,
    chunk_hashes: Vec<[u8; 32]>,
    total: usize,
    encoded_bytes: usize,
    created_at_ms: i64,
    missing: BTreeSet<usize>,
    repair_counts: Vec<usize>,
}

// (packet_id, origin, destination, TTL version, total).
type RelayRepairKey = (String, String, String, i32, usize);

#[derive(Debug)]
pub struct NodeOptions {
    pub name: String,
    pub max_neighbors: usize,
    /// Neighbor expiry in milliseconds: how long a neighbor
    /// survives silence (mirrors the Python node's
    /// `neighbor_expiry_s` and the JavaScript/Kotlin nodes'
    /// `neighborExpiryMs`). Must be > 0.
    pub neighbor_expiry_ms: i64,
    /// Minimum gap in milliseconds between two accepted
    /// beacons from the same sender (the beacon rate limit,
    /// SPEC 4.4; mirrors the Python node's `min_beacon_gap_s`
    /// and the JavaScript/Kotlin nodes' `minBeaconGapMs`).
    /// Must be >= 0; 0 disables the limit.
    pub min_beacon_gap_ms: i64,
    /// Packet-heard neighbors remembered (see `MAX_HEARD_NEIGHBORS`).
    pub max_heard_neighbors: usize,
    pub max_inbox: usize,
    /// Inbox byte budget (see `MAX_INBOX_BYTES`): the total
    /// encoded size of the delivered packets kept in the inbox.
    /// Must be >= 1.
    pub max_inbox_bytes: usize,
    /// Store-and-forward cap for a queue this node creates
    /// (`store_path` or in memory). With a `PacketStore` object
    /// passed as `store`, the cap belongs on the store: setting
    /// this away from the default then is an error, as in the
    /// JavaScript node.
    pub max_pending: usize,
    pub max_routes: usize,
    pub max_seen_destinations: usize,
    /// Route expiry in milliseconds: how long a route lives
    /// without a refresh (mirrors the Python node's
    /// `route_expiry_s` and the JavaScript/Kotlin nodes'
    /// `routeExpiryMs`). Must be > 0.
    pub route_expiry_ms: i64,
    /// Largest frame the transport carries. A packet whose encoded
    /// form exceeds it is fragmented on send and on relay (SPEC
    /// section 6.5), so a relay on a small-frame transport
    /// re-fragments a long packet it reassembled. The default is
    /// unbounded, preserving the historical behavior of sending
    /// every packet whole; set it to 200 for a LoRa-like link.
    /// `send_text_reliable` fragments at the smaller of this cap
    /// and the 200-byte LoRa frame either way, because reliable
    /// delivery is defined over fragments. ACK frames are at most
    /// ~153 bytes and are not sent when they exceed the cap.
    pub max_frame_bytes: usize,
    pub max_last_ack_sent: usize,
    /// Dedup/remember table caps (mirrors the Python
    /// `max_completed_fragments`/`max_seen_rotations`/
    /// `max_seen_revocations`/`max_ack_breadcrumbs`/
    /// `max_sent_packets`/`max_seen_acks` and the JavaScript/
    /// Kotlin camelCase options): a small-memory deployment can
    /// shrink them, and a test can reach eviction without
    /// flooding hundreds of entries. Each must be >= 1.
    pub max_completed_fragments: usize,
    pub max_seen_rotations: usize,
    pub max_seen_revocations: usize,
    pub max_ack_breadcrumbs: usize,
    pub max_sent_packets: usize,
    pub max_seen_acks: usize,
    /// Reliable sends tracked at once (mirrors the Python
    /// node's `max_tracked_packets` and the JavaScript/Kotlin
    /// nodes' `maxTrackedPackets`): past this cap the oldest
    /// tracked send is evicted and its packet queued for
    /// store-and-forward, so a deployment sending many long
    /// messages at once can raise it and a small-memory one
    /// can shrink it. Must be >= 1.
    pub max_tracked_packets: usize,
    /// Deduplication table cap (mirrors the Python node's
    /// `max_seen_packets` and the JavaScript/Kotlin nodes'
    /// `maxSeenPackets`): how many (origin, packet_id) pairs
    /// are remembered before the oldest is forgotten and a
    /// very old copy would be processed again, so a busy
    /// deployment can raise it and a small-memory one can
    /// shrink it. Must be >= 1.
    pub max_seen_packets: usize,
    /// Rotations the key registry keeps (oldest forgotten first).
    pub max_rotations: usize,
    /// Revocations the key registry keeps (oldest forgotten first).
    pub max_revocations: usize,
    /// Learned X25519 contact keys kept (see `MAX_CONTACT_KEYS`).
    pub max_contact_keys: usize,
    /// Per-origin rate limiter (SPEC section 4.5; mirrors the
    /// Python/Kotlin `RateLimiter` parameters and the JavaScript
    /// node's `rateLimitPackets`/`rateLimitWindowMs`/
    /// `rateLimitBlockMs`/`rateLimitMaxTrackedOrigins` options):
    /// valid packets one origin may send per window before it is
    /// blocked. Must be >= 1, as in `rmp/limits.py`.
    pub rate_limit_packets: usize,
    /// Rate-limit window in milliseconds. Must be > 0.
    pub rate_limit_window_ms: i64,
    /// Block after crossing the budget, in milliseconds. Must
    /// be >= 0 — a zero block is allowed, as in `rmp/limits.py`.
    pub rate_limit_block_ms: i64,
    /// Origins the limiter tracks at most (least recently active
    /// unblocked origin forgotten first). Must be >= 1.
    pub rate_limit_max_tracked_origins: usize,
    /// Fragment-reassembly DoS limits (SPEC section 6.5;
    /// mirrors the Python node's `reassembly_max_concurrent`/
    /// `reassembly_max_total_bytes`/`reassembly_timeout_s` and
    /// the JavaScript/Kotlin nodes' `reassemblyMaxConcurrent`/
    /// `reassemblyMaxTotalBytes`/`reassemblyTimeoutMs`):
    /// simultaneous incomplete reassemblies held at most.
    /// Must be >= 1.
    pub reassembly_max_concurrent: usize,
    /// Total bytes held across incomplete reassemblies at
    /// most. Must be >= 1.
    pub reassembly_max_total_bytes: usize,
    /// Incomplete-reassembly lifetime in milliseconds.
    /// Must be > 0.
    pub reassembly_timeout_ms: i64,
    /// Global control-frame emission budget: attacker-
    /// triggerable control emissions (generated partial/
    /// complete/reset ACKs, forwarded ACKs, forwarded rotation
    /// announcements, forwarded revocations and relay repair
    /// emissions) this node emits
    /// per `control_frame_window_ms` sliding window at most.
    /// One maximum-size fragmented packet (128 fragments)
    /// legitimately draws up to 128 partial ACKs, so the
    /// default 256 allows two maximum packets' worth of ACKs
    /// per minute while capping attacker-triggered control
    /// emissions at about 4.3 per second. Own originated
    /// rotation/revocation frames, beacons, route updates and
    /// packets/fragments are not charged to this budget (a
    /// triggered route update has a budget of its own, below;
    /// the periodic one is exempt); a relay repair emission is
    /// (a replayed fragment can trigger it).
    /// Must be >= 1.
    pub control_frame_budget: usize,
    /// Control-frame budget window in milliseconds.
    /// Must be > 0.
    pub control_frame_window_ms: i64,
    /// Triggered route-update emission budget: frames a
    /// neighbor's route update (a route new or retracted here)
    /// or a neighbor expiry (its one-shot retractions) can make
    /// this node emit per `control_frame_window_ms` sliding
    /// window at most, one count per frame however many entries
    /// it carries. Separate from `control_frame_budget`, so a
    /// route flood can never suppress ACKs or
    /// rotation/revocation forwarding, and paired with the fixed
    /// `TRIGGERED_ROUTE_PER_DESTINATION_CAP`, so one flipping
    /// destination cannot starve the rest. The local route table
    /// is always applied; a suppressed frame counts against
    /// nobody. The own periodic `advertise_routes` is exempt.
    /// Must be >= 1.
    pub triggered_route_budget: usize,
    /// A caller-owned identity object, as the Python Node takes
    /// (the caller owns saving it; rotation then replaces the
    /// node's identity and nothing is written). Mutually exclusive
    /// with `identity_path`, and with the seeds of
    /// `MeshNode::from_seeds`.
    pub identity: Option<Identity>,
    /// PEM identity file ([`crate::identity`]): loaded when it
    /// exists (an invalid file errors, never a silent fresh
    /// identity), generated and saved on first run;
    /// `rotate_identity()` saves the new identity over it, so a
    /// restart comes back as the current address, not the retired
    /// one.
    pub identity_path: Option<PathBuf>,
    /// A caller-owned store-and-forward queue, as the Python Node
    /// takes (its own caps and clock govern direct use of it).
    /// Mutually exclusive with `store_path`.
    pub store: Option<PacketStore>,
    /// JSON store-and-forward file ([`crate::store`]): loaded when
    /// it exists (corrupt/unreadable starts empty), rewritten
    /// atomically on every queue change.
    pub store_path: Option<PathBuf>,
    /// Queue expiry for a store this node creates (default 24 h,
    /// as in `rmp/store.py`). Belongs on the `PacketStore` when
    /// one is passed as `store`.
    pub store_max_age_seconds: Option<f64>,
    /// Official keys trusted from construction (mirrors the
    /// JavaScript node's `trustedOfficialKeys` option and the
    /// Python node's `trusted_official_keys`): a deployment that
    /// knows its official channel up front does not need a
    /// separate `trust_official_key` call per key before the
    /// first announcement can arrive. Duplicates collapse, as
    /// repeated trust calls do; the `[u8; 32]` type is the
    /// validation, as in `trust_official_key`.
    pub trusted_official_keys: Vec<[u8; 32]>,
}

impl Default for NodeOptions {
    fn default() -> NodeOptions {
        NodeOptions {
            name: String::new(),
            max_neighbors: MAX_NEIGHBORS,
            neighbor_expiry_ms: NEIGHBOR_EXPIRY_MS,
            min_beacon_gap_ms: MIN_BEACON_GAP_MS,
            max_heard_neighbors: MAX_HEARD_NEIGHBORS,
            max_inbox: MAX_INBOX_MESSAGES,
            max_inbox_bytes: MAX_INBOX_BYTES,
            max_pending: MAX_PENDING_PACKETS,
            max_routes: MAX_ROUTES,
            max_seen_destinations: MAX_SEEN_DESTINATIONS,
            route_expiry_ms: ROUTE_EXPIRY_MS,
            max_frame_bytes: usize::MAX,
            max_last_ack_sent: MAX_LAST_ACK_SENT,
            max_completed_fragments: MAX_COMPLETED_FRAGMENTS,
            max_seen_rotations: MAX_SEEN_ROTATIONS,
            max_seen_revocations: MAX_SEEN_REVOCATIONS,
            max_ack_breadcrumbs: MAX_ACK_BREADCRUMBS,
            max_sent_packets: MAX_SENT_PACKETS,
            max_seen_acks: MAX_SEEN_ACKS,
            max_tracked_packets: MAX_TRACKED_PACKETS,
            max_seen_packets: MAX_SEEN_PACKETS,
            max_rotations: DEFAULT_MAX_ROTATIONS,
            max_revocations: DEFAULT_MAX_REVOCATIONS,
            max_contact_keys: MAX_CONTACT_KEYS,
            rate_limit_packets: RATE_LIMIT_PACKETS,
            rate_limit_window_ms: RATE_LIMIT_WINDOW_MS,
            rate_limit_block_ms: RATE_LIMIT_BLOCK_MS,
            rate_limit_max_tracked_origins: MAX_TRACKED_ORIGINS,
            reassembly_max_concurrent: MAX_CONCURRENT_REASSEMBLIES,
            reassembly_max_total_bytes: MAX_REASSEMBLED_BYTES,
            reassembly_timeout_ms: REASSEMBLY_TIMEOUT_MS,
            control_frame_budget: CONTROL_FRAME_BUDGET,
            control_frame_window_ms: CONTROL_FRAME_WINDOW_MS,
            triggered_route_budget: TRIGGERED_ROUTE_BUDGET,
            identity: None,
            identity_path: None,
            store: None,
            store_path: None,
            store_max_age_seconds: None,
            trusted_official_keys: Vec::new(),
        }
    }
}

impl NodeOptions {
    pub fn named(name: impl Into<String>) -> NodeOptions {
        NodeOptions {
            name: name.into(),
            ..NodeOptions::default()
        }
    }
}

fn text_map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_string()), v))
            .collect(),
    )
}

/// The link cost for a measured beacon-reception ratio (ETX-like,
/// SPEC section 4.7): a perfect link (ratio 1.0) costs `LINK_COST`,
/// a link delivering half its beacons costs twice that — the
/// expected number of transmissions per successful delivery, in
/// Babel units, rounded up, capped at `MAX_LINK_COST`. `None` (no
/// beacons measured yet) costs `LINK_COST`: a new neighbor is
/// assumed good until proven otherwise. Returns `None` for a ratio
/// outside [0, 1] (the Python reference raises there).
pub fn link_cost_for_quality(reception_ratio: Option<f64>) -> Option<i64> {
    let ratio = match reception_ratio {
        None => return Some(LINK_COST),
        Some(ratio) => ratio,
    };
    if !(0.0..=1.0).contains(&ratio) {
        return None;
    }
    if ratio <= 0.0 {
        return Some(MAX_LINK_COST);
    }
    Some(MAX_LINK_COST.min((LINK_COST as f64 / ratio).ceil() as i64))
}

/// What applying one rotation announcement did, in the Python
/// `KeyRegistry.apply_rotation` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationOutcome {
    /// Verified and recorded.
    Applied,
    /// A rotation for this old key is already known: the first
    /// valid announcement wins, and a second, different one for
    /// the same old key is ignored.
    Duplicate,
    /// Forged or tampered announcement (including a rotation to
    /// the same key, which is not a rotation).
    BadSignature,
    /// Dated more than the clock-skew guard in the future. Old
    /// announcements stay valid: they travel by store-and-forward
    /// and can legitimately arrive late.
    FutureTimestamp,
    /// The old key is revoked: revocation cannot be escaped by
    /// rotating away from it.
    RevokedOrigin,
}

impl RotationOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            RotationOutcome::Applied => "applied",
            RotationOutcome::Duplicate => "duplicate",
            RotationOutcome::BadSignature => "bad-signature",
            RotationOutcome::FutureTimestamp => "future-timestamp",
            RotationOutcome::RevokedOrigin => "revoked-origin",
        }
    }
}

/// What applying one revocation did, in the Python
/// `KeyRegistry.apply_revocation` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationOutcome {
    /// Verified and recorded (permanent: a revoked `node_id`
    /// never comes back).
    Applied,
    /// This key is already revoked.
    Duplicate,
    /// Forged or tampered revocation.
    BadSignature,
    /// Dated more than the clock-skew guard in the future.
    FutureTimestamp,
    /// Signed by a key that is neither the revoked key itself
    /// nor a trusted official key.
    UntrustedRevoker,
}

impl RevocationOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            RevocationOutcome::Applied => "applied",
            RevocationOutcome::Duplicate => "duplicate",
            RevocationOutcome::BadSignature => "bad-signature",
            RevocationOutcome::FutureTimestamp => "future-timestamp",
            RevocationOutcome::UntrustedRevoker => "untrusted-revoker",
        }
    }
}

/// The key registry: rotations and revocations this node has
/// accepted, with the rules for applying new ones (SPEC section
/// 4.6, mirroring `rmp/rotation.py` `KeyRegistry`). Rotations map
/// an old `node_id` to the new one (`resolve` follows the chain);
/// revocations mark a `node_id` as dead forever; local blocks
/// (`revoke_local`) are a third, unsigned kind: this node alone
/// refuses to hear from that id, with no signature and no
/// broadcast — the equivalent of blocking a contact. All three
/// are consulted by `is_revoked`. Times are milliseconds on the
/// node's clock, passed in by the caller. Nothing is persisted:
/// a restarted registry starts empty, as in Python.
///
/// The registry is bounded (oldest rotation/revocation forgotten
/// first past the caps). Local blocks are not capped, as in
/// Python: they are the operator's own decisions, not network
/// input a flood can grow.
pub struct KeyRegistry {
    max_rotations: usize,
    max_revocations: usize,
    // Old node_id -> the recorded announcement itself, insertion
    // order (eviction). The whole signed frame is kept, not just
    // the new id: first valid wins must pin the signed fields --
    // above all the new X25519 key (see handle_rotation).
    rotations: Vec<(String, Rotation)>,
    // Revoked node_id -> the revocation that killed it.
    revocations: Vec<(String, Revocation)>,
    // Locally blocked node_id -> reason (unsigned, this node only).
    local_blocks: Vec<(String, String)>,
}

impl Default for KeyRegistry {
    fn default() -> KeyRegistry {
        KeyRegistry::new(DEFAULT_MAX_ROTATIONS, DEFAULT_MAX_REVOCATIONS)
    }
}

impl KeyRegistry {
    pub fn new(max_rotations: usize, max_revocations: usize) -> KeyRegistry {
        KeyRegistry {
            max_rotations,
            max_revocations,
            rotations: Vec::new(),
            revocations: Vec::new(),
            local_blocks: Vec::new(),
        }
    }

    /// Process a received rotation announcement at `now_ms`.
    /// The checks run in the Python reference's order, which is
    /// load-bearing: a known old key reads as a duplicate before
    /// its signature is even checked (first valid announcement
    /// wins), and a revoked origin is refused only after the
    /// signature and timestamp pass.
    pub fn apply_rotation(&mut self, announcement: &Rotation, now_ms: i64) -> RotationOutcome {
        if self
            .rotations
            .iter()
            .any(|(old, _)| old == &announcement.old_node_id)
        {
            return RotationOutcome::Duplicate;
        }
        if !announcement.verify() {
            return RotationOutcome::BadSignature;
        }
        if announcement.timestamp_us > (now_ms + MAX_FUTURE_SKEW_MS) as i128 * 1000 {
            return RotationOutcome::FutureTimestamp;
        }
        if self.is_revoked(&announcement.old_node_id) {
            return RotationOutcome::RevokedOrigin;
        }
        while self.rotations.len() >= self.max_rotations && !self.rotations.is_empty() {
            self.rotations.remove(0);
        }
        self.rotations
            .push((announcement.old_node_id.clone(), announcement.clone()));
        RotationOutcome::Applied
    }

    /// The `node_id` `old_node_id` rotated to, or `None` when
    /// unknown.
    pub fn rotation_for(&self, old_node_id: &str) -> Option<&str> {
        self.rotations
            .iter()
            .find(|(old, _)| old == old_node_id)
            .map(|(_, recorded)| recorded.new_node_id.as_str())
    }

    /// The recorded rotation announcement for `old_node_id`, or
    /// `None` when unknown -- the signed fields first-valid-wins
    /// pinned, so a duplicate copy can be told from a conflicting
    /// second announcement for the same (old, new) pair.
    pub fn recorded_rotation(&self, old_node_id: &str) -> Option<&Rotation> {
        self.rotations
            .iter()
            .find(|(old, _)| old == old_node_id)
            .map(|(_, recorded)| recorded)
    }

    /// `node_id` plus every successor the recorded, signature-
    /// verified rotations lead to, in chain order, under the same
    /// rules `resolve` follows: at most `MAX_RESOLVE_HOPS` hops,
    /// and a cycle stops before the id that would repeat. An
    /// unknown id — including the broadcast destination `"*"` —
    /// is its own one-id chain. This is the set of keys that may
    /// ACK a packet addressed to `node_id`: accepting only
    /// `resolve` would reject a genuine ACK signed by an
    /// intermediate key before a second rotation the sender
    /// already learned (SPEC sections 4.6/6.6). Every link is
    /// signed by the previous key, so the set trusts no key the
    /// destination itself did not hand over to.
    pub fn chain_ids(&self, node_id: &str) -> Vec<String> {
        let mut chain: Vec<String> = vec![node_id.to_string()];
        let mut current = node_id.to_string();
        for _ in 0..MAX_RESOLVE_HOPS {
            let Some(next) = self.rotation_for(&current) else {
                break;
            };
            if chain.iter().any(|id| id == next) {
                break;
            }
            chain.push(next.to_string());
            current = next.to_string();
        }
        chain
    }

    /// Follow the rotation chain from `node_id` to the current
    /// id. Returns `node_id` unchanged when no rotation is
    /// known — including for the broadcast destination `"*"`. A
    /// cycle or a chain longer than `MAX_RESOLVE_HOPS` stops at
    /// the last id reached.
    pub fn resolve(&self, node_id: &str) -> String {
        self.chain_ids(node_id)
            .pop()
            .unwrap_or_else(|| node_id.to_string())
    }

    /// Process a received revocation at `now_ms`.
    /// `trusted_official_keys` holds the raw official public keys
    /// this node trusts; a revocation signed by anyone else —
    /// neither the revoked key itself nor a trusted official —
    /// is refused however valid its signature. Check order
    /// mirrors Python: duplicate, untrusted revoker, signature,
    /// future timestamp.
    pub fn apply_revocation(
        &mut self,
        revocation: &Revocation,
        trusted_official_keys: &[[u8; 32]],
        now_ms: i64,
    ) -> RevocationOutcome {
        if self
            .revocations
            .iter()
            .any(|(node_id, _)| node_id == &revocation.node_id)
        {
            return RevocationOutcome::Duplicate;
        }
        let trusted: Vec<&[u8]> = trusted_official_keys
            .iter()
            .map(|key| key.as_slice())
            .collect();
        if revocation.revoker_pubkey != revocation.pubkey
            && !trusted
                .iter()
                .any(|key| *key == revocation.revoker_pubkey.as_slice())
        {
            return RevocationOutcome::UntrustedRevoker;
        }
        if !revocation.verify(&trusted) {
            return RevocationOutcome::BadSignature;
        }
        if revocation.timestamp_us > (now_ms + MAX_FUTURE_SKEW_MS) as i128 * 1000 {
            return RevocationOutcome::FutureTimestamp;
        }
        while self.revocations.len() >= self.max_revocations && !self.revocations.is_empty() {
            self.revocations.remove(0);
        }
        self.revocations
            .push((revocation.node_id.clone(), revocation.clone()));
        RevocationOutcome::Applied
    }

    /// Block `node_id` on this node only (no signature, no
    /// broadcast). Returns true when newly blocked, false when
    /// the id was already blocked or revoked.
    pub fn revoke_local(&mut self, node_id: &str, reason: &str) -> bool {
        if self.is_revoked(node_id) {
            return false;
        }
        self.local_blocks.push((
            node_id.to_string(),
            reason.chars().take(MAX_REASON_LEN).collect(),
        ));
        true
    }

    /// The revocation that killed `node_id`, or `None` when it
    /// is not revoked by a signed revocation (a local block has
    /// none).
    pub fn revocation_for(&self, node_id: &str) -> Option<&Revocation> {
        self.revocations
            .iter()
            .find(|(id, _)| id == node_id)
            .map(|(_, revocation)| revocation)
    }

    /// True when `node_id` is dead here: signed revocation,
    /// local block, or it rotated into a revoked id. A revoked
    /// id never comes back.
    pub fn is_revoked(&self, node_id: &str) -> bool {
        if self.revocations.iter().any(|(id, _)| id == node_id)
            || self.local_blocks.iter().any(|(id, _)| id == node_id)
        {
            return true;
        }
        // It rotated: the current id is what matters now.
        let resolved = self.resolve(node_id);
        self.revocations.iter().any(|(id, _)| id == &resolved)
            || self.local_blocks.iter().any(|(id, _)| id == &resolved)
    }

    /// Rotations + revocations + local blocks recorded.
    pub fn len(&self) -> usize {
        self.rotations.len() + self.revocations.len() + self.local_blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One route: how to reach `destination`, and how good the path is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub destination: String,
    /// Node_id of the direct neighbor to send to.
    pub next_hop: String,
    /// Sequence number of the route's origin (loop freedom).
    pub seqno: i64,
    /// Cost of the path (`LINK_COST` per perfect hop).
    pub metric: i64,
    /// Millisecond time when this route dies without refresh.
    pub expires_at_ms: i64,
    /// Measured cost of the first hop (this node's link to the
    /// next hop, ETX-like): a refresh re-costs the route when only
    /// this moved (see `RouteTable::update`).
    pub link_cost: i64,
}

/// What applying one advertised route did, in the Python
/// `RouteTable.update` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteUpdateOutcome {
    /// A new route, or a strictly better one (newer sequence
    /// number, or same sequence number with a lower metric).
    Accepted,
    /// The same route again (same sequence number, same next
    /// hop): only the expiry moved, or the metric was re-costed
    /// because this node's measured link cost moved while the
    /// neighbor's advertised metric did not.
    Refreshed,
    /// A retraction (metric infinity) removed the route.
    Retracted,
    /// Stale, malformed, a route to self, or the table is full.
    Rejected,
    /// A retraction for a destination with no live route: a
    /// never-seen or strictly newer generation is remembered when
    /// the source table has room for it, while a repeat of the
    /// remembered generation changes nothing -- no expiry renewal,
    /// no eviction-place touch, only a distance-drop marker, if
    /// any, is locked.
    Ignored,
    /// A refresh re-costed the route to infinity or beyond (the
    /// neighbor's advertised metric did not move, this node's link
    /// cost did): the route was dropped, the generation stays
    /// remembered, and no retraction is triggered.
    Unreachable,
}

impl RouteUpdateOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            RouteUpdateOutcome::Accepted => "accepted",
            RouteUpdateOutcome::Refreshed => "refreshed",
            RouteUpdateOutcome::Retracted => "retracted",
            RouteUpdateOutcome::Rejected => "rejected",
            RouteUpdateOutcome::Ignored => "ignored",
            RouteUpdateOutcome::Unreachable => "unreachable",
        }
    }
}

// A route dropped because a refresh re-costed it to infinity or
// beyond (see `RouteTable::update`): what it was stored with, so
// the same generation can recover only on a strictly better total
// than `metric` (the feasibility distance), or on the same path
// (`next_hop` at the same `advertised_metric`) once this node's
// link cost falls enough to keep the total finite. One per
// destination, always backed by a source-table entry, so the
// source-table cap bounds these too.
#[derive(Debug, Clone)]
struct DistanceDropped {
    destination: String,
    metric: i64,
    next_hop: String,
    advertised_metric: i64,
}

/// The route table: destination -> next hop, sequence number,
/// metric, mirroring `rmp/routing.py` `RouteTable`. Routes to
/// `own_node_id` (via a neighbor) are never stored — a node does
/// not route to itself through someone else. Times are
/// milliseconds on the node's clock, passed in by the caller.
pub struct RouteTable {
    own_node_id: String,
    // Retired own addresses (key rotation, SPEC section 4.6):
    // updates about them are ignored as self-routes, exactly like
    // updates about the current address.
    self_ids: Vec<String>,
    expiry_ms: i64,
    max_routes: usize,
    max_seen_destinations: usize,
    /// This node's router sequence number: starts at 1, strictly
    /// increasing while the node runs, never bumped periodically
    /// (a newer sequence number must always mean genuinely newer
    /// information, or metrics could count upward around a loop).
    own_seqno: i64,
    routes: Vec<Route>,
    // Highest sequence number seen per destination, even after its
    // route is gone (Babel's source table), oldest first: a stale
    // advertisement for a retracted destination is rejected until
    // the entry expires with the route, so a live destination is
    // always re-learnable.
    seen: Vec<(String, i64, i64)>, // (destination, seqno, expires_at_ms)
    // Routes dropped by a refresh re-costing them to infinity or
    // beyond, at most one per destination. A marker never coexists
    // with a live route; it is cleared when a route is stored, on
    // retraction, and with its source-table entry (expiry or
    // eviction).
    distance_dropped: Vec<DistanceDropped>,
}

impl RouteTable {
    pub fn new(
        own_node_id: String,
        expiry_ms: i64,
        max_routes: usize,
        max_seen_destinations: usize,
    ) -> RouteTable {
        RouteTable {
            own_node_id,
            self_ids: Vec::new(),
            expiry_ms,
            max_routes,
            max_seen_destinations,
            own_seqno: 1,
            routes: Vec::new(),
            seen: Vec::new(),
            distance_dropped: Vec::new(),
        }
    }

    pub fn own_seqno(&self) -> i64 {
        self.own_seqno
    }

    /// Increment this node's router sequence number and return it.
    /// Used when the node must override stale information about
    /// itself; not called periodically (see `own_seqno`).
    /// Saturates at `MAX_WIRE_COUNTER` rather than wrapping or
    /// issuing an over-cap generation every peer would drop
    /// whole-frame: a node at the cap must rotate identity (a new
    /// origin, whose generations start at 1 — see `reidentify`)
    /// to issue a newer generation. Nothing bumps periodically,
    /// so the cap is a defined end state, not one node
    /// operation reaches.
    pub fn bump_own_seqno(&mut self) -> i64 {
        self.own_seqno = self
            .own_seqno
            .saturating_add(1)
            .min(MAX_WIRE_COUNTER as i64);
        self.own_seqno
    }

    /// Move this table to a new own address (key rotation, SPEC
    /// section 4.6). The old address stays in the self set, so
    /// updates about it are still ignored as self-routes.
    /// Routes via the old address are left in place, as in
    /// Python: the next hop is no longer a current neighbor
    /// under that name, so they fall back to flooding until they
    /// expire. The own sequence number starts at 1 again, like
    /// the beacon counter: the new address is a new origin, and
    /// inheriting the old origin's generation
    /// would leave a node that rotated at `MAX_WIRE_COUNTER`
    /// still unable to issue a newer generation.
    pub fn reidentify(&mut self, new_node_id: String) {
        let old = std::mem::replace(&mut self.own_node_id, new_node_id);
        if !self.self_ids.contains(&old) {
            self.self_ids.push(old);
        }
        self.own_seqno = 1;
    }

    fn is_self(&self, node_id: &str) -> bool {
        node_id == self.own_node_id || self.self_ids.iter().any(|id| id == node_id)
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Apply one advertised route (SPEC section 4.7 feasibility).
    /// `advertised_metric` is the metric as the neighbor advertised
    /// it; the stored metric adds this node's measured link cost to
    /// that neighbor, except for a retraction (infinity stays
    /// infinity). The sequence number is the origin's, not the
    /// neighbor's. A metric increase for the same sequence number
    /// is rejected, so metrics can never count upward around a
    /// loop; a refresh from the same neighbor at the same
    /// advertised metric may re-cost the route when only the link
    /// cost moved, but never re-routes it. A finite total reaching
    /// `INFINITY_METRIC` is never stored: a too-far advertisement
    /// is rejected without recording its sequence number or
    /// changing an existing route, while a refresh re-costing the
    /// current route that far drops it as
    /// `RouteUpdateOutcome::Unreachable` (see `DistanceDropped`
    /// for how the same generation can recover).
    pub fn update(
        &mut self,
        destination: &str,
        next_hop: &str,
        seqno: i128,
        advertised_metric: i128,
        link_cost: i64,
        now_ms: i64,
    ) -> RouteUpdateOutcome {
        if self.is_self(destination) || self.is_self(next_hop) {
            return RouteUpdateOutcome::Rejected; // never route to/via self
        }
        // Positive int32 (MAX_WIRE_COUNTER), checked in i128
        // before the narrowing cast below: the wire decoder
        // already refuses an over-cap frame whole, and the table
        // refuses on its own so no caller can store one either.
        if !(1..=MAX_WIRE_COUNTER).contains(&seqno) {
            return RouteUpdateOutcome::Rejected;
        }
        if !(0..=INFINITY_METRIC as i128).contains(&advertised_metric) {
            return RouteUpdateOutcome::Rejected;
        }
        if !(1..=MAX_LINK_COST).contains(&link_cost) {
            return RouteUpdateOutcome::Rejected;
        }
        let seqno = seqno as i64;
        let advertised_metric = advertised_metric as i64;

        // A source-table entry that expired no longer counts: the
        // destination is re-learnable from scratch (its route
        // expired at the same time). Without this, a retraction
        // would block re-learning forever.
        if let Some(pos) = self
            .seen
            .iter()
            .position(|(dest, _, _)| dest == destination)
        {
            if now_ms > self.seen[pos].2 {
                self.seen.remove(pos);
                self.distance_dropped
                    .retain(|dropped| dropped.destination != destination);
            }
        }
        let seen_seqno = self
            .seen
            .iter()
            .find(|(dest, _, _)| dest == destination)
            .map(|(_, seqno, _)| *seqno);

        // A retraction only ever concerns the path through its
        // sender: if this node's route goes via a different
        // neighbor, the retraction is about another path and must
        // not touch it, or one node's retraction would kill its
        // neighbors' direct routes.
        if advertised_metric == INFINITY_METRIC {
            if let Some(current) = self.routes.iter().find(|r| r.destination == destination) {
                if next_hop != current.next_hop {
                    return RouteUpdateOutcome::Rejected;
                }
            }
            if seen_seqno.is_some_and(|seen| seqno < seen) {
                return RouteUpdateOutcome::Rejected; // stale retraction
            }
            return self.retract(destination, seqno, now_ms);
        }
        if seen_seqno.is_some_and(|seen| seqno < seen) {
            return RouteUpdateOutcome::Rejected; // stale advertisement
        }
        if seen_seqno == Some(seqno) {
            let Some(current) = self
                .routes
                .iter()
                .find(|r| r.destination == destination)
                .cloned()
            else {
                // The route is gone but the generation is remembered.
                // After a retraction a finite advertisement from the
                // same generation is stale and must not resurrect it;
                // after a distance drop it may recover, but only on
                // a strictly better total than the dropped metric
                // (the feasibility distance, from any neighbor) or
                // on the same path at the same advertised metric
                // once this node's link cost falls enough to keep
                // the total finite. Anything else — too far, worse,
                // or a full table — is rejected with the marker kept.
                let Some(dropped) = self
                    .distance_dropped
                    .iter()
                    .find(|dropped| dropped.destination == destination)
                    .cloned()
                else {
                    return RouteUpdateOutcome::Rejected;
                };
                let new_metric = advertised_metric + link_cost;
                if new_metric > MAX_ROUTE_METRIC {
                    return RouteUpdateOutcome::Rejected; // still too far
                }
                if new_metric >= dropped.metric
                    && !(next_hop == dropped.next_hop
                        && advertised_metric == dropped.advertised_metric)
                {
                    return RouteUpdateOutcome::Rejected;
                }
                if self.routes.len() >= self.max_routes {
                    return RouteUpdateOutcome::Rejected; // table full
                }
                return self.store(destination, next_hop, seqno, new_metric, link_cost, now_ms);
            };
            let new_metric = advertised_metric + link_cost;
            if new_metric > MAX_ROUTE_METRIC {
                // Too far to store. Only the refresh re-costing
                // condition — the current next hop advertising the
                // metric this route was stored with, so only this
                // node's measured link cost moved — drops the route;
                // any other too-far entry leaves it unchanged.
                if next_hop != current.next_hop
                    || advertised_metric != current.metric - current.link_cost
                {
                    return RouteUpdateOutcome::Rejected;
                }
                // The link degraded past infinity: drop the route,
                // keep the generation remembered (its source entry
                // extended as a refresh extends it, so an older
                // generation stays stale), and remember what was
                // dropped for the recovery check above. No retraction
                // is triggered: the caller ignores this outcome, and
                // neighbors' copies expire on their own horizon.
                self.routes.retain(|r| r.destination != destination);
                if let Some(entry) = self
                    .seen
                    .iter_mut()
                    .find(|(dest, _, _)| dest == destination)
                {
                    entry.2 = now_ms + self.expiry_ms;
                }
                self.distance_dropped
                    .retain(|dropped| dropped.destination != destination);
                self.distance_dropped.push(DistanceDropped {
                    destination: destination.to_string(),
                    metric: current.metric,
                    next_hop: current.next_hop.clone(),
                    advertised_metric,
                });
                return RouteUpdateOutcome::Unreachable;
            }
            if new_metric < current.metric {
                return self.store(destination, next_hop, seqno, new_metric, link_cost, now_ms);
            }
            if next_hop == current.next_hop
                && (new_metric == current.metric
                    // The neighbor's advertised metric is unchanged
                    // (it equals what this route was stored with) —
                    // only this node's measured link cost moved.
                    || advertised_metric == current.metric - current.link_cost)
            {
                // A refresh from the same neighbor, re-costed in
                // place when only the link cost moved: a degrading
                // link gets more expensive at once instead of
                // waiting for the route to expire. A higher metric
                // advertised by the neighbor is still rejected
                // below, so counting to infinity stays impossible.
                if let Some(route) = self
                    .routes
                    .iter_mut()
                    .find(|r| r.destination == destination)
                {
                    route.link_cost = link_cost;
                    route.metric = new_metric;
                    route.expires_at_ms = now_ms + self.expiry_ms;
                }
                // A refresh extends the source entry too: while the
                // route is live, an older generation must stay
                // rejected.
                if let Some(entry) = self
                    .seen
                    .iter_mut()
                    .find(|(dest, _, _)| dest == destination)
                {
                    entry.2 = now_ms + self.expiry_ms;
                }
                return RouteUpdateOutcome::Refreshed;
            }
            return RouteUpdateOutcome::Rejected;
        }
        // Newer generation than anything seen (or the first one):
        // it wins even with a worse metric — it is genuinely newer
        // information. Unless it is too far: a total reaching
        // infinity is rejected without recording its sequence
        // number and without changing an existing route or
        // distance-dropped marker, so an older live route stays
        // until it expires and a later clean advertisement at the
        // same or a newer sequence number can still win.
        let new_metric = advertised_metric + link_cost;
        if new_metric > MAX_ROUTE_METRIC {
            return RouteUpdateOutcome::Rejected;
        }
        if !self.routes.iter().any(|r| r.destination == destination)
            && self.routes.len() >= self.max_routes
        {
            return RouteUpdateOutcome::Rejected; // table full
        }
        self.store(destination, next_hop, seqno, new_metric, link_cost, now_ms)
    }

    // Remember a destination's generation in the source table,
    // bounded by max_seen_destinations. Re-remembering refreshes
    // its place. Past the cap the oldest entry with no live route
    // is evicted — an entry backing a live route is never evicted,
    // or an older generation could overwrite that route. Returns
    // false when every entry backs a live route and this
    // destination cannot be remembered at all.
    fn remember_seen(&mut self, destination: &str, seqno: i64, now_ms: i64) -> bool {
        if let Some(pos) = self
            .seen
            .iter()
            .position(|(dest, _, _)| dest == destination)
        {
            self.seen.remove(pos);
        } else if self.seen.len() >= self.max_seen_destinations {
            let victim = self
                .seen
                .iter()
                .position(|(dest, _, _)| !self.routes.iter().any(|r| &r.destination == dest));
            match victim {
                Some(pos) => {
                    let (evicted, _, _) = self.seen.remove(pos);
                    self.distance_dropped
                        .retain(|dropped| dropped.destination != evicted);
                }
                None => return false,
            }
        }
        self.seen
            .push((destination.to_string(), seqno, now_ms + self.expiry_ms));
        true
    }

    // Move a source-table entry to the newest place without
    // changing its generation or expiry, so a route removed
    // locally (its retraction is about to be advertised) is not
    // the first entry a retraction flood evicts.
    fn touch_seen(&mut self, destination: &str) {
        if let Some(pos) = self
            .seen
            .iter()
            .position(|(dest, _, _)| dest == destination)
        {
            let entry = self.seen.remove(pos);
            self.seen.push(entry);
        }
    }

    fn store(
        &mut self,
        destination: &str,
        next_hop: &str,
        seqno: i64,
        metric: i64,
        link_cost: i64,
        now_ms: i64,
    ) -> RouteUpdateOutcome {
        if !self.remember_seen(destination, seqno, now_ms) {
            return RouteUpdateOutcome::Rejected; // source table full of live routes
        }
        self.distance_dropped
            .retain(|dropped| dropped.destination != destination);
        self.routes.retain(|r| r.destination != destination);
        self.routes.push(Route {
            destination: destination.to_string(),
            next_hop: next_hop.to_string(),
            seqno,
            metric,
            expires_at_ms: now_ms + self.expiry_ms,
            link_cost,
        });
        RouteUpdateOutcome::Accepted
    }

    // Drop the route and remember the generation so a stale finite
    // advertisement cannot resurrect it. When the source table is
    // full of live routes the generation cannot be remembered; the
    // route is still dropped, as in the Python reference.
    fn retract(&mut self, destination: &str, seqno: i64, now_ms: i64) -> RouteUpdateOutcome {
        let before = self.routes.len();
        self.routes.retain(|r| r.destination != destination);
        let removed = self.routes.len() != before;
        // A retraction after a distance drop locks the generation
        // as retracted: the marker goes, so no same-generation
        // recovery can resurrect it.
        self.distance_dropped
            .retain(|dropped| dropped.destination != destination);
        if !removed
            && self
                .seen
                .iter()
                .any(|(dest, seen, _)| dest == destination && *seen == seqno)
        {
            // One-shot state, never a refresh (SPEC section 4.7):
            // this generation is already remembered and no live
            // route was removed, so a repeat -- a captured frame
            // replayed while its signer stays a neighbor -- renews
            // neither the expiry nor the eviction place. A
            // distance-drop marker was still locked above, keeping
            // the original expiry.
            return RouteUpdateOutcome::Ignored;
        }
        self.remember_seen(destination, seqno, now_ms);
        if removed {
            RouteUpdateOutcome::Retracted
        } else {
            RouteUpdateOutcome::Ignored
        }
    }

    /// The route to `destination`, or `None` when unknown or
    /// expired. An expired route is removed on lookup, so a later
    /// update is judged against the source table (which remembers
    /// the generation until it expires too).
    pub fn lookup(&mut self, destination: &str, now_ms: i64) -> Option<Route> {
        let pos = self
            .routes
            .iter()
            .position(|r| r.destination == destination)?;
        if now_ms > self.routes[pos].expires_at_ms {
            self.routes.remove(pos);
            return None;
        }
        Some(self.routes[pos].clone())
    }

    /// All live routes, sorted by destination (so advertisements
    /// are deterministic). Expired routes are removed first.
    pub fn all_routes(&mut self, now_ms: i64) -> Vec<Route> {
        self.prune(now_ms);
        let mut routes = self.routes.clone();
        routes.sort_by(|a, b| a.destination.cmp(&b.destination));
        routes
    }

    /// The highest sequence number seen for `destination` (`None`
    /// when nothing was seen, or the entry expired).
    pub fn seen_seqno(&mut self, destination: &str, now_ms: i64) -> Option<i64> {
        let pos = self
            .seen
            .iter()
            .position(|(dest, _, _)| dest == destination)?;
        if now_ms > self.seen[pos].2 {
            self.seen.remove(pos);
            self.distance_dropped
                .retain(|dropped| dropped.destination != destination);
            return None;
        }
        Some(self.seen[pos].1)
    }

    /// Remove one route immediately (the source-table entry stays:
    /// a retraction must still be honored for it).
    pub fn remove(&mut self, destination: &str) -> Option<Route> {
        let pos = self
            .routes
            .iter()
            .position(|r| r.destination == destination)?;
        let removed = self.routes.remove(pos);
        self.touch_seen(destination);
        Some(removed)
    }

    /// Remove all routes whose next hop is `next_hop` (a neighbor
    /// went away), in destination order — the caller advertises a
    /// retraction for each of them.
    pub fn remove_via(&mut self, next_hop: &str) -> Vec<Route> {
        let mut removed: Vec<Route> = self
            .routes
            .iter()
            .filter(|r| r.next_hop == next_hop)
            .cloned()
            .collect();
        self.routes.retain(|r| r.next_hop != next_hop);
        for route in &removed {
            self.touch_seen(&route.destination);
        }
        removed.sort_by(|a, b| a.destination.cmp(&b.destination));
        removed
    }

    /// Remove expired routes and expired source-table entries.
    /// Returns the expired routes in destination order. The caller
    /// does not advertise retractions for them: expiry is lazy and
    /// symmetric, so a retraction would add traffic for no new
    /// information.
    pub fn prune(&mut self, now_ms: i64) -> Vec<Route> {
        let mut expired: Vec<Route> = self
            .routes
            .iter()
            .filter(|r| now_ms > r.expires_at_ms)
            .cloned()
            .collect();
        self.routes.retain(|r| now_ms <= r.expires_at_ms);
        let expired_seen: Vec<String> = self
            .seen
            .iter()
            .filter(|(_, _, expires_at_ms)| now_ms > *expires_at_ms)
            .map(|(destination, _, _)| destination.clone())
            .collect();
        self.seen
            .retain(|(_, _, expires_at_ms)| now_ms <= *expires_at_ms);
        self.distance_dropped
            .retain(|dropped| !expired_seen.contains(&dropped.destination));
        expired.sort_by(|a, b| a.destination.cmp(&b.destination));
        expired
    }
}

// The frame a packet travels in: CBOR when that spelling is
// proved to carry the packet whole, JSON when only it does, and
// `None` when neither does (see `Packet::faithful_frame`). A
// relay can transcode between the encodings because the signature
// covers the semantic fields, not the encoding -- but only a
// transcoding that keeps those fields, which the per-type CBOR
// forms do not always do.
fn encode_packet(packet: &Packet) -> Option<Vec<u8>> {
    packet.faithful_frame()
}

// The encoded size a delivered packet charges against the inbox
// byte budget (`MAX_INBOX_BYTES`): the length of the frame
// `encode_packet` produces for it. A packet no spelling carries
// whole charges nothing, and
// the same measure is used when it is evicted, so the running
// total stays consistent.
fn encoded_packet_len(packet: &Packet) -> usize {
    encode_packet(packet).map_or(0, |frame| frame.len())
}

// X25519 ephemeral + HKDF-SHA256 (salt empty, which is the RFC 5869
// zero salt the Python reference's salt=None means) +
// ChaCha20-Poly1305 with the 16-byte tag appended to the ciphertext,
// exactly as rmp/crypto.py encrypt_for. The ephemeral secret is a
// fresh random StaticSecret used once and dropped; the identity
// encryption key is a StaticSecret built from its seed.
fn encrypt_for(recipient_pubkey: &[u8; 32], text: &str) -> NodeResult<Value> {
    let ephemeral = StaticSecret::from(random_bytes::<32>()?);
    let shared = ephemeral.diffie_hellman(&X25519PublicKey::from(*recipient_pubkey));
    if !shared.was_contributory() {
        return fail("recipient X25519 public key is a low-order point");
    }
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared.as_bytes())
        .expand(E2EE_INFO, &mut key)
        .map_err(|_| NodeError("HKDF expand failed".to_string()))?;
    let nonce = random_bytes::<12>()?;
    let ciphertext = ChaCha20Poly1305::new(&key.into())
        .encrypt(&nonce.into(), text.as_bytes())
        .map_err(|_| NodeError("ChaCha20-Poly1305 encryption failed".to_string()))?;
    Ok(text_map(vec![
        ("encrypted", Value::Bool(true)),
        (
            "ephemeral_pubkey",
            Value::Text(encode_base64(X25519PublicKey::from(&ephemeral).as_bytes())),
        ),
        ("nonce", Value::Text(encode_base64(&nonce))),
        ("ciphertext", Value::Text(encode_base64(&ciphertext))),
    ]))
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Int(v)) => *v != 0,
        Some(Value::Float(v)) => *v != 0.0 && !v.is_nan(),
        Some(Value::Text(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

// -- payment intents (SPEC section 8, rmp/payment.py) ------------------
//
// A payment intent is a signed promise to pay, nothing more: it is
// not money, not settlement, not proof of balance, and it carries
// no double-spend protection — the same payer can sign two intents
// against the same money while offline, and only an online
// settlement system can sort that out later. What the signature
// does prove is who promised what, so fraud leaves evidence.

/// The eight signed intent fields as a map, in the shape
/// `rmp/payment.py` `PaymentIntent._signing_bytes` canonicalizes
/// (sorted keys, no spaces, ASCII-escaped): the caller passes the
/// exact `Value`s, so an integer amount stays an integer and the
/// timestamps stay floats, spelled the Python way by
/// `canonical_json`.
#[allow(clippy::too_many_arguments)]
fn payment_intent_signing_map(
    intent_id: &str,
    payer: &str,
    payee: &str,
    amount: Value,
    currency: &str,
    memo: &str,
    created_at: Value,
    expires_at: Value,
) -> Value {
    text_map(vec![
        ("intent_id", Value::Text(intent_id.to_string())),
        ("payer", Value::Text(payer.to_string())),
        ("payee", Value::Text(payee.to_string())),
        ("amount", amount),
        ("currency", Value::Text(currency.to_string())),
        ("memo", Value::Text(memo.to_string())),
        ("created_at", created_at),
        ("expires_at", expires_at),
    ])
}

/// Whether a PAYMENT_INTENT packet's intent may be delivered at
/// `now_seconds`: the intent is an object whose own signature —
/// separate from the packet signature, which the router already
/// verified — checks out against the packet origin's key, names
/// the packet's origin as payer and its destination as payee,
/// carries a positive integer amount and a non-empty currency,
/// and has not expired. A missing memo counts as "" when the
/// signing bytes are rebuilt, matching `rmp/payment.py`
/// `PaymentIntent.from_dict`. Anything else is not delivered
/// (the caller counts it in `payment_dropped`); relaying is the
/// router's separate decision and is unaffected, exactly as with
/// an untrusted official announcement. Passing this gate proves
/// only that the payer signed this promise — not that they can
/// pay it (see the section note above).
fn payment_intent_deliverable(packet: &Packet, now_seconds: f64) -> bool {
    let Some(intent) = packet.payload.get_text_key("intent") else {
        return false;
    };
    if !matches!(intent, Value::Map(_)) {
        return false;
    }
    let text_field = |key: &str| intent.get_text_key(key).and_then(Value::as_text);
    let Some(intent_id) = text_field("intent_id").filter(|id| !id.is_empty()) else {
        return false;
    };
    let Some(payer) = text_field("payer").filter(|payer| *payer == packet.origin) else {
        return false;
    };
    let Some(payee) = text_field("payee").filter(|payee| *payee == packet.destination) else {
        return false;
    };
    let Some(amount) = intent.get_text_key("amount") else {
        return false;
    };
    if !matches!(amount, Value::Int(value) if *value > 0) {
        return false;
    }
    let Some(currency) = text_field("currency").filter(|currency| !currency.is_empty()) else {
        return false;
    };
    let memo = match intent.get_text_key("memo") {
        None => "",
        Some(Value::Text(memo)) => memo.as_str(),
        Some(_) => return false,
    };
    let finite_number = |key: &str| match intent.get_text_key(key) {
        Some(value @ Value::Int(_)) => Some(value.clone()),
        Some(value @ Value::Float(number)) if number.is_finite() => Some(value.clone()),
        _ => None,
    };
    let Some(created_at) = finite_number("created_at") else {
        return false;
    };
    let Some(expires_at) = finite_number("expires_at") else {
        return false;
    };
    let expires_seconds = match &expires_at {
        Value::Int(value) => *value as f64,
        Value::Float(value) => *value,
        _ => unreachable!("finite_number only returns numbers"),
    };
    if !(expires_seconds > now_seconds) {
        return false;
    }
    let Some(signature) = text_field("signature") else {
        return false;
    };
    let Ok(signature) = decode_base64_canonical(signature, "payment intent signature") else {
        return false;
    };
    if signature.len() != 64 {
        return false;
    }
    let signing_map = payment_intent_signing_map(
        intent_id,
        payer,
        payee,
        amount.clone(),
        currency,
        memo,
        created_at,
        expires_at,
    );
    let Ok(signing_bytes) = canonical_json(&signing_map, false) else {
        return false;
    };
    verify_signature(&packet.origin_pubkey, signing_bytes.as_bytes(), &signature)
}

struct RateEntry {
    arrivals: Vec<i64>,
    blocked_until_ms: i64,
}

/// The caller's transport: broadcast one frame to the neighbors in
/// range, return how many neighbors it reached (0 = nobody).
pub type TransmitFn = Box<dyn FnMut(&[u8]) -> usize>;

/// The caller's directed transport: send one frame to the single
/// named neighbor, return whether it was handed to that neighbor.
/// Routed unicast uses it when a route's next hop is a current
/// neighbor; a refusal (or no callback) falls back to flooding.
pub type TransmitToFn = Box<dyn FnMut(&str, &[u8]) -> bool>;

/// The application's message callback, called once with each
/// delivered inbox entry.
///
/// The callback is application code, not protocol code, and it
/// runs last: delivery records the entry in the inbox first
/// (bytes charged, caps applied), queues a clone of it, and the
/// rest of the receive cascade -- the relay, the complete ACK
/// for a reassembled packet -- finishes before the callback
/// is called at the end of the outermost `receive`/`receive_from`.
/// Entries are reported in arrival order (FIFO), exactly once
/// each: a duplicate or better-TTL copy of a packet already
/// delivered reports nothing, and an entry is not retried after
/// the callback has seen it. No callback installed at delivery
/// time means no notification is queued, so a callback installed
/// later hears only what arrives after it; the inbox is the
/// record either way. If the cascade itself panics after the
/// delivery -- the caller's transport, say -- that panic still
/// propagates unchanged and the relay it interrupted is lost,
/// but the entry already in the inbox is reported first, never
/// stranded in a queue across receives.
///
/// A panic in the callback is isolated to that one entry
/// (`catch_unwind`, the callback restored afterwards): it does
/// not escape the receive, change its status, lose the inbox
/// entry, the relay or the ACK, or uninstall the callback, and
/// the next message is reported normally. The panic is not
/// silent -- the default panic hook still prints it before it is
/// caught. One honest limit: that isolation exists only in an
/// unwinding build. This crate sets no panic profile, but a
/// downstream binary built with `panic = "abort"` aborts the
/// process on a callback panic and nothing here can catch it;
/// what the ordering still buys there is that the relay and the
/// ACK have already left the node, while the in-memory inbox
/// dies with the process, as it does on any restart.
///
/// Reentrancy is where Rust honestly differs from the Python
/// node: this callback receives only the entry, and `receive`
/// holds `&mut self`, so in safe Rust it cannot call back into
/// the same node at all -- no sending a reply, no reading the
/// inbox, no feeding another frame in from inside the callback
/// (a node behind a `RefCell` would panic on the second borrow,
/// and that panic is isolated like any other callback panic).
/// An application that wants to react records the entry and
/// acts after `receive` returns, when the inbox, the relay and
/// the ACK are all already settled. The properties above --
/// state recorded first, relay before notification, isolation,
/// exactly once, FIFO -- are the parity contract; calling the
/// node from inside its own callback is not offered.
pub type OnMessageFn = Box<dyn FnMut(&InboxEntry)>;

pub struct MeshNode {
    pub name: String,
    pub node_id: String,
    /// `None` reaches nobody, so originated and relayed unicast
    /// packets queue for store-and-forward.
    pub transmit: Option<TransmitFn>,
    /// Directed send to one named neighbor, for routed unicast.
    /// `None` (or a refusal) means a routed packet floods instead.
    pub transmit_to: Option<TransmitToFn>,
    pub on_message: Option<OnMessageFn>,

    identity: Identity,
    // Where the identity persists, when the node was built with
    // `NodeOptions::identity_path`; rotation re-saves over it.
    identity_path: Option<PathBuf>,
    // The store-and-forward queue: persistent when built with a
    // store path/object, in memory otherwise.
    store: PacketStore,

    max_neighbors: usize,
    neighbor_expiry_ms: i64,
    min_beacon_gap_ms: i64,
    max_heard_neighbors: usize,
    max_inbox: usize,
    max_inbox_bytes: usize,
    max_frame_bytes: usize,
    max_last_ack_sent: usize,
    max_completed_fragments: usize,
    max_seen_rotations: usize,
    max_seen_revocations: usize,
    max_ack_breadcrumbs: usize,
    max_sent_packets: usize,
    max_seen_acks: usize,
    max_tracked_packets: usize,
    max_seen_packets: usize,
    max_contact_keys: usize,
    rate_limit_packets: usize,
    rate_limit_window_ms: i64,
    rate_limit_block_ms: i64,
    rate_limit_max_tracked_origins: usize,
    reassembly_max_concurrent: usize,
    reassembly_max_total_bytes: usize,
    reassembly_timeout_ms: i64,
    control_frame_budget: usize,
    control_frame_window_ms: i64,
    triggered_route_budget: usize,
    route_expiry_ms: i64,
    now_ms: Box<dyn FnMut() -> i64>,

    inbox: VecDeque<InboxEntry>,
    // Clones of delivered entries waiting for the application
    // callback, oldest first, queued only when a callback was
    // installed at delivery time and drained at the end of the
    // outermost receive cascade (see `OnMessageFn`). At most one
    // entry is delivered per received frame today and the queue
    // is drained however the cascade ends, so it holds one entry
    // in practice and never carries one across receives.
    queued_message_callbacks: VecDeque<InboxEntry>,
    // How many receive cascades are open. The message callback
    // cannot re-enter this node (see `OnMessageFn`) and no
    // internal path calls `receive_from` recursively today, so
    // this never exceeds 1 in practice; it keeps the rule --
    // notify at the end of the OUTERMOST cascade, never in the
    // middle of one -- true by construction if an internal path
    // ever does recurse.
    receive_depth: usize,
    // Total encoded size of the packets currently in `inbox`,
    // charged on delivery and released on eviction, bounded by
    // `max_inbox_bytes` (see `MAX_INBOX_BYTES`).
    inbox_bytes: usize,
    inbox_dropped: usize,
    // Official announcements NOT delivered locally because the
    // signing key is not on this node's trust list (SPEC section
    // 9). Still relayed — a downstream node may trust a different
    // official — but never shown as official here.
    official_dropped: usize,
    // Payment intents NOT delivered locally because the intent
    // itself failed verification (bad/missing signature, payer or
    // payee not matching the packet, non-positive amount, expired;
    // SPEC section 8). Still relayed — the payee downstream is
    // the node that judges it — but never shown here as a valid
    // promise. A delivered intent is still only a signed promise,
    // not money or settlement.
    payment_dropped: usize,
    // Authentic payment intents NOT delivered again because the
    // same (payer, intent_id) was already delivered here — the
    // replay-by-rewrap case packet dedup cannot see. Counted
    // apart from `payment_dropped`: the intent is genuine, it is
    // just not a second promise. Relay is unaffected.
    payment_duplicates: usize,
    // (payer, intent_id) of every payment intent delivered here,
    // recorded only after the intent passes authenticity, so a
    // forged copy can never block the genuine intent. The queue
    // is the FIFO eviction order past
    // MAX_DELIVERED_PAYMENT_INTENTS; the set is membership.
    delivered_payment_intents: HashSet<(String, String)>,
    delivered_payment_intent_order: VecDeque<(String, String)>,
    // Oldest first; refreshing a neighbor moves it to the newest
    // place, so the cap and expiry judge the longest-silent first.
    neighbors: Vec<Neighbor>,
    // Neighbors learned from packets alone (no accepted beacon
    // yet), (node_id, last-heard ms), longest-silent first.
    // Bounded and expiring (see MAX_HEARD_NEIGHBORS); an accepted
    // beacon moves the neighbor under the beacon table's own
    // expiry and drops it here (`rmp/node.py` _heard_neighbors).
    heard_neighbors: Vec<(String, i64)>,
    // Set when a neighbor's beacon is rejected as future-dated (its
    // clock far ahead of this one's): discovery then looks one-way
    // with no radio cause, so the rejection names the skew and the
    // fix instead of staying silent. Cleared when that neighbor's
    // beacon is accepted again. Same contract as the Python
    // reference's `last_beacon_warning`.
    last_beacon_warning: String,
    beacon_warning_node: Option<String>,

    beacon_counter: u64,
    // (origin, packet_id) -> best TTL processed, or None if the
    // packet originated here; the queue is the eviction order.
    seen: HashMap<(String, String), Option<i32>>,
    seen_order: VecDeque<(String, String)>,
    // Origin -> budget, least recently active first.
    rate: Vec<(String, RateEntry)>,
    // Sender -> arrival of its last accepted beacon, oldest first.
    last_accepted_beacon: Vec<(String, i64)>,
    reassembler: FragmentReassembler,
    retrying: bool,
    // Reliable sends in flight, oldest first (bounded by
    // MAX_TRACKED_PACKETS; an evicted send's packet is queued for
    // store-and-forward instead of vanishing).
    ack_tracker: Vec<ReliableState>,
    // ACKs already forwarded, as ((packet_id, total, bitmap,
    // signer key), best TTL forwarded). The signer is part of
    // the key, so a forged ACK signed with an attacker's own
    // key cannot deduplicate-block the genuine ACK. The signed
    // total is too: a bitmap is only ceil(total / 8) bytes, so
    // the partial ACK for an 8-fragment version holding
    // fragments 0..4 -- which anyone can make the destination
    // sign with forged unauthenticated fragments under a victim
    // id, and an id reused across origins reaches honestly --
    // carries the very bitmap bytes of the complete ACK for a
    // 5-fragment version, and without the total the forwarded
    // decoy ate the genuine ACK at the same TTL. The best TTL
    // lets a strictly better copy re-flood past a deflated
    // forward (see control_frame_is_duplicate). Oldest first,
    // bounded by MAX_SEEN_ACKS.
    seen_acks: VecDeque<(SeenAckKey, i32)>,
    // Fragment return paths for routed ACKs: (packet_id,
    // destination) -> the neighbor that delivered the completing
    // fragment of the first verified reassembly. Bounded by
    // MAX_ACK_BREADCRUMBS, first verified completion wins.
    ack_breadcrumbs: Vec<((String, String), String)>,
    // Packets this node originated: packet_id -> destinations sent
    // to. An ACK signed by one of those destinations ends here,
    // even for a best-effort packet with no tracker entry; the
    // same id signed by a different destination answers another
    // origin's packet and is relayed. Bounded by MAX_SENT_PACKETS.
    sent_packet_ids: Vec<(String, Vec<String>)>,
    // Fragmented packets completed and delivered here:
    // (packet_id, total) -> SHA-256 of each chunk, in index order,
    // so a late duplicate fragment draws a full ACK only when its
    // chunk really is a chunk of the completed packet. Bounded by
    // MAX_COMPLETED_FRAGMENTS.
    completed_fragments: CompletedFragments,
    // Last partial bitmap ACKed per (packet_id, total), so a
    // duplicate fragment does not trigger a repeat ACK. Bounded
    // by max_last_ack_sent and dropped on completion.
    last_ack_sent: Vec<((String, usize), BTreeSet<usize>)>,
    // Verified fragmented unicast packets this node relayed,
    // oldest first, bounded by MAX_RELAY_REPAIR_PACKETS /
    // MAX_RELAY_REPAIR_BYTES and expiring after
    // RELAY_REPAIR_TTL_MS: what lets a relay re-emit a fragment
    // lost on its own downstream transmission when the
    // destination's signed ACKs say it is lacking and the
    // sender's resend arrives. Never holds this node's own
    // packets or broadcasts.
    relay_repair_cache: Vec<RelayRepairEntry>,
    // Distance-vector routes (SPEC section 4.7): destination ->
    // next hop, sequence number, metric. A unicast packet with a
    // known route is sent to its next hop instead of flooded;
    // without a route it floods as before.
    routes: RouteTable,
    // X25519 public keys learned from beacons and rotation
    // announcements, by node_id, least recently learned-or-used
    // first: the automatic E2EE key exchange. A beacon
    // neighbor's key is removed when the neighbor expires; a
    // rotation-only key has no neighbor to expire with, so the
    // table is bounded (see MAX_CONTACT_KEYS).
    contact_keys: Vec<(String, [u8; 32])>,
    // Accepted official keys (raw Ed25519 public keys): their
    // revocations count, and a rotation moves the trust to the
    // new key. Configured out of band, as in Python.
    trusted_official_keys: Vec<[u8; 32]>,
    // Key rotations and revocations this node knows about (SPEC
    // section 4.6): which old addresses moved where, and which
    // keys are dead. A node that never hears a rotation keeps
    // using the old address — which still works, because the
    // rotated node keeps it as an alias (see rotate_identity).
    key_registry: KeyRegistry,
    // True once this node's own identity was revoked (see
    // revoke_self): a revoked node stops sending.
    revoked_self: bool,
    // Addresses this node retired by rotation, kept as delivery
    // aliases so packets addressed to them are still delivered.
    old_node_ids: Vec<String>,
    // Rotations this node already announced (its own history, so
    // it can prove the chain if asked).
    rotation_history: Vec<Rotation>,
    // Rotation/revocation frames already seen, as
    // ((old_node_id, new_node_id), best TTL) / (node_id, best
    // TTL): a copy is a duplicate only at or below the best TTL
    // already forwarded, so a strictly better copy re-floods
    // past a deflated forward (flood deduplication, like ACKs;
    // see control_frame_is_duplicate). Written only once the
    // registry accepts a frame, so a forged copy racing ahead
    // of the genuine one cannot poison the set and eat it.
    seen_rotations: VecDeque<((String, String), i32)>,
    seen_revocations: VecDeque<(String, i32)>,
    // Timestamps (node clock, ms) of the attacker-triggerable
    // control frames actually emitted inside the current
    // sliding window, oldest first: generated ACKs, forwarded
    // ACKs, forwarded rotation/revocation frames and relay
    // repair emissions. One
    // logical frame counts once however it is transported
    // (unicast with a flood fallback is still one). Bounded by
    // control_frame_budget, since an emission past the budget
    // is suppressed and records nothing.
    control_frame_emissions: VecDeque<i64>,
    // Timestamps (node clock, ms) of the triggered route-update
    // frames actually emitted inside the current
    // control_frame_window_ms sliding window, oldest first,
    // and the same record broken down by the destinations those
    // frames named. Written only for a frame that really went
    // out -- a frame suppressed by either bound counts against
    // nobody -- so the first is bounded by
    // triggered_route_budget and the second by construction
    // (at most MAX_ROUTES_PER_UPDATE destinations per emitted
    // frame, each at most TRIGGERED_ROUTE_PER_DESTINATION_CAP
    // times), with expired entries pruned on every triggered
    // round. The periodic advertisement never touches either.
    triggered_route_emissions: VecDeque<i64>,
    triggered_route_destination_emissions: Vec<(String, VecDeque<i64>)>,
}

// Drop every emission timestamp at or before the sliding
// window's cutoff, oldest first: the one window rule the
// control-frame budget and the triggered-route budget (in
// aggregate and per destination) all share, so an emission
// stops counting exactly one window after it went out in every
// one of them. Timestamps are appended in clock order; a clock
// set backwards can leave a newer stamp ahead of an older one,
// which only ever keeps an emission counting longer, never
// lets one out early.
fn prune_emission_window(emissions: &mut VecDeque<i64>, now_ms: i64, window_ms: i64) {
    let cutoff_ms = now_ms.saturating_sub(window_ms);
    while emissions
        .front()
        .is_some_and(|emitted_ms| *emitted_ms <= cutoff_ms)
    {
        emissions.pop_front();
    }
}

impl MeshNode {
    /// A node with a fresh random identity (Ed25519 signing seed
    /// and X25519 encryption seed from the system randomness
    /// source) — or, with the persistence options, the identity
    /// from `options.identity` / `options.identity_path` (loaded,
    /// or generated and saved on first run; an invalid file
    /// errors instead of silently minting a new `node_id`) and
    /// the queue from `options.store` / `options.store_path`.
    /// Without them, identity and queue live in memory only.
    /// Loaded queue packets are retried by the usual triggers (a
    /// new neighbor's beacon, `retry_pending()`); constructing
    /// the node transmits nothing.
    pub fn generate(mut options: NodeOptions) -> NodeResult<MeshNode> {
        MeshNode::validate_options(&options)?;
        let identity_path = options.identity_path.clone();
        let identity = match (options.identity.take(), &identity_path) {
            (Some(identity), _) => identity,
            (None, Some(path)) => load_or_create_identity(path, options.name.clone())
                .map_err(|e| NodeError(e.to_string()))?,
            (None, None) => {
                Identity::generate(options.name.clone()).map_err(|e| NodeError(e.to_string()))?
            }
        };
        MeshNode::build(options, identity, identity_path)
    }

    /// A node from fixed identity seeds: the Ed25519 signing seed
    /// and the X25519 encryption secret. Deterministic, which the
    /// tests use. The queue options still apply (`store` /
    /// `store_path` persist the queue); `identity` /
    /// `identity_path` conflict with the seeds and are an error.
    pub fn from_seeds(
        options: NodeOptions,
        signing_seed: [u8; 32],
        encryption_seed: [u8; 32],
    ) -> NodeResult<MeshNode> {
        MeshNode::validate_options(&options)?;
        if options.identity.is_some() || options.identity_path.is_some() {
            return fail("pass identity/identity_path or seeds, not both");
        }
        let identity = Identity::from_seeds(options.name.clone(), signing_seed, encryption_seed);
        MeshNode::build(options, identity, None)
    }

    fn validate_options(options: &NodeOptions) -> NodeResult<()> {
        for (what, cap) in [
            ("max_neighbors", options.max_neighbors),
            ("max_heard_neighbors", options.max_heard_neighbors),
            ("max_inbox", options.max_inbox),
            ("max_inbox_bytes", options.max_inbox_bytes),
            ("max_pending", options.max_pending),
            ("max_routes", options.max_routes),
            ("max_seen_destinations", options.max_seen_destinations),
            ("max_frame_bytes", options.max_frame_bytes),
            ("max_last_ack_sent", options.max_last_ack_sent),
            ("max_completed_fragments", options.max_completed_fragments),
            ("max_seen_rotations", options.max_seen_rotations),
            ("max_seen_revocations", options.max_seen_revocations),
            ("max_ack_breadcrumbs", options.max_ack_breadcrumbs),
            ("max_sent_packets", options.max_sent_packets),
            ("max_seen_acks", options.max_seen_acks),
            ("max_tracked_packets", options.max_tracked_packets),
            ("max_seen_packets", options.max_seen_packets),
            ("max_rotations", options.max_rotations),
            ("max_revocations", options.max_revocations),
            ("max_contact_keys", options.max_contact_keys),
            ("rate_limit_packets", options.rate_limit_packets),
            (
                "rate_limit_max_tracked_origins",
                options.rate_limit_max_tracked_origins,
            ),
            (
                "reassembly_max_concurrent",
                options.reassembly_max_concurrent,
            ),
            (
                "reassembly_max_total_bytes",
                options.reassembly_max_total_bytes,
            ),
            ("control_frame_budget", options.control_frame_budget),
            ("triggered_route_budget", options.triggered_route_budget),
        ] {
            if cap < 1 {
                return fail(format!("{what} must be a positive integer"));
            }
        }
        // Rate-limiter validation mirrors rmp/limits.py
        // RateLimiter (packets >= 1 and tracked senders >= 1
        // above, window > 0, block >= 0).
        if options.rate_limit_window_ms <= 0 {
            return fail("rate_limit_window_ms must be > 0");
        }
        if options.route_expiry_ms <= 0 {
            return fail("route_expiry_ms must be > 0");
        }
        if options.neighbor_expiry_ms <= 0 {
            return fail("neighbor_expiry_ms must be > 0");
        }
        if options.min_beacon_gap_ms < 0 {
            return fail("min_beacon_gap_ms must not be negative");
        }
        if options.rate_limit_block_ms < 0 {
            return fail("rate_limit_block_ms must be >= 0");
        }
        if options.reassembly_timeout_ms <= 0 {
            return fail("reassembly_timeout_ms must be > 0");
        }
        if options.control_frame_window_ms <= 0 {
            return fail("control_frame_window_ms must be > 0");
        }
        if options.identity.is_some() && options.identity_path.is_some() {
            return fail("pass identity or identity_path, not both");
        }
        if options.store.is_some() && options.store_path.is_some() {
            return fail("pass store or store_path, not both");
        }
        if let Some(identity_path) = &options.identity_path {
            let store_path = options
                .store_path
                .as_deref()
                .or_else(|| options.store.as_ref().and_then(|s| s.path()));
            if let Some(store_path) = store_path {
                if same_file_path(identity_path, store_path) {
                    // One file cannot be both: the store would
                    // quarantine the PEM as corrupt JSON (or
                    // overwrite it on save), and the next start
                    // would silently mint a new identity under a
                    // different node_id.
                    return fail(
                        "identity_path and store_path must be different \
                         files — pointing both at one file would destroy \
                         the identity",
                    );
                }
            }
        }
        if let Some(path) = &options.identity_path {
            if path.as_os_str().is_empty() {
                return fail("identity_path must be a non-empty path");
            }
        }
        if let Some(path) = &options.store_path {
            if path.as_os_str().is_empty() {
                return fail("store_path must be a non-empty path");
            }
        }
        if let Some(max_age) = options.store_max_age_seconds {
            if !(max_age > 0.0) {
                return fail("store_max_age_seconds must be a positive number");
            }
        }
        if options.store.is_some()
            && (options.max_pending != MAX_PENDING_PACKETS
                || options.store_max_age_seconds.is_some())
        {
            return fail(
                "max_pending/store_max_age_seconds belong on the PacketStore passed as store",
            );
        }
        Ok(())
    }

    fn build(
        mut options: NodeOptions,
        mut identity: Identity,
        identity_path: Option<PathBuf>,
    ) -> NodeResult<MeshNode> {
        // The name option wins over the identity's nickname, and
        // the two are kept in sync (the JavaScript node's shape).
        let name = if options.name.is_empty() {
            identity.name.clone()
        } else {
            options.name.clone()
        };
        identity.name = name.clone();
        let node_id = identity.node_id();
        let store = match options.store.take() {
            Some(store) => store,
            None => PacketStore::with_limits(
                options.store_path.take(),
                options
                    .store_max_age_seconds
                    .unwrap_or(DEFAULT_MAX_AGE_SECONDS),
                options.max_pending,
            )
            .map_err(|e| NodeError(e.to_string()))?,
        };
        Ok(MeshNode {
            name,
            routes: RouteTable::new(
                node_id.clone(),
                options.route_expiry_ms,
                options.max_routes,
                options.max_seen_destinations,
            ),
            node_id,
            transmit: None,
            transmit_to: None,
            on_message: None,
            identity,
            identity_path,
            store,
            max_neighbors: options.max_neighbors,
            neighbor_expiry_ms: options.neighbor_expiry_ms,
            min_beacon_gap_ms: options.min_beacon_gap_ms,
            max_heard_neighbors: options.max_heard_neighbors,
            max_inbox: options.max_inbox,
            max_inbox_bytes: options.max_inbox_bytes,
            max_frame_bytes: options.max_frame_bytes,
            max_last_ack_sent: options.max_last_ack_sent,
            max_completed_fragments: options.max_completed_fragments,
            max_seen_rotations: options.max_seen_rotations,
            max_seen_revocations: options.max_seen_revocations,
            max_ack_breadcrumbs: options.max_ack_breadcrumbs,
            max_sent_packets: options.max_sent_packets,
            max_seen_acks: options.max_seen_acks,
            max_tracked_packets: options.max_tracked_packets,
            max_seen_packets: options.max_seen_packets,
            max_contact_keys: options.max_contact_keys,
            rate_limit_packets: options.rate_limit_packets,
            rate_limit_window_ms: options.rate_limit_window_ms,
            rate_limit_block_ms: options.rate_limit_block_ms,
            rate_limit_max_tracked_origins: options.rate_limit_max_tracked_origins,
            reassembly_max_concurrent: options.reassembly_max_concurrent,
            reassembly_max_total_bytes: options.reassembly_max_total_bytes,
            reassembly_timeout_ms: options.reassembly_timeout_ms,
            control_frame_budget: options.control_frame_budget,
            control_frame_window_ms: options.control_frame_window_ms,
            triggered_route_budget: options.triggered_route_budget,
            route_expiry_ms: options.route_expiry_ms,
            now_ms: Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }),
            inbox: VecDeque::new(),
            queued_message_callbacks: VecDeque::new(),
            receive_depth: 0,
            inbox_bytes: 0,
            inbox_dropped: 0,
            official_dropped: 0,
            payment_dropped: 0,
            payment_duplicates: 0,
            delivered_payment_intents: HashSet::new(),
            delivered_payment_intent_order: VecDeque::new(),
            neighbors: Vec::new(),
            heard_neighbors: Vec::new(),
            last_beacon_warning: String::new(),
            beacon_warning_node: None,
            beacon_counter: 0,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            rate: Vec::new(),
            last_accepted_beacon: Vec::new(),
            reassembler: FragmentReassembler::with_limits(
                options.reassembly_max_concurrent,
                options.reassembly_max_total_bytes,
                options.reassembly_timeout_ms,
            ),
            retrying: false,
            ack_tracker: Vec::new(),
            seen_acks: VecDeque::new(),
            ack_breadcrumbs: Vec::new(),
            sent_packet_ids: Vec::new(),
            completed_fragments: Vec::new(),
            last_ack_sent: Vec::new(),
            relay_repair_cache: Vec::new(),
            contact_keys: Vec::new(),
            trusted_official_keys: {
                let mut trusted: Vec<[u8; 32]> = Vec::new();
                for key in &options.trusted_official_keys {
                    if !trusted.contains(key) {
                        trusted.push(*key);
                    }
                }
                trusted
            },
            key_registry: KeyRegistry::new(options.max_rotations, options.max_revocations),
            revoked_self: false,
            old_node_ids: Vec::new(),
            rotation_history: Vec::new(),
            seen_rotations: VecDeque::new(),
            seen_revocations: VecDeque::new(),
            control_frame_emissions: VecDeque::new(),
            triggered_route_emissions: VecDeque::new(),
            triggered_route_destination_emissions: Vec::new(),
        })
    }

    /// Replace the millisecond wall clock (tests inject a fixed or
    /// manually advanced one; beacon timestamps, expiry and the
    /// rate limiter all read it).
    pub fn set_clock(&mut self, now_ms: impl FnMut() -> i64 + 'static) {
        self.now_ms = Box::new(now_ms);
    }

    fn now_ms(&mut self) -> i64 {
        (self.now_ms)()
    }

    // -- identity ------------------------------------------------------

    pub fn signing_pubkey(&self) -> [u8; 32] {
        self.identity.signing_pubkey()
    }

    pub fn encryption_pubkey(&self) -> [u8; 32] {
        self.identity.encryption_pubkey()
    }

    /// This node's current identity (replaced by
    /// `rotate_identity()`; with an `identity_path` the file is
    /// re-saved on rotation, with an identity object the caller
    /// owns saving the current one).
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Where the identity persists, when built with
    /// `NodeOptions::identity_path`.
    pub fn identity_path(&self) -> Option<&Path> {
        self.identity_path.as_deref()
    }

    /// The store-and-forward queue. Direct operations on it use
    /// the store's own clock; the node's queueing and retry use
    /// the node's clock.
    pub fn store(&self) -> &PacketStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut PacketStore {
        &mut self.store
    }

    /// The last store-file save failure, if any. Queue changes
    /// still apply in memory when the file cannot be written —
    /// no store mutation errors for I/O in any implementation,
    /// and the node's send/receive paths return packets and
    /// statuses, not errors — so the failure is surfaced here
    /// instead of vanishing; only a restart would lose the
    /// un-saved queue. Cleared by the next successful save.
    pub fn store_error(&self) -> Option<&str> {
        self.store.last_save_error()
    }

    /// The effective per-origin rate limiter (SPEC section 4.5),
    /// readable as in the JavaScript node: valid packets one
    /// origin may send per `rate_limit_window_ms` before it is
    /// blocked for `rate_limit_block_ms`, tracking at most
    /// `rate_limit_max_tracked_origins` origins.
    pub fn rate_limit_packets(&self) -> usize {
        self.rate_limit_packets
    }

    pub fn rate_limit_window_ms(&self) -> i64 {
        self.rate_limit_window_ms
    }

    pub fn rate_limit_block_ms(&self) -> i64 {
        self.rate_limit_block_ms
    }

    pub fn rate_limit_max_tracked_origins(&self) -> usize {
        self.rate_limit_max_tracked_origins
    }

    /// The effective fragment-reassembly DoS limits (SPEC
    /// section 6.5), readable as in the other nodes: at most
    /// `reassembly_max_concurrent` simultaneous incomplete
    /// reassemblies holding at most
    /// `reassembly_max_total_bytes` bytes in total, each
    /// discarded after `reassembly_timeout_ms` incomplete.
    pub fn reassembly_max_concurrent(&self) -> usize {
        self.reassembly_max_concurrent
    }

    pub fn reassembly_max_total_bytes(&self) -> usize {
        self.reassembly_max_total_bytes
    }

    pub fn reassembly_timeout_ms(&self) -> i64 {
        self.reassembly_timeout_ms
    }

    /// The effective global control-frame emission budget (the
    /// `NodeOptions.control_frame_budget` constructor option),
    /// readable as in the other nodes.
    pub fn control_frame_budget(&self) -> usize {
        self.control_frame_budget
    }

    /// The effective control-frame budget window, in
    /// milliseconds (the `NodeOptions.control_frame_window_ms`
    /// constructor option), readable as in the other nodes.
    pub fn control_frame_window_ms(&self) -> i64 {
        self.control_frame_window_ms
    }

    /// The effective triggered route-update emission budget
    /// (the `NodeOptions.triggered_route_budget` constructor
    /// option), readable as in the other nodes. It slides over
    /// the node's `control_frame_window_ms`; its per-destination
    /// cap (`TRIGGERED_ROUTE_PER_DESTINATION_CAP`) is a fixed
    /// constant, not an option.
    pub fn triggered_route_budget(&self) -> usize {
        self.triggered_route_budget
    }

    /// The effective route expiry, in milliseconds: how long a
    /// route lives without a refresh (the
    /// `NodeOptions.route_expiry_ms` constructor option),
    /// readable as in the other nodes.
    pub fn route_expiry_ms(&self) -> i64 {
        self.route_expiry_ms
    }

    /// The effective neighbor expiry, in milliseconds: how long
    /// a neighbor survives silence (the
    /// `NodeOptions.neighbor_expiry_ms` constructor option),
    /// readable as in the other nodes.
    pub fn neighbor_expiry_ms(&self) -> i64 {
        self.neighbor_expiry_ms
    }

    /// The effective minimum gap, in milliseconds, between two
    /// accepted beacons from the same sender (the beacon rate
    /// limit; 0 disables it) — the
    /// `NodeOptions.min_beacon_gap_ms` constructor option,
    /// readable as in the other nodes.
    pub fn min_beacon_gap_ms(&self) -> i64 {
        self.min_beacon_gap_ms
    }

    /// The effective dedup/remember table caps, readable as in
    /// the other nodes.
    pub fn max_completed_fragments(&self) -> usize {
        self.max_completed_fragments
    }

    pub fn max_seen_rotations(&self) -> usize {
        self.max_seen_rotations
    }

    pub fn max_seen_revocations(&self) -> usize {
        self.max_seen_revocations
    }

    pub fn max_ack_breadcrumbs(&self) -> usize {
        self.max_ack_breadcrumbs
    }

    pub fn max_sent_packets(&self) -> usize {
        self.max_sent_packets
    }

    pub fn max_seen_acks(&self) -> usize {
        self.max_seen_acks
    }

    /// Reliable sends tracked at once (the
    /// `NodeOptions.max_tracked_packets` constructor option),
    /// readable as in the other nodes.
    pub fn max_tracked_packets(&self) -> usize {
        self.max_tracked_packets
    }

    /// Deduplication table cap (the
    /// `NodeOptions.max_seen_packets` constructor option),
    /// readable as in the other nodes.
    pub fn max_seen_packets(&self) -> usize {
        self.max_seen_packets
    }

    pub fn short_id(&self) -> &str {
        &self.node_id[..8]
    }

    /// Follow the rotation chain from `node_id` to the current
    /// address (SPEC section 4.6). Returns `node_id` unchanged
    /// when no rotation is known — including for the broadcast
    /// destination `"*"`.
    pub fn resolve(&self, node_id: &str) -> String {
        self.key_registry.resolve(node_id)
    }

    /// The `node_id` `old_node_id` rotated to, or `None` when
    /// unknown.
    pub fn rotation_for(&self, old_node_id: &str) -> Option<&str> {
        self.key_registry.rotation_for(old_node_id)
    }

    /// True when `node_id` is dead here: signed revocation,
    /// local block, or it rotated into a revoked id.
    pub fn is_revoked(&self, node_id: &str) -> bool {
        self.key_registry.is_revoked(node_id)
    }

    /// The revocation that killed `node_id`, or `None` (a local
    /// block has none).
    pub fn revocation_for(&self, node_id: &str) -> Option<&Revocation> {
        self.key_registry.revocation_for(node_id)
    }

    /// The key registry itself (rotations, revocations, local
    /// blocks this node has accepted).
    pub fn key_registry(&self) -> &KeyRegistry {
        &self.key_registry
    }

    /// True once this node's own identity was revoked: it stops
    /// sending, and there is no un-revoke.
    pub fn is_revoked_self(&self) -> bool {
        self.revoked_self
    }

    /// Addresses this node retired by rotation, kept as delivery
    /// aliases.
    pub fn old_node_ids(&self) -> &[String] {
        &self.old_node_ids
    }

    /// Rotations this node already announced, oldest first.
    pub fn rotation_history(&self) -> &[Rotation] {
        &self.rotation_history
    }

    /// Trust an official key (raw Ed25519 public key), configured
    /// out of band as in Python: its revocations count here, and
    /// if it rotates, the trust moves to the new key when the
    /// announcement arrives.
    pub fn trust_official_key(&mut self, pubkey: [u8; 32]) {
        if !self.trusted_official_keys.contains(&pubkey) {
            self.trusted_official_keys.push(pubkey);
        }
    }

    /// Stop trusting an official key locally.
    pub fn remove_trusted_official_key(&mut self, pubkey: &[u8; 32]) {
        self.trusted_official_keys.retain(|key| key != pubkey);
    }

    pub fn trusted_official_keys(&self) -> &[[u8; 32]] {
        &self.trusted_official_keys
    }

    pub fn is_trusted_official(&self, pubkey: &[u8; 32]) -> bool {
        self.trusted_official_keys.contains(pubkey)
    }

    // Charge one attacker-triggerable control-frame emission
    // (a generated ACK, a forwarded ACK, a forwarded
    // rotation/revocation frame, or a relay repair emission) to
    // the global budget: true
    // when the sliding window still has room, and the emission
    // is recorded; false when the budget is exhausted, and
    // nothing is recorded, so the caller suppresses the frame
    // and leaves no dedup/last-ACK state that would block a
    // later retry. Only actual emissions are charged — callers
    // check this only once the frame is known to be emittable
    // (encoded, inside the frame cap, TTL not spent), and one
    // logical frame is charged once however it is transported
    // (unicast with a flood fallback is still one). Own
    // originated rotation/revocation frames, beacons, route
    // updates and ordinary packets/fragments never come through
    // here (a triggered route update is charged to its own
    // budget instead -- see advertise_triggered_entries -- and
    // the periodic advertisement to none); a relay repair
    // emission does, since a replayed fragment can trigger it.
    fn consume_control_frame_budget(&mut self) -> bool {
        let now_ms = self.now_ms();
        prune_emission_window(
            &mut self.control_frame_emissions,
            now_ms,
            self.control_frame_window_ms,
        );
        if self.control_frame_emissions.len() >= self.control_frame_budget {
            return false;
        }
        self.control_frame_emissions.push_back(now_ms);
        true
    }

    // Broadcast one rotation/revocation frame through the
    // transmit callback, unless it exceeds the frame cap (a
    // transport that cannot carry it would refuse it; both
    // frames fit a 200-byte LoRa frame by construction). This
    // is the own-originated path (rotate_identity/revoke_*),
    // which the control-frame budget does not charge; the
    // forwarded path in handle_rotation/handle_revocation
    // charges the budget before transmitting.
    fn transmit_key_frame(&mut self, frame: &[u8]) {
        if frame.len() <= self.max_frame_bytes {
            self.transmit_frame(frame);
        }
    }

    // Control-frame flood deduplication, better-TTL aware (the
    // same exception packets already have in the router). A
    // rotation/revocation/ACK TTL is unsigned and capped at 5,
    // decreased by forwarders, so anyone who heard a genuine
    // frame can re-emit its exact signed fields deflated but
    // not spent -- TTL 2, say -- and a long honest detour
    // delivers such a copy too. Marking that copy simply seen
    // made the later healthy TTL-5 exact copy read as a
    // duplicate, so nodes beyond the next hop never got the
    // frame. Instead each seen entry carries the best
    // (highest) TTL at which the frame was forwarded or
    // remembered, and a copy is a duplicate only at or below
    // that best. A strictly higher-TTL copy falls through the
    // handler's normal path -- registry apply and the
    // exact-signed-fields match for rotations/revocations,
    // signature verification for ACKs -- so a better TTL never
    // forwards a frame that fails those checks. The bounded
    // price is at most 4 forwards per frame per node (the TTL
    // 2, 3, 4, 5 staircase), each charged to the control-frame
    // budget; inflating a copy to 5 in one shot was already
    // possible before this exception.
    fn control_frame_is_duplicate<K: PartialEq>(
        seen: &VecDeque<(K, i32)>,
        key: &K,
        ttl: i32,
    ) -> bool {
        seen.iter()
            .find(|(known, _)| known == key)
            .is_some_and(|(_, best)| ttl <= *best)
    }

    // Store or raise one seen entry's best TTL. Updating an
    // existing entry does NOT refresh its eviction order: the
    // entry keeps its original place, so replaying a frame at
    // ever-better TTLs cannot keep it alive past the bound.
    fn remember_control_frame<K: PartialEq>(
        seen: &mut VecDeque<(K, i32)>,
        key: K,
        ttl: i32,
        max_entries: usize,
    ) {
        if let Some((_, best)) = seen.iter_mut().find(|(known, _)| *known == key) {
            *best = (*best).max(ttl);
            return;
        }
        seen.push_back((key, ttl));
        while seen.len() > max_entries {
            seen.pop_front();
        }
    }

    fn remember_seen_rotation(&mut self, key: (String, String), ttl: i32) {
        Self::remember_control_frame(
            &mut self.seen_rotations,
            key,
            ttl,
            self.max_seen_rotations,
        );
    }

    fn remember_seen_revocation(&mut self, node_id: String, ttl: i32) {
        Self::remember_control_frame(
            &mut self.seen_revocations,
            node_id,
            ttl,
            self.max_seen_revocations,
        );
    }

    /// Retire this node's key and move to a fresh one (SPEC
    /// section 4.6). Generates a new Ed25519+X25519 identity,
    /// announces the move — signed with the OLD key, so anyone
    /// can verify the old owner authorized it, and carrying the
    /// new X25519 key so peers encrypt to it at once — floods
    /// the announcement, and switches to the new key. The old
    /// address stays valid as a delivery alias, so packets
    /// addressed to it are still delivered, and the beacon
    /// counter and the own route sequence number restart at 1
    /// (the new identity announces itself like a restarted node,
    /// and is a new route origin). The old encryption secret is
    /// dropped with the old identity, as in Python: a packet
    /// encrypted to the old key and addressed to the retired
    /// address is delivered but no longer readable here. With an
    /// `identity_path`, the new identity is saved over the file
    /// before the announcement goes out, so a restart comes back
    /// as the current address (the alias itself is not persisted,
    /// as in the reference); a save failure errors with the
    /// rotation applied locally but not yet announced, as in the
    /// JavaScript node. Returns the announcement that was
    /// broadcast.
    pub fn rotate_identity(&mut self) -> NodeResult<Rotation> {
        if self.revoked_self {
            return fail("cannot rotate a revoked identity");
        }
        // A rotation to the same key is not a rotation; regenerate
        // in the astronomically unlikely case the fresh seed
        // reproduces the current key.
        let new_identity = loop {
            let identity =
                Identity::generate(self.name.clone()).map_err(|e| NodeError(e.to_string()))?;
            if identity.signing_pubkey() != self.identity.signing_pubkey() {
                break identity;
            }
        };
        let now_ms = self.now_ms();
        let mut announcement = Rotation {
            old_node_id: self.node_id.clone(),
            new_node_id: new_identity.node_id(),
            old_pubkey: self.identity.signing_pubkey().to_vec(),
            new_pubkey: new_identity.signing_pubkey().to_vec(),
            new_enc_pubkey: new_identity.encryption_pubkey().to_vec(),
            timestamp_us: now_ms as i128 * 1000,
            ttl: MAX_KEY_FRAME_TTL,
            signature: vec![0u8; 64],
        };
        let signing_bytes = announcement
            .signing_bytes()
            .map_err(|e| NodeError(e.to_string()))?;
        announcement.signature = self.identity.sign(&signing_bytes).to_vec();
        if self.key_registry.apply_rotation(&announcement, now_ms) != RotationOutcome::Applied {
            return fail("own rotation was rejected by the registry");
        }
        let old_node_id = announcement.old_node_id.clone();
        let new_node_id = announcement.new_node_id.clone();
        if !self.old_node_ids.contains(&old_node_id) {
            self.old_node_ids.push(old_node_id.clone());
        }
        // The retired address is still this node, never a neighbor.
        self.neighbors.retain(|info| info.node_id != old_node_id);
        self.heard_neighbors.retain(|(id, _)| id != &old_node_id);
        self.contact_keys.retain(|(id, _)| id != &old_node_id);
        self.identity = new_identity;
        self.node_id = new_node_id.clone();
        // The route table moves to the new address too: updates
        // about the old address are still ignored as self-routes.
        self.routes.reidentify(new_node_id);
        // With an identity_path, the file must name the CURRENT
        // identity: saved before the announcement goes out, so a
        // restart after a crash here comes back as the new
        // address (peers that missed the announcement still reach
        // the retired one only while this process keeps it as an
        // alias — the alias itself is not persisted, as in the
        // reference). A save failure errors with the rotation
        // applied locally but not yet announced; the caller
        // decides whether to retry the announcement by
        // re-beaconing from the new identity.
        if let Some(path) = self.identity_path.clone() {
            self.identity
                .save(&path)
                .map_err(|e| NodeError(e.to_string()))?;
        }
        self.beacon_counter = 0;
        self.rotation_history.push(announcement.clone());
        // Originated here at the frame's own TTL (the cap), so a
        // copy coming back through the flood never re-forwards.
        self.remember_seen_rotation(
            (
                announcement.old_node_id.clone(),
                announcement.new_node_id.clone(),
            ),
            announcement.ttl,
        );
        let frame = encode_rotation(&announcement).map_err(|e| NodeError(e.to_string()))?;
        self.transmit_key_frame(&frame);
        Ok(announcement)
    }

    // Build and sign a revocation of `revoked_pubkey` with this
    // node's key (self-revocation when it is the node's own key,
    // an official revocation otherwise). The reason is truncated
    // to MAX_REASON_LEN characters, and further (whole
    // characters only) until the encoded frame fits
    // MAX_REVOCATION_BYTES: 32 multibyte characters are up to
    // 128 bytes of reason and would push the frame past the
    // 200-byte LoRa cap receivers now enforce (SPEC 6.3), so a
    // sender must never emit a revocation its peers reject.
    fn create_revocation(
        &mut self,
        revoked_pubkey: [u8; 32],
        reason: &str,
    ) -> NodeResult<Revocation> {
        let now_ms = self.now_ms();
        let mut revocation = Revocation {
            node_id: node_id_from_public_key(&revoked_pubkey),
            pubkey: revoked_pubkey.to_vec(),
            revoker_pubkey: self.identity.signing_pubkey().to_vec(),
            reason: reason.chars().take(MAX_REASON_LEN).collect(),
            timestamp_us: now_ms as i128 * 1000,
            ttl: MAX_KEY_FRAME_TTL,
            signature: vec![0u8; 64],
        };
        // The dummy signature has the real signature's length,
        // so the encoded size measured here is the size signed
        // below; truncation happens before signing because the
        // reason is signed content.
        while encode_revocation(&revocation)
            .map_or(false, |frame| frame.len() > MAX_REVOCATION_BYTES)
        {
            revocation.reason.pop();
        }
        let signing_bytes = revocation
            .signing_bytes()
            .map_err(|e| NodeError(e.to_string()))?;
        revocation.signature = self.identity.sign(&signing_bytes).to_vec();
        Ok(revocation)
    }

    /// Revoke this node's own key (SPEC section 4.6). Broadcasts
    /// a self-signed revocation ("this key must stop working")
    /// and stops sending: after this, `send_text` and friends
    /// refuse, and other nodes drop this node's packets. A
    /// revocation is permanent — there is no un-revoke. Returns
    /// the revocation that was broadcast.
    pub fn revoke_self(&mut self, reason: &str) -> NodeResult<Revocation> {
        if self.revoked_self {
            return fail("identity already revoked");
        }
        let revocation = self.create_revocation(self.identity.signing_pubkey(), reason)?;
        let now_ms = self.now_ms();
        if self.key_registry.apply_revocation(&revocation, &[], now_ms)
            != RevocationOutcome::Applied
        {
            return fail("own revocation was rejected by the registry");
        }
        self.trusted_official_keys
            .retain(|key| key != &self.identity.signing_pubkey());
        self.revoked_self = true;
        // Originated here at the frame's own TTL (the cap), so a
        // copy coming back through the flood never re-forwards.
        self.remember_seen_revocation(revocation.node_id.clone(), revocation.ttl);
        let frame = encode_revocation(&revocation).map_err(|e| NodeError(e.to_string()))?;
        self.transmit_key_frame(&frame);
        Ok(revocation)
    }

    /// Revoke another node's key as an official key (SPEC
    /// section 4.6): sign a revocation of `revoked_pubkey` with
    /// this node's key, apply it here (this node is the
    /// authority originating it, so its own key counts as
    /// trusted for this application), drop the node locally,
    /// and flood the frame. Peers apply it only where this
    /// node's key is a trusted official key — elsewhere it is
    /// an untrusted revoker's frame and is ignored. The Python
    /// reference creates such a frame with
    /// `Revocation.create(official.identity, victim_pubkey)`;
    /// this is the same origination on the node, with the
    /// broadcast the Python caller does by hand. Revoking this
    /// node's own key is `revoke_self`.
    pub fn revoke_other(
        &mut self,
        revoked_pubkey: [u8; 32],
        reason: &str,
    ) -> NodeResult<Revocation> {
        if revoked_pubkey == self.identity.signing_pubkey() {
            return self.revoke_self(reason);
        }
        if self.revoked_self {
            return fail("cannot send: this identity was revoked");
        }
        let revocation = self.create_revocation(revoked_pubkey, reason)?;
        let now_ms = self.now_ms();
        let mut trusted = self.trusted_official_keys.clone();
        if !trusted.contains(&self.identity.signing_pubkey()) {
            trusted.push(self.identity.signing_pubkey());
        }
        let outcome = self
            .key_registry
            .apply_revocation(&revocation, &trusted, now_ms);
        match outcome {
            RevocationOutcome::Applied => {
                self.drop_revoked_node(&revocation.node_id, &revoked_pubkey);
            }
            RevocationOutcome::Duplicate => {}
            _ => return fail("own revocation was rejected by the registry"),
        }
        // Originated here at the frame's own TTL (the cap), so a
        // copy coming back through the flood never re-forwards.
        self.remember_seen_revocation(revocation.node_id.clone(), revocation.ttl);
        let frame = encode_revocation(&revocation).map_err(|e| NodeError(e.to_string()))?;
        self.transmit_key_frame(&frame);
        Ok(revocation)
    }

    // Forget a revoked (or locally blocked) node here: neighbor
    // entry, learned key, routes via it, and any official trust
    // in its key. Routes via it are dropped silently — the
    // revocation itself already floods, and the next periodic
    // advertisement simply omits them.
    fn drop_revoked_node(&mut self, node_id: &str, pubkey: &[u8; 32]) {
        self.neighbors.retain(|info| info.node_id != node_id);
        self.heard_neighbors.retain(|(id, _)| id != node_id);
        self.contact_keys.retain(|(id, _)| id != node_id);
        self.routes.remove_via(node_id);
        self.trusted_official_keys.retain(|key| key != pubkey);
    }

    /// Block `node_id` on this node only (SPEC section 4.6). A
    /// local trust decision — no signature, no broadcast: this
    /// node drops the node's packets and forgets it as a
    /// neighbor, but nobody else is told. Returns true when
    /// newly blocked.
    pub fn revoke_local(&mut self, node_id: &str, reason: &str) -> bool {
        let blocked = self.key_registry.revoke_local(node_id, reason);
        if blocked {
            self.neighbors.retain(|info| info.node_id != node_id);
            self.heard_neighbors.retain(|(id, _)| id != node_id);
            self.contact_keys.retain(|(id, _)| id != node_id);
            // Routes via the blocked node are dropped silently
            // (a local decision: no retraction is advertised).
            self.routes.remove_via(node_id);
        }
        blocked
    }

    pub fn inbox(&self) -> &VecDeque<InboxEntry> {
        &self.inbox
    }

    pub fn inbox_dropped(&self) -> usize {
        self.inbox_dropped
    }

    /// Total encoded size of the packets currently kept in the
    /// inbox, bounded by the `max_inbox_bytes` option (see
    /// `MAX_INBOX_BYTES`). A single just-delivered packet larger
    /// than a tiny configured cap is kept, so this can exceed
    /// the cap while the inbox holds only that packet.
    pub fn inbox_bytes(&self) -> usize {
        self.inbox_bytes
    }

    /// Official announcements dropped at local delivery because
    /// the signing key is not trusted here (SPEC section 9).
    pub fn official_dropped(&self) -> usize {
        self.official_dropped
    }

    /// Payment intents dropped at local delivery because the
    /// intent itself did not verify (SPEC section 8; see
    /// `send_payment_intent`). A delivered intent is a signed
    /// promise only — not money, settlement, or proof of balance.
    pub fn payment_dropped(&self) -> usize {
        self.payment_dropped
    }

    /// Authentic payment intents not delivered again because the
    /// same (payer, intent_id) was already delivered here — a
    /// replay of the same signed promise, possibly rewrapped in
    /// a fresh packet, is not a second promise.
    pub fn payment_duplicates(&self) -> usize {
        self.payment_duplicates
    }

    pub fn neighbors(&self) -> &[Neighbor] {
        &self.neighbors
    }

    /// Node ids heard from directly by packet alone (no accepted
    /// beacon yet), sorted. Expired entries are pruned first, as
    /// in the JavaScript node's `heardNeighbors`, so a sender
    /// silent past the horizon is never listed as current. Beacon
    /// neighbors are not listed here; they are in `neighbors()`.
    pub fn heard_neighbors(&mut self) -> Vec<String> {
        self.prune_neighbors();
        let mut ids: Vec<String> = self
            .heard_neighbors
            .iter()
            .map(|(node_id, _)| node_id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// The clock-skew warning from the last future-dated beacon
    /// rejected here (empty when none stands): the neighbor whose
    /// clock is far ahead never appears as a neighbor, and this
    /// names the skew and the fix. Clears when that neighbor's
    /// beacon is accepted again.
    pub fn last_beacon_warning(&self) -> &str {
        &self.last_beacon_warning
    }

    /// Snapshot of the store-and-forward queue, oldest first.
    /// Reading prunes expired entries (and rewrites the store
    /// file when it does), as the reference's `len()` does.
    pub fn pending(&mut self) -> Vec<PendingEntry> {
        let now_seconds = self.now_ms() as f64 / 1000.0;
        self.store
            .snapshot_at(now_seconds)
            .into_iter()
            .map(|packet| PendingEntry {
                relay: packet.origin != self.node_id && !self.old_node_ids.contains(&packet.origin),
                packet,
            })
            .collect()
    }

    /// Queued packets evicted to make room (oldest first) since
    /// this node was created. Expiry does not count here.
    pub fn pending_dropped(&self) -> usize {
        self.store.evicted
    }

    /// True while `packet_id` sits in this node's
    /// store-and-forward queue as this node's own packet: the
    /// send reached nobody, so it has NOT left this node yet and
    /// will be retried when a neighbor appears. Another origin's
    /// stored packet reusing the id is not this send
    /// (`rmp/node.py` `is_queued`). Like the reference's
    /// `contains`, this does not prune expired entries first.
    pub fn is_queued(&self, packet_id: &str) -> bool {
        self.store.contains(packet_id, Some(&self.node_id))
    }

    /// All live routes, sorted by destination (expired routes are
    /// pruned first, silently — no retraction).
    pub fn routes(&mut self) -> Vec<Route> {
        let now_ms = self.now_ms();
        self.routes.all_routes(now_ms)
    }

    /// The live route to `destination`, or `None` when unknown,
    /// expired, or the destination is this node itself. The
    /// destination follows the rotation chain first (SPEC
    /// section 4.6): a retired address uses the route to the
    /// current one.
    pub fn route_to(&mut self, destination: &str) -> Option<Route> {
        let destination = self.key_registry.resolve(destination);
        if destination == self.node_id
            || destination == BROADCAST_DESTINATION
            || self.old_node_ids.contains(&destination)
        {
            return None;
        }
        let now_ms = self.now_ms();
        self.routes.lookup(&destination, now_ms)
    }

    /// This node's router sequence number (advertised with its own
    /// route at metric 0).
    pub fn own_seqno(&self) -> i64 {
        self.routes.own_seqno()
    }

    /// The fraction of `node_id`'s beacons received over the last
    /// `LINK_QUALITY_WINDOW` expected beacons (1.0 = every beacon
    /// arrived), or `None` when the neighbor is unknown. A fresh
    /// neighbor measures 1.0: a new link is assumed good until
    /// proven otherwise.
    pub fn link_quality(&self, node_id: &str) -> Option<f64> {
        let neighbor = self.neighbors.iter().find(|n| n.node_id == node_id)?;
        if neighbor.reception.is_empty() {
            return None;
        }
        let received = neighbor.reception.iter().filter(|seen| **seen).count();
        Some(received as f64 / neighbor.reception.len() as f64)
    }

    // -- transport -----------------------------------------------------

    // Broadcast one frame through the caller's transmit callback.
    // Returns how many neighbors it reached; no callback reaches 0.
    // The callback is taken out while it runs, so a callback that
    // somehow re-enters this node cannot transmit recursively.
    fn transmit_frame(&mut self, frame: &[u8]) -> usize {
        match self.transmit.take() {
            Some(mut transmit) => {
                // A panic in the caller's transport propagates
                // unchanged, but the callback is put back first:
                // taken out for the call and never restored, one
                // transport panic would silently uninstall the
                // transport for the rest of the node's life, where
                // the Python node's attribute survives the same
                // exception. The frame that panicked is honestly
                // lost -- nothing here retries it.
                let outcome = catch_unwind(AssertUnwindSafe(|| transmit(frame)));
                self.transmit = Some(transmit);
                match outcome {
                    Ok(reached) => reached,
                    Err(panic) => resume_unwind(panic),
                }
            }
            None => 0,
        }
    }

    // Send one frame to a single named neighbor through the
    // caller's directed callback. No callback refuses, exactly
    // like a neighbor out of range: the caller floods instead.
    fn transmit_frame_to(&mut self, target: &str, frame: &[u8]) -> bool {
        match self.transmit_to.take() {
            Some(mut transmit_to) => {
                // Restored before a transport panic resumes, as in
                // `transmit_frame`.
                let outcome =
                    catch_unwind(AssertUnwindSafe(|| transmit_to(target, frame)));
                self.transmit_to = Some(transmit_to);
                match outcome {
                    Ok(handed) => handed,
                    Err(panic) => resume_unwind(panic),
                }
            }
            None => false,
        }
    }

    // The route to use for `packet`, or None when it must flood:
    // broadcasts and packets for this node never route, and the
    // next hop must be a current (unexpired) neighbor.
    fn route_for(&mut self, packet: &Packet) -> Option<Route> {
        // The destination follows the rotation chain first (SPEC
        // section 4.6): a packet to a retired address uses the
        // route to the current one. The packet itself keeps its
        // original destination; the alias delivers it there.
        let destination = self.key_registry.resolve(&packet.destination);
        if destination == BROADCAST_DESTINATION
            || destination == self.node_id
            || self.old_node_ids.contains(&destination)
        {
            return None;
        }
        let now_ms = self.now_ms();
        let route = self.routes.lookup(&destination, now_ms)?;
        let neighbor_current = self.neighbors.iter().any(|info| {
            info.node_id == route.next_hop
                && now_ms - info.last_seen_ms <= self.neighbor_expiry_ms
        });
        if neighbor_current {
            Some(route)
        } else {
            None
        }
    }

    // Transmit only the selected fragments of `packet`, mirroring
    // rmp/node.py Node._transmit_fragments: when a route to the
    // destination is known and a directed callback exists, each
    // fragment is unicast to the next hop; a fragment whose next
    // hop refuses falls back to flooding the same fragment
    // unchanged — the TTL version is authenticated by the hash
    // chain, so a dead route cannot restart it and the flooded
    // copy carries exactly the hops the packet honestly has
    // left. Without a route the fragments flood. Returns the
    // largest number of neighbors any one fragment reached
    // (0 = every fragment reached nobody), which is what the
    // store-and-forward decision reads.
    fn transmit_fragments(
        &mut self,
        packet: &Packet,
        fragments: &[Vec<u8>],
        indices: &[usize],
    ) -> usize {
        let route = if self.transmit_to.is_some() {
            self.route_for(packet)
        } else {
            None
        };
        let mut reached = 0;
        for &index in indices {
            let fragment = &fragments[index];
            if let Some(route) = &route {
                if self.transmit_frame_to(&route.next_hop, fragment) {
                    reached = reached.max(1);
                    continue;
                }
                // Next hop unreachable: flood this fragment as-is,
                // TTL version and proof unchanged.
                reached = reached.max(self.transmit_frame(fragment));
            } else {
                reached = reached.max(self.transmit_frame(fragment));
            }
        }
        reached
    }

    // Whether `packet` can be fragmented at all: the fragment
    // header carries the packet_id and destination as raw bytes,
    // so both must be in canonical hex form (the same condition
    // under which encode_packet chooses CBOR).
    fn fragmentable(packet: &Packet) -> bool {
        lower_hex(&packet.packet_id, 32)
            && (packet.destination == BROADCAST_DESTINATION || lower_hex(&packet.destination, 64))
    }

    // `Some(reached)` for a packet a frame could carry, `None`
    // for one no receiver could ever accept from this node: no
    // spelling carries it whole, or the faithful spelling is past
    // the receiver cap (`MAX_PACKET_BYTES` -- a pre-cap queue
    // packet, or a literal-UTF-8 JSON packet whose canonical
    // re-spelling grows past the cap while its compact form drops
    // signed content). The distinction is the callers' honesty: a
    // packet that reached nobody is stored for the next neighbor,
    // an undeliverable one is dropped by name instead of retried
    // until expiry or handed whole to a transport whose byte
    // count would read as a neighbor reached. Nothing is
    // transmitted on `None`, partial or otherwise.
    fn transmit_packet(&mut self, packet: &Packet) -> Option<usize> {
        let frame = encode_packet(packet)?;
        if frame.len() > MAX_PACKET_BYTES {
            return None;
        }
        // Fragmentation (SPEC section 6.5): a packet that does not
        // fit the frame cap goes as fragments carrying the
        // destination and this packet version's TTL — for
        // origination, relay (a relay that reassembled a long
        // packet re-fragments the forwarded copy, whose TTL is
        // already decremented) and store-and-forward retries
        // alike, because the decision lives in the transmit path.
        // With the default unbounded cap this never triggers. A
        // packet that cannot be fragmented (non-canonical id or
        // destination, or more than 128 fragments) goes whole:
        // the caller's transport decides what to do with an
        // frame past the frame cap -- still inside the receiver
        // cap above -- as it did before fragmentation existed.
        if needs_fragmentation(&frame, self.max_frame_bytes) && Self::fragmentable(packet) {
            let destination = if packet.destination == BROADCAST_DESTINATION {
                None
            } else {
                Some(packet.destination.as_str())
            };
            if let Ok(fragments) = fragment_bytes(
                &frame,
                &packet.packet_id,
                self.max_frame_bytes,
                destination,
                Some(packet.ttl),
            ) {
                let indices: Vec<usize> = (0..fragments.len()).collect();
                return Some(self.transmit_fragments(packet, &fragments, &indices));
            }
        }
        // Distance-vector routing (SPEC section 4.7): a unicast
        // packet with a known route goes directly to its next hop
        // (one transmission per hop) instead of flooded — for
        // origination, relay and store-and-forward retries alike,
        // because the decision lives in the transmit path.
        // Broadcasts, SOS and packets with no known route flood.
        if self.transmit_to.is_some() {
            if let Some(route) = self.route_for(packet) {
                if self.transmit_frame_to(&route.next_hop, &frame) {
                    return Some(1); // handed to the next hop
                }
                // The next hop refused (out of range, offline, frame
                // lost): fall back to flooding the same packet
                // unchanged. The TTL is authenticated by the hash
                // chain, so hops spent walking toward a dead next
                // hop honestly count against the flood that routes
                // around it — no relay can restart the TTL.
                return Some(self.transmit_frame(&frame));
            }
        }
        Some(self.transmit_frame(&frame))
    }

    // -- presence beacons (SPEC section 4.4) ---------------------------

    /// Announce this node to direct neighbors: a signed beacon with
    /// this node's X25519 public key. Beacons are presence, not
    /// messages: never queued, never relayed. Returns the frame.
    pub fn send_beacon(&mut self) -> NodeResult<Vec<u8>> {
        if self.revoked_self {
            return fail("cannot beacon: this identity was revoked");
        }
        self.prune_neighbors();
        // A counter that would pass the positive-int32 cap resets
        // to 1 instead of wrapping or emitting a frame every peer
        // drops: receivers already accept a lower counter with a
        // newer signed timestamp as a restart, so this is a
        // defined path, not new semantics. Unreachable honestly
        // (millennia of beacon rounds), guarded anyway — the
        // comparison also covers any state past the cap, so the
        // increment itself can never overflow.
        self.beacon_counter = if self.beacon_counter >= MAX_WIRE_COUNTER as u64 {
            1
        } else {
            self.beacon_counter + 1
        };
        let mut beacon = Beacon {
            node_id: self.node_id.clone(),
            signing_pubkey: self.identity.signing_pubkey().to_vec(),
            encryption_pubkey: self.identity.encryption_pubkey().to_vec(),
            counter: self.beacon_counter as i128,
            timestamp_us: self.now_ms() as i128 * 1000,
            name: self.name.chars().take(MAX_BEACON_NAME_LEN).collect(),
            signature: vec![0u8; 64],
        };
        // Truncate the name further (whole characters only)
        // until the encoded frame fits MAX_BEACON_BYTES: 32
        // multibyte characters are up to 128 bytes of name and
        // would push the frame past the 200-byte LoRa cap
        // receivers now enforce (SPEC 6.3), so a sender must
        // never emit a beacon its peers reject. The dummy
        // signature has the real signature's length, so the
        // size measured here is the size signed below, and the
        // truncation happens before signing because the name
        // is signed content.
        while encode_beacon(&beacon).map_or(false, |frame| frame.len() > MAX_BEACON_BYTES) {
            beacon.name.pop();
        }
        // The signature covers keys 1-6 as canonical CBOR, as in
        // rmp/presence.py Beacon.signing_bytes.
        let signing_bytes = beacon
            .signing_bytes()
            .map_err(|e| NodeError(e.to_string()))?;
        beacon.signature = self.identity.sign(&signing_bytes).to_vec();
        let frame = encode_beacon(&beacon).map_err(|e| NodeError(e.to_string()))?;
        self.transmit_frame(&frame);
        Ok(frame)
    }

    /// Remove neighbors silent for longer than the expiry horizon
    /// (90 s by default), learned keys included. Routes via a
    /// removed neighbor are dropped too, and a one-shot retraction
    /// (metric infinity, the route's own sequence number) is
    /// advertised for each, so downstream nodes drop their copy at
    /// once instead of waiting for expiry. Returns the removed
    /// node_ids.
    pub fn prune_neighbors(&mut self) -> Vec<String> {
        let now_ms = self.now_ms();
        self.prune_neighbors_at(now_ms)
    }

    fn prune_neighbors_at(&mut self, now_ms: i64) -> Vec<String> {
        let neighbor_expiry_ms = self.neighbor_expiry_ms;
        let mut removed = Vec::new();
        self.neighbors.retain(|info| {
            if now_ms - info.last_seen_ms > neighbor_expiry_ms {
                removed.push(info.node_id.clone());
                false
            } else {
                true
            }
        });
        // Packet-heard neighbors expire on the same silence
        // horizon: without this they stayed "current" forever, so
        // the queued-send retry kept treating a long-gone peer as
        // in range (`rmp/node.py` prune_neighbors). Their learned
        // keys and routes go with them, as a beacon neighbor's do.
        self.heard_neighbors.retain(|(node_id, last_heard_ms)| {
            if now_ms - last_heard_ms > neighbor_expiry_ms {
                if !removed.contains(node_id) {
                    removed.push(node_id.clone());
                }
                false
            } else {
                true
            }
        });
        let mut retracted: Vec<(String, i64, i64)> = Vec::new();
        for node_id in &removed {
            // The learned key goes with the neighbor, so automatic
            // encryption stops for a node that is gone. A
            // rotation-only key has no neighbor entry and is not
            // touched here (see MAX_CONTACT_KEYS).
            self.contact_keys.retain(|(id, _)| id != node_id);
            for route in self.routes.remove_via(node_id) {
                retracted.push((route.destination, INFINITY_METRIC, route.seqno));
            }
        }
        if !retracted.is_empty() {
            // Best effort: a retraction that cannot be encoded or
            // reaches nobody still leaves expiry to clean up. The
            // same triggered budget as a neighbor-triggered
            // update charges it -- expiry is time-bounded, but a
            // neighbor can still arrange to vanish with a full
            // table behind it -- and a suppressed retraction
            // leaves the stale downstream copy to route expiry,
            // since the periodic round carries live routes only.
            let _ = self.advertise_triggered_entries(retracted, now_ms);
        }
        removed
    }

    /// The X25519 key learned for `node_id` — from its beacon,
    /// or from its rotation announcement when it moved to this
    /// address — or `None`. Expired neighbors are pruned first,
    /// so a gone neighbor's key is forgotten and automatic
    /// encryption stops for it; a rotation-only key survives
    /// pruning and is bounded by the contact-key cap instead.
    /// The id is not resolved through the rotation chain (as in
    /// Python): after a rotation the old address's key is gone
    /// and the new address's is the one known.
    pub fn known_encryption_key(&mut self, node_id: &str) -> Option<[u8; 32]> {
        self.prune_neighbors();
        self.contact_keys
            .iter()
            .find(|(id, _)| id == node_id)
            .map(|(_, key)| *key)
    }

    // Remember a learned X25519 key (bounded, see
    // MAX_CONTACT_KEYS). Learning a key again — a neighbor's
    // next beacon round — refreshes its place. Past the cap the
    // least recently learned-or-used key that is not a current
    // beacon neighbor's is forgotten first: evicting a neighbor
    // in range would silently downgrade its next message to
    // plaintext, and a rotation flood must not be able to do
    // that. Only when every remembered key belongs to a current
    // neighbor is the oldest of those forgotten; its next
    // beacon re-teaches it.
    fn remember_contact_key(&mut self, node_id: &str, key: [u8; 32]) {
        self.contact_keys.retain(|(id, _)| id != node_id);
        self.contact_keys.push((node_id.to_string(), key));
        while self.contact_keys.len() > self.max_contact_keys {
            let victim = self
                .contact_keys
                .iter()
                .position(|(id, _)| !self.neighbors.iter().any(|info| &info.node_id == id))
                .unwrap_or(0);
            self.contact_keys.remove(victim);
        }
    }

    // The X25519 key to encrypt a message to `destination`
    // with, learned from its beacon or rotation announcement.
    // The destination follows the rotation chain first (SPEC
    // section 4.6): a key learned under the current address
    // encrypts for a message addressed to the retired one.
    // Using a key refreshes its place, so a distant contact
    // this node actually writes to is not the one a rotation
    // flood evicts. `None` when no key is known: the message
    // then travels readable (signed, but not confidential).
    fn encryption_key_for(&mut self, destination: &str) -> Option<[u8; 32]> {
        self.prune_neighbors();
        let resolved = self.key_registry.resolve(destination);
        let pos = self
            .contact_keys
            .iter()
            .position(|(id, _)| id == &resolved)?;
        let (id, key) = self.contact_keys.remove(pos);
        self.contact_keys.push((id, key));
        Some(key)
    }

    fn handle_beacon(&mut self, frame: &[u8]) -> ReceiveStatus {
        let beacon = match decode_beacon(frame) {
            Ok(beacon) => beacon,
            Err(_) => return ReceiveStatus::Invalid,
        };
        // The decoder already holds the counter to positive
        // int32 (MAX_WIRE_COUNTER); the presence entry point
        // checks it again, as the route table does its sequence
        // number.
        if !(1..=MAX_WIRE_COUNTER).contains(&beacon.counter)
            || beacon.timestamp_us <= 0
            || beacon.name.chars().count() > MAX_BEACON_NAME_LEN
        {
            return ReceiveStatus::Invalid;
        }
        // A revoked node stays silent here too: its beacons are
        // ignored, so it cannot rejoin the neighbor table (SPEC
        // section 4.6).
        if self.key_registry.is_revoked(&beacon.node_id) {
            return ReceiveStatus::Beacon;
        }
        if beacon.node_id == self.node_id || self.old_node_ids.contains(&beacon.node_id) {
            return ReceiveStatus::Beacon; // own echo, not a neighbor
        }
        let now_ms = self.now_ms();
        // Rate limit before verification (SPEC 4.4), measured from
        // the last ACCEPTED beacon of the claimed sender. Only an
        // accepted beacon advances that clock (below), so a flood
        // of forgeries naming a victim cannot suppress its genuine
        // beacons.
        if let Some((_, last_accepted)) = self
            .last_accepted_beacon
            .iter()
            .find(|(node_id, _)| node_id == &beacon.node_id)
        {
            if now_ms - last_accepted < self.min_beacon_gap_ms {
                return ReceiveStatus::Invalid;
            }
        }
        if !beacon.verify() {
            return ReceiveStatus::Invalid;
        }
        // Clock-skew guard: a beacon from the far future is not
        // credible. The signature already verified, so this is a
        // real neighbor with a wrong clock, not a forgery: name the
        // skew (`last_beacon_warning`) instead of rejecting silently.
        if beacon.timestamp_us > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) as i128 * 1000 {
            let skew_minutes =
                ((beacon.timestamp_us as f64 / 1_000_000.0 - now_ms as f64 / 1000.0) / 60.0)
                    .round() as i64;
            self.beacon_warning_node = Some(beacon.node_id.clone());
            self.last_beacon_warning = format!(
                "A neighbor's clock is about {skew_minutes} minutes \
                 ahead of this phone's clock, so its beacons are \
                 being rejected and it will not appear as a neighbor. \
                 Set both phones to automatic date and time, then \
                 wait for the next beacon round."
            );
            return ReceiveStatus::Invalid;
        }
        // Freshness guard, the mirror image: a beacon signed
        // more than MAX_BEACON_AGE_MS ago (strictly more;
        // exactly at the bound is accepted) is stale presence —
        // a replayed or long-delayed frame proves the sender
        // was in range then, not that it is now. Checked after
        // signature verification, alongside the future guard
        // above, and it changes nothing: no neighbor entry, no
        // clock-skew warning, and no advance of the
        // accepted-beacon rate-limit clock, so the sender's
        // next fresh beacon is accepted at once.
        if beacon.timestamp_us < now_ms.saturating_sub(MAX_BEACON_AGE_MS) as i128 * 1000 {
            return ReceiveStatus::StaleTimestamp;
        }
        self.prune_neighbors_at(now_ms);
        let existing = self
            .neighbors
            .iter()
            .find(|info| info.node_id == beacon.node_id)
            .map(|info| (info.counter, info.timestamp_us, info.reception.clone()));
        // A beacon signed BEFORE the last accepted one is a
        // replay, whatever its counter: without this, a captured
        // pre-restart frame (high counter, old timestamp) and the
        // post-restart frame (counter 1, newer timestamp)
        // ping-pong — each re-accepted in turn inside the 300 s
        // window — and a ghost neighbor outlives the 90 s expiry.
        // An equal timestamp stays allowed (two beacons can share
        // a millisecond), and the refusal changes nothing: no
        // last_seen refresh, no rate-limiter advance. Honest
        // limits: a genuine clock set backwards waits for the
        // entry to expire, and a withheld frame delivered once,
        // inside the window, still counts.
        if let Some((_, timestamp_us, _)) = &existing {
            if beacon.timestamp_us < *timestamp_us {
                return ReceiveStatus::Invalid;
            }
        }
        // The counter is strictly increasing per node; anything else
        // is a replay of an old frame — with the restart exception
        // (SPEC 4.4): a lower counter with a NEWER signed timestamp
        // was signed after the last accepted beacon, so it is the
        // same node announcing a new incarnation, not a replay. An
        // equal counter is never a restart.
        let restarted = matches!(
            &existing,
            Some((counter, timestamp_us, _))
                if beacon.counter < *counter && beacon.timestamp_us > *timestamp_us
        );
        if let Some((counter, _, _)) = &existing {
            let counter = *counter;
            if beacon.counter <= counter && !restarted {
                return ReceiveStatus::Invalid;
            }
        }
        if existing.is_none() && self.neighbors.len() >= self.max_neighbors {
            return ReceiveStatus::Dropped; // table full: strangers wait, neighbors stay
        }
        // Link-quality measurement: the counter gap since the last
        // accepted beacon is the beacons this link lost. The window
        // keeps the last LINK_QUALITY_WINDOW expected beacons
        // (missed ones first, then this one received); a huge gap
        // only fills the window once. A new or restarted neighbor
        // starts fresh: the old incarnation's misses say nothing
        // about this link now.
        let reception = match &existing {
            Some((counter, _, reception)) if !restarted => {
                let mut reception = reception.clone();
                let missed = (beacon.counter - counter - 1).clamp(0, LINK_QUALITY_WINDOW as i128);
                for _ in 0..missed {
                    reception.push_back(false);
                }
                reception.push_back(true);
                while reception.len() > LINK_QUALITY_WINDOW {
                    reception.pop_front();
                }
                reception
            }
            _ => VecDeque::from([true]),
        };
        let signing_pubkey: [u8; 32] = beacon.signing_pubkey.clone().try_into().unwrap();
        let encryption_pubkey: [u8; 32] = beacon.encryption_pubkey.clone().try_into().unwrap();
        self.neighbors.retain(|info| info.node_id != beacon.node_id);
        self.neighbors.push(Neighbor {
            node_id: beacon.node_id.clone(),
            signing_pubkey,
            encryption_pubkey,
            name: beacon.name.clone(),
            counter: beacon.counter,
            timestamp_us: beacon.timestamp_us,
            last_seen_ms: now_ms,
            reception,
        });
        if self.beacon_warning_node.as_deref() == Some(beacon.node_id.as_str()) {
            self.beacon_warning_node = None;
            self.last_beacon_warning.clear();
        }
        self.remember_contact_key(&beacon.node_id, encryption_pubkey);
        // The beacon table governs this neighbor's expiry now. A
        // sender already known by packet alone is not new: its
        // arrival already triggered the retry (`rmp/node.py`
        // _handle_beacon).
        let was_heard = self
            .heard_neighbors
            .iter()
            .any(|(id, _)| id == &beacon.node_id);
        self.heard_neighbors
            .retain(|(id, _)| id != &beacon.node_id);
        // Accepted: this beacon — and only an accepted one —
        // advances the rate-limiter clock.
        self.last_accepted_beacon
            .retain(|(node_id, _)| node_id != &beacon.node_id);
        self.last_accepted_beacon.push((beacon.node_id, now_ms));
        while self.last_accepted_beacon.len() > MAX_TRACKED_BEACON_SENDERS {
            self.last_accepted_beacon.remove(0);
        }
        // A new neighbor is the first chance to hand over whatever
        // was stored while nobody was in range (flooding: any
        // neighbor can carry it onward).
        if existing.is_none() && !was_heard {
            self.retry_pending();
        }
        ReceiveStatus::Beacon
    }

    // -- distance-vector routing (SPEC section 4.7) --------------------

    /// Advertise the full route table to direct neighbors: this
    /// node's own route (metric 0, its own sequence number) plus
    /// every route it knows, in signed frames of at most
    /// `MAX_ROUTES_PER_UPDATE` entries each, broadcast through
    /// `transmit`. Returns the number of frames sent. Expired
    /// routes are pruned first (silently — no retraction: expiry
    /// is lazy and symmetric, so a retraction would add traffic
    /// for no new information). The caller drives the schedule,
    /// on the same cadence as beacons, so neighbors and routes
    /// expire together. Exempt from the triggered-route budget
    /// by design: nobody else can make this node run its own
    /// schedule, and this round is the safety net that carries
    /// every live route a suppressed triggered update left
    /// behind (a suppressed retraction it cannot repair -- live
    /// routes only -- so that stale copy lives until expiry).
    pub fn advertise_routes(&mut self) -> NodeResult<usize> {
        if self.revoked_self {
            return fail("cannot advertise routes: this identity was revoked");
        }
        let now_ms = self.now_ms();
        self.routes.prune(now_ms);
        let mut entries = vec![(self.node_id.clone(), 0, self.routes.own_seqno())];
        entries.extend(
            self.routes
                .all_routes(now_ms)
                .into_iter()
                .map(|route| (route.destination, route.metric, route.seqno)),
        );
        self.advertise_entries(entries)
    }

    // The triggered path: entries a neighbor's frame (a route
    // new or retracted here) or a neighbor expiry made this node
    // want to advertise, charged to the triggered-route budget
    // in aggregate and per destination. The local table was
    // applied by the caller before this is reached and is never
    // rolled back: only the emission is suppressed. The order
    // matters and is the same in every implementation: entries
    // whose destination already spent its per-destination cap
    // this window are filtered out first, so one flipping
    // destination never takes a frame slot -- or a whole frame
    // -- from the legitimate entries beside it; what remains is
    // chunked exactly as the periodic round chunks it; one
    // aggregate count is reserved per frame that is known to be
    // emittable; and a frame's destinations are recorded only
    // once that frame really went out. A suppressed frame
    // therefore counts against nobody, in either record, and
    // nothing here can block a later round the window allows.
    // Callers name each destination at most once per round (a
    // route frame carries no destination twice, and the table
    // holds one route per destination to retract).
    fn advertise_triggered_entries(
        &mut self,
        entries: Vec<(String, i64, i64)>,
        now_ms: i64,
    ) -> NodeResult<usize> {
        prune_emission_window(
            &mut self.triggered_route_emissions,
            now_ms,
            self.control_frame_window_ms,
        );
        for (_, emissions) in &mut self.triggered_route_destination_emissions {
            prune_emission_window(emissions, now_ms, self.control_frame_window_ms);
        }
        self.triggered_route_destination_emissions
            .retain(|(_, emissions)| !emissions.is_empty());
        let entries: Vec<(String, i64, i64)> = entries
            .into_iter()
            .filter(|(destination, _, _)| {
                self.triggered_route_destination_emissions
                    .iter()
                    .find(|(recorded, _)| recorded == destination)
                    .is_none_or(|(_, emissions)| {
                        emissions.len() < TRIGGERED_ROUTE_PER_DESTINATION_CAP
                    })
            })
            .collect();
        self.emit_route_entries(entries, Some(now_ms))
    }

    // Send (destination, metric, seqno) entries to direct
    // neighbors as signed route-update frames, at most
    // MAX_ROUTES_PER_UPDATE entries per frame (a frame must fit a
    // LoRa frame). Entries are sorted by destination inside each
    // frame, as the Python reference signs and encodes them, so
    // the signature covers the same bytes in both implementations.
    // Returns the number of frames sent; an empty list sends
    // nothing. This is the periodic path: exempt from every
    // emission budget, as advertise_routes declares.
    fn advertise_entries(&mut self, entries: Vec<(String, i64, i64)>) -> NodeResult<usize> {
        self.emit_route_entries(entries, None)
    }

    // The one chunk/sign/transmit path both rounds share, so a
    // triggered frame and a periodic frame can never drift apart
    // on the wire. `triggered_at_ms` is the round's clock reading
    // for a triggered round (already per-destination filtered by
    // advertise_triggered_entries) and None for the exempt
    // periodic one. A triggered frame reserves one aggregate
    // count -- one per frame, however many entries it carries --
    // only once it is encoded and known not to need the
    // wide-encoding split, so a split or an encoding failure is
    // never charged; past the budget the rest of the round is
    // suppressed unrecorded. The destinations of a frame that
    // went out are recorded after the transmit, never before.
    fn emit_route_entries(
        &mut self,
        entries: Vec<(String, i64, i64)>,
        triggered_at_ms: Option<i64>,
    ) -> NodeResult<usize> {
        let mut frames = 0;
        // Two entries fit the 200-byte cap at ordinary metric /
        // sequence-number widths; a chunk whose entries encode
        // wider (two retractions at the int32 sequence-number cap
        // are 202 bytes) is split and retried one entry per frame
        // rather than emitted over MAX_ROUTE_UPDATE_BYTES, which
        // receivers reject (SPEC 6.3).
        let mut chunks: Vec<Vec<(String, i64, i64)>> =
            entries.chunks(MAX_ROUTES_PER_UPDATE).map(<[_]>::to_vec).collect();
        chunks.reverse();
        while let Some(chunk) = chunks.pop() {
            let mut sorted: Vec<(String, i64, i64)> = chunk.to_vec();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let mut update = RouteUpdate {
                signer_pubkey: self.identity.signing_pubkey().to_vec(),
                entries: sorted
                    .into_iter()
                    .map(|(destination, metric, seqno)| RouteEntry {
                        destination,
                        metric: metric as i128,
                        seqno: seqno as i128,
                    })
                    .collect(),
                signature: vec![0u8; 64],
            };
            let signing_bytes = update
                .signing_bytes()
                .map_err(|e| NodeError(e.to_string()))?;
            update.signature = self.identity.sign(&signing_bytes).to_vec();
            let frame = encode_route_update(&update).map_err(|e| NodeError(e.to_string()))?;
            if frame.len() > MAX_ROUTE_UPDATE_BYTES && chunk.len() > 1 {
                for entry in chunk.into_iter().rev() {
                    chunks.push(vec![entry]);
                }
                continue;
            }
            if let Some(now_ms) = triggered_at_ms {
                if self.triggered_route_emissions.len() >= self.triggered_route_budget {
                    // Spent: every frame still queued this round
                    // would be suppressed the same way, and a
                    // suppressed frame records nothing, so stop
                    // rather than sign frames nobody will hear.
                    break;
                }
                self.triggered_route_emissions.push_back(now_ms);
            }
            self.transmit_frame(&frame);
            frames += 1;
            if let Some(now_ms) = triggered_at_ms {
                for (destination, _, _) in &chunk {
                    match self
                        .triggered_route_destination_emissions
                        .iter_mut()
                        .find(|(recorded, _)| recorded == destination)
                    {
                        Some((_, emissions)) => emissions.push_back(now_ms),
                        None => self
                            .triggered_route_destination_emissions
                            .push((destination.clone(), VecDeque::from([now_ms]))),
                    }
                }
            }
        }
        Ok(frames)
    }

    // A route-update frame arrived: verify it (signature, sender
    // is a current neighbor), apply each entry to the route table,
    // and advertise changed entries onward only when a route is
    // new or was retracted (a damped triggered update — a better
    // path to a known destination rides the next periodic
    // advertisement, or convergence would re-flood the mesh for
    // every improvement). A malformed, forged or
    // out-of-neighborhood update is ignored silently. Route
    // updates are never relayed as frames: each node advertises
    // its own table, so an update only ever travels one hop. A
    // current neighbor can still make this node emit on every
    // frame it sends -- alternating one destination between a
    // finite metric and a retraction qualifies each time -- so
    // the triggered emission is budgeted in aggregate and per
    // destination (advertise_triggered_entries), while the table
    // itself is always applied. The inbound verification cost,
    // one signature check per neighbor route frame, is not
    // capped: a declared limit, not a silent one.
    fn handle_route_update(&mut self, frame: &[u8]) -> ReceiveStatus {
        let update = match decode_route_update(frame) {
            Ok(update) => update,
            Err(_) => return ReceiveStatus::RouteUpdate,
        };
        // Structure the wire layer does not check (the Python
        // decoder rejects the whole frame for any of these): at
        // most MAX_ROUTES_PER_UPDATE entries, no destination twice,
        // metric in range. The sequence number is already held to
        // positive int32 at decode (MAX_WIRE_COUNTER) and checked
        // again here and in the table, whole frame either way.
        let mut destinations: Vec<&str> = Vec::new();
        for entry in &update.entries {
            if destinations.contains(&entry.destination.as_str())
                || !(0..=INFINITY_METRIC as i128).contains(&entry.metric)
                || !(1..=MAX_WIRE_COUNTER).contains(&entry.seqno)
            {
                return ReceiveStatus::RouteUpdate;
            }
            destinations.push(&entry.destination);
        }
        if update.entries.len() > MAX_ROUTES_PER_UPDATE {
            return ReceiveStatus::RouteUpdate;
        }
        let sender_id = node_id_from_public_key(&update.signer_pubkey);
        // A revoked node stays silent here too: its updates are
        // ignored, so it cannot inject routes (SPEC section 4.6).
        if self.key_registry.is_revoked(&sender_id) {
            return ReceiveStatus::RouteUpdate;
        }
        // Only a direct neighbor may advertise routes: an update is
        // accepted only from a node proven nearby by its signed
        // beacons and not yet expired. Expired neighbors are
        // pruned first (which also retracts routes via them).
        let now_ms = self.now_ms();
        self.prune_neighbors_at(now_ms);
        if !self.neighbors.iter().any(|info| info.node_id == sender_id) {
            return ReceiveStatus::RouteUpdate;
        }
        // The signature is checked over the entries sorted by
        // destination, as the Python reference signs them, and the
        // signer key must hash to the sender's node_id, so an
        // attacker signing with their own key cannot impersonate a
        // neighbor.
        let mut sorted = update.clone();
        sorted
            .entries
            .sort_by(|a, b| a.destination.cmp(&b.destination));
        if !sorted.verify(&sender_id) {
            return ReceiveStatus::RouteUpdate;
        }
        // The cost of the link this update arrived on, from the
        // beacons measured from this neighbor (ETX-like): a lossy
        // direct link costs more than a clean two-hop path, so the
        // table prefers the clean path.
        let link_cost = link_cost_for_quality(self.link_quality(&sender_id)).unwrap_or(LINK_COST);
        let mut changed: Vec<(String, i64, i64)> = Vec::new();
        for entry in &update.entries {
            if entry.destination == self.node_id {
                continue; // never route to self via a neighbor
            }
            let before = self.routes.lookup(&entry.destination, now_ms);
            let result = self.routes.update(
                &entry.destination,
                &sender_id,
                entry.seqno,
                entry.metric,
                link_cost,
                now_ms,
            );
            let after = self.routes.lookup(&entry.destination, now_ms);
            match result {
                RouteUpdateOutcome::Accepted => {
                    // Triggered update only when the route is new:
                    // reachability converges in one triggered
                    // round; only the metric takes a few periodic
                    // rounds to settle, and a packet sent in that
                    // window takes the longer path it already knows.
                    if before.is_none() {
                        if let Some(after) = after {
                            changed.push((entry.destination.clone(), after.metric, after.seqno));
                        }
                    }
                }
                RouteUpdateOutcome::Retracted => {
                    // Propagate the retraction downstream: the
                    // route is gone here too, so neighbors must
                    // drop their copy.
                    if before.is_some() {
                        changed.push((
                            entry.destination.clone(),
                            INFINITY_METRIC,
                            entry.seqno as i64,
                        ));
                    }
                }
                _ => {}
            }
        }
        if !changed.is_empty() {
            // The table above is already applied, whatever the
            // budget decides: only the emission is ever
            // suppressed (see advertise_triggered_entries).
            let _ = self.advertise_triggered_entries(changed, now_ms);
        }
        ReceiveStatus::RouteUpdate
    }

    // -- sending -------------------------------------------------------

    // `cap` is the send-size cap this packet's path carries:
    // `MAX_PACKET_BYTES` for the general originated APIs, the
    // fragmentation bound for a reliable text (see
    // `send_text_reliable`). Every originated packet type goes
    // through this one constructor, so the exact stage of the
    // cap lives here and no send API can forget it.
    fn create_packet(
        &mut self,
        packet_type: &str,
        destination: &str,
        payload: Value,
        cap: usize,
    ) -> NodeResult<Packet> {
        // A revoked node cannot send (see revoke_self). The
        // destination follows the rotation chain first (SPEC
        // section 4.6): a message to an old address goes to the
        // current one.
        if self.revoked_self {
            return fail("cannot send: this identity was revoked");
        }
        // The TTL hash chain starts here, before signing: a
        // random 16-byte seed, the signed packet_id is its
        // step^6 commitment, and the seed itself travels as the
        // unsigned ttl_proof at DEFAULT_TTL. Every originated
        // packet type goes through this one constructor.
        let ttl_seed = random_bytes::<16>()?;
        let mut packet = Packet {
            packet_type: packet_type.to_string(),
            packet_id: ttl_chain_packet_id(&ttl_seed),
            origin: self.node_id.clone(),
            origin_pubkey: self.identity.signing_pubkey().to_vec(),
            destination: self.key_registry.resolve(destination),
            ttl: DEFAULT_TTL,
            ttl_proof: ttl_seed.to_vec(),
            timestamp: micros_to_iso(self.now_ms() as i128 * 1000),
            payload,
            // A placeholder of the real signature's length, so
            // the size measured below is the size signed after it.
            signature: Some(vec![0u8; 64]),
        };
        // Stage two of the send-size cap (stage one refused a
        // giant input by its string lengths alone): the exact
        // encoded CBOR, measured before signing. CBOR is the
        // compact form every originated packet can take — its
        // id and destination are canonical by construction, and
        // the transmit path falls back to it on any transport —
        // and the cap is the receiver's own bound, so exactly
        // the cap is a packet receivers accept and one byte past
        // it is refused whole here, with the exact size named.
        // Nothing is stored, marked seen or transmitted on a
        // refusal: the caller gets the error and the packet was
        // never signed. The honest cost is one extra encode of
        // a packet the transmit path encodes again.
        let encoded = packet
            .to_cbor()
            .map_err(|e| NodeError(e.to_string()))?;
        refuse_oversized_encoded(encoded.len(), cap)?;
        let signing_bytes = packet
            .signing_bytes()
            .map_err(|e| NodeError(e.to_string()))?;
        packet.signature = Some(self.identity.sign(&signing_bytes).to_vec());
        Ok(packet)
    }

    // Remember that this node originated `packet_id` for
    // `destination`, so an ACK signed by that destination ends
    // here even when the packet was sent best-effort and has no
    // tracker entry (see handle_ack). Bounded, oldest evicted
    // first; a forgotten packet only means a very late ACK is
    // forwarded once, which is harmless.
    fn note_sent(&mut self, packet_id: &str, destination: &str) {
        match self
            .sent_packet_ids
            .iter_mut()
            .find(|(id, _)| id == packet_id)
        {
            Some((_, destinations)) => {
                if !destinations.iter().any(|d| d == destination) {
                    destinations.push(destination.to_string());
                }
            }
            None => self
                .sent_packet_ids
                .push((packet_id.to_string(), vec![destination.to_string()])),
        }
        while self.sent_packet_ids.len() > self.max_sent_packets {
            self.sent_packet_ids.remove(0);
        }
    }

    // Originate a packet: note it as sent and mark it seen before
    // transmitting (a copy coming back through the mesh is a
    // duplicate, and its ACKs end here), and store it for
    // store-and-forward when the transmission reached nobody —
    // the origin is the one node that knows for certain it went
    // nowhere.
    fn send(&mut self, packet: Packet) -> Packet {
        self.note_sent(&packet.packet_id, &packet.destination);
        self.remember(&packet.origin, &packet.packet_id, None);
        // Reached nobody queues; undeliverable (`None` -- only a
        // hand-built packet can be, the originated APIs cap and
        // spell their own) does not: storing it would retry an
        // impossibility until expiry.
        if self.transmit_packet(&packet) == Some(0) {
            self.queue_pending(packet.clone());
        }
        packet
    }

    fn build_text_packet(
        &mut self,
        destination: &str,
        text: &str,
        encryption: Encryption,
        cap: usize,
    ) -> NodeResult<Packet> {
        // Stage one of the send-size cap, before the key lookup
        // (which prunes neighbors) and before any encryption or
        // copy: a refusal changes nothing.
        refuse_oversized_inputs(&[text], cap)?;
        let key = match encryption {
            Encryption::Plain => None,
            Encryption::To(key) => Some(*key),
            Encryption::Auto => {
                if destination == BROADCAST_DESTINATION {
                    None
                } else {
                    self.encryption_key_for(destination)
                }
            }
        };
        let payload = match key {
            Some(key) => encrypt_for(&key, text)?,
            None => text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text(text.to_string())),
            ]),
        };
        self.create_packet("TEXT", destination, payload, cap)
    }

    /// Send a text message, encrypted end to end or readable
    /// according to `encryption` (see [`Encryption`]). Best-effort:
    /// no ACK, no retransmission — see `send_text_reliable` for
    /// the reliable variant. With a frame cap set
    /// (`NodeOptions::max_frame_bytes`) a long text is fragmented
    /// on send like any other packet. A packet whose encoded CBOR
    /// would pass `MAX_PACKET_BYTES` — the receiver's own cap —
    /// is an error naming the size and the cap, and nothing is
    /// sent or stored; it is never truncated.
    pub fn send_text(
        &mut self,
        destination: &str,
        text: &str,
        encryption: Encryption,
    ) -> NodeResult<Packet> {
        validate_unicast_destination(destination)?;
        let packet =
            self.build_text_packet(destination, text, encryption, MAX_PACKET_BYTES)?;
        Ok(self.send(packet))
    }

    /// Send a text message with signed bitmap ACKs and selective
    /// retransmission (SPEC section 6.6), encrypted according to
    /// `encryption` exactly like `send_text`. Returns the packet
    /// and a pending `DeliveryResult`: the first round of
    /// fragments has been transmitted, and the caller drives the
    /// rest — feed received frames to `receive`/`receive_from`,
    /// then call `poll_reliable` with the packet_id, which resends
    /// only the missing fragments after the ACK wait, reports
    /// delivery on a single complete signed ACK from the
    /// destination, or gives up after `options.max_attempts`
    /// rounds, stores the packet in store-and-forward, and reports
    /// which fragments stayed unconfirmed.
    ///
    /// Only fragmented unicast packets take the reliable path;
    /// the destination must be a node id (exactly 64 lowercase
    /// hex characters — `"*"` is rejected, broadcasts have no
    /// single receiver to ACK them). A packet that fits one
    /// frame is sent best-effort exactly like `send_text`, and
    /// the result says so (`delivered` false,
    /// `attempts` 0, a note): there are no fragments to
    /// retransmit, and nothing to ACK that the sender does not
    /// already know. A packet over `MAX_FRAGMENTED_PACKET_BYTES`
    /// encoded (128 fragments of 118 bytes) is an error naming
    /// the size and the cap, and nothing is sent or stored.
    pub fn send_text_reliable(
        &mut self,
        destination: &str,
        text: &str,
        encryption: Encryption,
        options: ReliableOptions,
    ) -> NodeResult<(Packet, DeliveryResult)> {
        validate_unicast_destination(destination)?;
        // The fragmentation bound, from the first stage on. This
        // destination is a canonical node id and the packet id
        // is canonical by construction, and the reliable frame
        // cap is at most the 200-byte LoRa frame — so any packet
        // past the fragmentation bound would necessarily take
        // the fragmented path in `send_reliable` and be refused
        // there. Capping the build at the same bound refuses a
        // giant text by its length alone, before encryption,
        // and an over-bound one exactly, before signing, instead
        // of after both.
        let packet = self.build_text_packet(
            destination,
            text,
            encryption,
            MAX_FRAGMENTED_PACKET_BYTES,
        )?;
        let result = self.send_reliable(packet.clone(), options)?;
        Ok((packet, result))
    }

    /// Reliably send an already built (signed) packet; see
    /// `send_text_reliable` for the contract. The tracker entry is
    /// created before the first transmission, so an ACK can never
    /// arrive for a packet nobody is tracking. The packet is
    /// fragmented at the smaller of the node's frame cap and the
    /// 200-byte LoRa frame: reliable delivery is defined over
    /// fragments, whatever transport the caller wired up. A
    /// hand-built packet is size-capped like an originated one:
    /// `MAX_FRAGMENTED_PACKET_BYTES` when it actually takes the
    /// fragmented path, `MAX_PACKET_BYTES` on the best-effort
    /// paths, refused with the size and the cap named and
    /// nothing sent, stored or tracked.
    pub fn send_reliable(
        &mut self,
        packet: Packet,
        options: ReliableOptions,
    ) -> NodeResult<DeliveryResult> {
        if options.max_attempts < 1 {
            return fail("max_attempts must be at least 1");
        }
        if options.ack_wait_ms < 0 {
            return fail("ack_wait_ms must not be negative");
        }
        let best_effort = |node: &mut MeshNode, packet: Packet, note: &str| {
            let packet_id = packet.packet_id.clone();
            node.send(packet);
            DeliveryResult {
                packet_id,
                delivered: false,
                attempts: 0,
                fragments_sent: 0,
                missing: Vec::new(),
                stored: false,
                note: note.to_string(),
            }
        };
        // The send-size cap for a packet this node did not build.
        // The fragmented path below is capped at the
        // fragmentation bound on its exact CBOR; a packet that
        // never reaches it — a broadcast, or one whose id or
        // destination is not canonical hex — is capped at the
        // receiver's bound on the frame the transmit path would
        // actually produce (`encode_packet`: CBOR when the packet
        // can take it, JSON otherwise, since a non-canonical
        // packet has no CBOR form to measure -- and the spelling
        // measured is the faithful one, never a compact form that
        // drops signed content). A packet no spelling carries
        // whole is refused plainly here, not transmitted to
        // nobody and queued to be retried until expiry. The
        // packet is already in memory whole, so this stage
        // encodes it once to measure it; the cheap string-length
        // stage belongs to the APIs that take strings.
        if packet.destination == BROADCAST_DESTINATION || !Self::fragmentable(&packet) {
            let Some(frame) = encode_packet(&packet) else {
                return fail(
                    "packet has no wire spelling that carries it whole; nothing was sent",
                );
            };
            refuse_oversized_encoded(frame.len(), MAX_PACKET_BYTES)?;
        }
        if packet.destination == BROADCAST_DESTINATION {
            return Ok(best_effort(
                self,
                packet,
                "broadcast: sent best-effort, delivery unknown",
            ));
        }
        if !Self::fragmentable(&packet) {
            return Ok(best_effort(
                self,
                packet,
                "packet_id or destination is not canonical hex: \
                 sent best-effort, delivery unknown",
            ));
        }
        let frame_cap = self.max_frame_bytes.min(MAX_FRAGMENT_BYTES);
        // The faithful spelling, fragmented as it stands: a
        // hand-built packet whose CBOR form would drop a signed
        // extra field fragments its JSON form instead of tracking
        // fragments the destination must reject whole.
        let Some(encoded) = encode_packet(&packet) else {
            return fail("packet has no wire spelling that carries it whole; nothing was sent");
        };
        if !needs_fragmentation(&encoded, frame_cap) {
            return Ok(best_effort(
                self,
                packet,
                "packet fits one frame: sent best-effort, delivery unknown",
            ));
        }
        // It takes the fragmented path, so the fragmentation
        // bound is its cap — refused here, plainly, before
        // `fragment_bytes` (which holds the same bound on its own
        // for every other caller) and before anything is tracked,
        // marked or stored. A packet that fits one frame above is
        // at most the 200-byte frame cap, far under either bound.
        refuse_oversized_encoded(encoded.len(), MAX_FRAGMENTED_PACKET_BYTES)?;
        let fragments = fragment_bytes(
            &encoded,
            &packet.packet_id,
            frame_cap,
            Some(&packet.destination),
            Some(packet.ttl),
        )
        .map_err(|e| NodeError(e.to_string()))?;
        let total = fragments.len();
        self.note_sent(&packet.packet_id, &packet.destination);
        self.remember(&packet.origin, &packet.packet_id, None);
        // A second reliable send reusing a packet_id replaces the
        // tracked one; the replaced packet is queued for
        // store-and-forward rather than silently dropped. Past
        // `max_tracked_packets` the oldest tracked send is evicted
        // the same way, so memory stays bounded.
        if let Some(pos) = self
            .ack_tracker
            .iter()
            .position(|state| state.packet.packet_id == packet.packet_id)
        {
            let replaced = self.ack_tracker.remove(pos);
            self.queue_pending(replaced.packet);
        }
        while self.ack_tracker.len() >= self.max_tracked_packets {
            let evicted = self.ack_tracker.remove(0);
            self.queue_pending(evicted.packet);
        }
        let now_ms = self.now_ms();
        self.ack_tracker.push(ReliableState {
            destination: packet.destination.clone(),
            packet: packet.clone(),
            fragments: fragments.clone(),
            total,
            received: BTreeSet::new(),
            complete: false,
            attempts: 0,
            fragments_sent: 0,
            max_attempts: options.max_attempts,
            ack_wait_ms: options.ack_wait_ms,
            last_attempt_ms: now_ms,
        });
        let indices: Vec<usize> = (0..total).collect();
        self.transmit_fragments(&packet, &fragments, &indices);
        let now_ms = self.now_ms();
        let state = self
            .ack_tracker
            .iter_mut()
            .find(|state| state.packet.packet_id == packet.packet_id)
            .expect("tracker entry created above");
        state.attempts = 1;
        state.fragments_sent = total;
        state.last_attempt_ms = now_ms;
        Ok(state.pending_result())
    }

    /// Drive one reliable send: report delivery when a complete
    /// signed ACK has arrived, resend only the missing fragments
    /// when the ACK wait for the current round has elapsed
    /// (`ack_wait_ms`, doubled each round), and give up — storing
    /// the packet in store-and-forward and reporting the missing
    /// fragments — when the attempts are exhausted. Before the
    /// wait elapses it returns the pending snapshot unchanged, so
    /// polling early is harmless. Returns `None` when no reliable
    /// send with this packet_id is tracked (never started, already
    /// finalized by an earlier poll, or evicted past the tracker
    /// cap, in which case its packet was queued for retry).
    ///
    /// One edge, mirroring the Python sender: if partial bitmaps
    /// together cover every fragment but no single complete ACK
    /// arrived, those confirmations are stale — for example, the
    /// destination discarded a poisoned reassembly and its reset
    /// ACK was lost on the air, so the union of partials covers
    /// every index while the destination actually holds only the
    /// fragments resent since. "Nothing missing" is then false,
    /// so after the wait, while attempts remain, the confirmations
    /// are cleared as a reset ACK would clear them and every
    /// fragment is retransmitted as a normal attempt. Only a
    /// single complete ACK ever counts as delivery, and the send
    /// gives up only when the attempts are exhausted.
    pub fn poll_reliable(&mut self, packet_id: &str) -> Option<DeliveryResult> {
        let pos = self
            .ack_tracker
            .iter()
            .position(|state| state.packet.packet_id == packet_id)?;
        if self.ack_tracker[pos].complete {
            let state = self.ack_tracker.remove(pos);
            return Some(state.result(true, false, String::new()));
        }
        let now_ms = self.now_ms();
        let state = &self.ack_tracker[pos];
        let wait_ms = state
            .ack_wait_ms
            .saturating_mul(1i64 << (state.attempts.saturating_sub(1)).min(20));
        if now_ms - state.last_attempt_ms < wait_ms {
            return Some(state.pending_result());
        }
        let missing = state.missing();
        if state.attempts >= state.max_attempts {
            let state = self.ack_tracker.remove(pos);
            let stored = self.queue_pending(state.packet.clone());
            let note = if missing.is_empty() {
                format!(
                    "gave up after {} attempts; every fragment was \
                     confirmed held but no complete ACK arrived",
                    state.attempts
                )
            } else {
                format!(
                    "gave up after {} attempts; {} of {} fragments unconfirmed",
                    state.attempts,
                    missing.len(),
                    state.total
                )
            };
            return Some(state.result(false, stored, note));
        }
        // Every index confirmed by partials, yet no complete ACK
        // (checked above): the confirmations are stale, as when a
        // reset ACK was lost after the destination discarded a
        // poisoned reassembly. Clear them as that reset would have
        // and retransmit every fragment, instead of believing a
        // union the destination does not actually hold.
        let stale_union = missing.is_empty();
        let indices: Vec<usize> = if stale_union {
            (0..state.total).collect()
        } else {
            missing
        };
        let packet = state.packet.clone();
        let fragments = state.fragments.clone();
        if stale_union {
            self.ack_tracker[pos].received.clear();
        }
        self.transmit_fragments(&packet, &fragments, &indices);
        let now_ms = self.now_ms();
        let state = &mut self.ack_tracker[pos];
        state.attempts += 1;
        state.fragments_sent += indices.len();
        state.last_attempt_ms = now_ms;
        Some(state.pending_result())
    }

    /// Send a location (latitude/longitude) to a node, mirroring
    /// rmp/node.py `send_location`. Pass an empty note for the
    /// reference's default, so the payload shape matches on the
    /// wire.
    pub fn send_location(
        &mut self,
        destination: &str,
        latitude: f64,
        longitude: f64,
        note: &str,
    ) -> NodeResult<Packet> {
        validate_unicast_destination(destination)?;
        // Reject coordinates the wire format itself cannot carry
        // (NaN/Infinity are malformed JSON, SPEC section 2.2) or
        // that are outside WGS84, instead of minting a packet
        // every receiver must drop — or worse, delivering
        // nonsense.
        if !coordinate_in_range(Some(&Value::Float(latitude)), -90.0, 90.0) {
            return fail(format!("latitude out of range: {latitude}"));
        }
        if !coordinate_in_range(Some(&Value::Float(longitude)), -180.0, 180.0) {
            return fail(format!("longitude out of range: {longitude}"));
        }
        refuse_oversized_inputs(&[note], MAX_PACKET_BYTES)?;
        let payload = text_map(vec![
            ("latitude", Value::Float(latitude)),
            ("longitude", Value::Float(longitude)),
            ("note", Value::Text(note.to_string())),
        ]);
        let packet = self.create_packet("LOCATION", destination, payload, MAX_PACKET_BYTES)?;
        Ok(self.send(packet))
    }

    /// SOS is a broadcast: every node delivers and relays it.
    pub fn send_sos(&mut self, text: &str) -> NodeResult<Packet> {
        self.send_sos_at(text, None)
    }

    /// SOS with the sender's coordinates riding along for the
    /// rescue, mirroring rmp/node.py `send_sos` with latitude and
    /// longitude: both coordinates or neither.
    pub fn send_sos_at(
        &mut self,
        text: &str,
        location: Option<(f64, f64)>,
    ) -> NodeResult<Packet> {
        refuse_oversized_inputs(&[text], MAX_PACKET_BYTES)?;
        let mut fields = vec![("text", Value::Text(text.to_string()))];
        if let Some((latitude, longitude)) = location {
            fields.push(("latitude", Value::Float(latitude)));
            fields.push(("longitude", Value::Float(longitude)));
        }
        let payload = text_map(fields);
        let packet =
            self.create_packet("SOS", BROADCAST_DESTINATION, payload, MAX_PACKET_BYTES)?;
        Ok(self.send(packet))
    }

    /// Send a BROADCAST packet, mirroring rmp/node.py
    /// `send_broadcast`: every node receives and relays it. A plain
    /// broadcast (`official` false) claims nothing and is delivered
    /// without any trust list. With `official` true this node's key
    /// claims the official channel (SPEC section 9): receivers
    /// deliver it as an official announcement only when this key is
    /// on their trusted-official list, and otherwise count and drop
    /// it locally while still relaying it. Signing the claim does
    /// not make it official; the receivers' trust lists decide.
    /// Like an SOS, a broadcast that reaches nobody is queued and
    /// retried when a neighbor appears.
    pub fn send_broadcast(
        &mut self,
        text: &str,
        category: &str,
        official: bool,
    ) -> NodeResult<Packet> {
        // Both strings travel whole, so both count at stage one.
        refuse_oversized_inputs(&[text, category], MAX_PACKET_BYTES)?;
        let payload = text_map(vec![
            ("text", Value::Text(text.to_string())),
            ("category", Value::Text(category.to_string())),
            ("official", Value::Bool(official)),
        ]);
        let packet =
            self.create_packet("BROADCAST", BROADCAST_DESTINATION, payload, MAX_PACKET_BYTES)?;
        Ok(self.send(packet))
    }

    /// Send an official announcement signed with this node's key
    /// (SPEC section 9; see `send_broadcast`). Delivered as official
    /// only at nodes that trust this key out of band.
    pub fn send_official_announcement(&mut self, text: &str, category: &str) -> NodeResult<Packet> {
        self.send_broadcast(text, category, true)
    }

    /// Send a signed payment intent to `payee`, mirroring
    /// `rmp/payment.py` `create_intent` + `PaymentIntent.to_packet`:
    /// a PAYMENT_INTENT packet addressed to the payee whose payload
    /// is `{"intent": {...}}`, the intent signed with this node's
    /// key over its eight fields (canonical JSON, as in Python)
    /// and the packet signed as usual — the packet signature
    /// proves the transport, the intent signature proves the
    /// commitment. `amount_cents` is integer cents (1500 = 15.00
    /// of `currency`); the intent expires `valid_days` from now
    /// on this node's clock. Like `send_text`, the packet is
    /// routed/flooded and queued in store-and-forward when it
    /// reaches nobody.
    ///
    /// Honest limit (SPEC section 8): this is a signed promise,
    /// not money. It moves no balance, settles nothing, and does
    /// not stop this node from signing a second intent against
    /// the same money (double-spending) — only an online
    /// settlement system, later, can judge balance and prior
    /// settlement by `intent_id`.
    pub fn send_payment_intent(
        &mut self,
        payee: &str,
        amount_cents: i64,
        currency: &str,
        memo: &str,
        valid_days: f64,
    ) -> NodeResult<Packet> {
        validate_unicast_destination(payee)?;
        if amount_cents <= 0 {
            return fail("the amount must be positive");
        }
        if amount_cents > MAX_PAYMENT_AMOUNT_CENTS {
            return fail(format!(
                "the amount must be at most {MAX_PAYMENT_AMOUNT_CENTS} cents"
            ));
        }
        if !(3..=8).contains(&currency.len())
            || !currency
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return fail(
                "the currency must be 3 to 8 uppercase letters or digits",
            );
        }
        if memo.len() > MAX_PAYMENT_MEMO_BYTES {
            return fail(format!(
                "the memo must be at most {MAX_PAYMENT_MEMO_BYTES} UTF-8 bytes"
            ));
        }
        if !valid_days.is_finite() || valid_days <= 0.0 {
            return fail("valid_days must be a positive finite number");
        }
        // The destination follows the rotation chain (as in
        // create_packet), and the intent names that same resolved
        // payee, so the receiver's payee == destination check
        // judges the address the packet actually went to.
        let payee = self.key_registry.resolve(payee);
        // uuid4 hex, as in Python: 16 random bytes with the
        // version (4) and variant (10xx) bits set, spelled as 32
        // lowercase hex characters with no dashes.
        let mut intent_id = random_bytes::<16>()?;
        intent_id[6] = (intent_id[6] & 0x0f) | 0x40;
        intent_id[8] = (intent_id[8] & 0x3f) | 0x80;
        let intent_id = to_hex(&intent_id);
        let created_at = self.now_ms() as f64 / 1000.0;
        let expires_at = created_at + valid_days * 86400.0;
        if !expires_at.is_finite() {
            return fail("valid_days is too large: the expiry is not finite");
        }
        let signing_map = payment_intent_signing_map(
            &intent_id,
            &self.node_id.clone(),
            &payee,
            Value::Int(amount_cents as i128),
            currency,
            memo,
            Value::Float(created_at),
            Value::Float(expires_at),
        );
        let signing_bytes =
            canonical_json(&signing_map, false).map_err(|e| NodeError(e.to_string()))?;
        let signature = encode_base64(&self.identity.sign(signing_bytes.as_bytes()));
        let Value::Map(mut intent) = signing_map else {
            unreachable!("the signing map is a map")
        };
        intent.push((Value::Text("signature".to_string()), Value::Text(signature)));
        let payload = text_map(vec![("intent", Value::Map(intent))]);
        // The memo and currency bounds above are this API's cheap
        // stage; the exact stage in `create_packet` still holds
        // it to the same receiver cap as every other send.
        let packet =
            self.create_packet("PAYMENT_INTENT", &payee, payload, MAX_PACKET_BYTES)?;
        Ok(self.send(packet))
    }

    /// Decrypt an encrypted TEXT packet addressed to this node
    /// (error when it was not encrypted for this node or was
    /// altered), or return the readable text of a plain one.
    /// Mirrors rmp/node.py Node.decrypt_text.
    pub fn decrypt_text(&self, packet: &Packet) -> NodeResult<String> {
        if !truthy(packet.payload.get_text_key("encrypted")) {
            return Ok(packet
                .payload
                .get_text_key("text")
                .and_then(Value::as_text)
                .unwrap_or("")
                .to_string());
        }
        let field = |key: &str| -> NodeResult<Vec<u8>> {
            let text = packet
                .payload
                .get_text_key(key)
                .and_then(Value::as_text)
                .ok_or_else(|| NodeError(format!("encrypted TEXT envelope is missing {key}")))?;
            decode_base64_canonical(text, key).map_err(|e| NodeError(e.to_string()))
        };
        let ephemeral = field("ephemeral_pubkey")?;
        let nonce = field("nonce")?;
        let ciphertext = field("ciphertext")?;
        let ephemeral: [u8; 32] = ephemeral
            .try_into()
            .map_err(|_| NodeError("encrypted TEXT envelope has invalid field lengths".into()))?;
        let nonce: [u8; 12] = nonce
            .try_into()
            .map_err(|_| NodeError("encrypted TEXT envelope has invalid field lengths".into()))?;
        if ciphertext.len() < 16 {
            return fail("encrypted TEXT envelope has invalid field lengths");
        }
        let shared = self
            .identity
            .encryption_secret()
            .diffie_hellman(&X25519PublicKey::from(ephemeral));
        if !shared.was_contributory() {
            return fail("ephemeral X25519 public key is a low-order point");
        }
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(None, shared.as_bytes())
            .expand(E2EE_INFO, &mut key)
            .map_err(|_| NodeError("HKDF expand failed".to_string()))?;
        let plaintext = ChaCha20Poly1305::new(&key.into())
            .decrypt(&nonce.into(), ciphertext.as_ref())
            .map_err(|_| {
                NodeError(
                    "encrypted TEXT does not decrypt for this node (altered, or not for us)"
                        .to_string(),
                )
            })?;
        String::from_utf8(plaintext)
            .map_err(|_| NodeError("decrypted TEXT is not valid UTF-8".to_string()))
    }

    // -- receiving -----------------------------------------------------

    /// Feed one received frame (JSON packet, CBOR packet, beacon,
    /// fragment, ACK, route update, rotation or revocation).
    /// Returns what was done.
    /// Malformed or forged frames are dropped silently — no reply,
    /// so as not to inform an attacker.
    pub fn receive(&mut self, frame: &[u8]) -> ReceiveStatus {
        self.receive_from(frame, None)
    }

    /// Like `receive`, with the neighbor that handed this node the
    /// frame, when the transport knows it. The sender identity is
    /// what ACK routing needs: the destination sends each ACK back
    /// to the neighbor that delivered the fragment it answers, and
    /// a relay records that neighbor as the return path
    /// (breadcrumb) only once a reassembly completes and verifies
    /// — never from a lone unauthenticated fragment, whose
    /// packet_id and destination travel in cleartext and could
    /// plant the return path at an attacker. Without it, ACKs
    /// flood, exactly as before routed ACKs existed. It is also
    /// neighbor discovery (SPEC section 4.2): a packet handed
    /// over directly teaches its sender as a packet-heard
    /// neighbor, expiring and capped like a beacon neighbor, and
    /// a newly heard sender triggers the store-and-forward retry
    /// for what was stored for it. Keys still come from beacons
    /// alone.
    ///
    /// A message this frame delivers is reported to
    /// `on_message` only after the whole cascade below has
    /// settled -- inbox recorded, relay done, ACK sent
    /// -- and a panic in that callback changes none of it (see
    /// [`OnMessageFn`]).
    pub fn receive_from(&mut self, frame: &[u8], from: Option<&str>) -> ReceiveStatus {
        self.receive_depth += 1;
        // A panic in the cascade itself -- the caller's transmit
        // or clock callback, say -- is not this node's to swallow:
        // it is caught only long enough to close the cascade it
        // opened, then resumed unchanged, so the caller sees the
        // panic it would have seen before the depth existed and a
        // node it chooses to keep using is not left believing a
        // cascade is still open (which would suppress every later
        // notification). An entry delivered before that panic is
        // still reported before the panic resumes: the message is
        // in the inbox, and a queue kept across receives would
        // grow without bound under a transport that panics on
        // every frame.
        // One store batch for the whole frame, in all four
        // implementations: a packet from a newly heard sender
        // runs the discovery retry sweep (its own, nested batch)
        // and can then be stored itself when the relay reaches
        // nobody, which rewrote the whole queue file twice for
        // one received frame. `begin_batch`/`end_batch`, not the
        // closure form: the cascade needs `&mut MeshNode` between
        // store mutations. The batch ends here, on the panic path
        // too (the catch above all else), before any application
        // callback drains -- so a message is still reported only
        // after the cascade, persistence included, has settled,
        // and the mutations made before a panic are what its one
        // save persists. Transmit order is untouched; only
        // persistence moves to the frame's end. A crash mid-frame
        // leaves the pre-frame file: swept packets may be retried
        // (at-least-once, as in `retry_pending`) and a packet
        // first stored by this frame is durable only at its exit,
        // the same call -- no packet stored before the frame is
        // lost. Nesting is the store's own, so a frame received
        // inside an outer batch only marks it dirty; this node's
        // callbacks cannot re-enter it (`&mut`), so in practice
        // the frame batch is the outermost.
        self.store.begin_batch();
        let outcome =
            catch_unwind(AssertUnwindSafe(|| self.receive_from_inner(frame, from)));
        self.store.end_batch();
        self.receive_depth -= 1;
        if self.receive_depth == 0 {
            self.drain_message_callbacks();
        }
        match outcome {
            Ok(status) => status,
            Err(panic) => resume_unwind(panic),
        }
    }

    // One received frame, inside the cascade `receive_from`
    // opened: everything the protocol does with it, with the
    // application callback deliberately not among it.
    fn receive_from_inner(&mut self, frame: &[u8], from: Option<&str>) -> ReceiveStatus {
        // Receiver packet-size cap, checked before any parsing or
        // verification: an oversized frame is rejected exactly
        // like a malformed one, whatever it carries.
        if frame.len() > MAX_PACKET_BYTES {
            return ReceiveStatus::Invalid;
        }
        if frame.is_empty() {
            return ReceiveStatus::Invalid;
        }
        if frame[0] == b'{' {
            return self.receive_packet_bytes(frame, from); // JSON packet
        }
        // Control frames fit one 200-byte LoRa frame (SPEC 6.3),
        // so classification never decodes a longer frame: a
        // large junk frame reaches the packet decoder exactly
        // once instead of paying a full CBOR decode per control
        // type first, and a genuine packet over 200 bytes is
        // likewise decoded once, as a packet. An oversized
        // would-be control frame falls through to the packet
        // decoder and is invalid there, exactly as its own
        // decoder rejects it on length.
        let Some(marker) = control_marker(frame) else {
            return self.receive_packet_bytes(frame, from);
        };
        match marker.as_str() {
            "RMP-BEACON" => self.handle_beacon(frame),
            "RMP-FRAG" => self.handle_fragment(frame, from),
            // ACK frames (SPEC section 6.6): record them when they
            // answer a packet this node sent, relay them along the
            // return path otherwise.
            "RMP-ACK" => {
                self.handle_ack(frame);
                ReceiveStatus::Ack
            }
            // Route updates (SPEC section 4.7): signed route
            // advertisements from a direct neighbor, never relayed.
            "RMP-ROUTE" => self.handle_route_update(frame),
            // Key rotation / revocation frames (SPEC section 4.6):
            // signed key announcements, flooded like ACKs.
            "RMP-ROTATE" => self.handle_rotation(frame),
            "RMP-REVOKE" => self.handle_revocation(frame),
            _ if marker.starts_with("RMP-") => ReceiveStatus::Dropped,
            _ => self.receive_packet_bytes(frame, from),
        }
    }

    // -- key rotation and revocation (SPEC section 4.6) ---------------

    // A rotation frame arrived: verify it, record it, and flood
    // it onward — unless this node already forwarded a copy at
    // this TTL or better, or its TTL is spent. A malformed or
    // forged rotation is ignored silently. When applied, the learned X25519 key moves from
    // the old address to the new one (so automatic E2EE keeps
    // working), and a rotated official key moves the trust with
    // it: the old official key stops being official, the new
    // one takes over. The neighbor entry, if any, stays under
    // the old address until it expires, as in Python: presence
    // is about the radio neighbor that beaconed, and the new
    // address becomes a neighbor from its own next beacon.
    //
    // The frame is remembered for flood deduplication only once
    // the registry accepts it (applied, or a duplicate of a
    // rotation already recorded): remembering it first let a
    // forged copy racing ahead of the genuine announcement —
    // same old and new ids, garbage signature — poison the seen
    // set, so the genuine rotation was dropped as a duplicate
    // and never applied or flooded here. A rejected frame
    // (forged, future-dated, revoked origin) is forgotten at
    // once, so the genuine frame still applies when it arrives;
    // the price is one verification per forged copy, the same
    // price packets already pay (SPEC section 4.5).
    fn handle_rotation(&mut self, frame: &[u8]) -> ReceiveStatus {
        let Ok(announcement) = decode_rotation(frame) else {
            return ReceiveStatus::Rotation;
        };
        // Structure the wire layer does not check (the Python
        // decoder rejects the whole frame for any of these).
        if announcement.timestamp_us <= 0 || !(0..=MAX_KEY_FRAME_TTL).contains(&announcement.ttl) {
            return ReceiveStatus::Rotation;
        }
        let key = (
            announcement.old_node_id.clone(),
            announcement.new_node_id.clone(),
        );
        // A duplicate only at or below the best TTL already
        // forwarded: a strictly better copy falls through the
        // registry and the exact-signed-fields match below, so
        // a deflated first forward cannot strand the healthy
        // flood (see control_frame_is_duplicate).
        if Self::control_frame_is_duplicate(&self.seen_rotations, &key, announcement.ttl) {
            return ReceiveStatus::Rotation;
        }
        let now_ms = self.now_ms();
        let result = self.key_registry.apply_rotation(&announcement, now_ms);
        if !matches!(
            result,
            RotationOutcome::Applied | RotationOutcome::Duplicate
        ) {
            return ReceiveStatus::Rotation;
        }
        if result == RotationOutcome::Duplicate
            && self.key_registry.rotation_for(&announcement.old_node_id)
                != Some(announcement.new_node_id.as_str())
        {
            // A different rotation for an old key that already
            // rotated elsewhere: first valid wins, this one is
            // ignored and never flooded. Only a duplicate copy
            // of the recorded rotation itself falls through, as
            // the retry of a budget-suppressed forwarding or a
            // better-TTL copy. Remembered at the maximum TTL,
            // so no later copy of the conflicting frame, however
            // healthy, re-opens it.
            self.remember_seen_rotation(key, MAX_KEY_FRAME_TTL);
            return ReceiveStatus::Rotation;
        }
        if result == RotationOutcome::Duplicate {
            // The registry answers Duplicate before verifying, and
            // the recorded (old, new) pair alone does not identify
            // the genuine frame: a thief holding the old key can
            // sign a second valid rotation naming the same pair
            // with the THIEF's X25519 key, and flooding it would
            // make downstream nodes encrypt to the thief. Only an
            // exact copy of the recorded signed fields (TTL may
            // differ) falls through, as the retry of a
            // budget-suppressed forwarding; anything else --
            // forged, or genuine with different signed fields --
            // is neither forwarded nor remembered, so it cannot
            // block the genuine copy's retry. A node whose FIRST
            // copy is the thief's still applies it (SPEC section
            // 4.6 honest limit; the defense is revocation).
            let same = self
                .key_registry
                .recorded_rotation(&announcement.old_node_id)
                .is_some_and(|known| {
                    known.old_pubkey == announcement.old_pubkey
                        && known.new_pubkey == announcement.new_pubkey
                        && known.new_enc_pubkey == announcement.new_enc_pubkey
                        && known.timestamp_us == announcement.timestamp_us
                        && known.signature == announcement.signature
                });
            if !same {
                return ReceiveStatus::Rotation;
            }
        }
        if result == RotationOutcome::Applied {
            // Local application is never suppressed by the
            // control-frame budget below: only the forwarded
            // emission is charged. The announcement carries the
            // new X25519 key: peers encrypt to it immediately,
            // even if they never saw the node's new beacon. The
            // old address's key is dropped with the move.
            self.contact_keys
                .retain(|(id, _)| id != &announcement.old_node_id);
            if let Ok(new_enc_pubkey) =
                <[u8; 32]>::try_from(announcement.new_enc_pubkey.as_slice())
            {
                self.remember_contact_key(&announcement.new_node_id, new_enc_pubkey);
            }
            if let Ok(old_pubkey) = <[u8; 32]>::try_from(announcement.old_pubkey.as_slice()) {
                if self.trusted_official_keys.contains(&old_pubkey) {
                    self.trusted_official_keys.retain(|key| key != &old_pubkey);
                    if let Ok(new_pubkey) =
                        <[u8; 32]>::try_from(announcement.new_pubkey.as_slice())
                    {
                        self.trust_official_key(new_pubkey);
                    }
                }
            }
        }
        // Forward, charged to the control-frame budget. A
        // registry duplicate reaches here too when an earlier
        // copy's forwarding was suppressed (applied locally,
        // never marked seen) -- that duplicate is the retry,
        // and it forwards once the budget allows -- or when
        // this copy's TTL is strictly better than the best
        // already forwarded, which re-floods past a deflated
        // first forward. When the budget is exhausted the frame
        // is NOT marked seen and the stored best TTL is NOT
        // raised, so the next copy retries again once the
        // window slides instead of reading as a duplicate of a
        // frame this node never emitted at that TTL. On an
        // actual forward the best becomes this copy's TTL.
        if announcement.ttl <= 1 {
            // Spent TTL: applied locally, NOT remembered as seen.
            // The TTL is unsigned, so anyone who heard the genuine
            // announcement can re-emit the exact signed fields at
            // TTL 1 (a long honest path delivers such a copy too);
            // remembering it made the healthy-TTL exact copy read
            // as a duplicate of a frame never emitted here, and
            // downstream kept encrypting to the retired key (SPEC
            // section 4.6).
            return ReceiveStatus::Rotation;
        }
        if announcement.ttl > 1 {
            if let Ok(raw) = encode_rotation(&announcement.forwarded()) {
                if raw.len() <= self.max_frame_bytes {
                    if !self.consume_control_frame_budget() {
                        return ReceiveStatus::Rotation;
                    }
                    self.remember_seen_rotation(key, announcement.ttl);
                    self.transmit_frame(&raw);
                    return ReceiveStatus::Rotation;
                }
            }
        }
        // Unencodable or over the frame cap: never emitted, but
        // remembered at this copy's TTL, as before.
        self.remember_seen_rotation(key, announcement.ttl);
        ReceiveStatus::Rotation
    }

    // A revocation frame arrived: verify it (self-signed or by a
    // trusted official key), record it permanently, drop the
    // node locally, and flood it onward — unless a copy at
    // this TTL or better was already forwarded, or its TTL is
    // spent. A malformed, forged, or untrusted revocation is
    // ignored silently. A revocation of
    // this node's own key (only possible if the signer holds
    // this node's private key, or an official key revoked it)
    // stops this node from sending, like revoke_self.
    //
    // Remembered for flood deduplication only once the registry
    // accepts it (applied, or a duplicate of a revocation
    // already recorded), like rotations above: the revoked
    // node_id is public, so remembering first let anyone
    // pre-poison the seen set with a forged revocation naming
    // the victim — the genuine revocation of a compromised key
    // then read as a duplicate and was never applied or flooded
    // here, and the compromised key kept working. A rejected
    // frame (forged, untrusted revoker, future-dated) is
    // forgotten at once.
    fn handle_revocation(&mut self, frame: &[u8]) -> ReceiveStatus {
        let Ok(revocation) = decode_revocation(frame) else {
            return ReceiveStatus::Revocation;
        };
        // Structure the wire layer does not check (the Python
        // decoder rejects the whole frame for any of these).
        if revocation.timestamp_us <= 0
            || !(0..=MAX_KEY_FRAME_TTL).contains(&revocation.ttl)
            || revocation.reason.chars().count() > MAX_REASON_LEN
        {
            return ReceiveStatus::Revocation;
        }
        // A duplicate only at or below the best TTL already
        // forwarded: a strictly better copy falls through the
        // registry and the exact-signed-fields match below, so
        // a deflated first forward cannot strand the healthy
        // flood (see control_frame_is_duplicate).
        if Self::control_frame_is_duplicate(
            &self.seen_revocations,
            &revocation.node_id,
            revocation.ttl,
        ) {
            return ReceiveStatus::Revocation;
        }
        let now_ms = self.now_ms();
        let trusted = self.trusted_official_keys.clone();
        let result = self
            .key_registry
            .apply_revocation(&revocation, &trusted, now_ms);
        if !matches!(
            result,
            RevocationOutcome::Applied | RevocationOutcome::Duplicate
        ) {
            return ReceiveStatus::Revocation;
        }
        if result == RevocationOutcome::Duplicate
            && !self
                .key_registry
                .revocation_for(&revocation.node_id)
                .is_some_and(|known| {
                    known.pubkey == revocation.pubkey
                        && known.revoker_pubkey == revocation.revoker_pubkey
                        && known.reason == revocation.reason
                        && known.timestamp_us == revocation.timestamp_us
                        && known.signature == revocation.signature
                })
        {
            // A different revocation of a node already revoked:
            // first valid wins, this one is ignored and never
            // flooded. Only a duplicate copy of the recorded
            // revocation itself (same signed fields; the TTL
            // may differ hop to hop) falls through, as the
            // retry of a budget-suppressed forwarding. A mismatch
            // is not remembered, forged or genuine: remembering a
            // different genuine revocation of the same key (the
            // thief can sign one with another reason) made the
            // recorded copy read as seen, so no revocation ever
            // flooded from this relay.
            return ReceiveStatus::Revocation;
        }
        if result == RevocationOutcome::Applied {
            // Local application is never suppressed by the
            // control-frame budget below: only the forwarded
            // emission is charged.
            if let Ok(pubkey) = <[u8; 32]>::try_from(revocation.pubkey.as_slice()) {
                self.drop_revoked_node(&revocation.node_id, &pubkey);
            }
            if revocation.node_id == self.node_id {
                self.revoked_self = true;
            }
        }
        // Forward, charged to the control-frame budget, like
        // rotations above: a registry duplicate whose earlier
        // forwarding was suppressed (applied locally, never
        // marked seen) is the retry, a strictly better-TTL
        // copy re-floods past a deflated first forward, and a
        // suppressed forwarding is not marked seen nor raises
        // the stored best TTL, so the next copy retries once
        // the budget allows. On an actual forward the best
        // becomes this copy's TTL.
        if revocation.ttl <= 1 {
            // Spent TTL: applied locally, NOT remembered, like
            // rotations above -- sharper here, since the unsigned
            // TTL let the thief re-emit a stolen key's genuine
            // revocation at TTL 1 and suppress its flood at this
            // relay with one frame (SPEC section 4.6).
            return ReceiveStatus::Revocation;
        }
        if revocation.ttl > 1 {
            if let Ok(raw) = encode_revocation(&revocation.forwarded()) {
                if raw.len() <= self.max_frame_bytes {
                    if !self.consume_control_frame_budget() {
                        return ReceiveStatus::Revocation;
                    }
                    self.remember_seen_revocation(revocation.node_id.clone(), revocation.ttl);
                    self.transmit_frame(&raw);
                    return ReceiveStatus::Revocation;
                }
            }
        }
        // Unencodable or over the frame cap: never emitted, but
        // remembered at this copy's TTL, as before.
        self.remember_seen_revocation(revocation.node_id.clone(), revocation.ttl);
        ReceiveStatus::Revocation
    }

    // -- fragment ACKs (SPEC section 6.6) ------------------------------

    fn remember_seen_ack(&mut self, key: SeenAckKey, ttl: i32) {
        Self::remember_control_frame(&mut self.seen_acks, key, ttl, self.max_seen_acks);
    }

    // Remember the return path for one fragmented packet:
    // `from_node` delivered the completing fragment of the first
    // verified reassembly of `packet_id` addressed to
    // `destination`, so an ACK for that packet can be unicast
    // back toward the origin instead of flooded. The destination
    // is part of the key — an id is only unique per origin, and
    // the ACK's signer names its destination, so the same id
    // addressed elsewhere keeps its own return path. First
    // verified completion wins; a missing entry is harmless — the
    // ACK falls back to flooding.
    fn remember_breadcrumb(&mut self, packet_id: &str, destination: &str, from_node: &str) {
        let key = (packet_id.to_string(), destination.to_string());
        if !self.ack_breadcrumbs.iter().any(|(k, _)| k == &key) {
            self.ack_breadcrumbs.push((key, from_node.to_string()));
            while self.ack_breadcrumbs.len() > self.max_ack_breadcrumbs {
                self.ack_breadcrumbs.remove(0);
            }
        }
    }

    fn remember_completed(&mut self, packet_id: &str, total: usize, chunks: &[Vec<u8>]) {
        let key = (packet_id.to_string(), total);
        self.completed_fragments.retain(|(k, _)| k != &key);
        self.completed_fragments.push((
            key,
            chunks
                .iter()
                .map(|chunk| Sha256::digest(chunk).into())
                .collect(),
        ));
        while self.completed_fragments.len() > self.max_completed_fragments {
            self.completed_fragments.remove(0);
        }
    }

    fn remember_last_ack(&mut self, packet_id: &str, total: usize, received: BTreeSet<usize>) {
        let key = (packet_id.to_string(), total);
        self.last_ack_sent.retain(|(k, _)| k != &key);
        self.last_ack_sent.push((key, received));
        while self.last_ack_sent.len() > self.max_last_ack_sent {
            self.last_ack_sent.remove(0);
        }
    }

    // Transmit one encoded ACK frame: directed to `next_hop` when
    // given, flooding when the directed send is refused or no next
    // hop is known, so a dead next hop costs airtime, never
    // delivery. A frame larger than the frame cap is not sent at
    // all, as a transport that cannot carry it would refuse it.
    fn transmit_ack_frame(&mut self, raw: &[u8], next_hop: Option<&str>) {
        if raw.len() > self.max_frame_bytes {
            return;
        }
        if let Some(next_hop) = next_hop {
            if self.transmit_frame_to(next_hop, raw) {
                return;
            }
        }
        self.transmit_frame(raw);
    }

    // Send an ACK for a fragmented packet (partial, complete or
    // reset), signed with this node's identity key: only the
    // destination can produce an ACK the sender trusts. Charged
    // to the control-frame budget as one logical frame however
    // it is transported (unicast with a flood fallback counts
    // once). True when the ACK was actually emitted; false when
    // it was suppressed (budget exhausted, unencodable, or over
    // the frame cap), in which case nothing is marked seen and
    // the caller must not update last-ACK tracking, so a later
    // duplicate fragment can draw the ACK again once the
    // budget allows. When emitted, it is marked as seen first,
    // so the copy that comes back through the flood is not
    // forwarded again by this node.
    fn send_ack(
        &mut self,
        packet_id: &str,
        total: usize,
        received: &[usize],
        next_hop: Option<&str>,
    ) -> bool {
        let received: Vec<i128> = received.iter().map(|&index| index as i128).collect();
        let Ok(mut ack) = Ack::new(packet_id.to_string(), total as i128, received, MAX_ACK_TTL)
        else {
            return false;
        };
        ack.signer_pubkey = self.identity.signing_pubkey().to_vec();
        let Ok(signing_bytes) = ack.signing_bytes() else {
            return false;
        };
        ack.signature = self.identity.sign(&signing_bytes).to_vec();
        let Ok(raw) = encode_ack(&ack) else {
            return false;
        };
        if raw.len() > self.max_frame_bytes {
            return false;
        }
        if !self.consume_control_frame_budget() {
            return false;
        }
        // Originated here at the frame's own TTL (the cap), so
        // the copy coming back through the flood never
        // re-forwards, however healthy it looks.
        self.remember_seen_ack(
            (
                ack.packet_id.clone(),
                ack.total,
                ack.bitmap.clone(),
                ack.signer_pubkey.clone(),
            ),
            ack.ttl,
        );
        self.transmit_ack_frame(&raw, next_hop);
        true
    }

    // Empty-bitmap ACK: "my reassembly of this packet failed
    // verification and was discarded — retransmit everything".
    // Signed like any ACK, so only the real destination can reset
    // a sender's tracker.
    fn send_reset_ack(&mut self, packet_id: &str, total: usize, next_hop: Option<&str>) {
        // The last-ACK tracking is cleared only once the reset
        // actually goes out: a budget-suppressed reset leaves
        // the state as it was, so nothing about the suppression
        // blocks a later retry.
        if self.send_ack(packet_id, total, &[], next_hop) {
            self.last_ack_sent
                .retain(|(k, _)| k != &(packet_id.to_string(), total));
        }
    }

    // True when `node_id` is an address of this node: the
    // current id or one retired by rotation and kept as a
    // delivery alias (SPEC section 4.6).
    fn is_own_address(&self, node_id: &str) -> bool {
        node_id == self.node_id || self.old_node_ids.iter().any(|id| id == node_id)
    }

    // Record an ACK against a tracked reliable send. True only
    // when it belongs to the tracked packet AND is genuine:
    // right fragment count (the caller already matched the
    // packet id), and signed by the packet's destination or by
    // a key that destination verifiably rotated to — a packet
    // built before the sender learned the rotation is delivered
    // through the retired alias and ACKed with the current key,
    // so the exact destination alone would never confirm it
    // (SPEC sections 4.6/6.6). The chain is the recorded one
    // only (`KeyRegistry::chain_ids`, same hop and cycle rules
    // as `resolve`), the signature must verify under that
    // signer, and a destination with no known rotation is a
    // one-id chain, so an unknown signer fails closed exactly
    // as before. Revocation is deliberately not consulted: an
    // exact ACK from a revoked destination always recorded, and
    // this round does not change that contract. Completion
    // needs a single complete ACK — partial bitmaps only say
    // which unauthenticated fragment bytes the destination
    // holds, and their union can cover every index while no
    // version ever verified. An empty bitmap is the
    // destination's reset: every confirmation is cleared.
    fn record_ack(registry: &KeyRegistry, state: &mut ReliableState, ack: &Ack) -> bool {
        if ack.total != state.total as i128 {
            return false;
        }
        let signer_id = node_id_from_public_key(&ack.signer_pubkey);
        if !registry
            .chain_ids(&state.destination)
            .iter()
            .any(|id| id == &signer_id)
            || !ack.verify(&signer_id)
        {
            return false;
        }
        if ack.received.is_empty() {
            state.received.clear();
            state.complete = false;
        } else if ack.is_complete() {
            state.received = (0..state.total).collect();
            state.complete = true;
        } else {
            state
                .received
                .extend(ack.received.iter().map(|&index| index as usize));
        }
        true
    }

    // -- relay fragment repair -----------------------------------------
    // A fragment lost downstream of a relay used to be
    // unrecoverable: the relay's partial was deleted when the
    // packet completed, the sender -- told exactly what was
    // missing by the destination's signed partial ACK -- resent
    // only the missing fragments, and that resend could never
    // reassemble at the relay again. The repair is a bounded cache
    // plus signed evidence plus the resend as the timing. Neither
    // half alone works: partial ACKs arrive during the downstream
    // burst (they say "not yet arrived", not "lost") and after the
    // burst no new ACK comes unless something reaches the
    // destination, so there is no timer to repair on; and in a
    // flood, duplicate same-version fragments from other relays
    // are normal, so re-emitting on each one would multiply flood
    // traffic with no evidence anything was lost. The signed ACK
    // is the evidence of what the destination lacks, the sender's
    // resend is the timing. Zero wire-format change; broadcasts
    // get no cache and destination behavior is unchanged.
    //
    // Honest limits: recovery needs a signed partial or reset ACK
    // to have reached this relay and a later copy of the missing
    // fragment to arrive while the entry lives (120 s, 32 entries,
    // oldest evicted first). If every downstream fragment was
    // lost, no ACK exists and this never fires; if the entry
    // expired or was evicted, the resend reassembles into the
    // router's duplicate and dies there, as before. The
    // destination's own partial expires after 60 s, which bounds
    // the useful window further. A sender configured for more
    // resend rounds than the cap gets at most four relay repairs
    // per fragment per relay. A replayed genuine fragment plus a
    // replayed stale partial ACK can draw capped, budget-charged
    // re-emissions of genuine fragments (one fragment in, at most
    // one fragment out, four per fragment); forged chunks draw
    // nothing. A flood of valid signed packets can evict entries
    // oldest first.

    // Lazy expiry, on fragment and ACK handling: an entry older
    // than RELAY_REPAIR_TTL_MS on the node's clock (the same clock
    // the control-frame budget and presence read) is gone.
    fn purge_expired_relay_repairs(&mut self) {
        if self.relay_repair_cache.is_empty() {
            return;
        }
        let now_ms = self.now_ms();
        self.relay_repair_cache
            .retain(|entry| now_ms.saturating_sub(entry.created_at_ms) <= RELAY_REPAIR_TTL_MS);
    }

    fn relay_repair_key(packet: &Packet, total: usize) -> RelayRepairKey {
        (
            packet.packet_id.clone(),
            packet.origin.clone(),
            packet.destination.clone(),
            packet.ttl,
            total,
        )
    }

    // Keep a verified fragmented unicast packet this node is about
    // to relay, so a fragment lost on the downstream transmission
    // can be repaired later. Returns the key only when this call
    // created the entry, so the caller can delete exactly that
    // entry -- never a pre-existing one -- when the router does
    // not relay or store the packet. An entry already held for the
    // same key is kept untouched: its evidence and repair counters
    // must not reset. `verified` already means the origin matches
    // its key and the signature and TTL proof verify, and the
    // fragment header's TTL version was already required to equal
    // the packet's own TTL.
    fn cache_relay_repair(
        &mut self,
        packet: &Packet,
        total: usize,
        chunks: &[Vec<u8>],
        encoded_bytes: usize,
        verified: bool,
    ) -> Option<RelayRepairKey> {
        if !verified
            || packet.ttl < 2 // a TTL-1 relay copy is dropped by the router
            || packet.destination == self.node_id
            || packet.destination == BROADCAST_DESTINATION
            || self.old_node_ids.contains(&packet.destination)
            || packet.origin == self.node_id
            || self.old_node_ids.contains(&packet.origin)
            || self.key_registry.is_revoked(&packet.origin)
        {
            return None;
        }
        let key = Self::relay_repair_key(packet, total);
        if self
            .relay_repair_cache
            .iter()
            .any(|entry| Self::relay_repair_key(&entry.packet, entry.total) == key)
        {
            return None;
        }
        let created_at_ms = self.now_ms();
        self.relay_repair_cache.push(RelayRepairEntry {
            packet: packet.clone(),
            chunk_hashes: chunks
                .iter()
                .map(|chunk| Sha256::digest(chunk).into())
                .collect(),
            total,
            encoded_bytes,
            created_at_ms,
            missing: BTreeSet::new(),
            repair_counts: vec![0; total],
        });
        // The caps are enforced only once the router keeps the
        // entry (`trim_relay_repair_cache`): evicting here would
        // let a copy that dies as a duplicate -- the normal echo
        // of every flood -- or a rate-limited packet push an
        // honest entry out without ever being relayed.
        Some(key)
    }

    // Evict oldest repair entries until the count and byte caps
    // hold; runs after routing, not at creation (see above).
    fn trim_relay_repair_cache(&mut self) {
        while self.relay_repair_cache.len() > MAX_RELAY_REPAIR_PACKETS
            || (self.relay_repair_cache.len() > 1
                && self
                    .relay_repair_cache
                    .iter()
                    .map(|entry| entry.encoded_bytes)
                    .sum::<usize>()
                    > MAX_RELAY_REPAIR_BYTES)
        {
            self.relay_repair_cache.remove(0);
        }
    }

    // Signed-ACK evidence, recorded only after the signer's
    // signature verified and before any deduplication, spent-TTL
    // or budget return: a spent or duplicate copy is still signed
    // evidence of what the destination lacks. The signer names the
    // destination, so only entries addressed to it are touched --
    // addressed to it or to a retired alias of it: a packet cached
    // under a retired address is reset or confirmed under the
    // current key (SPEC sections 4.6/6.6), and evidence this relay
    // refused to hear would leave the sender's whole
    // retransmission consumed by this cache as known duplicates
    // with nothing missing, so a poisoned alias packet could never
    // complete through a relay that had already carried it. The
    // chain is the recorded one only (`KeyRegistry::chain_ids`,
    // every link signed by the previous key), so this trusts no
    // key the exact match would not; a relay that never learned
    // the rotation records nothing, as before -- its cache still
    // consumes the retransmission, an honest limit of a partition
    // the rotation announcement never crossed. A
    // complete ACK clears the missing set; an empty-bitmap reset
    // means the destination discarded its reassembly, so every
    // index is missing and each resent fragment can repair its
    // downstream twin; a partial overwrites with the bitmap's
    // complement -- the last signed statement heard. A replayed
    // stale ACK can therefore only cause bounded, capped,
    // budget-charged re-emissions of genuine fragments.
    fn record_relay_repair_evidence(&mut self, ack: &Ack, signer_id: &str) {
        // Disjoint field borrows: the cache is mutated while the
        // registry answers which keys a destination verifiably
        // rotated to.
        let registry = &self.key_registry;
        for entry in &mut self.relay_repair_cache {
            if entry.packet.packet_id != ack.packet_id
                || entry.total as i128 != ack.total
                || !registry
                    .chain_ids(&entry.packet.destination)
                    .iter()
                    .any(|chain_id| chain_id == signer_id)
            {
                continue;
            }
            if ack.is_complete() {
                entry.missing.clear();
            } else if ack.received.is_empty() {
                entry.missing = (0..entry.total).collect();
            } else {
                entry.missing = (0..entry.total)
                    .filter(|index| !ack.received.contains(&(*index as i128)))
                    .collect();
            }
        }
    }

    // A late fragment of a packet this node already relayed. True
    // when the fragment is a known duplicate and was consumed --
    // it never starts a new partial, whatever happens next; false
    // when it is not, and normal reassembly decides. A chunk-hash
    // mismatch is not a hit and deletes nothing: a forged fragment
    // must not be able to evict the cache.
    //
    // The repair itself fires only when the destination's signed
    // ACKs say this index is lacking and the per-fragment cap has
    // room. The downstream fragment is built from the cached
    // verified packet, never from air bytes: the forwarded version
    // (one hop spent, proof advanced -- the exact `forwarded()` the
    // router used), encoded and fragmented exactly as the normal
    // fragmented transmit path does. This node has one transmit
    // path, not a transport list, so "no fragmenting transport" is
    // a frame cap the forwarded packet fits whole (or a packet
    // that cannot be fragmented): nothing is emitted then, and
    // nothing is emitted either when the downstream fragment count
    // differs from the upstream total, since the index mapping
    // would be a guess (in practice the CBOR TTL and proof sizes
    // are constant, so the counts match). One logical repair is
    // one control-frame budget charge however it is transported;
    // a denied charge emits nothing and does not increment the
    // count, so a later resend can try again.
    fn repair_late_fragment(&mut self, fragment: &Fragment, total: usize) -> bool {
        let Some(destination) = fragment.destination.as_deref() else {
            return false; // no unicast destination: broadcasts get no cache
        };
        if destination == self.node_id
            || destination == BROADCAST_DESTINATION
            || self.old_node_ids.iter().any(|id| id == destination)
        {
            return false;
        }
        let index = fragment.index as usize;
        let chunk_hash: [u8; 32] = Sha256::digest(&fragment.chunk).into();
        // The origin is in the key but not in the fragment, so the
        // bounded table is scanned; the chunk hash is part of the
        // match, so another origin's entry reusing the id can
        // neither claim this fragment nor block the genuine entry.
        let Some(pos) = self.relay_repair_cache.iter().position(|entry| {
            entry.packet.packet_id == fragment.packet_id
                && entry.packet.destination == destination
                && fragment.ttl == Some(entry.packet.ttl)
                && entry.total == total
                && entry.chunk_hashes.get(index) == Some(&chunk_hash)
        }) else {
            return false;
        };
        let entry = &self.relay_repair_cache[pos];
        if !entry.missing.contains(&index)
            || entry.repair_counts.get(index).copied().unwrap_or(0)
                >= MAX_RELAY_REPAIRS_PER_FRAGMENT
        {
            return true; // known duplicate, no evidence or no cap room
        }
        // Everything needed is extracted owned before the budget
        // and the transmission, so no cache borrow is held across
        // either.
        let forwarded = entry.packet.forwarded();
        let Some(frame) = encode_packet(&forwarded) else {
            return true;
        };
        if !needs_fragmentation(&frame, self.max_frame_bytes) || !Self::fragmentable(&forwarded)
        {
            return true;
        }
        let Ok(fragments) = fragment_bytes(
            &frame,
            &forwarded.packet_id,
            self.max_frame_bytes,
            Some(&forwarded.destination),
            Some(forwarded.ttl),
        ) else {
            return true;
        };
        if fragments.len() != total {
            return true;
        }
        if !self.consume_control_frame_budget() {
            return true; // not counted: a later resend can try again
        }
        // Counted before transmitting, so the cap holds however the
        // transmission is wired up.
        if let Some(count) = self
            .relay_repair_cache
            .get_mut(pos)
            .and_then(|entry| entry.repair_counts.get_mut(index))
        {
            *count += 1;
        }
        // The normal fragmented transmit path for one index: routed
        // unicast to the next hop when a route is known, flood
        // fallback when the directed send reaches nobody, flood
        // when no route is known.
        self.transmit_fragments(&forwarded, &fragments, &[index]);
        true
    }

    // An ACK frame arrived: record it if it answers a packet this
    // node sent reliably, then forward it onward — unless this
    // node is its final recipient (it originated the packet), a
    // copy at this TTL or better was already forwarded, or its
    // TTL is spent. Verification happens before the ACK is
    // remembered: a relay verifies the signature against the
    // signer key in the frame and deduplicates per signer and
    // signed total (see the `seen_acks` field), so a forged ACK
    // injected mid-path — garbage signature under the
    // destination's key, or a valid signature under an attacker's
    // key — cannot poison the deduplication and eat the genuine
    // ACK, and neither can a genuinely signed ACK for another
    // fragment count sharing its bitmap bytes. Forwarding
    // follows the breadcrumb return path when one is recorded,
    // flooding otherwise (and whenever the directed
    // send is refused).
    fn handle_ack(&mut self, frame: &[u8]) {
        let Ok(ack) = decode_ack(frame) else {
            return; // malformed ACK: ignored silently
        };
        self.purge_expired_relay_repairs();
        // Disjoint field borrows: the tracker entry is mutated
        // while the registry answers which keys the destination
        // verifiably rotated to.
        let registry = &self.key_registry;
        if let Some(state) = self
            .ack_tracker
            .iter_mut()
            .find(|state| state.packet.packet_id == ack.packet_id)
        {
            if Self::record_ack(registry, state, &ack) {
                return; // genuine ACK for my packet: it ends here
            }
            // Rejected by the tracker: not eaten. An id is only
            // unique per origin, so this may answer another
            // origin's packet reusing the id for a different
            // destination — it falls through to the relay path.
        }
        // The ACK's signer is the destination it answers for —
        // or a key that destination rotated to, when the packet
        // still carries the retired address.
        let signer_id = node_id_from_public_key(&ack.signer_pubkey);
        let sent_destinations = self
            .sent_packet_ids
            .iter()
            .find(|(id, _)| id == &ack.packet_id)
            .map(|(_, destinations)| destinations.clone());
        if sent_destinations
            .as_ref()
            .is_some_and(|destinations| destinations.contains(&signer_id))
        {
            // I originated this packet to that destination
            // best-effort (or the tracker already rejected the
            // ACK): it ends here too. The same id signed by a
            // different destination is relayed below.
            return;
        }
        // The chain-widened half of the same shortcut, decided
        // here but honored only after the signature verifies
        // below: neither half writes state, so an unverified
        // copy being eaten could not block the genuine ACK
        // either way, but the widened match still never decides
        // on an unverified shape — a garbage signature under a
        // successor's public key dies as a forgery, not as "my
        // packet". Id reuse by another origin to the same
        // destination was already eaten by the exact shortcut;
        // widening adds only that destination's own later keys.
        let chain_of_sent = sent_destinations.as_ref().is_some_and(|destinations| {
            destinations.iter().any(|destination| {
                self.key_registry
                    .chain_ids(destination)
                    .iter()
                    .any(|id| id == &signer_id)
            })
        });
        if !ack.verify_signer() {
            return; // forged signature: neither remembered nor forwarded
        }
        if chain_of_sent {
            return; // my packet, ACKed by the destination's later key
        }
        // Signed evidence for relay repair, before the
        // deduplication, spent-TTL and budget returns below: a
        // spent or duplicate copy still says, signed, what the
        // destination lacks. ACKs that end at this node returned
        // above and touch nothing -- the cache never holds this
        // node's own packets.
        self.record_relay_repair_evidence(&ack, &signer_id);
        let key = (
            ack.packet_id.clone(),
            ack.total,
            ack.bitmap.clone(),
            ack.signer_pubkey.clone(),
        );
        // A duplicate only at or below the best TTL already
        // forwarded: a strictly better copy re-floods past a
        // deflated first forward (see
        // control_frame_is_duplicate). The signature was
        // verified above, before this check, so a better TTL
        // never forwards a forged ACK.
        if Self::control_frame_is_duplicate(&self.seen_acks, &key, ack.ttl) {
            return; // already forwarded this ACK at this TTL or better
        }
        if ack.ttl <= 1 {
            // Spent TTL: not forwarded, and NOT remembered as seen,
            // like rotations and revocations above. The TTL is
            // unsigned, so anyone who heard the genuine ACK can
            // re-emit its exact signed fields at TTL 1 (a long
            // honest path delivers such a copy too); remembering
            // it made the healthy copy read as a duplicate of a
            // frame never emitted here, so the sender never learned
            // of the delivery -- and for a reset ACK (empty bitmap)
            // never retransmitted everything (SPEC section 6.6).
            // The honest cost is small: repeated spent copies are
            // never deduplicated, but every ACK copy is already
            // signature-verified above before the seen check, so a
            // replay costs the verification it always cost and
            // writes no state, spends no budget, emits nothing.
            return;
        }
        let Ok(forwarded) = encode_ack(&ack.forwarded()) else {
            self.remember_seen_ack(key, ack.ttl);
            return;
        };
        if forwarded.len() > self.max_frame_bytes {
            self.remember_seen_ack(key, ack.ttl);
            return; // the transport cannot carry it: not emitted
        }
        // Charged to the control-frame budget as one logical
        // frame however it is transported (unicast with a flood
        // fallback counts once). When the budget is exhausted
        // the ACK is NOT remembered as seen and the stored best
        // TTL is NOT raised, so a later copy retries the
        // forwarding once the budget allows instead of reading
        // as a duplicate of a frame never emitted at that TTL.
        // On an actual forward the best becomes this copy's TTL.
        if !self.consume_control_frame_budget() {
            return;
        }
        self.remember_seen_ack(key, ack.ttl);
        let next_hop = self
            .ack_breadcrumbs
            .iter()
            .find(|((id, destination), _)| id == &ack.packet_id && destination == &signer_id)
            .map(|(_, neighbor)| neighbor.clone())
            .or_else(|| {
                // A packet still addressed to a retired alias was
                // breadcrumbed under that old destination, while
                // its ACK is signed by the current key, so the
                // exact lookup above misses at every relay and
                // the ACK floods. One bounded scan — the newest
                // `MAX_ACK_BREADCRUMBS` entries at most, however
                // the table was configured -- for the same packet
                // id whose stored destination verifiably rotated
                // to this signer. The signature already verified
                // above, and every chain link is signed by the
                // previous key, so this trusts no key the exact
                // lookup would not. Pure airtime saving: no match
                // keeps the flood fallback below exactly as it
                // was. Matches naming different neighbors flood
                // too: the same id addressed to two addresses of
                // one chain is two packets (an id is only unique
                // per origin, and a verified packet reusing a
                // learned id can plant the second entry), and a
                // unicast to a reachable wrong neighbor never
                // falls back, so guessing could lose an ACK the
                // flood would have delivered.
                let skip = self
                    .ack_breadcrumbs
                    .len()
                    .saturating_sub(MAX_ACK_BREADCRUMBS);
                let mut next_hop: Option<String> = None;
                for ((id, destination), neighbor) in self.ack_breadcrumbs.iter().skip(skip) {
                    if id != &ack.packet_id
                        || !self
                            .key_registry
                            .chain_ids(destination)
                            .iter()
                            .any(|chain_id| chain_id == &signer_id)
                    {
                        continue;
                    }
                    match &next_hop {
                        Some(found) if found != neighbor => return None,
                        Some(_) => {}
                        None => next_hop = Some(neighbor.clone()),
                    }
                }
                next_hop
            });
        self.transmit_ack_frame(&forwarded, next_hop.as_deref());
    }

    // A fragment arrived. Returns Fragment while the packet is
    // incomplete, or the router's decision once it completes.
    // The signature is verified on the reassembled packet, never
    // on a single fragment (fragments carry only a CRC32), and
    // completion is confirmed to the sender only after
    // verification and actual delivery — see the branches below.
    fn handle_fragment(&mut self, frame: &[u8], from: Option<&str>) -> ReceiveStatus {
        let Ok(fragment) = decode_fragment(frame) else {
            return ReceiveStatus::Fragment; // corrupt fragment: silently ignored
        };
        self.purge_expired_relay_repairs();
        let total = fragment.total as usize;
        // No breadcrumb is recorded here: a fragment is
        // unauthenticated and its packet_id and destination travel
        // in cleartext, so recording the return path from the
        // first fragment would let one forged fragment plant that
        // path at the attacker. It is recorded below, only once a
        // reassembly completes and verifies.
        //
        // This node may already have this packet: the fragment is
        // a resend whose complete ACK was lost. Answer with a full
        // ACK instead of starting a new reassembly — but only when
        // the fragment is addressed here AND its chunk really is a
        // chunk of the completed packet (the table holds chunk
        // hashes). The same id addressed elsewhere, or addressed
        // here from another origin, is a different packet: it
        // reassembles and relays/delivers on its own. A
        // mismatching chunk drops the entry, so a later chunk that
        // happens to match cannot draw a complete ACK mid-stream.
        // "Here" includes a retired alias (SPEC sections
        // 4.6/6.6): completion is confirmed, signed with the
        // current key, for the current address and every alias
        // alike — only partial ACKs below stay current-address
        // only. A mismatching chunk addressed to an alias drops
        // the entry just as one addressed to the current id
        // always could; no new class of attacker appears, the
        // ids are equally public.
        if fragment
            .destination
            .as_deref()
            .is_some_and(|destination| self.is_own_address(destination))
        {
            let key = (fragment.packet_id.clone(), total);
            if let Some(pos) = self.completed_fragments.iter().position(|(k, _)| k == &key) {
                let chunk_hash: [u8; 32] = Sha256::digest(&fragment.chunk).into();
                let index = fragment.index as usize;
                if self.completed_fragments[pos].1.get(index) == Some(&chunk_hash) {
                    let all: Vec<usize> = (0..total).collect();
                    self.send_ack(&fragment.packet_id, total, &all, from);
                    return ReceiveStatus::Fragment;
                }
                self.completed_fragments.remove(pos);
            }
        }
        // A known duplicate of a packet this node already relayed
        // is consumed here, before the reassembler -- repaired
        // downstream when the destination's signed ACKs say that
        // fragment is lacking, silently dropped when they do not.
        // A chunk that does not hash to the cached chunk is not a
        // hit and falls through to normal reassembly below.
        if self.repair_late_fragment(&fragment, total) {
            return ReceiveStatus::Fragment;
        }
        let now_ms = self.now_ms();
        let completed = match self.reassembler.add_with_chunks_at(frame, now_ms) {
            Ok(completed) => completed,
            Err(_) => return ReceiveStatus::Fragment,
        };
        let Some((completed, chunks)) = completed else {
            // Partial: if this fragment is for the current
            // address, ACK what we hold — but only when the
            // bitmap changed, so a duplicate fragment does not
            // trigger a repeat ACK. The snapshot is this
            // fragment's exact version and this destination's
            // partial, and the ACK goes straight back to the
            // neighbor that delivered the fragment.
            // A retired alias deliberately draws NO partial ACK
            // (SPEC sections 4.6/6.6): fragments are
            // unauthenticated, and a sender who missed the
            // rotation — the likely reason the packet carries
            // the old address — would reject the current key's
            // partial and forward it, up to one flood per
            // fragment. Alias loss recovery stays coarse, full
            // retransmission rounds, and completion or reset
            // below is the one signed answer an alias packet
            // gets.
            if fragment.destination.as_deref() == Some(self.node_id.as_str()) {
                if let Some((_, received)) = self.reassembler.snapshot_version(
                    &fragment.packet_id,
                    fragment.ttl,
                    total,
                    Some(&self.node_id),
                ) {
                    let last = self
                        .last_ack_sent
                        .iter()
                        .find(|(k, _)| k == &(fragment.packet_id.clone(), total))
                        .map(|(_, received)| received.clone());
                    if last.as_ref() != Some(&received) {
                        let indices: Vec<usize> = received.iter().copied().collect();
                        // Last-ACK tracking updates only when the
                        // ACK actually goes out: a budget-
                        // suppressed partial ACK must not mark
                        // this bitmap as ACKed, or the duplicate
                        // fragment that retries later would draw
                        // no ACK even once the budget allows.
                        if self.send_ack(&fragment.packet_id, total, &indices, from) {
                            self.remember_last_ack(&fragment.packet_id, total, received);
                        }
                    }
                }
            }
            return ReceiveStatus::Fragment;
        };
        // The packet completed (or failed verification below): the
        // partial-ACK bitmap has done its job either way.
        if fragment.destination.as_deref() == Some(self.node_id.as_str()) {
            self.last_ack_sent
                .retain(|(k, _)| k != &(fragment.packet_id.clone(), total));
        }
        let packet = match Packet::from_bytes(&completed) {
            Ok(packet) => packet,
            Err(_) => {
                // Unparseable reassembly addressed to us — the
                // current address or a retired alias: a forged
                // fragment (valid CRC, wrong bytes) can do this.
                // Tell the sender to retransmit everything instead
                // of leaving it to believe the partial bitmaps.
                if fragment
                    .destination
                    .as_deref()
                    .is_some_and(|destination| self.is_own_address(destination))
                {
                    self.send_reset_ack(&fragment.packet_id, total, from);
                }
                return ReceiveStatus::Invalid;
            }
        };
        // The fragment header's TTL version must be the
        // reassembled packet's own TTL: a mismatch (including a
        // fragment carrying no TTL version) is an invalid
        // reassembly — not delivered, relayed or stored, and no
        // ACK breadcrumb is recorded from it. The fragment TTL
        // is unauthenticated, so it may only ever agree with the
        // packet, never restate it.
        if fragment.ttl != Some(packet.ttl) {
            // Addressed here — current address or retired alias
            // — with hops left, it draws the same empty-bitmap
            // reset as a poisoned reassembly, so the sender
            // retransmits the genuine version; a TTL-0 mismatch
            // is a dead copy and draws nothing.
            if self.is_own_address(&packet.destination) && packet.ttl > 0 {
                self.send_reset_ack(&fragment.packet_id, total, from);
            }
            return ReceiveStatus::Invalid;
        }
        // `packet.verify()` requires the signature AND the TTL
        // hash-chain proof; TTL 0 is genuine but dead, so it
        // records no breadcrumb either.
        let verified = (0 < packet.ttl && packet.ttl <= DEFAULT_TTL)
            && node_id_from_public_key(&packet.origin_pubkey) == packet.origin
            && packet.verify();
        // Routed ACKs: remember the return path, but only now —
        // the reassembly completed and the packet proves its
        // origin, so `from` is on a real path back toward that
        // origin. Recorded before routing, keyed by the packet's
        // own destination. The destination itself needs no
        // breadcrumb, a broadcast has no ACK to route, and a
        // packet this node originated (or tracks reliably for
        // this destination) needs none either — its ACKs end here.
        let tracked_destination = self
            .ack_tracker
            .iter()
            .find(|state| state.packet.packet_id == packet.packet_id)
            .map(|state| state.destination.clone());
        if let Some(from_node) = from {
            if from_node != self.node_id
                && !self.old_node_ids.iter().any(|id| id == from_node)
                && packet.destination != self.node_id
                && packet.destination != BROADCAST_DESTINATION
                && !self.old_node_ids.contains(&packet.destination)
                && packet.origin != self.node_id
                && !self.old_node_ids.contains(&packet.origin)
                && !self.key_registry.is_revoked(&packet.origin)
                && verified
                && tracked_destination.as_deref() != Some(packet.destination.as_str())
            {
                self.remember_breadcrumb(&packet.packet_id, &packet.destination, from_node);
            }
        }
        if self.is_own_address(&packet.destination) && !verified {
            // Poisoned reassembly, current address or retired
            // alias alike: one forged fragment with the
            // genuine TTL/total won a slot and the whole packet
            // fails verification. NEVER ACK or remember this
            // completion — that would tell the sender "delivered"
            // for a message dropped here. The signed reset makes
            // the sender retransmit every fragment. A TTL-0 copy
            // is a dead version, not a poisoning: no reset, so a
            // live version in flight is not disturbed, and the
            // completion is neither remembered nor ACKed, so the
            // live version is still accepted when it arrives.
            if packet.ttl > 0 {
                self.send_reset_ack(&fragment.packet_id, total, from);
            }
            return self.handle_packet(packet, from);
        }
        if self.is_own_address(&packet.destination) && packet.ttl > 0 {
            // Route first, then confirm: the sender stops
            // retransmitting on a complete ACK and counts it as
            // delivery, so the ACK must mean the packet was
            // actually delivered here — the router can still drop
            // a verified packet (the origin crossed its rate-limit
            // budget). A duplicate was delivered by its first
            // copy, so it confirms too. Anything else gets the
            // reset, like a poisoned reassembly. A retired alias
            // confirms exactly this way, signed with the current
            // key and charged the same one control-frame budget
            // unit as the current address: a sender who knows
            // the rotation chain accepts it, and a sender who
            // never learned the rotation gets delivery without
            // confirmation — no re-announcement is triggered,
            // by decision (SPEC sections 4.6/6.6).
            let result = self.handle_packet(packet.clone(), from);
            if matches!(result, ReceiveStatus::Delivered | ReceiveStatus::Duplicate) {
                self.remember_completed(&packet.packet_id, total, &chunks);
                let all: Vec<usize> = (0..total).collect();
                self.send_ack(&packet.packet_id, total, &all, from);
            } else {
                self.send_reset_ack(&fragment.packet_id, total, from);
            }
            return result;
        }
        // Relay repair cache, created BEFORE the router transmits:
        // the entry must already exist when the downstream burst
        // goes out, because in a synchronous medium the
        // destination's partial ACKs arrive back during that very
        // burst. This node's transmit callback cannot re-enter it,
        // so here the ACKs are fed in afterwards either way; the
        // order is kept identical to the other implementations so
        // the semantics cannot drift. When the router does not
        // relay or store the packet (invalid, rate-limited,
        // revoked, duplicate, dropped), the entry this call just
        // created is deleted again -- never a pre-existing one,
        // whose counters must not reset.
        let repair_key =
            self.cache_relay_repair(&packet, total, &chunks, completed.len(), verified);
        let result = self.handle_packet(packet, from);
        if let Some(key) = repair_key {
            if matches!(result, ReceiveStatus::Relayed | ReceiveStatus::Stored) {
                self.trim_relay_repair_cache();
            } else {
                self.relay_repair_cache
                    .retain(|entry| Self::relay_repair_key(&entry.packet, entry.total) != key);
            }
        }
        result
    }

    fn receive_packet_bytes(&mut self, frame: &[u8], from: Option<&str>) -> ReceiveStatus {
        match Packet::from_bytes(frame) {
            Ok(packet) => self.handle_packet(packet, from),
            Err(_) => ReceiveStatus::Invalid,
        }
    }

    // Controlled flooding, mirroring rmp/router.py Router.handle —
    // including its order of checks, which is load-bearing: the
    // schema gate (TTL hash-chain proof included) first, so an
    // inflated-TTL copy is invalid before deduplication and is
    // never remembered; then deduplication, the genuine TTL-0
    // drop WITHOUT remembering (a dead copy must not poison a
    // later live copy of the same packet), signature validity,
    // the per-origin rate limit, and only then is the packet
    // remembered.
    // Record that `from_node` spoke to us directly (SPEC section
    // 4.2; `rmp/node.py` _note_neighbor). A neighbor that
    // (re)appears is a chance to deliver what was stored for it.
    // This node is never its own neighbor: a relayed copy of its
    // own packet (or one addressed to a retired alias) coming
    // back must not record it as a peer in range. A sender with
    // no accepted beacon is remembered with its last-heard time,
    // bounded and expiring like a beacon neighbor; a beacon
    // neighbor's expiry is the beacon table's job, so it is not
    // tracked here. Only the transport-reported sender counts —
    // a relayed packet's origin may be several hops away and an
    // unverified origin may be forged, so neither teaches a
    // neighbor.
    fn note_neighbor(&mut self, from_node: Option<&str>) {
        let Some(from_node) = from_node.filter(|id| !id.is_empty()) else {
            return;
        };
        if from_node == self.node_id || self.old_node_ids.iter().any(|id| id == from_node) {
            return;
        }
        let is_beacon_neighbor = self.neighbors.iter().any(|info| info.node_id == from_node);
        let is_new = !is_beacon_neighbor
            && !self.heard_neighbors.iter().any(|(id, _)| id == from_node);
        if !is_beacon_neighbor {
            // Refresh moves the entry to the newest place, so the
            // cap below forgets the longest-silent sender first.
            self.heard_neighbors.retain(|(id, _)| id != from_node);
            let now_ms = self.now_ms();
            self.heard_neighbors.push((from_node.to_string(), now_ms));
            while self.heard_neighbors.len() > self.max_heard_neighbors {
                self.heard_neighbors.remove(0);
            }
        }
        if is_new {
            // Stored packets for this neighbor, plus broadcasts/SOS
            // stored when nobody was in range (the reference
            // retries exactly those two destinations).
            self.retry_pending_for(Some(from_node));
        }
    }

    fn handle_packet(&mut self, packet: Packet, from: Option<&str>) -> ReceiveStatus {
        // Canonical fields and payload schema first (see
        // `packet_schema_valid`): a malformed signed packet is
        // simply invalid — never delivered, relayed or stored,
        // never remembered by deduplication (so it cannot poison
        // a later genuine packet reusing its id), never charged
        // to the origin's rate-limit budget, and the sender is
        // not recorded as a neighbor on its say-so, as in Python.
        if !packet_schema_valid(&packet) {
            return ReceiveStatus::Invalid;
        }
        // Timestamp freshness, with the schema gate's result
        // and place: a packet dated more than
        // MAX_FUTURE_SKEW_MS ahead of this node's clock
        // (strictly more; exactly at the bound is accepted)
        // is simply invalid, for every packet type — an
        // official BROADCAST included — before neighbor
        // recording, deduplication, rate limiting, delivery,
        // relay and store, so it cannot poison a later genuine
        // packet reusing its id. An old packet is not rejected
        // for its age: store-and-forward traffic may
        // legitimately arrive days after it was signed.
        if packet_timestamp_future(&packet.timestamp, self.now_ms()) {
            return ReceiveStatus::Invalid;
        }
        // Packets from a revoked origin are dropped before
        // routing (SPEC section 4.6): not delivered, not
        // relayed, not stored, and not remembered — the check
        // precedes deduplication, so even a duplicate copy of a
        // packet first seen before the revocation reads as
        // revoked, as in Python.
        if self.key_registry.is_revoked(&packet.origin) {
            return ReceiveStatus::Revoked;
        }
        // The sender is recorded as a neighbor only past the
        // revoked check, so nothing stored for a revoked sender
        // is retried either (as in Python).
        self.note_neighbor(from);
        let key = (packet.origin.clone(), packet.packet_id.clone());
        let already_seen = self.seen.contains_key(&key);
        let best_ttl = self.seen.get(&key).copied().flatten();
        // A copy with more hops left than the best copy already
        // processed is processed again (relayed further): hearing a
        // packet first via a long detour must not starve the nodes
        // behind this one. The application still gets it only once.
        // A packet originated here (best TTL None) is always a
        // duplicate.
        if already_seen && (best_ttl.is_none() || packet.ttl <= best_ttl.unwrap()) {
            return ReceiveStatus::Duplicate;
        }
        if packet.ttl == 0 {
            return ReceiveStatus::Dropped;
        }
        if packet.ttl < 0 || packet.ttl > DEFAULT_TTL {
            return ReceiveStatus::Invalid;
        }
        if !packet.verify() {
            // Origin/key mismatch, bad signature, or a TTL proof
            // that does not authenticate the TTL (the schema gate
            // already caught the last; verify requires both).
            return ReceiveStatus::Invalid;
        }
        // Only validly signed packets count against an origin's
        // budget, and a better-TTL copy of an already-processed
        // packet is not charged again: the origin already paid for
        // it once.
        if !already_seen && !self.rate_check(&packet.origin) {
            return ReceiveStatus::RateLimited;
        }
        self.remember(&packet.origin, &packet.packet_id, Some(packet.ttl));

        // A retired address is still this node (key rotation,
        // SPEC section 4.6): packets addressed to it are
        // delivered here, so a peer that missed the announcement
        // keeps reaching the node.
        let is_mine =
            packet.destination == self.node_id || self.old_node_ids.contains(&packet.destination);
        let is_broadcast = packet.destination == BROADCAST_DESTINATION;
        if (is_mine || is_broadcast) && !already_seen {
            self.deliver(packet.clone());
        }
        if is_mine {
            return ReceiveStatus::Delivered; // reached its destination; no relay
        }

        // TTL counts transmissions, so a copy arriving with TTL 1
        // has just spent its last one: forwarding it would mint a
        // TTL-0 copy every node drops without delivery, and
        // reporting that Relayed (or Stored, when nobody was in
        // range) would claim progress that cannot happen. Do not
        // transmit and do not store it. A broadcast was already
        // delivered locally above, so it ends here delivered; a
        // unicast for somebody else is honestly dropped. The copy
        // stays remembered at its best TTL above, so a later copy
        // with more hops left still relays.
        if packet.ttl <= 1 {
            return if is_broadcast {
                ReceiveStatus::Delivered
            } else {
                ReceiveStatus::Dropped
            };
        }

        // Relay the flooded copy with one hop spent and the TTL
        // proof advanced one chain step (`Packet::forwarded`).
        let forwarded = packet.forwarded();
        let Some(reached) = self.transmit_packet(&forwarded) else {
            // No frame this node can write carries it whole inside
            // the receiver cap: dropped honestly -- nothing
            // transmitted, nothing stored to retry the same
            // impossibility, and never Relayed on a transport's
            // byte count. A broadcast was already delivered
            // locally above, so it ends delivered, as a spent-TTL
            // broadcast does; the copy stays remembered at its best
            // TTL, so a later copy is judged the same way, not
            // re-emitted.
            return if is_broadcast {
                ReceiveStatus::Delivered
            } else {
                ReceiveStatus::Dropped
            };
        };
        // Store-and-forward: a unicast relay that reached nobody is
        // kept for the next neighbor. (The transmit contract
        // reports how many neighbors were reached, not which, so
        // "somebody heard it" is where this node's responsibility
        // ends; the Python router can also store when the
        // destination itself was not among those reached.)
        // Broadcasts are not stored by a relay — the origin stores
        // its own when nobody heard it.
        if !is_broadcast && reached == 0 {
            self.queue_pending(packet);
            return ReceiveStatus::Stored;
        }
        ReceiveStatus::Relayed
    }

    fn deliver(&mut self, packet: Packet) {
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
        if packet.packet_type == "BROADCAST"
            && truthy(packet.payload.get_text_key("official"))
            && !(self
                .trusted_official_keys
                .iter()
                .any(|key| key.as_slice() == packet.origin_pubkey.as_slice())
                && packet.verify())
        {
            self.official_dropped += 1;
            return;
        }
        // A payment intent is delivered only when the intent
        // itself verifies (SPEC section 8): the packet signature
        // proves who sent the packet, but the promise inside must
        // also be signed by that same payer, name this packet's
        // destination as payee, carry a positive amount, and be
        // unexpired — otherwise anyone could relay (or fabricate)
        // a promise in someone else's name, or resurrect an old
        // one. An intent that fails is counted and not delivered;
        // relaying continues, as with an untrusted official
        // announcement. Passing proves a signed promise only, not
        // money, balance, or settlement.
        if packet.packet_type == "PAYMENT_INTENT" {
            if !payment_intent_deliverable(&packet, self.now_ms() as f64 / 1000.0) {
                self.payment_dropped += 1;
                return;
            }
            // Replay-by-rewrap dedup: packet dedup keys on
            // (origin, packet_id), so the same signed intent in a
            // fresh packet would deliver twice and read as two
            // promises. The gate above proved payer == packet
            // origin and a non-empty intent_id, so that pair is
            // the delivery key. Only authentic intents are
            // recorded — a forged copy arriving first must never
            // block the genuine intent behind it. A duplicate is
            // counted and not delivered; relaying continues.
            let intent_id = packet
                .payload
                .get_text_key("intent")
                .and_then(|intent| intent.get_text_key("intent_id"))
                .and_then(Value::as_text)
                .unwrap_or_default();
            let key = (packet.origin.clone(), intent_id.to_string());
            if self.delivered_payment_intents.contains(&key) {
                self.payment_duplicates += 1;
                return;
            }
            self.delivered_payment_intents.insert(key.clone());
            self.delivered_payment_intent_order.push_back(key);
            while self.delivered_payment_intent_order.len() > MAX_DELIVERED_PAYMENT_INTENTS {
                match self.delivered_payment_intent_order.pop_front() {
                    Some(oldest) => {
                        self.delivered_payment_intents.remove(&oldest);
                    }
                    None => break,
                }
            }
        }
        let mut text = None;
        match packet.packet_type.as_str() {
            "TEXT" => {
                if !truthy(packet.payload.get_text_key("encrypted")) {
                    text = packet
                        .payload
                        .get_text_key("text")
                        .and_then(Value::as_text)
                        .map(str::to_string);
                } else if packet.destination == self.node_id
                    || self.old_node_ids.contains(&packet.destination)
                {
                    // Delivered, but not readable by this node when
                    // decryption fails (for example encrypted to
                    // the retired key): text stays None.
                    text = self.decrypt_text(&packet).ok();
                }
            }
            "SOS" | "BROADCAST" => {
                text = packet
                    .payload
                    .get_text_key("text")
                    .and_then(Value::as_text)
                    .map(str::to_string);
            }
            _ => {}
        }
        let entry = InboxEntry { packet, text };
        let entry_bytes = encoded_packet_len(&entry.packet);
        // The application hears about this entry last, from a
        // clone queued below (see `OnMessageFn`): calling the
        // callback here, before the inbox push, let one panic in
        // application code lose the message, the relay or ACK the
        // cascade still owed, and the callback itself, which was
        // taken out and never restored -- with the packet already
        // remembered, so no later copy could deliver it either.
        // No callback installed now, no clone: a callback
        // installed later is never handed a stale delivery.
        let notification = self.on_message.is_some().then(|| entry.clone());
        self.inbox.push_back(entry);
        self.inbox_bytes += entry_bytes;
        // Past either inbox cap — count (`max_inbox`) or total
        // encoded bytes (`max_inbox_bytes`, see
        // `MAX_INBOX_BYTES`) — the oldest entries are evicted
        // and counted in `inbox_dropped`. The just-delivered
        // newest entry is always kept, even when it alone
        // exceeds a tiny configured byte cap.
        while self.inbox.len() > self.max_inbox
            || (self.inbox_bytes > self.max_inbox_bytes && self.inbox.len() > 1)
        {
            match self.inbox.pop_front() {
                Some(evicted) => {
                    self.inbox_bytes = self
                        .inbox_bytes
                        .saturating_sub(encoded_packet_len(&evicted.packet));
                    self.inbox_dropped += 1;
                }
                None => break,
            }
        }
        // Queued only now, with the inbox settled: the clone is
        // what the callback sees, so an eviction above can cost a
        // notification nothing.
        if let Some(notification) = notification {
            self.queued_message_callbacks.push_back(notification);
        }
    }

    // Report every queued delivery to the application, oldest
    // first, at the end of the outermost receive cascade. Each
    // entry is popped before its call, so it is reported exactly
    // once however the call ends -- a panicking callback is not
    // retried on the same entry, the inbox stays the record --
    // and each call is isolated: the panic is caught, the
    // callback is restored, and the entries behind it are still
    // reported in order. `AssertUnwindSafe` is honest here
    // because the callback can touch nothing of this node's: it
    // holds only the popped entry, and the callback itself is
    // taken out for the call, so unwinding through application
    // code leaves no node state half-written. Under
    // `panic = "abort"` none of this runs (see `OnMessageFn`).
    fn drain_message_callbacks(&mut self) {
        if self.on_message.is_none() {
            // Entries queue only while a callback is installed and
            // safe Rust cannot remove it mid-cascade, so this is
            // defensive: nobody is listening, and the queue is
            // dropped rather than handed to a callback installed
            // later.
            self.queued_message_callbacks.clear();
            return;
        }
        while let Some(entry) = self.queued_message_callbacks.pop_front() {
            let Some(mut on_message) = self.on_message.take() else {
                break; // unreachable in safe Rust; the entry is spent
            };
            let _ = catch_unwind(AssertUnwindSafe(|| on_message(&entry)));
            // Restored whether the call returned or panicked. The
            // callback cannot have replaced itself meanwhile: it
            // never held the node.
            self.on_message = Some(on_message);
        }
    }

    // -- deduplication and rate limiting -------------------------------

    fn remember(&mut self, origin: &str, packet_id: &str, best_ttl: Option<i32>) {
        let key = (origin.to_string(), packet_id.to_string());
        if let Some(current) = self.seen.get_mut(&key) {
            // A better-TTL copy raises the recorded best; an
            // originated packet (None) stays a permanent duplicate.
            if let (Some(current_ttl), Some(new_ttl)) = (*current, best_ttl) {
                if new_ttl > current_ttl {
                    *current = Some(new_ttl);
                }
            }
            return;
        }
        while self.seen.len() >= self.max_seen_packets {
            match self.seen_order.pop_front() {
                Some(oldest) => {
                    self.seen.remove(&oldest); // oldest forgotten
                }
                None => break,
            }
        }
        self.seen.insert(key.clone(), best_ttl);
        self.seen_order.push_back(key);
    }

    // Sliding-window budget per origin (rmp/limits.py): the packet
    // that crosses the budget blocks the origin, and blocked
    // packets are not counted, so the window is not extended
    // forever.
    fn rate_check(&mut self, origin: &str) -> bool {
        let now_ms = self.now_ms();
        if let Some(pos) = self.rate.iter().position(|(o, _)| o == origin) {
            let (origin, mut entry) = self.rate.remove(pos);
            if now_ms < entry.blocked_until_ms {
                self.rate.push((origin, entry)); // still active: refresh its place
                return false;
            }
            entry
                .arrivals
                .retain(|t| *t > now_ms - self.rate_limit_window_ms);
            if entry.arrivals.len() >= self.rate_limit_packets {
                entry.blocked_until_ms = now_ms + self.rate_limit_block_ms;
                self.rate.push((origin, entry));
                return false;
            }
            entry.arrivals.push(now_ms);
            self.rate.push((origin, entry));
            return true;
        }
        while self.rate.len() >= self.rate_limit_max_tracked_origins {
            // Forget the least recently active origin that is not
            // blocked; a block is the limiter's whole answer to a
            // flooder and must not be evictable by fresh identities.
            let victim = self
                .rate
                .iter()
                .position(|(_, entry)| now_ms >= entry.blocked_until_ms)
                .unwrap_or(0);
            self.rate.remove(victim);
        }
        self.rate.push((
            origin.to_string(),
            RateEntry {
                arrivals: vec![now_ms],
                blocked_until_ms: 0,
            },
        ));
        true
    }

    // -- store-and-forward ---------------------------------------------

    // Queue a packet in store-and-forward (the store's cap,
    // expiry and higher-TTL replacement, JSON persistence when a
    // path was given). Returns whether the packet is queued
    // afterwards (already queued counts: it is stored either
    // way). A save failure keeps the in-memory entry and is
    // recorded for `store_error()`; it never errors the receive.
    fn queue_pending(&mut self, packet: Packet) -> bool {
        let packet_id = packet.packet_id.clone();
        let origin = packet.origin.clone();
        let now_seconds = self.now_ms() as f64 / 1000.0;
        let _ = self.store.add_at(packet, now_seconds);
        self.store.contains(&packet_id, Some(&origin))
    }

    /// Retry every stored packet (called when a new neighbor's
    /// beacon arrives, and callable directly). Originated packets
    /// go out at their stored TTL and proof; relayed packets go
    /// out forwarded — one hop spent, proof advanced — as they
    /// would have. Each attempt is counted
    /// in the store before transmitting, as the
    /// reference's router marks it, and the whole sweep runs in
    /// one store batch, so the queue file is rewritten once at
    /// the end instead of twice per packet: a crash mid-sweep
    /// leaves the pre-sweep file, a delivered packet may be
    /// retried after a restart (at-least-once; dedup handles
    /// copies) and attempt counts may lose this sweep's
    /// increments, but no packet stored before the sweep is
    /// lost. A packet that reaches at
    /// least one neighbor leaves the store. A stored relay copy
    /// with TTL 1 or less (a legacy or hand-edited store; the
    /// router no longer queues one) is removed without a
    /// transmission and never reported sent, since forwarding it
    /// could only mint a TTL-0 copy nobody delivers. Returns the
    /// packet_ids that reached at least one neighbor; the rest
    /// stay queued.
    pub fn retry_pending(&mut self) -> Vec<String> {
        self.retry_pending_for(None)
    }

    // `only_for` narrows the retry to packets destined to that
    // neighbor plus broadcasts — the packet-heard new-neighbor
    // trigger (`note_neighbor`); `None` retries everything.
    fn retry_pending_for(&mut self, only_for: Option<&str>) -> Vec<String> {
        if self.retrying {
            return Vec::new();
        }
        self.retrying = true;
        // One batch for the whole sweep — the snapshot's expiry
        // prune included — so a full queue costs one atomic file
        // rewrite at the end, not two per packet (an attempt
        // counted, then the delivered packet removed), which was
        // quadratic in queue size in exactly the moment the store
        // exists for. `begin_batch`/`end_batch`, not the closure
        // form: transmitting needs `&mut MeshNode` between store
        // mutations. A transport panic propagates unchanged, as
        // in `transmit_frame`, but the batch is ended and the
        // retry guard cleared first: left set, one transport
        // panic would disable every later retry and hold every
        // later save. The mutations made before the panic are
        // what that one save persists; a crash instead leaves the
        // pre-sweep file (see `retry_pending`).
        self.store.begin_batch();
        let outcome = catch_unwind(AssertUnwindSafe(|| self.retry_sweep(only_for)));
        self.store.end_batch();
        self.retrying = false;
        match outcome {
            Ok(sent) => sent,
            Err(panic) => resume_unwind(panic),
        }
    }

    // The sweep itself, run inside the store batch and retry
    // guard `retry_pending_for` holds. Transmit order is the old
    // one — attempt counted in memory, then transmit, then the
    // delivered packet removed — only persistence moved to the
    // batch's end.
    fn retry_sweep(&mut self, only_for: Option<&str>) -> Vec<String> {
        let mut sent = Vec::new();
        let now_seconds = self.now_ms() as f64 / 1000.0;
        for packet in self.store.snapshot_at(now_seconds) {
            if let Some(destination) = only_for {
                if packet.destination != destination
                    && packet.destination != BROADCAST_DESTINATION
                {
                    continue;
                }
            }
            let relay =
                packet.origin != self.node_id && !self.old_node_ids.contains(&packet.origin);
            if relay && packet.ttl <= 1 {
                // Forwarding a relay copy with TTL 1 or less spends
                // its last transmission on a TTL-0 copy every node
                // drops without delivery, so it can never deliver
                // (only a legacy or hand-edited store file can hold
                // one; the router neither relays nor stores it).
                // Remove it honestly — no transmission, and its id
                // never joins the sent list — instead of reporting
                // a false success or retrying it until expiry.
                let _ = self.store.remove(&packet.packet_id, Some(&packet.origin));
                continue;
            }
            let outgoing = if relay {
                packet.forwarded()
            } else {
                packet.clone()
            };
            let _ = self
                .store
                .mark_attempt(&packet.packet_id, Some(&packet.origin));
            match self.transmit_packet(&outgoing) {
                Some(reached) if reached > 0 => {
                    let _ = self.store.remove(&packet.packet_id, Some(&packet.origin));
                    sent.push(packet.packet_id);
                }
                Some(_) => {} // reached nobody: stays queued
                None => {
                    // Undeliverable from this node -- a pre-cap or
                    // hand-added packet no faithful frame inside
                    // the receiver cap carries (the load drops the
                    // persisted ones; this is the in-memory door).
                    // Removed and counted, never transmitted, never
                    // named sent, never retried until expiry.
                    let _ = self.store.remove(&packet.packet_id, Some(&packet.origin));
                    self.store.undeliverable_dropped += 1;
                }
            }
        }
        sent
    }
}

// ---------------------------------------------------------------------------
// Node behavior tests, mirroring impl-js/test-node.mjs plus the
// Python/SPEC beacon rules the JavaScript node does not implement
// (restart acceptance, the 0.5 s accepted-beacon gap). Simulation
// only: transmitted frames are captured and handed to the next node
// by the test; no radio is involved.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decode_ack, decode_fragment, encode_cbor, encode_fragment, fragment_bytes, Ack, Fragment,
    };
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    const T0: i64 = 1_700_000_000_000;

    type Frames = Rc<RefCell<Vec<Vec<u8>>>>;

    fn seed(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    // A node at a fixed, manually advanced clock whose transmit
    // captures frames instead of delivering them, reporting one
    // neighbor reached so nothing is queued.
    fn capturing_node(name: &str, byte: u8) -> (MeshNode, Frames, Rc<Cell<i64>>) {
        capturing_node_with(NodeOptions::named(name), byte)
    }

    fn capturing_node_with(options: NodeOptions, byte: u8) -> (MeshNode, Frames, Rc<Cell<i64>>) {
        let clock = Rc::new(Cell::new(T0));
        let node_clock = clock.clone();
        let mut node =
            MeshNode::from_seeds(options, seed(byte), seed(byte.wrapping_add(100))).unwrap();
        node.set_clock(move || node_clock.get());
        let frames: Frames = Rc::new(RefCell::new(Vec::new()));
        let captured = frames.clone();
        node.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        (node, frames, clock)
    }

    fn plain_node(name: &str, byte: u8) -> MeshNode {
        capturing_node(name, byte).0
    }

    // The same signed packet at a different TTL. A lower TTL is
    // the genuine relay copy, proof advanced by `forwarded()`
    // once per spent hop; a TTL above the packet's own (or out
    // of range) keeps the proof unchanged, which is exactly the
    // inflated copy the hash chain rejects as invalid.
    fn with_ttl(frame: &[u8], ttl: i32) -> Vec<u8> {
        let mut packet = Packet::from_bytes(frame).unwrap();
        if (0..packet.ttl).contains(&ttl) {
            while packet.ttl > ttl {
                packet = packet.forwarded();
            }
        } else {
            packet.ttl = ttl;
        }
        packet.to_cbor().unwrap()
    }

    fn is_encrypted(packet: &Packet) -> bool {
        packet.payload.get_text_key("encrypted") == Some(&Value::Bool(true))
    }

    // A packet of any type/destination/payload, properly signed
    // by `sender` — the payload-schema tests' malformed packets
    // are rejected by the schema gate, not by their signature.
    // The TTL-chain seed is derived from the fixed id per call
    // site, so the packet_id commitment is deterministic and a
    // genuine packet can deliberately reuse a malformed one's id
    // (same id, same seed, same packet_id) with a valid proof.
    fn signed_schema_packet(
        sender: &MeshNode,
        packet_type: &str,
        destination: &str,
        payload: Value,
        id: u64,
    ) -> Packet {
        let ttl_seed = (id as u128).to_be_bytes();
        let mut packet = Packet {
            packet_type: packet_type.to_string(),
            packet_id: ttl_chain_packet_id(&ttl_seed),
            origin: sender.node_id.clone(),
            origin_pubkey: sender.signing_pubkey().to_vec(),
            destination: destination.to_string(),
            ttl: DEFAULT_TTL,
            ttl_proof: ttl_seed.to_vec(),
            timestamp: micros_to_iso(T0 as i128 * 1000),
            payload,
            signature: None,
        };
        resign_schema_packet(sender, &mut packet);
        packet
    }

    fn resign_schema_packet(sender: &MeshNode, packet: &mut Packet) {
        packet.signature = Some(
            sender
                .identity
                .sign(&packet.signing_bytes().unwrap())
                .to_vec(),
        );
    }

    // The schema gate's whole promise for one frame: invalid,
    // and not delivered, relayed, stored or remembered.
    fn assert_schema_invalid_frame(receiver: &mut MeshNode, frames: &Frames, frame: &[u8]) {
        assert_eq!(receiver.receive(frame), ReceiveStatus::Invalid);
        assert!(receiver.inbox().is_empty(), "malformed packet delivered");
        assert!(frames.borrow().is_empty(), "malformed packet relayed");
        assert!(receiver.pending().is_empty(), "malformed packet stored");
        assert!(receiver.seen.is_empty(), "malformed packet remembered");
    }

    fn assert_schema_invalid(receiver: &mut MeshNode, frames: &Frames, packet: &Packet) {
        assert_schema_invalid_frame(receiver, frames, packet.to_json().unwrap().as_bytes());
    }

    #[test]
    fn beacon_teaches_neighbor_and_key_text_auto_encrypts() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        a.send_beacon().unwrap();
        b.send_beacon().unwrap();
        assert_eq!(b.receive(&a_frames.borrow()[0]), ReceiveStatus::Beacon);
        assert_eq!(a.receive(&b_frames.borrow()[0]), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors().len(), 1);
        assert_eq!(a.neighbors()[0].node_id, b.node_id);
        assert_eq!(b.neighbors()[0].node_id, a.node_id);
        assert_eq!(
            a.known_encryption_key(&b.node_id),
            Some(b.encryption_pubkey())
        );
        let packet = a
            .send_text(&b.node_id.clone(), "hello B", Encryption::Auto)
            .unwrap();
        assert!(is_encrypted(&packet));
        let frame = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("hello B"));
        assert_eq!(b.inbox()[0].packet.origin, a.node_id);
    }


    #[test]
    fn packet_heard_neighbors_expire_cap_and_retry() {
        // SPEC section 4.2, mirroring tests/test_presence.py and
        // the JavaScript check of the same name: a sender learned
        // from a packet alone (no beacon) is a neighbor until the
        // silence horizon, capped longest-silent first, and its
        // first arrival retries what was stored for it.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, b_clock) = capturing_node("B", 2);
        let c = plain_node("C", 3);

        // Stored while nobody was in range: for A, a broadcast, C.
        b.transmit = None;
        b.send_text(&a.node_id.clone(), "queued for A", Encryption::Plain)
            .unwrap();
        b.send_sos("queued SOS").unwrap();
        b.send_text(&c.node_id.clone(), "queued for C", Encryption::Plain)
            .unwrap();
        assert_eq!(b.pending().len(), 3);

        let captured = b_frames.clone();
        b.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        a.send_text(&b.node_id.clone(), "hi, no beacon", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow().last().unwrap().clone();
        assert_eq!(
            b.receive_from(&frame, Some(&a.node_id.clone())),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.heard_neighbors(), vec![a.node_id.clone()]);
        assert!(b.neighbors().is_empty()); // heard-only, no beacon
        // The new neighbor retried exactly its own packet + SOS.
        assert_eq!(b_frames.borrow().len(), 2);
        let pending = b.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].packet.destination, c.node_id);

        // Speaking again is not new: no second retry.
        a.send_text(&b.node_id.clone(), "again", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow().last().unwrap().clone();
        b.receive_from(&frame, Some(&a.node_id.clone()));
        assert_eq!(b_frames.borrow().len(), 2);

        // Expiry on the beacon silence horizon; speaking re-teaches.
        b_clock.set(T0 + NEIGHBOR_EXPIRY_MS);
        assert!(b.prune_neighbors().is_empty());
        b_clock.set(T0 + NEIGHBOR_EXPIRY_MS + 1);
        assert_eq!(b.prune_neighbors(), vec![a.node_id.clone()]);
        assert!(b.heard_neighbors().is_empty());
        a.send_text(&b.node_id.clone(), "back", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow().last().unwrap().clone();
        b.receive_from(&frame, Some(&a.node_id.clone()));
        assert_eq!(b.heard_neighbors(), vec![a.node_id.clone()]);

        // An accepted beacon takes over expiry and is not "new"
        // again: a packet queued for A meanwhile is not retried.
        b.transmit = None;
        b.send_text(&a.node_id.clone(), "queued again", Encryption::Plain)
            .unwrap();
        let before = b_frames.borrow().len();
        let captured = b_frames.clone();
        b.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        a.send_beacon().unwrap();
        let beacon = a_frames.borrow().last().unwrap().clone();
        assert_eq!(b.receive(&beacon), ReceiveStatus::Beacon);
        assert!(b.heard_neighbors().is_empty());
        assert_eq!(b.neighbors().len(), 1);
        assert_eq!(b_frames.borrow().len(), before);
        assert_eq!(b.pending().len(), 2); // for C and for A

        // This node is never its own neighbor, and an unknown
        // sender (no transport report) teaches nothing.
        let (mut d, _, _) = capturing_node("D", 4);
        a.send_text(&d.node_id.clone(), "hi D", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow().last().unwrap().clone();
        d.receive_from(&frame, Some(&d.node_id.clone()));
        assert!(d.heard_neighbors().is_empty());
        d.receive(&frame);
        assert!(d.heard_neighbors().is_empty());

        // Cap: longest-silent forgotten first, speaking refreshes.
        let mut options = NodeOptions::named("E");
        options.max_heard_neighbors = 3;
        let (mut capped, _, _) = capturing_node_with(options, 5);
        let senders: Vec<String> = (0..5).map(|i| format!("{i:064x}")).collect();
        for sender in &senders {
            capped.receive_from(&frame, Some(sender));
        }
        let mut expected = senders[2..].to_vec();
        expected.sort();
        assert_eq!(capped.heard_neighbors(), expected);
        capped.receive_from(&frame, Some(&senders[2]));
        let extra = format!("{:064x}", 99);
        capped.receive_from(&frame, Some(&extra));
        let mut expected = vec![senders[2].clone(), senders[4].clone(), extra];
        expected.sort();
        assert_eq!(capped.heard_neighbors(), expected);

        let mut options = NodeOptions::named("F");
        options.max_heard_neighbors = 0;
        assert!(MeshNode::from_seeds(options, seed(6), seed(106)).is_err());
    }

    #[test]
    fn multi_hop_relay_cannot_read_encrypted_text_destination_decrypts() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let mut c = plain_node("C", 3);
        // A and C are not neighbors and beacons are never relayed,
        // so A never learned C's key from a beacon: the explicit
        // out-of-band key is what encrypts this, as in the Python API.
        assert_eq!(a.known_encryption_key(&c.node_id), None);
        let packet = a
            .send_text(
                &c.node_id.clone(),
                "secret for C",
                Encryption::To(&c.encryption_pubkey()),
            )
            .unwrap();
        assert!(is_encrypted(&packet));
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b.inbox().len(), 0); // relayed, not delivered to B
        assert!(b.decrypt_text(&packet).is_err());
        let relayed = b_frames.borrow()[0].clone();
        assert_eq!(Packet::from_bytes(&relayed).unwrap().ttl, packet.ttl - 1);
        assert_eq!(c.receive(&relayed), ReceiveStatus::Delivered);
        assert_eq!(c.inbox()[0].text.as_deref(), Some("secret for C"));
        // Without any key the text travels readable, still signed;
        // Encryption::Plain forces that form even with a key known.
        let plain = a
            .send_text(&c.node_id.clone(), "readable", Encryption::Auto)
            .unwrap();
        assert!(!is_encrypted(&plain));
        let frame = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        let relayed = b_frames.borrow()[1].clone();
        assert_eq!(c.receive(&relayed), ReceiveStatus::Delivered);
        assert_eq!(c.inbox()[1].text.as_deref(), Some("readable"));
    }

    #[test]
    fn e2ee_roundtrip_and_tamper_rejection() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        let packet = a
            .send_text(
                &b.node_id.clone(),
                "for B only",
                Encryption::To(&b.encryption_pubkey()),
            )
            .unwrap();
        assert_eq!(b.decrypt_text(&packet).unwrap(), "for B only");
        // Altered ciphertext: the Poly1305 tag rejects it.
        let mut tampered = packet.clone();
        let Value::Map(entries) = &mut tampered.payload else {
            panic!("payload is a map")
        };
        for (key, value) in entries.iter_mut() {
            if key == &Value::text("ciphertext") {
                let Value::Text(text) = value else { panic!() };
                let mut bytes = decode_base64_canonical(text, "ciphertext").unwrap();
                bytes[0] ^= 0xff;
                *text = encode_base64(&bytes);
            }
        }
        assert!(b.decrypt_text(&tampered).is_err());
        // A third node cannot open it either, and the frame on the
        // wire carries no readable text.
        let eavesdropper = plain_node("E", 9);
        assert!(eavesdropper.decrypt_text(&packet).is_err());
        let frame = a_frames.borrow()[0].clone();
        assert!(!frame.windows(10).any(|w| w == b"for B only"));
    }

    #[test]
    fn duplicate_copies_dropped_better_ttl_relays_again() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let elsewhere = plain_node("D", 4);
        a.send_text(&elsewhere.node_id, "for D", Encryption::Auto)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        // First heard via a long detour (TTL 3), then via the short
        // path (TTL 5): the second copy must relay again or the
        // branch behind B starves. A third copy is a plain duplicate.
        assert_eq!(b.receive(&with_ttl(&frame, 3)), ReceiveStatus::Relayed);
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b.receive(&frame), ReceiveStatus::Duplicate);
        assert_eq!(b_frames.borrow().len(), 2);
        assert_eq!(Packet::from_bytes(&b_frames.borrow()[0]).unwrap().ttl, 2);
        assert_eq!(Packet::from_bytes(&b_frames.borrow()[1]).unwrap().ttl, 4);
        assert_eq!(b.inbox().len(), 0);
    }

    #[test]
    fn ttl_zero_dropped_unremembered_absurd_ttls_invalid() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let mut b = plain_node("B", 2);
        a.send_text(&b.node_id.clone(), "still alive", Encryption::Auto)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&with_ttl(&frame, 0)), ReceiveStatus::Dropped);
        assert_eq!(b.inbox().len(), 0);
        // The dead copy did not poison the live one.
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("still alive"));
        let (mut a2, a2_frames, _) = capturing_node("A2", 5);
        a2.send_text(&b.node_id.clone(), "too far", Encryption::Auto)
            .unwrap();
        let frame2 = a2_frames.borrow()[0].clone();
        assert_eq!(b.receive(&with_ttl(&frame2, 6)), ReceiveStatus::Invalid);
        assert_eq!(b.receive(&with_ttl(&frame2, -1)), ReceiveStatus::Invalid);
        assert_eq!(b.inbox().len(), 1);
    }

    #[test]
    fn ttl_one_relay_is_dropped_never_stored_or_reported_delivered() {
        // TTL counts transmissions and a TTL-0 copy is dropped
        // without delivery, so a copy arriving with TTL 1 has no
        // relay left in it: forwarding it could only waste a
        // transmission and then claim Relayed, Stored or sent for
        // a packet nobody can ever deliver.
        //
        // (a) A TTL-1 unicast for somebody else, with a neighbor
        // in range (the capturing transmit reports one reached):
        // dropped, nothing transmitted, nothing stored. It stays
        // remembered at TTL 1, so the better-TTL copy behind it
        // still relays instead of reading as a duplicate.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let elsewhere = plain_node("D", 4);
        a.send_text(&elsewhere.node_id, "last hop", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&with_ttl(&frame, 1)), ReceiveStatus::Dropped);
        assert!(b_frames.borrow().is_empty(), "TTL-1 relay transmitted");
        assert!(b.pending().is_empty(), "TTL-1 relay stored");
        assert!(b.inbox().is_empty());
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b_frames.borrow().len(), 1);
        assert_eq!(Packet::from_bytes(&b_frames.borrow()[0]).unwrap().ttl, 4);
        // With nobody in range the same copy is not Stored either:
        // the transmit is never even attempted.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let captured = b_frames.clone();
        b.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            0 // nobody in range
        }));
        a.send_text(&elsewhere.node_id, "alone", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&with_ttl(&frame, 1)), ReceiveStatus::Dropped);
        assert!(b_frames.borrow().is_empty(), "TTL-1 relay transmitted");
        assert!(b.pending().is_empty(), "TTL-1 relay stored");

        // (b) A TTL-1 broadcast is delivered here exactly once and
        // flooded no further.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        a.send_broadcast("shelter open", "info", false).unwrap();
        let frame = a_frames.borrow()[0].clone();
        let last = with_ttl(&frame, 1);
        assert_eq!(b.receive(&last), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("shelter open"));
        assert_eq!(b.receive(&last), ReceiveStatus::Duplicate);
        assert_eq!(b.inbox().len(), 1);
        assert!(b_frames.borrow().is_empty(), "TTL-1 broadcast flooded");
        assert!(b.pending().is_empty());

        // (c) A TTL-1 unicast for this node still delivers: the
        // last transmission was the one that brought it here.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        a.send_text(&b.node_id.clone(), "just made it", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&with_ttl(&frame, 1)), ReceiveStatus::Delivered);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("just made it"));
        assert!(b_frames.borrow().is_empty());
        assert!(b.pending().is_empty());

        // (d) A legacy store still holding a TTL-1 relay copy:
        // retrying it, with a neighbor reporting reached, removes
        // it without transmitting and never reports its id sent.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        a.send_text(&elsewhere.node_id, "legacy queue", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        let legacy = Packet::from_bytes(&with_ttl(&frame, 1)).unwrap();
        assert!(b.queue_pending(legacy));
        assert_eq!(b.pending().len(), 1);
        assert_eq!(b.retry_pending(), Vec::<String>::new());
        assert!(b.pending().is_empty(), "legacy TTL-1 relay kept");
        assert!(b_frames.borrow().is_empty(), "legacy TTL-1 relay sent");

        // (e) Control: a TTL-2 relay still has one transmission to
        // spend, and the TTL-1 copy it mints delivers at the
        // destination.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let mut d = plain_node("D", 4);
        a.send_text(&d.node_id.clone(), "two hops", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&with_ttl(&frame, 2)), ReceiveStatus::Relayed);
        let relayed = b_frames.borrow()[0].clone();
        assert_eq!(b_frames.borrow().len(), 1);
        assert_eq!(Packet::from_bytes(&relayed).unwrap().ttl, 1);
        assert_eq!(d.receive(&relayed), ReceiveStatus::Delivered);
        assert_eq!(d.inbox()[0].text.as_deref(), Some("two hops"));
    }

    #[test]
    fn inflated_ttl_copy_is_invalid_and_genuine_relays() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let elsewhere = plain_node("D", 4);
        a.send_text(&elsewhere.node_id, "for D", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        // The genuine copy after three relays: TTL 2, proof
        // advanced three chain steps from the originator's seed.
        let genuine = Packet::from_bytes(&with_ttl(&frame, 2)).unwrap();
        assert_eq!(genuine.ttl, 2);
        assert!(genuine.verify());
        // Inflating that copy back to TTL 5 without the seed
        // (the earlier chain values are preimages) is invalid:
        // not delivered, relayed, stored or remembered, so it
        // cannot poison the genuine copy behind it.
        let mut inflated = genuine.clone();
        inflated.ttl = DEFAULT_TTL;
        assert!(!inflated.verify());
        assert_eq!(
            b.receive(&inflated.to_cbor().unwrap()),
            ReceiveStatus::Invalid
        );
        assert!(b.inbox().is_empty());
        assert!(b_frames.borrow().is_empty());
        assert!(b.pending().is_empty());
        assert!(b.seen.is_empty());
        // The genuine TTL-2 copy relays as TTL 1 with the proof
        // advanced exactly one more step.
        assert_eq!(
            b.receive(&genuine.to_cbor().unwrap()),
            ReceiveStatus::Relayed
        );
        let relayed_frames = b_frames.borrow();
        assert_eq!(relayed_frames.len(), 1);
        let relayed = Packet::from_bytes(&relayed_frames[0]).unwrap();
        assert_eq!(relayed.ttl, 1);
        assert_eq!(
            relayed.ttl_proof,
            crate::ttl_chain_step(&genuine.ttl_proof).to_vec()
        );
        assert!(relayed.verify());
    }

    #[test]
    fn forged_tampered_and_malformed_frames_dropped_silently() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        a.send_text(&b.node_id.clone(), "genuine", Encryption::Auto)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        let mut tampered = Packet::from_bytes(&frame).unwrap();
        tampered.payload = text_map(vec![
            ("encrypted", Value::Bool(false)),
            ("text", Value::Text("forged".to_string())),
        ]);
        assert_eq!(
            b.receive(&tampered.to_cbor().unwrap()),
            ReceiveStatus::Invalid
        );
        let mut impersonated = Packet::from_bytes(&frame).unwrap();
        impersonated.origin = b.node_id.clone(); // origin does not match the key
        assert_eq!(
            b.receive(impersonated.to_json().unwrap().as_bytes()),
            ReceiveStatus::Invalid
        );
        assert_eq!(b.receive(b"not a frame"), ReceiveStatus::Invalid);
        assert_eq!(b.receive(&[]), ReceiveStatus::Invalid);
        // A malformed ACK is ignored silently, like a forged one:
        // status ack, no reply, nothing forwarded.
        let ack_frame =
            encode_cbor(&Value::Map(vec![(Value::Int(1), Value::text("RMP-ACK"))])).unwrap();
        assert_eq!(b.receive(&ack_frame), ReceiveStatus::Ack);
        assert_eq!(b.inbox().len(), 0);
        assert_eq!(b_frames.borrow().len(), 0); // no reply to any of it
    }

    // Payload schema and canonical-field validation on receive
    // (F1/F2, mirroring tests/test_payload_schema.py): every
    // malformed packet below is properly signed by its origin —
    // the signature is not what rejects it. A valid signature
    // proves who signed a packet, not that its fields mean
    // anything.

    #[test]
    fn malformed_text_payloads_are_invalid_and_unremembered() {
        let sender = plain_node("sender", 1);
        let envelope = |extra: Vec<(&str, Value)>| {
            let mut pairs = vec![
                ("encrypted", Value::Bool(true)),
                ("ephemeral_pubkey", Value::Text("AA==".to_string())),
                ("nonce", Value::Text("AA==".to_string())),
                ("ciphertext", Value::Text("AA==".to_string())),
            ];
            pairs.extend(extra);
            text_map(pairs)
        };
        let malformed = vec![
            text_map(vec![]),
            text_map(vec![("text", Value::Int(123))]),
            text_map(vec![("text", Value::Null)]),
            text_map(vec![("encrypted", Value::Bool(false))]),
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Int(123)),
            ]),
            text_map(vec![
                ("encrypted", Value::Text("yes".to_string())),
                ("text", Value::Text("hi".to_string())),
            ]),
            text_map(vec![
                ("encrypted", Value::Int(1)),
                ("text", Value::Text("hi".to_string())),
            ]),
            // Envelope without the encrypted flag, and plaintext
            // mixed with an envelope field: ambiguous, not one
            // or the other.
            text_map(vec![
                ("ephemeral_pubkey", Value::Text("AA==".to_string())),
                ("nonce", Value::Text("AA==".to_string())),
                ("ciphertext", Value::Text("AA==".to_string())),
            ]),
            text_map(vec![
                ("text", Value::Text("hi".to_string())),
                ("ciphertext", Value::Text("AA==".to_string())),
            ]),
            // Encrypted but missing / mistyped envelope fields,
            // or carrying plaintext alongside the envelope.
            text_map(vec![("encrypted", Value::Bool(true))]),
            text_map(vec![
                ("encrypted", Value::Bool(true)),
                ("ephemeral_pubkey", Value::Text("AA==".to_string())),
                ("nonce", Value::Text("AA==".to_string())),
            ]),
            text_map(vec![
                ("encrypted", Value::Bool(true)),
                ("ephemeral_pubkey", Value::Int(7)),
                ("nonce", Value::Text("AA==".to_string())),
                ("ciphertext", Value::Text("AA==".to_string())),
            ]),
            envelope(vec![("text", Value::Text("hi".to_string()))]),
        ];
        for payload in malformed {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet =
                signed_schema_packet(&sender, "TEXT", &receiver.node_id.clone(), payload, 1);
            assert!(packet.verify(), "the signature is not the rejection");
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }
        // The well-formed shapes: the bare form older senders
        // use, the explicit plaintext form, the envelope form,
        // and an extra field a newer sender may add (tolerated).
        let well_formed = vec![
            text_map(vec![("text", Value::Text("hi".to_string()))]),
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("hi".to_string())),
            ]),
            envelope(vec![]),
            text_map(vec![
                ("text", Value::Text("hi".to_string())),
                ("future_field", Value::Int(123)),
            ]),
        ];
        for payload in well_formed {
            let (mut receiver, _, _) = capturing_node("receiver", 2);
            let packet =
                signed_schema_packet(&sender, "TEXT", &receiver.node_id.clone(), payload, 1);
            assert_eq!(
                receiver.receive(packet.to_json().unwrap().as_bytes()),
                ReceiveStatus::Delivered
            );
            assert_eq!(receiver.inbox().len(), 1);
            assert_eq!(receiver.inbox()[0].packet.packet_id, packet.packet_id);
        }
    }

    #[test]
    fn malformed_sos_location_broadcast_payloads_are_invalid() {
        let sender = plain_node("sender", 1);
        let malformed_sos = vec![
            text_map(vec![]),
            text_map(vec![("text", Value::Int(123))]),
            // One coordinate only, either way round.
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Float(-16.68)),
            ]),
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("longitude", Value::Float(-49.25)),
            ]),
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Float(90.1)),
                ("longitude", Value::Float(0.0)),
            ]),
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Float(0.0)),
                ("longitude", Value::Float(-180.1)),
            ]),
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Text("north".to_string())),
                ("longitude", Value::Float(0.0)),
            ]),
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Bool(true)),
                ("longitude", Value::Float(0.0)),
            ]),
            // A huge integer coordinate: refused by comparison.
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Int(i128::MAX)),
                ("longitude", Value::Float(0.0)),
            ]),
        ];
        for payload in malformed_sos {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet = signed_schema_packet(&sender, "SOS", BROADCAST_DESTINATION, payload, 1);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }
        // NaN has no JSON spelling, but CBOR carries it as a
        // float; the same for an infinite LOCATION latitude.
        let (mut receiver, frames, _) = capturing_node("receiver", 2);
        let packet = signed_schema_packet(
            &sender,
            "SOS",
            BROADCAST_DESTINATION,
            text_map(vec![
                ("text", Value::Text("help".to_string())),
                ("latitude", Value::Float(f64::NAN)),
                ("longitude", Value::Float(0.0)),
            ]),
            1,
        );
        assert_schema_invalid_frame(&mut receiver, &frames, &packet.to_cbor().unwrap());
        let (mut receiver, frames, _) = capturing_node("receiver", 2);
        let packet = signed_schema_packet(
            &sender,
            "LOCATION",
            &receiver.node_id.clone(),
            text_map(vec![
                ("latitude", Value::Float(f64::INFINITY)),
                ("longitude", Value::Float(0.0)),
            ]),
            1,
        );
        assert_schema_invalid_frame(&mut receiver, &frames, &packet.to_cbor().unwrap());

        let malformed_location = vec![
            text_map(vec![]),
            text_map(vec![("latitude", Value::Float(-16.68))]),
            text_map(vec![("longitude", Value::Float(-49.25))]),
            text_map(vec![
                ("latitude", Value::Float(-90.1)),
                ("longitude", Value::Float(0.0)),
            ]),
            text_map(vec![
                ("latitude", Value::Float(0.0)),
                ("longitude", Value::Float(180.1)),
            ]),
            text_map(vec![
                ("latitude", Value::Null),
                ("longitude", Value::Float(0.0)),
            ]),
            text_map(vec![
                ("latitude", Value::Float(0.0)),
                ("longitude", Value::Bool(false)),
            ]),
            text_map(vec![
                ("latitude", Value::Float(0.0)),
                ("longitude", Value::Float(0.0)),
                ("note", Value::Int(123)),
            ]),
            text_map(vec![
                ("latitude", Value::Float(0.0)),
                ("longitude", Value::Float(0.0)),
                ("note", Value::Null),
            ]),
        ];
        for payload in malformed_location {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet =
                signed_schema_packet(&sender, "LOCATION", &receiver.node_id.clone(), payload, 1);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }

        let malformed_broadcast = vec![
            text_map(vec![]),
            text_map(vec![("text", Value::Int(123))]),
            text_map(vec![
                ("text", Value::Text("alert".to_string())),
                ("official", Value::Text("yes".to_string())),
            ]),
            text_map(vec![
                ("text", Value::Text("alert".to_string())),
                ("official", Value::Int(1)),
            ]),
            text_map(vec![
                ("text", Value::Text("alert".to_string())),
                ("official", Value::Null),
            ]),
        ];
        for payload in malformed_broadcast {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet =
                signed_schema_packet(&sender, "BROADCAST", BROADCAST_DESTINATION, payload, 1);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }

        // Well-formed boundaries: coordinates at the WGS84
        // edges (integers count), a missing note/official
        // (defaults), and extra fields tolerated.
        let well_formed = vec![
            (
                "SOS",
                BROADCAST_DESTINATION.to_string(),
                text_map(vec![("text", Value::Text("help".to_string()))]),
                ReceiveStatus::Relayed,
            ),
            (
                "SOS",
                BROADCAST_DESTINATION.to_string(),
                text_map(vec![
                    ("text", Value::Text("help".to_string())),
                    ("latitude", Value::Int(90)),
                    ("longitude", Value::Int(-180)),
                ]),
                ReceiveStatus::Relayed,
            ),
            (
                "LOCATION",
                String::new(), // filled with the receiver below
                text_map(vec![
                    ("latitude", Value::Float(-90.0)),
                    ("longitude", Value::Float(180.0)),
                    ("note", Value::Text("here".to_string())),
                ]),
                ReceiveStatus::Delivered,
            ),
            (
                "LOCATION",
                String::new(),
                text_map(vec![
                    ("latitude", Value::Int(0)),
                    ("longitude", Value::Int(0)),
                ]),
                ReceiveStatus::Delivered,
            ),
            (
                "BROADCAST",
                BROADCAST_DESTINATION.to_string(),
                text_map(vec![("text", Value::Text("alert".to_string()))]),
                ReceiveStatus::Relayed,
            ),
            (
                "BROADCAST",
                BROADCAST_DESTINATION.to_string(),
                text_map(vec![
                    ("text", Value::Text("alert".to_string())),
                    ("category", Value::Text("info".to_string())),
                    ("official", Value::Bool(false)),
                ]),
                ReceiveStatus::Relayed,
            ),
        ];
        for (packet_type, destination, payload, expected) in well_formed {
            let (mut receiver, _, _) = capturing_node("receiver", 2);
            let destination = if destination.is_empty() {
                receiver.node_id.clone()
            } else {
                destination
            };
            let packet = signed_schema_packet(&sender, packet_type, &destination, payload, 1);
            assert_eq!(
                receiver.receive(packet.to_json().unwrap().as_bytes()),
                expected,
                "{packet_type}"
            );
            assert_eq!(receiver.inbox().len(), 1, "{packet_type}");
            assert_eq!(receiver.inbox()[0].packet.packet_id, packet.packet_id);
        }
    }

    #[test]
    fn malformed_payment_payloads_are_invalid_and_bounds_delivered() {
        let sender = plain_node("sender", 1);
        // An intent object in the shape `create_intent` produces,
        // with the three creation-bound fields under test.
        let intent_payload = |amount: Value, currency: Value, memo: Option<Value>| {
            let mut intent = vec![
                ("intent_id", Value::Text("ab".repeat(16))),
                ("payer", Value::Text(sender.node_id.clone())),
                ("payee", Value::Text("cd".repeat(32))),
                ("amount", amount),
                ("currency", currency),
                ("created_at", Value::Float(1_700_000_000.0)),
                ("expires_at", Value::Float(4_000_000_000.0)),
                ("signature", Value::Text("AA==".to_string())),
            ];
            if let Some(memo) = memo {
                intent.push(("memo", memo));
            }
            text_map(vec![("intent", text_map(intent))])
        };
        let brl = || Value::Text("BRL".to_string());
        let bread = || Some(Value::Text("bread".to_string()));
        let malformed = vec![
            text_map(vec![]),
            text_map(vec![("intent", Value::Text("pay me".to_string()))]),
            intent_payload(Value::Int(0), brl(), bread()),
            intent_payload(Value::Int(-1), brl(), bread()),
            intent_payload(Value::Int(1_000_000_000_000_001), brl(), bread()),
            intent_payload(Value::Bool(true), brl(), bread()),
            intent_payload(Value::Float(15.0), brl(), bread()),
            intent_payload(Value::Text("1500".to_string()), brl(), bread()),
            intent_payload(Value::Int(1500), Value::Text("brl".to_string()), bread()),
            intent_payload(Value::Int(1500), Value::Text("BR".to_string()), bread()),
            intent_payload(
                Value::Int(1500),
                Value::Text("BRLBRLBRL".to_string()),
                bread(),
            ),
            intent_payload(Value::Int(1500), Value::Int(123), bread()),
            intent_payload(Value::Int(1500), brl(), Some(Value::Text("x".repeat(1001)))),
            // 501 two-byte characters: over the byte bound, not
            // the character count.
            intent_payload(Value::Int(1500), brl(), Some(Value::Text("é".repeat(501)))),
            intent_payload(Value::Int(1500), brl(), Some(Value::Int(123))),
        ];
        for payload in malformed {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet = signed_schema_packet(
                &sender,
                "PAYMENT_INTENT",
                &receiver.node_id.clone(),
                payload,
                1,
            );
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }

        // At the creation bounds exactly — amount 10^15, an
        // 8-character currency, a memo of exactly 1000 UTF-8
        // bytes — a genuinely signed intent is delivered.
        let (mut payer, payer_frames, _) = capturing_node("payer", 1);
        let (mut receiver, _, _) = capturing_node("receiver", 2);
        payer
            .send_payment_intent(
                &receiver.node_id.clone(),
                1_000_000_000_000_000,
                "ABC12345",
                &"é".repeat(500),
                7.0,
            )
            .unwrap();
        let frame = payer_frames.borrow()[0].clone();
        assert_eq!(receiver.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(receiver.inbox().len(), 1);
        assert_eq!(receiver.payment_dropped(), 0);

        // The other edges: amount 1, a 3-character currency, a
        // missing memo (counts as ""), and extra fields in both
        // the payload and the intent (tolerated). The intent is
        // signed over the eight canonical fields, as
        // `send_payment_intent` signs it, so the delivery gate
        // accepts it too.
        let (mut receiver, _, _) = capturing_node("receiver", 2);
        let created_at = T0 as f64 / 1000.0;
        let signing_map = payment_intent_signing_map(
            &"ab".repeat(16),
            &sender.node_id,
            &receiver.node_id,
            Value::Int(1),
            "A1B",
            "",
            Value::Float(created_at),
            Value::Float(created_at + 7.0 * 86400.0),
        );
        let signature = encode_base64(
            &sender
                .identity
                .sign(canonical_json(&signing_map, false).unwrap().as_bytes()),
        );
        let Value::Map(mut intent) = signing_map else {
            panic!("the signing map is a map")
        };
        intent.retain(|(key, _)| key != &Value::text("memo"));
        intent.push((Value::text("signature"), Value::Text(signature)));
        intent.push((Value::text("future_field"), Value::Int(1)));
        let payload = text_map(vec![
            ("intent", Value::Map(intent)),
            ("future_field", Value::Int(2)),
        ]);
        let packet = signed_schema_packet(
            &sender,
            "PAYMENT_INTENT",
            &receiver.node_id.clone(),
            payload,
            1,
        );
        assert_eq!(
            receiver.receive(packet.to_json().unwrap().as_bytes()),
            ReceiveStatus::Delivered
        );
        assert_eq!(receiver.inbox().len(), 1);
        assert_eq!(receiver.payment_dropped(), 0);
    }

    #[test]
    fn non_canonical_packet_fields_are_invalid() {
        let sender = plain_node("sender", 1);
        let text = || text_map(vec![("text", Value::Text("hi".to_string()))]);
        // Each mutation is re-signed, so the schema gate — not
        // the signature — is what rejects the packet.
        let mutations: Vec<fn(&mut Packet, &MeshNode)> = vec![
            |packet, _| packet.packet_id = "AB".repeat(16), // uppercase
            |packet, _| packet.packet_id = "ab".repeat(15), // too short
            |packet, _| packet.packet_id = "ab".repeat(17), // too long
            |packet, _| packet.packet_id = "zz".repeat(16), // not hex
            |packet, _| packet.packet_id = String::new(),
            |packet, sender| packet.origin = sender.node_id.to_uppercase(),
            |packet, _| packet.origin = "ab".repeat(31),
            |packet, _| packet.timestamp = "not a timestamp".to_string(),
            |packet, _| packet.timestamp = "2026-12-07".to_string(), // date only
            // Naive, not UTC.
            |packet, _| packet.timestamp = "2026-12-07T12:00:00".to_string(),
            // A non-zero offset is not UTC.
            |packet, _| packet.timestamp = "2026-12-07T12:00:00-03:00".to_string(),
            |packet, _| packet.timestamp = "2026-12-07T12:00:00+01:00".to_string(),
            // No such day, month, or year; impossible clock fields.
            |packet, _| packet.timestamp = "2026-02-30T12:00:00+00:00".to_string(),
            |packet, _| packet.timestamp = "2026-13-07T12:00:00Z".to_string(),
            |packet, _| packet.timestamp = "2026-12-00T12:00:00Z".to_string(),
            |packet, _| packet.timestamp = "0000-12-07T12:00:00Z".to_string(),
            |packet, _| packet.timestamp = "2026-12-07T24:00:00Z".to_string(),
            |packet, _| packet.timestamp = "2026-12-07T12:60:00Z".to_string(),
            |packet, _| packet.timestamp = "2026-12-07T12:00:60Z".to_string(),
            // Space separator, and a bare fraction dot.
            |packet, _| packet.timestamp = "2026-12-07 12:00:00+00:00".to_string(),
            |packet, _| packet.timestamp = "2026-12-07T12:00:00.Z".to_string(),
        ];
        for mutate in mutations {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let mut packet =
                signed_schema_packet(&sender, "TEXT", &receiver.node_id.clone(), text(), 1);
            mutate(&mut packet, &sender);
            resign_schema_packet(&sender, &mut packet);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }
        // Non-canonical destinations, each properly signed.
        for destination in [
            "AB".repeat(32),
            "ab".repeat(31),
            "not-a-node-id".to_string(),
            String::new(),
        ] {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet = signed_schema_packet(&sender, "TEXT", &destination, text(), 1);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }
        // The canonical UTC spellings are delivered, leap day
        // and a nine-digit fraction included. The receiver's
        // clock sits at the spellings' date: at the tests'
        // default T0 (2023) the 2026 spellings would now be
        // future-dated past the freshness bound and rejected
        // for that, not for their spelling; the 2024 leap day
        // is simply an old packet, which is delivered.
        for timestamp in [
            "2026-12-07T12:00:00+00:00",
            "2026-12-07T12:00:00.123456+00:00",
            "2026-12-07T12:00:00Z",
            "2026-12-07T12:00:00.123Z", // JavaScript's spelling
            "2026-12-07T12:00:00+0000",
            "2026-12-07T12:00:00+00",
            "2026-12-07T12:00:00.123456789Z",
            "2024-02-29T12:00:00Z",
        ] {
            let (mut receiver, _, receiver_clock) = capturing_node("receiver", 2);
            receiver_clock.set((iso_to_micros("2026-12-07T12:00:00Z").unwrap() / 1000) as i64);
            let mut packet =
                signed_schema_packet(&sender, "TEXT", &receiver.node_id.clone(), text(), 1);
            packet.timestamp = timestamp.to_string();
            resign_schema_packet(&sender, &mut packet);
            assert_eq!(
                receiver.receive(packet.to_json().unwrap().as_bytes()),
                ReceiveStatus::Delivered,
                "{timestamp}"
            );
            assert_eq!(receiver.inbox().len(), 1, "{timestamp}");
        }
    }

    #[test]
    fn type_destination_mismatch_is_invalid() {
        let sender = plain_node("sender", 1);
        // Broadcast types must not be unicast.
        for (packet_type, payload) in [
            (
                "SOS",
                text_map(vec![("text", Value::Text("help".to_string()))]),
            ),
            (
                "BROADCAST",
                text_map(vec![("text", Value::Text("alert".to_string()))]),
            ),
        ] {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet =
                signed_schema_packet(&sender, packet_type, &receiver.node_id.clone(), payload, 1);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }
        // Unicast types (and the reserved ACK) must not be
        // broadcast: a broadcast copy would be delivered to
        // every node as if addressed to it.
        for (packet_type, payload) in [
            (
                "TEXT",
                text_map(vec![("text", Value::Text("hi".to_string()))]),
            ),
            (
                "LOCATION",
                text_map(vec![
                    ("latitude", Value::Float(0.0)),
                    ("longitude", Value::Float(0.0)),
                ]),
            ),
            (
                "PAYMENT_INTENT",
                text_map(vec![(
                    "intent",
                    text_map(vec![
                        ("amount", Value::Int(1500)),
                        ("currency", Value::Text("BRL".to_string())),
                    ]),
                )]),
            ),
            ("ACK", text_map(vec![])),
        ] {
            let (mut receiver, frames, _) = capturing_node("receiver", 2);
            let packet =
                signed_schema_packet(&sender, packet_type, BROADCAST_DESTINATION, payload, 1);
            assert_schema_invalid(&mut receiver, &frames, &packet);
        }
        // ACK itself: only its unicast destination is checked,
        // so any object payload is delivered.
        let (mut receiver, _, _) = capturing_node("receiver", 2);
        let packet = signed_schema_packet(
            &sender,
            "ACK",
            &receiver.node_id.clone(),
            text_map(vec![("future_field", Value::Int(1))]),
            1,
        );
        assert_eq!(
            receiver.receive(packet.to_json().unwrap().as_bytes()),
            ReceiveStatus::Delivered
        );
        assert_eq!(receiver.inbox().len(), 1);
    }

    #[test]
    fn malformed_packet_not_relayed_stored_or_dedup_poisoning() {
        let sender = plain_node("sender", 1);
        let destination = plain_node("destination", 3);
        let malformed_text = || text_map(vec![("text", Value::Int(123))]);

        // A relay neither forwards nor stores it, even with
        // nobody in range (when a genuine unicast packet would
        // be queued for store-and-forward).
        let (mut relay, relay_frames, _) = capturing_node("relay", 2);
        let packet =
            signed_schema_packet(&sender, "TEXT", &destination.node_id, malformed_text(), 1);
        assert_schema_invalid(&mut relay, &relay_frames, &packet);
        relay.transmit = None;
        assert_eq!(
            relay.receive(packet.to_json().unwrap().as_bytes()),
            ReceiveStatus::Invalid
        );
        assert!(relay.pending().is_empty());
        assert!(relay.seen.is_empty());

        // It does not poison deduplication: a genuine packet
        // reusing the malformed one's id is still delivered.
        // The same holds for a non-canonical-field rejection.
        // Nor is the sender recorded as a neighbor, or the
        // origin charged rate-limit budget: 31 malformed packets
        // (past the 30-per-minute budget) leave the genuine one
        // deliverable, not rate-limited.
        let (mut receiver, _, _) = capturing_node("receiver", 2);
        for id in 1..=31u64 {
            let packet = signed_schema_packet(
                &sender,
                "TEXT",
                &receiver.node_id.clone(),
                malformed_text(),
                id,
            );
            assert_eq!(
                receiver.receive_from(packet.to_json().unwrap().as_bytes(), Some(&sender.node_id),),
                ReceiveStatus::Invalid
            );
        }
        assert!(receiver.heard_neighbors().is_empty());
        assert!(receiver.seen.is_empty());
        let mut non_canonical = signed_schema_packet(
            &sender,
            "TEXT",
            &receiver.node_id.clone(),
            text_map(vec![("text", Value::Text("hi".to_string()))]),
            32,
        );
        non_canonical.timestamp = "2026-12-07T12:00:00-03:00".to_string();
        resign_schema_packet(&sender, &mut non_canonical);
        assert_eq!(
            receiver.receive(non_canonical.to_json().unwrap().as_bytes()),
            ReceiveStatus::Invalid
        );
        for id in [1u64, 32] {
            let genuine = signed_schema_packet(
                &sender,
                "TEXT",
                &receiver.node_id.clone(),
                text_map(vec![("text", Value::Text("hi".to_string()))]),
                id,
            );
            assert_eq!(
                receiver.receive(genuine.to_json().unwrap().as_bytes()),
                ReceiveStatus::Delivered,
                "genuine packet reusing id {id}"
            );
        }
        assert_eq!(receiver.inbox().len(), 2);
        assert_eq!(receiver.inbox()[0].text.as_deref(), Some("hi"));
    }

    #[test]
    fn future_packet_rejected_without_state_genuine_same_id_delivered() {
        // A properly signed packet dated 301 s ahead of the
        // receiver's clock (T0) is invalid — the schema gate's
        // result — and leaves no trace: not in the inbox, not
        // relayed, not stored, not remembered by deduplication,
        // and its sender is not recorded as a neighbor. The
        // genuine packet reusing its id is then delivered.
        let sender = plain_node("sender", 1);
        let (mut receiver, frames, _) = capturing_node("receiver", 2);
        let mut future = signed_schema_packet(
            &sender,
            "TEXT",
            &receiver.node_id.clone(),
            text_map(vec![("text", Value::Text("hi".to_string()))]),
            1,
        );
        future.timestamp = micros_to_iso((T0 + 301_000) as i128 * 1000);
        resign_schema_packet(&sender, &mut future);
        assert!(future.verify());
        assert_eq!(
            receiver.receive_from(future.to_json().unwrap().as_bytes(), Some(&sender.node_id)),
            ReceiveStatus::Invalid
        );
        assert!(receiver.inbox().is_empty(), "future packet delivered");
        assert!(frames.borrow().is_empty(), "future packet relayed");
        assert!(receiver.pending().is_empty(), "future packet stored");
        assert!(receiver.seen.is_empty(), "future packet remembered");
        assert!(
            receiver.heard_neighbors().is_empty(),
            "future packet recorded its sender as a neighbor"
        );
        let genuine = signed_schema_packet(
            &sender,
            "TEXT",
            &receiver.node_id.clone(),
            text_map(vec![("text", Value::Text("hi".to_string()))]),
            1,
        );
        assert_eq!(
            receiver.receive(genuine.to_json().unwrap().as_bytes()),
            ReceiveStatus::Delivered
        );
        assert_eq!(receiver.inbox().len(), 1);
        assert_eq!(receiver.inbox()[0].text.as_deref(), Some("hi"));

        // Every packet type, an official BROADCAST from a
        // trusted official key included: future-dated, it is
        // neither delivered nor relayed, and not even counted
        // as a dropped official claim.
        let (mut receiver, frames, _) = capturing_node("receiver", 2);
        receiver.trust_official_key(sender.signing_pubkey());
        let mut official = signed_schema_packet(
            &sender,
            "BROADCAST",
            BROADCAST_DESTINATION,
            text_map(vec![
                ("text", Value::Text("alert".to_string())),
                ("official", Value::Bool(true)),
            ]),
            2,
        );
        official.timestamp = micros_to_iso((T0 + 301_000) as i128 * 1000);
        resign_schema_packet(&sender, &mut official);
        assert_eq!(
            receiver.receive_from(official.to_json().unwrap().as_bytes(), Some(&sender.node_id)),
            ReceiveStatus::Invalid
        );
        assert!(receiver.inbox().is_empty());
        assert!(frames.borrow().is_empty(), "future broadcast relayed");
        assert!(receiver.seen.is_empty());
        assert_eq!(receiver.official_dropped(), 0);
    }

    #[test]
    fn packet_future_boundary_and_old_packet_delivered() {
        // The bound is strict: +299 s and exactly +300 s are
        // accepted, +301 s is rejected. Offsets are literal
        // from the receiver's clock (T0).
        let sender = plain_node("sender", 1);
        for (offset_ms, expected, inbox_len) in [
            (299_000, ReceiveStatus::Delivered, 1),
            (300_000, ReceiveStatus::Delivered, 1),
            (301_000, ReceiveStatus::Invalid, 0),
        ] {
            let (mut receiver, _, _) = capturing_node("receiver", 2);
            let mut packet = signed_schema_packet(
                &sender,
                "TEXT",
                &receiver.node_id.clone(),
                text_map(vec![("text", Value::Text("hi".to_string()))]),
                1,
            );
            packet.timestamp = micros_to_iso((T0 + offset_ms) as i128 * 1000);
            resign_schema_packet(&sender, &mut packet);
            assert_eq!(
                receiver.receive(packet.to_json().unwrap().as_bytes()),
                expected,
                "offset {offset_ms} ms"
            );
            assert_eq!(receiver.inbox().len(), inbox_len, "offset {offset_ms} ms");
        }
        // No age limit: a packet signed 7 days ago is
        // store-and-forward traffic and is still delivered.
        let (mut receiver, _, _) = capturing_node("receiver", 2);
        let mut old = signed_schema_packet(
            &sender,
            "TEXT",
            &receiver.node_id.clone(),
            text_map(vec![("text", Value::Text("hi".to_string()))]),
            1,
        );
        old.timestamp = micros_to_iso((T0 - 604_800_000) as i128 * 1000); // 7 days
        resign_schema_packet(&sender, &mut old);
        assert_eq!(
            receiver.receive(old.to_json().unwrap().as_bytes()),
            ReceiveStatus::Delivered
        );
        assert_eq!(receiver.inbox().len(), 1);
        assert_eq!(receiver.inbox()[0].text.as_deref(), Some("hi"));
    }

    #[test]
    fn oversized_packet_frame_rejected_at_receiver_cap() {
        assert_eq!(MAX_PACKET_BYTES, 1_000_000);
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let mut b = plain_node("B", 2);
        // A valid signed packet whose encoded frame exceeds the
        // receiver cap: it parses and verifies on its own, so the
        // rejection below is the size cap, not malformation. It is
        // assembled and signed directly, because this node's own
        // send APIs now refuse to mint one (the send-size cap) —
        // the receiver must still hold the line against a sender
        // that does not.
        let oversized = signed_schema_packet(
            &a,
            "TEXT",
            &b.node_id.clone(),
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("x".repeat(1_100_000))),
            ]),
            1,
        )
        .to_cbor()
        .unwrap();
        assert!(oversized.len() > MAX_PACKET_BYTES);
        assert!(Packet::from_bytes(&oversized).unwrap().verify());
        assert_eq!(b.receive(&oversized), ReceiveStatus::Invalid);
        // Nothing was delivered.
        assert_eq!(b.inbox().len(), 0);
        // A large packet still under the cap behaves as before.
        a.send_text(&b.node_id.clone(), &"y".repeat(900_000), Encryption::Plain)
            .unwrap();
        let under_cap = a_frames.borrow()[0].clone();
        assert!(under_cap.len() <= MAX_PACKET_BYTES);
        assert_eq!(b.receive(&under_cap), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref().map(str::len), Some(900_000));
    }

    #[test]
    fn send_size_cap_exact_encoded_cap_accepted_one_byte_past_refused() {
        let (mut a, _a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        // No transmit path, so an accepted packet lands in the
        // store and a refusal can be shown to change nothing.
        a.transmit = None;
        // Calibrate by measurement, not by a hand-counted header:
        // a probe text in the same CBOR length class as the cap
        // (both past 65,535 bytes, so the text head is the same
        // width) at this node's fixed clock, to this destination.
        // The overhead is then exact for the packet below, whose
        // id, proof, timestamp and signature are all fixed-width.
        let probe = a
            .send_text(&b.node_id.clone(), &"p".repeat(900_000), Encryption::Plain)
            .unwrap();
        let overhead = probe.to_cbor().unwrap().len() - 900_000;
        let exact_text = "x".repeat(MAX_PACKET_BYTES - overhead);
        let packet = a
            .send_text(&b.node_id.clone(), &exact_text, Encryption::Plain)
            .unwrap();
        assert_eq!(packet.to_cbor().unwrap().len(), 1_000_000);
        assert!(packet.verify(), "the cap-sized packet is genuinely signed");
        let pending = a.pending().len();
        let seen = a.seen.len();
        let sent = a.sent_packet_ids.len();
        // One more byte of text is one more encoded byte: refused
        // whole at the exact stage, size and cap named, never
        // truncated to fit and never accepted-and-dropped.
        let error = a
            .send_text(
                &b.node_id.clone(),
                &"x".repeat(MAX_PACKET_BYTES - overhead + 1),
                Encryption::Plain,
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("1000001 bytes encoded"), "{error}");
        assert!(error.contains("1000000-byte send cap"), "{error}");
        assert_eq!(a.pending().len(), pending, "a refusal stored a packet");
        assert_eq!(a.seen.len(), seen, "a refusal marked a packet seen");
        assert_eq!(a.sent_packet_ids.len(), sent, "a refusal noted a send");
    }

    #[test]
    fn send_size_caps_cover_encrypted_broadcast_sos_location_and_giants() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        let key = b.encryption_pubkey();
        // Encrypted, calibrated the same way as the plain cap: the
        // ciphertext is the plaintext plus its tag and every other
        // field is fixed-width, so the probe's overhead is exact
        // and the refusal is the exact stage, not the cheap floor.
        let probe = a
            .send_text(&b.node_id.clone(), &"p".repeat(100_000), Encryption::To(&key))
            .unwrap();
        assert!(is_encrypted(&probe));
        let overhead = probe.to_cbor().unwrap().len() - 100_000;
        drain(&a_frames);
        let error = a
            .send_text(
                &b.node_id.clone(),
                &"x".repeat(MAX_PACKET_BYTES - overhead + 1),
                Encryption::To(&key),
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("1000001 bytes encoded"), "{error}");
        assert!(error.contains("1000000-byte send cap"), "{error}");
        // A giant input is refused by its length alone, plain or
        // encrypted: "at least" is the cheap stage speaking, before
        // any encryption, copy or signature. The floor is UTF-8
        // bytes, not characters.
        let giant = "x".repeat(20_000_000);
        for encryption in [Encryption::Plain, Encryption::To(&key)] {
            let error = a
                .send_text(&b.node_id.clone(), &giant, encryption)
                .unwrap_err()
                .to_string();
            assert!(error.contains("at least 20000000 bytes"), "{error}");
            assert!(error.contains("1000000-byte send cap"), "{error}");
        }
        let error = a
            .send_text(&b.node_id.clone(), &"é".repeat(600_000), Encryption::Plain)
            .unwrap_err()
            .to_string();
        assert!(error.contains("at least 1200000 bytes"), "{error}");
        // Broadcast counts the category with the text; the official
        // door is the same gate; an SOS under the cap as a string
        // but over it encoded is the exact stage; a location note
        // past the cap is the cheap one.
        let error = a
            .send_broadcast(&"x".repeat(600_000), &"c".repeat(400_001), false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("at least 1000001 bytes"), "{error}");
        let error = a
            .send_official_announcement(&"x".repeat(1_000_001), "alert")
            .unwrap_err()
            .to_string();
        assert!(error.contains("1000000-byte send cap"), "{error}");
        let error = a.send_sos(&"x".repeat(999_900)).unwrap_err().to_string();
        assert!(error.contains("bytes encoded"), "{error}");
        assert!(error.contains("1000000-byte send cap"), "{error}");
        let error = a
            .send_sos_at(&"x".repeat(1_000_001), Some((0.0, 0.0)))
            .unwrap_err()
            .to_string();
        assert!(error.contains("at least 1000001 bytes"), "{error}");
        let error = a
            .send_location(&b.node_id.clone(), 0.0, 0.0, &"n".repeat(1_000_001))
            .unwrap_err()
            .to_string();
        assert!(error.contains("at least 1000001 bytes"), "{error}");
        // A payment intent cannot reach the cap through its bounded
        // memo, and a giant memo is refused by length before any
        // copy; an honest intent still goes out under the same gate.
        let error = a
            .send_payment_intent(&b.node_id.clone(), 1500, "BRL", &giant, 7.0)
            .unwrap_err()
            .to_string();
        assert!(error.contains("memo"), "{error}");
        assert!(drain(&a_frames).is_empty(), "a refusal transmitted");
        assert!(a.pending().is_empty(), "a refusal stored a packet");
        a.send_payment_intent(&b.node_id.clone(), 1500, "BRL", "bread", 7.0)
            .unwrap();
        assert_eq!(drain(&a_frames).len(), 1);
        // Honest traffic of every kind above still sends.
        a.send_broadcast("water at the square", "info", false).unwrap();
        a.send_sos("help").unwrap();
        a.send_location(&b.node_id.clone(), 0.0, 0.0, "here").unwrap();
        assert_eq!(drain(&a_frames).len(), 3);
    }

    #[test]
    fn reliable_send_cap_is_the_fragmentation_bound_only_on_the_fragmented_path() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        assert_eq!(MAX_FRAGMENTED_PACKET_BYTES, 15_104);
        // Calibrated like the general cap, in the CBOR length class
        // of the bound: exactly 15,104 encoded bytes is a reliable
        // send of 128 fragments.
        let probe = a
            .send_text(&b.node_id.clone(), &"p".repeat(10_000), Encryption::Plain)
            .unwrap();
        let overhead = probe.to_cbor().unwrap().len() - 10_000;
        drain(&a_frames);
        let (packet, result) = a
            .send_text_reliable(
                &b.node_id.clone(),
                &"x".repeat(MAX_FRAGMENTED_PACKET_BYTES - overhead),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        assert_eq!(packet.to_cbor().unwrap().len(), 15_104);
        assert_eq!(result.fragments_sent, 128);
        assert_eq!(drain(&a_frames).len(), 128);
        let tracked = a.ack_tracker.len();
        // One byte past it: the exact refusal, before signing, with
        // nothing tracked, stored or transmitted. A giant reliable
        // text never gets that far.
        let error = a
            .send_text_reliable(
                &b.node_id.clone(),
                &"x".repeat(MAX_FRAGMENTED_PACKET_BYTES - overhead + 1),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("15105 bytes encoded"), "{error}");
        assert!(error.contains("15104-byte send cap"), "{error}");
        let error = a
            .send_text_reliable(
                &b.node_id.clone(),
                &"x".repeat(1_000_000),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("at least 1000000 bytes"), "{error}");
        assert!(error.contains("15104-byte send cap"), "{error}");
        assert_eq!(a.ack_tracker.len(), tracked);
        assert!(drain(&a_frames).is_empty());
        assert!(a.pending().is_empty());

        // A hand-built packet is gated by the path it actually
        // takes. Canonical unicast past the bound would fragment,
        // so the bound refuses it however it was built. A
        // broadcast and a non-canonical packet never fragment, so
        // the receiver's bound is theirs: 20,000 bytes goes
        // best-effort exactly as before, and past 1,000,000 is
        // refused whole.
        let (unicast, small_broadcast, giant_broadcast, mut non_canonical) = {
            let text_packet = |label: u64, size: usize| {
                signed_schema_packet(
                    &a,
                    "TEXT",
                    &b.node_id.clone(),
                    text_map(vec![
                        ("encrypted", Value::Bool(false)),
                        ("text", Value::Text("x".repeat(size))),
                    ]),
                    label,
                )
            };
            let broadcast = |label: u64, size: usize| {
                signed_schema_packet(
                    &a,
                    "BROADCAST",
                    BROADCAST_DESTINATION,
                    text_map(vec![
                        ("text", Value::Text("x".repeat(size))),
                        ("category", Value::Text("info".to_string())),
                        ("official", Value::Bool(false)),
                    ]),
                    label,
                )
            };
            (
                text_packet(11, 20_000),
                broadcast(12, 20_000),
                broadcast(13, 1_100_000),
                text_packet(14, 20_000),
            )
        };
        let error = a
            .send_reliable(unicast, reliable_now())
            .unwrap_err()
            .to_string();
        assert!(error.contains("15104-byte send cap"), "{error}");
        assert_eq!(a.ack_tracker.len(), tracked);
        assert!(drain(&a_frames).is_empty());
        let result = a.send_reliable(small_broadcast, reliable_now()).unwrap();
        assert!(result.note.contains("broadcast"), "{}", result.note);
        assert_eq!(drain(&a_frames).len(), 1);
        let error = a
            .send_reliable(giant_broadcast, reliable_now())
            .unwrap_err()
            .to_string();
        assert!(error.contains("1000000-byte send cap"), "{error}");
        // A free-form destination still has a faithful JSON
        // spelling, so it goes best-effort at the receiver's bound
        // exactly as before. A free-form packet_id has none since
        // authenticated TTL -- no decoder accepts a packet whose
        // id is not the hash-chain commitment -- so it is refused
        // plainly instead of emitted as a frame that dies at every
        // receiver and counted reached.
        let mut free_form_id = non_canonical.clone();
        non_canonical.destination = "somewhere".to_string();
        let result = a.send_reliable(non_canonical, reliable_now()).unwrap();
        assert!(result.note.contains("canonical"), "{}", result.note);
        assert_eq!(drain(&a_frames).len(), 1);
        free_form_id.packet_id = "not-canonical-hex".to_string();
        let error = a
            .send_reliable(free_form_id, reliable_now())
            .unwrap_err()
            .to_string();
        assert!(error.contains("no wire spelling"), "{error}");
        assert!(drain(&a_frames).is_empty());
        assert!(a.pending().is_empty());
    }

    #[test]
    fn relay_reencode_never_loses_signed_content() {
        // A schema-valid, genuinely signed packet from another
        // sender may have no CBOR spelling at all (a BROADCAST
        // without category/official, an envelope that is text but
        // not base64, a timestamp spelling the CBOR encoder cannot
        // read, an integer past CBOR's 64-bit argument) or, worse,
        // a CBOR spelling that silently drops signed content (a
        // payload extra field from a newer sender, the bare TEXT
        // form older senders use, a `Z` timestamp re-spelled
        // `+00:00`). The signature covers that content, so the
        // lossy frame verifies nowhere: a relay that emitted it
        // and counted a neighbor reached claimed progress no
        // downstream node could ever accept. Every case below must
        // relay in a spelling that carries the signed content
        // whole -- the JSON form -- and deliver downstream.
        let sender = plain_node("A", 1);
        let dest_id = plain_node("C", 3).node_id;
        let text = |fields: Vec<(&str, Value)>| text_map(fields);
        let mut cases: Vec<(&str, Packet)> = vec![
            (
                "extra field",
                signed_schema_packet(
                    &sender,
                    "TEXT",
                    &dest_id,
                    text(vec![
                        ("encrypted", Value::Bool(false)),
                        ("text", Value::Text("hi".to_string())),
                        ("future_field", Value::Int(123)),
                    ]),
                    101,
                ),
            ),
            (
                "bare text",
                signed_schema_packet(
                    &sender,
                    "TEXT",
                    &dest_id,
                    text(vec![("text", Value::Text("hi".to_string()))]),
                    102,
                ),
            ),
            (
                "broadcast without category or official",
                signed_schema_packet(
                    &sender,
                    "BROADCAST",
                    BROADCAST_DESTINATION,
                    text(vec![("text", Value::Text("water".to_string()))]),
                    103,
                ),
            ),
            (
                "envelope that is not base64",
                signed_schema_packet(
                    &sender,
                    "TEXT",
                    &dest_id,
                    text(vec![
                        ("encrypted", Value::Bool(true)),
                        ("ephemeral_pubkey", Value::Text("!!!".to_string())),
                        ("nonce", Value::Text("!!!".to_string())),
                        ("ciphertext", Value::Text("!!!".to_string())),
                    ]),
                    104,
                ),
            ),
            (
                "integer past the CBOR argument",
                signed_schema_packet(
                    &sender,
                    "ACK",
                    &dest_id,
                    text(vec![("n", Value::Int(1i128 << 70))]),
                    105,
                ),
            ),
            (
                "location extra field",
                signed_schema_packet(
                    &sender,
                    "LOCATION",
                    &dest_id,
                    text(vec![
                        ("latitude", Value::Float(-16.68)),
                        ("longitude", Value::Float(-49.25)),
                        ("future_field", Value::Text("x".to_string())),
                    ]),
                    106,
                ),
            ),
        ];
        for (label, spelling, id) in [
            ("Z timestamp", "Z", 107u64),
            ("+0000 timestamp", "+0000", 108),
            ("sub-microsecond timestamp", ".123456789+00:00", 109),
        ] {
            let mut packet = signed_schema_packet(
                &sender,
                "TEXT",
                &dest_id,
                text(vec![
                    ("encrypted", Value::Bool(false)),
                    ("text", Value::Text("hi".to_string())),
                ]),
                id,
            );
            packet.timestamp = packet.timestamp.replace("+00:00", spelling);
            resign_schema_packet(&sender, &mut packet);
            cases.push((label, packet));
        }
        for (label, packet) in cases {
            assert!(packet.verify(), "{label}: the packet is genuinely signed");
            let (mut relay, relay_frames, _) = capturing_node("B", 2);
            let (mut dest, _dest_frames, _) = capturing_node("C", 3);
            assert_eq!(
                relay.receive(packet.to_json().unwrap().as_bytes()),
                ReceiveStatus::Relayed,
                "{label}"
            );
            let frames = drain(&relay_frames);
            assert_eq!(frames.len(), 1, "{label}");
            let forwarded = Packet::from_bytes(&frames[0]).unwrap();
            assert!(
                forwarded.verify(),
                "{label}: the relayed frame verifies nowhere"
            );
            assert_eq!(
                forwarded.signing_bytes().unwrap(),
                packet.signing_bytes().unwrap(),
                "{label}: signed content changed at the relay"
            );
            assert_eq!(forwarded.ttl, packet.ttl - 1, "{label}");
            let status = dest.receive(&frames[0]);
            assert_eq!(dest.inbox().len(), 1, "{label}: downstream kept nothing");
            assert!(
                matches!(status, ReceiveStatus::Delivered | ReceiveStatus::Relayed),
                "{label}: downstream said {status:?}"
            );
            assert!(relay.pending().is_empty(), "{label}");
        }
    }

    #[test]
    fn relay_fragments_the_faithful_spelling_not_a_lossy_one() {
        // The same loss through the fragmenting path: a long
        // extra-field text on a 200-byte frame cap must fragment
        // the JSON spelling that carries the signed field, not the
        // shorter CBOR one that drops it -- the destination
        // reassembled that one whole and then rejected it.
        let sender = plain_node("A", 1);
        let (mut dest, _dest_frames, _) = capturing_node("C", 3);
        let packet = signed_schema_packet(
            &sender,
            "TEXT",
            &dest.node_id.clone(),
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("x".repeat(2_000))),
                ("future_field", Value::Int(123)),
            ]),
            111,
        );
        let options = NodeOptions {
            max_frame_bytes: MAX_FRAGMENT_BYTES,
            ..NodeOptions::named("B")
        };
        let (mut relay, relay_frames, _) = capturing_node_with(options, 2);
        assert_eq!(
            relay.receive(packet.to_json().unwrap().as_bytes()),
            ReceiveStatus::Relayed
        );
        let frames = drain(&relay_frames);
        assert!(frames.len() > 1, "the long packet was not fragmented");
        assert!(frames.iter().all(|frame| frame.len() <= MAX_FRAGMENT_BYTES));
        let mut last = ReceiveStatus::Fragment;
        for frame in &frames {
            last = dest.receive(frame);
        }
        assert_eq!(last, ReceiveStatus::Delivered);
        assert_eq!(dest.inbox().len(), 1);
        assert_eq!(
            dest.inbox()[0].text.as_deref().map(str::len),
            Some(2_000)
        );
        assert_eq!(
            dest.inbox()[0].packet.signing_bytes().unwrap(),
            packet.signing_bytes().unwrap()
        );
    }

    #[test]
    fn relay_with_no_faithful_frame_inside_the_cap_drops_honestly() {
        // A packet that arrived inside the receiver cap can still
        // have no faithful spelling inside it here: literal UTF-8
        // JSON is two bytes a character where this node's canonical
        // JSON escapes six, and the compact CBOR form drops the
        // signed extra field. Emitting either -- an over-cap frame
        // every receiver drops, or a lossy one that verifies
        // nowhere -- and counting a neighbor reached would claim
        // progress that cannot happen, and storing it would retry
        // the same impossibility until expiry. It is dropped, by
        // name, and the node keeps relaying what follows.
        let sender = plain_node("A", 1);
        let dest_id = plain_node("C", 3).node_id;
        let packet = signed_schema_packet(
            &sender,
            "TEXT",
            &dest_id,
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("é".repeat(200_000))),
                ("future_field", Value::Int(123)),
            ]),
            112,
        );
        assert!(packet.verify());
        assert!(
            packet.to_json().unwrap().len() > MAX_PACKET_BYTES,
            "the canonical JSON must be over the cap for this test to mean anything"
        );
        let literal = packet.to_json().unwrap().replace("\\u00e9", "é");
        assert!(literal.len() <= MAX_PACKET_BYTES);
        let (mut relay, relay_frames, _) = capturing_node("B", 2);
        assert_eq!(
            relay.receive(literal.as_bytes()),
            ReceiveStatus::Dropped
        );
        assert!(drain(&relay_frames).is_empty(), "a dropped packet transmitted");
        assert!(relay.pending().is_empty(), "a dropped packet was stored");
        // The node continues: an honest packet behind it relays.
        let honest = signed_schema_packet(
            &sender,
            "TEXT",
            &dest_id,
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("still here".to_string())),
            ]),
            113,
        );
        assert_eq!(
            relay.receive(&honest.to_cbor().unwrap()),
            ReceiveStatus::Relayed
        );
        assert_eq!(drain(&relay_frames).len(), 1);
    }

    #[test]
    fn pre_cap_queue_oversized_dropped_at_load_valid_neighbors_survive() {
        // A queue file written before the send-size caps (or by a
        // sender that never had them) may hold a packet no receiver
        // can accept. Its old retry transmitted the over-cap frame
        // whole -- counted reached by any transport that took the
        // bytes, dropped by every receiver -- or retried it until
        // expiry. At load it is dropped and the normalized queue
        // written back, so it cannot return on a reload; every
        // deliverable neighbor survives, including the two a
        // naive byte check would have killed: a packet at exactly
        // the 1,000,000-byte CBOR cap (its stored JSON is past the
        // cap) and one past the 15,104-byte reliable-fragmentation
        // bound (a stored packet carries no reliable flag -- its
        // retry is the general transmit path, which carries it
        // whole). A JSON-only extra-field packet survives too, in
        // the spelling that keeps its signature.
        let dir = persistence_temp_dir("pre-cap-queue");
        let store_path = dir.join("store.json");
        let sender = plain_node("A", 1);
        let dest_id = plain_node("C", 3).node_id;
        let plain_text = |size: usize, id: u64| {
            signed_schema_packet(
                &sender,
                "TEXT",
                &dest_id,
                text_map(vec![
                    ("encrypted", Value::Bool(false)),
                    ("text", Value::Text("x".repeat(size))),
                ]),
                id,
            )
        };
        let oversized = plain_text(1_100_000, 201);
        let small = plain_text(10, 202);
        let past_fragmentation = plain_text(20_000, 203);
        let probe = plain_text(900_000, 204);
        let overhead = probe.to_cbor().unwrap().len() - 900_000;
        let cap_sized = plain_text(MAX_PACKET_BYTES - overhead, 204);
        assert_eq!(cap_sized.to_cbor().unwrap().len(), MAX_PACKET_BYTES);
        assert!(cap_sized.to_json().unwrap().len() > MAX_PACKET_BYTES);
        assert!(past_fragmentation.to_cbor().unwrap().len() > MAX_FRAGMENTED_PACKET_BYTES);
        let extra_field = signed_schema_packet(
            &sender,
            "TEXT",
            &dest_id,
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("newer".to_string())),
                ("future_field", Value::Int(123)),
            ]),
            205,
        );
        // No faithful spelling inside the cap, as in the relay
        // test above: canonical JSON past it, CBOR lossy.
        let unspellable = signed_schema_packet(
            &sender,
            "TEXT",
            &dest_id,
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("é".repeat(200_000))),
                ("future_field", Value::Int(123)),
            ]),
            206,
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let packets = [
            &oversized,
            &small,
            &past_fragmentation,
            &cap_sized,
            &extra_field,
            &unspellable,
        ];
        let entries: Vec<String> = packets
            .iter()
            .enumerate()
            .map(|(index, packet)| {
                format!(
                    "\"{}:{}\": {{\"attempts\": 0, \"destination\": \"{}\", \
                     \"packet\": {}, \"stored_at\": {:.1}}}",
                    packet.origin,
                    packet.packet_id,
                    packet.destination,
                    packet.to_json().unwrap(),
                    now - (packets.len() - index) as f64,
                )
            })
            .collect();
        std::fs::write(&store_path, format!("{{{}}}", entries.join(", "))).unwrap();
        let valid_ids: Vec<String> = [&small, &past_fragmentation, &cap_sized, &extra_field]
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        let build = || {
            let options = NodeOptions {
                store_path: Some(store_path.clone()),
                ..NodeOptions::named("B")
            };
            let (node, frames, _) = capturing_node_with(options, 2);
            (node, frames)
        };
        let (mut relay, relay_frames) = build();
        let pending: Vec<String> = relay
            .pending()
            .iter()
            .map(|entry| entry.packet.packet_id.clone())
            .collect();
        assert_eq!(pending.len(), valid_ids.len(), "pending: {pending:?}");
        for id in &valid_ids {
            assert!(pending.contains(id), "a deliverable neighbor was lost");
        }
        // Written back at load: the file itself no longer holds
        // either undeliverable packet, so no reload resurrects it.
        let on_disk = std::fs::read_to_string(&store_path).unwrap();
        assert!(!on_disk.contains(&oversized.packet_id));
        assert!(!on_disk.contains(&unspellable.packet_id));
        assert_eq!(relay.store().undeliverable_dropped, 2);
        // The retry sends exactly the deliverable four, every
        // frame inside the receiver cap and verifying, and names
        // no other packet sent.
        let sent = relay.retry_pending();
        assert_eq!(sent.len(), valid_ids.len());
        for id in &valid_ids {
            assert!(sent.contains(id));
        }
        let frames = drain(&relay_frames);
        assert_eq!(frames.len(), valid_ids.len());
        for frame in &frames {
            assert!(frame.len() <= MAX_PACKET_BYTES, "{} bytes", frame.len());
            assert!(Packet::from_bytes(frame).unwrap().verify());
        }
        assert!(relay.pending().is_empty());
        // Repeated retry and reload: nothing returns, nothing is
        // transmitted again.
        assert!(relay.retry_pending().is_empty());
        assert!(drain(&relay_frames).is_empty());
        drop(relay);
        let (mut relay, relay_frames) = build();
        assert!(relay.pending().is_empty());
        assert!(relay.retry_pending().is_empty());
        assert!(drain(&relay_frames).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // The same verdict when an oversized packet reaches the
        // queue in memory (the store API taken directly, which the
        // load never judged): the first retry removes it without a
        // transmission and never names it sent.
        let (mut relay, relay_frames, _) = capturing_node("B", 2);
        relay.store.add(oversized).unwrap();
        assert!(relay.retry_pending().is_empty());
        assert!(drain(&relay_frames).is_empty());
        assert!(relay.pending().is_empty());
        assert_eq!(relay.store().undeliverable_dropped, 1);
        assert!(relay.retry_pending().is_empty());
    }

    #[test]
    fn reliable_hand_built_packet_fragments_its_faithful_spelling() {
        // The tracked path judged and fragmented the CBOR form
        // directly, so a hand-built packet carrying a signed extra
        // field tracked fragments the destination had to reject
        // whole, then queued the same impossibility. It fragments
        // the JSON spelling that keeps the signature; a packet no
        // spelling carries whole is refused before anything is
        // tracked, stored or transmitted.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _b_frames, _) = capturing_node("B", 2);
        let packet = signed_schema_packet(
            &a,
            "TEXT",
            &b.node_id.clone(),
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("x".repeat(2_000))),
                ("future_field", Value::Int(123)),
            ]),
            114,
        );
        let result = a.send_reliable(packet.clone(), reliable_now()).unwrap();
        assert!(result.fragments_sent > 1);
        let frames = drain(&a_frames);
        assert_eq!(frames.len(), result.fragments_sent);
        let mut last = ReceiveStatus::Fragment;
        for frame in &frames {
            last = b.receive(frame);
        }
        assert_eq!(last, ReceiveStatus::Delivered);
        assert_eq!(
            b.inbox()[0].packet.signing_bytes().unwrap(),
            packet.signing_bytes().unwrap()
        );
        let mut unspellable = signed_schema_packet(
            &a,
            "TEXT",
            &b.node_id.clone(),
            text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text("hi".to_string())),
            ]),
            115,
        );
        // A byte string in the payload has no signing form and no
        // wire spelling either; the refusal below is the missing
        // spelling, judged before the signature could matter.
        unspellable.payload = text_map(vec![
            ("encrypted", Value::Bool(false)),
            ("text", Value::Text("hi".to_string())),
            ("raw", Value::Bytes(vec![1, 2, 3])),
        ]);
        let tracked = a.ack_tracker.len();
        let error = a
            .send_reliable(unspellable, reliable_now())
            .unwrap_err()
            .to_string();
        assert!(error.contains("no wire spelling"), "{error}");
        assert_eq!(a.ack_tracker.len(), tracked);
        assert!(drain(&a_frames).is_empty());
        assert!(a.pending().is_empty());
    }

    #[test]
    fn neighbor_table_refuses_directly_assembled_overlong_name() {
        // This implementation has no neighbor-table door that takes
        // an assembled beacon: presence enters only as a frame
        // through `receive`, and `handle_beacon` holds the name to
        // 32 characters before the rate limit and before signature
        // verification. This pins that gate with a beacon assembled
        // and genuinely signed here, at a size the wire itself
        // carries — so only the name length can refuse it.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _b_frames, _) = capturing_node("B", 2);
        a.send_beacon().unwrap();
        let base = decode_beacon(&a_frames.borrow()[0]).unwrap();
        let signed_with_name = |name: String| {
            let mut beacon = base.clone();
            beacon.name = name;
            beacon.signature = a.identity.sign(&beacon.signing_bytes().unwrap()).to_vec();
            assert!(beacon.verify(), "the assembled beacon is genuinely signed");
            encode_beacon(&beacon).unwrap()
        };
        let overlong = signed_with_name("n".repeat(33));
        assert!(
            overlong.len() <= 200,
            "the 33-character beacon is {} bytes; it must fit the frame \
             so only the name length can refuse it",
            overlong.len()
        );
        assert_eq!(b.receive(&overlong), ReceiveStatus::Invalid);
        assert!(b.neighbors().is_empty(), "an overlong name taught a neighbor");
        assert!(b.contact_keys.is_empty(), "an overlong name taught a key");
        assert!(
            b.last_accepted_beacon.is_empty(),
            "an overlong name advanced the rate-limit clock"
        );
        // Exactly 32 characters — counted as characters, not bytes
        // — at the same counter and the same fixed clock is
        // accepted at once, which is also the proof that the
        // refusal above advanced no rate-limit clock and recorded
        // no counter.
        let exact = signed_with_name(format!("é{}", "n".repeat(31)));
        assert!(exact.len() <= 200);
        assert_eq!(b.receive(&exact), ReceiveStatus::Beacon);
        assert_eq!(b.neighbors().len(), 1);
        assert_eq!(b.neighbors()[0].name.chars().count(), 32);
    }

    #[test]
    fn beacon_replay_forgery_and_future_rejected_never_relayed() {
        let (mut a, a_frames, a_clock) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        b.send_beacon().unwrap();
        b.send_beacon().unwrap();
        let (first, second) = {
            let frames = b_frames.borrow();
            (frames[0].clone(), frames[1].clone())
        };
        assert_eq!(a.receive(&second), ReceiveStatus::Beacon); // counter 2 first
        a_clock.set(T0 + 1_000); // past the 0.5 s accepted-beacon gap
        assert_eq!(a.receive(&first), ReceiveStatus::Invalid); // counter 1: replay
        assert_eq!(a.receive(&second), ReceiveStatus::Invalid); // counter 2 again
        assert_eq!(a.neighbors()[0].counter, 2);
        assert_eq!(a_frames.borrow().len(), 0); // a beacon is never relayed
                                                // Forged: the name changed after signing.
        let (mut c, c_frames, _) = capturing_node("C", 3);
        c.send_beacon().unwrap();
        let mut forged = c_frames.borrow()[0].clone();
        let inside = forged.len() - 70;
        forged[inside] ^= 0xff; // inside the signed region
        assert_eq!(a.receive(&forged), ReceiveStatus::Invalid);
        assert!(a.neighbors().iter().all(|n| n.node_id != c.node_id));
        // Future-dated beyond the 300 s skew guard.
        let (mut ahead, ahead_frames, ahead_clock) = capturing_node("ahead", 6);
        ahead_clock.set(T0 + 400_000);
        ahead.send_beacon().unwrap();
        let ahead_frame = ahead_frames.borrow()[0].clone();
        assert_eq!(a.receive(&ahead_frame), ReceiveStatus::Invalid);
        assert!(a.neighbors().iter().all(|n| n.node_id != ahead.node_id));
        // Own echo is not a neighbor.
        let (mut own, own_frames, _) = capturing_node("A", 1);
        own.send_beacon().unwrap();
        let own_frame = own_frames.borrow()[0].clone();
        assert_eq!(a.receive(&own_frame), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors().len(), 1);
    }

    #[test]
    fn future_beacon_sets_clock_warning_until_accepted() {
        // A phone whose clock is an hour ahead never appears as a
        // neighbor here, while this phone appears normally on it:
        // discovery looks one-way with no radio cause. The rejection
        // must name the clock skew (`last_beacon_warning`) instead of
        // staying silent, and clear once that neighbor's beacon is
        // accepted again (the clock was fixed).
        let (mut a, _, _) = capturing_node("A", 1);
        let (mut ahead, ahead_frames, ahead_clock) = capturing_node("ahead", 6);
        ahead_clock.set(T0 + 3_600_000);
        ahead.send_beacon().unwrap();
        let future = ahead_frames.borrow()[0].clone();
        assert_eq!(a.receive(&future), ReceiveStatus::Invalid);
        assert!(a.neighbors().iter().all(|n| n.node_id != ahead.node_id));
        assert!(a.last_beacon_warning().contains("60 minutes ahead"));
        assert!(a
            .last_beacon_warning()
            .contains("automatic date and time"));
        // Another neighbor being accepted does not clear it.
        let (mut other, other_frames, _) = capturing_node("other", 7);
        other.send_beacon().unwrap();
        let other_frame = other_frames.borrow()[0].clone();
        assert_eq!(a.receive(&other_frame), ReceiveStatus::Beacon);
        assert!(a.last_beacon_warning().contains("60 minutes ahead"));
        // Clock fixed: the same node's next beacon clears it.
        ahead_clock.set(T0);
        ahead.send_beacon().unwrap();
        let fixed = ahead_frames.borrow()[1].clone();
        assert_eq!(a.receive(&fixed), ReceiveStatus::Beacon);
        assert!(a.neighbors().iter().any(|n| n.node_id == ahead.node_id));
        assert_eq!(a.last_beacon_warning(), "");
    }

    #[test]
    fn stale_beacon_rejected_without_state_fresh_beacon_after_accepted() {
        // A properly signed beacon dated 301 s before the
        // receiver's clock (T0) is stale-timestamp, and changes
        // nothing on a fresh node: no neighbor entry, no
        // clock-skew warning, and no advance of the
        // accepted-beacon rate-limit clock — the sender's fresh
        // beacon, arriving at the same receiver instant, is
        // accepted instead of falling inside the 0.5 s gap a
        // recorded acceptance would have opened.
        let (mut receiver, _, _) = capturing_node("receiver", 1);
        let (mut sender, sender_frames, sender_clock) = capturing_node("sender", 2);
        sender_clock.set(T0 - 301_000);
        sender.send_beacon().unwrap();
        let stale = sender_frames.borrow()[0].clone();
        assert_eq!(receiver.receive(&stale), ReceiveStatus::StaleTimestamp);
        assert_eq!(ReceiveStatus::StaleTimestamp.as_str(), "stale-timestamp");
        assert!(
            receiver.neighbors().is_empty(),
            "stale beacon taught a neighbor"
        );
        assert!(
            receiver.last_accepted_beacon.is_empty(),
            "stale beacon advanced the rate-limit clock"
        );
        assert_eq!(receiver.last_beacon_warning(), "");
        sender_clock.set(T0);
        sender.send_beacon().unwrap();
        let fresh = sender_frames.borrow()[1].clone();
        assert_eq!(receiver.receive(&fresh), ReceiveStatus::Beacon);
        assert_eq!(receiver.neighbors().len(), 1);
        assert_eq!(receiver.neighbors()[0].node_id, sender.node_id);

        // The bound is strict: -299 s and exactly -300 s are
        // accepted, -301 s is stale. Offsets are literal from
        // the receiver's clock (T0), each on a fresh node.
        for (offset_ms, expected, neighbor_len) in [
            (-299_000, ReceiveStatus::Beacon, 1),
            (-300_000, ReceiveStatus::Beacon, 1),
            (-301_000, ReceiveStatus::StaleTimestamp, 0),
        ] {
            let (mut receiver, _, _) = capturing_node("receiver", 1);
            let (mut sender, sender_frames, sender_clock) = capturing_node("sender", 2);
            sender_clock.set(T0 + offset_ms);
            sender.send_beacon().unwrap();
            let frame = sender_frames.borrow()[0].clone();
            assert_eq!(receiver.receive(&frame), expected, "offset {offset_ms} ms");
            assert_eq!(
                receiver.neighbors().len(),
                neighbor_len,
                "offset {offset_ms} ms"
            );
        }
    }

    #[test]
    fn restarted_node_beacon_accepted_equal_counter_is_not() {
        // SPEC 4.4, following Python where the JavaScript node keeps
        // the stricter rule: a lower counter with a newer signed
        // timestamp is a restart, not a replay.
        let (mut a, _, a_clock) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        b.send_beacon().unwrap();
        b.send_beacon().unwrap();
        let second = b_frames.borrow()[1].clone();
        assert_eq!(a.receive(&second), ReceiveStatus::Beacon); // counter 2
                                                               // B restarts: same identity, counter back to 1, clock ahead.
        let (mut b2, b2_frames, b2_clock) = capturing_node("B", 2);
        b2_clock.set(T0 + 60_000);
        b2.send_beacon().unwrap();
        let restarted = b2_frames.borrow()[0].clone();
        a_clock.set(T0 + 60_000);
        assert_eq!(a.receive(&restarted), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors()[0].counter, 1);
        // An equal counter is never a restart: the same restarted
        // frame again is a replay. (A pre-restart frame with a
        // higher counter is refused too — it was signed before
        // the last accepted beacon; see the ping-pong test next.)
        a_clock.set(T0 + 61_000);
        assert_eq!(a.receive(&restarted), ReceiveStatus::Invalid);
    }

    #[test]
    fn captured_pre_restart_beacon_cannot_ping_pong_presence() {
        // SPEC 4.4 replay resistance across incarnations, fixed
        // times and counters: a captured pre-restart frame
        // (counter 100, signed at T0-120 s) and the post-restart
        // frame (counter 1, signed at T0-60 s) are both validly
        // signed and inside the 300 s freshness window. Judging
        // by counter alone accepted the old frame again
        // (100 > 1), then the new one again as a "restart"
        // (lower counter, newer timestamp), so alternating the
        // two captures kept a ghost neighbor alive far past the
        // 90 s expiry. A beacon signed before the last accepted
        // one is a replay, whatever its counter.
        let (mut b, b_frames, b_clock) = capturing_node("B", 2);
        b_clock.set(T0 - 120_000);
        for _ in 0..100 {
            b.send_beacon().unwrap();
        }
        let old_frame = b_frames.borrow()[99].clone(); // counter 100
        let (mut b2, b2_frames, b2_clock) = capturing_node("B", 2);
        b2_clock.set(T0 - 60_000);
        b2.send_beacon().unwrap(); // counter 1, T0-60 s
        b2.send_beacon().unwrap(); // counter 2, same signed timestamp
        b2_clock.set(T0);
        b2.send_beacon().unwrap(); // counter 3, genuinely later
        let new_frames: Vec<Vec<u8>> = b2_frames.borrow().clone();
        let (new_frame, equal_ts_frame, later_frame) =
            (&new_frames[0], &new_frames[1], &new_frames[2]);
        // The fixed oracle: exactly these counters and signed times.
        for (frame, counter, signed_ms) in [
            (&old_frame, 100, T0 - 120_000),
            (new_frame, 1, T0 - 60_000),
            (equal_ts_frame, 2, T0 - 60_000),
            (later_frame, 3, T0),
        ] {
            let beacon = decode_beacon(frame).unwrap();
            assert_eq!(beacon.counter, counter);
            assert_eq!(beacon.timestamp_us, signed_ms as i128 * 1000);
        }
        // The ping-pong itself: new accepted, old capture refused
        // despite its higher counter, new again refused too, and
        // neither refusal refreshes last_seen — silence still
        // expires the entry 90 s after the one accepted beacon.
        let (mut main, _, main_clock) = capturing_node("main", 1);
        assert_eq!(main.receive(new_frame), ReceiveStatus::Beacon);
        main_clock.set(T0 + 600); // past the 0.5 s accepted-beacon gap
        assert_eq!(main.receive(&old_frame), ReceiveStatus::Invalid);
        main_clock.set(T0 + 1_200);
        assert_eq!(main.receive(new_frame), ReceiveStatus::Invalid);
        assert_eq!(main.neighbors()[0].counter, 1);
        assert_eq!(main.neighbors()[0].last_seen_ms, T0);
        main_clock.set(T0 + 90_001);
        assert_eq!(main.prune_neighbors(), vec![b.node_id.clone()]);
        assert!(main.neighbors().is_empty());
        // Control: an EQUAL signed timestamp is not a replay — a
        // rising counter signed in the same millisecond passes.
        let (mut equal, _, equal_clock) = capturing_node("equal", 1);
        assert_eq!(equal.receive(new_frame), ReceiveStatus::Beacon);
        equal_clock.set(T0 + 600);
        assert_eq!(equal.receive(equal_ts_frame), ReceiveStatus::Beacon);
        assert_eq!(equal.neighbors()[0].counter, 2);
        // Control: a genuine restart is still accepted, once.
        let (mut restart, _, restart_clock) = capturing_node("restart", 1);
        assert_eq!(restart.receive(&old_frame), ReceiveStatus::Beacon);
        restart_clock.set(T0 + 600);
        assert_eq!(restart.receive(new_frame), ReceiveStatus::Beacon);
        restart_clock.set(T0 + 1_200);
        assert_eq!(restart.receive(new_frame), ReceiveStatus::Invalid);
        assert_eq!(restart.neighbors()[0].counter, 1);
        // Control: a genuinely later beacon passes, and the
        // refused capture did not advance the rate-limiter clock
        // — 700 ms after the accepted beacon (100 ms after the
        // refusal) is already past the 0.5 s gap measured from
        // acceptance.
        let (mut later, _, later_clock) = capturing_node("later", 1);
        assert_eq!(later.receive(new_frame), ReceiveStatus::Beacon);
        later_clock.set(T0 + 600);
        assert_eq!(later.receive(&old_frame), ReceiveStatus::Invalid);
        later_clock.set(T0 + 700);
        assert_eq!(later.receive(later_frame), ReceiveStatus::Beacon);
        assert_eq!(later.neighbors()[0].counter, 3);
    }

    #[test]
    fn beacon_gap_measured_from_last_accepted_only() {
        // SPEC 4.4: a beacon < 0.5 s after the last ACCEPTED one is
        // dropped unverified, and a rejected frame does not advance
        // that clock.
        let (mut a, _, a_clock) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        b.send_beacon().unwrap();
        b.send_beacon().unwrap();
        b.send_beacon().unwrap();
        let frames: Vec<Vec<u8>> = b_frames.borrow().clone();
        assert_eq!(a.receive(&frames[0]), ReceiveStatus::Beacon);
        a_clock.set(T0 + 100);
        assert_eq!(a.receive(&frames[1]), ReceiveStatus::Invalid); // too soon
                                                                   // A forged frame naming B inside the gap must not extend it:
                                                                   // the genuine counter-2 beacon is accepted once 0.5 s have
                                                                   // passed since the accepted counter-1, forged frame or not.
        let mut forged = frames[2].clone();
        let inside = forged.len() - 70;
        forged[inside] ^= 0xff;
        a_clock.set(T0 + 400);
        assert_eq!(a.receive(&forged), ReceiveStatus::Invalid);
        a_clock.set(T0 + 600);
        assert_eq!(a.receive(&frames[1]), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors()[0].counter, 2);
    }

    #[test]
    fn neighbors_expire_after_90s_key_included_table_capped() {
        let options = NodeOptions {
            max_neighbors: 1,
            ..NodeOptions::named("A")
        };
        let (mut a, _, a_clock) = capturing_node_with(options, 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut c, c_frames, _) = capturing_node("C", 3);
        b.send_beacon().unwrap();
        c.send_beacon().unwrap();
        let b_frame = b_frames.borrow()[0].clone();
        let c_frame = c_frames.borrow()[0].clone();
        assert_eq!(a.receive(&b_frame), ReceiveStatus::Beacon);
        assert_eq!(a.receive(&c_frame), ReceiveStatus::Dropped); // table full
        a_clock.set(T0 + 91_000);
        assert_eq!(a.prune_neighbors(), vec![b.node_id.clone()]);
        assert_eq!(a.known_encryption_key(&b.node_id), None);
        // After expiry the same beacon is a fresh discovery, not a
        // replay.
        assert_eq!(a.receive(&b_frame), ReceiveStatus::Beacon);
    }

    #[test]
    fn sos_broadcast_delivered_and_relayed_once() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let mut c = plain_node("C", 3);
        a.send_sos("help needed").unwrap();
        assert_eq!(a.inbox().len(), 0); // origin does not deliver to itself
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("help needed"));
        let relayed = b_frames.borrow()[0].clone();
        assert_eq!(c.receive(&relayed), ReceiveStatus::Relayed);
        assert_eq!(c.inbox()[0].text.as_deref(), Some("help needed"));
        // The copy coming back to the origin is a duplicate.
        assert_eq!(a.receive(&relayed), ReceiveStatus::Duplicate);
        assert_eq!(a.pending().len(), 0); // reached B, so not stored
    }

    #[test]
    fn official_announcement_delivered_only_from_a_trusted_key() {
        // SPEC section 9: anyone can sign a packet claiming to be
        // official; only a trusted key's announcement is delivered
        // locally. Relaying continues either way — a downstream
        // node may trust a different official.
        let (mut official, official_frames, _) = capturing_node("official", 11);
        let (mut impostor, impostor_frames, _) = capturing_node("impostor", 12);
        let (mut b, b_frames, _) = capturing_node("B", 2); // trusts nobody
        let mut c = plain_node("C", 3);
        c.trust_official_key(official.signing_pubkey());
        let announce = |node: &mut MeshNode, text: &str| {
            node.send_official_announcement(text, "alert").unwrap();
        };
        // Forged: delivered nowhere, counted at both nodes crossed.
        announce(&mut impostor, "Flee via the bridge! (lie)");
        let forged = impostor_frames.borrow()[0].clone();
        assert_eq!(b.receive(&forged), ReceiveStatus::Relayed);
        let relayed = b_frames.borrow()[0].clone();
        assert_eq!(c.receive(&relayed), ReceiveStatus::Relayed);
        assert_eq!(b.inbox().len(), 0);
        assert_eq!(c.inbox().len(), 0);
        assert_eq!(b.official_dropped(), 1);
        assert_eq!(c.official_dropped(), 1);
        // Real: B does not display it but relays it; C trusts the
        // channel and receives it.
        announce(&mut official, "Shelter open at the gym.");
        let real = official_frames.borrow()[0].clone();
        assert_eq!(b.receive(&real), ReceiveStatus::Relayed);
        let relayed = b_frames.borrow()[1].clone();
        assert_eq!(c.receive(&relayed), ReceiveStatus::Relayed);
        assert_eq!(b.inbox().len(), 0);
        assert_eq!(b.official_dropped(), 2);
        assert_eq!(c.inbox().len(), 1);
        assert_eq!(c.inbox()[0].text.as_deref(), Some("Shelter open at the gym."));
        // A plain broadcast claiming nothing official needs no trust.
        b.send_broadcast("neighborhood meeting at 18h", "info", false)
            .unwrap();
        let plain = b_frames.borrow()[2].clone();
        assert_eq!(c.receive(&plain), ReceiveStatus::Relayed);
        assert_eq!(c.inbox().len(), 2);
        assert_eq!(
            c.inbox()[1].text.as_deref(),
            Some("neighborhood meeting at 18h")
        );
        assert_eq!(c.official_dropped(), 1); // only the forged claim
    }

    #[test]
    fn trusted_official_keys_is_a_constructor_option() {
        // Trusted official keys were only settable after
        // construction (one trust_official_key call per key),
        // unlike the JavaScript node's trustedOfficialKeys
        // option: a deployment that knows its official channel
        // up front could not declare it in the node options.
        // The [u8; 32] type is the validation, as in
        // trust_official_key; duplicates collapse.
        let defaults = plain_node("defaults", 9);
        assert!(defaults.trusted_official_keys().is_empty());

        let (mut official, official_frames, _) = capturing_node("official", 11);
        let key = official.signing_pubkey();
        let options = NodeOptions {
            trusted_official_keys: vec![key, key], // duplicate: listed once
            ..NodeOptions::named("C")
        };
        let (mut c, _, _) = capturing_node_with(options, 3);
        assert!(c.is_trusted_official(&key));
        assert_eq!(c.trusted_official_keys(), &[key]);

        // Effect: the announcement is delivered, not counted
        // dropped, with no trust call after construction.
        official
            .send_official_announcement("Shelter open at the gym.", "alert")
            .unwrap();
        let real = official_frames.borrow()[0].clone();
        assert_eq!(c.receive(&real), ReceiveStatus::Relayed);
        assert_eq!(c.inbox().len(), 1);
        assert_eq!(
            c.inbox()[0].text.as_deref(),
            Some("Shelter open at the gym.")
        );
        assert_eq!(c.official_dropped(), 0);
    }

    #[test]
    fn payment_intent_delivered_with_verifiable_signed_intent() {
        // SPEC section 8: the intent inside the packet is signed
        // separately from the packet, and the payee delivers it
        // only when that signature verifies. A delivered intent is
        // a signed promise, not money or settlement.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let packet = a
            .send_payment_intent(&b.node_id.clone(), 1500, "BRL", "pão e leite", 7.0)
            .unwrap();
        assert_eq!(packet.packet_type, "PAYMENT_INTENT");
        assert_eq!(packet.destination, b.node_id);
        let intent = packet.payload.get_text_key("intent").unwrap();
        let field = |key: &str| intent.get_text_key(key);
        let intent_id = field("intent_id").and_then(Value::as_text).unwrap();
        assert_eq!(intent_id.len(), 32);
        assert!(intent_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(&intent_id[12..13], "4"); // uuid4 version bits
        assert!("89ab".contains(&intent_id[16..17])); // uuid4 variant bits
        assert_eq!(
            field("payer").and_then(Value::as_text),
            Some(a.node_id.as_str())
        );
        assert_eq!(
            field("payee").and_then(Value::as_text),
            Some(b.node_id.as_str())
        );
        assert_eq!(field("amount"), Some(&Value::Int(1500)));
        assert_eq!(field("currency").and_then(Value::as_text), Some("BRL"));
        assert_eq!(field("memo").and_then(Value::as_text), Some("pão e leite"));
        let created_at = T0 as f64 / 1000.0;
        assert_eq!(field("created_at"), Some(&Value::Float(created_at)));
        assert_eq!(
            field("expires_at"),
            Some(&Value::Float(created_at + 7.0 * 86400.0))
        );
        // The intent signature verifies against the payer's key
        // over the canonical JSON of the other eight fields, the
        // bytes rmp/payment.py signs.
        let signature = decode_base64_canonical(
            field("signature").and_then(Value::as_text).unwrap(),
            "signature",
        )
        .unwrap();
        assert_eq!(signature.len(), 64);
        let signing_map = payment_intent_signing_map(
            intent_id,
            &a.node_id,
            &b.node_id,
            Value::Int(1500),
            "BRL",
            "pão e leite",
            Value::Float(created_at),
            Value::Float(created_at + 7.0 * 86400.0),
        );
        assert!(verify_signature(
            &a.signing_pubkey(),
            canonical_json(&signing_map, false).unwrap().as_bytes(),
            &signature,
        ));
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].packet.packet_type, "PAYMENT_INTENT");
        assert_eq!(b.payment_dropped(), 0);
    }

    #[test]
    fn forged_or_tampered_payment_intent_dropped_counted_relay_unchanged() {
        // Tampering with the intent after it was signed — even in
        // a packet the payer then signs for transport — fails the
        // intent signature at the payee: counted, not delivered.
        // A relay in between does not judge it and forwards it
        // unchanged, exactly as with an untrusted official claim.
        let (mut a, _, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let mut c = plain_node("C", 3);
        let packet = a
            .send_payment_intent(&c.node_id.clone(), 1500, "BRL", "bread", 7.0)
            .unwrap();
        let mut tampered = packet.clone();
        let Value::Map(payload) = &mut tampered.payload else {
            panic!("payload is a map")
        };
        let Value::Map(intent) = &mut payload[0].1 else {
            panic!("intent is a map")
        };
        for (key, value) in intent.iter_mut() {
            if key == &Value::text("amount") {
                *value = Value::Int(999_999);
            }
        }
        tampered.signature = Some(a.identity.sign(&tampered.signing_bytes().unwrap()).to_vec());
        assert_eq!(
            b.receive(&tampered.to_cbor().unwrap()),
            ReceiveStatus::Relayed
        );
        assert_eq!(b.inbox().len(), 0);
        assert_eq!(b.payment_dropped(), 0); // not B's promise to judge
        let relayed = b_frames.borrow()[0].clone();
        assert_eq!(c.receive(&relayed), ReceiveStatus::Delivered);
        assert_eq!(c.inbox().len(), 0);
        assert_eq!(c.payment_dropped(), 1);
        // Forged: an impostor wraps A's genuine intent in its own
        // packet — payer no longer matches the packet origin, so
        // B drops and counts it instead of showing A's promise.
        let (impostor, _, _) = capturing_node("impostor", 12);
        let genuine = a
            .send_payment_intent(&b.node_id.clone(), 1500, "BRL", "bread", 7.0)
            .unwrap();
        let mut forged = genuine.clone();
        forged.origin = impostor.node_id.clone();
        forged.origin_pubkey = impostor.signing_pubkey().to_vec();
        forged.signature = Some(
            impostor
                .identity
                .sign(&forged.signing_bytes().unwrap())
                .to_vec(),
        );
        assert_eq!(
            b.receive(&forged.to_cbor().unwrap()),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.inbox().len(), 0);
        assert_eq!(b.payment_dropped(), 1);
    }

    #[test]
    fn expired_payment_intent_dropped_and_counted() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, b_clock) = capturing_node("B", 2);
        a.send_payment_intent(&b.node_id.clone(), 1500, "BRL", "", 1.0)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        // At the expiry instant the intent is already worthless
        // (expires_at must be strictly after now).
        b_clock.set(T0 + 86_400_000);
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 0);
        assert_eq!(b.payment_dropped(), 1);
    }

    #[test]
    fn payment_intent_rewrap_replay_delivered_once_forged_copy_does_not_block_genuine() {
        // Packet dedup keys on (origin, packet_id), so the same
        // signed intent rewrapped in a fresh packet signed by the
        // payer would deliver twice and read as two promises.
        // Delivery dedups on (payer, intent_id) instead — but
        // only authentic intents are recorded, so a forged copy
        // arriving first cannot block the genuine intent.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        // A fresh TTL chain for a rewrapped/forged copy: a new
        // seed (one proof byte flipped) with its own packet_id
        // commitment, as a payer re-originating the intent in a
        // new packet would mint — flipping the packet_id alone
        // would break the proof against the commitment.
        let fresh_chain = |packet: &mut Packet| {
            packet.ttl_proof[0] ^= 0x01;
            let seed: [u8; 16] = packet.ttl_proof.as_slice().try_into().unwrap();
            packet.packet_id = ttl_chain_packet_id(&seed);
        };

        // Genuine intent delivered once.
        let genuine = a
            .send_payment_intent(&b.node_id.clone(), 1500, "BRL", "bread", 7.0)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.payment_duplicates(), 0);
        assert_eq!(b.payment_dropped(), 0);

        // The same intent rewrapped in a new packet signed by the
        // payer is not delivered again, and is a duplicate, not
        // a dropped (inauthentic) intent.
        let mut rewrapped = genuine.clone();
        fresh_chain(&mut rewrapped);
        rewrapped.signature = Some(
            a.identity
                .sign(&rewrapped.signing_bytes().unwrap())
                .to_vec(),
        );
        assert_eq!(
            b.receive(&rewrapped.to_cbor().unwrap()),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.inbox().len(), 1); // unchanged
        assert_eq!(b.payment_duplicates(), 1);
        assert_eq!(b.payment_dropped(), 0); // unchanged

        // A forged copy of a fresh intent (amount tampered after
        // signing, packet re-signed by the payer) arrives first:
        // dropped as inauthentic and NOT recorded, so the genuine
        // intent with the same intent_id still delivers after it.
        let second = a
            .send_payment_intent(&b.node_id.clone(), 2000, "BRL", "milk", 7.0)
            .unwrap();
        let mut forged = second.clone();
        fresh_chain(&mut forged);
        let Value::Map(payload) = &mut forged.payload else {
            panic!("payload is a map")
        };
        let Value::Map(intent) = &mut payload[0].1 else {
            panic!("intent is a map")
        };
        for (key, value) in intent.iter_mut() {
            if key == &Value::text("amount") {
                *value = Value::Int(999_999);
            }
        }
        forged.signature = Some(a.identity.sign(&forged.signing_bytes().unwrap()).to_vec());
        assert_eq!(
            b.receive(&forged.to_cbor().unwrap()),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.payment_dropped(), 1);
        assert_eq!(b.payment_duplicates(), 1);
        let second_frame = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&second_frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 2);
        assert_eq!(b.payment_dropped(), 1);
        assert_eq!(b.payment_duplicates(), 1);

        // A different genuine intent from the same payer delivers.
        a.send_payment_intent(&b.node_id.clone(), 500, "BRL", "coffee", 7.0)
            .unwrap();
        let third_frame = a_frames.borrow()[2].clone();
        assert_eq!(b.receive(&third_frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 3);
        assert_eq!(b.payment_duplicates(), 1);
        assert_eq!(b.payment_dropped(), 1);
    }

    #[test]
    fn payment_intent_rejects_invalid_amount_currency_and_validity() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        for amount in [0, -1500] {
            assert!(a
                .send_payment_intent(&b.node_id, amount, "BRL", "", 7.0)
                .is_err());
        }
        assert!(a
            .send_payment_intent(&b.node_id, 1500, "", "", 7.0)
            .is_err());
        for valid_days in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(a
                .send_payment_intent(&b.node_id, 1500, "BRL", "", valid_days)
                .is_err());
        }
        assert_eq!(a_frames.borrow().len(), 0); // nothing was sent
    }

    #[test]
    fn local_destination_and_payment_validation_bounds() {
        assert_eq!(MAX_PAYMENT_AMOUNT_CENTS, 1_000_000_000_000_000);
        assert_eq!(MAX_PAYMENT_MEMO_BYTES, 1000);
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        // No transmit path: a valid send queues in the store, so
        // the store size below proves rejected requests never
        // occupy it.
        a.transmit = None;
        a.send_text(&b.node_id.clone(), "queued", Encryption::Plain)
            .unwrap();
        assert_eq!(a.pending().len(), 1);
        let invalid_destinations = [
            String::new(),
            "*".to_string(),
            "A".repeat(64), // uppercase hex
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64), // non-hex
        ];
        for destination in &invalid_destinations {
            assert!(a
                .send_text(destination, "hi", Encryption::Plain)
                .is_err());
            assert!(a
                .send_text_reliable(
                    destination,
                    "hi",
                    Encryption::Plain,
                    ReliableOptions::default(),
                )
                .is_err());
            assert!(a.send_location(destination, 0.0, 0.0, "").is_err());
            assert!(a
                .send_payment_intent(destination, 1500, "BRL", "", 7.0)
                .is_err());
        }
        for amount in [0, -1, 1_000_000_000_000_001] {
            assert!(a
                .send_payment_intent(&b.node_id, amount, "BRL", "", 7.0)
                .is_err());
        }
        for currency in ["", "BR", "brl", "BRL!", "ABCDEFGHI"] {
            assert!(a
                .send_payment_intent(&b.node_id, 1500, currency, "", 7.0)
                .is_err());
        }
        assert!(a
            .send_payment_intent(&b.node_id, 1500, "BRL", &"x".repeat(1001), 7.0)
            .is_err());
        // Nothing above was stored or sent.
        assert_eq!(a.pending().len(), 1);
        assert!(a_frames.borrow().is_empty());
        // Boundary values succeed: the amount cap, an 8-character
        // currency, and a memo of exactly 1000 UTF-8 bytes
        // (500 two-byte characters).
        a.send_payment_intent(
            &b.node_id,
            1_000_000_000_000_000,
            "ABC12345",
            &"é".repeat(500),
            7.0,
        )
        .unwrap();
        assert_eq!(a.pending().len(), 2);
    }

    #[test]
    fn location_unicast_and_sos_coordinates_reach_the_peer() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let mut b = plain_node("B", 2);
        let pkt = a
            .send_location(&b.node_id.clone(), -16.68, -49.25, "I'm here")
            .unwrap();
        assert_eq!(pkt.packet_type, "LOCATION");
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        let payload = &b.inbox()[0].packet.payload;
        assert_eq!(
            payload.get_text_key("latitude"),
            Some(&Value::Float(-16.68))
        );
        assert_eq!(
            payload.get_text_key("longitude"),
            Some(&Value::Float(-49.25))
        );
        assert_eq!(
            payload.get_text_key("note").and_then(Value::as_text),
            Some("I'm here")
        );
        // SOS coordinates ride along; a plain SOS carries none.
        a.send_sos_at("help", Some((-16.68, -49.25))).unwrap();
        let frame = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        let payload = &b.inbox()[1].packet.payload;
        assert_eq!(
            payload.get_text_key("latitude"),
            Some(&Value::Float(-16.68))
        );
        a.send_sos("help again").unwrap();
        let frame = a_frames.borrow()[2].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b.inbox()[2].packet.payload.get_text_key("latitude"), None);
    }

    #[test]
    fn send_location_refuses_out_of_range_coordinates_before_minting() {
        // Mirrors the Python reference (tests/test_cli.py): a
        // solo node's pending queue is the witness — a refused
        // coordinate must not mint a packet every receiver would
        // drop and queue it store-and-forward.
        let mut a = plain_node("A", 1);
        let b = plain_node("B", 2);
        a.transmit = None; // nobody in range: a valid send queues
        for bad in [999.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -91.0] {
            let error = a
                .send_location(&b.node_id, bad, 0.0, "")
                .err()
                .expect("out-of-range latitude must be refused");
            assert!(
                error.to_string().starts_with("latitude out of range: "),
                "unexpected error: {error}"
            );
        }
        for bad in [181.0, -181.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let error = a
                .send_location(&b.node_id, 0.0, bad, "")
                .err()
                .expect("out-of-range longitude must be refused");
            assert!(
                error.to_string().starts_with("longitude out of range: "),
                "unexpected error: {error}"
            );
        }
        assert_eq!(
            a.send_location(&b.node_id, 999.0, 0.0, "")
                .err()
                .expect("999 latitude must be refused")
                .to_string(),
            "latitude out of range: 999"
        );
        assert!(a.pending().is_empty()); // nothing undeliverable queued
        // The WGS84 boundaries themselves are accepted (and,
        // alone, queue like any valid send).
        a.send_location(&b.node_id, 90.0, 180.0, "").unwrap();
        a.send_location(&b.node_id, -90.0, -180.0, "").unwrap();
        assert_eq!(a.pending().len(), 2);
    }

    #[test]
    fn store_and_forward_queued_alone_retried_on_new_neighbor_beacon() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        a.transmit = None; // nobody in range
        a.send_text(&b.node_id.clone(), "queued hello", Encryption::Auto)
            .unwrap();
        assert_eq!(a.pending().len(), 1);
        assert_eq!(a.retry_pending(), Vec::<String>::new()); // still nobody
        assert_eq!(a.pending().len(), 1);
        // Back in range: B's beacon teaches A a new neighbor and the
        // stored packet goes out at its original TTL.
        let captured = a_frames.clone();
        a.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        b.send_beacon().unwrap();
        let beacon = b_frames.borrow()[0].clone();
        assert_eq!(a.receive(&beacon), ReceiveStatus::Beacon);
        assert_eq!(a.pending().len(), 0);
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(Packet::from_bytes(&frame).unwrap().ttl, DEFAULT_TTL);
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("queued hello"));
    }

    #[test]
    fn relay_reaching_nobody_stores_and_retries_decremented() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let mut b = plain_node("B", 2);
        let elsewhere = plain_node("D", 4);
        a.send_text(&elsewhere.node_id, "for D", Encryption::Auto)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        b.transmit = Some(Box::new(|_| 0)); // nobody in range
        assert_eq!(b.receive(&frame), ReceiveStatus::Stored);
        assert_eq!(b.pending().len(), 1);
        let out: Frames = Rc::new(RefCell::new(Vec::new()));
        let captured = out.clone();
        b.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        assert_eq!(
            b.retry_pending(),
            vec![Packet::from_bytes(&frame).unwrap().packet_id]
        );
        assert_eq!(b.pending().len(), 0);
        assert_eq!(
            Packet::from_bytes(&out.borrow()[0]).unwrap().ttl,
            DEFAULT_TTL - 1
        ); // one hop spent
    }

    #[test]
    fn pending_queue_and_inbox_capped_oldest_dropped_and_counted() {
        let options = NodeOptions {
            max_pending: 2,
            ..NodeOptions::named("lonely")
        };
        let (mut lonely, _, _) = capturing_node_with(options, 1);
        lonely.transmit = None;
        let target = plain_node("T", 7);
        for text in ["one", "two", "three"] {
            lonely
                .send_text(&target.node_id, text, Encryption::Auto)
                .unwrap();
        }
        assert_eq!(lonely.pending().len(), 2);
        assert_eq!(lonely.pending_dropped(), 1);

        let options = NodeOptions {
            max_inbox: 3,
            ..NodeOptions::named("B")
        };
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node_with(options, 2);
        for i in 0..5 {
            a.send_text(&b.node_id.clone(), &format!("msg {i}"), Encryption::Auto)
                .unwrap();
        }
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        for frame in &frames {
            assert_eq!(b.receive(frame), ReceiveStatus::Delivered);
        }
        let texts: Vec<Option<&str>> = b.inbox().iter().map(|e| e.text.as_deref()).collect();
        assert_eq!(texts, vec![Some("msg 2"), Some("msg 3"), Some("msg 4")]);
        assert_eq!(b.inbox_dropped(), 2);
    }

    #[test]
    fn inbox_byte_budget_evicts_oldest_past_byte_cap() {
        // The count cap alone would keep 1,000 packets of up to
        // MAX_PACKET_BYTES each; the byte budget bounds the total
        // encoded size kept instead, evicting the oldest first.
        // The cap is sized from the actual encoded frame lengths
        // measured here: exactly the two newest packets fit.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let probe = plain_node("B", 2);
        let texts: Vec<String> = (0..3)
            .map(|i| format!("msg {i} {}", "x".repeat(2_000)))
            .collect();
        for text in &texts {
            a.send_text(&probe.node_id, text, Encryption::Auto)
                .unwrap();
        }
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        let lengths: Vec<usize> = frames.iter().map(Vec::len).collect();
        let cap = lengths[1] + lengths[2];
        let options = NodeOptions {
            max_inbox_bytes: cap,
            ..NodeOptions::named("B")
        };
        let (mut b, _, _) = capturing_node_with(options, 2);
        // Same seeds as the probe, so the frames are addressed to b.
        assert_eq!(b.node_id, probe.node_id);
        assert_eq!(b.inbox_bytes(), 0);
        // The message callback still fires for every delivery,
        // including the one that evicts the oldest entry.
        let delivered = Rc::new(Cell::new(0usize));
        let counter = delivered.clone();
        b.on_message = Some(Box::new(move |_| counter.set(counter.get() + 1)));
        for frame in &frames {
            assert_eq!(b.receive(frame), ReceiveStatus::Delivered);
        }
        assert_eq!(delivered.get(), 3);
        let kept: Vec<Option<&str>> = b.inbox().iter().map(|e| e.text.as_deref()).collect();
        assert_eq!(
            kept,
            vec![Some(texts[1].as_str()), Some(texts[2].as_str())]
        );
        assert_eq!(b.inbox_dropped(), 1);
        assert_eq!(b.inbox_bytes(), cap);
        assert!(b.inbox_bytes() <= cap);
    }

    #[test]
    fn inbox_byte_budget_keeps_single_packet_over_tiny_cap() {
        // A just-delivered packet larger than the whole byte cap
        // is still kept — the budget evicts older entries, never
        // the only/newest one — and is not counted as dropped.
        let options = NodeOptions {
            max_inbox_bytes: 1,
            ..NodeOptions::named("B")
        };
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node_with(options, 2);
        a.send_text(
            &b.node_id.clone(),
            "larger than one byte",
            Encryption::Auto,
        )
        .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert!(frame.len() > 1);
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(
            b.inbox()[0].text.as_deref(),
            Some("larger than one byte")
        );
        assert_eq!(b.inbox_dropped(), 0);
        assert_eq!(b.inbox_bytes(), frame.len());
    }

    #[test]
    fn inbox_byte_budget_rejects_zero_cap() {
        assert_eq!(NodeOptions::default().max_inbox_bytes, MAX_INBOX_BYTES);
        assert_eq!(MAX_INBOX_BYTES, 8_000_000);
        let error = MeshNode::from_seeds(
            NodeOptions {
                max_inbox_bytes: 0,
                ..NodeOptions::named("bad")
            },
            seed(9),
            seed(109),
        )
        .err()
        .expect("invalid max_inbox_bytes must be rejected");
        assert_eq!(
            error.to_string(),
            "max_inbox_bytes must be a positive integer"
        );
    }

    #[test]
    fn fragmented_packet_reassembles_on_receive_and_delivers() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let mut b = plain_node("B", 2);
        let packet = a
            .send_text(
                &b.node_id.clone(),
                "split across frames, still one packet",
                Encryption::Auto,
            )
            .unwrap();
        let whole = a_frames.borrow()[0].clone();
        let chunk_size = 40;
        let total = whole.len().div_ceil(chunk_size);
        let mut status = ReceiveStatus::Invalid;
        for index in 0..total {
            let start = index * chunk_size;
            let end = (start + chunk_size).min(whole.len());
            status = b.receive(
                &encode_fragment(&Fragment {
                    packet_id: packet.packet_id.clone(),
                    index: index as i128,
                    total: total as i128,
                    chunk: whole[start..end].to_vec(),
                    destination: Some(b.node_id.clone()),
                    ttl: Some(packet.ttl),
                })
                .unwrap(),
            );
            if index + 1 < total {
                assert_eq!(status, ReceiveStatus::Fragment);
            }
        }
        assert_eq!(status, ReceiveStatus::Delivered);
        assert_eq!(
            b.inbox()[0].text.as_deref(),
            Some("split across frames, still one packet")
        );
    }

    #[test]
    fn json_encoded_packets_accepted_alongside_cbor() {
        let (mut a, _, _) = capturing_node("A", 1);
        let mut b = plain_node("B", 2);
        let packet = a
            .send_text(&b.node_id.clone(), "json form", Encryption::Auto)
            .unwrap();
        assert_eq!(
            b.receive(packet.to_json().unwrap().as_bytes()),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.inbox()[0].text.as_deref(), Some("json form"));
    }

    #[test]
    fn per_origin_rate_limit_30_a_minute_then_blocked() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, b_clock) = capturing_node("B", 2);
        for i in 0..32 {
            a.send_text(&b.node_id.clone(), &format!("flood {i}"), Encryption::Auto)
                .unwrap();
        }
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        let statuses: Vec<ReceiveStatus> = frames[..31].iter().map(|f| b.receive(f)).collect();
        assert_eq!(statuses[..30], [ReceiveStatus::Delivered; 30]);
        assert_eq!(statuses[30], ReceiveStatus::RateLimited);
        assert_eq!(b.inbox().len(), 30);
        // Another origin is unaffected by A's block.
        let (mut other, other_frames, _) = capturing_node("O", 8);
        other
            .send_text(&b.node_id.clone(), "still fine", Encryption::Auto)
            .unwrap();
        let other_frame = other_frames.borrow()[0].clone();
        assert_eq!(b.receive(&other_frame), ReceiveStatus::Delivered);
        // After the 5-minute block the origin is usable again with
        // a fresh window.
        b_clock.set(T0 + RATE_LIMIT_BLOCK_MS + 1_000);
        assert_eq!(b.receive(&frames[31]), ReceiveStatus::Delivered);
    }

    #[test]
    fn rate_limiter_parameters_are_constructor_options() {
        // The Python/Kotlin nodes take a configured RateLimiter
        // (max_packets/window/block/max_tracked_senders); the Rust
        // node hardcoded 30 per minute, a 5-minute block and 1,024
        // tracked origins, so a deployment could not tune the DoS
        // budget.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.rate_limit_packets(), RATE_LIMIT_PACKETS);
        assert_eq!(defaults.rate_limit_packets(), 30);
        assert_eq!(defaults.rate_limit_window_ms(), RATE_LIMIT_WINDOW_MS);
        assert_eq!(defaults.rate_limit_window_ms(), 60_000);
        assert_eq!(defaults.rate_limit_block_ms(), RATE_LIMIT_BLOCK_MS);
        assert_eq!(defaults.rate_limit_block_ms(), 300_000);
        assert_eq!(
            defaults.rate_limit_max_tracked_origins(),
            MAX_TRACKED_ORIGINS
        );
        assert_eq!(defaults.rate_limit_max_tracked_origins(), 1_024);

        // Validation mirrors rmp/limits.py: packets >= 1, window
        // > 0, block >= 0 (zero allowed), tracked origins >= 1.
        for (options, message) in [
            (
                NodeOptions {
                    rate_limit_packets: 0,
                    ..NodeOptions::named("bad")
                },
                "rate_limit_packets must be a positive integer",
            ),
            (
                NodeOptions {
                    rate_limit_window_ms: 0,
                    ..NodeOptions::named("bad")
                },
                "rate_limit_window_ms must be > 0",
            ),
            (
                NodeOptions {
                    rate_limit_block_ms: -1,
                    ..NodeOptions::named("bad")
                },
                "rate_limit_block_ms must be >= 0",
            ),
            (
                NodeOptions {
                    rate_limit_max_tracked_origins: 0,
                    ..NodeOptions::named("bad")
                },
                "rate_limit_max_tracked_origins must be a positive integer",
            ),
        ] {
            let error = MeshNode::from_seeds(options, seed(9), seed(109))
                .err()
                .expect("invalid rate-limiter option must be rejected");
            assert_eq!(error.to_string(), message);
        }
        let zero_block = MeshNode::from_seeds(
            NodeOptions {
                rate_limit_block_ms: 0,
                ..NodeOptions::named("zero-block")
            },
            seed(9),
            seed(109),
        )
        .unwrap();
        assert_eq!(zero_block.rate_limit_block_ms(), 0);

        // A custom budget is enforced, with its own window and
        // block: 2 packets per 1 s window, then a 5 s block. The
        // packet at +2 s is still blocked (window empty, block
        // running); the one at +5,001 ms delivers (block over,
        // and the 1 s window no longer holds the first two
        // arrivals).
        let options = NodeOptions {
            rate_limit_packets: 2,
            rate_limit_window_ms: 1_000,
            rate_limit_block_ms: 5_000,
            rate_limit_max_tracked_origins: 2,
            ..NodeOptions::named("B")
        };
        let (mut b, _, b_clock) = capturing_node_with(options, 2);
        assert_eq!(b.rate_limit_packets(), 2);
        assert_eq!(b.rate_limit_window_ms(), 1_000);
        assert_eq!(b.rate_limit_block_ms(), 5_000);
        assert_eq!(b.rate_limit_max_tracked_origins(), 2);
        let (mut a, a_frames, _) = capturing_node("A", 1);
        for i in 0..5 {
            a.send_text(&b.node_id.clone(), &format!("custom {i}"), Encryption::Auto)
                .unwrap();
        }
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::Delivered);
        assert_eq!(b.receive(&frames[1]), ReceiveStatus::Delivered);
        assert_eq!(b.receive(&frames[2]), ReceiveStatus::RateLimited);
        b_clock.set(T0 + 2_000);
        assert_eq!(b.receive(&frames[3]), ReceiveStatus::RateLimited);
        b_clock.set(T0 + 5_001);
        assert_eq!(b.receive(&frames[4]), ReceiveStatus::Delivered);

        // The tracked-origins cap is enforced too: with room for
        // one origin, a second origin evicts the first (here the
        // only tracked origin is blocked, so it is the one
        // forgotten), and the first origin then returns with a
        // fresh budget.
        let options = NodeOptions {
            rate_limit_packets: 1,
            rate_limit_max_tracked_origins: 1,
            ..NodeOptions::named("capped")
        };
        let (mut capped, _, _) = capturing_node_with(options, 4);
        let (mut first, first_frames, _) = capturing_node("first", 5);
        let (mut second, second_frames, _) = capturing_node("second", 6);
        for text in ["one", "two", "three"] {
            first
                .send_text(&capped.node_id.clone(), text, Encryption::Auto)
                .unwrap();
        }
        second
            .send_text(&capped.node_id.clone(), "other origin", Encryption::Auto)
            .unwrap();
        let first_frames: Vec<Vec<u8>> = first_frames.borrow().clone();
        let second_frame = second_frames.borrow()[0].clone();
        assert_eq!(capped.receive(&first_frames[0]), ReceiveStatus::Delivered);
        assert_eq!(capped.receive(&first_frames[1]), ReceiveStatus::RateLimited);
        assert_eq!(capped.receive(&second_frame), ReceiveStatus::Delivered);
        assert_eq!(capped.receive(&first_frames[2]), ReceiveStatus::Delivered);
    }

    #[test]
    fn reassembly_limits_are_constructor_options() {
        // The fragment-reassembly DoS limits (simultaneous
        // incomplete reassemblies, total bytes held, incomplete
        // lifetime) were hardcoded at the reassembler's
        // defaults in every node: a small-memory deployment
        // could not shrink them, and a node-level test could
        // not reach the cap without flooding.
        let defaults = plain_node("defaults", 9);
        assert_eq!(
            defaults.reassembly_max_concurrent(),
            MAX_CONCURRENT_REASSEMBLIES
        );
        assert_eq!(defaults.reassembly_max_concurrent(), 16);
        assert_eq!(defaults.reassembly_max_total_bytes(), MAX_REASSEMBLED_BYTES);
        assert_eq!(defaults.reassembly_max_total_bytes(), 1_000_000);
        assert_eq!(defaults.reassembly_timeout_ms(), REASSEMBLY_TIMEOUT_MS);
        assert_eq!(defaults.reassembly_timeout_ms(), 60_000);

        for (options, message) in [
            (
                NodeOptions {
                    reassembly_max_concurrent: 0,
                    ..NodeOptions::named("bad")
                },
                "reassembly_max_concurrent must be a positive integer",
            ),
            (
                NodeOptions {
                    reassembly_max_total_bytes: 0,
                    ..NodeOptions::named("bad")
                },
                "reassembly_max_total_bytes must be a positive integer",
            ),
            (
                NodeOptions {
                    reassembly_timeout_ms: 0,
                    ..NodeOptions::named("bad")
                },
                "reassembly_timeout_ms must be > 0",
            ),
            (
                NodeOptions {
                    reassembly_timeout_ms: -1,
                    ..NodeOptions::named("bad")
                },
                "reassembly_timeout_ms must be > 0",
            ),
        ] {
            let error = MeshNode::from_seeds(options, seed(9), seed(109))
                .err()
                .expect("invalid reassembly option must be rejected");
            assert_eq!(error.to_string(), message);
        }

        // Two real packets to B, each split in two fragments by
        // hand (the fragmented-delivery test's shape).
        fn halves(packet: &Packet, whole: &[u8], destination: &str) -> [Vec<u8>; 2] {
            let half = whole.len().div_ceil(2);
            [0usize, 1].map(|index| {
                let start = index * half;
                let end = (start + half).min(whole.len());
                encode_fragment(&Fragment {
                    packet_id: packet.packet_id.clone(),
                    index: index as i128,
                    total: 2,
                    chunk: whole[start..end].to_vec(),
                    destination: Some(destination.to_string()),
                    ttl: Some(packet.ttl),
                })
                .unwrap()
            })
        }
        let (mut a, a_frames, _) = capturing_node("A", 1);
        // A one-slot table is enforced: A's first fragment is
        // held, then B's first fragment evicts A's held half
        // (the only, hence least-progress, partial) instead of
        // being refused while the slot is taken, so B completes
        // and delivers first. A's second half is then held
        // alone and its retransmitted first half re-creates
        // the evicted partial's missing chunk, delivering A.
        let options = NodeOptions {
            reassembly_max_concurrent: 1,
            reassembly_max_total_bytes: 4096,
            reassembly_timeout_ms: 5_000,
            ..NodeOptions::named("B")
        };
        let (mut b, _, _) = capturing_node_with(options, 2);
        assert_eq!(b.reassembly_max_concurrent(), 1);
        assert_eq!(b.reassembly_max_total_bytes(), 4096);
        assert_eq!(b.reassembly_timeout_ms(), 5_000);
        let packet_a = a
            .send_text(
                &b.node_id.clone(),
                "first packet, held first",
                Encryption::Auto,
            )
            .unwrap();
        let packet_b = a
            .send_text(
                &b.node_id.clone(),
                "second packet, waits its turn",
                Encryption::Auto,
            )
            .unwrap();
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        let frag_a = halves(&packet_a, &frames[0], &b.node_id.clone());
        let frag_b = halves(&packet_b, &frames[1], &b.node_id.clone());
        assert_eq!(b.receive(&frag_a[0]), ReceiveStatus::Fragment);
        assert_eq!(b.receive(&frag_b[0]), ReceiveStatus::Fragment); // evicts A's half
        assert_eq!(b.receive(&frag_b[1]), ReceiveStatus::Delivered);
        assert_eq!(
            b.inbox()[0].text.as_deref(),
            Some("second packet, waits its turn")
        );
        assert_eq!(b.receive(&frag_a[1]), ReceiveStatus::Fragment);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.receive(&frag_a[0]), ReceiveStatus::Delivered);
        assert_eq!(
            b.inbox()[1].text.as_deref(),
            Some("first packet, held first")
        );

        // A short timeout is enforced on the node's own clock:
        // the held half expires, so the second half alone
        // delivers nothing; resending the first half completes
        // it.
        let options = NodeOptions {
            reassembly_timeout_ms: 5_000,
            ..NodeOptions::named("timed")
        };
        let (mut timed, _, timed_clock) = capturing_node_with(options, 3);
        let packet_c = a
            .send_text(
                &timed.node_id.clone(),
                "half now, rest after expiry",
                Encryption::Auto,
            )
            .unwrap();
        let frame_c = a_frames.borrow()[2].clone();
        let frag_c = halves(&packet_c, &frame_c, &timed.node_id.clone());
        assert_eq!(timed.receive(&frag_c[0]), ReceiveStatus::Fragment);
        timed_clock.set(T0 + 6_000); // past the 5 s reassembly timeout
        assert_eq!(timed.receive(&frag_c[1]), ReceiveStatus::Fragment);
        assert_eq!(timed.inbox().len(), 0);
        assert_eq!(timed.receive(&frag_c[0]), ReceiveStatus::Delivered);
        assert_eq!(
            timed.inbox()[0].text.as_deref(),
            Some("half now, rest after expiry")
        );
    }

    #[test]
    fn route_expiry_is_a_constructor_option() {
        // Route expiry was hardcoded at 90 s in every node,
        // unlike the route-table caps: a deployment could not
        // tune how long a route lives without a refresh via
        // the node options.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.route_expiry_ms(), ROUTE_EXPIRY_MS);
        assert_eq!(defaults.route_expiry_ms(), 90_000);
        for bad in [0, -1] {
            let error = MeshNode::from_seeds(
                NodeOptions {
                    route_expiry_ms: bad,
                    ..NodeOptions::named("bad")
                },
                seed(9),
                seed(109),
            )
            .err()
            .expect("invalid route expiry must be rejected");
            assert_eq!(error.to_string(), "route_expiry_ms must be > 0");
        }
        // A short expiry is enforced on the node's own clock:
        // the route learned now is live just before the horizon
        // and gone just after it.
        let options = NodeOptions {
            route_expiry_ms: 5_000,
            ..NodeOptions::named("a")
        };
        let (mut node, _, clock) = capturing_node_with(options, 3);
        assert_eq!(node.route_expiry_ms(), 5_000);
        assert_eq!(
            node.routes.update("d1", "n", 1, 0, LINK_COST, T0),
            RouteUpdateOutcome::Accepted
        );
        clock.set(T0 + 4_000);
        assert!(node.route_to("d1").is_some());
        clock.set(T0 + 6_000);
        assert!(node.route_to("d1").is_none());
    }

    #[test]
    fn neighbor_expiry_is_a_constructor_option() {
        // Neighbor expiry was hardcoded at 90 s here and in the
        // JavaScript node and only reachable by injecting a whole
        // neighbor table in Python and Kotlin, unlike the
        // neighbor cap: a deployment could not tune how long a
        // neighbor survives silence via the node options.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.neighbor_expiry_ms(), NEIGHBOR_EXPIRY_MS);
        assert_eq!(defaults.neighbor_expiry_ms(), 90_000);
        for bad in [0, -1] {
            let error = MeshNode::from_seeds(
                NodeOptions {
                    neighbor_expiry_ms: bad,
                    ..NodeOptions::named("bad")
                },
                seed(9),
                seed(109),
            )
            .err()
            .expect("invalid neighbor expiry must be rejected");
            assert_eq!(error.to_string(), "neighbor_expiry_ms must be > 0");
        }
        // A short expiry is enforced on the node's own clock: the
        // neighbor heard from is still listed just before the
        // horizon and gone (key included) just after it.
        let options = NodeOptions {
            neighbor_expiry_ms: 5_000,
            ..NodeOptions::named("A")
        };
        let (mut a, _, a_clock) = capturing_node_with(options, 1);
        assert_eq!(a.neighbor_expiry_ms(), 5_000);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        b.send_beacon().unwrap();
        let b_frame = b_frames.borrow()[0].clone();
        assert_eq!(a.receive(&b_frame), ReceiveStatus::Beacon);
        a_clock.set(T0 + 4_000);
        assert_eq!(a.prune_neighbors(), Vec::<String>::new());
        assert!(a.known_encryption_key(&b.node_id).is_some());
        a_clock.set(T0 + 6_000);
        assert_eq!(a.prune_neighbors(), vec![b.node_id.clone()]);
        assert_eq!(a.known_encryption_key(&b.node_id), None);
    }

    #[test]
    fn min_beacon_gap_is_a_constructor_option() {
        // The minimum gap between accepted beacons from one
        // sender (SPEC 4.4) was hardcoded at 500 ms here, absent
        // in JavaScript, and only reachable by injecting a whole
        // neighbor table in Python and Kotlin: a deployment could
        // not tune or disable the beacon rate limit via the node
        // options.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.min_beacon_gap_ms(), MIN_BEACON_GAP_MS);
        assert_eq!(defaults.min_beacon_gap_ms(), 500);
        let error = MeshNode::from_seeds(
            NodeOptions {
                min_beacon_gap_ms: -1,
                ..NodeOptions::named("bad")
            },
            seed(9),
            seed(109),
        )
        .err()
        .expect("negative min beacon gap must be rejected");
        assert_eq!(error.to_string(), "min_beacon_gap_ms must not be negative");
        // A large gap is enforced on the node's own clock: the
        // first beacon from a peer is accepted, a second fresh
        // one at the same instant is rate-limited (invalid, the
        // accepted counter unchanged).
        let options = NodeOptions {
            min_beacon_gap_ms: 60_000,
            ..NodeOptions::named("A")
        };
        let (mut a, _, _a_clock) = capturing_node_with(options, 1);
        assert_eq!(a.min_beacon_gap_ms(), 60_000);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        b.send_beacon().unwrap();
        assert_eq!(a.receive(&b_frames.borrow()[0]), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors()[0].counter, 1);
        b.send_beacon().unwrap();
        assert_eq!(a.receive(&b_frames.borrow()[1]), ReceiveStatus::Invalid);
        assert_eq!(a.neighbors()[0].counter, 1);
        // A zero gap disables the limit: both beacons accepted.
        let options = NodeOptions {
            min_beacon_gap_ms: 0,
            ..NodeOptions::named("C")
        };
        let (mut c, _, _c_clock) = capturing_node_with(options, 3);
        assert_eq!(c.min_beacon_gap_ms(), 0);
        assert_eq!(c.receive(&b_frames.borrow()[0]), ReceiveStatus::Beacon);
        assert_eq!(c.neighbors()[0].counter, 1);
        assert_eq!(c.receive(&b_frames.borrow()[1]), ReceiveStatus::Beacon);
        assert_eq!(c.neighbors()[0].counter, 2);
    }

    #[test]
    fn dedup_remember_caps_are_constructor_options() {
        // The six dedup/remember tables were hardcoded in every
        // node; they are now validated NodeOptions with the same
        // defaults, readable on the node (mirrors the Python
        // max_* options and the JavaScript/Kotlin camelCase
        // options). Negative values do not type-check for usize,
        // so zero is the rejection case here.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.max_completed_fragments(), MAX_COMPLETED_FRAGMENTS);
        assert_eq!(defaults.max_completed_fragments(), 256);
        assert_eq!(defaults.max_seen_rotations(), MAX_SEEN_ROTATIONS);
        assert_eq!(defaults.max_seen_rotations(), 256);
        assert_eq!(defaults.max_seen_revocations(), MAX_SEEN_REVOCATIONS);
        assert_eq!(defaults.max_seen_revocations(), 256);
        assert_eq!(defaults.max_ack_breadcrumbs(), MAX_ACK_BREADCRUMBS);
        assert_eq!(defaults.max_ack_breadcrumbs(), 256);
        assert_eq!(defaults.max_sent_packets(), MAX_SENT_PACKETS);
        assert_eq!(defaults.max_sent_packets(), 1_000);
        assert_eq!(defaults.max_seen_acks(), MAX_SEEN_ACKS);
        assert_eq!(defaults.max_seen_acks(), 1_000);
        for (options, message) in [
            (
                NodeOptions {
                    max_completed_fragments: 0,
                    ..NodeOptions::named("bad")
                },
                "max_completed_fragments must be a positive integer",
            ),
            (
                NodeOptions {
                    max_seen_rotations: 0,
                    ..NodeOptions::named("bad")
                },
                "max_seen_rotations must be a positive integer",
            ),
            (
                NodeOptions {
                    max_seen_revocations: 0,
                    ..NodeOptions::named("bad")
                },
                "max_seen_revocations must be a positive integer",
            ),
            (
                NodeOptions {
                    max_ack_breadcrumbs: 0,
                    ..NodeOptions::named("bad")
                },
                "max_ack_breadcrumbs must be a positive integer",
            ),
            (
                NodeOptions {
                    max_sent_packets: 0,
                    ..NodeOptions::named("bad")
                },
                "max_sent_packets must be a positive integer",
            ),
            (
                NodeOptions {
                    max_seen_acks: 0,
                    ..NodeOptions::named("bad")
                },
                "max_seen_acks must be a positive integer",
            ),
        ] {
            let error = MeshNode::from_seeds(options, seed(9), seed(109))
                .err()
                .expect("invalid dedup/remember cap must be rejected");
            assert_eq!(error.to_string(), message);
        }
        let options = NodeOptions {
            max_completed_fragments: 11,
            max_seen_rotations: 12,
            max_seen_revocations: 13,
            max_ack_breadcrumbs: 14,
            max_sent_packets: 2,
            max_seen_acks: 16,
            ..NodeOptions::named("capped")
        };
        let (mut capped, _, _) = capturing_node_with(options, 3);
        assert_eq!(capped.max_completed_fragments(), 11);
        assert_eq!(capped.max_seen_rotations(), 12);
        assert_eq!(capped.max_seen_revocations(), 13);
        assert_eq!(capped.max_ack_breadcrumbs(), 14);
        assert_eq!(capped.max_sent_packets(), 2);
        assert_eq!(capped.max_seen_acks(), 16);
        // The sent-packets cap is enforced oldest-first via send_text.
        let destination = "ee".repeat(32);
        let mut sent = Vec::new();
        for i in 0..3 {
            sent.push(
                capped
                    .send_text(&destination, &format!("msg {i}"), Encryption::Plain)
                    .unwrap()
                    .packet_id,
            );
        }
        let remembered: Vec<&str> = capped
            .sent_packet_ids
            .iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert_eq!(remembered, vec![sent[1].as_str(), sent[2].as_str()]);
    }

    #[test]
    fn control_frame_budget_caps_ack_generation_and_rotation_forwarding() {
        // The global control-frame budget caps attacker-
        // triggerable emissions (generated ACKs, forwarded ACKs,
        // forwarded rotation/revocation frames) per sliding
        // window. The oracle is the frames actually emitted,
        // counted through the capture harness. Simulation only:
        // frames are captured, no radio is involved.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.control_frame_budget(), CONTROL_FRAME_BUDGET);
        assert_eq!(defaults.control_frame_budget(), 256);
        assert_eq!(
            defaults.control_frame_window_ms(),
            CONTROL_FRAME_WINDOW_MS
        );
        assert_eq!(defaults.control_frame_window_ms(), 60_000);
        for (options, message) in [
            (
                NodeOptions {
                    control_frame_budget: 0,
                    ..NodeOptions::named("bad")
                },
                "control_frame_budget must be a positive integer",
            ),
            (
                NodeOptions {
                    control_frame_window_ms: 0,
                    ..NodeOptions::named("bad")
                },
                "control_frame_window_ms must be > 0",
            ),
            (
                NodeOptions {
                    control_frame_window_ms: -1,
                    ..NodeOptions::named("bad")
                },
                "control_frame_window_ms must be > 0",
            ),
        ] {
            let error = MeshNode::from_seeds(options, seed(9), seed(109))
                .err()
                .expect("invalid control-frame budget option must be rejected");
            assert_eq!(error.to_string(), message);
        }

        let options = NodeOptions {
            control_frame_budget: 2,
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        assert_eq!(b.control_frame_budget(), 2);
        assert_eq!(b.control_frame_window_ms(), 10_000);

        // Three distinct fragmented packets addressed to B; only
        // the first fragment of each arrives, so each draws one
        // partial ACK — until the budget of 2 is spent.
        let mut first_fragments = Vec::new();
        for i in 0..3u64 {
            let frames = fragment_bytes(
                &vec![b'x'; 500],
                &format!("{i:032x}"),
                MAX_FRAGMENT_BYTES,
                Some(&b.node_id),
                Some(DEFAULT_TTL),
            )
            .unwrap();
            assert!(frames.len() > 1);
            first_fragments.push(frames[0].clone());
        }
        for frame in &first_fragments[..2] {
            assert_eq!(b.receive(frame), ReceiveStatus::Fragment);
        }
        assert_eq!(b_frames.borrow().len(), 2);
        for frame in b_frames.borrow().iter() {
            assert_eq!(decode_ack(frame).unwrap().received, vec![0]);
        }
        // The third distinct fragment draws no ACK: budget spent.
        assert_eq!(b.receive(&first_fragments[2]), ReceiveStatus::Fragment);
        assert_eq!(b_frames.borrow().len(), 2);

        // A valid rotation arriving with the budget spent is
        // applied locally but not forwarded, and a duplicate
        // copy while the budget is still spent forwards nothing
        // either.
        let old = plain_node("old", 7);
        let new = plain_node("new", 8);
        let rotation_frame = encode_rotation(&make_rotation(&old, &new)).unwrap();
        assert_eq!(b.receive(&rotation_frame), ReceiveStatus::Rotation);
        assert_eq!(b.resolve(&old.node_id), new.node_id);
        assert_eq!(b_frames.borrow().len(), 2);
        assert_eq!(b.receive(&rotation_frame), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 2);

        // Once the window advances past the spent emissions,
        // both suppressed emissions retry: the duplicate third
        // fragment draws its partial ACK (the suppression left
        // no last-ACK tracking behind), and the duplicate
        // rotation copy is forwarded (the suppression never
        // marked it seen).
        b_clock.set(T0 + 10_001);
        assert_eq!(b.receive(&first_fragments[2]), ReceiveStatus::Fragment);
        assert_eq!(b_frames.borrow().len(), 3);
        assert_eq!(decode_ack(&b_frames.borrow()[2]).unwrap().received, vec![0]);
        assert_eq!(b.receive(&rotation_frame), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 4);
        let forwarded = decode_rotation(&b_frames.borrow()[3]).unwrap();
        assert_eq!(forwarded.old_node_id, old.node_id);
        assert_eq!(forwarded.new_node_id, new.node_id);
        assert_eq!(forwarded.ttl, MAX_KEY_FRAME_TTL - 1);
        // Now it has been forwarded and marked seen: a further
        // copy forwards nothing.
        assert_eq!(b.receive(&rotation_frame), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 4);
    }


    #[test]
    fn same_pair_rotation_with_other_encryption_key_is_never_flooded() {
        // First valid wins pins the SIGNED FIELDS, not just the
        // (old, new) pair (SPEC section 4.6): a thief holding the
        // old key can sign a second valid rotation naming the same
        // pair with the thief's X25519 key. A relay whose genuine
        // forwarding was budget-suppressed must not flood that
        // frame -- downstream would encrypt to the thief -- and
        // must not let it block the genuine copy's retry. A node
        // whose FIRST copy is the thief's still applies it; that
        // race is the honest limit, and the defense is revocation.
        let options = NodeOptions {
            control_frame_budget: 1,
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        let other = plain_node("X", 11);
        let other_new = plain_node("X2", 12);
        let spent = encode_rotation(&make_rotation(&other, &other_new)).unwrap();
        assert_eq!(b.receive(&spent), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 1); // budget spent

        let old = plain_node("old", 7);
        let new = plain_node("new", 8);
        let thief = plain_node("thief", 13);
        let genuine = make_rotation(&old, &new);
        let genuine_frame = encode_rotation(&genuine).unwrap();
        assert_eq!(b.receive(&genuine_frame), ReceiveStatus::Rotation);
        assert_eq!(b.resolve(&old.node_id), new.node_id);
        assert_eq!(b_frames.borrow().len(), 1); // forwarding suppressed

        b_clock.set(T0 + 10_001);
        let mut evil = genuine.clone();
        evil.new_enc_pubkey = thief.encryption_pubkey().to_vec();
        evil.signature = old
            .identity
            .sign(&evil.signing_bytes().unwrap())
            .to_vec();
        assert!(evil.verify());
        let evil_frame = encode_rotation(&evil).unwrap();
        assert_eq!(b.receive(&evil_frame), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 1); // never flooded
        assert_eq!(
            b.known_encryption_key(&new.node_id),
            Some(new.encryption_pubkey())
        );

        // A re-signed copy of the SAME keys at a different
        // timestamp is a different announcement -- the owner signs
        // once (SPEC section 4.6) -- so it is not flooded either.
        // The pin is the exact signed fields, not the X25519 key
        // alone.
        let mut resigned = genuine.clone();
        resigned.timestamp_us += 1_000_000;
        resigned.signature = old
            .identity
            .sign(&resigned.signing_bytes().unwrap())
            .to_vec();
        assert!(resigned.verify());
        let resigned_frame = encode_rotation(&resigned).unwrap();
        assert_eq!(b.receive(&resigned_frame), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 1);

        assert_eq!(b.receive(&genuine_frame), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 2);
        assert_eq!(
            decode_rotation(&b_frames.borrow()[1]).unwrap().new_enc_pubkey,
            new.encryption_pubkey().to_vec()
        );
    }

    #[test]
    fn different_genuine_revocation_does_not_block_the_recorded_retry() {
        // Mirror of the rotation pin: a different genuine
        // revocation of the same key (the thief can sign one with
        // another reason) used to be remembered as seen, so a
        // budget-suppressed recorded revocation never flooded
        // from this relay and downstream kept accepting the
        // stolen key.
        let options = NodeOptions {
            control_frame_budget: 1,
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        let other = plain_node("X", 11);
        let other_new = plain_node("X2", 12);
        let spent = encode_rotation(&make_rotation(&other, &other_new)).unwrap();
        assert_eq!(b.receive(&spent), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 1);

        let victim = plain_node("V", 14);
        let genuine = make_revocation(&victim, &victim);
        let genuine_frame = encode_revocation(&genuine).unwrap();
        assert_eq!(b.receive(&genuine_frame), ReceiveStatus::Revocation);
        assert_eq!(b_frames.borrow().len(), 1); // suppressed

        b_clock.set(T0 + 10_001);
        let mut variant = genuine.clone();
        variant.reason = "lost".to_string();
        variant.signature = victim
            .identity
            .sign(&variant.signing_bytes().unwrap())
            .to_vec();
        let variant_frame = encode_revocation(&variant).unwrap();
        assert_eq!(b.receive(&variant_frame), ReceiveStatus::Revocation);
        assert_eq!(b_frames.borrow().len(), 1); // never flooded
        assert_eq!(b.receive(&genuine_frame), ReceiveStatus::Revocation);
        assert_eq!(b_frames.borrow().len(), 2); // retry floods once
    }

    #[test]
    fn spent_ttl_rotation_copy_does_not_block_the_healthy_flood() {
        // The TTL is unsigned, so anyone who hears the genuine
        // announcement can re-emit the exact signed fields at
        // TTL 1, and a long path delivers such a copy honestly
        // too. Remembering it used to poison the seen set with a
        // frame this node never emitted: the healthy-TTL exact
        // copy read as a duplicate and downstream kept encrypting
        // to the retired key (SPEC section 4.6). Both orders:
        // spent after a budget-suppressed forwarding, and spent
        // as the first arrival. Actually forwarded stays seen.
        // Oracles are the relay's captured emissions and a
        // downstream node's registry.
        let options = NodeOptions {
            control_frame_budget: 1,
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        let (mut c, _c_frames, _) = capturing_node("C", 3);
        let spent = encode_rotation(&make_rotation(
            &plain_node("X", 11),
            &plain_node("X2", 12),
        ))
        .unwrap();
        assert_eq!(b.receive(&spent), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 1); // budget spent
        let old = plain_node("old", 7);
        let new = plain_node("new", 8);
        let genuine = make_rotation(&old, &new);
        let mut spent_copy = genuine.clone();
        spent_copy.ttl = 1;
        assert_eq!(
            b.receive(&encode_rotation(&genuine).unwrap()),
            ReceiveStatus::Rotation
        );
        assert_eq!(b_frames.borrow().len(), 1); // suppressed
        b_clock.set(T0 + 10_001);
        assert_eq!(
            b.receive(&encode_rotation(&spent_copy).unwrap()),
            ReceiveStatus::Rotation
        );
        assert_eq!(b_frames.borrow().len(), 1); // spent floods nothing
        assert_eq!(c.rotation_for(&old.node_id), None);
        assert_eq!(
            b.receive(&encode_rotation(&genuine).unwrap()),
            ReceiveStatus::Rotation
        );
        assert_eq!(b_frames.borrow().len(), 2); // healthy still floods
        c.receive(&b_frames.borrow()[1].clone());
        assert_eq!(c.rotation_for(&old.node_id), Some(new.node_id.as_str()));
        // First arrival spent.
        b_clock.set(T0 + 20_002);
        let old2 = plain_node("old2", 15);
        let new2 = plain_node("new2", 16);
        let genuine2 = make_rotation(&old2, &new2);
        let mut spent2 = genuine2.clone();
        spent2.ttl = 1;
        b.receive(&encode_rotation(&spent2).unwrap());
        assert_eq!(b.rotation_for(&old2.node_id), Some(new2.node_id.as_str()));
        assert_eq!(b_frames.borrow().len(), 2);
        b.receive(&encode_rotation(&genuine2).unwrap());
        assert_eq!(b_frames.borrow().len(), 3);
        c.receive(&b_frames.borrow()[2].clone());
        assert_eq!(c.rotation_for(&old2.node_id), Some(new2.node_id.as_str()));
        // Actually forwarded is still seen, fresh budget or not.
        b_clock.set(T0 + 30_003);
        b.receive(&encode_rotation(&genuine2).unwrap());
        assert_eq!(b_frames.borrow().len(), 3);
    }

    #[test]
    fn spent_ttl_revocation_copy_does_not_block_the_healthy_flood() {
        // The sharper mirror: the TTL is unsigned, so the thief
        // can re-emit a stolen key's genuine revocation at TTL 1
        // ahead of the healthy flood. Remembering it suppressed
        // the revocation at this relay with one frame, and
        // downstream kept accepting the stolen key (SPEC section
        // 4.6). Both orders pinned; actually forwarded stays seen.
        let options = NodeOptions {
            control_frame_budget: 1,
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        let (mut c, _c_frames, _) = capturing_node("C", 3);
        let spent = encode_rotation(&make_rotation(
            &plain_node("X", 11),
            &plain_node("X2", 12),
        ))
        .unwrap();
        assert_eq!(b.receive(&spent), ReceiveStatus::Rotation);
        assert_eq!(b_frames.borrow().len(), 1);
        let victim = plain_node("V", 14);
        let genuine = make_revocation(&victim, &victim);
        let mut spent_copy = genuine.clone();
        spent_copy.ttl = 1;
        assert_eq!(
            b.receive(&encode_revocation(&genuine).unwrap()),
            ReceiveStatus::Revocation
        );
        assert_eq!(b_frames.borrow().len(), 1); // suppressed
        b_clock.set(T0 + 10_001);
        b.receive(&encode_revocation(&spent_copy).unwrap());
        assert_eq!(b_frames.borrow().len(), 1);
        assert!(!c.is_revoked(&victim.node_id));
        b.receive(&encode_revocation(&genuine).unwrap());
        assert_eq!(b_frames.borrow().len(), 2);
        c.receive(&b_frames.borrow()[1].clone());
        assert!(c.is_revoked(&victim.node_id));
        // First arrival spent.
        b_clock.set(T0 + 20_002);
        let victim2 = plain_node("W", 17);
        let genuine2 = make_revocation(&victim2, &victim2);
        let mut spent2 = genuine2.clone();
        spent2.ttl = 1;
        b.receive(&encode_revocation(&spent2).unwrap());
        assert!(b.is_revoked(&victim2.node_id));
        assert_eq!(b_frames.borrow().len(), 2);
        b.receive(&encode_revocation(&genuine2).unwrap());
        assert_eq!(b_frames.borrow().len(), 3);
        c.receive(&b_frames.borrow()[2].clone());
        assert!(c.is_revoked(&victim2.node_id));
        b_clock.set(T0 + 30_003);
        b.receive(&encode_revocation(&genuine2).unwrap());
        assert_eq!(b_frames.borrow().len(), 3);
    }

    #[test]
    fn better_ttl_control_copy_re_floods_past_a_deflated_forward() {
        // The control-frame TTL is unsigned, so anyone who heard
        // a genuine rotation, revocation or ACK can re-emit its
        // exact signed fields deflated but not spent -- TTL 2 --
        // and a long honest detour delivers such a copy first
        // too. The relay forwarded it at TTL 1 and marked it
        // simply seen, so the later healthy TTL-5 exact copy read
        // as a duplicate and nodes beyond the next hop never got
        // the frame. A copy is now a duplicate only at or below
        // the best TTL already forwarded; a strictly better copy
        // falls through the normal checks and re-floods. Chain:
        // relay B, next hop C, far node D (the sender itself for
        // the ACK). Oracles are the captured emissions and the
        // far node's observable state. Simulation only: frames
        // are captured and handed on, no radio.
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut c, c_frames, _) = capturing_node("C", 3);
        let (mut d, d_frames, _) = capturing_node("D", 4);

        // Rotation: the deflated copy first. B emits it once at
        // TTL 1, C applies it locally and can carry it no
        // further, so D still knows nothing.
        let old = plain_node("old", 7);
        let new = plain_node("new", 8);
        let genuine = make_rotation(&old, &new);
        assert_eq!(genuine.ttl, 5);
        let mut deflated = genuine.clone();
        deflated.ttl = 2;
        assert_eq!(
            b.receive(&encode_rotation(&deflated).unwrap()),
            ReceiveStatus::Rotation
        );
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_rotation(&emitted[0]).unwrap().ttl, 1);
        c.receive(&emitted[0]);
        assert_eq!(c.rotation_for(&old.node_id), Some(new.node_id.as_str()));
        assert!(drain(&c_frames).is_empty());
        assert_eq!(d.rotation_for(&old.node_id), None);
        // A better TTL alone forwards nothing: a second valid
        // rotation for the same pair carrying a thief's X25519
        // key, at TTL 5, fails the exact-signed-fields match.
        let thief = plain_node("thief", 13);
        let mut evil = genuine.clone();
        evil.new_enc_pubkey = thief.encryption_pubkey().to_vec();
        evil.signature = old.identity.sign(&evil.signing_bytes().unwrap()).to_vec();
        assert!(evil.verify());
        b.receive(&encode_rotation(&evil).unwrap());
        assert!(drain(&b_frames).is_empty());
        assert_eq!(d.rotation_for(&old.node_id), None);
        // The healthy exact copy behind it re-floods: B emits at
        // TTL 4, C at TTL 3, and D finally learns the move.
        b.receive(&encode_rotation(&genuine).unwrap());
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_rotation(&emitted[0]).unwrap().ttl, 4);
        c.receive(&emitted[0]);
        let emitted = drain(&c_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_rotation(&emitted[0]).unwrap().ttl, 3);
        d.receive(&emitted[0]);
        assert_eq!(d.rotation_for(&old.node_id), Some(new.node_id.as_str()));
        assert_eq!(
            d.known_encryption_key(&new.node_id),
            Some(new.encryption_pubkey())
        );
        drain(&d_frames);
        // Neither a repeat at TTL 5 nor a lower copy emits again.
        b.receive(&encode_rotation(&genuine).unwrap());
        let mut lower = genuine.clone();
        lower.ttl = 4;
        b.receive(&encode_rotation(&lower).unwrap());
        assert!(drain(&b_frames).is_empty());

        // Revocation, the sharper mirror: the thief deflates a
        // stolen key's genuine revocation to TTL 2 ahead of the
        // healthy flood, and D kept accepting the stolen key.
        let victim = plain_node("V", 14);
        let genuine = make_revocation(&victim, &victim);
        assert_eq!(genuine.ttl, 5);
        let mut deflated = genuine.clone();
        deflated.ttl = 2;
        assert_eq!(
            b.receive(&encode_revocation(&deflated).unwrap()),
            ReceiveStatus::Revocation
        );
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_revocation(&emitted[0]).unwrap().ttl, 1);
        c.receive(&emitted[0]);
        assert!(c.is_revoked(&victim.node_id));
        assert!(drain(&c_frames).is_empty());
        assert!(!d.is_revoked(&victim.node_id));
        // A different genuine revocation of the same key at
        // TTL 5 is not the recorded frame and floods nothing.
        let mut variant = genuine.clone();
        variant.reason = "lost".to_string();
        variant.signature = victim
            .identity
            .sign(&variant.signing_bytes().unwrap())
            .to_vec();
        b.receive(&encode_revocation(&variant).unwrap());
        assert!(drain(&b_frames).is_empty());
        assert!(!d.is_revoked(&victim.node_id));
        b.receive(&encode_revocation(&genuine).unwrap());
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_revocation(&emitted[0]).unwrap().ttl, 4);
        c.receive(&emitted[0]);
        let emitted = drain(&c_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_revocation(&emitted[0]).unwrap().ttl, 3);
        d.receive(&emitted[0]);
        assert!(d.is_revoked(&victim.node_id));
        drain(&d_frames);
        b.receive(&encode_revocation(&genuine).unwrap());
        let mut lower = genuine.clone();
        lower.ttl = 4;
        b.receive(&encode_revocation(&lower).unwrap());
        assert!(drain(&b_frames).is_empty());

        // ACK: a real reliable send from A, really delivered at
        // X, whose complete ACK must travel B then C back to A.
        // B and C never saw the fragments, so a forwarded ACK
        // floods.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut x, _, _) = capturing_node("X", 9);
        let (x_directed, _) = directed_capture(&mut x);
        let waiting = ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 60_000,
        };
        let (packet, _) = a
            .send_text_reliable(&x.node_id.clone(), &long_text(), Encryption::Plain, waiting)
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        for frame in &fragments {
            x.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(x.inbox().len(), 1);
        let healthy = drain_directed(&x_directed).pop().unwrap().1;
        let genuine = decode_ack(&healthy).unwrap();
        assert!(genuine.is_complete());
        assert_eq!(genuine.ttl, 5);
        let mut deflated = genuine.clone();
        deflated.ttl = 2;
        assert_eq!(
            b.receive(&crate::encode_ack(&deflated).unwrap()),
            ReceiveStatus::Ack
        );
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_ack(&emitted[0]).unwrap().ttl, 1);
        c.receive(&emitted[0]);
        assert!(drain(&c_frames).is_empty());
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        // The same seen key at TTL 5 with a broken signature
        // floods nothing: verification runs before dedup.
        let mut forged = genuine.clone();
        forged.signature[0] ^= 0x01;
        b.receive(&crate::encode_ack(&forged).unwrap());
        assert!(drain(&b_frames).is_empty());
        b.receive(&healthy);
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_ack(&emitted[0]).unwrap().ttl, 4);
        c.receive(&emitted[0]);
        let emitted = drain(&c_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_ack(&emitted[0]).unwrap().ttl, 3);
        a.receive_from(&emitted[0], Some(&c.node_id.clone()));
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        b.receive(&healthy);
        let mut lower = genuine.clone();
        lower.ttl = 4;
        b.receive(&crate::encode_ack(&lower).unwrap());
        assert!(drain(&b_frames).is_empty());

        // A budget-suppressed better copy does not raise the
        // stored best: with the budget spent on the deflated
        // forward, the healthy copy emits nothing, and the same
        // copy retries successfully once the window slides.
        let options = NodeOptions {
            control_frame_budget: 1,
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("E")
        };
        let (mut e, e_frames, e_clock) = capturing_node_with(options, 5);
        let genuine = make_rotation(&plain_node("old2", 15), &plain_node("new2", 16));
        let mut deflated = genuine.clone();
        deflated.ttl = 2;
        e.receive(&encode_rotation(&deflated).unwrap());
        let emitted = drain(&e_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_rotation(&emitted[0]).unwrap().ttl, 1);
        e.receive(&encode_rotation(&genuine).unwrap());
        assert!(drain(&e_frames).is_empty()); // suppressed, best not raised
        e_clock.set(T0 + 10_001);
        e.receive(&encode_rotation(&genuine).unwrap());
        let emitted = drain(&e_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_rotation(&emitted[0]).unwrap().ttl, 4);
    }

    #[test]
    fn same_bitmap_ack_for_another_total_does_not_block_the_genuine_forward() {
        // The signed `total` belongs to the ACK flood
        // deduplication identity. A bitmap is only
        // ceil(total / 8) bytes, so the partial ACK for an
        // 8-fragment version holding fragments 0..4 carries
        // the very bitmap bytes of the complete ACK for a
        // 5-fragment version of the same packet id, signed by
        // the same destination. That decoy is reachable without
        // any key: fragments are unauthenticated and the packet
        // id and destination travel in cleartext, so anyone can
        // send forged total-8 fragments under a victim id to
        // the destination and the destination itself signs the
        // partial ACK (an id reused across origins reaches the
        // same collision honestly). Keyed without `total`, the
        // relay forwarded the decoy at TTL 5 and then read the
        // genuine complete ACK at TTL 5 as a duplicate at or
        // below the stored best, so the sender beyond the relay
        // never confirmed delivery. Oracles are the captured
        // emissions and the sender's tracker state, never the
        // key formula. Simulation only: frames are captured and
        // handed on, no radio.
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut x, _, _) = capturing_node("X", 9);
        let (x_directed, _) = directed_capture(&mut x);
        let waiting = ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 60_000,
        };
        // A real reliable send from A to X, sized by trial so
        // the genuine packet is exactly 5 fragments whatever
        // the packet overhead is.
        let mut chosen = None;
        for chars in (1..=1_000).step_by(5) {
            let (mut a, a_frames, _) = capturing_node("A", 1);
            let (packet, _) = a
                .send_text_reliable(
                    &x.node_id.clone(),
                    &"x".repeat(chars),
                    Encryption::Plain,
                    waiting,
                )
                .unwrap();
            let fragments = drain(&a_frames);
            if fragments.len() == 5 {
                chosen = Some((a, a_frames, packet, fragments));
                break;
            }
            assert!(fragments.len() < 5, "stepped past a 5-fragment send");
        }
        let (mut a, _a_frames, packet, fragments) =
            chosen.expect("some text length sends exactly 5 fragments");
        assert_eq!(
            a.poll_reliable(&packet.packet_id).unwrap().missing,
            vec![0, 1, 2, 3, 4]
        );

        // The decoy, really signed by the destination: forged
        // unauthenticated fragments 0..4 of a total-8 version
        // under the victim id, delivered to X, whose last
        // partial ACK holds exactly those fragments.
        for index in 0..5 {
            let forged = encode_fragment(&Fragment {
                packet_id: packet.packet_id.clone(),
                index,
                total: 8,
                chunk: vec![0xaa; 8],
                destination: Some(x.node_id.clone()),
                ttl: Some(DEFAULT_TTL),
            })
            .unwrap();
            x.receive_from(&forged, Some(&b.node_id.clone()));
        }
        let decoy_frame = drain_directed(&x_directed).pop().unwrap().1;
        let decoy = decode_ack(&decoy_frame).unwrap();
        assert_eq!(decoy.total, 8);
        assert_eq!(decoy.received, vec![0, 1, 2, 3, 4]);
        assert!(!decoy.is_complete());
        assert_eq!(decoy.ttl, 5);
        // The relay forwards the decoy once; handed on to the
        // sender it confirms nothing (wrong signed total).
        assert_eq!(b.receive(&decoy_frame), ReceiveStatus::Ack);
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        let forwarded = decode_ack(&emitted[0]).unwrap();
        assert_eq!(forwarded.total, 8);
        assert_eq!(forwarded.ttl, 4);
        a.receive_from(&emitted[0], Some(&b.node_id.clone()));
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, vec![0, 1, 2, 3, 4]);

        // The genuine fragments really deliver at X, whose
        // complete ACK carries the decoy's exact bitmap bytes
        // under the same id and signer, also at TTL 5.
        for frame in &fragments {
            x.receive_from(frame, Some(&b.node_id.clone()));
        }
        assert_eq!(x.inbox().len(), 1);
        let healthy = drain_directed(&x_directed).pop().unwrap().1;
        let genuine = decode_ack(&healthy).unwrap();
        assert_eq!(genuine.total, 5);
        assert!(genuine.is_complete());
        assert_eq!(genuine.ttl, 5);
        assert_eq!(genuine.bitmap, decoy.bitmap);
        assert_eq!(genuine.signer_pubkey, decoy.signer_pubkey);
        // It is a different signed ACK, so the relay forwards
        // it and the sender's tracker completes.
        b.receive(&healthy);
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        let forwarded = decode_ack(&emitted[0]).unwrap();
        assert_eq!(forwarded.total, 5);
        assert!(forwarded.is_complete());
        assert_eq!(forwarded.ttl, 4);
        a.receive_from(&emitted[0], Some(&b.node_id.clone()));
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        // Repeats of either ACK at TTL 5 stay deduplicated.
        b.receive(&healthy);
        b.receive(&decoy_frame);
        assert!(drain(&b_frames).is_empty());

        // The empty-bitmap mirror: a total-8 reset and a
        // total-5 reset for one id share their bitmap bytes
        // too, and neither may eat the other -- the eaten one
        // is the "retransmit everything" its sender needs.
        let other_id = "ab".repeat(16);
        let reset8 = signed_ack(&x, &other_id, 8, vec![], 5);
        let reset5 = signed_ack(&x, &other_id, 5, vec![], 5);
        assert_eq!(
            decode_ack(&reset8).unwrap().bitmap,
            decode_ack(&reset5).unwrap().bitmap
        );
        b.receive(&reset8);
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        assert_eq!(decode_ack(&emitted[0]).unwrap().total, 8);
        b.receive(&reset5);
        let emitted = drain(&b_frames);
        assert_eq!(emitted.len(), 1);
        let forwarded = decode_ack(&emitted[0]).unwrap();
        assert_eq!(forwarded.total, 5);
        assert!(forwarded.received.is_empty());
        assert_eq!(forwarded.ttl, 4);
        b.receive(&reset8);
        b.receive(&reset5);
        assert!(drain(&b_frames).is_empty());
    }

    #[test]
    fn control_frames_over_200_bytes_or_extra_keys_are_rejected() {
        // SPEC 6.3: every control frame (beacon, ACK, rotation,
        // revocation, route update, fragment) fits one 200-byte
        // LoRa frame and carries exactly the keys its encoder
        // writes. A frame over 200 bytes is rejected on length
        // before decoding, and an extra key is rejected even
        // when small and the signature over the signed prefix
        // is genuine — the extra key is unsigned content. The
        // oracle is the literal 200 and the genuine signed
        // frames below, not the implementation's own constants.
        // Simulation only: frames are captured, no radio.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _b_frames, _) = capturing_node("B", 2);
        let c = plain_node("C", 3);
        a.send_beacon().unwrap();
        let beacon_frame = a_frames.borrow()[0].clone();
        let ack_frame = signed_ack(&a, &"00".repeat(16), 2, vec![0], MAX_ACK_TTL);
        let rotation_frame = encode_rotation(&make_rotation(&a, &c)).unwrap();
        let revocation_frame = encode_revocation(&make_revocation(&a, &a)).unwrap();
        let route_frame = signed_route_frame(&a, vec![(&b.node_id, 0, 1)]);
        let fragment_frame = encode_fragment(&Fragment {
            packet_id: "00".repeat(16),
            index: 0,
            total: 1,
            chunk: b"hi".to_vec(),
            destination: Some(b.node_id.clone()),
            ttl: Some(DEFAULT_TTL),
        })
        .unwrap();
        // The genuine frames all decode: the variants below are
        // rejected for the extra key / the length, nothing else.
        assert!(decode_beacon(&beacon_frame).unwrap().verify());
        assert!(decode_ack(&ack_frame).unwrap().verify_signer());
        assert!(decode_rotation(&rotation_frame).unwrap().verify());
        assert!(decode_revocation(&revocation_frame).unwrap().verify(&[]));
        assert!(decode_route_update(&route_frame)
            .unwrap()
            .verify(&a.node_id));
        assert!(decode_fragment(&fragment_frame).is_ok());

        // The same frame with one more map entry. The signature
        // covers only the encoder's keys, so it stays genuine;
        // only the key set (small variant) or the length
        // (padded variant) is wrong.
        fn with_extra_key(frame: &[u8], value: Value) -> Vec<u8> {
            let Value::Map(mut entries) = decode_cbor(frame).unwrap() else {
                panic!("control frame is not a CBOR map");
            };
            entries.push((Value::Int(99), value));
            encode_cbor(&Value::Map(entries)).unwrap()
        }
        let cases: Vec<(&str, Vec<u8>, fn(&[u8]) -> bool)> = vec![
            (
                "beacon",
                beacon_frame.clone(),
                |f| decode_beacon(f).is_err(),
            ),
            ("ack", ack_frame, |f| decode_ack(f).is_err()),
            (
                "rotation",
                rotation_frame,
                |f| decode_rotation(f).is_err(),
            ),
            (
                "revocation",
                revocation_frame,
                |f| decode_revocation(f).is_err(),
            ),
            (
                "route update",
                route_frame,
                |f| decode_route_update(f).is_err(),
            ),
            (
                "fragment",
                fragment_frame,
                |f| decode_fragment(f).is_err(),
            ),
        ];
        for (name, frame, rejects) in &cases {
            assert!(
                frame.len() <= 200,
                "genuine {name} frame is {} bytes",
                frame.len()
            );
            let extra = with_extra_key(frame, Value::Int(0));
            assert!(
                extra.len() <= 200,
                "extra-key {name} variant is {} bytes; it must stay \
                 small so only the key set can reject it",
                extra.len()
            );
            assert!(rejects(&extra), "{name} with an extra key was accepted");
            let oversized = with_extra_key(frame, Value::Bytes(vec![0u8; 160]));
            assert!(
                oversized.len() > 200,
                "oversized {name} variant is {} bytes",
                oversized.len()
            );
            assert!(
                rejects(&oversized),
                "{name} over 200 bytes was accepted"
            );
        }
        // Keys must be exact integers too: a text key is an
        // extra key however small the frame stays.
        let Value::Map(mut entries) = decode_cbor(&beacon_frame).unwrap() else {
            panic!("beacon frame is not a CBOR map");
        };
        entries.push((Value::text("x"), Value::Int(0)));
        let text_key = encode_cbor(&Value::Map(entries)).unwrap();
        assert!(text_key.len() <= 200);
        assert!(decode_beacon(&text_key).is_err());

        // Oversized with exactly the encoder's keys and a
        // genuine signature over the oversized content itself:
        // only the length can reject these.
        let mut long_beacon = decode_beacon(&beacon_frame).unwrap();
        long_beacon.name = "n".repeat(64);
        long_beacon.signature = a
            .identity
            .sign(&long_beacon.signing_bytes().unwrap())
            .to_vec();
        assert!(long_beacon.verify(), "long-name beacon is genuinely signed");
        let long_beacon_frame = encode_beacon(&long_beacon).unwrap();
        assert!(long_beacon_frame.len() > 200);
        assert!(decode_beacon(&long_beacon_frame).is_err());
        let mut long_revocation = make_revocation(&a, &a);
        long_revocation.reason = "r".repeat(64);
        long_revocation.signature = a
            .identity
            .sign(&long_revocation.signing_bytes().unwrap())
            .to_vec();
        assert!(long_revocation.verify(&[]));
        let long_revocation_frame = encode_revocation(&long_revocation).unwrap();
        assert!(long_revocation_frame.len() > 200);
        assert!(decode_revocation(&long_revocation_frame).is_err());
        // Three route entries do not fit one frame (two are
        // ~192 bytes); the signature over all three is genuine.
        let long_route_frame = signed_route_frame(
            &a,
            vec![(&a.node_id, 0, 1), (&b.node_id, 256, 1), (&c.node_id, 512, 1)],
        );
        assert!(long_route_frame.len() > 200);
        assert!(decode_route_update(&long_route_frame).is_err());

        // Node level: classification answers a frame over 200
        // bytes without decoding it, so neither variant teaches
        // a neighbor; the normal beacon still does, and a
        // genuine packet over 200 bytes is still delivered.
        assert_eq!(
            control_marker(&beacon_frame).as_deref(),
            Some("RMP-BEACON")
        );
        assert_eq!(control_marker(&long_beacon_frame), None);
        assert_eq!(
            b.receive(&with_extra_key(&beacon_frame, Value::Int(0))),
            ReceiveStatus::Invalid
        );
        assert!(b.neighbors().is_empty(), "extra-key beacon taught a neighbor");
        assert_eq!(b.receive(&long_beacon_frame), ReceiveStatus::Invalid);
        assert!(b.neighbors().is_empty(), "oversized beacon taught a neighbor");
        assert_eq!(b.receive(&beacon_frame), ReceiveStatus::Beacon);
        assert_eq!(b.neighbors().len(), 1);
        assert_eq!(b.neighbors()[0].node_id, a.node_id);
        a.send_text(&b.node_id.clone(), &"x".repeat(300), Encryption::Plain)
            .unwrap();
        let packet_frame = a_frames.borrow().last().unwrap().clone();
        assert!(packet_frame.len() > 200);
        assert_eq!(control_marker(&packet_frame), None);
        assert_eq!(b.receive(&packet_frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("x".repeat(300).as_str()));

        // Sender side: a name of 40 four-byte characters is
        // truncated in whole characters so the emitted beacon
        // fits 200 bytes, verifies, and is accepted by a peer;
        // the same holds for a revocation reason.
        let (mut crab, _crab_frames, _) = capturing_node(&"🦀".repeat(40), 4);
        let crab_frame = crab.send_beacon().unwrap();
        assert!(
            crab_frame.len() <= 200,
            "multibyte-name beacon is {} bytes",
            crab_frame.len()
        );
        let decoded = decode_beacon(&crab_frame).unwrap();
        assert!(decoded.verify());
        assert!(!decoded.name.is_empty());
        assert!(decoded.name.chars().count() <= 32);
        assert!(decoded.name.chars().all(|ch| ch == '🦀'));
        let (mut peer, _peer_frames, _) = capturing_node("peer", 5);
        assert_eq!(peer.receive(&crab_frame), ReceiveStatus::Beacon);
        assert_eq!(peer.neighbors().len(), 1);
        assert_eq!(peer.neighbors()[0].node_id, crab.node_id);

        let (mut doomed, doomed_frames, _) = capturing_node("doomed", 6);
        doomed.revoke_self(&"🦀".repeat(40)).unwrap();
        let revocation_frame = doomed_frames.borrow().last().unwrap().clone();
        assert!(
            revocation_frame.len() <= 200,
            "multibyte-reason revocation is {} bytes",
            revocation_frame.len()
        );
        let decoded = decode_revocation(&revocation_frame).unwrap();
        assert!(decoded.verify(&[]));
        assert!(!decoded.reason.is_empty());
        assert!(decoded.reason.chars().count() <= 32);
        assert!(decoded.reason.chars().all(|ch| ch == '🦀'));
    }

    // -- distance-vector routing (SPEC section 4.7) --------------------
    // Simulation only, like the rest: frames are captured and
    // handed to the next node by the test; no radio is involved.

    fn drain(frames: &Frames) -> Vec<Vec<u8>> {
        frames.borrow_mut().drain(..).collect()
    }

    type DirectedFrames = Rc<RefCell<Vec<(String, Vec<u8>)>>>;

    // Capture directed sends; the returned cell switches whether
    // the directed transport hands the frame over or refuses it
    // (next hop out of range), which is what triggers flood
    // fallbacks.
    fn directed_capture(node: &mut MeshNode) -> (DirectedFrames, Rc<Cell<bool>>) {
        let directed: DirectedFrames = Rc::new(RefCell::new(Vec::new()));
        let captured = directed.clone();
        let succeeds = Rc::new(Cell::new(true));
        let flag = succeeds.clone();
        node.transmit_to = Some(Box::new(move |target, frame| {
            captured
                .borrow_mut()
                .push((target.to_string(), frame.to_vec()));
            flag.get()
        }));
        (directed, succeeds)
    }

    fn drain_directed(directed: &DirectedFrames) -> Vec<(String, Vec<u8>)> {
        directed.borrow_mut().drain(..).collect()
    }

    // A signed ACK frame from `signer`, as its node would send it.
    fn signed_ack(
        signer: &MeshNode,
        packet_id: &str,
        total: i128,
        received: Vec<i128>,
        ttl: i32,
    ) -> Vec<u8> {
        let mut ack = Ack::new(packet_id.to_string(), total, received, ttl).unwrap();
        ack.signer_pubkey = signer.signing_pubkey().to_vec();
        ack.signature = signer.identity.sign(&ack.signing_bytes().unwrap()).to_vec();
        crate::encode_ack(&ack).unwrap()
    }

    fn long_text() -> String {
        "Emergency: we are stranded at the central square. ".repeat(10)
    }

    fn reliable_now() -> ReliableOptions {
        ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 0,
        }
    }

    // `from` beacons once and the frame is delivered to `to`, which
    // learns `from` as a direct neighbor.
    fn beacon_to(from: &mut MeshNode, from_frames: &Frames, to: &mut MeshNode) {
        from.send_beacon().unwrap();
        let frames = drain(from_frames);
        assert_eq!(frames.len(), 1);
        assert_eq!(to.receive(&frames[0]), ReceiveStatus::Beacon);
    }

    // A signed route-update frame from `signer` with the given
    // (destination, metric, seqno) entries, sorted as the Python
    // reference signs them.
    fn signed_route_frame(signer: &MeshNode, entries: Vec<(&str, i64, i64)>) -> Vec<u8> {
        let mut entries: Vec<RouteEntry> = entries
            .into_iter()
            .map(|(destination, metric, seqno)| RouteEntry {
                destination: destination.to_string(),
                metric: metric as i128,
                seqno: seqno as i128,
            })
            .collect();
        entries.sort_by(|a, b| a.destination.cmp(&b.destination));
        let mut update = RouteUpdate {
            signer_pubkey: signer.signing_pubkey().to_vec(),
            entries,
            signature: vec![0u8; 64],
        };
        let signing_bytes = update.signing_bytes().unwrap();
        update.signature = signer.identity.sign(&signing_bytes).to_vec();
        encode_route_update(&update).unwrap()
    }

    // Genuinely signed beacon / route frames built as raw
    // canonical CBOR, bypassing `encode_beacon` /
    // `encode_route_update`: creation refuses a counter or
    // sequence number past the positive-int32 cap, so a crafted
    // peer's over-cap frame can only arrive as raw wire bytes
    // like these. The signature covers exactly the signed prefix
    // the wire layer verifies, so only the range can reject them.
    fn raw_signed_beacon_frame(signer: &MeshNode, counter: i128, timestamp_ms: i64) -> Vec<u8> {
        let mut beacon = Beacon {
            node_id: signer.node_id.clone(),
            signing_pubkey: signer.signing_pubkey().to_vec(),
            encryption_pubkey: signer.encryption_pubkey().to_vec(),
            counter,
            timestamp_us: timestamp_ms as i128 * 1000,
            name: "raw".to_string(),
            signature: vec![0u8; 64],
        };
        let signing_bytes = beacon.signing_bytes().unwrap();
        beacon.signature = signer.identity.sign(&signing_bytes).to_vec();
        encode_cbor(&Value::Map(vec![
            (Value::Int(1), Value::text("RMP-BEACON")),
            (Value::Int(2), Value::Bytes(beacon.signing_pubkey)),
            (Value::Int(3), Value::Bytes(beacon.encryption_pubkey)),
            (Value::Int(4), Value::Int(beacon.counter)),
            (Value::Int(5), Value::Int(beacon.timestamp_us)),
            (Value::Int(6), Value::Text(beacon.name)),
            (Value::Int(7), Value::Bytes(beacon.signature)),
        ]))
        .unwrap()
    }

    fn raw_signed_route_frame(
        signer: &MeshNode,
        entries: Vec<(&str, i128, i128)>,
    ) -> Vec<u8> {
        let mut entries: Vec<RouteEntry> = entries
            .into_iter()
            .map(|(destination, metric, seqno)| RouteEntry {
                destination: destination.to_string(),
                metric,
                seqno,
            })
            .collect();
        entries.sort_by(|a, b| a.destination.cmp(&b.destination));
        let mut update = RouteUpdate {
            signer_pubkey: signer.signing_pubkey().to_vec(),
            entries,
            signature: vec![0u8; 64],
        };
        let signing_bytes = update.signing_bytes().unwrap();
        update.signature = signer.identity.sign(&signing_bytes).to_vec();
        let entries = Value::Array(
            update
                .entries
                .iter()
                .map(|entry| {
                    Value::Array(vec![
                        Value::Bytes(
                            crate::from_hex(&entry.destination, "route destination").unwrap(),
                        ),
                        Value::Int(entry.metric),
                        Value::Int(entry.seqno),
                    ])
                })
                .collect(),
        );
        encode_cbor(&Value::Map(vec![
            (Value::Int(1), Value::text("RMP-ROUTE")),
            (Value::Int(2), Value::Bytes(update.signer_pubkey)),
            (Value::Int(3), entries),
            (Value::Int(4), Value::Bytes(update.signature)),
        ]))
        .unwrap()
    }

    fn frame_entries(frame: &[u8]) -> Vec<(String, i128, i128)> {
        assert!(frame.len() <= MAX_ROUTE_UPDATE_BYTES, "frame fits LoRa");
        let update = crate::decode_route_update(frame).unwrap();
        assert!(update.entries.len() <= MAX_ROUTES_PER_UPDATE);
        update
            .entries
            .into_iter()
            .map(|e| (e.destination, e.metric, e.seqno))
            .collect()
    }

    #[test]
    fn routes_learn_direct_and_indirect_triggered_propagates() {
        // A — B — C line: A and C are not neighbors.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut c, c_frames, _) = capturing_node("C", 3);
        beacon_to(&mut b, &b_frames, &mut a);
        beacon_to(&mut c, &c_frames, &mut b);
        // C advertises its own route; B learns it direct and, the
        // route being new, triggered-advertises it at once.
        assert_eq!(c.advertise_routes().unwrap(), 1);
        let frames = drain(&c_frames);
        assert_eq!(frame_entries(&frames[0]), vec![(c.node_id.clone(), 0, 1)]);
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::RouteUpdate);
        let route = b.route_to(&c.node_id).unwrap();
        assert_eq!(
            (route.next_hop.as_str(), route.metric),
            (c.node_id.as_str(), 256)
        );
        let triggered = drain(&b_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(c.node_id.clone(), 256, 1)]
        );
        // A learns C via B from B's triggered update, and triggered-
        // advertises the new route onward in turn.
        assert_eq!(a.receive(&triggered[0]), ReceiveStatus::RouteUpdate);
        let route = a.route_to(&c.node_id).unwrap();
        assert_eq!(
            (route.next_hop.as_str(), route.metric),
            (b.node_id.as_str(), 512)
        );
        let triggered = drain(&a_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(c.node_id.clone(), 512, 1)]
        );
        // B's periodic advertisement teaches A the direct route to B
        // itself; the C entry is a same-metric refresh, no change.
        assert_eq!(b.advertise_routes().unwrap(), 1);
        let frames = drain(&b_frames);
        assert_eq!(a.receive(&frames[0]), ReceiveStatus::RouteUpdate);
        let route = a.route_to(&b.node_id).unwrap();
        assert_eq!(
            (route.next_hop.as_str(), route.metric),
            (b.node_id.as_str(), 256)
        );
        assert_eq!(a.route_to(&c.node_id).unwrap().metric, 512);
        // A never routes to itself.
        assert_eq!(a.route_to(&a.node_id.clone()), None);
    }

    #[test]
    fn advertise_chunks_table_into_lora_frames() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        beacon_to(&mut b, &b_frames, &mut a);
        assert_eq!(a.own_seqno(), 1);
        // Five destinations learned via B, two entries per frame.
        let dests: Vec<String> = (1..=5).map(|i| format!("{i:02x}").repeat(32)).collect();
        for chunk in dests.chunks(2) {
            let entries: Vec<(&str, i64, i64)> = chunk.iter().map(|d| (d.as_str(), 0, 1)).collect();
            assert_eq!(
                a.receive(&signed_route_frame(&b, entries)),
                ReceiveStatus::RouteUpdate
            );
        }
        assert_eq!(a.routes().len(), 5);
        drain(&a_frames); // triggered updates
                          // Own route plus five known: six entries, three frames.
        assert_eq!(a.advertise_routes().unwrap(), 3);
        let frames = drain(&a_frames);
        assert_eq!(frames.len(), 3);
        let mut advertised: Vec<(String, i128, i128)> =
            frames.iter().flat_map(|f| frame_entries(f)).collect();
        advertised.sort();
        assert_eq!(advertised.len(), 6);
        assert!(advertised.contains(&(a.node_id.clone(), 0, 1)));
        for dest in &dests {
            assert!(advertised.contains(&(dest.clone(), 256, 1)));
        }
    }

    #[test]
    fn feasibility_condition_rejects_worse_and_stale() {
        let own = "11".repeat(32);
        let dest = "dd".repeat(32);
        let hop_b = "bb".repeat(32);
        let hop_c = "cc".repeat(32);
        let mut table = RouteTable::new(
            own.clone(),
            ROUTE_EXPIRY_MS,
            MAX_ROUTES,
            MAX_SEEN_DESTINATIONS,
        );
        let update = |table: &mut RouteTable, hop: &str, seqno: i128, metric: i128, cost: i64| {
            table.update(&dest, hop, seqno, metric, cost, T0)
        };
        assert_eq!(
            update(&mut table, &hop_b, 1, 256, 256),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().metric, 512);
        // Metric increase for the same sequence number: rejected,
        // so metrics can never count upward around a loop.
        assert_eq!(
            update(&mut table, &hop_b, 1, 512, 256),
            RouteUpdateOutcome::Rejected
        );
        // Equal metric via another hop is not an improvement.
        assert_eq!(
            update(&mut table, &hop_c, 1, 256, 256),
            RouteUpdateOutcome::Rejected
        );
        // Strictly lower metric for the same generation wins.
        assert_eq!(
            update(&mut table, &hop_c, 1, 0, 256),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().next_hop, hop_c);
        // Refresh at the same advertised metric re-costs when only
        // the measured link cost moved (degrading, then recovering).
        assert_eq!(
            update(&mut table, &hop_c, 1, 0, 512),
            RouteUpdateOutcome::Refreshed
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().metric, 512);
        // But a higher metric advertised by the neighbor is still
        // rejected, even from the current next hop.
        assert_eq!(
            update(&mut table, &hop_c, 1, 256, 512),
            RouteUpdateOutcome::Rejected
        );
        // The link recovering is a strictly lower metric again.
        assert_eq!(
            update(&mut table, &hop_c, 1, 0, 256),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().metric, 256);
        // The identical advertisement again is a plain refresh.
        assert_eq!(
            update(&mut table, &hop_c, 1, 0, 256),
            RouteUpdateOutcome::Refreshed
        );
        // A newer generation wins even with a worse metric; the old
        // generation is then stale.
        assert_eq!(
            update(&mut table, &hop_b, 2, 4096, 256),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().metric, 4352);
        assert_eq!(
            update(&mut table, &hop_c, 1, 0, 256),
            RouteUpdateOutcome::Rejected
        );
        // Malformed entries and self-routes are rejected.
        for (d, hop, seqno, metric, cost) in [
            (dest.as_str(), hop_b.as_str(), 0, 0, 256),
            (dest.as_str(), hop_b.as_str(), 3, -1, 256),
            (dest.as_str(), hop_b.as_str(), 3, 65_536, 256),
            (dest.as_str(), hop_b.as_str(), 3, 0, 0),
            (dest.as_str(), hop_b.as_str(), 3, 0, MAX_LINK_COST + 1),
            (own.as_str(), hop_b.as_str(), 1, 0, 256),
            (dest.as_str(), own.as_str(), 3, 0, 256),
        ] {
            assert_eq!(
                table.update(d, hop, seqno, metric, cost, T0),
                RouteUpdateOutcome::Rejected
            );
        }
        // Route and source entry expire together; the destination
        // is then re-learnable from scratch.
        assert_eq!(table.lookup(&dest, T0 + ROUTE_EXPIRY_MS + 1), None);
        assert_eq!(table.seen_seqno(&dest, T0 + ROUTE_EXPIRY_MS + 1), None);
        assert_eq!(
            table.update(&dest, &hop_b, 1, 0, 256, T0 + ROUTE_EXPIRY_MS + 1),
            RouteUpdateOutcome::Accepted
        );
    }

    #[test]
    fn route_metric_never_reaches_infinity_too_far_rejected_etx_crossing_recovers() {
        let own = "11".repeat(32);
        let hop_b = "bb".repeat(32);
        let hop_c = "cc".repeat(32);
        let new_table = || {
            RouteTable::new(
                own.clone(),
                ROUTE_EXPIRY_MS,
                MAX_ROUTES,
                MAX_SEEN_DESTINATIONS,
            )
        };
        // Boundary: a total of 65534 is storable, 65535 (infinity)
        // is not. The too-far entry records no sequence number, so
        // a clean advertisement at the same sequence number wins.
        let mut table = new_table();
        let dest_a = "dd".repeat(32);
        let dest_b = "de".repeat(32);
        assert_eq!(
            table.update(&dest_a, &hop_b, 1, 65_278, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest_a, T0).unwrap().metric, 65_534);
        let outcome = table.update(&dest_b, &hop_b, 1, 65_279, 256, T0);
        assert_eq!(table.lookup(&dest_b, T0), None);
        assert_eq!(outcome, RouteUpdateOutcome::Rejected);
        assert_eq!(
            table.update(&dest_b, &hop_b, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest_b, T0).unwrap().metric, 256);
        // A finite ghost just below infinity, plus this node's link
        // cost, is past infinity: never stored, and its sequence
        // number is not remembered either.
        let dest_c = "df".repeat(32);
        let outcome = table.update(&dest_c, &hop_b, 1, 65_534, 256, T0);
        assert_eq!(table.lookup(&dest_c, T0), None);
        assert_eq!(outcome, RouteUpdateOutcome::Rejected);
        assert_eq!(
            table.update(&dest_c, &hop_b, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        // ETX crossing: the neighbor advertises the same metric,
        // but this node's measured link cost degrades enough that
        // the total reaches infinity. The route is dropped as
        // unreachable, the generation stays remembered, and only
        // a strictly better total (or the same path on an improved
        // link, below) recovers it at this sequence number.
        let mut table = new_table();
        let dest = "dd".repeat(32);
        assert_eq!(
            table.update(&dest, &hop_b, 5, 63_000, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().metric, 63_256);
        let outcome = table.update(&dest, &hop_b, 5, 63_000, 4_096, T0);
        assert_eq!(outcome, RouteUpdateOutcome::Unreachable);
        assert_eq!(outcome.as_str(), "unreachable");
        assert_eq!(table.lookup(&dest, T0), None);
        // An older generation stays stale after the drop.
        assert_eq!(
            table.update(&dest, &hop_b, 4, 0, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(table.lookup(&dest, T0), None);
        // Another neighbor worse than the dropped metric does not
        // recover the destination.
        assert_eq!(
            table.update(&dest, &hop_c, 5, 65_000, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(table.lookup(&dest, T0), None);
        // A strictly better total from another neighbor does.
        assert_eq!(
            table.update(&dest, &hop_c, 5, 1_000, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        let route = table.lookup(&dest, T0).unwrap();
        assert_eq!(route.metric, 1_256);
        assert_eq!(route.next_hop, hop_c);
        // Improved link: the same path, at the same advertised
        // metric, recovers once this node's link cost falls enough
        // to keep the total finite — even above the dropped metric.
        let mut table = new_table();
        assert_eq!(
            table.update(&dest, &hop_b, 5, 63_000, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(
            table.update(&dest, &hop_b, 5, 63_000, 4_096, T0),
            RouteUpdateOutcome::Unreachable
        );
        assert_eq!(table.lookup(&dest, T0), None);
        assert_eq!(
            table.update(&dest, &hop_b, 5, 63_000, 512, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().metric, 63_512);
    }

    #[test]
    fn replayed_retraction_cannot_keep_a_destination_dead() {
        // A retraction is one-shot state, never a refresh (SPEC
        // 4.7). Route frames carry no timestamp or nonce, so anyone
        // in range can capture an honest neighbor's one-shot
        // retraction and replay the exact bytes while the signer
        // remains a neighbor. That used to renew the tombstone's
        // 90 s expiry (and its eviction place) every time, even with
        // no route left to remove, so one captured frame a minute
        // suppressed a live destination's route forever. Times are
        // literals against the 90 s expiry; the oracle is the
        // observable outcome and lookup. Simulation only; no radio.
        let (mut victim, _victim_frames, victim_clock) = capturing_node("V", 21);
        let (mut relay, relay_frames, relay_clock) = capturing_node("R", 22);
        let destination = plain_node("D", 23).node_id;
        let finite = signed_route_frame(&relay, vec![(&destination, 256, 1)]);
        let retraction = signed_route_frame(&relay, vec![(&destination, 65_535, 1)]);
        // The signer stays an honest current neighbor throughout:
        // that is what makes the captured frame replayable at all.
        let set_time = |offset_ms: i64| {
            victim_clock.set(T0 + offset_ms);
            relay_clock.set(T0 + offset_ms);
        };
        beacon_to(&mut relay, &relay_frames, &mut victim);
        victim.receive(&finite);
        assert_eq!(victim.route_to(&destination).unwrap().next_hop, relay.node_id);
        assert_eq!(victim.route_to(&destination).unwrap().metric, 512);
        victim.receive(&retraction);
        assert_eq!(victim.route_to(&destination), None);
        set_time(60_000);
        beacon_to(&mut relay, &relay_frames, &mut victim);
        victim.receive(&retraction); // the captured bytes, replayed
        // (a) Inside the original 90 s the tombstone still does its
        // job.
        set_time(80_000);
        beacon_to(&mut relay, &relay_frames, &mut victim);
        victim.receive(&finite);
        assert_eq!(victim.route_to(&destination), None);
        // Past the original expiry the replay bought nothing: the
        // live destination is re-learned. (A replay after this point
        // would remove the live route again, like any retraction
        // from its next hop -- no tombstone is ever held open by
        // replaying into an empty table.)
        set_time(95_000);
        beacon_to(&mut relay, &relay_frames, &mut victim);
        victim.receive(&finite);
        assert_eq!(victim.route_to(&destination).unwrap().metric, 512);

        let own = "11".repeat(32);
        let new_table = |max_seen: usize| {
            RouteTable::new(own.clone(), ROUTE_EXPIRY_MS, MAX_ROUTES, max_seen)
        };
        // (b) Never seen: the tombstone is still created, but born
        // non-renewable.
        let mut table = new_table(MAX_SEEN_DESTINATIONS);
        assert_eq!(table.update("dest", "next", 1, 65_535, 256, T0), RouteUpdateOutcome::Ignored);
        assert_eq!(table.update("dest", "next", 1, 65_535, 256, T0 + 60_000), RouteUpdateOutcome::Ignored);
        assert_eq!(table.update("dest", "next", 1, 0, 256, T0 + 80_000), RouteUpdateOutcome::Rejected);
        assert_eq!(table.update("dest", "next", 1, 0, 256, T0 + 95_000), RouteUpdateOutcome::Accepted);
        assert!(table.lookup("dest", T0 + 95_000).is_some());

        // (c) A strictly higher sequence number replaces the
        // tombstone and blocks for its own window; a replay of it
        // renews nothing.
        let mut table = new_table(MAX_SEEN_DESTINATIONS);
        assert_eq!(table.update("dest", "next", 1, 65_535, 256, T0), RouteUpdateOutcome::Ignored);
        assert_eq!(table.update("dest", "next", 2, 65_535, 256, T0 + 60_000), RouteUpdateOutcome::Ignored);
        assert_eq!(table.update("dest", "next", 2, 0, 256, T0 + 95_000), RouteUpdateOutcome::Rejected);
        assert_eq!(table.update("dest", "next", 2, 65_535, 256, T0 + 95_000), RouteUpdateOutcome::Ignored);
        // 155 s: past the second window (60 + 90).
        assert_eq!(table.update("dest", "next", 2, 0, 256, T0 + 155_000), RouteUpdateOutcome::Accepted);
        assert!(table.lookup("dest", T0 + 155_000).is_some());

        // (d) A distance-dropped generation: a same-sequence
        // retraction still locks it, but keeps the original expiry.
        let mut table = new_table(MAX_SEEN_DESTINATIONS);
        assert_eq!(table.update("dest", "next-a", 5, 63_000, 256, T0), RouteUpdateOutcome::Accepted);
        assert_eq!(table.update("dest", "next-a", 5, 63_000, 4_096, T0), RouteUpdateOutcome::Unreachable);
        assert_eq!(table.lookup("dest", T0), None);
        assert_eq!(table.update("dest", "next-a", 5, 65_535, 256, T0 + 60_000), RouteUpdateOutcome::Ignored);
        // 70 s: locked, so even a clean path is refused.
        assert_eq!(table.update("dest", "next-b", 5, 1_000, 256, T0 + 70_000), RouteUpdateOutcome::Rejected);
        // 95 s after the drop: the lock expired with it.
        assert_eq!(table.update("dest", "next-b", 5, 1_000, 256, T0 + 95_000), RouteUpdateOutcome::Accepted);
        assert_eq!(table.lookup("dest", T0 + 95_000).unwrap().metric, 1_256);

        // (e) No eviction-place touch: a replayed tombstone is still
        // the oldest entry, so past the cap it is the one evicted.
        let mut table = new_table(3);
        for dest in ["r0", "r1", "r2"] {
            assert_eq!(table.update(dest, "next", 1, 65_535, 256, T0), RouteUpdateOutcome::Ignored);
        }
        assert_eq!(table.update("r0", "next", 1, 65_535, 256, T0 + 60_000), RouteUpdateOutcome::Ignored);
        assert_eq!(table.update("r3", "next", 1, 65_535, 256, T0 + 60_000), RouteUpdateOutcome::Ignored);
        assert_eq!(table.update("r1", "next", 1, 0, 256, T0 + 60_000), RouteUpdateOutcome::Rejected);
        assert_eq!(table.update("r0", "next", 1, 0, 256, T0 + 60_000), RouteUpdateOutcome::Accepted);
        assert!(table.lookup("r0", T0 + 60_000).is_some());
    }

    #[test]
    fn retraction_only_via_sender_stale_finite_rejected() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut d, d_frames, _) = capturing_node("D", 4);
        let c = plain_node("C", 3);
        beacon_to(&mut b, &b_frames, &mut a);
        beacon_to(&mut d, &d_frames, &mut a);
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 1)]));
        assert!(a.route_to(&c.node_id).is_some());
        drain(&a_frames);
        // D's retraction concerns the path through D, not A's route
        // via B: the route survives and nothing is advertised.
        a.receive(&signed_route_frame(
            &d,
            vec![(&c.node_id, INFINITY_METRIC, 1)],
        ));
        assert!(a.route_to(&c.node_id).is_some());
        assert!(drain(&a_frames).is_empty());
        // B's retraction removes the route and is propagated
        // downstream as a triggered retraction.
        a.receive(&signed_route_frame(
            &b,
            vec![(&c.node_id, INFINITY_METRIC, 1)],
        ));
        assert_eq!(a.route_to(&c.node_id), None);
        let triggered = drain(&a_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(c.node_id.clone(), INFINITY_METRIC as i128, 1)]
        );
        // A stale finite advertisement from the same generation
        // must not resurrect the retracted route.
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 1)]));
        assert_eq!(a.route_to(&c.node_id), None);
        assert!(drain(&a_frames).is_empty());
        // A newer generation is genuinely newer information.
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 2)]));
        assert_eq!(a.route_to(&c.node_id).unwrap().metric, 256);
        drain(&a_frames);
        // A retraction from an older generation is stale.
        a.receive(&signed_route_frame(
            &b,
            vec![(&c.node_id, INFINITY_METRIC, 1)],
        ));
        assert!(a.route_to(&c.node_id).is_some());
    }

    #[test]
    fn stranger_forged_and_malformed_updates_ignored() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let stranger = plain_node("S", 9);
        let c = plain_node("C", 3);
        let d = plain_node("D", 4);
        beacon_to(&mut b, &b_frames, &mut a);
        // A stranger (no beacon heard) cannot inject routes, even
        // correctly signed with its own key.
        a.receive(&signed_route_frame(&stranger, vec![(&c.node_id, 0, 1)]));
        // A forged frame naming the neighbor: signature tampered.
        let mut forged = signed_route_frame(&b, vec![(&c.node_id, 0, 1)]);
        let inside = forged.len() - 10;
        forged[inside] ^= 0xff;
        a.receive(&forged);
        // More than 2 entries does not fit LoRa: whole frame ignored.
        a.receive(&signed_route_frame(
            &b,
            vec![
                (&c.node_id, 0, 1),
                (&d.node_id, 0, 1),
                (&stranger.node_id, 0, 1),
            ],
        ));
        // A destination listed twice: whole frame ignored.
        a.receive(&signed_route_frame(
            &b,
            vec![(&c.node_id, 0, 1), (&c.node_id, 256, 1)],
        ));
        // One entry out of range poisons the frame, valid entry too.
        a.receive(&signed_route_frame(
            &b,
            vec![(&c.node_id, 0, 1), (&d.node_id, INFINITY_METRIC + 1, 1)],
        ));
        // A route to self via a neighbor is never stored.
        a.receive(&signed_route_frame(&b, vec![(&a.node_id.clone(), 0, 1)]));
        assert!(a.routes().is_empty());
        assert!(drain(&a_frames).is_empty()); // nothing triggered, nothing relayed
    }

    #[test]
    fn neighbor_expiry_retracts_routes_route_expiry_is_silent() {
        let (mut a, a_frames, a_clock) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let c = plain_node("C", 3);
        beacon_to(&mut b, &b_frames, &mut a);
        // The route is learned 60 s after the beacon, so it would
        // outlive the neighbor: pruning the neighbor at 91 s must
        // drop it and advertise a one-shot retraction with the
        // route's own sequence number.
        a_clock.set(T0 + 60_000);
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 7)]));
        assert!(a.route_to(&c.node_id).is_some());
        drain(&a_frames);
        a_clock.set(T0 + NEIGHBOR_EXPIRY_MS + 1_000);
        assert_eq!(a.prune_neighbors(), vec![b.node_id.clone()]);
        assert_eq!(a.route_to(&c.node_id), None);
        let frames = drain(&a_frames);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frame_entries(&frames[0]),
            vec![(c.node_id.clone(), INFINITY_METRIC as i128, 7)]
        );
        // Route expiry alone is silent: no retraction traffic.
        let (mut a2, a2_frames, a2_clock) = capturing_node("A2", 5);
        let (mut b2, b2_frames, _) = capturing_node("B2", 6);
        beacon_to(&mut b2, &b2_frames, &mut a2);
        a2.receive(&signed_route_frame(&b2, vec![(&c.node_id, 0, 1)]));
        drain(&a2_frames);
        a2_clock.set(T0 + ROUTE_EXPIRY_MS + 1_000);
        assert!(a2.routes().is_empty());
        assert!(drain(&a2_frames).is_empty());
    }

    #[test]
    fn route_and_source_table_caps() {
        let own = "11".repeat(32);
        let hop = "bb".repeat(32);
        let dest = |i: u8| format!("{i:02x}").repeat(32);
        // Route cap: new destinations ignored when full, existing
        // routes never evicted and still improvable.
        let mut table = RouteTable::new(own.clone(), ROUTE_EXPIRY_MS, 2, 10);
        assert_eq!(
            table.update(&dest(1), &hop, 1, 256, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(
            table.update(&dest(2), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(
            table.update(&dest(3), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(
            table.update(&dest(1), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.len(), 2);
        // Source cap: entries backing live routes are never
        // evicted, so a third destination cannot even be stored,
        // and a retraction that cannot be remembered is ignored.
        let mut table = RouteTable::new(own, ROUTE_EXPIRY_MS, 10, 2);
        assert_eq!(
            table.update(&dest(1), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(
            table.update(&dest(2), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(
            table.update(&dest(3), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(
            table.update(&dest(4), &hop, 1, INFINITY_METRIC as i128, 256, T0),
            RouteUpdateOutcome::Ignored
        );
        assert_eq!(table.seen_seqno(&dest(4), T0), None);
        // Once dest(1)'s route is retracted, its source entry is
        // the evictable one: dest(4)'s retraction is remembered
        // (and blocks a stale finite advertisement), at the price
        // of forgetting dest(1)'s generation.
        assert_eq!(
            table.update(&dest(1), &hop, 1, INFINITY_METRIC as i128, 256, T0),
            RouteUpdateOutcome::Retracted
        );
        assert_eq!(
            table.update(&dest(4), &hop, 1, INFINITY_METRIC as i128, 256, T0),
            RouteUpdateOutcome::Ignored
        );
        assert_eq!(table.seen_seqno(&dest(4), T0), Some(1));
        assert_eq!(table.seen_seqno(&dest(1), T0), None);
        assert_eq!(
            table.update(&dest(4), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(
            table.update(&dest(1), &hop, 1, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
    }

    #[test]
    fn triggered_updates_damped_better_path_rides_periodic() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut d, d_frames, _) = capturing_node("D", 4);
        let c = plain_node("C", 3);
        let e = plain_node("E", 5);
        beacon_to(&mut b, &b_frames, &mut a);
        beacon_to(&mut d, &d_frames, &mut a);
        // New route: triggered at once.
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 256, 1)]));
        assert_eq!(drain(&a_frames).len(), 1);
        // A better path to a known destination: no triggered
        // update, it rides the next periodic advertisement.
        a.receive(&signed_route_frame(&d, vec![(&c.node_id, 0, 1)]));
        assert_eq!(a.route_to(&c.node_id).unwrap().next_hop, d.node_id);
        assert!(drain(&a_frames).is_empty());
        // A refresh triggers nothing either.
        a.receive(&signed_route_frame(&d, vec![(&c.node_id, 0, 1)]));
        assert!(drain(&a_frames).is_empty());
        // A new destination triggers with only the changed entry.
        a.receive(&signed_route_frame(&d, vec![(&e.node_id, 0, 1)]));
        let triggered = drain(&a_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(e.node_id.clone(), 256, 1)]
        );
        // A retraction triggers too.
        a.receive(&signed_route_frame(
            &d,
            vec![(&e.node_id, INFINITY_METRIC, 1)],
        ));
        let triggered = drain(&a_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(e.node_id.clone(), INFINITY_METRIC as i128, 1)]
        );
    }

    #[test]
    fn triggered_route_flood_capped_per_destination_without_starving_others() {
        // A current neighbor alternating one destination between
        // a finite metric and a retraction, sequence number
        // rising, qualifies for a triggered update on every
        // signed frame -- 1,000 frames used to draw 1,000 victim
        // emissions and 1,000 downstream, nothing charged. This
        // sends 120 of them, thirty times the cap: every frame
        // is really signed and verified, and an unoptimized
        // Ed25519 verification is slow enough that 1,000 would
        // tax every suite run for no more proof. The
        // oracle is the real frames captured at transmission,
        // never a replicated formula. Simulation only: frames
        // are captured and handed over by the test; no radio.
        // B's control budget is 1 on purpose, so the ACK at the
        // end also proves the two budgets are separate.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let options = NodeOptions {
            control_frame_budget: 1,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        let (mut c, c_frames, _) = capturing_node("C", 3);
        let (mut x, x_frames, _) = capturing_node("X", 8);
        let d = plain_node("D", 4);
        let e = plain_node("E", 5);
        let f = plain_node("F", 6);
        beacon_to(&mut a, &a_frames, &mut b);
        beacon_to(&mut x, &x_frames, &mut b);
        beacon_to(&mut b, &b_frames, &mut c);

        let mut b_emitted: Vec<Vec<u8>> = Vec::new();
        for seqno in 1..=120i64 {
            let metric = if seqno % 2 == 1 { 0 } else { INFINITY_METRIC };
            assert_eq!(
                b.receive(&signed_route_frame(&a, vec![(&d.node_id, metric, seqno)])),
                ReceiveStatus::RouteUpdate
            );
            for frame in drain(&b_frames) {
                // Everything B really emits travels downstream.
                assert_eq!(c.receive(&frame), ReceiveStatus::RouteUpdate);
                b_emitted.push(frame);
            }
        }
        // Exactly the per-destination cap, in order: the honest
        // new -> retract -> new -> retract opening went out, the
        // other 116 qualifying frames drew nothing, and C
        // re-emitted no more than it was given.
        assert_eq!(b_emitted.len(), TRIGGERED_ROUTE_PER_DESTINATION_CAP);
        assert_eq!(b_emitted.len(), 4);
        let entries: Vec<(String, i128, i128)> =
            b_emitted.iter().flat_map(|frame| frame_entries(frame)).collect();
        assert_eq!(
            entries,
            vec![
                (d.node_id.clone(), 256, 1),
                (d.node_id.clone(), INFINITY_METRIC as i128, 2),
                (d.node_id.clone(), 256, 3),
                (d.node_id.clone(), INFINITY_METRIC as i128, 4),
            ]
        );
        assert_eq!(drain(&c_frames).len(), 4);

        // The local table was applied all along: it holds the
        // flood's last word (a retraction), and one more finite
        // frame is stored in full even though its emission is
        // suppressed.
        assert_eq!(b.route_to(&d.node_id), None);
        b.receive(&signed_route_frame(&a, vec![(&d.node_id, 0, 121)]));
        assert!(drain(&b_frames).is_empty());
        let route = b.route_to(&d.node_id).unwrap();
        assert_eq!((route.metric, route.seqno), (256, 121));

        // Filtered before chunking: the capped destination
        // beside a legitimate new one in a single frame takes no
        // slot from it -- F goes out alone, D's retraction is
        // still applied locally.
        b.receive(&signed_route_frame(
            &a,
            vec![(&d.node_id, INFINITY_METRIC, 122), (&f.node_id, 0, 1)],
        ));
        let triggered = drain(&b_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(f.node_id.clone(), 256, 1)]
        );
        assert_eq!(b.route_to(&d.node_id), None);

        // Anti-starvation: right after the flood, another
        // neighbor's legitimate new route is triggered at once
        // and C learns it.
        b.receive(&signed_route_frame(&x, vec![(&e.node_id, 0, 1)]));
        let triggered = drain(&b_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(e.node_id.clone(), 256, 1)]
        );
        assert_eq!(c.receive(&triggered[0]), ReceiveStatus::RouteUpdate);
        assert_eq!(c.route_to(&e.node_id).unwrap().metric, 512);
        drain(&c_frames);

        // Isolation: six triggered frames went out above and
        // B's control budget of 1 is untouched, so a fragment
        // addressed to B still draws its ACK.
        let fragments = fragment_bytes(
            &vec![b'x'; 500],
            &format!("{:032x}", 77u64),
            MAX_FRAGMENT_BYTES,
            Some(&b.node_id),
            Some(DEFAULT_TTL),
        )
        .unwrap();
        assert!(fragments.len() > 1);
        assert_eq!(b.receive(&fragments[0]), ReceiveStatus::Fragment);
        let acks = drain(&b_frames);
        assert_eq!(acks.len(), 1);
        assert_eq!(decode_ack(&acks[0]).unwrap().received, vec![0]);

        // The cap is a window, not a ban: past it, the same
        // destination triggers again (the neighbor, heard at
        // T0, is still inside its 90 s expiry).
        b_clock.set(T0 + CONTROL_FRAME_WINDOW_MS + 1);
        b.receive(&signed_route_frame(&a, vec![(&d.node_id, 0, 123)]));
        let triggered = drain(&b_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(d.node_id.clone(), 256, 123)]
        );
    }

    #[test]
    fn triggered_route_budget_aggregate_periodic_exempt_and_window_frees() {
        // Defaults and validation, readable as the control
        // budget's are: only the aggregate is an option of its
        // own; the window is the node's control-frame window
        // and the per-destination cap is fixed.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.triggered_route_budget(), TRIGGERED_ROUTE_BUDGET);
        assert_eq!(defaults.triggered_route_budget(), 256);
        assert_eq!(defaults.control_frame_window_ms(), 60_000);
        assert_eq!(TRIGGERED_ROUTE_PER_DESTINATION_CAP, 4);
        let error = MeshNode::from_seeds(
            NodeOptions {
                triggered_route_budget: 0,
                ..NodeOptions::named("bad")
            },
            seed(9),
            seed(109),
        )
        .err()
        .expect("a zero triggered-route budget must be rejected");
        assert_eq!(
            error.to_string(),
            "triggered_route_budget must be a positive integer"
        );

        let (mut a, a_frames, _) = capturing_node("A", 1);
        let options = NodeOptions {
            triggered_route_budget: 2,
            // A non-default control window, so the freeing
            // below proves the triggered budget slides over
            // control_frame_window_ms, not a window of its own.
            control_frame_window_ms: 10_000,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        assert_eq!(b.triggered_route_budget(), 2);
        beacon_to(&mut a, &a_frames, &mut b);
        let dests: Vec<String> = (0..7u8)
            .map(|i| format!("{:02x}", 0x10 + i).repeat(32))
            .collect();

        // The periodic round charges nothing: three of them
        // first, and the full triggered budget is still there.
        for _ in 0..3 {
            assert_eq!(b.advertise_routes().unwrap(), 1);
        }
        drain(&b_frames);

        // Distinct destinations, two entries a frame: one
        // aggregate count per frame, not per entry, and the
        // third frame is past the budget of 2.
        let mut counts = Vec::new();
        for pair in dests[..6].chunks(2) {
            let entries: Vec<(&str, i64, i64)> =
                pair.iter().map(|dest| (dest.as_str(), 0, 1)).collect();
            b.receive(&signed_route_frame(&a, entries));
            counts.push(drain(&b_frames).len());
        }
        assert_eq!(counts, vec![1, 1, 0]);
        // Suppression is emission-only: all six routes are held.
        assert_eq!(b.routes().len(), 6);
        assert!(b.route_to(&dests[4]).is_some());
        assert!(b.route_to(&dests[5]).is_some());

        // Periodic exempt even with the budget spent: the whole
        // table goes out, suppressed destinations included --
        // own route plus six, four frames.
        assert_eq!(b.advertise_routes().unwrap(), 4);
        let frames = drain(&b_frames);
        assert_eq!(frames.len(), 4);
        let advertised: Vec<(String, i128, i128)> =
            frames.iter().flat_map(|frame| frame_entries(frame)).collect();
        assert_eq!(advertised.len(), 7);
        assert!(advertised.contains(&(b.node_id.clone(), 0, 1)));
        for dest in &dests[..6] {
            assert!(advertised.contains(&(dest.clone(), 256, 1)));
        }

        // Advancing the injected clock by exactly the node's
        // control window frees the budget (an emission stops
        // counting exactly one window after it went out, the
        // boundary every implementation shares): the next new
        // destination triggers at once.
        b_clock.set(T0 + 10_000);
        b.receive(&signed_route_frame(&a, vec![(dests[6].as_str(), 0, 1)]));
        let triggered = drain(&b_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(
            frame_entries(&triggered[0]),
            vec![(dests[6].clone(), 256, 1)]
        );
    }

    #[test]
    fn suppressed_triggered_frames_count_against_nobody() {
        // A frame suppressed by the aggregate budget leaves no
        // record in either window. Proof by a partial slide: the
        // one real emission is at T0, ten suppressed flips at
        // T0 + 30 s, and the retry just past T0's window -- where
        // anything recorded at T0 + 30 s would still count, in
        // aggregate (budget 1) and per destination (ten flips
        // against a cap of 4) alike.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let options = NodeOptions {
            triggered_route_budget: 1,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        beacon_to(&mut a, &a_frames, &mut b);
        let spent = "11".repeat(32);
        let dest = "22".repeat(32);
        b.receive(&signed_route_frame(&a, vec![(spent.as_str(), 0, 1)]));
        assert_eq!(drain(&b_frames).len(), 1); // budget spent

        b_clock.set(T0 + 30_000);
        for seqno in 1..=10i64 {
            let metric = if seqno % 2 == 1 { 0 } else { INFINITY_METRIC };
            b.receive(&signed_route_frame(&a, vec![(dest.as_str(), metric, seqno)]));
            assert!(drain(&b_frames).is_empty());
        }
        assert_eq!(b.route_to(&dest), None); // last word applied

        b_clock.set(T0 + CONTROL_FRAME_WINDOW_MS + 1);
        b.receive(&signed_route_frame(&a, vec![(dest.as_str(), 0, 11)]));
        let triggered = drain(&b_frames);
        assert_eq!(triggered.len(), 1);
        assert_eq!(frame_entries(&triggered[0]), vec![(dest, 256, 11)]);
    }

    #[test]
    fn neighbor_expiry_retractions_share_the_triggered_budget() {
        // Expiry retractions are the second triggered site: with
        // the budget spent inside the window, the neighbor and
        // its route still go locally and no retraction is
        // emitted (the stale downstream copy then lives until
        // route expiry, the declared limit). The unspent case is
        // neighbor_expiry_retracts_routes_route_expiry_is_silent.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let options = NodeOptions {
            triggered_route_budget: 1,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, b_clock) = capturing_node_with(options, 2);
        let dest = "33".repeat(32);
        beacon_to(&mut a, &a_frames, &mut b);
        b_clock.set(T0 + 80_000);
        b.receive(&signed_route_frame(&a, vec![(dest.as_str(), 0, 7)]));
        assert_eq!(drain(&b_frames).len(), 1); // budget spent
        b_clock.set(T0 + NEIGHBOR_EXPIRY_MS + 1_000);
        assert_eq!(b.prune_neighbors(), vec![a.node_id.clone()]);
        assert_eq!(b.route_to(&dest), None);
        assert!(drain(&b_frames).is_empty());

        // And a round that splits is charged per real frame: two
        // retractions whose sequence numbers encode too wide for
        // one 200-byte frame (at the int32 cap, 2147483647, the
        // pair is 202 bytes) become two frames, of which a budget
        // of 1 lets exactly one out -- the split itself is never
        // charged, and the suppressed half records nothing.
        let (mut a2, a2_frames, _) = capturing_node("A2", 5);
        let options = NodeOptions {
            triggered_route_budget: 1,
            ..NodeOptions::named("B2")
        };
        let (mut b2, b2_frames, b2_clock) = capturing_node_with(options, 6);
        let wide: Vec<String> = vec!["44".repeat(32), "55".repeat(32)];
        beacon_to(&mut a2, &a2_frames, &mut b2);
        for dest in &wide {
            b2.receive(&signed_route_frame(&a2, vec![(dest.as_str(), 0, 2147483647)]));
        }
        assert_eq!(drain(&b2_frames).len(), 1); // second suppressed
        assert_eq!(b2.routes().len(), 2);
        b2_clock.set(T0 + NEIGHBOR_EXPIRY_MS + 1_000);
        assert_eq!(b2.prune_neighbors(), vec![a2.node_id.clone()]);
        assert!(b2.routes().is_empty());
        let frames = drain(&b2_frames);
        assert_eq!(frames.len(), 1);
        let entries = frame_entries(&frames[0]);
        assert_eq!(entries.len(), 1);
        assert!(wide.contains(&entries[0].0));
        assert_eq!(
            (entries[0].1, entries[0].2),
            (INFINITY_METRIC as i128, 2147483647)
        );
    }

    // -- positive-int32 wire counters (SPEC sections 4.4/4.7) ---------
    // The beacon counter and the route sequence number are both
    // 1..=2147483647 on the wire. Every oracle below is the fixed
    // literal 2147483647 / 2147483648 and observable table state,
    // never the implementation's own cap constant read back.
    // Simulation only: frames are captured and handed over by the
    // test; no radio is involved.

    #[test]
    fn route_seqno_past_int32_cap_rejected_whole_frame() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let c = plain_node("C", 3);
        let ghost = plain_node("G", 7);
        beacon_to(&mut b, &b_frames, &mut a);
        // One genuinely signed frame from the real neighbor B: a
        // finite ghost route one past the cap, plus an innocent
        // route to C. Whole-frame rejection, never clamping and
        // never keeping the innocent half: a clamped sequence
        // number would be a generation no origin issued, and the
        // implementations that used to accept this frame
        // re-advertised the poison into chunks stricter peers
        // dropped whole, innocent route included.
        let poisoned = raw_signed_route_frame(
            &b,
            vec![(&ghost.node_id, 0, 2147483648), (&c.node_id, 0, 1)],
        );
        assert!(
            poisoned.len() <= 200,
            "poisoned frame is {} bytes; only the range may reject it",
            poisoned.len()
        );
        assert_eq!(a.receive(&poisoned), ReceiveStatus::RouteUpdate);
        assert_eq!(a.route_to(&ghost.node_id), None);
        assert_eq!(a.route_to(&c.node_id), None, "innocent entry kept");
        assert!(a.routes().is_empty());
        assert!(drain(&a_frames).is_empty(), "poison triggered traffic");
        // B's next clean frame installs C at once: the refusal
        // remembered nothing about either destination.
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 1)]));
        let route = a.route_to(&c.node_id).unwrap();
        assert_eq!((route.seqno, route.metric), (1, 256));
        drain(&a_frames);
        // Boundary twin through the same raw helper, so its
        // signature is proven genuine too: exactly the cap is a
        // legitimate generation, accepted and stored as itself.
        let at_cap = raw_signed_route_frame(&b, vec![(&ghost.node_id, 0, 2147483647)]);
        assert!(at_cap.len() <= 200);
        assert_eq!(a.receive(&at_cap), ReceiveStatus::RouteUpdate);
        let route = a.route_to(&ghost.node_id).unwrap();
        assert_eq!((route.seqno, route.metric), (2147483647, 256));
        assert_eq!(route.next_hop, b.node_id);
    }

    #[test]
    fn beacon_counter_past_int32_cap_rejected_cap_accepted() {
        let (mut a, _a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        // Genuinely signed, fresh, one past the cap: not a
        // neighbor, and nothing about the sender is remembered
        // (the accepted-beacon rate clock included, as the
        // same-millisecond boundary twin below proves).
        let over = raw_signed_beacon_frame(&b, 2147483648, T0);
        assert!(
            over.len() <= 200,
            "over-cap beacon is {} bytes; only the range may reject it",
            over.len()
        );
        assert_eq!(a.receive(&over), ReceiveStatus::Invalid);
        assert!(a.neighbors().is_empty());
        assert_eq!(a.known_encryption_key(&b.node_id), None);
        // Exactly the cap, through the same raw helper: a neighbor
        // holding that counter.
        let at_cap = raw_signed_beacon_frame(&b, 2147483647, T0);
        assert!(at_cap.len() <= 200);
        assert_eq!(a.receive(&at_cap), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors().len(), 1);
        assert_eq!(a.neighbors()[0].node_id, b.node_id);
        assert_eq!(a.neighbors()[0].counter, 2147483647);
    }

    #[test]
    fn own_beacon_counter_resets_at_cap_peer_accepts_restart() {
        let (mut a, _a_frames, a_clock) = capturing_node("A", 1);
        let (mut b, b_frames, b_clock) = capturing_node("B", 2);
        // Drive B's own counter to one below the cap in-process:
        // reaching it honestly takes millennia of beacon rounds,
        // but the guard must still be a defined path, not a wrap
        // or a sender that goes silent.
        b.beacon_counter = 2147483646;
        let at_cap = b.send_beacon().unwrap();
        assert_eq!(decode_beacon(&at_cap).unwrap().counter, 2147483647);
        assert_eq!(a.receive(&at_cap), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors()[0].counter, 2147483647);
        drain(&b_frames);
        // The next beacon would pass the cap, so the counter
        // resets to 1 instead. Signed a second later, it is a
        // lower counter with a newer timestamp: the restart path
        // receivers already accept, not new semantics.
        a_clock.set(T0 + 1_000);
        b_clock.set(T0 + 1_000);
        let restarted = b.send_beacon().unwrap();
        assert_eq!(decode_beacon(&restarted).unwrap().counter, 1);
        assert_eq!(a.receive(&restarted), ReceiveStatus::Beacon);
        assert_eq!(a.neighbors().len(), 1);
        assert_eq!(a.neighbors()[0].counter, 1);
        assert_eq!(a.link_quality(&b.node_id), Some(1.0));
        drain(&b_frames);
        // And the node that reset still advertises routes: its own
        // route goes out and the peer installs it.
        assert_eq!(b.advertise_routes().unwrap(), 1);
        let frames = drain(&b_frames);
        assert_eq!(frame_entries(&frames[0]), vec![(b.node_id.clone(), 0, 1)]);
        assert_eq!(a.receive(&frames[0]), ReceiveStatus::RouteUpdate);
        let route = a.route_to(&b.node_id).unwrap();
        assert_eq!((route.seqno, route.metric), (1, 256));
    }

    #[test]
    fn beacon_gap_at_int32_cap_clamps_etx_window() {
        // Counter 1, then the cap: the gap arithmetic stays in
        // i128 and the missed count clamps to the 16-beacon
        // window instead of allocating or wrapping by the gap.
        let (mut a, _a_frames, a_clock) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        assert_eq!(
            a.receive(&raw_signed_beacon_frame(&b, 1, T0)),
            ReceiveStatus::Beacon
        );
        a_clock.set(T0 + 1_000); // past the 0.5 s accepted-beacon gap
        assert_eq!(
            a.receive(&raw_signed_beacon_frame(&b, 2147483647, T0 + 1_000)),
            ReceiveStatus::Beacon
        );
        assert_eq!(a.neighbors()[0].counter, 2147483647);
        assert_eq!(a.neighbors()[0].reception.len(), 16);
        assert_eq!(a.link_quality(&b.node_id), Some(1.0 / 16.0));
    }

    #[test]
    fn int32_cap_creation_and_table_refuse_past_cap() {
        let b = plain_node("B", 2);
        let c = plain_node("C", 3);
        // Creation refuses past the cap (and below 1), so this
        // node can never emit a frame its peers must drop; exactly
        // the cap still encodes.
        let beacon = |counter: i128| Beacon {
            node_id: b.node_id.clone(),
            signing_pubkey: b.signing_pubkey().to_vec(),
            encryption_pubkey: b.encryption_pubkey().to_vec(),
            counter,
            timestamp_us: T0 as i128 * 1000,
            name: "B".to_string(),
            signature: vec![0u8; 64],
        };
        assert!(encode_beacon(&beacon(2147483647)).is_ok());
        assert!(encode_beacon(&beacon(2147483648)).is_err());
        assert!(encode_beacon(&beacon(0)).is_err());
        let update = |seqno: i128| RouteUpdate {
            signer_pubkey: b.signing_pubkey().to_vec(),
            entries: vec![
                RouteEntry {
                    destination: c.node_id.clone(),
                    metric: 0,
                    seqno: 1,
                },
                RouteEntry {
                    destination: "66".repeat(32),
                    metric: 0,
                    seqno,
                },
            ],
            signature: vec![0u8; 64],
        };
        assert!(encode_route_update(&update(2147483647)).is_ok());
        assert!(encode_route_update(&update(2147483648)).is_err());
        assert!(encode_route_update(&update(0)).is_err());
        // Decode refuses the whole frame, extremes included:
        // nothing wraps or truncates back into range (2^32 + 1
        // would read as 1 through a 32-bit truncation, and the
        // CBOR u64 ceiling must stay a refusal, not a panic).
        for counter in [2147483648, 4294967297, u64::MAX as i128, 0, -1] {
            assert!(
                decode_beacon(&raw_signed_beacon_frame(&b, counter, T0)).is_err(),
                "beacon counter {counter} decoded"
            );
        }
        assert!(decode_beacon(&raw_signed_beacon_frame(&b, 2147483647, T0)).is_ok());
        for seqno in [2147483648, 4294967297, u64::MAX as i128, 0, -1] {
            assert!(
                crate::decode_route_update(&raw_signed_route_frame(
                    &b,
                    vec![(&c.node_id, 0, 1), (&"66".repeat(32), 0, seqno)],
                ))
                .is_err(),
                "route seqno {seqno} decoded"
            );
        }
        assert!(crate::decode_route_update(&raw_signed_route_frame(
            &b,
            vec![(&c.node_id, 0, 2147483647)],
        ))
        .is_ok());
        // The table entry point refuses on its own, finite and
        // retracted alike, and remembers no generation for the
        // refusal: the cap itself still wins afterwards, and an
        // over-cap retraction cannot remove the stored route.
        let own = "11".repeat(32);
        let hop = "bb".repeat(32);
        let dest = "dd".repeat(32);
        let mut table = RouteTable::new(
            own,
            ROUTE_EXPIRY_MS,
            MAX_ROUTES,
            MAX_SEEN_DESTINATIONS,
        );
        assert_eq!(
            table.update(&dest, &hop, 2147483648, 0, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(table.lookup(&dest, T0), None);
        assert_eq!(table.seen_seqno(&dest, T0), None);
        assert_eq!(
            table.update(&dest, &hop, 2147483647, 0, 256, T0),
            RouteUpdateOutcome::Accepted
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().seqno, 2147483647);
        assert_eq!(
            table.update(&dest, &hop, 2147483648, INFINITY_METRIC as i128, 256, T0),
            RouteUpdateOutcome::Rejected
        );
        assert_eq!(table.lookup(&dest, T0).unwrap().seqno, 2147483647);
    }

    #[test]
    fn bump_own_seqno_saturates_at_int32_cap() {
        let mut table = RouteTable::new(
            "11".repeat(32),
            ROUTE_EXPIRY_MS,
            MAX_ROUTES,
            MAX_SEEN_DESTINATIONS,
        );
        table.own_seqno = 2147483646;
        assert_eq!(table.bump_own_seqno(), 2147483647);
        // Saturates, never wraps to a negative or over-cap
        // generation every peer would drop whole-frame.
        assert_eq!(table.bump_own_seqno(), 2147483647);
        assert_eq!(table.bump_own_seqno(), 2147483647);
        assert_eq!(table.own_seqno(), 2147483647);
        // The documented way out works: a new identity is a new
        // origin, so its generations start at 1 again instead of
        // inheriting the spent cap.
        table.reidentify("22".repeat(32));
        assert_eq!(table.own_seqno(), 1);
        assert_eq!(table.bump_own_seqno(), 2);
    }

    #[test]
    fn etx_link_cost_from_beacon_reception() {
        assert_eq!(link_cost_for_quality(None), Some(LINK_COST));
        assert_eq!(link_cost_for_quality(Some(1.0)), Some(256));
        assert_eq!(link_cost_for_quality(Some(0.5)), Some(512));
        assert_eq!(link_cost_for_quality(Some(1.0 / 16.0)), Some(MAX_LINK_COST));
        assert_eq!(link_cost_for_quality(Some(0.0)), Some(MAX_LINK_COST));
        assert_eq!(link_cost_for_quality(Some(1.5)), None);
        assert_eq!(link_cost_for_quality(Some(-0.1)), None);
        // B's beacons 1 and 3 arrive, 2 is lost: ratio 2/3, so the
        // link costs ceil(256 / (2/3)) = 384 and the direct route
        // to B is stored at that metric, not 256.
        let (mut a, _, a_clock) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        b.send_beacon().unwrap();
        b.send_beacon().unwrap();
        b.send_beacon().unwrap();
        let beacons = drain(&b_frames);
        assert_eq!(a.receive(&beacons[0]), ReceiveStatus::Beacon);
        a_clock.set(T0 + 1_000); // past the 0.5 s accepted-beacon gap
        assert_eq!(a.receive(&beacons[2]), ReceiveStatus::Beacon);
        let quality = a.link_quality(&b.node_id).unwrap();
        assert!((quality - 2.0 / 3.0).abs() < 1e-9);
        a.receive(&signed_route_frame(&b, vec![(&b.node_id.clone(), 0, 1)]));
        assert_eq!(a.route_to(&b.node_id).unwrap().metric, 384);
    }

    #[test]
    fn directed_routed_send_flood_fallbacks() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let c = plain_node("C", 3);
        let x = plain_node("X", 8);
        beacon_to(&mut b, &b_frames, &mut a);
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 1)]));
        drain(&a_frames);
        type Directed = Rc<RefCell<Vec<(String, Vec<u8>)>>>;
        let directed: Directed = Rc::new(RefCell::new(Vec::new()));
        let captured = directed.clone();
        a.transmit_to = Some(Box::new(move |target, frame| {
            captured
                .borrow_mut()
                .push((target.to_string(), frame.to_vec()));
            true
        }));
        // Routed unicast goes directed to the next hop only.
        a.send_text(&c.node_id, "routed", Encryption::Plain)
            .unwrap();
        assert_eq!(directed.borrow().len(), 1);
        assert_eq!(directed.borrow()[0].0, b.node_id);
        assert!(drain(&a_frames).is_empty());
        assert!(a.pending().is_empty());
        // Broadcast/SOS still floods, never directed.
        a.send_sos("help").unwrap();
        assert_eq!(directed.borrow().len(), 1);
        assert_eq!(drain(&a_frames).len(), 1);
        // No route: floods.
        a.send_text(&x.node_id, "unknown", Encryption::Plain)
            .unwrap();
        assert_eq!(directed.borrow().len(), 1);
        assert_eq!(drain(&a_frames).len(), 1);
        // Directed refused: floods as fallback.
        let captured = directed.clone();
        a.transmit_to = Some(Box::new(move |target, frame| {
            captured
                .borrow_mut()
                .push((target.to_string(), frame.to_vec()));
            false
        }));
        a.send_text(&c.node_id, "fallback", Encryption::Plain)
            .unwrap();
        assert_eq!(directed.borrow().len(), 2);
        assert_eq!(drain(&a_frames).len(), 1);
        assert!(a.pending().is_empty());
        // Directed refused and flood reaches nobody: the packet is
        // stored for store-and-forward, as before routing existed.
        a.transmit = Some(Box::new(|_| 0));
        a.send_text(&c.node_id, "queued", Encryption::Plain)
            .unwrap();
        assert_eq!(a.pending().len(), 1);
        // No directed callback at all: floods.
        let captured = a_frames.clone();
        a.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        a.transmit_to = None;
        a.send_text(&c.node_id, "plain flood", Encryption::Plain)
            .unwrap();
        assert_eq!(drain(&a_frames).len(), 1);
    }

    #[test]
    fn relay_routes_directed_failed_directed_floods_with_remaining_ttl() {
        // A originates to C; R relays with a route to C via N.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut r, r_frames, _) = capturing_node("R", 6);
        let (mut n, n_frames, _) = capturing_node("N", 7);
        let c = plain_node("C", 3);
        beacon_to(&mut n, &n_frames, &mut r);
        r.receive(&signed_route_frame(&n, vec![(&c.node_id, 0, 1)]));
        drain(&r_frames);
        type Directed = Rc<RefCell<Vec<(String, Vec<u8>)>>>;
        let directed: Directed = Rc::new(RefCell::new(Vec::new()));
        let captured = directed.clone();
        r.transmit_to = Some(Box::new(move |target, frame| {
            captured
                .borrow_mut()
                .push((target.to_string(), frame.to_vec()));
            true
        }));
        a.send_text(&c.node_id, "via R", Encryption::Plain).unwrap();
        let frame = drain(&a_frames).remove(0);
        assert_eq!(r.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(directed.borrow().len(), 1);
        assert_eq!(directed.borrow()[0].0, n.node_id);
        assert_eq!(
            Packet::from_bytes(&directed.borrow()[0].1).unwrap().ttl,
            DEFAULT_TTL - 1
        );
        assert!(drain(&r_frames).is_empty());
        // The next packet arrives with TTL 3 and the directed send
        // is refused: the flood fallback carries the honest
        // remaining TTL — the relayed copy at TTL 2, proof
        // advanced, never restarted to 5 (the hash chain makes a
        // restart unforgeable) — and the copy coming back is a
        // duplicate.
        let captured = directed.clone();
        r.transmit_to = Some(Box::new(move |target, frame| {
            captured
                .borrow_mut()
                .push((target.to_string(), frame.to_vec()));
            false
        }));
        a.send_text(&c.node_id, "detour", Encryption::Plain)
            .unwrap();
        let frame = drain(&a_frames).remove(0);
        assert_eq!(r.receive(&with_ttl(&frame, 3)), ReceiveStatus::Relayed);
        let flooded = drain(&r_frames);
        assert_eq!(flooded.len(), 1);
        let flooded_packet = Packet::from_bytes(&flooded[0]).unwrap();
        assert_eq!(flooded_packet.ttl, 2);
        assert!(flooded_packet.verify());
        assert_eq!(r.receive(&flooded[0]), ReceiveStatus::Duplicate);
    }
    // -- fragmentation, signed ACKs, retransmission (SPEC 6.5/6.6) --
    // Simulation only: frames are captured and handed to the next
    // node by the test, with the delivering neighbor named through
    // receive_from; no radio is involved.

    #[test]
    fn reliable_long_text_fragments_acks_and_delivers() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let text = long_text();
        let (packet, result) = a
            .send_text_reliable(&b.node_id.clone(), &text, Encryption::Plain, reliable_now())
            .unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 1);
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        for (index, frame) in fragments.iter().enumerate() {
            assert!(frame.len() <= MAX_FRAGMENT_BYTES);
            let fragment = decode_fragment(frame).unwrap();
            assert_eq!(fragment.packet_id, packet.packet_id);
            assert_eq!(fragment.index, index as i128);
            assert_eq!(fragment.total, total as i128);
            assert_eq!(fragment.destination.as_deref(), Some(b.node_id.as_str()));
            assert_eq!(fragment.ttl, Some(DEFAULT_TTL));
        }
        // First fragment twice: the partial ACK is sent once, when
        // the bitmap changes — a duplicate triggers no repeat ACK.
        assert_eq!(
            b.receive_from(&fragments[0], Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        let mut ack_frames: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(ack_frames.len(), 1);
        assert_eq!(decode_ack(&ack_frames[0]).unwrap().received, vec![0]);
        assert_eq!(
            b.receive_from(&fragments[0], Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        assert!(drain_directed(&b_directed).is_empty());
        assert!(drain(&b_frames).is_empty());
        // The rest: partial ACKs, then delivery and a complete ACK.
        let mut status = ReceiveStatus::Fragment;
        for frame in &fragments[1..] {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
            ack_frames.extend(drain_directed(&b_directed).into_iter().map(|(_, f)| f));
        }
        assert_eq!(status, ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        assert_eq!(ack_frames.len(), total);
        let complete = decode_ack(ack_frames.last().unwrap()).unwrap();
        assert!(complete.is_complete());
        assert!(complete.verify(&b.node_id));
        // ACKs end at the origin: nothing is forwarded onward.
        for ack in &ack_frames {
            assert_eq!(
                a.receive_from(ack, Some(&b.node_id.clone())),
                ReceiveStatus::Ack
            );
        }
        assert!(drain(&a_frames).is_empty());
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        assert_eq!(result.fragments_sent, total);
        assert!(result.missing.is_empty());
        assert!(!result.stored);
        assert_eq!(a.poll_reliable(&packet.packet_id), None);
    }

    #[test]
    fn selective_retransmission_resends_only_missing() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let (packet, _) = a
            .send_text_reliable(
                &b.node_id.clone(),
                &long_text(),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        // Fragment 2 is lost; the partial ACKs say exactly that.
        for (index, frame) in fragments.iter().enumerate() {
            if index != 2 {
                assert_eq!(
                    b.receive_from(frame, Some(&a.node_id.clone())),
                    ReceiveStatus::Fragment
                );
            }
        }
        for (_, ack) in drain_directed(&b_directed) {
            a.receive_from(&ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 2);
        assert_eq!(result.missing, vec![2]);
        assert_eq!(result.fragments_sent, total + 1);
        let resent = drain(&a_frames);
        assert_eq!(resent.len(), 1);
        assert_eq!(decode_fragment(&resent[0]).unwrap().index, 2);
        assert_eq!(
            b.receive_from(&resent[0], Some(&a.node_id.clone())),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.inbox().len(), 1);
        for (_, ack) in drain_directed(&b_directed) {
            a.receive_from(&ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 2);
    }

    #[test]
    fn forged_ack_ignored_then_genuine_completes() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let x = plain_node("X", 9);
        // A long ACK wait: poll snapshots without resending.
        let options = ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 60_000,
        };
        let (packet, _) = a
            .send_text_reliable(&b.node_id.clone(), &long_text(), Encryption::Plain, options)
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len() as i128;
        let all: Vec<i128> = (0..total).collect();
        // Complete ACK signed by an attacker, complete ACK carrying
        // the destination's key with a garbage signature, and a
        // genuine-signed ACK with the wrong fragment count: none
        // of them confirms anything.
        let mut garbage =
            decode_ack(&signed_ack(&b, &packet.packet_id, total, all.clone(), 5)).unwrap();
        garbage.signature[0] ^= 0xff;
        for forged in [
            signed_ack(&x, &packet.packet_id, total, all.clone(), 5),
            crate::encode_ack(&garbage).unwrap(),
            signed_ack(&b, &packet.packet_id, total + 1, (0..=total).collect(), 5),
        ] {
            assert_eq!(
                a.receive_from(&forged, Some(&x.node_id.clone())),
                ReceiveStatus::Ack
            );
        }
        drain(&a_frames); // the attacker's own-key ACK is relayed, not eaten
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 1);
        assert_eq!(result.missing, (0..total as usize).collect::<Vec<_>>());
        // The genuine fragments and ACKs complete it.
        for frame in &fragments {
            b.receive_from(frame, Some(&a.node_id.clone()));
        }
        for (_, ack) in drain_directed(&b_directed) {
            a.receive_from(&ack, Some(&b.node_id.clone()));
        }
        assert!(a.poll_reliable(&packet.packet_id).unwrap().delivered);
    }

    #[test]
    fn poisoned_fragment_reset_ack_and_retransmission_delivers() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let text = long_text();
        let (packet, _) = a
            .send_text_reliable(&b.node_id.clone(), &text, Encryption::Plain, reliable_now())
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        // A forged fragment with the genuine id/index/total/TTL
        // wins slot 0 (CRC32 is not a MAC); the reassembled packet
        // then fails verification.
        let genuine0 = decode_fragment(&fragments[0]).unwrap();
        let poisoned = encode_fragment(&Fragment {
            chunk: vec![0xaa; genuine0.chunk.len()],
            ..genuine0
        })
        .unwrap();
        assert_eq!(
            b.receive_from(&poisoned, Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        let mut status = ReceiveStatus::Fragment;
        for frame in &fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Invalid);
        assert_eq!(b.inbox().len(), 0); // never delivered, never ACKed complete
        let ack_frames: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        let reset = decode_ack(ack_frames.last().unwrap()).unwrap();
        assert!(reset.received.is_empty());
        assert!(reset.verify(&b.node_id));
        assert!(ack_frames
            .iter()
            .all(|ack| !decode_ack(ack).unwrap().is_complete()));
        // Partials then the reset: confirmations clear, so the
        // next round resends every fragment, and that delivers.
        for ack in &ack_frames {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        let resent = drain(&a_frames);
        assert_eq!(resent.len(), total);
        let mut status = ReceiveStatus::Fragment;
        for frame in &resent {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        for (_, ack) in drain_directed(&b_directed) {
            a.receive_from(&ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.fragments_sent, 2 * total);
    }

    #[test]
    fn lost_reset_ack_union_of_partials_retransmits_all() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let text = long_text();
        let (packet, _) = a
            .send_text_reliable(&b.node_id.clone(), &text, Encryption::Plain, reliable_now())
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 2);
        // A forged fragment wins slot 0 (CRC32 is not a MAC), so
        // the destination partial-ACKs the poisoned reassembly as
        // it grows, then discards it on failed verification and
        // answers with an empty-bitmap reset.
        let genuine0 = decode_fragment(&fragments[0]).unwrap();
        let poisoned = encode_fragment(&Fragment {
            chunk: vec![0xaa; genuine0.chunk.len()],
            ..genuine0
        })
        .unwrap();
        assert_eq!(
            b.receive_from(&poisoned, Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        let mut status = ReceiveStatus::Fragment;
        for frame in &fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Invalid);
        assert_eq!(b.inbox().len(), 0);
        let ack_frames: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        let reset = decode_ack(ack_frames.last().unwrap()).unwrap();
        assert!(reset.received.is_empty());
        assert!(reset.verify(&b.node_id));
        assert!(ack_frames
            .iter()
            .all(|ack| !decode_ack(ack).unwrap().is_complete()));
        // The one reset ACK is lost on the air: only the partials
        // reach the sender, which still believes every fragment
        // but the last is held and resends just that one.
        for ack in &ack_frames[..ack_frames.len() - 1] {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 2);
        assert_eq!(result.missing, vec![total - 1]);
        let resent = drain(&a_frames);
        assert_eq!(resent.len(), 1);
        assert_eq!(
            decode_fragment(&resent[0]).unwrap().index,
            (total - 1) as i128
        );
        // The destination discarded the rest, so it now holds only
        // that fragment and partial-ACKs just it. The sender's
        // union of partials covers every index, but no single
        // complete ACK ever arrived and nothing was delivered.
        assert_eq!(
            b.receive_from(&resent[0], Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        assert_eq!(b.inbox().len(), 0);
        let partials: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(partials.len(), 1);
        let partial = decode_ack(&partials[0]).unwrap();
        assert_eq!(partial.received, vec![(total - 1) as i128]);
        assert!(!partial.is_complete());
        assert!(partial.verify(&b.node_id));
        a.receive_from(&partials[0], Some(&b.node_id.clone()));
        // With an attempt still in the budget the sender must not
        // give up on that stale union: the confirmations clear,
        // as the lost reset would have cleared them, and every
        // fragment goes out again as a normal attempt.
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert!(!result.stored);
        assert_eq!(result.attempts, 3);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        assert_eq!(result.fragments_sent, 2 * total + 1);
        assert!(a.pending().is_empty());
        let resent = drain(&a_frames);
        assert_eq!(resent.len(), total);
        let indices: Vec<i128> = resent
            .iter()
            .map(|frame| decode_fragment(frame).unwrap().index)
            .collect();
        assert_eq!(indices, (0..total as i128).collect::<Vec<_>>());
        // That full retransmission delivers for real, and only
        // the destination's complete ACK says so.
        let statuses: Vec<ReceiveStatus> = resent
            .iter()
            .map(|frame| b.receive_from(frame, Some(&a.node_id.clone())))
            .collect();
        assert!(statuses.contains(&ReceiveStatus::Delivered));
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        let ack_frames: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert!(ack_frames
            .iter()
            .any(|ack| decode_ack(ack).unwrap().is_complete()));
        for ack in &ack_frames {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 3);
        assert_eq!(result.fragments_sent, 2 * total + 1);
        assert!(result.missing.is_empty());
        assert!(!result.stored);
        assert_eq!(a.poll_reliable(&packet.packet_id), None);
    }

    #[test]
    fn duplicate_fragment_full_ack_exactly_once_delivery() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let (packet, _) = a
            .send_text_reliable(
                &b.node_id.clone(),
                &long_text(),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        let fragments = drain(&a_frames);
        for frame in &fragments {
            b.receive_from(frame, Some(&a.node_id.clone()));
        }
        let withheld: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(b.inbox().len(), 1);
        // The complete ACK was lost, so a fragment is resent: the
        // remembered completion answers with a full ACK and the
        // message is still delivered exactly once.
        assert_eq!(
            b.receive_from(&fragments[0], Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        let full: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(full.len(), 1);
        assert!(decode_ack(&full[0]).unwrap().is_complete());
        assert_eq!(b.inbox().len(), 1);
        for ack in withheld.iter().chain(full.iter()) {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        assert!(a.poll_reliable(&packet.packet_id).unwrap().delivered);
        // A different packet reusing the id, addressed here: its
        // chunk does not match the completed packet's, so it draws
        // no complete ACK — it starts its own reassembly.
        let genuine0 = decode_fragment(&fragments[0]).unwrap();
        let other = encode_fragment(&Fragment {
            chunk: vec![0xbb; genuine0.chunk.len()],
            ..genuine0
        })
        .unwrap();
        assert_eq!(
            b.receive_from(&other, Some(&a.node_id.clone())),
            ReceiveStatus::Fragment
        );
        let reply: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(reply.len(), 1);
        assert_eq!(decode_ack(&reply[0]).unwrap().received, vec![0]);
        assert_eq!(b.inbox().len(), 1);
    }

    #[test]
    fn ack_relay_breadcrumb_directed_and_flood_fallback() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        // The relay's frame cap makes it re-fragment what it
        // reassembled (SPEC 6.5); the destination ACKs back along
        // the return path.
        let relay_options = NodeOptions {
            max_frame_bytes: MAX_FRAGMENT_BYTES,
            ..NodeOptions::named("B")
        };
        let (mut b, b_frames, _) = capturing_node_with(relay_options, 2);
        let (b_directed, b_directed_ok) = directed_capture(&mut b);
        let (mut c, _, _) = capturing_node("C", 3);
        let (c_directed, _) = directed_capture(&mut c);
        let text = long_text();
        let (packet, _) = a
            .send_text_reliable(&c.node_id.clone(), &text, Encryption::Plain, reliable_now())
            .unwrap();
        let fragments = drain(&a_frames);
        let mut status = ReceiveStatus::Fragment;
        for frame in &fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Relayed);
        let relayed = drain(&b_frames);
        assert_eq!(relayed.len(), fragments.len());
        for frame in &relayed {
            assert!(frame.len() <= MAX_FRAGMENT_BYTES);
            let fragment = decode_fragment(frame).unwrap();
            assert_eq!(fragment.ttl, Some(DEFAULT_TTL - 1));
            assert_eq!(fragment.destination.as_deref(), Some(c.node_id.as_str()));
        }
        for frame in &relayed {
            c.receive_from(frame, Some(&b.node_id.clone()));
        }
        assert_eq!(c.inbox().len(), 1);
        assert_eq!(c.inbox()[0].text.as_deref(), Some(text.as_str()));
        let c_acks = drain_directed(&c_directed);
        assert!(!c_acks.is_empty());
        assert!(c_acks.iter().all(|(target, _)| target == &b.node_id));
        assert!(decode_ack(&c_acks.last().unwrap().1).unwrap().is_complete());
        // First ACK: forwarded directed along the breadcrumb to A,
        // TTL decremented, no flood.
        let mut forwarded_to_a: Vec<Vec<u8>> = Vec::new();
        b.receive_from(&c_acks[0].1, Some(&c.node_id.clone()));
        let directed = drain_directed(&b_directed);
        assert_eq!(directed.len(), 1);
        assert_eq!(directed[0].0, a.node_id);
        assert_eq!(decode_ack(&directed[0].1).unwrap().ttl, MAX_ACK_TTL - 1);
        assert!(drain(&b_frames).is_empty());
        forwarded_to_a.push(directed[0].1.clone());
        // Second ACK with the directed send refused: flood fallback.
        b_directed_ok.set(false);
        b.receive_from(&c_acks[1].1, Some(&c.node_id.clone()));
        drain_directed(&b_directed);
        let flooded = drain(&b_frames);
        assert_eq!(flooded.len(), 1);
        assert_eq!(decode_ack(&flooded[0]).unwrap().ttl, MAX_ACK_TTL - 1);
        forwarded_to_a.push(flooded[0].clone());
        // The rest directed again.
        b_directed_ok.set(true);
        for (_, ack) in &c_acks[2..] {
            b.receive_from(ack, Some(&c.node_id.clone()));
            for (target, frame) in drain_directed(&b_directed) {
                assert_eq!(target, a.node_id);
                forwarded_to_a.push(frame);
            }
        }
        for ack in &forwarded_to_a {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
    }

    #[test]
    fn ack_relay_without_breadcrumb_floods_and_forgery_cannot_poison_dedup() {
        let (mut relay, relay_frames, _) = capturing_node("R", 6);
        let (relay_directed, _) = directed_capture(&mut relay);
        let destination = plain_node("D", 4);
        let attacker = plain_node("X", 9);
        let packet_id = "00".repeat(16);
        let genuine = signed_ack(&destination, &packet_id, 6, vec![0, 1], MAX_ACK_TTL);
        // Garbage signature under the destination's key: dropped
        // unremembered, so it cannot eat the genuine ACK.
        let mut garbage = decode_ack(&genuine).unwrap();
        garbage.signature[0] ^= 0xff;
        assert_eq!(
            relay.receive(&crate::encode_ack(&garbage).unwrap()),
            ReceiveStatus::Ack
        );
        assert!(drain(&relay_frames).is_empty());
        // The attacker's own-key ACK is a different deduplication
        // entry: forwarded once, and it does not block the genuine
        // ACK either.
        let forged = signed_ack(&attacker, &packet_id, 6, vec![0, 1], MAX_ACK_TTL);
        relay.receive(&forged);
        assert_eq!(drain(&relay_frames).len(), 1);
        // No breadcrumb: the genuine ACK floods, TTL decremented.
        relay.receive(&genuine);
        let flooded = drain(&relay_frames);
        assert_eq!(flooded.len(), 1);
        assert_eq!(decode_ack(&flooded[0]).unwrap().ttl, MAX_ACK_TTL - 1);
        assert!(drain_directed(&relay_directed).is_empty());
        // The same ACK again is a duplicate; a TTL-1 ACK goes no
        // further.
        relay.receive(&genuine);
        assert!(drain(&relay_frames).is_empty());
        relay.receive(&signed_ack(&destination, &packet_id, 6, vec![0, 1, 2], 1));
        assert!(drain(&relay_frames).is_empty());
    }

    #[test]
    fn spent_ttl_ack_copy_does_not_block_the_healthy_forward() {
        // The ACK TTL is unsigned, so anyone who hears the genuine
        // ACK can re-emit its exact signed fields at TTL 1, and a
        // long path delivers such a copy honestly too. Remembering
        // it used to poison the seen set with a frame this relay
        // never emitted: the healthy copy read as a duplicate, so
        // the sender never learned of the delivery -- and for a
        // reset ACK (empty bitmap) never retransmitted everything.
        // Oracles are the relay's captured emissions, on both the
        // flood and the directed channel, and the sender's
        // observable reliable state. Actually forwarded stays seen.
        // Simulation only: frames are captured, no radio.
        fn signed_fields(ack: &Ack) -> (String, i128, Vec<u8>, Vec<u8>, Vec<u8>) {
            (
                ack.packet_id.clone(),
                ack.total,
                ack.bitmap.clone(),
                ack.signer_pubkey.clone(),
                ack.signature.clone(),
            )
        }
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let (mut c, _, _) = capturing_node("C", 3);
        let (c_directed, _) = directed_capture(&mut c);
        let waiting = ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 60_000,
        };
        // A real reliable send, really delivered at C; only C's
        // complete ACK is carried onward, the partials are lost.
        // B never saw the fragments, so it has no breadcrumb and
        // a forwarded ACK floods.
        let (packet, _) = a
            .send_text_reliable(&c.node_id.clone(), &long_text(), Encryption::Plain, waiting)
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        for frame in &fragments {
            c.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(c.inbox().len(), 1);
        let healthy = drain_directed(&c_directed).pop().unwrap().1;
        let genuine = decode_ack(&healthy).unwrap();
        assert!(genuine.is_complete());
        assert_eq!(genuine.ttl, MAX_ACK_TTL);
        // The exact signed fields at TTL 1: still genuine, since
        // the signature does not cover the TTL.
        let mut spent = genuine.clone();
        spent.ttl = 1;
        let spent_frame = crate::encode_ack(&spent).unwrap();
        let spent = decode_ack(&spent_frame).unwrap();
        assert_eq!(signed_fields(&spent), signed_fields(&genuine));
        assert!(spent.verify_signer());
        // Spent copy first: no emission at all, and the sender
        // still confirms nothing.
        assert_eq!(b.receive(&spent_frame), ReceiveStatus::Ack);
        assert!(drain(&b_frames).is_empty());
        assert!(drain_directed(&b_directed).is_empty());
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        // The healthy copy behind it forwards exactly once, one
        // hop spent, signed fields untouched, and the sender
        // confirms delivery from that emission alone.
        assert_eq!(b.receive(&healthy), ReceiveStatus::Ack);
        let forwarded = drain(&b_frames);
        assert_eq!(forwarded.len(), 1);
        assert!(drain_directed(&b_directed).is_empty());
        let relayed = decode_ack(&forwarded[0]).unwrap();
        assert_eq!(relayed.ttl, MAX_ACK_TTL - 1);
        assert_eq!(signed_fields(&relayed), signed_fields(&genuine));
        a.receive_from(&forwarded[0], Some(&b.node_id.clone()));
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        // Actually forwarded is still seen: no second emission.
        b.receive(&healthy);
        assert!(drain(&b_frames).is_empty());
        assert!(drain_directed(&b_directed).is_empty());

        // The reset mirror: an empty bitmap is a different seen
        // key, and the same poisoning would leave the sender
        // believing a partial bitmap the destination discarded.
        let (packet, _) = a
            .send_text_reliable(
                &c.node_id.clone(),
                &format!("{} Again.", long_text()),
                Encryption::Plain,
                waiting,
            )
            .unwrap();
        let total = drain(&a_frames).len();
        assert!(total > 1);
        a.receive(&signed_ack(
            &c,
            &packet.packet_id,
            total as i128,
            vec![0],
            MAX_ACK_TTL,
        ));
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert_eq!(result.missing, (1..total).collect::<Vec<_>>());
        let reset = signed_ack(&c, &packet.packet_id, total as i128, vec![], MAX_ACK_TTL);
        let mut spent = decode_ack(&reset).unwrap();
        assert!(spent.received.is_empty());
        spent.ttl = 1;
        b.receive(&crate::encode_ack(&spent).unwrap());
        assert!(drain(&b_frames).is_empty());
        assert!(drain_directed(&b_directed).is_empty());
        b.receive(&reset);
        let forwarded = drain(&b_frames);
        assert_eq!(forwarded.len(), 1);
        a.receive_from(&forwarded[0], Some(&b.node_id.clone()));
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        // The reset landed: every confirmation is cleared, so the
        // next round retransmits every fragment.
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        b.receive(&reset);
        assert!(drain(&b_frames).is_empty());
        assert!(drain_directed(&b_directed).is_empty());
    }

    #[test]
    fn reliable_give_up_stores_packet_and_reports_missing() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let (packet, _) = a
            .send_text_reliable(
                &b.node_id.clone(),
                &long_text(),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        // Only fragment 0 is ever confirmed.
        b.receive_from(&fragments[0], Some(&a.node_id.clone()));
        for (_, ack) in drain_directed(&b_directed) {
            a.receive_from(&ack, Some(&b.node_id.clone()));
        }
        for attempt in 2..=3 {
            let result = a.poll_reliable(&packet.packet_id).unwrap();
            assert!(!result.delivered);
            assert_eq!(result.attempts, attempt);
            assert_eq!(result.missing, (1..total).collect::<Vec<_>>());
            assert_eq!(drain(&a_frames).len(), total - 1);
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert!(result.stored);
        assert_eq!(result.attempts, 3);
        assert_eq!(result.fragments_sent, total + 2 * (total - 1));
        assert_eq!(result.missing, (1..total).collect::<Vec<_>>());
        assert!(result.note.contains("gave up after 3 attempts"));
        assert_eq!(a.pending().len(), 1);
        assert_eq!(a.pending()[0].packet.packet_id, packet.packet_id);
        assert_eq!(a.poll_reliable(&packet.packet_id), None);
    }

    #[test]
    fn short_packet_reliable_is_best_effort_and_origin_stops_acks() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let x = plain_node("X", 9);
        let (packet, result) = a
            .send_text_reliable(
                &b.node_id.clone(),
                "short",
                Encryption::Plain,
                ReliableOptions::default(),
            )
            .unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 0);
        assert!(result.note.contains("fits one frame"));
        let frames = drain(&a_frames);
        assert_eq!(frames.len(), 1);
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::Delivered);
        // An ACK for the best-effort packet ends at the origin...
        a.receive(&signed_ack(&b, &packet.packet_id, 1, vec![0], MAX_ACK_TTL));
        assert!(drain(&a_frames).is_empty());
        // ...but the same id signed by a different destination is
        // another origin's packet and is relayed, not eaten.
        a.receive(&signed_ack(&x, &packet.packet_id, 1, vec![0], MAX_ACK_TTL));
        assert_eq!(drain(&a_frames).len(), 1);
        // "*" is not a unicast destination: rejected before
        // anything is sent (broadcasts use `send_broadcast`).
        assert!(a
            .send_text_reliable("*", &long_text(), Encryption::Plain, reliable_now())
            .is_err());
        assert!(drain(&a_frames).is_empty());
    }

    #[test]
    fn routed_fragments_directed_with_per_fragment_flood_fallback() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let c = plain_node("C", 3);
        beacon_to(&mut b, &b_frames, &mut a);
        a.receive(&signed_route_frame(&b, vec![(&c.node_id, 0, 1)]));
        drain(&a_frames);
        let (a_directed, a_directed_ok) = directed_capture(&mut a);
        let (_, result) = a
            .send_text_reliable(
                &c.node_id.clone(),
                &long_text(),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        let directed = drain_directed(&a_directed);
        assert_eq!(directed.len(), result.missing.len());
        assert!(directed.iter().all(|(target, _)| target == &b.node_id));
        assert!(directed
            .iter()
            .all(|(_, frame)| frame.len() <= MAX_FRAGMENT_BYTES && decode_fragment(frame).is_ok()));
        assert!(drain(&a_frames).is_empty());
        // Next hop refuses: every fragment falls back to flooding.
        a_directed_ok.set(false);
        let (_, result) = a
            .send_text_reliable(
                &c.node_id.clone(),
                &long_text(),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        assert_eq!(drain_directed(&a_directed).len(), result.missing.len());
        let flooded = drain(&a_frames);
        assert_eq!(flooded.len(), result.missing.len());
        // Flooded unchanged: same TTL version the directed send
        // carried (the originated DEFAULT_TTL here), never a
        // restarted version.
        assert!(flooded.iter().all(|frame| {
            decode_fragment(frame).map_or(false, |fragment| fragment.ttl == Some(DEFAULT_TTL))
        }));
    }

    #[test]
    fn ttl_zero_completion_neither_remembered_nor_acked() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let text = long_text();
        let packet = a
            .send_text(&b.node_id.clone(), &text, Encryption::Plain)
            .unwrap();
        drain(&a_frames);
        // The dead TTL-0 version completes first: dropped, not
        // remembered, and its completion is not ACKed (not even
        // with a reset).
        // The genuine TTL-0 copy: forwarded once per hop, proof
        // advanced to the last chain value before the commitment.
        let mut dead = packet.clone();
        while dead.ttl > 0 {
            dead = dead.forwarded();
        }
        let dead_fragments = fragment_bytes(
            &dead.to_cbor().unwrap(),
            &packet.packet_id,
            MAX_FRAGMENT_BYTES,
            Some(&b.node_id),
            Some(0),
        )
        .unwrap();
        let mut status = ReceiveStatus::Fragment;
        for frame in &dead_fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Dropped);
        assert_eq!(b.inbox().len(), 0);
        // Partial ACKs for held bytes may have gone out while the
        // dead version was arriving, but no complete ACK and no
        // reset answers its completion.
        for (_, ack) in drain_directed(&b_directed) {
            let ack = decode_ack(&ack).unwrap();
            assert!(!ack.is_complete());
            assert!(!ack.received.is_empty());
        }
        assert!(drain(&b_frames).is_empty());
        // The live version still delivers and is ACKed complete.
        let live_fragments = fragment_bytes(
            &packet.to_cbor().unwrap(),
            &packet.packet_id,
            MAX_FRAGMENT_BYTES,
            Some(&b.node_id),
            Some(DEFAULT_TTL),
        )
        .unwrap();
        let mut status = ReceiveStatus::Fragment;
        for frame in &live_fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        let acks = drain_directed(&b_directed);
        assert!(decode_ack(&acks.last().unwrap().1).unwrap().is_complete());
    }

    #[test]
    fn rate_limited_completion_gets_reset_not_complete_ack() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        // Spend A's whole per-origin budget at B.
        for i in 0..RATE_LIMIT_PACKETS {
            a.send_text(&b.node_id.clone(), &format!("msg {i}"), Encryption::Plain)
                .unwrap();
        }
        for frame in drain(&a_frames) {
            assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        }
        // The long packet verifies but the router drops it: a
        // reset, never a complete ACK for an undelivered message.
        let (packet, _) = a
            .send_text_reliable(
                &b.node_id.clone(),
                &long_text(),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        let fragments = drain(&a_frames);
        let mut status = ReceiveStatus::Fragment;
        for frame in &fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::RateLimited);
        assert_eq!(b.inbox().len(), RATE_LIMIT_PACKETS);
        let ack_frames: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert!(ack_frames
            .iter()
            .all(|ack| !decode_ack(ack).unwrap().is_complete()));
        assert!(decode_ack(ack_frames.last().unwrap())
            .unwrap()
            .received
            .is_empty());
        for ack in &ack_frames {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.missing.len(), fragments.len());
    }

    #[test]
    fn max_tracked_packets_is_a_constructor_option() {
        // Reliable sends tracked at once were hardcoded at the
        // ACK tracker's default (64) in every node: a deployment
        // sending many long messages at once could not raise it,
        // and a small-memory one could not shrink it.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.max_tracked_packets(), MAX_TRACKED_PACKETS);
        assert_eq!(defaults.max_tracked_packets(), 64);
        let error = MeshNode::from_seeds(
            NodeOptions {
                max_tracked_packets: 0,
                ..NodeOptions::named("bad")
            },
            seed(9),
            seed(109),
        )
        .err()
        .expect("invalid max_tracked_packets must be rejected");
        assert_eq!(
            error.to_string(),
            "max_tracked_packets must be a positive integer"
        );
        // A one-slot tracker is enforced: the second reliable
        // send evicts the first, whose packet is queued for
        // store-and-forward instead of silently dropped.
        let options = NodeOptions {
            max_tracked_packets: 1,
            ..NodeOptions::named("A")
        };
        let (mut a, a_frames, _) = capturing_node_with(options, 1);
        let b = plain_node("B", 2);
        assert_eq!(a.max_tracked_packets(), 1);
        let (first, _) = a
            .send_text_reliable(&b.node_id, &long_text(), Encryption::Plain, reliable_now())
            .unwrap();
        drain(&a_frames);
        assert_eq!(a.ack_tracker.len(), 1);
        assert!(a.pending().is_empty());
        let (second, _) = a
            .send_text_reliable(
                &b.node_id,
                &format!("{} again", long_text()),
                Encryption::Plain,
                reliable_now(),
            )
            .unwrap();
        drain(&a_frames);
        assert_eq!(a.ack_tracker.len(), 1);
        assert_eq!(a.ack_tracker[0].packet.packet_id, second.packet_id);
        assert_eq!(a.pending().len(), 1);
        assert_eq!(a.pending()[0].packet.packet_id, first.packet_id);
    }

    #[test]
    fn max_seen_packets_is_a_constructor_option() {
        // The deduplication table cap was hardcoded at 10,000
        // (origin, packet_id) pairs in every node: a busy
        // deployment could not raise it, and a small-memory one
        // could not shrink it.
        let defaults = plain_node("defaults", 9);
        assert_eq!(defaults.max_seen_packets(), MAX_SEEN_PACKETS);
        assert_eq!(defaults.max_seen_packets(), 10_000);
        let error = MeshNode::from_seeds(
            NodeOptions {
                max_seen_packets: 0,
                ..NodeOptions::named("bad")
            },
            seed(9),
            seed(109),
        )
        .err()
        .expect("invalid max_seen_packets must be rejected");
        assert_eq!(
            error.to_string(),
            "max_seen_packets must be a positive integer"
        );
        // A two-slot table is enforced: the third distinct
        // packet evicts the first, whose copy is then processed
        // again instead of reading as a duplicate.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let options = NodeOptions {
            max_seen_packets: 2,
            ..NodeOptions::named("B")
        };
        let (mut b, _b_frames, _) = capturing_node_with(options, 2);
        assert_eq!(b.max_seen_packets(), 2);
        for text in ["one", "two", "three"] {
            a.send_text(&b.node_id.clone(), text, Encryption::Auto)
                .unwrap();
        }
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::Delivered);
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::Duplicate);
        assert_eq!(b.receive(&frames[1]), ReceiveStatus::Delivered);
        assert_eq!(b.receive(&frames[2]), ReceiveStatus::Delivered);
        assert_eq!(b.seen.len(), 2);
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::Delivered);
        assert_eq!(b.seen.len(), 2);
        assert_eq!(b.inbox().len(), 4);
    }

    #[test]
    fn ack_tables_are_bounded() {
        let mut node = plain_node("N", 5);
        let destination = "ab".repeat(32);
        for i in 0..300 {
            node.remember_breadcrumb(&format!("{i:032x}"), &destination, "neighbor");
            node.remember_completed(&format!("{i:032x}"), 1, &[vec![1]]);
            node.remember_last_ack(&format!("{i:032x}"), 1, BTreeSet::from([0]));
        }
        assert_eq!(node.ack_breadcrumbs.len(), MAX_ACK_BREADCRUMBS);
        assert_eq!(node.completed_fragments.len(), MAX_COMPLETED_FRAGMENTS);
        assert_eq!(node.last_ack_sent.len(), MAX_LAST_ACK_SENT);
        for i in 0..1_100 {
            node.remember_seen_ack((format!("{i:032x}"), 1, vec![1], vec![2; 32]), MAX_ACK_TTL);
            node.note_sent(&format!("{i:032x}"), &destination);
        }
        assert_eq!(node.seen_acks.len(), MAX_SEEN_ACKS);
        assert_eq!(node.sent_packet_ids.len(), MAX_SENT_PACKETS);
        // The tracker is bounded too: the 65th reliable send evicts
        // the oldest, whose packet is queued for store-and-forward.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let b = plain_node("B", 2);
        for _ in 0..=MAX_TRACKED_PACKETS {
            a.send_text_reliable(&b.node_id, &long_text(), Encryption::Plain, reliable_now())
                .unwrap();
            drain(&a_frames);
        }
        assert_eq!(a.ack_tracker.len(), MAX_TRACKED_PACKETS);
        assert_eq!(a.pending().len(), 1);
    }
    #[test]
    fn long_broadcast_fragments_and_relays_under_frame_cap() {
        let options = |name: &str| NodeOptions {
            max_frame_bytes: MAX_FRAGMENT_BYTES,
            ..NodeOptions::named(name)
        };
        let (mut a, a_frames, _) = capturing_node_with(options("A"), 1);
        let (mut b, b_frames, _) = capturing_node_with(options("B"), 2);
        let mut c = plain_node("C", 3);
        let text = long_text();
        a.send_sos(&text).unwrap();
        let fragments = drain(&a_frames);
        assert!(fragments.len() > 1);
        assert!(fragments.iter().all(|frame| {
            frame.len() <= MAX_FRAGMENT_BYTES
                && decode_fragment(frame).unwrap().destination.is_none()
        }));
        let mut status = ReceiveStatus::Fragment;
        for frame in &fragments {
            status = b.receive_from(frame, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Relayed);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        // The relay re-fragments the broadcast for the next hop; a
        // broadcast is never ACKed.
        let relayed = drain(&b_frames);
        assert_eq!(relayed.len(), fragments.len());
        let mut status = ReceiveStatus::Fragment;
        for frame in &relayed {
            status = c.receive_from(frame, Some(&b.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Relayed);
        assert_eq!(c.inbox()[0].text.as_deref(), Some(text.as_str()));
    }
    // -- key rotation and revocation (SPEC section 4.6) ---------------

    fn make_rotation(old: &MeshNode, new: &MeshNode) -> Rotation {
        make_rotation_at(old, new, T0)
    }

    fn make_rotation_at(old: &MeshNode, new: &MeshNode, now_ms: i64) -> Rotation {
        let mut announcement = Rotation {
            old_node_id: old.node_id.clone(),
            new_node_id: new.node_id.clone(),
            old_pubkey: old.signing_pubkey().to_vec(),
            new_pubkey: new.signing_pubkey().to_vec(),
            new_enc_pubkey: new.encryption_pubkey().to_vec(),
            timestamp_us: now_ms as i128 * 1000,
            ttl: MAX_KEY_FRAME_TTL,
            signature: vec![0u8; 64],
        };
        let signing_bytes = announcement.signing_bytes().unwrap();
        announcement.signature = old.identity.sign(&signing_bytes).to_vec();
        announcement
    }

    fn make_revocation(signer: &MeshNode, revoked: &MeshNode) -> Revocation {
        make_revocation_at(signer, revoked, T0)
    }

    fn make_revocation_at(signer: &MeshNode, revoked: &MeshNode, now_ms: i64) -> Revocation {
        let mut revocation = Revocation {
            node_id: revoked.node_id.clone(),
            pubkey: revoked.signing_pubkey().to_vec(),
            revoker_pubkey: signer.signing_pubkey().to_vec(),
            reason: "compromised".to_string(),
            timestamp_us: now_ms as i128 * 1000,
            ttl: MAX_KEY_FRAME_TTL,
            signature: vec![0u8; 64],
        };
        let signing_bytes = revocation.signing_bytes().unwrap();
        revocation.signature = signer.identity.sign(&signing_bytes).to_vec();
        revocation
    }

    // A plain signed TEXT packet from `from`, built by hand so a
    // test can sign with a key whose node would refuse to send
    // (revoked, or retired by rotation).
    fn signed_text_packet(from: &MeshNode, destination: &str, text: &str, id: u64) -> Vec<u8> {
        // Deterministic TTL-chain seed from the fixed id, as in
        // `signed_schema_packet`: a genuine packet_id commitment
        // with its seed as the TTL-5 proof.
        let ttl_seed = (id as u128).to_be_bytes();
        let mut packet = Packet {
            packet_type: "TEXT".to_string(),
            packet_id: ttl_chain_packet_id(&ttl_seed),
            origin: from.node_id.clone(),
            origin_pubkey: from.signing_pubkey().to_vec(),
            destination: destination.to_string(),
            ttl: DEFAULT_TTL,
            ttl_proof: ttl_seed.to_vec(),
            timestamp: micros_to_iso(T0 as i128 * 1000),
            payload: text_map(vec![
                ("encrypted", Value::Bool(false)),
                ("text", Value::Text(text.to_string())),
            ]),
            signature: None,
        };
        let signing_bytes = packet.signing_bytes().unwrap();
        packet.signature = Some(from.identity.sign(&signing_bytes).to_vec());
        packet.to_cbor().unwrap()
    }

    #[test]
    fn registry_rotation_first_wins_chain_future_and_forged() {
        let a = plain_node("A", 1);
        let b = plain_node("B", 2);
        let c = plain_node("C", 3);
        let mut registry = KeyRegistry::default();
        assert_eq!(
            registry.apply_rotation(&make_rotation(&a, &b), T0),
            RotationOutcome::Applied
        );
        assert_eq!(registry.resolve(&a.node_id), b.node_id);
        // First valid announcement wins: a second rotation for
        // the same old key is ignored, even if it is genuine.
        assert_eq!(
            registry.apply_rotation(&make_rotation(&a, &c), T0),
            RotationOutcome::Duplicate
        );
        assert_eq!(registry.resolve(&a.node_id), b.node_id);
        // Chains resolve to the current id; unknown ids and the
        // broadcast destination resolve to themselves.
        assert_eq!(
            registry.apply_rotation(&make_rotation(&b, &c), T0),
            RotationOutcome::Applied
        );
        assert_eq!(registry.resolve(&a.node_id), c.node_id);
        assert_eq!(registry.resolve("unknown-id"), "unknown-id");
        assert_eq!(registry.resolve(BROADCAST_DESTINATION), "*");
        // A forged announcement (garbage signature) is refused.
        let d = plain_node("D", 4);
        let e = plain_node("E", 5);
        let mut forged = make_rotation(&d, &e);
        forged.signature = vec![0u8; 64];
        assert_eq!(
            registry.apply_rotation(&forged, T0),
            RotationOutcome::BadSignature
        );
        assert_eq!(registry.resolve(&d.node_id), d.node_id);
        // A rotation to the same key is not a rotation.
        assert_eq!(
            registry.apply_rotation(&make_rotation(&d, &d), T0),
            RotationOutcome::BadSignature
        );
        // Dated an hour in the future: past the 5-minute skew
        // guard, refused. An old announcement stays valid.
        let future = make_rotation_at(&d, &e, T0 + 3_600_000);
        assert_eq!(
            registry.apply_rotation(&future, T0),
            RotationOutcome::FutureTimestamp
        );
        let old = make_rotation_at(&d, &e, T0 - 86_400_000);
        assert_eq!(registry.apply_rotation(&old, T0), RotationOutcome::Applied);
    }

    #[test]
    fn registry_revocation_rules_and_revoked_cannot_rotate() {
        let victim = plain_node("V", 1);
        let official = plain_node("O", 2);
        let stranger = plain_node("S", 3);
        let mut registry = KeyRegistry::default();
        // A stranger's revocation counts for nothing, however
        // valid its signature; an official's counts only under
        // the trust list.
        let by_stranger = make_revocation(&stranger, &victim);
        assert_eq!(
            registry.apply_revocation(&by_stranger, &[], T0),
            RevocationOutcome::UntrustedRevoker
        );
        let by_official = make_revocation(&official, &victim);
        assert_eq!(
            registry.apply_revocation(&by_official, &[], T0),
            RevocationOutcome::UntrustedRevoker
        );
        assert!(!registry.is_revoked(&victim.node_id));
        assert_eq!(
            registry.apply_revocation(&by_official, &[official.signing_pubkey()], T0),
            RevocationOutcome::Applied
        );
        assert!(registry.is_revoked(&victim.node_id));
        assert_eq!(
            registry.apply_revocation(&by_official, &[official.signing_pubkey()], T0),
            RevocationOutcome::Duplicate
        );
        // A revoked key cannot rotate away from its revocation.
        let fresh = plain_node("F", 4);
        assert_eq!(
            registry.apply_rotation(&make_rotation(&victim, &fresh), T0),
            RotationOutcome::RevokedOrigin
        );
        // A future-dated self-revocation is refused.
        let late = plain_node("L", 5);
        let future = make_revocation_at(&late, &late, T0 + 3_600_000);
        assert_eq!(
            registry.apply_revocation(&future, &[], T0),
            RevocationOutcome::FutureTimestamp
        );
        assert!(!registry.is_revoked(&late.node_id));
        // Rotating into a revoked id: the old id resolves to it,
        // so the old id counts as revoked too.
        let a = plain_node("A", 6);
        let b = plain_node("B", 7);
        assert_eq!(
            registry.apply_rotation(&make_rotation(&a, &b), T0),
            RotationOutcome::Applied
        );
        assert_eq!(
            registry.apply_revocation(&make_revocation(&b, &b), &[], T0),
            RevocationOutcome::Applied
        );
        assert!(registry.is_revoked(&a.node_id));
        assert!(registry.is_revoked(&b.node_id));
        // A local block is unsigned and this-node-only.
        let blocked = plain_node("X", 8);
        assert!(registry.revoke_local(&blocked.node_id, &"x".repeat(100)));
        assert!(!registry.revoke_local(&blocked.node_id, "again"));
        assert!(registry.is_revoked(&blocked.node_id));
        assert!(registry.revocation_for(&blocked.node_id).is_none());
        assert_eq!(registry.local_blocks[0].1.chars().count(), MAX_REASON_LEN);
    }

    #[test]
    fn registry_caps_evict_oldest_and_seen_sets_are_bounded() {
        let mut registry = KeyRegistry::new(2, 2);
        let olds: Vec<MeshNode> = (0..3)
            .map(|i| plain_node(&format!("N{i}"), 10 + i))
            .collect();
        for old in &olds {
            let new = plain_node("Y", 40);
            assert_eq!(
                registry.apply_rotation(&make_rotation(old, &new), T0),
                RotationOutcome::Applied
            );
        }
        // The first rotation was evicted: its old id no longer
        // resolves; the newest two still do.
        assert_eq!(registry.resolve(&olds[0].node_id), olds[0].node_id);
        assert_ne!(registry.resolve(&olds[1].node_id), olds[1].node_id);
        assert_ne!(registry.resolve(&olds[2].node_id), olds[2].node_id);
        let victims: Vec<MeshNode> = (0..3)
            .map(|i| plain_node(&format!("V{i}"), 20 + i))
            .collect();
        for victim in &victims {
            assert_eq!(
                registry.apply_revocation(&make_revocation(victim, victim), &[], T0),
                RevocationOutcome::Applied
            );
        }
        assert!(!registry.is_revoked(&victims[0].node_id));
        assert!(registry.is_revoked(&victims[2].node_id));
        // The flood seen-sets are bounded the same way.
        let mut node = plain_node("N", 30);
        for i in 0..300 {
            node.remember_seen_rotation((format!("{i:064x}"), "new".to_string()), MAX_KEY_FRAME_TTL);
            node.remember_seen_revocation(format!("{i:064x}"), MAX_KEY_FRAME_TTL);
        }
        assert_eq!(node.seen_rotations.len(), MAX_SEEN_ROTATIONS);
        assert_eq!(node.seen_revocations.len(), MAX_SEEN_REVOCATIONS);
    }

    #[test]
    fn node_rotate_identity_alias_e2ee_and_beacon_restart() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        beacon_to(&mut a, &a_frames, &mut b);
        beacon_to(&mut b, &b_frames, &mut a);
        assert_eq!(
            a.known_encryption_key(&b.node_id),
            Some(b.encryption_pubkey())
        );
        let old_b = b.node_id.clone();
        let announcement = b.rotate_identity().unwrap();
        assert_ne!(b.node_id, old_b);
        assert_eq!(b.node_id, announcement.new_node_id);
        assert_eq!(b.old_node_ids(), &[old_b.clone()]);
        assert_eq!(b.rotation_history().len(), 1);
        assert_eq!(b.resolve(&old_b), b.node_id);
        let frames = drain(&b_frames);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].len() <= MAX_ROTATION_BYTES);
        assert_eq!(frames[0], encode_rotation(&announcement).unwrap());
        // A learns the new address and the new encryption key
        // from the announcement itself — no beacon needed.
        assert_eq!(a.receive(&frames[0]), ReceiveStatus::Rotation);
        assert_eq!(a.resolve(&old_b), b.node_id);
        assert_eq!(a.known_encryption_key(&old_b), None);
        assert_eq!(
            a.known_encryption_key(&b.node_id),
            Some(b.encryption_pubkey())
        );
        // A message to the retired address is re-addressed to
        // the new one and still encrypted end to end, to the
        // new key.
        let packet = a
            .send_text(&old_b, "meet at the shelter", Encryption::Auto)
            .unwrap();
        assert_eq!(packet.destination, b.node_id);
        assert!(is_encrypted(&packet));
        let frame = drain(&a_frames).pop().unwrap();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("meet at the shelter"));
        // A packet that still carries the OLD destination — from
        // a peer that missed the announcement — is delivered
        // through the alias.
        let stale = signed_text_packet(&a, &old_b, "old address, still you?", 7);
        assert_eq!(b.receive(&stale), ReceiveStatus::Delivered);
        assert_eq!(b.inbox()[1].packet.destination, old_b);
        assert_eq!(
            b.inbox()[1].text.as_deref(),
            Some("old address, still you?")
        );
        // The beacon counter restarts at 1 under the new
        // identity, and A learns it as a neighbor from it.
        b.send_beacon().unwrap();
        let beacon_frame = drain(&b_frames).pop().unwrap();
        assert_eq!(decode_beacon(&beacon_frame).unwrap().counter, 1);
        assert_eq!(a.receive(&beacon_frame), ReceiveStatus::Beacon);
        assert!(a.neighbors().iter().any(|n| n.node_id == b.node_id));
        // And B still encrypts to A with the key it learned
        // before rotating.
        let reply = b
            .send_text(&a.node_id.clone(), "still me", Encryption::Auto)
            .unwrap();
        assert!(is_encrypted(&reply));
        assert_eq!(reply.origin, b.node_id);
        let frame = drain(&b_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(a.inbox()[0].text.as_deref(), Some("still me"));
    }

    #[test]
    fn rotation_floods_once_forged_does_not_block_genuine() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut c, c_frames, _) = capturing_node("C", 3);
        let old_a = a.node_id.clone();
        a.rotate_identity().unwrap();
        let genuine = drain(&a_frames).pop().unwrap();
        // A forged copy racing ahead — same old and new ids,
        // garbage signature — must not poison the seen set.
        let mut forged = decode_rotation(&genuine).unwrap();
        forged.signature = vec![0u8; 64];
        assert_eq!(
            b.receive(&encode_rotation(&forged).unwrap()),
            ReceiveStatus::Rotation
        );
        assert_eq!(b.resolve(&old_a), old_a);
        assert!(drain(&b_frames).is_empty());
        // The genuine frame still applies and floods onward once,
        // TTL decremented.
        assert_eq!(b.receive(&genuine), ReceiveStatus::Rotation);
        assert_eq!(b.resolve(&old_a), a.node_id);
        let forwarded = drain(&b_frames);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(
            decode_rotation(&forwarded[0]).unwrap().ttl,
            MAX_KEY_FRAME_TTL - 1
        );
        // A second copy is deduplicated, not re-flooded.
        assert_eq!(b.receive(&genuine), ReceiveStatus::Rotation);
        assert!(drain(&b_frames).is_empty());
        // The next hop forwards it again, one TTL poorer.
        assert_eq!(c.receive(&forwarded[0]), ReceiveStatus::Rotation);
        assert_eq!(c.resolve(&old_a), a.node_id);
        let forwarded = drain(&c_frames);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(
            decode_rotation(&forwarded[0]).unwrap().ttl,
            MAX_KEY_FRAME_TTL - 2
        );
        // A frame with TTL 1 is applied but not forwarded.
        let (mut d, d_frames, _) = capturing_node("D", 4);
        let mut last_hop = decode_rotation(&genuine).unwrap();
        last_hop.ttl = 1;
        assert_eq!(
            d.receive(&encode_rotation(&last_hop).unwrap()),
            ReceiveStatus::Rotation
        );
        assert_eq!(d.resolve(&old_a), a.node_id);
        assert!(drain(&d_frames).is_empty());
        // A second, different rotation for the same old key is
        // ignored at the node too (first valid wins).
        let x = plain_node("X", 5);
        let y = plain_node("Y", 6);
        let z = plain_node("Z", 7);
        let (mut n, n_frames, _) = capturing_node("N", 8);
        let first = encode_rotation(&make_rotation(&x, &y)).unwrap();
        let second = encode_rotation(&make_rotation(&x, &z)).unwrap();
        assert_eq!(n.receive(&first), ReceiveStatus::Rotation);
        assert_eq!(drain(&n_frames).len(), 1);
        assert_eq!(n.receive(&second), ReceiveStatus::Rotation);
        assert_eq!(n.resolve(&x.node_id), y.node_id);
        assert!(drain(&n_frames).is_empty());
    }

    #[test]
    fn revocation_drops_packets_beacons_routes_and_sender_stops() {
        let (mut a, _a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (mut c, c_frames, _) = capturing_node("C", 3);
        beacon_to(&mut b, &b_frames, &mut a);
        b.advertise_routes().unwrap();
        for frame in drain(&b_frames) {
            assert_eq!(a.receive(&frame), ReceiveStatus::RouteUpdate);
        }
        assert!(a.route_to(&b.node_id.clone()).is_some());
        let before = b
            .send_text(&a.node_id.clone(), "before revocation", Encryption::Auto)
            .unwrap();
        let frame = drain(&b_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(a.inbox().len(), 1);
        let _ = before;
        let revocation = b.revoke_self(&"x".repeat(100)).unwrap();
        assert_eq!(revocation.reason.chars().count(), MAX_REASON_LEN);
        assert!(b.is_revoked_self());
        let frame = drain(&b_frames).pop().unwrap();
        assert!(frame.len() <= MAX_REVOCATION_BYTES);
        // The revocation floods: C forwards it once, TTL poorer.
        assert_eq!(c.receive(&frame), ReceiveStatus::Revocation);
        let forwarded = drain(&c_frames);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(
            decode_revocation(&forwarded[0]).unwrap().ttl,
            MAX_KEY_FRAME_TTL - 1
        );
        // A drops B locally: neighbor, key and routes via B gone.
        assert_eq!(a.receive(&frame), ReceiveStatus::Revocation);
        assert!(a.is_revoked(&b.node_id));
        assert!(a.neighbors().is_empty());
        assert_eq!(a.known_encryption_key(&b.node_id), None);
        assert!(a.route_to(&b.node_id.clone()).is_none());
        // B cannot send anymore — not text, beacon, routes, SOS,
        // a rotation, or a second revocation.
        assert!(b.send_text(&a.node_id, "after", Encryption::Auto).is_err());
        assert!(b.send_beacon().is_err());
        assert!(b.advertise_routes().is_err());
        assert!(b.send_sos("after").is_err());
        assert!(b.rotate_identity().is_err());
        assert!(b.revoke_self("again").is_err());
        // A packet signed with B's key after the revocation is
        // dropped on arrival: not delivered, not relayed.
        let after = signed_text_packet(&b, &a.node_id, "I am still here", 9);
        assert_eq!(a.receive(&after), ReceiveStatus::Revoked);
        assert_eq!(a.inbox().len(), 1);
        // A fresh beacon from the revoked key is ignored, not
        // re-accepted as a neighbor.
        let mut beacon = Beacon {
            node_id: b.node_id.clone(),
            signing_pubkey: b.signing_pubkey().to_vec(),
            encryption_pubkey: b.encryption_pubkey().to_vec(),
            counter: 99,
            timestamp_us: T0 as i128 * 1000,
            name: "B".to_string(),
            signature: vec![0u8; 64],
        };
        let signing_bytes = beacon.signing_bytes().unwrap();
        beacon.signature = b.identity.sign(&signing_bytes).to_vec();
        assert_eq!(
            a.receive(&encode_beacon(&beacon).unwrap()),
            ReceiveStatus::Beacon
        );
        assert!(a.neighbors().is_empty());
    }

    #[test]
    fn forged_and_untrusted_revocation_do_not_block_genuine() {
        let victim = plain_node("V", 1);
        let stranger = plain_node("S", 2);
        let (mut n, n_frames, _) = capturing_node("N", 3);
        let genuine = make_revocation(&victim, &victim);
        // Forged first (the revoked node_id is public, so anyone
        // can pre-poison a naive seen set), then an untrusted
        // revoker's genuine signature: neither blocks the real
        // revocation of the compromised key.
        let mut forged = genuine.clone();
        forged.signature = vec![0u8; 64];
        assert_eq!(
            n.receive(&encode_revocation(&forged).unwrap()),
            ReceiveStatus::Revocation
        );
        assert!(!n.is_revoked(&victim.node_id));
        assert!(drain(&n_frames).is_empty());
        let untrusted = make_revocation(&stranger, &victim);
        assert_eq!(
            n.receive(&encode_revocation(&untrusted).unwrap()),
            ReceiveStatus::Revocation
        );
        assert!(!n.is_revoked(&victim.node_id));
        assert!(drain(&n_frames).is_empty());
        assert_eq!(
            n.receive(&encode_revocation(&genuine).unwrap()),
            ReceiveStatus::Revocation
        );
        assert!(n.is_revoked(&victim.node_id));
        assert_eq!(drain(&n_frames).len(), 1);
    }

    #[test]
    fn official_trust_moves_on_rotation_and_official_revocation_applies() {
        let (mut official, official_frames, _) = capturing_node("O", 1);
        let (mut a, _a_frames, _) = capturing_node("A", 2);
        let victim = plain_node("V", 3);
        let old_official_key = official.signing_pubkey();
        a.trust_official_key(old_official_key);
        official.rotate_identity().unwrap();
        let frame = drain(&official_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Rotation);
        // Trust moved with the rotation: the old official key
        // stops being official, the new one takes over.
        assert!(!a.is_trusted_official(&old_official_key));
        assert!(a.is_trusted_official(&official.signing_pubkey()));
        // The victim's packet is delivered before the revocation.
        let packet = signed_text_packet(&victim, &a.node_id, "hello", 11);
        assert_eq!(a.receive(&packet), ReceiveStatus::Delivered);
        // The rotated official key revokes the victim; A applies
        // it because the signer is trusted there.
        official
            .revoke_other(victim.signing_pubkey(), "abuse")
            .unwrap();
        let frame = drain(&official_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Revocation);
        assert!(a.is_revoked(&victim.node_id));
        let packet = signed_text_packet(&victim, &a.node_id, "hello again", 12);
        assert_eq!(a.receive(&packet), ReceiveStatus::Revoked);
        assert_eq!(a.inbox().len(), 1);
    }

    #[test]
    fn official_revocation_of_self_stops_sending_stranger_does_not() {
        let (mut official, official_frames, _) = capturing_node("O", 1);
        let (mut stranger, stranger_frames, _) = capturing_node("S", 2);
        let (mut a, _a_frames, _) = capturing_node("A", 3);
        a.trust_official_key(official.signing_pubkey());
        // A stranger revoking A counts for nothing at A.
        stranger.revoke_other(a.signing_pubkey(), "abuse").unwrap();
        let frame = drain(&stranger_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Revocation);
        assert!(!a.is_revoked_self());
        assert!(a
            .send_text(&stranger.node_id.clone(), "still here", Encryption::Plain)
            .is_ok());
        // The trusted official revoking A stops A from sending.
        official.revoke_other(a.signing_pubkey(), "abuse").unwrap();
        let frame = drain(&official_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Revocation);
        assert!(a.is_revoked_self());
        assert!(a
            .send_text(&stranger.node_id, "after", Encryption::Plain)
            .is_err());
        assert!(a.send_beacon().is_err());
        assert!(a.rotate_identity().is_err());
    }

    #[test]
    fn local_revoke_blocks_packets_neighbor_and_routes() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        beacon_to(&mut b, &b_frames, &mut a);
        b.advertise_routes().unwrap();
        for frame in drain(&b_frames) {
            assert_eq!(a.receive(&frame), ReceiveStatus::RouteUpdate);
        }
        assert!(a.route_to(&b.node_id.clone()).is_some());
        b.send_text(&a.node_id.clone(), "hello", Encryption::Auto)
            .unwrap();
        let frame = drain(&b_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Delivered);
        drain(&a_frames); // A's triggered route update, not delivered
        assert!(a.revoke_local(&b.node_id.clone(), "spam"));
        assert!(!a.revoke_local(&b.node_id.clone(), "spam"));
        // A local decision broadcasts nothing.
        assert!(drain(&a_frames).is_empty());
        assert!(a.neighbors().is_empty());
        assert_eq!(a.known_encryption_key(&b.node_id), None);
        assert!(a.route_to(&b.node_id.clone()).is_none());
        b.send_text(&a.node_id.clone(), "hello again", Encryption::Auto)
            .unwrap();
        let frame = drain(&b_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Revoked);
        assert_eq!(a.inbox().len(), 1);
    }

    #[test]
    fn contact_keys_capped_neighbors_survive_rotation_flood() {
        // A rotation announcement carries the new X25519 key for
        // a node that may never have been a neighbor here, and
        // that key has no expiry: the table is capped, least
        // recently learned-or-used first, and a current beacon
        // neighbor's key is never the victim while a
        // rotation-only key can go.
        assert_eq!(MAX_CONTACT_KEYS, 1_024);
        let options = NodeOptions {
            max_contact_keys: 3,
            ..NodeOptions::named("N")
        };
        let (mut node, node_frames, _) = capturing_node_with(options, 1);
        let (mut neighbor, neighbor_frames, _) = capturing_node("B", 2);
        beacon_to(&mut neighbor, &neighbor_frames, &mut node);
        assert!(node.known_encryption_key(&neighbor.node_id).is_some());
        let mut rotated = Vec::new();
        for i in 0..5u8 {
            let old = plain_node("X", 10 + i);
            let new = plain_node("Y", 20 + i);
            let frame = encode_rotation(&make_rotation(&old, &new)).unwrap();
            assert_eq!(node.receive(&frame), ReceiveStatus::Rotation);
            drain(&node_frames);
            rotated.push(new);
        }
        assert_eq!(node.contact_keys.len(), 3);
        assert!(node.known_encryption_key(&neighbor.node_id).is_some());
        let known: Vec<bool> = rotated
            .iter()
            .map(|new| node.known_encryption_key(&new.node_id).is_some())
            .collect();
        assert_eq!(known, vec![false, false, false, true, true]);
        // Writing to a distant contact refreshes its place: the
        // next rotation forgets the now-oldest rotation-only
        // key, not it.
        let packet = node
            .send_text(
                &rotated[3].node_id.clone(),
                "still encrypted?",
                Encryption::Auto,
            )
            .unwrap();
        assert!(is_encrypted(&packet));
        drain(&node_frames);
        let old = plain_node("X", 30);
        let new = plain_node("Y", 31);
        let frame = encode_rotation(&make_rotation(&old, &new)).unwrap();
        assert_eq!(node.receive(&frame), ReceiveStatus::Rotation);
        assert!(node.known_encryption_key(&rotated[3].node_id).is_some());
        assert!(node.known_encryption_key(&rotated[4].node_id).is_none());
        assert!(node.known_encryption_key(&neighbor.node_id).is_some());
        let bad = NodeOptions {
            max_contact_keys: 0,
            ..NodeOptions::named("C")
        };
        assert!(MeshNode::from_seeds(bad, seed(9), seed(109)).is_err());
    }

    #[test]
    fn own_rotation_route_table_ignores_retired_address() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        beacon_to(&mut a, &a_frames, &mut b);
        beacon_to(&mut b, &b_frames, &mut a);
        let old_b = b.node_id.clone();
        b.rotate_identity().unwrap();
        let frame = drain(&b_frames).pop().unwrap();
        assert_eq!(a.receive(&frame), ReceiveStatus::Rotation);
        // Updates about the retired (or current) own address are
        // self-routes and never stored.
        for destination in [&old_b, &b.node_id.clone()] {
            let update = signed_route_frame(&a, vec![(destination, 0, 7)]);
            assert_eq!(b.receive(&update), ReceiveStatus::RouteUpdate);
        }
        assert!(b
            .routes()
            .iter()
            .all(|route| route.destination != old_b && route.destination != b.node_id));
        assert!(b.route_to(&old_b).is_none());
        // The full advertisement names the new address at metric
        // 0, never the retired one.
        b.advertise_routes().unwrap();
        let mut advertised = Vec::new();
        for frame in drain(&b_frames) {
            advertised.extend(frame_entries(&frame));
        }
        assert!(advertised
            .iter()
            .any(|(destination, metric, _)| destination == &b.node_id && *metric == 0));
        assert!(advertised
            .iter()
            .all(|(destination, _, _)| destination != &old_b));
    }

    // -- persistence (identity.rs, store.rs) -------------------------
    // Files live in a fresh temp directory per test and are
    // removed after; the cross-language file compatibility
    // (Python writes, Rust loads and vice versa) is proved in
    // tests/test_rs_interop.py.

    fn persistence_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rmp-rs-node-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn full_disk_does_not_crash_receive() {
        // The relay transmits first and queues afterwards, so a
        // store file that cannot be written must not turn a
        // handled packet into a crash or a loss: the receive
        // reports stored, the packet stays pending in memory, the
        // failure is surfaced by store_error(), and the next
        // successful save persists everything and clears it. The
        // unwritable directory is a regular file where the store's
        // parent should be, so the save fails for any user, root
        // included.
        let dir = persistence_temp_dir("full-disk");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "a file, not a directory").unwrap();
        let store_path = blocker.join("store.json");
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let elsewhere = plain_node("D", 4);
        a.send_text(&elsewhere.node_id, "for D, one", Encryption::Auto)
            .unwrap();
        a.send_text(&elsewhere.node_id, "for D, two", Encryption::Auto)
            .unwrap();
        let frames: Vec<Vec<u8>> = a_frames.borrow().clone();
        let options = NodeOptions {
            store_path: Some(store_path.clone()),
            ..NodeOptions::named("B")
        };
        let (mut b, _, _) = capturing_node_with(options, 2);
        b.transmit = Some(Box::new(|_| 0)); // nobody in range
        assert_eq!(b.receive(&frames[0]), ReceiveStatus::Stored);
        assert_eq!(b.pending().len(), 1);
        assert!(b.store_error().is_some());

        // The disk comes back: the next stored packet saves the
        // whole in-memory queue and clears the error.
        std::fs::remove_file(&blocker).unwrap();
        assert_eq!(b.receive(&frames[1]), ReceiveStatus::Stored);
        assert_eq!(b.pending().len(), 2);
        assert_eq!(b.store_error(), None);
        let on_disk = std::fs::read_to_string(&store_path).unwrap();
        for frame in &frames[..2] {
            let packet_id = Packet::from_bytes(frame).unwrap().packet_id;
            assert!(on_disk.contains(&packet_id), "queue file lost {packet_id}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_identity_and_store_on_one_file_refused() {
        // One file cannot be both: the store quarantined the PEM
        // as corrupt JSON and the next start silently minted a
        // new identity under a different node_id. Refuse before
        // touching anything, in every spelling of the same file.
        let dir = persistence_temp_dir("same-file");
        let same = dir.join("same.pem");
        let err = MeshNode::generate(NodeOptions {
            identity_path: Some(same.clone()),
            store_path: Some(same.clone()),
            ..NodeOptions::named("A")
        })
        .err()
        .expect("same file for identity and store must be refused");
        assert!(err.to_string().contains("must be different files"), "{err}");
        assert!(!same.exists());
        assert!(!dir.join("same.pem.corrupt").exists());
        let identity_path = dir.join("identity.pem");
        let first = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path.clone()),
            ..NodeOptions::named("A")
        })
        .unwrap();
        let before = std::fs::read(&identity_path).unwrap();
        let err = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path.clone()),
            store_path: Some(dir.join(".").join("identity.pem")),
            ..NodeOptions::named("A")
        })
        .err()
        .expect("same file via ./ spelling must be refused");
        assert!(err.to_string().contains("must be different files"), "{err}");
        assert_eq!(std::fs::read(&identity_path).unwrap(), before);
        let restarted = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path),
            ..NodeOptions::named("A")
        })
        .unwrap();
        assert_eq!(restarted.node_id, first.node_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_identity_and_queued_packet_survive_restart() {
        let dir = persistence_temp_dir("restart");
        let identity_path = dir.join("identity.pem");
        let store_path = dir.join("store.json");
        let (mut b, b_frames, b_clock) = capturing_node("B", 2);
        let mut first = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path.clone()),
            store_path: Some(store_path.clone()),
            ..NodeOptions::named("A")
        })
        .unwrap();
        // First run generated and saved the identity: two PEM
        // blocks, owner-only permissions (pinned in identity.rs),
        // never printed here.
        let pem = std::fs::read_to_string(&identity_path).unwrap();
        assert_eq!(pem.matches("-----BEGIN PRIVATE KEY-----").count(), 2);
        // No transmit callback: nobody in range, the send queues.
        let packet = first
            .send_text(
                &b.node_id.clone(),
                "queued across restart",
                Encryption::Auto,
            )
            .unwrap();
        assert_eq!(first.pending().len(), 1);
        assert!(first.is_queued(&packet.packet_id));
        // The store file is the reference's JSON shape, keyed by
        // origin:packet_id with destination/packet/stored_at/attempts.
        let on_disk: Value =
            crate::parse_json_strict(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        let entry = on_disk
            .get_text_key(&format!("{}:{}", first.node_id, packet.packet_id))
            .unwrap();
        assert_eq!(
            entry.get_text_key("destination"),
            Some(&Value::Text(b.node_id.clone()))
        );
        assert_eq!(entry.get_text_key("attempts"), Some(&Value::Int(0)));
        // Restart: same files, same identity, queue intact — and
        // constructing the node transmits nothing on its own.
        let mut second = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path.clone()),
            store_path: Some(store_path.clone()),
            ..NodeOptions::named("A")
        })
        .unwrap();
        assert_eq!(second.node_id, first.node_id);
        assert_eq!(second.encryption_pubkey(), first.encryption_pubkey());
        assert_eq!(second.pending().len(), 1);
        assert!(!second.pending()[0].relay); // originated here
        assert!(b.inbox().is_empty());
        // A failed retry counts the attempt before transmitting,
        // as the reference's router marks it, and the sweep's one
        // batched save persists it by the time the call returns.
        assert_eq!(second.retry_pending(), Vec::<String>::new());
        let on_disk: Value =
            crate::parse_json_strict(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        let entry = on_disk
            .get_text_key(&format!("{}:{}", second.node_id, packet.packet_id))
            .unwrap();
        assert_eq!(entry.get_text_key("attempts"), Some(&Value::Int(1)));
        // The neighbor appears: its beacon triggers the retry.
        // B's test clock moves from the fixed T0 to the real
        // clock the restarted node runs on: at T0 its beacon
        // would be stale at the restarted node, and the queued
        // (real-clock) packet future-dated at B, under the
        // timestamp-freshness guards.
        b_clock.set(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
        );
        let frames: Frames = Rc::new(RefCell::new(Vec::new()));
        let captured = frames.clone();
        second.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        b.send_beacon().unwrap();
        let beacon = drain(&b_frames).pop().unwrap();
        assert_eq!(second.receive(&beacon), ReceiveStatus::Beacon);
        let retried = drain(&frames);
        assert_eq!(retried.len(), 1);
        assert_eq!(b.receive(&retried[0]), ReceiveStatus::Delivered);
        assert_eq!(
            b.inbox().iter().map(|e| e.text.clone()).collect::<Vec<_>>(),
            vec![Some("queued across restart".to_string())]
        );
        assert_eq!(second.pending().len(), 0);
        assert!(!second.is_queued(&packet.packet_id));
        assert_eq!(std::fs::read_to_string(&store_path).unwrap(), "{}");
        // The object form wires the same way (the Python Node's
        // shape): caller-owned Identity and PacketStore.
        let identity = Identity::generate("C").unwrap();
        let object_store_path = dir.join("object-store.json");
        let mut c = MeshNode::generate(NodeOptions {
            identity: Some(identity),
            store: Some(PacketStore::open(object_store_path.clone())),
            ..NodeOptions::named("C")
        })
        .unwrap();
        c.send_text(&b.node_id.clone(), "queued via objects", Encryption::Auto)
            .unwrap();
        assert_eq!(PacketStore::open(object_store_path).len().unwrap(), 1);
        let conflict = MeshNode::generate(NodeOptions {
            identity: Some(Identity::generate("C").unwrap()),
            identity_path: Some(identity_path.clone()),
            ..NodeOptions::named("C")
        });
        assert!(conflict.is_err());
        let conflict = MeshNode::generate(NodeOptions {
            store: Some(PacketStore::in_memory()),
            max_pending: 2,
            ..NodeOptions::named("C")
        });
        assert!(conflict.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistence_corrupt_store_starts_empty_corrupt_identity_errors() {
        let dir = persistence_temp_dir("corrupt");
        let store_path = dir.join("store.json");
        std::fs::write(&store_path, "this is not json {{{").unwrap();
        let b = plain_node("B", 2);
        // A corrupt queue file must not crash the node: it starts
        // empty and the next queue change rewrites the file.
        let mut a = MeshNode::generate(NodeOptions {
            store_path: Some(store_path.clone()),
            ..NodeOptions::named("A")
        })
        .unwrap();
        assert_eq!(a.pending().len(), 0);
        a.send_text(&b.node_id.clone(), "after corruption", Encryption::Auto)
            .unwrap();
        assert_eq!(a.pending().len(), 1);
        assert_eq!(PacketStore::open(store_path).len().unwrap(), 1);
        // A corrupt identity file is the opposite: loading errors
        // and the file is left untouched — silently generating a
        // fresh identity would change the node_id without a word.
        let identity_path = dir.join("identity.pem");
        std::fs::write(&identity_path, "not a pem file\n").unwrap();
        let error = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path.clone()),
            ..NodeOptions::named("A")
        })
        .err()
        .unwrap();
        assert!(error.to_string().contains("invalid identity"), "{error}");
        assert_eq!(
            std::fs::read_to_string(&identity_path).unwrap(),
            "not a pem file\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistence_rotation_saves_new_identity_over_file() {
        let dir = persistence_temp_dir("rotation");
        let identity_path = dir.join("identity.pem");
        let mut first = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path.clone()),
            ..NodeOptions::named("A")
        })
        .unwrap();
        let old_id = first.node_id.clone();
        first.rotate_identity().unwrap();
        assert_ne!(first.node_id, old_id);
        // A restart comes back as the current address, not the
        // retired one the file used to name.
        let second = MeshNode::generate(NodeOptions {
            identity_path: Some(identity_path),
            ..NodeOptions::named("A")
        })
        .unwrap();
        assert_eq!(second.node_id, first.node_id);
        assert_eq!(second.encryption_pubkey(), first.encryption_pubkey());
        std::fs::remove_dir_all(&dir).unwrap();
    }
    // -- relay fragment repair ---------------------------------------
    // Simulation only, like the rest of this module: frames are
    // captured and handed to the next node by the test, a loss is a
    // captured frame the test never delivers, and no radio is
    // involved. The Rust transmit callback cannot re-enter its own
    // node, so the line below is driven round by round instead of
    // synchronously; the order of frames on the air is the same one
    // a synchronous medium would produce.

    // A sender-relay-destination line. The relay's frame cap is the
    // 200-byte LoRa cap, so it re-fragments what it reassembled
    // (SPEC 6.5); without a directed callback every emission lands
    // in the node's captured flood frames, which is what the tests
    // count.
    fn repair_line() -> (MeshNode, Frames, MeshNode, Frames, MeshNode, Frames) {
        let (a, a_frames, _) = capturing_node("A", 1);
        let relay_options = NodeOptions {
            max_frame_bytes: MAX_FRAGMENT_BYTES,
            ..NodeOptions::named("R")
        };
        let (r, r_frames, _) = capturing_node_with(relay_options, 2);
        let (d, d_frames, _) = capturing_node("D", 3);
        (a, a_frames, r, r_frames, d, d_frames)
    }

    // One reliable send from the sender, every upstream fragment
    // delivered to the relay: returns the packet, the upstream
    // fragment frames and the relay's downstream fragment frames.
    fn send_through_relay(
        a: &mut MeshNode,
        a_frames: &Frames,
        r: &mut MeshNode,
        r_frames: &Frames,
        destination: &str,
        text: &str,
    ) -> (Packet, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (packet, _) = a
            .send_text_reliable(destination, text, Encryption::Plain, reliable_now())
            .unwrap();
        let upstream = drain(a_frames);
        assert!(upstream.len() > 2, "the text must take several fragments");
        let a_id = a.node_id.clone();
        let mut status = ReceiveStatus::Fragment;
        for frame in &upstream {
            status = r.receive_from(frame, Some(&a_id));
        }
        assert_eq!(status, ReceiveStatus::Relayed);
        let downstream = drain(r_frames);
        assert_eq!(downstream.len(), upstream.len());
        for (index, frame) in downstream.iter().enumerate() {
            assert!(frame.len() <= MAX_FRAGMENT_BYTES);
            let fragment = decode_fragment(frame).unwrap();
            assert_eq!(fragment.packet_id, packet.packet_id);
            assert_eq!(fragment.index, index as i128);
            assert_eq!(fragment.ttl, Some(DEFAULT_TTL - 1));
            assert_eq!(fragment.destination.as_deref(), Some(destination));
        }
        (packet, upstream, downstream)
    }

    // Carry every ACK the destination emitted to the relay, then
    // every ACK the relay forwarded on to the sender, in air order.
    fn carry_acks_back(
        d_frames: &Frames,
        d_id: &str,
        r: &mut MeshNode,
        r_frames: &Frames,
        a: &mut MeshNode,
    ) {
        for ack in drain(d_frames) {
            r.receive_from(&ack, Some(d_id));
        }
        let r_id = r.node_id.clone();
        for ack in drain(r_frames) {
            a.receive_from(&ack, Some(&r_id));
        }
    }

    #[test]
    fn relay_repairs_a_fragment_lost_downstream() {
        // The defect: fragment 2 is lost only on the relay's
        // downstream transmission. The destination's signed partial
        // ACKs tell the sender exactly that, the sender resends only
        // fragment 2, and the relay -- whose partial was deleted
        // when the packet completed -- used to start a fresh partial
        // that could never complete, so the message never arrived.
        // The relay must instead re-emit the downstream twin of the
        // fragment the signed ACKs say the destination lacks.
        let (mut a, a_frames, mut r, r_frames, mut d, d_frames) = repair_line();
        let text = long_text();
        let d_id = d.node_id.clone();
        let r_id = r.node_id.clone();
        let (packet, _upstream, downstream) =
            send_through_relay(&mut a, &a_frames, &mut r, &r_frames, &d_id, &text);
        // Downstream: everything arrives except fragment 2.
        for (index, frame) in downstream.iter().enumerate() {
            if index != 2 {
                assert_eq!(
                    d.receive_from(frame, Some(&r_id)),
                    ReceiveStatus::Fragment
                );
            }
        }
        assert!(d.inbox().is_empty());
        carry_acks_back(&d_frames, &d_id, &mut r, &r_frames, &mut a);
        // The sender resends only the missing fragment.
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 2);
        assert_eq!(result.missing, vec![2]);
        let resent = drain(&a_frames);
        assert_eq!(resent.len(), 1);
        assert_eq!(decode_fragment(&resent[0]).unwrap().index, 2);
        // That one late fragment draws exactly one downstream
        // fragment from the relay: index 2 of the forwarded version.
        let a_id = a.node_id.clone();
        r.receive_from(&resent[0], Some(&a_id));
        let repaired = drain(&r_frames);
        assert_eq!(repaired.len(), 1, "the relay emitted no repair");
        let fragment = decode_fragment(&repaired[0]).unwrap();
        assert_eq!(fragment.packet_id, packet.packet_id);
        assert_eq!(fragment.index, 2);
        assert_eq!(fragment.total, downstream.len() as i128);
        assert_eq!(fragment.ttl, Some(DEFAULT_TTL - 1));
        assert_eq!(fragment.destination.as_deref(), Some(d_id.as_str()));
        // The repaired fragment completes the packet at the
        // destination, and its complete ACK confirms the send.
        assert_eq!(
            d.receive_from(&repaired[0], Some(&r_id)),
            ReceiveStatus::Delivered
        );
        assert_eq!(d.inbox().len(), 1);
        assert_eq!(d.inbox()[0].text.as_deref(), Some(text.as_str()));
        carry_acks_back(&d_frames, &d_id, &mut r, &r_frames, &mut a);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 2);
        assert!(result.missing.is_empty());
    }

    #[test]
    fn relay_repair_needs_signed_evidence_no_amplification() {
        // Lossless multi-hop delivery: the destination's complete
        // ACK clears whatever the partial ACKs before it said was
        // missing, so replaying every upstream fragment at the
        // relay afterwards -- the duplicate copies a flood normally
        // produces -- draws no downstream re-emission at all.
        let (mut a, a_frames, mut r, r_frames, mut d, d_frames) = repair_line();
        let text = long_text();
        let d_id = d.node_id.clone();
        let r_id = r.node_id.clone();
        let a_id = a.node_id.clone();
        let (packet, upstream, downstream) =
            send_through_relay(&mut a, &a_frames, &mut r, &r_frames, &d_id, &text);
        for frame in &downstream {
            d.receive_from(frame, Some(&r_id));
        }
        assert_eq!(d.inbox().len(), 1);
        assert_eq!(d.inbox()[0].text.as_deref(), Some(text.as_str()));
        carry_acks_back(&d_frames, &d_id, &mut r, &r_frames, &mut a);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        for frame in &upstream {
            r.receive_from(frame, Some(&a_id));
            assert!(
                drain(&r_frames).is_empty(),
                "a duplicate upstream fragment drew a re-emission"
            );
        }
        assert_eq!(d.inbox().len(), 1);
    }

    #[test]
    fn relay_repair_forged_chunk_draws_nothing_and_keeps_the_entry() {
        // After a real downstream loss, a same-header fragment with
        // different chunk bytes (and a valid CRC, as anyone can
        // mint) is not the fragment the relay relayed: it draws no
        // repair, delivers nothing, and must not evict the relay's
        // memory of the packet -- the genuine resend behind it still
        // repairs and delivers.
        let (mut a, a_frames, mut r, r_frames, mut d, d_frames) = repair_line();
        let text = long_text();
        let d_id = d.node_id.clone();
        let r_id = r.node_id.clone();
        let a_id = a.node_id.clone();
        let (_packet, upstream, downstream) =
            send_through_relay(&mut a, &a_frames, &mut r, &r_frames, &d_id, &text);
        for (index, frame) in downstream.iter().enumerate() {
            if index != 2 {
                d.receive_from(frame, Some(&r_id));
            }
        }
        carry_acks_back(&d_frames, &d_id, &mut r, &r_frames, &mut a);
        let mut forged = decode_fragment(&upstream[2]).unwrap();
        forged.chunk[0] ^= 0xff;
        let forged_frame = encode_fragment(&forged).unwrap();
        assert_ne!(forged_frame, upstream[2]);
        r.receive_from(&forged_frame, Some(&a_id));
        assert!(drain(&r_frames).is_empty(), "a forged chunk drew a repair");
        assert!(d.inbox().is_empty());
        // The genuine fragment still repairs: the forgery evicted
        // nothing.
        r.receive_from(&upstream[2], Some(&a_id));
        let repaired = drain(&r_frames);
        assert_eq!(repaired.len(), 1);
        assert_eq!(
            d.receive_from(&repaired[0], Some(&r_id)),
            ReceiveStatus::Delivered
        );
        assert_eq!(d.inbox().len(), 1);
        assert_eq!(d.inbox()[0].text.as_deref(), Some(text.as_str()));
    }

    #[test]
    fn relay_repair_stops_at_four_emissions_per_fragment() {
        // The downstream twin keeps being lost, so the genuine
        // upstream fragment keeps coming back: the relay re-emits it
        // at most four times, however often the fragment is replayed
        // -- one fragment in, at most one fragment out, and only
        // four times per fragment.
        let (mut a, a_frames, mut r, r_frames, mut d, d_frames) = repair_line();
        let d_id = d.node_id.clone();
        let r_id = r.node_id.clone();
        let a_id = a.node_id.clone();
        let (_packet, upstream, downstream) = send_through_relay(
            &mut a,
            &a_frames,
            &mut r,
            &r_frames,
            &d_id,
            &long_text(),
        );
        for (index, frame) in downstream.iter().enumerate() {
            if index != 2 {
                d.receive_from(frame, Some(&r_id));
            }
        }
        carry_acks_back(&d_frames, &d_id, &mut r, &r_frames, &mut a);
        let mut emissions = 0;
        for round in 0..7 {
            r.receive_from(&upstream[2], Some(&a_id));
            let repaired = drain(&r_frames);
            if round < 4 {
                assert_eq!(repaired.len(), 1, "round {round} drew no repair");
                assert_eq!(decode_fragment(&repaired[0]).unwrap().index, 2);
            } else {
                assert!(repaired.is_empty(), "round {round} past the cap emitted");
            }
            emissions += repaired.len();
            // Every repaired fragment is lost downstream too: the
            // test never delivers it.
        }
        assert_eq!(emissions, 4);
        assert!(d.inbox().is_empty());
    }

    // -- the application message callback ---------------------------
    // The callback is application code, not protocol code: it may
    // panic, and a panic must cost the mesh nothing. Delivery is
    // therefore recorded first, the rest of the receive cascade
    // (relay, ACK) runs, and only then is the callback
    // called, isolated per entry. Simulation only, as everywhere
    // here: frames are captured and handed over by the test.

    #[test]
    fn panicking_message_callback_loses_neither_inbox_relay_nor_itself() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let mut c = plain_node("C", 3);
        let calls: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let recorded = calls.clone();
        b.on_message = Some(Box::new(move |entry| {
            let first = {
                let mut calls = recorded.borrow_mut();
                calls.push(entry.text.clone().unwrap_or_default());
                calls.len() == 1
            };
            if first {
                panic!("application callback boom");
            }
        }));
        a.send_sos("help needed").unwrap();
        let frame = a_frames.borrow()[0].clone();
        // The panic does not escape the receive: the status is the
        // protocol outcome, the inbox holds the message (bytes
        // charged), the relay left, and the callback is still
        // installed. Before the fix the callback ran before the
        // inbox push, so this panic lost all three -- and the
        // packet was already remembered, so no later copy could
        // deliver it here either.
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("help needed"));
        assert!(b.inbox_bytes() > 0);
        assert_eq!(b_frames.borrow().len(), 1, "the relay never left");
        assert!(b.on_message.is_some(), "the callback was not restored");
        assert_eq!(*calls.borrow(), vec!["help needed".to_string()]);
        // The relayed copy is the genuine one-hop-spent packet, and
        // it still serves the node behind B.
        let relayed = b_frames.borrow()[0].clone();
        assert_eq!(
            Packet::from_bytes(&relayed).unwrap().ttl,
            Packet::from_bytes(&frame).unwrap().ttl - 1
        );
        assert_eq!(c.receive(&relayed), ReceiveStatus::Relayed);
        assert_eq!(c.inbox()[0].text.as_deref(), Some("help needed"));
        // Exactly once: the entry the callback panicked on is not
        // retried, and a duplicate copy calls nothing again.
        assert_eq!(b.receive(&frame), ReceiveStatus::Duplicate);
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(b.inbox().len(), 1);
        // Restored means working: the next message is delivered,
        // relayed and reported as if nothing had panicked.
        a.send_sos("second call").unwrap();
        let second = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&second), ReceiveStatus::Relayed);
        assert_eq!(b.inbox().len(), 2);
        assert_eq!(b_frames.borrow().len(), 2);
        assert_eq!(
            *calls.borrow(),
            vec!["help needed".to_string(), "second call".to_string()]
        );
    }

    #[test]
    fn message_callback_runs_after_the_relay_and_once_per_packet() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        // What had already left the node when the callback ran is
        // the observable order: the callback gets no node handle
        // (see OnMessageFn), so the inbox itself cannot be read
        // from inside it -- that the entry was recorded first is
        // what the panicking-callback test proves.
        let at_callback: Rc<RefCell<Vec<usize>>> = Rc::new(RefCell::new(Vec::new()));
        let observed = at_callback.clone();
        let frames = b_frames.clone();
        b.on_message = Some(Box::new(move |_| {
            observed.borrow_mut().push(frames.borrow().len());
        }));
        a.send_sos("shelter open").unwrap();
        let frame = a_frames.borrow()[0].clone();
        // Heard first via a long detour, then with more hops left:
        // the better copy relays again, the application hears the
        // packet once.
        assert_eq!(b.receive(&with_ttl(&frame, 3)), ReceiveStatus::Relayed);
        assert_eq!(*at_callback.borrow(), vec![1], "callback ran before the relay");
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b_frames.borrow().len(), 2);
        assert_eq!(b.receive(&frame), ReceiveStatus::Duplicate);
        assert_eq!(at_callback.borrow().len(), 1);
        assert_eq!(b.inbox().len(), 1);
    }

    #[test]
    fn panicking_message_callback_cannot_lose_the_complete_ack() {
        // The destination side of the same defect: the complete
        // ACK is sent after the router delivers, so a callback
        // panicking inside delivery used to lose the inbox entry
        // AND the ACK, leaving the sender retransmitting a message
        // nobody had kept.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let text = long_text();
        let (packet, _) = a
            .send_text_reliable(&b.node_id.clone(), &text, Encryption::Plain, reliable_now())
            .unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        let acks_at_callback = Rc::new(Cell::new(usize::MAX));
        let observed = acks_at_callback.clone();
        let directed = b_directed.clone();
        b.on_message = Some(Box::new(move |_| {
            observed.set(directed.borrow().len());
            panic!("application callback boom");
        }));
        let mut status = ReceiveStatus::Fragment;
        for fragment in &fragments {
            status = b.receive_from(fragment, Some(&a.node_id.clone()));
        }
        assert_eq!(status, ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        // Every ACK, the complete one included, had already left
        // when the callback panicked.
        assert_eq!(acks_at_callback.get(), total);
        let ack_frames: Vec<Vec<u8>> = drain_directed(&b_directed)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(ack_frames.len(), total);
        let complete = decode_ack(ack_frames.last().unwrap()).unwrap();
        assert!(complete.is_complete());
        assert!(complete.verify(&b.node_id));
        for ack in &ack_frames {
            a.receive_from(ack, Some(&b.node_id.clone()));
        }
        assert!(a.poll_reliable(&packet.packet_id).unwrap().delivered);
        assert!(b.on_message.is_some(), "the callback was not restored");
    }

    #[test]
    fn message_callbacks_are_fifo_and_fire_past_the_inbox_cap() {
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let mut options = NodeOptions::named("B");
        options.max_inbox = 2;
        let (mut b, _, _) = capturing_node_with(options, 2);
        let calls: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let recorded = calls.clone();
        b.on_message = Some(Box::new(move |entry| {
            recorded
                .borrow_mut()
                .push(entry.text.clone().unwrap_or_default());
        }));
        for text in ["one", "two", "three"] {
            a.send_text(&b.node_id.clone(), text, Encryption::Plain)
                .unwrap();
            let frame = a_frames.borrow().last().unwrap().clone();
            assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        }
        // Arrival order, every delivery: the cap evicts the oldest
        // inbox entry, never a notification.
        assert_eq!(
            *calls.borrow(),
            vec!["one".to_string(), "two".to_string(), "three".to_string()]
        );
        assert_eq!(b.inbox().len(), 2);
        assert_eq!(b.inbox()[0].text.as_deref(), Some("two"));
        assert_eq!(b.inbox_dropped(), 1);
    }

    #[test]
    fn a_callback_registered_later_gets_no_stale_delivery() {
        // No callback at delivery time means no notification is
        // queued: the inbox is the record, and a callback installed
        // afterwards hears only what arrives after it.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, _, _) = capturing_node("B", 2);
        a.send_text(&b.node_id.clone(), "before", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[0].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        let calls: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let recorded = calls.clone();
        b.on_message = Some(Box::new(move |entry| {
            recorded
                .borrow_mut()
                .push(entry.text.clone().unwrap_or_default());
        }));
        a.send_text(&b.node_id.clone(), "after", Encryption::Plain)
            .unwrap();
        let frame = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Delivered);
        assert_eq!(*calls.borrow(), vec!["after".to_string()]);
        assert_eq!(b.inbox().len(), 2);
    }

    #[test]
    fn panicking_transmit_propagates_but_strands_no_notification() {
        // The transport callback is the caller's too, but its
        // panic is not the node's to swallow: it propagates
        // unchanged. What it must not do is uninstall itself
        // (it was taken out for the call), leave the receive
        // cascade believing it is still open, or strand the
        // notification for a message already in the inbox --
        // a queue kept across receives would also grow without
        // bound under a transport that panics on every frame.
        // The relay that panicked is honestly lost; only the
        // local record and the node's own wiring survive.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let attempts = Rc::new(Cell::new(0usize));
        let counted = attempts.clone();
        let captured = b_frames.clone();
        b.transmit = Some(Box::new(move |frame| {
            counted.set(counted.get() + 1);
            if counted.get() == 1 {
                panic!("transport boom");
            }
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        let calls: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let recorded = calls.clone();
        b.on_message = Some(Box::new(move |entry| {
            let first = {
                let mut calls = recorded.borrow_mut();
                calls.push(entry.text.clone().unwrap_or_default());
                calls.len() == 1
            };
            if first {
                // Both callbacks panic on the same frame: the
                // application panic is isolated and must not mask
                // the transport panic already on its way out.
                panic!("application callback boom");
            }
        }));
        a.send_sos("first").unwrap();
        let frame = a_frames.borrow()[0].clone();
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b.receive(&frame)));
        let panic = outcome.expect_err("the transport panic was swallowed");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"transport boom"));
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(*calls.borrow(), vec!["first".to_string()]);
        assert!(b.transmit.is_some(), "the transmit callback was lost");
        assert!(b_frames.borrow().is_empty(), "the panicking relay left");
        // The node the caller kept still works whole: the next
        // message relays and is reported, in order.
        a.send_sos("second").unwrap();
        let frame = a_frames.borrow()[1].clone();
        assert_eq!(b.receive(&frame), ReceiveStatus::Relayed);
        assert_eq!(b_frames.borrow().len(), 1);
        assert_eq!(
            *calls.borrow(),
            vec!["first".to_string(), "second".to_string()]
        );

        // The directed transport, taken out for its call the same
        // way, is restored the same way.
        let attempts = Rc::new(Cell::new(0usize));
        let counted = attempts.clone();
        b.transmit_to = Some(Box::new(move |_, _| {
            counted.set(counted.get() + 1);
            if counted.get() == 1 {
                panic!("directed transport boom");
            }
            true
        }));
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            b.transmit_frame_to("someone", b"frame")
        }));
        assert!(outcome.is_err());
        assert!(b.transmit_to.is_some(), "the directed callback was lost");
        assert!(b.transmit_frame_to("someone", b"frame"));
    }

    // -- retired alias ACKs (SPEC sections 4.6/6.6) ------------------
    // Simulation only: frames are captured and handed to the next
    // node by the test; no radio is involved. The oracles are the
    // real signed frames each node emits and the observable
    // delivery results, never a formula.

    fn feed_frames(node: &mut MeshNode, frames: &[Vec<u8>], from: &str) -> ReceiveStatus {
        let mut status = ReceiveStatus::Fragment;
        for frame in frames {
            status = node.receive_from(frame, Some(from));
        }
        status
    }

    #[test]
    fn alias_completion_confirmed_when_chain_known_no_partials() {
        // B rotates while A is partitioned. A built the reliable
        // packet to the old id first, learns the rotation second,
        // and sends the prebuilt packet third: the packet still
        // carries the retired address, so only the alias can
        // deliver it and only the chain can confirm it.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let old_b = b.node_id.clone();
        let text = long_text();
        let packet = a
            .build_text_packet(&old_b, &text, Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        assert_eq!(packet.destination, old_b);
        b.rotate_identity().unwrap();
        assert_ne!(b.node_id, old_b);
        let rotation = drain(&b_frames);
        assert_eq!(rotation.len(), 1);
        assert_eq!(a.receive(&rotation[0]), ReceiveStatus::Rotation);
        assert_eq!(a.resolve(&old_b), b.node_id);
        drain(&a_frames); // A's flood forward of the rotation
        let result = a.send_reliable(packet.clone(), reliable_now()).unwrap();
        assert_eq!(result.attempts, 1);
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        for frame in &fragments {
            assert_eq!(
                decode_fragment(frame).unwrap().destination.as_deref(),
                Some(old_b.as_str())
            );
        }
        // Zero partial ACKs for the alias: every fragment but the
        // last draws no emission at all, on either channel.
        let a_id = a.node_id.clone();
        assert_eq!(
            feed_frames(&mut b, &fragments[..total - 1], &a_id),
            ReceiveStatus::Fragment
        );
        assert!(drain_directed(&b_directed).is_empty(), "alias partial ACK");
        assert!(drain(&b_frames).is_empty(), "alias partial flood");
        // Completion draws exactly one complete ACK, signed with
        // the current key, directed back to the sender.
        assert_eq!(
            b.receive_from(&fragments[total - 1], Some(&a_id)),
            ReceiveStatus::Delivered
        );
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].packet.destination, old_b);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        let acks = drain_directed(&b_directed);
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0].0, a_id);
        assert!(drain(&b_frames).is_empty());
        let complete = decode_ack(&acks[0].1).unwrap();
        assert!(complete.is_complete());
        assert_eq!(complete.total, total as i128);
        assert!(complete.verify(&b.node_id));
        assert!(!complete.verify(&old_b));
        // The sender, who knows the chain, confirms in attempt 1.
        assert_eq!(a.receive(&acks[0].1), ReceiveStatus::Ack);
        assert!(drain(&a_frames).is_empty());
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        assert_eq!(result.fragments_sent, total);
        assert!(result.missing.is_empty());
        assert!(!result.stored);
        // A duplicate fragment after completion re-draws the
        // complete ACK from the chunk hashes, alias included,
        // and with no tracker left the verified chain signer
        // still ends at the origin instead of being forwarded.
        assert_eq!(
            b.receive_from(&fragments[0], Some(&a_id)),
            ReceiveStatus::Fragment
        );
        let acks = drain_directed(&b_directed);
        assert_eq!(acks.len(), 1);
        assert!(decode_ack(&acks[0].1).unwrap().is_complete());
        assert_eq!(a.receive(&acks[0].1), ReceiveStatus::Ack);
        assert!(
            drain(&a_frames).is_empty(),
            "chain ACK for my own packet was forwarded"
        );
    }

    #[test]
    fn alias_ack_forgery_and_broken_chain_refused() {
        // The attacker holds neither the old nor the new key and
        // knows every public value: the packet id, the fragment
        // count, both public ids. Nothing it can sign confirms,
        // the chain cannot be extended by a stranger, and no
        // deduplication state blocks the genuine ACK behind the
        // forgeries.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let x = plain_node("X", 9);
        let old_b = b.node_id.clone();
        let old_pubkey = b.signing_pubkey();
        let packet = a
            .build_text_packet(&old_b, &long_text(), Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        b.rotate_identity().unwrap();
        let rotation = drain(&b_frames).pop().unwrap();
        // A rotation the stranger signs with its own key, naming
        // the victim's old id and itself as the successor, is
        // refused before the genuine one arrives.
        let mut stranger = Rotation {
            old_node_id: old_b.clone(),
            new_node_id: x.node_id.clone(),
            old_pubkey: old_pubkey.to_vec(),
            new_pubkey: x.signing_pubkey().to_vec(),
            new_enc_pubkey: x.encryption_pubkey().to_vec(),
            timestamp_us: T0 as i128 * 1000,
            ttl: MAX_KEY_FRAME_TTL,
            signature: vec![0u8; 64],
        };
        stranger.signature = x
            .identity
            .sign(&stranger.signing_bytes().unwrap())
            .to_vec();
        assert!(!stranger.verify());
        assert_eq!(
            a.receive(&encode_rotation(&stranger).unwrap()),
            ReceiveStatus::Rotation
        );
        assert_eq!(a.resolve(&old_b), old_b, "stranger extended the chain");
        assert!(drain(&a_frames).is_empty());
        // The genuine rotation still applies behind it.
        assert_eq!(a.receive(&rotation), ReceiveStatus::Rotation);
        assert_eq!(a.resolve(&old_b), b.node_id);
        drain(&a_frames);
        let waiting = ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 60_000,
        };
        a.send_reliable(packet.clone(), waiting).unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        let all: Vec<i128> = (0..total as i128).collect();
        // Before the genuine send lands: a complete ACK signed
        // with the attacker's own key. The tracker refuses it
        // (it is relayed once, as another origin's ACK reusing
        // the id may be) and confirms nothing.
        let own_key = signed_ack(&x, &packet.packet_id, total as i128, all.clone(), MAX_ACK_TTL);
        assert_eq!(a.receive(&own_key), ReceiveStatus::Ack);
        assert_eq!(drain(&a_frames).len(), 1);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        // During the send: the new public key copied onto a
        // complete ACK with a garbage signature. Dropped as a
        // forgery, forwarded nowhere, confirming nothing.
        let mut garbage =
            decode_ack(&signed_ack(&b, &packet.packet_id, total as i128, all, MAX_ACK_TTL))
                .unwrap();
        garbage.signature[0] ^= 0xff;
        assert!(!garbage.verify_signer());
        assert_eq!(
            a.receive(&crate::encode_ack(&garbage).unwrap()),
            ReceiveStatus::Ack
        );
        assert!(drain(&a_frames).is_empty());
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        // The genuine delivery behind both forgeries still
        // confirms in attempt 1.
        let a_id = a.node_id.clone();
        assert_eq!(feed_frames(&mut b, &fragments, &a_id), ReceiveStatus::Delivered);
        let acks = drain_directed(&b_directed);
        assert_eq!(acks.len(), 1);
        assert!(decode_ack(&acks[0].1).unwrap().verify(&b.node_id));
        a.receive(&acks[0].1);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        // Broken chain: a genuine signature is not enough when
        // the sender's recorded chain does not reach the signer.
        // The destination rotated d0 -> d1 -> d2, but this sender
        // learned only the first link, so d2 is a stranger to it.
        let d0 = plain_node("D0", 4);
        let d1 = plain_node("D1", 5);
        let d2 = plain_node("D2", 6);
        let first = encode_rotation(&make_rotation(&d0, &d1)).unwrap();
        let (mut c, c_frames, _) = capturing_node("C", 3);
        let packet = c
            .build_text_packet(&d0.node_id, &long_text(), Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        c.receive(&first);
        drain(&c_frames);
        c.send_reliable(packet.clone(), waiting).unwrap();
        let total = drain(&c_frames).len();
        let beyond = signed_ack(
            &d2,
            &packet.packet_id,
            total as i128,
            (0..total as i128).collect(),
            MAX_ACK_TTL,
        );
        c.receive(&beyond);
        let result = c.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        drain(&c_frames); // the refused ACK, relayed as a stranger's
        let known = signed_ack(
            &d1,
            &packet.packet_id,
            total as i128,
            (0..total as i128).collect(),
            MAX_ACK_TTL,
        );
        c.receive(&known);
        assert!(c.poll_reliable(&packet.packet_id).unwrap().delivered);
    }

    #[test]
    fn unknown_rotation_delivered_honestly_unconfirmed() {
        // A never learns the rotation. The alias still delivers,
        // the current key's complete ACK is a stranger's shape
        // to A, and the honest outcome is three full rounds, no
        // confirmation, and the packet stored. The airtime is
        // pinned, not just the result: zero partial ACKs ever,
        // one complete ACK for the completion, and then the
        // completed-duplicate answer per resent fragment -- the
        // same per-duplicate answer the current address always
        // gave, control-budget charged -- of which the origin
        // forwards only the first copy.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let old_b = b.node_id.clone();
        b.rotate_identity().unwrap();
        drain(&b_frames); // the announcement A never hears
        let (packet, _) = a
            .send_text_reliable(&old_b, &long_text(), Encryption::Plain, reliable_now())
            .unwrap();
        assert_eq!(packet.destination, old_b);
        let mut fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        let a_id = a.node_id.clone();
        let mut b_acks: Vec<Vec<u8>> = Vec::new();
        let mut a_forwards = 0usize;
        let mut result = None;
        for round in 1..=3usize {
            feed_frames(&mut b, &fragments, &a_id);
            assert!(drain(&b_frames).is_empty());
            let acks: Vec<Vec<u8>> = drain_directed(&b_directed)
                .into_iter()
                .map(|(_, frame)| frame)
                .collect();
            for ack in &acks {
                a.receive(ack);
            }
            a_forwards += drain(&a_frames).len();
            b_acks.extend(acks);
            result = a.poll_reliable(&packet.packet_id);
            let snapshot = result.clone().unwrap();
            if round < 3 {
                assert!(!snapshot.delivered);
                assert_eq!(snapshot.attempts, round + 1);
                assert_eq!(snapshot.missing, (0..total).collect::<Vec<_>>());
                fragments = drain(&a_frames);
                assert_eq!(fragments.len(), total, "full retransmission round");
            }
        }
        let result = result.unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 3);
        assert!(result.stored);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        assert_eq!(b.inbox().len(), 1, "delivered exactly once");
        assert!(a
            .pending()
            .iter()
            .any(|entry| entry.packet.packet_id == packet.packet_id));
        assert_eq!(b_acks.len(), 1 + 2 * total);
        for ack in &b_acks {
            let ack = decode_ack(ack).unwrap();
            assert!(ack.is_complete(), "a partial ACK escaped for an alias");
            assert!(ack.verify(&b.node_id));
        }
        assert_eq!(a_forwards, 1, "only the first unknown ACK floods on");
    }

    #[test]
    fn registry_chain_ids_hops_cycle_and_unknown() {
        let mut registry = KeyRegistry::default();
        assert_eq!(registry.chain_ids("unknown-id"), vec!["unknown-id"]);
        assert_eq!(registry.chain_ids(BROADCAST_DESTINATION), vec!["*"]);
        // A cycle stops before the id that would repeat.
        let a = plain_node("A", 1);
        let b = plain_node("B", 2);
        assert_eq!(
            registry.apply_rotation(&make_rotation(&a, &b), T0),
            RotationOutcome::Applied
        );
        assert_eq!(
            registry.apply_rotation(&make_rotation(&b, &a), T0),
            RotationOutcome::Applied
        );
        assert_eq!(
            registry.chain_ids(&a.node_id),
            vec![a.node_id.clone(), b.node_id.clone()]
        );
        assert_eq!(registry.resolve(&a.node_id), b.node_id);
        // More recorded hops than the resolver follows: the chain
        // is the start plus MAX_RESOLVE_HOPS successors, and
        // resolve is its last id.
        let nodes: Vec<MeshNode> = (0..20u8)
            .map(|i| plain_node("N", 20 + i))
            .collect();
        let mut registry = KeyRegistry::default();
        for pair in nodes.windows(2) {
            assert_eq!(
                registry.apply_rotation(&make_rotation(&pair[0], &pair[1]), T0),
                RotationOutcome::Applied
            );
        }
        let chain = registry.chain_ids(&nodes[0].node_id);
        assert_eq!(chain.len(), MAX_RESOLVE_HOPS + 1);
        assert_eq!(chain.last().unwrap(), &nodes[MAX_RESOLVE_HOPS].node_id);
        assert_eq!(registry.resolve(&nodes[0].node_id), *chain.last().unwrap());
    }

    #[test]
    fn alias_ack_intermediate_key_accepted() {
        // The destination rotated twice, d0 -> d1 -> d2. An ACK
        // signed by the intermediate key -- genuine, sent before
        // the second rotation the sender already learned -- must
        // confirm, which accepting only resolve() would refuse.
        // The broken-chain refusal is pinned with the forgeries
        // in alias_ack_forgery_and_broken_chain_refused.
        let d0 = plain_node("D0", 4);
        let d1 = plain_node("D1", 5);
        let d2 = plain_node("D2", 6);
        let first = encode_rotation(&make_rotation(&d0, &d1)).unwrap();
        let second = encode_rotation(&make_rotation(&d1, &d2)).unwrap();
        let waiting = ReliableOptions {
            max_attempts: 3,
            ack_wait_ms: 60_000,
        };
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let packet = a
            .build_text_packet(&d0.node_id, &long_text(), Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        a.receive(&first);
        a.receive(&second);
        drain(&a_frames);
        assert_eq!(
            a.key_registry().chain_ids(&d0.node_id),
            vec![d0.node_id.clone(), d1.node_id.clone(), d2.node_id.clone()]
        );
        a.send_reliable(packet.clone(), waiting).unwrap();
        let total = drain(&a_frames).len();
        assert!(total > 1);
        // The fragment count is checked before the chain: a
        // chain signer naming another total confirms nothing.
        let wrong_total = signed_ack(
            &d1,
            &packet.packet_id,
            total as i128 + 1,
            (0..total as i128 + 1).collect(),
            MAX_ACK_TTL,
        );
        a.receive(&wrong_total);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.missing, (0..total).collect::<Vec<_>>());
        // The intermediate key's genuine complete ACK confirms.
        let intermediate = signed_ack(
            &d1,
            &packet.packet_id,
            total as i128,
            (0..total as i128).collect(),
            MAX_ACK_TTL,
        );
        a.receive(&intermediate);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);

    }

    #[test]
    fn alias_poisoned_unparseable_and_ttl_mismatch_draw_one_reset() {
        // Each failed reassembly addressed to a retired alias
        // draws exactly one signed empty-bitmap reset and no
        // partial or complete ACK: a parseable packet whose
        // signature fails, a genuine packet under a fragment TTL
        // version that is not its own, and bytes that parse as
        // nothing at all.
        let (mut a, _a_frames, _) = capturing_node("A", 1);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let old_b = b.node_id.clone();
        b.rotate_identity().unwrap();
        drain(&b_frames);
        let a_id = a.node_id.clone();
        let one_reset = |b: &mut MeshNode, frames: &[Vec<u8>], packet_id: &str| {
            assert_eq!(feed_frames(b, frames, &a_id), ReceiveStatus::Invalid);
            let acks = drain_directed(&b_directed);
            assert_eq!(acks.len(), 1, "exactly one answer for {packet_id}");
            assert_eq!(acks[0].0, a_id);
            assert!(drain(&b_frames).is_empty());
            let reset = decode_ack(&acks[0].1).unwrap();
            assert_eq!(reset.packet_id, packet_id);
            assert_eq!(reset.total, frames.len() as i128);
            assert!(reset.received.is_empty());
            assert!(!reset.is_complete());
            assert!(reset.verify(&b.node_id));
            assert!(b.inbox().is_empty());
        };
        let mut poisoned = a
            .build_text_packet(&old_b, &long_text(), Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        poisoned.signature.as_mut().unwrap()[0] ^= 0xff;
        let frames = fragment_bytes(
            &poisoned.to_cbor().unwrap(),
            &poisoned.packet_id,
            MAX_FRAGMENT_BYTES,
            Some(&old_b),
            Some(DEFAULT_TTL),
        )
        .unwrap();
        assert!(frames.len() > 1);
        one_reset(&mut b, &frames, &poisoned.packet_id.clone());
        let genuine = a
            .build_text_packet(&old_b, &long_text(), Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        let frames = fragment_bytes(
            &genuine.to_cbor().unwrap(),
            &genuine.packet_id,
            MAX_FRAGMENT_BYTES,
            Some(&old_b),
            Some(DEFAULT_TTL - 1),
        )
        .unwrap();
        one_reset(&mut b, &frames, &genuine.packet_id.clone());
        let garbage_id = "11".repeat(16);
        let frames = fragment_bytes(
            &vec![0xaau8; 500],
            &garbage_id,
            MAX_FRAGMENT_BYTES,
            Some(&old_b),
            Some(DEFAULT_TTL),
        )
        .unwrap();
        assert!(frames.len() > 1);
        one_reset(&mut b, &frames, &garbage_id);
    }

    #[test]
    fn alias_ack_multi_hop_follows_breadcrumb_chain() {
        // A -- R -- B, B rotated, both A and R learned it, the
        // packet still carries the retired address. R breadcrumbs
        // the verified reassembly under the old destination; the
        // ACK comes back signed by the new key, misses the exact
        // lookup, and the bounded chain scan still sends it
        // directed to A: one unicast per hop, no flood.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let relay_options = NodeOptions {
            max_frame_bytes: MAX_FRAGMENT_BYTES,
            ..NodeOptions::named("R")
        };
        let (mut r, r_frames, _) = capturing_node_with(relay_options, 7);
        let (r_directed, _) = directed_capture(&mut r);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let old_b = b.node_id.clone();
        let text = long_text();
        let packet = a
            .build_text_packet(&old_b, &text, Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        b.rotate_identity().unwrap();
        let rotation = drain(&b_frames).pop().unwrap();
        assert_eq!(r.receive(&rotation), ReceiveStatus::Rotation);
        assert_eq!(a.receive(&rotation), ReceiveStatus::Rotation);
        drain(&r_frames);
        drain(&a_frames);
        a.send_reliable(packet.clone(), reliable_now()).unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        let a_id = a.node_id.clone();
        let r_id = r.node_id.clone();
        assert_eq!(feed_frames(&mut r, &fragments, &a_id), ReceiveStatus::Relayed);
        let relayed = drain(&r_frames);
        assert_eq!(relayed.len(), total);
        assert!(drain_directed(&r_directed).is_empty());
        for frame in &relayed {
            let fragment = decode_fragment(frame).unwrap();
            assert_eq!(fragment.destination.as_deref(), Some(old_b.as_str()));
            assert_eq!(fragment.ttl, Some(DEFAULT_TTL - 1));
        }
        assert_eq!(feed_frames(&mut b, &relayed, &r_id), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        let acks = drain_directed(&b_directed);
        assert_eq!(acks.len(), 1, "one complete ACK, no partials");
        assert_eq!(acks[0].0, r_id);
        assert!(drain(&b_frames).is_empty());
        // The relay: exact breadcrumb miss, chain hit, one
        // directed unicast to A and no flood.
        assert_eq!(
            r.receive_from(&acks[0].1, Some(&b.node_id.clone())),
            ReceiveStatus::Ack
        );
        let forwarded = drain_directed(&r_directed);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, a_id);
        assert_eq!(decode_ack(&forwarded[0].1).unwrap().ttl, MAX_ACK_TTL - 1);
        assert!(drain(&r_frames).is_empty(), "the alias ACK flooded");
        a.receive(&forwarded[0].1);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 1);
        assert!(result.missing.is_empty());
    }
    #[test]
    fn alias_poisoned_downstream_repairs_through_the_relay() {
        // A -- R -- B, B rotated, both A and R learned it, the
        // packet still carries the retired address, and a forged
        // chunk of the relayed version is already at B: B's first
        // reassembly fails and resets under its current key. The
        // relay must hear that reset as repair evidence for the
        // packet it cached under the retired address -- refused,
        // the sender's whole retransmission would be consumed by
        // the repair cache as known duplicates with nothing
        // missing, and a poisoned alias packet could never
        // complete through a relay that had already carried it.
        let (mut a, a_frames, _) = capturing_node("A", 1);
        let relay_options = NodeOptions {
            max_frame_bytes: MAX_FRAGMENT_BYTES,
            ..NodeOptions::named("R")
        };
        let (mut r, r_frames, _) = capturing_node_with(relay_options, 7);
        let (r_directed, _) = directed_capture(&mut r);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let (b_directed, _) = directed_capture(&mut b);
        let old_b = b.node_id.clone();
        let text = long_text();
        let packet = a
            .build_text_packet(&old_b, &text, Encryption::Plain, MAX_PACKET_BYTES)
            .unwrap();
        b.rotate_identity().unwrap();
        let rotation = drain(&b_frames).pop().unwrap();
        assert_eq!(r.receive(&rotation), ReceiveStatus::Rotation);
        assert_eq!(a.receive(&rotation), ReceiveStatus::Rotation);
        drain(&r_frames);
        drain(&a_frames);
        a.send_reliable(packet.clone(), reliable_now()).unwrap();
        let fragments = drain(&a_frames);
        let total = fragments.len();
        assert!(total > 1);
        let a_id = a.node_id.clone();
        let r_id = r.node_id.clone();
        assert_eq!(feed_frames(&mut r, &fragments, &a_id), ReceiveStatus::Relayed);
        let relayed = drain(&r_frames);
        assert_eq!(relayed.len(), total);
        assert!(drain_directed(&r_directed).is_empty());
        // The forged chunk lands first, same header and length,
        // valid CRC as anyone can mint; the genuine burst behind
        // it completes a poisoned reassembly, so B delivers
        // nothing and answers with exactly one signed reset under
        // its current key.
        let mut forged = decode_fragment(&relayed[0]).unwrap();
        forged.chunk = vec![0x5a; forged.chunk.len()];
        let forged_frame = encode_fragment(&forged).unwrap();
        assert_eq!(
            b.receive_from(&forged_frame, Some(&r_id)),
            ReceiveStatus::Fragment
        );
        assert_eq!(feed_frames(&mut b, &relayed, &r_id), ReceiveStatus::Invalid);
        assert!(b.inbox().is_empty());
        let acks = drain_directed(&b_directed);
        assert_eq!(acks.len(), 1, "one reset, no partials");
        assert_eq!(acks[0].0, r_id);
        assert!(drain(&b_frames).is_empty());
        let reset = decode_ack(&acks[0].1).unwrap();
        assert!(reset.received.is_empty());
        assert!(reset.verify(&b.node_id));
        assert!(!reset.verify(&old_b));
        // The reset crosses the relay on the breadcrumb chain and
        // reaches the sender, who retransmits every fragment.
        assert_eq!(
            r.receive_from(&acks[0].1, Some(&b.node_id.clone())),
            ReceiveStatus::Ack
        );
        let forwarded = drain_directed(&r_directed);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, a_id);
        assert!(drain(&r_frames).is_empty());
        a.receive(&forwarded[0].1);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(!result.delivered);
        assert_eq!(result.attempts, 2);
        let resent = drain(&a_frames);
        assert_eq!(resent.len(), total);
        // Every resent fragment is a known duplicate at the relay;
        // the reset it heard is the only reason each one repairs
        // its downstream twin instead of dying in the cache.
        feed_frames(&mut r, &resent, &a_id);
        let repaired = drain(&r_frames);
        assert_eq!(
            repaired.len(),
            total,
            "the relay consumed the retransmission without repairing"
        );
        assert!(drain_directed(&r_directed).is_empty());
        for (index, frame) in repaired.iter().enumerate() {
            let fragment = decode_fragment(frame).unwrap();
            assert_eq!(fragment.packet_id, packet.packet_id);
            assert_eq!(fragment.index, index as i128);
            assert_eq!(fragment.destination.as_deref(), Some(old_b.as_str()));
            assert_eq!(fragment.ttl, Some(DEFAULT_TTL - 1));
        }
        assert_eq!(feed_frames(&mut b, &repaired, &r_id), ReceiveStatus::Delivered);
        assert_eq!(b.inbox().len(), 1);
        assert_eq!(b.inbox()[0].text.as_deref(), Some(text.as_str()));
        let acks = drain_directed(&b_directed);
        assert_eq!(acks.len(), 1);
        assert!(decode_ack(&acks[0].1).unwrap().is_complete());
        r.receive_from(&acks[0].1, Some(&b.node_id.clone()));
        let forwarded = drain_directed(&r_directed);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, a_id);
        a.receive(&forwarded[0].1);
        let result = a.poll_reliable(&packet.packet_id).unwrap();
        assert!(result.delivered);
        assert_eq!(result.attempts, 2);
        assert!(result.missing.is_empty());
    }
    #[test]
    fn alias_breadcrumb_ambiguity_floods_never_guesses() {
        // Two chain addresses of one packet id naming different
        // neighbors are two packets, not one return path (an id is
        // only unique per origin): the ACK floods, because a
        // unicast to a reachable wrong neighbor never falls back.
        // The breadcrumbs are seeded directly -- honest traffic
        // cannot mint the id reuse on demand -- but the oracle is
        // the real signed ACK and which channel the relay emits it
        // on. The same neighbor under both addresses still draws
        // the directed unicast, and an exact entry wins first, as
        // before the chain scan existed.
        let (mut r, r_frames, _) = capturing_node("R", 7);
        let (r_directed, _) = directed_capture(&mut r);
        let (mut b, b_frames, _) = capturing_node("B", 2);
        let old_b = b.node_id.clone();
        b.rotate_identity().unwrap();
        let intermediate_b = b.node_id.clone();
        let first = drain(&b_frames).pop().unwrap();
        assert_eq!(r.receive(&first), ReceiveStatus::Rotation);
        b.rotate_identity().unwrap();
        let second = drain(&b_frames).pop().unwrap();
        assert_eq!(r.receive(&second), ReceiveStatus::Rotation);
        assert_eq!(r.resolve(&old_b), b.node_id);
        drain(&r_frames);
        let neighbor = "aa".repeat(32);
        let other = "ee".repeat(32);
        // Ambiguous: different neighbors, so no guess.
        let ambiguous = "cf".repeat(16);
        r.remember_breadcrumb(&ambiguous, &old_b, &neighbor);
        r.remember_breadcrumb(&ambiguous, &intermediate_b, &other);
        let ack = signed_ack(&b, &ambiguous, 2, vec![0, 1], MAX_ACK_TTL);
        assert_eq!(r.receive(&ack), ReceiveStatus::Ack);
        assert!(drain_directed(&r_directed).is_empty(), "guessed a neighbor");
        let flooded = drain(&r_frames);
        assert_eq!(flooded.len(), 1);
        assert_eq!(decode_ack(&flooded[0]).unwrap().ttl, MAX_ACK_TTL - 1);
        // One neighbor under both chain addresses: one return
        // path, directed.
        let agreed = "ce".repeat(16);
        r.remember_breadcrumb(&agreed, &old_b, &neighbor);
        r.remember_breadcrumb(&agreed, &intermediate_b, &neighbor);
        let ack = signed_ack(&b, &agreed, 2, vec![0, 1], MAX_ACK_TTL);
        assert_eq!(r.receive(&ack), ReceiveStatus::Ack);
        let directed = drain_directed(&r_directed);
        assert_eq!(directed.len(), 1);
        assert_eq!(directed[0].0, neighbor);
        assert!(drain(&r_frames).is_empty());
        // An exact entry for the signer wins before the scan, even
        // beside a chain entry naming another neighbor.
        let exact = "cd".repeat(16);
        r.remember_breadcrumb(&exact, &old_b, &neighbor);
        r.remember_breadcrumb(&exact, &b.node_id.clone(), &other);
        let ack = signed_ack(&b, &exact, 2, vec![0, 1], MAX_ACK_TTL);
        assert_eq!(r.receive(&ack), ReceiveStatus::Ack);
        let directed = drain_directed(&r_directed);
        assert_eq!(directed.len(), 1);
        assert_eq!(directed[0].0, other);
        assert!(drain(&r_frames).is_empty());
    }

    #[test]
    fn retry_sweep_rewrites_the_store_file_once_even_on_a_transport_panic() {
        // The measured quadratic, by count at the node: a sweep
        // over 25 queued packets used to rewrite the whole queue
        // file twice per packet (attempt counted, delivered packet
        // removed); batched, it is one atomic save. A transport
        // panic mid-sweep still ends the batch (one save, the
        // mutations before it) and clears the retry guard, so the
        // next sweep works.
        let dir = persistence_temp_dir("retry-batch");
        let store_path = dir.join("store.json");
        let b = plain_node("B", 2);
        let (mut a, _, _) = capturing_node_with(
            NodeOptions {
                store_path: Some(store_path.clone()),
                ..NodeOptions::named("A")
            },
            1,
        );
        a.transmit = None; // nobody in range: every send queues
        for i in 0..25 {
            a.send_text(&b.node_id.clone(), &format!("queued {i}"), Encryption::Plain)
                .unwrap();
        }
        assert_eq!(a.pending().len(), 25);
        let frames: Frames = Rc::new(RefCell::new(Vec::new()));
        let captured = frames.clone();
        a.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            1
        }));
        let before = a.store.save_count();
        assert_eq!(a.retry_pending().len(), 25);
        assert_eq!(a.store.save_count() - before, 1, "one save, not 50");
        assert_eq!(frames.borrow().len(), 25);
        assert_eq!(std::fs::read_to_string(&store_path).unwrap(), "{}");
        // An empty sweep changes nothing and writes nothing.
        let before = a.store.save_count();
        assert!(a.retry_pending().is_empty());
        assert_eq!(a.store.save_count(), before);

        // A transport that panics on the second packet: the panic
        // propagates, the delivered first packet stays delivered
        // on disk, the rest stay queued, and neither the batch nor
        // the retry guard is left holding the node.
        a.transmit = None;
        for i in 0..3 {
            a.send_text(&b.node_id.clone(), &format!("again {i}"), Encryption::Plain)
                .unwrap();
        }
        let calls = Rc::new(Cell::new(0usize));
        let counted = calls.clone();
        a.transmit = Some(Box::new(move |_| {
            counted.set(counted.get() + 1);
            assert!(counted.get() < 2, "transport blew up");
            1
        }));
        let before = a.store.save_count();
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| a.retry_pending()));
        assert!(outcome.is_err());
        assert_eq!(a.store.save_count() - before, 1, "the batch was ended");
        assert_eq!(a.pending().len(), 2);
        // On disk too (a huge max age: the node's clock is T0,
        // the file's stored_at would read as expired by now).
        assert_eq!(
            PacketStore::with_limits(Some(store_path.clone()), 315_360_000.0, 500)
                .unwrap()
                .len()
                .unwrap(),
            2
        );
        a.transmit = Some(Box::new(|_| 1));
        assert_eq!(a.retry_pending().len(), 2, "retry not disabled");
        assert_eq!(std::fs::read_to_string(&store_path).unwrap(), "{}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_received_frame_rewrites_the_store_file_at_most_once() {
        // A packet from a newly heard sender first runs the
        // discovery retry sweep (one batched save) and can then be
        // stored itself when the relay reaches nobody: two
        // whole-file rewrites for one frame before the receive
        // batch. Transmit order is unchanged (sweep first, then
        // the relay), and a transport panic mid-frame still ends
        // the batch with one save and propagates.
        let dir = persistence_temp_dir("frame-batch");
        let store_path = dir.join("store.json");
        let (mut x, x_frames, _) = capturing_node("X", 7);
        let z = plain_node("Z", 8);
        let (mut r, _, _) = capturing_node_with(
            NodeOptions { store_path: Some(store_path.clone()), ..NodeOptions::named("R") },
            9,
        );
        r.transmit = None;
        let queued = r.send_text(&x.node_id.clone(), "queued for X", Encryption::Plain).unwrap();
        let sent: Frames = Rc::new(RefCell::new(Vec::new()));
        let captured = sent.clone();
        r.transmit = Some(Box::new(move |frame| {
            captured.borrow_mut().push(frame.to_vec());
            0 // nobody reached: sweep keeps its packet, relay stores
        }));
        let incoming = x.send_text(&z.node_id.clone(), "for Z", Encryption::Plain).unwrap();
        let frame = x_frames.borrow()[0].clone();
        let before = r.store.save_count();
        assert_eq!(r.receive_from(&frame, Some(&x.node_id.clone())), ReceiveStatus::Stored);
        assert_eq!(r.store.save_count() - before, 1, "one frame, one save");
        let ids: Vec<String> = sent.borrow().iter()
            .map(|f| Packet::from_bytes(f).unwrap().packet_id).collect();
        assert_eq!(ids, vec![queued.packet_id.clone(), incoming.packet_id.clone()],
                   "sweep transmits before the relay, as before");
        assert_eq!(r.pending().len(), 2);

        // Transport panic on the relay, after the sweep mutated
        // the store: panic propagates, batch ended with one save,
        // node still usable (no batch or retry guard left open).
        let dir2 = persistence_temp_dir("frame-batch-panic");
        let (mut y, y_frames, _) = capturing_node("Y", 10);
        let (mut r2, _, _) = capturing_node_with(
            NodeOptions { store_path: Some(dir2.join("store.json")), ..NodeOptions::named("R2") },
            11,
        );
        r2.transmit = None;
        r2.send_text(&y.node_id.clone(), "queued for Y", Encryption::Plain).unwrap();
        let calls = Rc::new(Cell::new(0usize));
        let counted = calls.clone();
        r2.transmit = Some(Box::new(move |_| {
            counted.set(counted.get() + 1);
            assert!(counted.get() < 2, "transport blew up");
            0
        }));
        y.send_text(&z.node_id.clone(), "for Z too", Encryption::Plain).unwrap();
        let frame = y_frames.borrow()[0].clone();
        let y_id = y.node_id.clone();
        let before = r2.store.save_count();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            r2.receive_from(&frame, Some(&y_id))
        }));
        assert!(outcome.is_err(), "panic propagates unchanged");
        assert_eq!(r2.store.save_count() - before, 1, "batch ended on panic");
        r2.transmit = None;
        let before = r2.store.save_count();
        r2.send_text(&z.node_id.clone(), "still works", Encryption::Plain).unwrap();
        assert_eq!(r2.store.save_count() - before, 1, "no batch left open");
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&dir2).unwrap();
    }
}
