//! ResilientMesh Protocol (RMP) — Rust node.
//!
//! An independent node built on the wire layer in `lib.rs`, mirroring
//! the JavaScript node's scope (`impl-js/node.mjs`) and the Python
//! reference node's core behavior (`rmp/node.py`, `rmp/router.py`,
//! `rmp/presence.py`, `rmp/limits.py`) closely enough to join a mesh
//! with them in simulation: signed presence beacons, neighbor
//! discovery with the X25519 key for automatic end-to-end
//! encryption, controlled-flooding relay with deduplication,
//! per-origin rate limiting, fragment reassembly on receive, a
//! minimal in-memory store-and-forward queue, and distance-vector
//! routing (SPEC section 4.7, mirroring `rmp/routing.py`): signed
//! route-update frames from direct neighbors only, Babel's
//! feasibility condition, ETX-like link costs from the beacon
//! reception ratio, damped triggered updates, one-shot retractions,
//! and routed unicast to the next hop with a flood fallback.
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
//!
//! Honest limits of this round: no key rotation or revocation
//! handling (so no retired-address aliases in the route table's
//! self set, a revoked neighbor's route updates are not filtered
//! the way the Python node filters them, and a packet from a
//! revoked origin is not dropped before routing), and no
//! persistence (identity, inbox, queue, routes and ACK tables
//! live in memory; the own route sequence number restarts at 1
//! with the node, as in Python). Unsupported signed frames
//! (rotation, revocation) are dropped, not relayed. Route updates are never relayed either:
//! each node advertises its own table, so an update travels one
//! hop. As in Python, a route update is authenticated to the
//! neighbor that sent it, not to the route's origin, so a lying
//! neighbor can blackhole routed traffic (packets stay end-to-end
//! signed, so it cannot forge or read them).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::{
    decode_ack, decode_base64_canonical, decode_beacon, decode_cbor, decode_fragment,
    decode_route_update, encode_ack, encode_base64, encode_beacon, encode_fragment,
    encode_route_update, fragment_bytes, micros_to_iso, needs_fragmentation,
    node_id_from_public_key, to_hex, Ack, Beacon, FragmentReassembler, Packet, RouteEntry,
    RouteUpdate, Value, MAX_ACK_TTL, MAX_FRAGMENT_BYTES,
};

pub const DEFAULT_TTL: i32 = 5;
pub const BROADCAST_DESTINATION: &str = "*";
pub const MAX_NEIGHBORS: usize = 256;
pub const NEIGHBOR_EXPIRY_MS: i64 = 90_000; // 3 missed 30 s beacon rounds
pub const MAX_FUTURE_SKEW_MS: i64 = 300_000;
/// Minimum gap between accepted beacons from one node (SPEC 4.4).
pub const MIN_BEACON_GAP_MS: i64 = 500;
pub const MAX_INBOX_MESSAGES: usize = 1_000;
pub const MAX_PENDING_PACKETS: usize = 500;
pub const MAX_SEEN_PACKETS: usize = 10_000;
// Per-origin packet budget (SPEC section 4.5): 30 valid packets per
// minute, then a 5-minute block, as in rmp/limits.py.
pub const RATE_LIMIT_PACKETS: usize = 30;
pub const RATE_LIMIT_WINDOW_MS: i64 = 60_000;
pub const RATE_LIMIT_BLOCK_MS: i64 = 300_000;
const MAX_TRACKED_ORIGINS: usize = 1_024;
const MAX_TRACKED_BEACON_SENDERS: usize = 1_024;
const MAX_BEACON_NAME_LEN: usize = 32;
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
/// Largest frame a route update may occupy (the LoRa frame size).
pub const MAX_ROUTE_UPDATE_BYTES: usize = 200;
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

/// One store-and-forward queue entry. `relay` distinguishes a
/// packet this node originated (retried at its original TTL) from
/// one it was relaying (retried with one hop spent, as it would
/// have gone out).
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeOptions {
    pub name: String,
    pub max_neighbors: usize,
    pub max_inbox: usize,
    pub max_pending: usize,
    pub max_routes: usize,
    pub max_seen_destinations: usize,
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
}

impl Default for NodeOptions {
    fn default() -> NodeOptions {
        NodeOptions {
            name: String::new(),
            max_neighbors: MAX_NEIGHBORS,
            max_inbox: MAX_INBOX_MESSAGES,
            max_pending: MAX_PENDING_PACKETS,
            max_routes: MAX_ROUTES,
            max_seen_destinations: MAX_SEEN_DESTINATIONS,
            max_frame_bytes: usize::MAX,
            max_last_ack_sent: MAX_LAST_ACK_SENT,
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
    /// A retraction for a destination with no route (nothing to
    /// remove; the generation is still remembered when the source
    /// table has room for it).
    Ignored,
}

impl RouteUpdateOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            RouteUpdateOutcome::Accepted => "accepted",
            RouteUpdateOutcome::Refreshed => "refreshed",
            RouteUpdateOutcome::Retracted => "retracted",
            RouteUpdateOutcome::Rejected => "rejected",
            RouteUpdateOutcome::Ignored => "ignored",
        }
    }
}

/// The route table: destination -> next hop, sequence number,
/// metric, mirroring `rmp/routing.py` `RouteTable`. Routes to
/// `own_node_id` (via a neighbor) are never stored — a node does
/// not route to itself through someone else. Times are
/// milliseconds on the node's clock, passed in by the caller.
pub struct RouteTable {
    own_node_id: String,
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
            expiry_ms,
            max_routes,
            max_seen_destinations,
            own_seqno: 1,
            routes: Vec::new(),
            seen: Vec::new(),
        }
    }

    pub fn own_seqno(&self) -> i64 {
        self.own_seqno
    }

    /// Increment this node's router sequence number and return it.
    /// Used when the node must override stale information about
    /// itself; not called periodically (see `own_seqno`).
    pub fn bump_own_seqno(&mut self) -> i64 {
        self.own_seqno += 1;
        self.own_seqno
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
    /// cost moved, but never re-routes it.
    pub fn update(
        &mut self,
        destination: &str,
        next_hop: &str,
        seqno: i128,
        advertised_metric: i128,
        link_cost: i64,
        now_ms: i64,
    ) -> RouteUpdateOutcome {
        if destination == self.own_node_id || next_hop == self.own_node_id {
            return RouteUpdateOutcome::Rejected; // never route to/via self
        }
        if !(1..=i64::MAX as i128).contains(&seqno) {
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
                // The route is gone but the generation is remembered
                // (a retraction was seen): a finite advertisement
                // from the same generation is stale and must not
                // resurrect it.
                return RouteUpdateOutcome::Rejected;
            };
            let new_metric = advertised_metric + link_cost;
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
        // information.
        if !self.routes.iter().any(|r| r.destination == destination)
            && self.routes.len() >= self.max_routes
        {
            return RouteUpdateOutcome::Rejected; // table full
        }
        self.store(
            destination,
            next_hop,
            seqno,
            advertised_metric + link_cost,
            link_cost,
            now_ms,
        )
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
                    self.seen.remove(pos);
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
        self.seen
            .retain(|(_, _, expires_at_ms)| now_ms <= *expires_at_ms);
        expired.sort_by(|a, b| a.destination.cmp(&b.destination));
        expired
    }
}

// The CBOR packet form spells packet_id/destination as raw bytes, so
// it only represents the canonical hex forms. Anything else (a JSON
// packet with a free-form id or destination) relays in JSON, where
// the signature still verifies: the signature covers the semantic
// fields, not the encoding.
fn encode_packet(packet: &Packet) -> Option<Vec<u8>> {
    let lower_hex = |s: &str, len: usize| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let cbor_fits = lower_hex(&packet.packet_id, 32)
        && (packet.destination == BROADCAST_DESTINATION || lower_hex(&packet.destination, 64));
    if cbor_fits {
        if let Ok(frame) = packet.to_cbor() {
            return Some(frame);
        }
    }
    packet.to_json().ok().map(String::into_bytes)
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

/// Called with each delivered inbox entry, as it is delivered.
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

    signing_key: SigningKey,
    encryption_secret: StaticSecret,
    signing_pubkey: [u8; 32],
    encryption_pubkey: [u8; 32],

    max_neighbors: usize,
    max_inbox: usize,
    max_pending: usize,
    max_frame_bytes: usize,
    max_last_ack_sent: usize,
    now_ms: Box<dyn FnMut() -> i64>,

    inbox: VecDeque<InboxEntry>,
    inbox_dropped: usize,
    // Oldest first; refreshing a neighbor moves it to the newest
    // place, so the cap and expiry judge the longest-silent first.
    neighbors: Vec<Neighbor>,
    pending: Vec<PendingEntry>,
    pending_dropped: usize,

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
    // ACKs already forwarded, as (packet_id, bitmap, signer key):
    // the signer is part of the key, so a forged ACK signed with
    // an attacker's own key cannot deduplicate-block the genuine
    // ACK. Oldest first, bounded by MAX_SEEN_ACKS.
    seen_acks: VecDeque<(String, Vec<u8>, Vec<u8>)>,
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
    // Distance-vector routes (SPEC section 4.7): destination ->
    // next hop, sequence number, metric. A unicast packet with a
    // known route is sent to its next hop instead of flooded;
    // without a route it floods as before.
    routes: RouteTable,
}

impl MeshNode {
    /// A node with a fresh random identity (Ed25519 signing seed and
    /// X25519 encryption seed from the system randomness source).
    pub fn generate(options: NodeOptions) -> NodeResult<MeshNode> {
        MeshNode::from_seeds(options, random_bytes::<32>()?, random_bytes::<32>()?)
    }

    /// A node from fixed identity seeds: the Ed25519 signing seed
    /// and the X25519 encryption secret. Deterministic, which the
    /// tests use; nothing is persisted either way.
    pub fn from_seeds(
        options: NodeOptions,
        signing_seed: [u8; 32],
        encryption_seed: [u8; 32],
    ) -> NodeResult<MeshNode> {
        for (what, cap) in [
            ("max_neighbors", options.max_neighbors),
            ("max_inbox", options.max_inbox),
            ("max_pending", options.max_pending),
            ("max_routes", options.max_routes),
            ("max_seen_destinations", options.max_seen_destinations),
            ("max_frame_bytes", options.max_frame_bytes),
            ("max_last_ack_sent", options.max_last_ack_sent),
        ] {
            if cap < 1 {
                return fail(format!("{what} must be a positive integer"));
            }
        }
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let signing_pubkey = *signing_key.verifying_key().as_bytes();
        let encryption_secret = StaticSecret::from(encryption_seed);
        let encryption_pubkey = *X25519PublicKey::from(&encryption_secret).as_bytes();
        let node_id = node_id_from_public_key(&signing_pubkey);
        Ok(MeshNode {
            name: options.name,
            routes: RouteTable::new(
                node_id.clone(),
                ROUTE_EXPIRY_MS,
                options.max_routes,
                options.max_seen_destinations,
            ),
            node_id,
            transmit: None,
            transmit_to: None,
            on_message: None,
            signing_key,
            encryption_secret,
            signing_pubkey,
            encryption_pubkey,
            max_neighbors: options.max_neighbors,
            max_inbox: options.max_inbox,
            max_pending: options.max_pending,
            max_frame_bytes: options.max_frame_bytes,
            max_last_ack_sent: options.max_last_ack_sent,
            now_ms: Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }),
            inbox: VecDeque::new(),
            inbox_dropped: 0,
            neighbors: Vec::new(),
            pending: Vec::new(),
            pending_dropped: 0,
            beacon_counter: 0,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            rate: Vec::new(),
            last_accepted_beacon: Vec::new(),
            reassembler: FragmentReassembler::new(),
            retrying: false,
            ack_tracker: Vec::new(),
            seen_acks: VecDeque::new(),
            ack_breadcrumbs: Vec::new(),
            sent_packet_ids: Vec::new(),
            completed_fragments: Vec::new(),
            last_ack_sent: Vec::new(),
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
        self.signing_pubkey
    }

    pub fn encryption_pubkey(&self) -> [u8; 32] {
        self.encryption_pubkey
    }

    pub fn short_id(&self) -> &str {
        &self.node_id[..8]
    }

    pub fn inbox(&self) -> &VecDeque<InboxEntry> {
        &self.inbox
    }

    pub fn inbox_dropped(&self) -> usize {
        self.inbox_dropped
    }

    pub fn neighbors(&self) -> &[Neighbor] {
        &self.neighbors
    }

    pub fn pending(&self) -> &[PendingEntry] {
        &self.pending
    }

    pub fn pending_dropped(&self) -> usize {
        self.pending_dropped
    }

    /// All live routes, sorted by destination (expired routes are
    /// pruned first, silently — no retraction).
    pub fn routes(&mut self) -> Vec<Route> {
        let now_ms = self.now_ms();
        self.routes.all_routes(now_ms)
    }

    /// The live route to `destination`, or `None` when unknown,
    /// expired, or the destination is this node itself.
    pub fn route_to(&mut self, destination: &str) -> Option<Route> {
        if destination == self.node_id || destination == BROADCAST_DESTINATION {
            return None;
        }
        let now_ms = self.now_ms();
        self.routes.lookup(destination, now_ms)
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
                let reached = transmit(frame);
                self.transmit = Some(transmit);
                reached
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
                let handed = transmit_to(target, frame);
                self.transmit_to = Some(transmit_to);
                handed
            }
            None => false,
        }
    }

    // The route to use for `packet`, or None when it must flood:
    // broadcasts and packets for this node never route, and the
    // next hop must be a current (unexpired) neighbor.
    fn route_for(&mut self, packet: &Packet) -> Option<Route> {
        if packet.destination == BROADCAST_DESTINATION || packet.destination == self.node_id {
            return None;
        }
        let now_ms = self.now_ms();
        let route = self.routes.lookup(&packet.destination, now_ms)?;
        let neighbor_current = self.neighbors.iter().any(|info| {
            info.node_id == route.next_hop && now_ms - info.last_seen_ms <= NEIGHBOR_EXPIRY_MS
        });
        if neighbor_current {
            Some(route)
        } else {
            None
        }
    }

    // Record that this node relayed a packet with `ttl` hops left,
    // raising the recorded best TTL (never lowering it, and never
    // for a packet originated here). A flood fallback restarts the
    // TTL, so the relayed copy can carry more hops than the copy
    // received; without this, a copy of the node's own flood
    // coming back would look better than what it received and be
    // relayed a second time (SPEC section 4.7).
    fn note_relayed_ttl(&mut self, origin: &str, packet_id: &str, ttl: i32) {
        if let Some(best) = self
            .seen
            .get_mut(&(origin.to_string(), packet_id.to_string()))
        {
            if let Some(current) = best {
                if ttl > *current {
                    *current = ttl;
                }
            }
        }
    }

    // Transmit only the selected fragments of `packet`, mirroring
    // rmp/node.py Node._transmit_fragments: when a route to the
    // destination is known and a directed callback exists, each
    // fragment is unicast to the next hop; a fragment whose next
    // hop refuses falls back to flooding with the fragment's TTL
    // version restarted to DEFAULT_TTL (a new version, so it never
    // mixes with the directed one at a reassembler), recording
    // the relayed TTL before transmitting so a copy of the flood
    // coming back looks like a duplicate. Without a route the
    // fragments flood. Returns the largest number of neighbors
    // any one fragment reached (0 = every fragment reached
    // nobody), which is what the store-and-forward decision reads.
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
                // Next hop unreachable: flood this fragment with a
                // restarted TTL version, as the Python reference
                // does per fragment.
                let flooded = match decode_fragment(fragment) {
                    Ok(mut decoded) => {
                        decoded.ttl = Some(DEFAULT_TTL);
                        encode_fragment(&decoded).unwrap_or_else(|_| fragment.clone())
                    }
                    Err(_) => fragment.clone(),
                };
                self.note_relayed_ttl(&packet.origin, &packet.packet_id, DEFAULT_TTL);
                reached = reached.max(self.transmit_frame(&flooded));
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
        let lower_hex = |s: &str, len: usize| {
            s.len() == len
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        lower_hex(&packet.packet_id, 32)
            && (packet.destination == BROADCAST_DESTINATION || lower_hex(&packet.destination, 64))
    }

    fn transmit_packet(&mut self, packet: &Packet) -> usize {
        let Some(frame) = encode_packet(packet) else {
            // Unencodable in either form: reached nobody, so the
            // caller queues it like any other unreached packet.
            return 0;
        };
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
        // over-cap frame, as it did before fragmentation existed.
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
                return self.transmit_fragments(packet, &fragments, &indices);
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
                    return 1; // handed to the next hop
                }
                // The next hop refused (out of range, offline, frame
                // lost): fall back to flooding with the TTL
                // restarted to DEFAULT_TTL, so hops spent walking
                // toward a dead next hop do not count against the
                // flood that routes around it. The restart is
                // narrow: only a failed directed send restarts the
                // TTL. Record the relayed TTL before transmitting,
                // so a copy of this flood coming back looks like a
                // duplicate, not a second flood.
                let mut restarted = packet.clone();
                restarted.ttl = DEFAULT_TTL;
                self.note_relayed_ttl(&packet.origin, &packet.packet_id, DEFAULT_TTL);
                return match encode_packet(&restarted) {
                    Some(restarted_frame) => self.transmit_frame(&restarted_frame),
                    None => 0,
                };
            }
        }
        self.transmit_frame(&frame)
    }

    // -- presence beacons (SPEC section 4.4) ---------------------------

    /// Announce this node to direct neighbors: a signed beacon with
    /// this node's X25519 public key. Beacons are presence, not
    /// messages: never queued, never relayed. Returns the frame.
    pub fn send_beacon(&mut self) -> NodeResult<Vec<u8>> {
        self.prune_neighbors();
        self.beacon_counter += 1;
        let mut beacon = Beacon {
            node_id: self.node_id.clone(),
            signing_pubkey: self.signing_pubkey.to_vec(),
            encryption_pubkey: self.encryption_pubkey.to_vec(),
            counter: self.beacon_counter as i128,
            timestamp_us: self.now_ms() as i128 * 1000,
            name: self.name.chars().take(MAX_BEACON_NAME_LEN).collect(),
            signature: vec![0u8; 64],
        };
        // The signature covers keys 1-6 as canonical CBOR, as in
        // rmp/presence.py Beacon.signing_bytes.
        let signing_bytes = beacon
            .signing_bytes()
            .map_err(|e| NodeError(e.to_string()))?;
        beacon.signature = self.signing_key.sign(&signing_bytes).to_bytes().to_vec();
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
        let mut removed = Vec::new();
        self.neighbors.retain(|info| {
            if now_ms - info.last_seen_ms > NEIGHBOR_EXPIRY_MS {
                removed.push(info.node_id.clone());
                false
            } else {
                true
            }
        });
        let mut retracted: Vec<(String, i64, i64)> = Vec::new();
        for node_id in &removed {
            for route in self.routes.remove_via(node_id) {
                retracted.push((route.destination, INFINITY_METRIC, route.seqno));
            }
        }
        if !retracted.is_empty() {
            // Best effort: a retraction that cannot be encoded or
            // reaches nobody still leaves expiry to clean up.
            let _ = self.advertise_entries(retracted);
        }
        removed
    }

    /// The X25519 key learned from a neighbor's beacon, or `None`.
    /// Expired neighbors are pruned first, so a gone node's key is
    /// forgotten and automatic encryption stops for it.
    pub fn known_encryption_key(&mut self, node_id: &str) -> Option<[u8; 32]> {
        self.prune_neighbors();
        self.neighbors
            .iter()
            .find(|info| info.node_id == node_id)
            .map(|info| info.encryption_pubkey)
    }

    fn handle_beacon(&mut self, frame: &[u8]) -> ReceiveStatus {
        let beacon = match decode_beacon(frame) {
            Ok(beacon) => beacon,
            Err(_) => return ReceiveStatus::Invalid,
        };
        if beacon.counter < 1
            || beacon.timestamp_us <= 0
            || beacon.name.chars().count() > MAX_BEACON_NAME_LEN
        {
            return ReceiveStatus::Invalid;
        }
        if beacon.node_id == self.node_id {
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
            if now_ms - last_accepted < MIN_BEACON_GAP_MS {
                return ReceiveStatus::Invalid;
            }
        }
        if !beacon.verify() {
            return ReceiveStatus::Invalid;
        }
        // Clock-skew guard: a beacon from the far future is not credible.
        if beacon.timestamp_us > (now_ms + MAX_FUTURE_SKEW_MS) as i128 * 1000 {
            return ReceiveStatus::Invalid;
        }
        self.prune_neighbors_at(now_ms);
        let existing = self
            .neighbors
            .iter()
            .find(|info| info.node_id == beacon.node_id)
            .map(|info| (info.counter, info.timestamp_us, info.reception.clone()));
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
        if existing.is_none() {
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
    /// expire together.
    pub fn advertise_routes(&mut self) -> NodeResult<usize> {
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

    // Send (destination, metric, seqno) entries to direct
    // neighbors as signed route-update frames, at most
    // MAX_ROUTES_PER_UPDATE entries per frame (a frame must fit a
    // LoRa frame). Entries are sorted by destination inside each
    // frame, as the Python reference signs and encodes them, so
    // the signature covers the same bytes in both implementations.
    // Returns the number of frames sent; an empty list sends
    // nothing.
    fn advertise_entries(&mut self, entries: Vec<(String, i64, i64)>) -> NodeResult<usize> {
        let mut frames = 0;
        for chunk in entries.chunks(MAX_ROUTES_PER_UPDATE) {
            let mut sorted: Vec<(String, i64, i64)> = chunk.to_vec();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let mut update = RouteUpdate {
                signer_pubkey: self.signing_pubkey.to_vec(),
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
            update.signature = self.signing_key.sign(&signing_bytes).to_bytes().to_vec();
            let frame = encode_route_update(&update).map_err(|e| NodeError(e.to_string()))?;
            self.transmit_frame(&frame);
            frames += 1;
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
    // its own table, so an update only ever travels one hop.
    fn handle_route_update(&mut self, frame: &[u8]) -> ReceiveStatus {
        let update = match decode_route_update(frame) {
            Ok(update) => update,
            Err(_) => return ReceiveStatus::RouteUpdate,
        };
        // Structure the wire layer does not check (the Python
        // decoder rejects the whole frame for any of these): at
        // most MAX_ROUTES_PER_UPDATE entries, no destination twice,
        // metric and sequence number in range.
        let mut destinations: Vec<&str> = Vec::new();
        for entry in &update.entries {
            if destinations.contains(&entry.destination.as_str())
                || !(0..=INFINITY_METRIC as i128).contains(&entry.metric)
                || !(1..=i64::MAX as i128).contains(&entry.seqno)
            {
                return ReceiveStatus::RouteUpdate;
            }
            destinations.push(&entry.destination);
        }
        if update.entries.len() > MAX_ROUTES_PER_UPDATE {
            return ReceiveStatus::RouteUpdate;
        }
        let sender_id = node_id_from_public_key(&update.signer_pubkey);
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
            let _ = self.advertise_entries(changed);
        }
        ReceiveStatus::RouteUpdate
    }

    // -- sending -------------------------------------------------------

    fn create_packet(
        &mut self,
        packet_type: &str,
        destination: &str,
        payload: Value,
    ) -> NodeResult<Packet> {
        let mut packet = Packet {
            packet_type: packet_type.to_string(),
            packet_id: to_hex(&random_bytes::<16>()?),
            origin: self.node_id.clone(),
            origin_pubkey: self.signing_pubkey.to_vec(),
            destination: destination.to_string(),
            ttl: DEFAULT_TTL,
            timestamp: micros_to_iso(self.now_ms() as i128 * 1000),
            payload,
            signature: None,
        };
        let signing_bytes = packet
            .signing_bytes()
            .map_err(|e| NodeError(e.to_string()))?;
        packet.signature = Some(self.signing_key.sign(&signing_bytes).to_bytes().to_vec());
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
        while self.sent_packet_ids.len() > MAX_SENT_PACKETS {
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
        if self.transmit_packet(&packet) == 0 {
            self.queue_pending(packet.clone(), false);
        }
        packet
    }

    fn build_text_packet(
        &mut self,
        destination: &str,
        text: &str,
        encryption: Encryption,
    ) -> NodeResult<Packet> {
        let key = match encryption {
            Encryption::Plain => None,
            Encryption::To(key) => Some(*key),
            Encryption::Auto => {
                if destination == BROADCAST_DESTINATION {
                    None
                } else {
                    self.known_encryption_key(destination)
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
        self.create_packet("TEXT", destination, payload)
    }

    /// Send a text message, encrypted end to end or readable
    /// according to `encryption` (see [`Encryption`]). Best-effort:
    /// no ACK, no retransmission — see `send_text_reliable` for
    /// the reliable variant. With a frame cap set
    /// (`NodeOptions::max_frame_bytes`) a long text is fragmented
    /// on send like any other packet.
    pub fn send_text(
        &mut self,
        destination: &str,
        text: &str,
        encryption: Encryption,
    ) -> NodeResult<Packet> {
        let packet = self.build_text_packet(destination, text, encryption)?;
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
    /// Only fragmented unicast packets take the reliable path. A
    /// packet that fits one frame, and any broadcast (no single
    /// receiver to ACK it), is sent best-effort exactly like
    /// `send_text`, and the result says so (`delivered` false,
    /// `attempts` 0, a note): there are no fragments to
    /// retransmit, and nothing to ACK that the sender does not
    /// already know. A text too long to fragment (over 128
    /// fragments) is an error and nothing is sent.
    pub fn send_text_reliable(
        &mut self,
        destination: &str,
        text: &str,
        encryption: Encryption,
        options: ReliableOptions,
    ) -> NodeResult<(Packet, DeliveryResult)> {
        let packet = self.build_text_packet(destination, text, encryption)?;
        let result = self.send_reliable(packet.clone(), options)?;
        Ok((packet, result))
    }

    /// Reliably send an already built (signed) packet; see
    /// `send_text_reliable` for the contract. The tracker entry is
    /// created before the first transmission, so an ACK can never
    /// arrive for a packet nobody is tracking. The packet is
    /// fragmented at the smaller of the node's frame cap and the
    /// 200-byte LoRa frame: reliable delivery is defined over
    /// fragments, whatever transport the caller wired up.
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
        let encoded = packet.to_cbor().map_err(|e| NodeError(e.to_string()))?;
        if !needs_fragmentation(&encoded, frame_cap) {
            return Ok(best_effort(
                self,
                packet,
                "packet fits one frame: sent best-effort, delivery unknown",
            ));
        }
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
        // MAX_TRACKED_PACKETS the oldest tracked send is evicted
        // the same way, so memory stays bounded.
        if let Some(pos) = self
            .ack_tracker
            .iter()
            .position(|state| state.packet.packet_id == packet.packet_id)
        {
            let replaced = self.ack_tracker.remove(pos);
            self.queue_pending(replaced.packet, false);
        }
        while self.ack_tracker.len() >= MAX_TRACKED_PACKETS {
            let evicted = self.ack_tracker.remove(0);
            self.queue_pending(evicted.packet, false);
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
    /// arrived (it was lost, or a reset is still in flight), there
    /// is nothing missing to resend, so after the wait the send
    /// gives up and stores the packet instead of counting a
    /// delivery nobody confirmed.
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
        if missing.is_empty() || state.attempts >= state.max_attempts {
            let state = self.ack_tracker.remove(pos);
            let stored = self.queue_pending(state.packet.clone(), false);
            let note = if missing.is_empty() {
                format!(
                    "gave up after {} attempts; every fragment was \
                     confirmed held but no complete ACK arrived",
                    state.attempts
                )
            } else {
                format!(
                    "gave up after {} attempts; {} of {} fragments unconfirmed",
                    state.max_attempts,
                    missing.len(),
                    state.total
                )
            };
            return Some(state.result(false, stored, note));
        }
        let packet = state.packet.clone();
        let fragments = state.fragments.clone();
        self.transmit_fragments(&packet, &fragments, &missing);
        let now_ms = self.now_ms();
        let state = &mut self.ack_tracker[pos];
        state.attempts += 1;
        state.fragments_sent += missing.len();
        state.last_attempt_ms = now_ms;
        Some(state.pending_result())
    }

    /// SOS is a broadcast: every node delivers and relays it.
    pub fn send_sos(&mut self, text: &str) -> NodeResult<Packet> {
        let payload = text_map(vec![("text", Value::Text(text.to_string()))]);
        let packet = self.create_packet("SOS", BROADCAST_DESTINATION, payload)?;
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
            .encryption_secret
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
    /// fragment, ACK or route update). Returns what was done.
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
    /// flood, exactly as before routed ACKs existed. It is not
    /// neighbor discovery: beacons alone teach neighbors and keys.
    pub fn receive_from(&mut self, frame: &[u8], from: Option<&str>) -> ReceiveStatus {
        if frame.is_empty() {
            return ReceiveStatus::Invalid;
        }
        if frame[0] == b'{' {
            return self.receive_packet_bytes(frame); // JSON packet
        }
        let marker = match decode_cbor(frame) {
            Ok(decoded) => match decoded.get_int_key(1) {
                Some(Value::Text(marker)) => marker.clone(),
                _ => return self.receive_packet_bytes(frame),
            },
            Err(_) => return ReceiveStatus::Invalid,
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
            _ if marker.starts_with("RMP-") => {
                // Rotation/revocation: not handled here.
                ReceiveStatus::Dropped
            }
            _ => self.receive_packet_bytes(frame),
        }
    }

    // -- fragment ACKs (SPEC section 6.6) ------------------------------

    fn remember_seen_ack(&mut self, key: (String, Vec<u8>, Vec<u8>)) {
        self.seen_acks.push_back(key);
        while self.seen_acks.len() > MAX_SEEN_ACKS {
            self.seen_acks.pop_front();
        }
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
            while self.ack_breadcrumbs.len() > MAX_ACK_BREADCRUMBS {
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
        while self.completed_fragments.len() > MAX_COMPLETED_FRAGMENTS {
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
    // destination can produce an ACK the sender trusts. Marked as
    // seen first, so the copy that comes back through the flood
    // is not forwarded again by this node.
    fn send_ack(
        &mut self,
        packet_id: &str,
        total: usize,
        received: &[usize],
        next_hop: Option<&str>,
    ) {
        let received: Vec<i128> = received.iter().map(|&index| index as i128).collect();
        let Ok(mut ack) = Ack::new(packet_id.to_string(), total as i128, received, MAX_ACK_TTL)
        else {
            return;
        };
        ack.signer_pubkey = self.signing_pubkey.to_vec();
        let Ok(signing_bytes) = ack.signing_bytes() else {
            return;
        };
        ack.signature = self.signing_key.sign(&signing_bytes).to_bytes().to_vec();
        self.remember_seen_ack((
            ack.packet_id.clone(),
            ack.bitmap.clone(),
            ack.signer_pubkey.clone(),
        ));
        if let Ok(raw) = encode_ack(&ack) {
            self.transmit_ack_frame(&raw, next_hop);
        }
    }

    // Empty-bitmap ACK: "my reassembly of this packet failed
    // verification and was discarded — retransmit everything".
    // Signed like any ACK, so only the real destination can reset
    // a sender's tracker.
    fn send_reset_ack(&mut self, packet_id: &str, total: usize, next_hop: Option<&str>) {
        self.last_ack_sent
            .retain(|(k, _)| k != &(packet_id.to_string(), total));
        self.send_ack(packet_id, total, &[], next_hop);
    }

    // Record an ACK against a tracked reliable send. True only
    // when it belongs to the tracked packet AND is genuine:
    // signed by the packet's destination, right fragment count.
    // Completion needs a single complete ACK — partial bitmaps
    // only say which unauthenticated fragment bytes the
    // destination holds, and their union can cover every index
    // while no version ever verified. An empty bitmap is the
    // destination's reset: every confirmation is cleared.
    fn record_ack(state: &mut ReliableState, ack: &Ack) -> bool {
        if ack.total != state.total as i128 || !ack.verify(&state.destination) {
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

    // An ACK frame arrived: record it if it answers a packet this
    // node sent reliably, then forward it onward once — unless
    // this node is its final recipient (it originated the packet)
    // or its TTL is spent. Verification happens before the ACK is
    // remembered: a relay verifies the signature against the
    // signer key in the frame and deduplicates per signer, so a
    // forged ACK injected mid-path — garbage signature under the
    // destination's key, or a valid signature under an attacker's
    // key — cannot poison the deduplication and eat the genuine
    // ACK. Forwarding follows the breadcrumb return path when one
    // is recorded, flooding otherwise (and whenever the directed
    // send is refused).
    fn handle_ack(&mut self, frame: &[u8]) {
        let Ok(ack) = decode_ack(frame) else {
            return; // malformed ACK: ignored silently
        };
        if let Some(state) = self
            .ack_tracker
            .iter_mut()
            .find(|state| state.packet.packet_id == ack.packet_id)
        {
            if Self::record_ack(state, &ack) {
                return; // genuine ACK for my packet: it ends here
            }
            // Rejected by the tracker: not eaten. An id is only
            // unique per origin, so this may answer another
            // origin's packet reusing the id for a different
            // destination — it falls through to the relay path.
        }
        // The ACK's signer is the destination it answers for.
        let signer_id = node_id_from_public_key(&ack.signer_pubkey);
        if self
            .sent_packet_ids
            .iter()
            .find(|(id, _)| id == &ack.packet_id)
            .is_some_and(|(_, destinations)| destinations.contains(&signer_id))
        {
            // I originated this packet to that destination
            // best-effort (or the tracker already rejected the
            // ACK): it ends here too. The same id signed by a
            // different destination is relayed below.
            return;
        }
        if !ack.verify_signer() {
            return; // forged signature: neither remembered nor forwarded
        }
        let key = (
            ack.packet_id.clone(),
            ack.bitmap.clone(),
            ack.signer_pubkey.clone(),
        );
        if self.seen_acks.contains(&key) {
            return; // already forwarded this exact ACK
        }
        self.remember_seen_ack(key);
        if ack.ttl <= 1 {
            return; // last hop: no further forwarding
        }
        let Ok(forwarded) = encode_ack(&ack.forwarded()) else {
            return;
        };
        let next_hop = self
            .ack_breadcrumbs
            .iter()
            .find(|((id, destination), _)| id == &ack.packet_id && destination == &signer_id)
            .map(|(_, neighbor)| neighbor.clone());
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
        if fragment.destination.as_deref() == Some(self.node_id.as_str()) {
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
        let now_ms = self.now_ms();
        let completed = match self.reassembler.add_with_chunks_at(frame, now_ms) {
            Ok(completed) => completed,
            Err(_) => return ReceiveStatus::Fragment,
        };
        let Some((completed, chunks)) = completed else {
            // Partial: if this fragment is for us, ACK what we
            // hold — but only when the bitmap changed, so a
            // duplicate fragment does not trigger a repeat ACK.
            // The snapshot is this fragment's exact version and
            // this destination's partial, and the ACK goes
            // straight back to the neighbor that delivered the
            // fragment.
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
                        self.send_ack(&fragment.packet_id, total, &indices, from);
                        self.remember_last_ack(&fragment.packet_id, total, received);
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
                // Unparseable reassembly addressed to us: a forged
                // fragment (valid CRC, wrong bytes) can do this.
                // Tell the sender to retransmit everything instead
                // of leaving it to believe the partial bitmaps.
                if fragment.destination.as_deref() == Some(self.node_id.as_str()) {
                    self.send_reset_ack(&fragment.packet_id, total, from);
                }
                return ReceiveStatus::Invalid;
            }
        };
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
                && packet.destination != self.node_id
                && packet.destination != BROADCAST_DESTINATION
                && packet.origin != self.node_id
                && verified
                && tracked_destination.as_deref() != Some(packet.destination.as_str())
            {
                self.remember_breadcrumb(&packet.packet_id, &packet.destination, from_node);
            }
        }
        if packet.destination == self.node_id && !verified {
            // Poisoned reassembly: one forged fragment with the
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
            return self.handle_packet(packet);
        }
        if packet.destination == self.node_id && packet.ttl > 0 {
            // Route first, then confirm: the sender stops
            // retransmitting on a complete ACK and counts it as
            // delivery, so the ACK must mean the packet was
            // actually delivered here — the router can still drop
            // a verified packet (the origin crossed its rate-limit
            // budget). A duplicate was delivered by its first
            // copy, so it confirms too. Anything else gets the
            // reset, like a poisoned reassembly.
            let result = self.handle_packet(packet.clone());
            if matches!(result, ReceiveStatus::Delivered | ReceiveStatus::Duplicate) {
                self.remember_completed(&packet.packet_id, total, &chunks);
                let all: Vec<usize> = (0..total).collect();
                self.send_ack(&packet.packet_id, total, &all, from);
            } else {
                self.send_reset_ack(&fragment.packet_id, total, from);
            }
            return result;
        }
        self.handle_packet(packet)
    }

    fn receive_packet_bytes(&mut self, frame: &[u8]) -> ReceiveStatus {
        match Packet::from_bytes(frame) {
            Ok(packet) => self.handle_packet(packet),
            Err(_) => ReceiveStatus::Invalid,
        }
    }

    // Controlled flooding, mirroring rmp/router.py Router.handle —
    // including its order of checks, which is load-bearing:
    // deduplication first, then the TTL-0 drop WITHOUT remembering
    // (a dead copy must not poison a later live copy of the same
    // packet), then validity, then the per-origin rate limit, and
    // only then is the packet remembered.
    fn handle_packet(&mut self, packet: Packet) -> ReceiveStatus {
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
            return ReceiveStatus::Invalid; // origin/key mismatch or bad signature
        }
        // Only validly signed packets count against an origin's
        // budget, and a better-TTL copy of an already-processed
        // packet is not charged again: the origin already paid for
        // it once.
        if !already_seen && !self.rate_check(&packet.origin) {
            return ReceiveStatus::RateLimited;
        }
        self.remember(&packet.origin, &packet.packet_id, Some(packet.ttl));

        let is_mine = packet.destination == self.node_id;
        let is_broadcast = packet.destination == BROADCAST_DESTINATION;
        if (is_mine || is_broadcast) && !already_seen {
            self.deliver(packet.clone());
        }
        if is_mine {
            return ReceiveStatus::Delivered; // reached its destination; no relay
        }

        // Relay the flooded copy with one hop spent. With TTL 1 the
        // relayed copy carries TTL 0 and the next node drops it
        // unremembered, exactly as the Python router forwards it.
        let mut forwarded = packet.clone();
        forwarded.ttl -= 1;
        let reached = self.transmit_packet(&forwarded);
        // Store-and-forward: a unicast relay that reached nobody is
        // kept for the next neighbor. (The transmit contract
        // reports how many neighbors were reached, not which, so
        // "somebody heard it" is where this node's responsibility
        // ends; the Python router can also store when the
        // destination itself was not among those reached.)
        // Broadcasts are not stored by a relay — the origin stores
        // its own when nobody heard it.
        if !is_broadcast && reached == 0 {
            self.queue_pending(packet, true);
            return ReceiveStatus::Stored;
        }
        ReceiveStatus::Relayed
    }

    fn deliver(&mut self, packet: Packet) {
        let mut text = None;
        match packet.packet_type.as_str() {
            "TEXT" => {
                if !truthy(packet.payload.get_text_key("encrypted")) {
                    text = packet
                        .payload
                        .get_text_key("text")
                        .and_then(Value::as_text)
                        .map(str::to_string);
                } else if packet.destination == self.node_id {
                    // Delivered, but not readable by this node when
                    // decryption fails: text stays None.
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
        if let Some(mut on_message) = self.on_message.take() {
            on_message(&entry);
            self.on_message = Some(on_message);
        }
        self.inbox.push_back(entry);
        while self.inbox.len() > self.max_inbox {
            self.inbox.pop_front();
            self.inbox_dropped += 1;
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
        while self.seen.len() >= MAX_SEEN_PACKETS {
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
                .retain(|t| *t > now_ms - RATE_LIMIT_WINDOW_MS);
            if entry.arrivals.len() >= RATE_LIMIT_PACKETS {
                entry.blocked_until_ms = now_ms + RATE_LIMIT_BLOCK_MS;
                self.rate.push((origin, entry));
                return false;
            }
            entry.arrivals.push(now_ms);
            self.rate.push((origin, entry));
            return true;
        }
        while self.rate.len() >= MAX_TRACKED_ORIGINS {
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

    // Queue a packet for store-and-forward. Returns whether the
    // packet is queued afterwards (already queued counts: it is
    // stored either way).
    fn queue_pending(&mut self, packet: Packet, relay: bool) -> bool {
        if self
            .pending
            .iter()
            .any(|e| e.packet.origin == packet.origin && e.packet.packet_id == packet.packet_id)
        {
            return true;
        }
        let packet_id = packet.packet_id.clone();
        let origin = packet.origin.clone();
        self.pending.push(PendingEntry { packet, relay });
        while self.pending.len() > self.max_pending {
            self.pending.remove(0); // oldest forgotten first, and counted
            self.pending_dropped += 1;
        }
        self.pending
            .iter()
            .any(|e| e.packet.origin == origin && e.packet.packet_id == packet_id)
    }

    /// Retry every stored packet (called when a new neighbor's
    /// beacon arrives, and callable directly). Originated packets
    /// go out at their original TTL; relayed packets go out with
    /// one hop spent, as they would have. Returns the packet_ids
    /// that reached at least one neighbor; the rest stay queued.
    pub fn retry_pending(&mut self) -> Vec<String> {
        if self.retrying {
            return Vec::new();
        }
        self.retrying = true;
        let mut sent = Vec::new();
        let mut index = 0;
        while index < self.pending.len() {
            let entry = self.pending[index].clone();
            let mut packet = entry.packet.clone();
            if entry.relay {
                packet.ttl -= 1;
            }
            if self.transmit_packet(&packet) > 0 {
                self.pending.remove(index);
                sent.push(entry.packet.packet_id);
            } else {
                index += 1;
            }
        }
        self.retrying = false;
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

    // The same signed packet at a different TTL (TTL is outside the
    // signature, so relays — and these tests — can rewrite it).
    fn with_ttl(frame: &[u8], ttl: i32) -> Vec<u8> {
        let mut packet = Packet::from_bytes(frame).unwrap();
        packet.ttl = ttl;
        packet.to_cbor().unwrap()
    }

    fn is_encrypted(packet: &Packet) -> bool {
        packet.payload.get_text_key("encrypted") == Some(&Value::Bool(true))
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
        // higher counter would still be accepted — a larger counter
        // always wins, in the Python reference too.)
        a_clock.set(T0 + 61_000);
        assert_eq!(a.receive(&restarted), ReceiveStatus::Invalid);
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
        ack.signer_pubkey = signer.signing_pubkey.to_vec();
        ack.signature = signer
            .signing_key
            .sign(&ack.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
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
            signer_pubkey: signer.signing_pubkey.to_vec(),
            entries,
            signature: vec![0u8; 64],
        };
        let signing_bytes = update.signing_bytes().unwrap();
        update.signature = signer.signing_key.sign(&signing_bytes).to_bytes().to_vec();
        encode_route_update(&update).unwrap()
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
    fn relay_routes_directed_failed_directed_restarts_ttl() {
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
        // is refused: the flood fallback restarts the TTL to 5, so
        // hops spent toward the dead next hop do not count against
        // the detour — and the copy coming back is a duplicate.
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
        assert_eq!(Packet::from_bytes(&flooded[0]).unwrap().ttl, DEFAULT_TTL);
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
        // A broadcast has nobody to ACK it: best-effort, whole.
        let (_, result) = a
            .send_text_reliable("*", &long_text(), Encryption::Plain, reliable_now())
            .unwrap();
        assert_eq!(result.attempts, 0);
        assert!(result.note.contains("broadcast"));
        assert_eq!(drain(&a_frames).len(), 1);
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
        assert!(flooded.iter().all(|frame| decode_fragment(frame).is_ok()));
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
        let mut dead = packet.clone();
        dead.ttl = 0;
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
            node.remember_seen_ack((format!("{i:032x}"), vec![1], vec![2; 32]));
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
}
