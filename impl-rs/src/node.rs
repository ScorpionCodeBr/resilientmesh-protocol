//! ResilientMesh Protocol (RMP) — Rust node.
//!
//! An independent node built on the wire layer in `lib.rs`, mirroring
//! the JavaScript node's scope (`impl-js/node.mjs`) and the Python
//! reference node's core behavior (`rmp/node.py`, `rmp/router.py`,
//! `rmp/presence.py`, `rmp/limits.py`) closely enough to join a mesh
//! with them in simulation: signed presence beacons, neighbor
//! discovery with the X25519 key for automatic end-to-end
//! encryption, controlled-flooding relay with deduplication,
//! per-origin rate limiting, fragment reassembly on receive, and a
//! minimal in-memory store-and-forward queue.
//!
//! Transport is deliberately not included: the caller sets
//! `node.transmit` to a callback that broadcasts one frame to the
//! neighbors in range and returns how many neighbors it reached
//! (0 when it reached nobody), and feeds every received frame to
//! `node.receive(frame)`. There is no radio here and no claim about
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
//! Honest limits of this round: no sending-side fragmentation and no
//! reliable/bitmap ACKs, no routing tables (flooding only), no key
//! rotation or revocation handling, no persistence (identity, inbox
//! and queue live in memory), and fragment reassembly inherits the
//! wire layer's minimal reassembler (no partial caps or expiry).
//! Unsupported signed frames (ACK, rotation, revocation, route
//! update) are dropped, not relayed.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::{
    decode_base64_canonical, decode_beacon, decode_cbor, encode_base64, encode_beacon,
    micros_to_iso, node_id_from_public_key, to_hex, Beacon, FragmentReassembler, Packet, Value,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeOptions {
    pub name: String,
    pub max_neighbors: usize,
    pub max_inbox: usize,
    pub max_pending: usize,
}

impl Default for NodeOptions {
    fn default() -> NodeOptions {
        NodeOptions {
            name: String::new(),
            max_neighbors: MAX_NEIGHBORS,
            max_inbox: MAX_INBOX_MESSAGES,
            max_pending: MAX_PENDING_PACKETS,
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

/// Called with each delivered inbox entry, as it is delivered.
pub type OnMessageFn = Box<dyn FnMut(&InboxEntry)>;

pub struct MeshNode {
    pub name: String,
    pub node_id: String,
    /// `None` reaches nobody, so originated and relayed unicast
    /// packets queue for store-and-forward.
    pub transmit: Option<TransmitFn>,
    pub on_message: Option<OnMessageFn>,

    signing_key: SigningKey,
    encryption_secret: StaticSecret,
    signing_pubkey: [u8; 32],
    encryption_pubkey: [u8; 32],

    max_neighbors: usize,
    max_inbox: usize,
    max_pending: usize,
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
        ] {
            if cap < 1 {
                return fail(format!("{what} must be a positive integer"));
            }
        }
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let signing_pubkey = *signing_key.verifying_key().as_bytes();
        let encryption_secret = StaticSecret::from(encryption_seed);
        let encryption_pubkey = *X25519PublicKey::from(&encryption_secret).as_bytes();
        Ok(MeshNode {
            name: options.name,
            node_id: node_id_from_public_key(&signing_pubkey),
            transmit: None,
            on_message: None,
            signing_key,
            encryption_secret,
            signing_pubkey,
            encryption_pubkey,
            max_neighbors: options.max_neighbors,
            max_inbox: options.max_inbox,
            max_pending: options.max_pending,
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

    fn transmit_packet(&mut self, packet: &Packet) -> usize {
        match encode_packet(packet) {
            Some(frame) => self.transmit_frame(&frame),
            // Unencodable in either form: reached nobody, so the
            // caller queues it like any other unreached packet.
            None => 0,
        }
    }

    // -- presence beacons (SPEC section 4.4) ---------------------------

    /// Announce this node to direct neighbors: a signed beacon with
    /// this node's X25519 public key. Beacons are presence, not
    /// messages: never queued, never relayed. Returns the frame.
    pub fn send_beacon(&mut self) -> NodeResult<Vec<u8>> {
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
    /// (90 s by default), learned keys included. Returns the
    /// removed node_ids.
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
            .map(|info| (info.counter, info.timestamp_us));
        // The counter is strictly increasing per node; anything else
        // is a replay of an old frame — with the restart exception
        // (SPEC 4.4): a lower counter with a NEWER signed timestamp
        // was signed after the last accepted beacon, so it is the
        // same node announcing a new incarnation, not a replay. An
        // equal counter is never a restart.
        let restarted = matches!(
            existing,
            Some((counter, timestamp_us))
                if beacon.counter < counter && beacon.timestamp_us > timestamp_us
        );
        if let Some((counter, _)) = existing {
            if beacon.counter <= counter && !restarted {
                return ReceiveStatus::Invalid;
            }
        }
        if existing.is_none() && self.neighbors.len() >= self.max_neighbors {
            return ReceiveStatus::Dropped; // table full: strangers wait, neighbors stay
        }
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

    // Originate a packet: mark it seen before transmitting (a copy
    // coming back through the mesh is a duplicate), and store it
    // for store-and-forward when the transmission reached nobody —
    // the origin is the one node that knows for certain it went
    // nowhere.
    fn send(&mut self, packet: Packet) -> Packet {
        self.remember(&packet.origin, &packet.packet_id, None);
        if self.transmit_packet(&packet) == 0 {
            self.queue_pending(packet.clone(), false);
        }
        packet
    }

    /// Send a text message, encrypted end to end or readable
    /// according to `encryption` (see [`Encryption`]).
    pub fn send_text(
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
        let packet = self.create_packet("TEXT", destination, payload)?;
        Ok(self.send(packet))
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

    /// Feed one received frame (JSON packet, CBOR packet, beacon or
    /// fragment). Returns what was done. Malformed or forged frames
    /// are dropped silently — no reply, so as not to inform an
    /// attacker.
    pub fn receive(&mut self, frame: &[u8]) -> ReceiveStatus {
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
            "RMP-FRAG" => self.handle_fragment(frame),
            _ if marker.starts_with("RMP-") => {
                // ACK/rotation/revocation/route: not handled here.
                ReceiveStatus::Dropped
            }
            _ => self.receive_packet_bytes(frame),
        }
    }

    fn handle_fragment(&mut self, frame: &[u8]) -> ReceiveStatus {
        match self.reassembler.add(frame) {
            Ok(Some(completed)) => {
                // The signature is verified on the reassembled
                // packet, never on a single fragment.
                self.receive_packet_bytes(&completed)
            }
            Ok(None) => ReceiveStatus::Fragment,
            Err(_) => ReceiveStatus::Invalid,
        }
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

    fn queue_pending(&mut self, packet: Packet, relay: bool) {
        if self
            .pending
            .iter()
            .any(|e| e.packet.origin == packet.origin && e.packet.packet_id == packet.packet_id)
        {
            return;
        }
        self.pending.push(PendingEntry { packet, relay });
        while self.pending.len() > self.max_pending {
            self.pending.remove(0); // oldest forgotten first, and counted
            self.pending_dropped += 1;
        }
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
    use crate::{encode_cbor, encode_fragment, Fragment};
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
        // A signed frame type this node does not handle is dropped,
        // not relayed.
        let ack_frame =
            encode_cbor(&Value::Map(vec![(Value::Int(1), Value::text("RMP-ACK"))])).unwrap();
        assert_eq!(b.receive(&ack_frame), ReceiveStatus::Dropped);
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
}
