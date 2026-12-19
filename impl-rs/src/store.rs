//! ResilientMesh Protocol (RMP) — Rust store-and-forward queue
//! with JSON persistence (SPEC section 4.3).
//!
//! Mirrors `rmp/store.py` `PacketStore`, including the on-disk
//! format: one JSON object keyed by `origin:packet_id` (a
//! `packet_id` is only unique per origin), each value
//! `{destination, packet, stored_at, attempts}` with `packet` the
//! packet's JSON dict ([`Packet::to_dict`]) and `stored_at` in
//! epoch seconds. A store file written by the Python reference
//! (or by `impl-js/store.mjs`) loads here and one written here
//! loads in Python — proved both ways by
//! `tests/test_rs_interop.py`. Loading rekeys from the stored
//! packet itself, so a file written before the key carried the
//! origin (bare `packet_id` keys) still loads.
//!
//! Semantics, as in the reference: entries expire after
//! `max_age_seconds` (24 h default) and the queue holds at most
//! `max_packets` (500 default) and `max_bytes` of encoded JSON
//! packets (8,000,000 default, the inbox's bound), oldest
//! evicted first past either cap and the packet just added or
//! replaced always kept, even when it alone exceeds a tiny byte
//! cap; expiry is lazy (pruned on
//! add/pending_for/all_pending/destinations/len,
//! not on contains). Load enforces the same bounds up front, so a
//! hand-edited or hostile file cannot resurrect expired packets,
//! evade expiry with a future `stored_at` (clamped to load time
//! and, when a clamped entry survives, written back during load
//! so a restart cannot re-clamp it forever), or exceed either
//! cap (oldest evicted, newest kept, counted in `evicted`;
//! expired and malformed entries dropped on load are not
//! evictions, and an oversized pre-upgrade queue within the
//! load cap ([`store_file_load_cap`]:
//! `4 * max_bytes + 1_000_000 + 65_536`
//! bytes, checked from metadata before reading) loads and
//! trims once, never quarantined for its size; a file past
//! that cap is refused untouched — not read, quarantined, or
//! overwritten by a later save — with the size and cap in
//! `last_load_error`. Entries are capped too
//! ([`store_file_entry_caps`]: `4 * max_packets + 512`
//! top-level members, `1_040 * max_packets + 65_536` container
//! entries in total, enforced inside the parser on this load
//! only), because a byte-capped file of tiny tokens is still
//! millions of entries; one entry past either cap is refused
//! intact the same way, never trimmed to the cap, so shrinking
//! a configuration past those multiples refuses its own file
//! untouched instead of trimming it, and startup parse work
//! and memory stay bounded). Saved files are
//! owner-only (0600) on Unix. A copy of a stored packet with more
//! TTL left replaces the stored one, keeping the original
//! `stored_at` and attempt count; a copy with as much or less
//! changes nothing. A truly TTL-only replacement (equal except
//! `ttl`/`ttl_proof`, same encoded size) requests no save -- a
//! better-TTL copy is rate-limit-free, so it must not price a
//! whole-file rewrite either: it updates memory and piggybacks
//! on the next real save, a crash before that leaving the old
//! entry durable; any other id-reuse saves normally. A corrupt or unreadable file is quarantined
//! — renamed to `<path>.corrupt` (or `.corrupt.1`, `.corrupt.2`,
//! ... when taken), recorded in `quarantined_path` and
//! `last_load_error` — and the store starts empty instead of
//! crashing the node, so the next save writes a fresh file
//! without overwriting the evidence; if the rename itself
//! fails, the store still starts empty, with `last_load_error`
//! set and `quarantined_path` left `None`. An entry that is not
//! a well-formed stored packet is dropped on load rather than
//! crashing a later retry — the one place this
//! is stricter than the reference, which keeps such an entry
//! until it is touched (the JavaScript store does the same); a
//! packet stored before authenticated TTL, with no `ttl_proof`
//! field, is such an entry and is dropped on load. The
//! stored `destination` is likewise taken from the packet itself
//! on load and on a higher-TTL replacement, where the reference
//! keeps the entry's original field. Saves are atomic (fresh
//! unique temp file + rename), rewritten on
//! every change outside a batch (see [`PacketStore::batch`]:
//! mutations inside one mark the store dirty and a single
//! atomic save runs when the outermost batch ends, so a retry
//! sweep over the whole queue rewrites the file once, not twice
//! per packet; a crash mid-batch leaves the pre-batch file —
//! packets delivered during the sweep may be retried after a
//! restart, at-least-once, which dedup already handles, and
//! attempt counts may lose the sweep's increments, but no
//! packet stored before the batch is lost). Each entry caches
//! its packet's canonical JSON text in memory, replaced only
//! when that packet is, so a save joins cached packet texts
//! with the small per-entry bookkeeping instead of
//! re-serializing every packet; the file is byte-identical to
//! the uncached canonical encoding of the same queue. Simple
//! and robust at this scale, no locking —
//! one writer at a time, as in Python. A save that fails (a
//! full disk, say) never errors the mutation, in any of the
//! four implementations: the failure is recorded in
//! `last_save_error`, the in-memory queue stays authoritative,
//! and the next successful save persists it whole and clears
//! the error — the packet was already relayed or queued, and
//! crashing the receive path would protect nothing.
//!
//! This is NOT a guaranteed mailbox: stored packets expire and
//! the oldest are discarded when full. "Try again later" beats
//! "lose the message"; nobody should count on delivery without an
//! ACK.
//!
//! JSON reading and writing reuse the wire layer's strict parser
//! and canonical encoder, so this module needs no dependency of
//! its own. One consequence: a file spelling `NaN`/`Infinity` or
//! repeating a key — which Python's `json` tolerates — reads as
//! corrupt here and is quarantined, as in the JavaScript store.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    escape_json_string, format_json_float, parse_json_store_capped, CappedJsonError, JsonEntryCap,
    Packet, Value,
};

pub const DEFAULT_MAX_AGE_SECONDS: f64 = 24.0 * 3600.0;
pub const DEFAULT_MAX_PACKETS: usize = 500;
/// Default byte budget for the queue: the total encoded JSON
/// size of the stored packets, the same bound as the node's
/// inbox (`MAX_INBOX_BYTES`). The count cap alone kept 500
/// packets of up to `MAX_PACKET_BYTES` each — some 500 MB,
/// rewritten whole on every change; ordinary text traffic
/// never comes near this, it only prices large payloads.
pub const DEFAULT_MAX_STORE_BYTES: usize = 8_000_000;

/// The largest store file [`PacketStore`] will read at startup
/// for a given `max_bytes`: `4 * max_bytes + 1_000_000 +
/// 65_536` bytes (33,065,536 at the default budget), with
/// saturating arithmetic. An honest file holds at most
/// `max_bytes` of encoded packets plus much smaller
/// bookkeeping (keys, destinations, timestamps, attempt
/// counts) -- except that a single newest packet larger than
/// the whole budget is kept alone, so the 1,000,000 term
/// (`MAX_PACKET_BYTES`, the wire cap) allows one maximum wire
/// packet even under a tiny custom budget, and 64 KiB is
/// bookkeeping slack; without that term the cap could refuse
/// the store's own file. A packet handed to the store API
/// directly, past the wire cap, is not covered (SPEC 4.3). A
/// legacy queue within the cap still
/// loads and trims as before; past the cap, reading and
/// parsing the file whole would be unbounded startup work and
/// memory priced by whoever planted the file. A file over the
/// cap is therefore refused from its metadata size alone —
/// not read, parsed, quarantined, renamed, or overwritten by
/// a later save — and the refusal is recorded in
/// `last_load_error`, naming the size and the cap. The same
/// contract holds in all four implementations.
pub fn store_file_load_cap(max_bytes: usize) -> u64 {
    (max_bytes as u64)
        .saturating_mul(4)
        .saturating_add(crate::MAX_PACKET_BYTES as u64)
        .saturating_add(65_536)
}

/// The most entries [`PacketStore`] will parse out of a store
/// file for a given `max_packets`, as `(top-level members,
/// container entries in total)`: `4 * max_packets + 512` and
/// `1_040 * max_packets + 65_536` (2,512 and 585,536 at the
/// default 500), with saturating arithmetic. The byte cap above
/// bounds the file, not what parsing it builds: a file at the
/// default byte cap spelled as tiny tokens is some 2.6 million
/// top-level members or one 16.5-million-item array, seconds of
/// synchronous CPU and hundreds of megabytes at startup
/// (measured Dec/2026, release, shared machine) for a queue
/// that keeps 500 packets. Four queues' worth of top-level
/// members plus 512 still loads and trims every legacy or
/// reconfigured file short of that multiple, invalid entries
/// included; 1,040 a packet leaves room for a maximum
/// 1,024-entry wire packet (SPEC 2.2) plus the store's own
/// bookkeeping around it, and 65,536 is slack on top. A packet
/// handed to the store API directly, past the wire entry cap,
/// is not covered, as with the byte cap.
///
/// Both caps are enforced inside the hand parser, on the store
/// load only, so the parse stops at the entry that crosses one
/// instead of materializing the file to refuse it; entries
/// count as encountered, a repeated key included. Exactly at a
/// cap loads. One entry past either, the file is refused
/// intact — never trimmed to the cap, quarantined, renamed, or
/// overwritten by a later save, the byte cap's mechanism and
/// wording — with the cap named in `last_load_error` and no
/// exact count claimed, because the parse stopped at the
/// crossing. The byte cap is judged first, from metadata, and a
/// file malformed before any crossing is quarantined as
/// corrupt, as before. The declared break, identical in all
/// four implementations: shrinking a configuration so far that
/// its own file stands past these multiples refuses that file
/// untouched instead of trimming it — move it aside, or reopen
/// it under limits nearer the ones that wrote it.
pub fn store_file_entry_caps(max_packets: usize) -> (usize, usize) {
    (
        max_packets.saturating_mul(4).saturating_add(512),
        max_packets.saturating_mul(1_040).saturating_add(65_536),
    )
}

// A stored packet's encoded JSON text ([`Packet::to_json`],
// the spaced canonical form: the same separators, key order,
// ASCII escaping and float spelling as the reference's
// `json.dumps(sort_keys=True)`), kept per entry as its
// serialization cache. Its length is exactly the size the
// packet charges against `max_bytes`, so byte accounting reads
// the cache itself and can never drift from what a save writes.
// The inbox charges the CBOR-preferred frame instead (the
// node's `encoded_packet_len`); the store is deliberately JSON
// in all four implementations, because the store file is JSON.
// A packet that cannot be spelled as JSON at all — only a
// hand-built one can, with a byte string, a non-text key or a
// repeated key in its payload; every wire-decoded packet can —
// is refused here rather than stored at a silent zero charge.
fn stored_packet_json(packet: &Packet) -> io::Result<String> {
    packet.to_json().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("packet cannot be stored as JSON: {error}"),
        )
    })
}

struct Entry {
    destination: String,
    packet: Packet,
    stored_at: f64, // epoch seconds, as the reference writes it
    attempts: u64,
    // The packet's canonical JSON text, cached in memory only
    // (the file format is unchanged; load serializes again from
    // the validated packet, never trusting the file's spelling).
    // It is the one expensive part of an entry — up to the wire
    // cap — and the packet is immutable while stored, so this
    // text is replaced only when the packet itself is (a
    // higher-TTL copy) and dropped with the entry (remove,
    // eviction, expiry). The small bookkeeping around it
    // (attempts, stored_at, destination) is spelled fresh on
    // every save, so counting an attempt never re-serializes a
    // large packet and no cached text can go stale against a
    // mutated field. Its length is the entry's `max_bytes`
    // charge.
    packet_json: String,
}

/// Queue of packets awaiting retransmission, with optional JSON
/// persistence. In memory only when no path is given (the
/// default), exactly as the reference's `PacketStore()`.
pub struct PacketStore {
    path: Option<PathBuf>,
    max_age_seconds: f64,
    max_packets: usize,
    max_bytes: usize,
    // Millisecond wall clock, like the node's; `stored_at` is
    // written in epoch seconds, as Python writes it.
    now_ms: Box<dyn FnMut() -> i64>,
    // `origin:packet_id` -> entry, oldest (insertion) first.
    entries: Vec<(String, Entry)>,
    /// Packets evicted to make room since this store was created
    /// (the node's `pending_dropped` reads this). Expiry is not an
    /// eviction and does not count here.
    pub evicted: usize,
    /// Packets dropped as undeliverable since this store was
    /// created: no wire spelling carries them whole inside the
    /// receiver cap (`MAX_PACKET_BYTES`), so no receiver could
    /// ever accept them from this node -- a queue written before
    /// the send-size caps, or one handed to the store API
    /// directly and judged at its first retry. Counted apart from
    /// eviction and expiry: nothing made room and nothing aged
    /// out, the packet simply cannot travel.
    pub undeliverable_dropped: usize,
    // The last save failure, if any. No mutation errors for I/O
    // in any of the four implementations — the node's
    // receive/send paths return statuses, not errors — so the
    // failure is recorded here for the node to surface
    // (`MeshNode::store_error`) instead of vanishing, and the
    // in-memory queue stays authoritative. Cleared by the next
    // successful save.
    last_save_error: Option<String>,
    // Where a corrupt store file found on load was quarantined
    // (`<path>.corrupt`, `.corrupt.1`, ...), so the next save
    // writes a fresh file instead of overwriting the evidence.
    // `None` on a clean or missing file, and also when the
    // quarantine rename itself failed.
    quarantined_path: Option<PathBuf>,
    // Why the file found on load was corrupt, if it was. `None`
    // on a clean or missing file.
    last_load_error: Option<String>,
    // The file at `path` is a PEM identity file, not a queue:
    // never quarantine or overwrite it (see `load`).
    foreign_file: bool,
    // The save-refusal message when the file at `path` was
    // refused intact at load — over the byte cap
    // (`store_file_load_cap`, unread) or an entry cap
    // (`store_file_entry_caps`, unparsed past the crossing):
    // one mechanism for both, so `save` can never overwrite a
    // file load would not touch (see `load`). The message is
    // worded at the refusal, where the numbers are.
    refused_file: Option<String>,
    // Open batch scopes (see `batch`): while this is non-zero a
    // mutation only sets `batch_dirty`, and the outermost
    // `end_batch` runs the one atomic save.
    batch_depth: usize,
    batch_dirty: bool,
    // Whole-file writes actually attempted (a path was given and
    // no refusal applied), so tests prove save coalescing by
    // count, not by timing.
    #[cfg(test)]
    save_count: usize,
}

impl fmt::Debug for PacketStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketStore")
            .field("path", &self.path)
            .field("entries", &self.entries.len())
            .field("max_age_seconds", &self.max_age_seconds)
            .field("max_packets", &self.max_packets)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl Default for PacketStore {
    fn default() -> PacketStore {
        PacketStore::in_memory()
    }
}

impl PacketStore {
    /// An in-memory-only queue with the reference defaults
    /// (24 h expiry, 500 packets, 8,000,000 JSON bytes).
    pub fn in_memory() -> PacketStore {
        PacketStore::with_limits(None, DEFAULT_MAX_AGE_SECONDS, DEFAULT_MAX_PACKETS)
            .expect("the defaults are valid")
    }

    /// A queue persisted to `path` (loaded when it exists; a
    /// corrupt or unreadable file is quarantined to
    /// `<path>.corrupt` and the store starts empty) with the
    /// reference defaults.
    pub fn open(path: impl Into<PathBuf>) -> PacketStore {
        PacketStore::with_limits(
            Some(path.into()),
            DEFAULT_MAX_AGE_SECONDS,
            DEFAULT_MAX_PACKETS,
        )
        .expect("the defaults are valid")
    }

    /// A queue with explicit limits and the default byte budget
    /// ([`DEFAULT_MAX_STORE_BYTES`]). `path` is the JSON file, or
    /// `None` for in memory only. Errors when `max_age_seconds` is
    /// not positive or `max_packets` is zero (the JavaScript
    /// store's validation; the reference accepts any values).
    pub fn with_limits(
        path: Option<PathBuf>,
        max_age_seconds: f64,
        max_packets: usize,
    ) -> io::Result<PacketStore> {
        PacketStore::with_limits_and_bytes(
            path,
            max_age_seconds,
            max_packets,
            DEFAULT_MAX_STORE_BYTES,
        )
    }

    /// A queue with explicit limits, byte budget included:
    /// `max_bytes` bounds the total encoded JSON size of the
    /// stored packets (see [`DEFAULT_MAX_STORE_BYTES`]), oldest
    /// evicted first past either cap, the packet just added or
    /// replaced always kept even when it alone exceeds the cap.
    /// Store-level only, as in the other implementations: a node
    /// that needs another budget is handed a store built here.
    /// Errors when `max_age_seconds` is not positive or
    /// `max_packets` or `max_bytes` is zero.
    pub fn with_limits_and_bytes(
        path: Option<PathBuf>,
        max_age_seconds: f64,
        max_packets: usize,
        max_bytes: usize,
    ) -> io::Result<PacketStore> {
        if !(max_age_seconds > 0.0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_age_seconds must be a positive number",
            ));
        }
        if max_packets < 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_packets must be a positive integer",
            ));
        }
        if max_bytes < 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_bytes must be a positive integer",
            ));
        }
        let mut store = PacketStore {
            path,
            max_age_seconds,
            max_packets,
            max_bytes,
            now_ms: Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }),
            entries: Vec::new(),
            evicted: 0,
            undeliverable_dropped: 0,
            last_save_error: None,
            quarantined_path: None,
            last_load_error: None,
            foreign_file: false,
            refused_file: None,
            batch_depth: 0,
            batch_dirty: false,
            #[cfg(test)]
            save_count: 0,
        };
        if store.path.is_some() {
            store.load();
        }
        Ok(store)
    }

    /// Replace the millisecond wall clock (tests inject a fixed or
    /// manually advanced one; expiry and `stored_at` read it). The
    /// node passes its own clock to the operations it drives, so
    /// this governs direct use of the store.
    pub fn set_clock(&mut self, now_ms: impl FnMut() -> i64 + 'static) {
        self.now_ms = Box::new(now_ms);
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn max_age_seconds(&self) -> f64 {
        self.max_age_seconds
    }

    pub fn max_packets(&self) -> usize {
        self.max_packets
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// The total encoded JSON size of the packets currently
    /// held, summed from the per-entry packet texts cached when
    /// each packet was stored, replaced or loaded, so the total
    /// is exactly what a save writes for the packets and can
    /// never drift from the queue. Like `contains`, this does
    /// not prune expired entries first; expiry is lazy. It
    /// exceeds `max_bytes` only while a single kept packet does.
    pub fn stored_bytes(&self) -> usize {
        self.entries.iter().fold(0usize, |total, (_, entry)| {
            total.saturating_add(entry.packet_json.len())
        })
    }

    // Whole-file writes actually attempted so far (tests only:
    // save coalescing is proved by count, not by timing).
    #[cfg(test)]
    pub(crate) fn save_count(&self) -> usize {
        self.save_count
    }

    /// The last save failure, if the file could not be written
    /// (the in-memory queue still holds the packets; only a
    /// restart would lose them).
    pub fn last_save_error(&self) -> Option<&str> {
        self.last_save_error.as_deref()
    }

    /// Where the corrupt store file found on load was
    /// quarantined (`<path>.corrupt`, `.corrupt.1`, ...), if it
    /// was. `None` on a clean or missing file, and when the
    /// quarantine rename itself failed (then `last_load_error`
    /// still records the corruption).
    pub fn quarantined_path(&self) -> Option<&Path> {
        self.quarantined_path.as_deref()
    }

    /// Why the store file found on load was corrupt, if it was
    /// (unparseable, empty, or not a JSON object), unreadable,
    /// a PEM identity file, over the byte load cap
    /// ([`store_file_load_cap`], naming its size and the cap),
    /// or over an entry cap ([`store_file_entry_caps`], naming
    /// the cap and claiming no exact count past it).
    /// `None` on a clean or missing file.
    pub fn last_load_error(&self) -> Option<&str> {
        self.last_load_error.as_deref()
    }

    fn now_seconds(&mut self) -> f64 {
        (self.now_ms)() as f64 / 1000.0
    }

    /// Run `run` as one batch: mutations inside it change the
    /// in-memory queue at once but only mark the store dirty, and
    /// a single atomic whole-file save runs when the outermost
    /// batch ends — none when nothing changed. Batches nest;
    /// only the outermost exit saves. This is what keeps a retry
    /// sweep over a full queue at one file rewrite instead of
    /// two per packet (an attempt counted, then the delivered
    /// packet removed).
    ///
    /// Durability, exactly: the file on disk stays the pre-batch
    /// file until that one save renames over it, so a crash (the
    /// process dying) mid-batch loses only the batch's
    /// bookkeeping — a packet delivered during the sweep is
    /// still queued after a restart and may be sent again
    /// (at-least-once; dedup already handles copies), and
    /// attempt counts may lose the sweep's increments. No packet
    /// stored before the batch is lost, and a packet first stored
    /// inside the batch is durable only at its exit, so batch a
    /// sweep over packets already stored, not the storing of new
    /// mail. In the node's retry the attempt is still counted in
    /// memory before transmitting; only its persistence moves to
    /// the sweep's end, under the same at-least-once reasoning.
    /// A panic inside `run` is not a crash: the batch is ended
    /// (and the one save attempted) while unwinding, then the
    /// panic propagates unchanged. A save failure is recorded in
    /// `last_save_error` as always, never returned; the
    /// in-memory queue stays authoritative and the next mutation
    /// outside a batch (or the next dirty batch) saves it whole.
    pub fn batch<R>(&mut self, run: impl FnOnce(&mut Self) -> R) -> R {
        self.begin_batch();
        // Ended by `Drop`, so the save runs on the panic path
        // too, before the panic leaves this call.
        struct EndOnDrop<'a>(&'a mut PacketStore);
        impl Drop for EndOnDrop<'_> {
            fn drop(&mut self) {
                self.0.end_batch();
            }
        }
        let guard = EndOnDrop(self);
        run(&mut *guard.0)
    }

    /// Open a batch scope by hand, for a loop a closure cannot
    /// hold — the node's retry sweep transmits through
    /// `&mut MeshNode` between store mutations, so the store
    /// cannot stay borrowed by [`batch`](Self::batch) across it.
    /// Same semantics as `batch`, nesting included, except the
    /// caller owns the pairing: every `begin_batch` needs its
    /// [`end_batch`](Self::end_batch), on the panic path too
    /// (the node catches a transport panic, ends the batch, then
    /// resumes it). Left open, the batch simply stays open:
    /// mutations keep marking the store dirty and nothing is
    /// written until it is ended.
    pub fn begin_batch(&mut self) {
        self.batch_depth = self.batch_depth.saturating_add(1);
    }

    /// Close one batch scope opened by
    /// [`begin_batch`](Self::begin_batch): when the outermost
    /// scope ends and anything changed inside it, run the one
    /// atomic save. Ending a batch that is not open does
    /// nothing.
    pub fn end_batch(&mut self) {
        if self.batch_depth == 0 {
            return;
        }
        self.batch_depth -= 1;
        if self.batch_depth == 0 && self.batch_dirty {
            self.batch_dirty = false;
            self.save_now();
        }
    }

    // -- persistence ----------------------------------------------------

    // A store file that exists but cannot be parsed as a JSON
    // object is corrupt: move it aside to the first free
    // `<path>.corrupt`, `<path>.corrupt.1`, ... name so the next
    // save writes a fresh file instead of overwriting the
    // evidence, and record what happened. The store starts
    // empty either way; if the rename fails, `quarantined_path`
    // stays `None` and only `last_load_error` records it.
    fn quarantine(&mut self, path: &Path, error: String) {
        self.last_load_error = Some(error);
        // Only a regular file is moved (a symlink to one counts:
        // renaming it preserves the link). Anything else at the
        // path — a directory, say — is left where it is.
        let is_file = std::fs::metadata(path)
            .map(|meta| meta.is_file())
            .unwrap_or(false);
        if !is_file {
            return;
        }
        for suffix in
            std::iter::once(".corrupt".to_string()).chain((1..).map(|n| format!(".corrupt.{n}")))
        {
            let mut candidate = path.as_os_str().to_os_string();
            candidate.push(&suffix);
            let candidate = PathBuf::from(candidate);
            // `symlink_metadata`, so a dangling symlink at the
            // candidate name also counts as taken and is not
            // overwritten. Any error means the name looks free
            // enough to attempt; the rename decides.
            if std::fs::symlink_metadata(&candidate).is_ok() {
                continue;
            }
            if std::fs::rename(path, &candidate).is_ok() {
                self.quarantined_path = Some(candidate);
            }
            return;
        }
    }

    fn load(&mut self) {
        let Some(path) = self.path.clone() else {
            return;
        };
        // Size first, from metadata, before a single byte is
        // read: a regular file over the load cap (see
        // `store_file_load_cap`) is refused untouched — not
        // read, parsed, quarantined or renamed, and `save`
        // refuses to overwrite it — because parsing it whole
        // would be unbounded startup work and memory, and no
        // honest or within-cap legacy file is that large. A
        // file exactly at the cap loads. Anything that is not
        // a regular file (a directory, say) falls through to
        // the read below and its existing error. One writer at
        // a time is the store's model, so the size is not
        // rechecked against a file growing mid-load.
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let cap = store_file_load_cap(self.max_bytes);
                if meta.len() > cap {
                    self.refused_file = Some(format!(
                        "store file is {} bytes, over the {cap}-byte load cap — refusing to overwrite it; move it aside or point the store at its own file",
                        meta.len()
                    ));
                    self.last_load_error = Some(format!(
                        "store file is {} bytes, over the {cap}-byte load cap — refusing to read or touch it; move it aside or point the store at its own file",
                        meta.len()
                    ));
                    return;
                }
            }
            Ok(_) => {}
            // No file yet is a clean start, not corruption.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                self.last_load_error =
                    Some(format!("could not read store file: {error}"));
                return;
            }
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            // No file yet is a clean start, not corruption.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            // Unreadable is not corrupt: the path may be a
            // directory or lack permission, and quarantining would
            // rename something that was never a store file.
            // Record it and start empty, as in the JavaScript
            // store; only content that was read and does not
            // parse is quarantined.
            Err(error) => {
                self.last_load_error =
                    Some(format!("could not read store file: {error}"));
                return;
            }
        };
        if text.trim_start().starts_with("-----BEGIN ") {
            // A PEM identity file pointed at by mistake (the same
            // path given for identity and store): not a corrupt
            // queue, so no quarantine — and `save` must never
            // overwrite it either.
            self.foreign_file = true;
            self.last_load_error = Some(
                "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
                    .to_string(),
            );
            return;
        }
        // Entries second, inside the parser (see
        // `store_file_entry_caps`): the byte cap above still
        // admits millions of tiny tokens, so the parse itself
        // stops at the member or container entry that crosses a
        // cap. Over a cap is not corrupt — the file is refused
        // intact through the byte cap's own mechanism, never
        // trimmed to the cap or quarantined, and `save` refuses
        // to overwrite it. "More than" is all the error may
        // claim: the parse stopped at the crossing, so no exact
        // count was ever measured. Malformed before any crossing
        // quarantines exactly as before.
        let (top_cap, total_cap) = store_file_entry_caps(self.max_packets);
        let data = match parse_json_store_capped(&text, top_cap, total_cap) {
            Ok(data) => data,
            Err(CappedJsonError::EntryCap(crossed)) => {
                let what = match crossed {
                    JsonEntryCap::TopObjectMembers(cap) => format!(
                        "store file has more than {cap} top-level entries, over the top-level entry load cap for max_packets={}",
                        self.max_packets
                    ),
                    JsonEntryCap::TotalEntries(cap) => format!(
                        "store file has more than {cap} container entries in total, over the total entry load cap for max_packets={}",
                        self.max_packets
                    ),
                };
                self.refused_file = Some(format!(
                    "{what} — refusing to overwrite it; move it aside or point the store at its own file"
                ));
                self.last_load_error = Some(format!(
                    "{what} — refusing to touch it; move it aside or point the store at its own file"
                ));
                return;
            }
            Err(CappedJsonError::Malformed(error)) => {
                self.quarantine(&path, format!("corrupt store file: {error}"));
                return;
            }
        };
        let Value::Map(file_entries) = data else {
            self.quarantine(
                &path,
                "corrupt store file: top level is not a JSON object".to_string(),
            );
            return;
        };
        // Key -> position, built once: finding each rekeyed entry
        // by scanning the queue made load quadratic in the file's
        // entry count, and the byte cap alone admitted some 97,000
        // minimal packets (measured Dec/2026, release: 20,000
        // entries took 10.5 s to load against 0.6 s to parse, the
        // excess growing with the square; the entry caps above now
        // bound the count first, and a large `max_packets` still
        // admits a large file). The map only indexes; insertion order
        // still lives in `entries` alone.
        let mut dropped_undeliverable = false;
        let mut positions: HashMap<String, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(index, (key, _))| (key.clone(), index))
            .collect();
        for (_key, entry) in &file_entries {
            // Rekey from the stored packet itself: files written
            // before the key carried the origin used the bare
            // packet_id, and the packet dict names its origin. The
            // packet is validated with the wire layer's exact-type
            // rules; an entry that is not a stored packet (bad
            // packet, no stored_at, negative attempts) is dropped
            // here, not left to crash a retry.
            let Some(stored_at) = entry
                .get_text_key("stored_at")
                .and_then(|value| match value {
                    Value::Int(v) => Some(*v as f64),
                    Value::Float(v) if v.is_finite() => Some(*v),
                    _ => None,
                })
            else {
                continue;
            };
            let Some(attempts) = entry
                .get_text_key("attempts")
                .and_then(|value| match value {
                    Value::Int(v) => u64::try_from(*v).ok(),
                    _ => None,
                })
            else {
                continue;
            };
            let Some(packet_value) = entry.get_text_key("packet") else {
                continue;
            };
            let Ok(packet) = Packet::from_dict(packet_value) else {
                continue;
            };
            // A packet just parsed from JSON always spells as
            // JSON again; an entry that somehow does not is
            // dropped rather than held at a silent zero charge.
            // The text is this implementation's canonical spelling
            // of the validated packet, never the file's own bytes,
            // so a legacy or foreign spelling resaves exactly as
            // the uncached encoder wrote it. Load already paid
            // this serialization to measure the entry; the cache
            // only keeps the string.
            let Ok(packet_json) = stored_packet_json(&packet) else {
                continue;
            };
            // Undeliverable, judged on the faithful frame -- never
            // on the stored JSON, whose length is past the receiver
            // cap for an honest cap-sized CBOR packet, and never on
            // the reliable-fragmentation bound, which a stored
            // packet does not carry: its retry is the general
            // transmit path. A queue written before the send-size
            // caps may hold a packet past `MAX_PACKET_BYTES` in
            // every spelling, or one whose only faithful spelling
            // is past it; its old retry transmitted the over-cap
            // frame whole, counted reached by any transport that
            // took the bytes and dropped by every receiver, or
            // retried it until expiry. Dropped here and counted,
            // and the normalized queue written back below, so no
            // reload resurrects it and no deliverable neighbor is
            // lost with it. The proof costs one encode and decode
            // a loaded packet, bounded by the file caps above.
            if packet
                .faithful_frame()
                .is_none_or(|frame| frame.len() > crate::MAX_PACKET_BYTES)
            {
                self.undeliverable_dropped += 1;
                dropped_undeliverable = true;
                continue;
            }
            let key = format!("{}:{}", packet.origin, packet.packet_id);
            let loaded = Entry {
                destination: packet.destination.clone(),
                packet,
                stored_at,
                attempts,
                packet_json,
            };
            // A repeated rekeyed entry overwrites in place, keeping
            // the first insertion position (the reference's dict).
            match positions.get(&key) {
                Some(&index) => self.entries[index].1 = loaded,
                None => {
                    positions.insert(key.clone(), self.entries.len());
                    self.entries.push((key, loaded));
                }
            }
        }
        // Enforce the queue bounds on what was loaded, not just on
        // later adds: a future `stored_at` is clamped to now so it
        // cannot evade expiry forever, entries already expired at
        // load are dropped (not counted as evicted), and the
        // `max_packets` and `max_bytes` caps keep the newest by
        // `stored_at` (ties keep the later-inserted, as the
        // eviction removes the earliest-inserted among the
        // oldest; a single newest packet over the whole byte cap
        // survives alone), counting each cap eviction in
        // `evicted`. The metadata load cap above quarantines
        // nothing: a legitimate pre-upgrade queue over the byte
        // cap but within the load cap loads and trims here, at
        // the one-time cost of parsing it whole.
        let now = self.now_seconds();
        let max_age = self.max_age_seconds;
        let mut clamped_keys: Vec<String> = Vec::new();
        for (key, entry) in &mut self.entries {
            if entry.stored_at > now {
                entry.stored_at = now;
                clamped_keys.push(key.clone());
            }
        }
        self.entries
            .retain(|(_, entry)| now - entry.stored_at <= max_age);
        self.enforce_caps(None);
        // A clamp that survives expiry and the cap must reach the
        // file now, before construction returns: left in memory
        // only, a run with no mutating call before shutdown would
        // leave the future stored_at on disk, and every restart
        // would re-clamp it to that restart's now, so the entry
        // would never expire. The write-back saves the whole
        // normalized queue. A clean load with nothing clamped
        // does not rewrite the file. A save failure here is
        // recorded in `last_save_error` by `save` for the node to
        // surface, and must not fail construction — the in-memory
        // queue is still correct for this run.
        let surviving: HashSet<&str> = self.entries.iter().map(|(key, _)| key.as_str()).collect();
        // An undeliverable packet dropped above reaches the file
        // now for the same reason a clamp does: left on disk, every
        // restart would parse, judge and drop it again, and the
        // queue file would keep bytes no retry may ever send.
        if dropped_undeliverable
            || clamped_keys
                .iter()
                .any(|key| surviving.contains(key.as_str()))
        {
            self.save();
        }
    }

    // Persist the queue, recording a failure instead of
    // returning it: no mutation errors for I/O (see the module
    // docs), the in-memory queue stays authoritative, and the
    // next successful save clears `last_save_error`. The
    // foreign-PEM and refused-file (byte or entry cap)
    // refusals are recorded the same way, each with its own
    // message. Nothing
    // retries until the next mutation, so a queue held only in
    // memory on a full disk is still lost on restart —
    // `last_save_error` is the signal.
    fn save(&mut self) {
        // Inside a batch a change is only marked; the outermost
        // `end_batch` writes once. Every mutation calls this
        // exactly where it used to write, so a change that was
        // persisted before is dirty now, and a no-change call
        // (a duplicate add, an absent remove) still writes
        // nothing, batched or not.
        if self.batch_depth > 0 {
            self.batch_dirty = true;
            return;
        }
        self.save_now();
    }

    fn save_now(&mut self) {
        let Some(path) = self.path.clone() else {
            return;
        };
        if self.foreign_file {
            self.last_save_error = Some(
                "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
                    .to_string(),
            );
            return;
        }
        if let Some(refusal) = &self.refused_file {
            self.last_save_error = Some(refusal.clone());
            return;
        }
        #[cfg(test)]
        {
            self.save_count += 1;
        }
        match self.write_file(&path) {
            Ok(()) => self.last_save_error = None,
            Err(error) => self.last_save_error = Some(error.to_string()),
        }
    }

    // The store file's text: the spaced canonical JSON object
    // Python's json.dumps writes (sorted keys here; Python
    // preserves insertion order — both load either), assembled
    // from the cached packet texts instead of re-serializing
    // every packet. Byte-identical to `canonical_json` of the
    // same queue as one `Value` — the encoding this replaced —
    // because every choice that encoder makes is repeated here
    // and only here: keys sorted by the same string order (the
    // queue's keys are unique, so its repeated-key refusal
    // cannot fire), an entry's keys in that order (attempts,
    // destination, packet, stored_at), ", " and ": "
    // separators, the wire layer's own string escaping and float
    // spelling for the bookkeeping, and each packet the canonical
    // text cached when it was stored. The tests hold this
    // against the uncached encoder as an independent oracle,
    // across mutations, evictions, escapes and legacy loads.
    // Infallible where the old path could refuse: a packet that
    // cannot be spelled as JSON never enters the queue (add and
    // load both check), and text, integers and floats always
    // spell.
    fn serialize_file(&self) -> String {
        let mut entries: Vec<&(String, Entry)> = self.entries.iter().collect();
        entries.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));
        // The packets dominate; 160 bytes an entry covers the key
        // and bookkeeping of an ordinary entry, and a longer key
        // only costs a reallocation, never a wrong byte.
        let capacity = self
            .stored_bytes()
            .saturating_add(entries.len().saturating_mul(160))
            .saturating_add(2);
        let mut text = String::with_capacity(capacity);
        text.push('{');
        for (index, (key, entry)) in entries.iter().enumerate() {
            if index > 0 {
                text.push_str(", ");
            }
            escape_json_string(key, &mut text);
            text.push_str(": {\"attempts\": ");
            text.push_str(&entry.attempts.to_string());
            text.push_str(", \"destination\": ");
            escape_json_string(&entry.destination, &mut text);
            text.push_str(", \"packet\": ");
            text.push_str(&entry.packet_json);
            text.push_str(", \"stored_at\": ");
            text.push_str(&format_json_float(entry.stored_at));
            text.push('}');
        }
        text.push('}');
        text
    }

    fn write_file(&self, path: &Path) -> io::Result<()> {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::create_dir_all(&parent)?;
        let text = self.serialize_file();
        // Fresh unique temp name in the same directory, created
        // with create_new so an existing file is never truncated
        // into service as the temp, then renamed over the target
        // so a crash never leaves a half file. The temp name must
        // never be the deterministic stem + ".tmp": for a store
        // at queue.json that is queue.tmp, a file the user may
        // already own, and truncating + renaming it destroyed
        // that file on the first save. Owner-only on Unix (0600
        // at creation); the final file is tightened after the
        // rename too, best effort.
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "store".to_string());
        let mut attempt = 0;
        let (tmp, mut file) = loop {
            let unique = format!(
                "{}.{}.{}.tmp",
                file_name,
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let tmp = parent.join(unique);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&tmp) {
                Ok(file) => break (tmp, file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        };
        let result = (|| -> io::Result<()> {
            file.write_all(text.as_bytes())?;
            drop(file);
            std::fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    // -- operations -----------------------------------------------------

    /// Store a packet to try delivering later. Returns true when
    /// the store changed: a new packet, or a stored packet
    /// replaced by a better (higher-TTL) copy — keeping the
    /// original `stored_at` and attempt count, since the expiry
    /// runs from when the packet was first stored and retries
    /// already made still count. Returns false when nothing
    /// changed (already stored with as much or more TTL left). A
    /// packet from a different origin reusing the same
    /// `packet_id` is a different packet: its own entry, neither
    /// replacing nor blocked by this one. Past either cap the
    /// oldest other entries are evicted; the packet just added
    /// or replaced is always kept, even alone over the byte cap.
    /// A save failure never errors here: it is recorded in
    /// `last_save_error` and the in-memory queue stands. The one
    /// error left is a packet that cannot be spelled as JSON at
    /// all (only a hand-built one; see `stored_packet_json`),
    /// refused before anything changes.
    pub fn add(&mut self, packet: Packet) -> io::Result<bool> {
        let now = self.now_seconds();
        self.add_at(packet, now)
    }

    pub(crate) fn add_at(&mut self, packet: Packet, now_seconds: f64) -> io::Result<bool> {
        // Serialized before anything changes, so an unencodable
        // packet is refused whole, a stored one never carries a
        // silent zero charge, and the text measured here is the
        // entry's cache — an add never serializes its packet
        // twice. One batch around the rest: pruning expired
        // entries and then storing this packet used to rewrite
        // the whole file twice for one call.
        let packet_json = stored_packet_json(&packet)?;
        Ok(self.batch(|store| store.add_serialized(packet, packet_json, now_seconds)))
    }

    fn add_serialized(&mut self, packet: Packet, packet_json: String, now_seconds: f64) -> bool {
        self.prune_at(now_seconds);
        let key = format!("{}:{}", packet.origin, packet.packet_id);
        if let Some(index) = self.entries.iter().position(|(k, _)| *k == key) {
            if packet.ttl <= self.entries[index].1.packet.ttl {
                return false;
            }
            // The key is only (origin, packet_id), so this copy
            // may be far larger than the packet it replaces:
            // re-account it and evict others, never itself — it
            // keeps the original stored_at and may well be the
            // oldest entry in the queue.
            // A truly TTL-only copy -- equal to the stored packet
            // except `ttl` and `ttl_proof`, at the same encoded
            // size -- requests no save, in all four
            // implementations: a better-TTL copy is not charged to
            // the node's rate limiter (the origin already paid for
            // the packet once), so rewriting the whole queue file
            // for it priced a free frame at a full-store save, as
            // often as an attacker cared to replay it. The
            // improvement lives in memory (cache replaced below)
            // and piggybacks on the next real save; a crash before
            // that leaves the old entry durable -- same packet,
            // fewer hops, no mail lost. Anything else reusing the
            // id (different destination or payload, or a changed
            // encoded size, a second TTL digit included) is a real
            // replacement and saves normally. The prune above and
            // the cap enforcement below stay real mutations: either
            // actually changing the queue still requests the save,
            // once -- the expired or evicted entry is gone, so no
            // later free frame can re-trigger it, and load drops
            // expired entries anyway. Equality is the struct's own
            // (every field, payload included) with ttl/proof taken
            // from the copy; a payload float that equals nothing
            // (NaN, hand-built only) simply never reads TTL-only
            // and saves, the safe side. Destructured, so a field
            // added to `Packet` stops compiling here until it is
            // classified, and compared in place, so a large stored
            // payload is never cloned for a free frame.
            let ttl_only = {
                let existing = &self.entries[index].1;
                let Packet {
                    packet_type,
                    packet_id,
                    origin,
                    origin_pubkey,
                    destination,
                    ttl: _,
                    ttl_proof: _,
                    timestamp,
                    payload,
                    signature,
                } = &existing.packet;
                existing.packet_json.len() == packet_json.len()
                    && *packet_type == packet.packet_type
                    && *packet_id == packet.packet_id
                    && *origin == packet.origin
                    && *origin_pubkey == packet.origin_pubkey
                    && *destination == packet.destination
                    && *timestamp == packet.timestamp
                    && *payload == packet.payload
                    && *signature == packet.signature
            };
            // The cached text is replaced with the packet, in the
            // same breath: it is the only invalidation the cache
            // has, and the byte charge is its length.
            let existing = &mut self.entries[index].1;
            existing.destination = packet.destination.clone();
            existing.packet = packet;
            existing.packet_json = packet_json;
            let evicted_before = self.evicted;
            self.enforce_caps(Some(&key));
            if !ttl_only || self.evicted != evicted_before {
                self.save();
            }
            return true;
        }
        self.entries.push((
            key.clone(),
            Entry {
                destination: packet.destination.clone(),
                packet,
                stored_at: now_seconds,
                attempts: 0,
                packet_json,
            },
        ));
        self.enforce_caps(Some(&key));
        self.save();
        true
    }

    // Oldest first by `stored_at`, ties in insertion order (the
    // sort is stable), in all four implementations. Entry order
    // alone is not that order: this store saves canonical JSON
    // with sorted keys, so a reloaded queue iterated by
    // `origin:packet_id` -- random packet ids, not age -- and a
    // hand-edited or foreign file can list entries in any order
    // at all. Sorting on read (the queue holds at most a few
    // hundred entries) makes the documented order hold however
    // the entries arrived, while a same-timestamp tie keeps the
    // order they arrived in, exactly as eviction reads it.
    fn oldest_first(&self) -> Vec<&Entry> {
        let mut entries: Vec<&Entry> =
            self.entries.iter().map(|(_, entry)| entry).collect();
        entries.sort_by(|a, b| a.stored_at.total_cmp(&b.stored_at));
        entries
    }

    /// Stored packets for a destination, oldest first.
    pub fn pending_for(&mut self, destination: &str) -> io::Result<Vec<Packet>> {
        let now = self.now_seconds();
        self.pending_for_at(destination, now)
    }

    pub(crate) fn pending_for_at(
        &mut self,
        destination: &str,
        now_seconds: f64,
    ) -> io::Result<Vec<Packet>> {
        self.prune_at(now_seconds);
        Ok(self
            .oldest_first()
            .iter()
            .filter(|entry| entry.destination == destination)
            .map(|entry| entry.packet.clone())
            .collect())
    }

    /// All stored packets, any destination, oldest first.
    pub fn all_pending(&mut self) -> io::Result<Vec<Packet>> {
        let now = self.now_seconds();
        self.all_pending_at(now)
    }

    pub(crate) fn all_pending_at(&mut self, now_seconds: f64) -> io::Result<Vec<Packet>> {
        self.prune_at(now_seconds);
        Ok(self
            .oldest_first()
            .iter()
            .map(|entry| entry.packet.clone())
            .collect())
    }

    // The node's pending snapshot: prune expired entries (a save
    // failure there is recorded in `last_save_error`, not raised —
    // the node's snapshot API returns packets, not errors) and
    // clone what remains, oldest first.
    pub(crate) fn snapshot_at(&mut self, now_seconds: f64) -> Vec<Packet> {
        self.prune_at(now_seconds);
        self.oldest_first()
            .iter()
            .map(|entry| entry.packet.clone())
            .collect()
    }

    fn keys_for(&self, packet_id: &str, origin: Option<&str>) -> Vec<String> {
        match origin {
            Some(origin) => {
                let key = format!("{origin}:{packet_id}");
                if self.entries.iter().any(|(k, _)| *k == key) {
                    vec![key]
                } else {
                    Vec::new()
                }
            }
            None => self
                .entries
                .iter()
                .map(|(k, _)| k.clone())
                .filter(|key| key.rsplit(':').next() == Some(packet_id))
                .collect(),
        }
    }

    /// Record that we tried to deliver this packet once more.
    /// With `origin`, only that origin's packet; without, every
    /// stored packet carrying this id (callers that know the
    /// packet pass its origin — see the node's retry).
    pub fn mark_attempt(&mut self, packet_id: &str, origin: Option<&str>) -> io::Result<()> {
        let keys = self.keys_for(packet_id, origin);
        for key in &keys {
            if let Some((_, entry)) = self.entries.iter_mut().find(|(k, _)| k == key) {
                entry.attempts = entry.attempts.saturating_add(1);
            }
        }
        if !keys.is_empty() {
            self.save();
        }
        Ok(())
    }

    /// Remove a packet (delivered, or we gave up on it). With
    /// `origin`, only that origin's packet — delivering one
    /// origin's packet must not drop another origin's packet that
    /// reuses the id; without, every stored packet carrying this
    /// id.
    pub fn remove(&mut self, packet_id: &str, origin: Option<&str>) -> io::Result<bool> {
        let keys = self.keys_for(packet_id, origin);
        if keys.is_empty() {
            return Ok(false);
        }
        self.entries.retain(|(k, _)| !keys.contains(k));
        self.save();
        Ok(true)
    }

    /// Number of stored packets (expired ones pruned first, as
    /// the reference's `__len__` does).
    pub fn len(&mut self) -> io::Result<usize> {
        let now = self.now_seconds();
        self.len_at(now)
    }

    pub(crate) fn len_at(&mut self, now_seconds: f64) -> io::Result<usize> {
        self.prune_at(now_seconds);
        Ok(self.entries.len())
    }

    pub fn is_empty(&mut self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// True when the packet from `origin` with this id is stored
    /// (another origin's packet reusing the id does not count).
    /// Without `origin`, any origin's packet with this id counts.
    /// Like the reference, this does not prune expired entries
    /// first.
    pub fn contains(&self, packet_id: &str, origin: Option<&str>) -> bool {
        !self.keys_for(packet_id, origin).is_empty()
    }

    /// Destinations with packets awaiting delivery.
    pub fn destinations(&mut self) -> io::Result<Vec<String>> {
        let now = self.now_seconds();
        self.prune_at(now);
        let mut destinations: Vec<String> = Vec::new();
        for (_, entry) in &self.entries {
            if !destinations.contains(&entry.destination) {
                destinations.push(entry.destination.clone());
            }
        }
        Ok(destinations)
    }

    // -- cleanup --------------------------------------------------------

    fn prune_at(&mut self, now_seconds: f64) {
        let before = self.entries.len();
        let max_age = self.max_age_seconds;
        self.entries
            .retain(|(_, entry)| now_seconds - entry.stored_at <= max_age);
        if self.entries.len() != before {
            self.save();
        }
    }

    // Evict oldest first while either cap is exceeded and more
    // than one entry remains, never the protected entry (the
    // one just added or replaced; on load nothing is protected,
    // so the newest is what survives). Never one eviction only:
    // one large packet can put the queue several entries over
    // the byte cap. The last entry standing is kept even when
    // it alone exceeds `max_bytes`, as the inbox keeps its
    // newest. FIFO here means a flood of large packets evicts
    // honest queued mail faster than the count cap did; that is
    // today's trust model, with no per-origin quota.
    fn enforce_caps(&mut self, protected: Option<&str>) {
        // The same evictions the one-at-a-time loop made, chosen in
        // one sort instead of rescanning, re-summing the byte total
        // and memmoving the queue per victim: on load the byte cap
        // alone admitted some 97,000 minimal packets against a
        // 500-packet queue (the entry caps bound the count now; a
        // large `max_packets` still admits a large file), and that
        // loop was quadratic in the excess
        // (measured Dec/2026, release, shared CPU: loading 5,000 /
        // 10,000 / 20,000 valid minimal packets took 0.95 / 2.7 /
        // 10.5 s while parsing the same files took 0.20 / 0.29 /
        // 0.62 s -- some four minutes extrapolated at the load cap,
        // at startup, before the node answers anything). Victims
        // are exactly the loop's order -- oldest by `stored_at`,
        // ties earliest inserted, the protected entry never among
        // them -- and the count is exactly where the loop stopped:
        // one entry left, or both caps holding. `stored_at` is
        // always finite here (load refuses a non-finite one and
        // clamps the rest; an add stamps a millisecond clock), and
        // the comparison is the loop's own `<`, so -0.0 ties with
        // 0.0 by insertion as before. The byte total is summed
        // once, wide enough that subtracting victims is exact
        // where `stored_bytes` saturates; the two can only differ
        // past a queue no memory holds. A test holds survivors,
        // order and `evicted` against the naive loop.
        if self.entries.len() <= 1 {
            return;
        }
        let mut bytes: u128 = self
            .entries
            .iter()
            .map(|(_, entry)| entry.packet_json.len() as u128)
            .sum();
        if self.entries.len() <= self.max_packets && bytes <= self.max_bytes as u128 {
            return;
        }
        let mut victims: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, (key, _))| Some(key.as_str()) != protected)
            .map(|(index, _)| index)
            .collect();
        victims.sort_by(|&a, &b| {
            self.entries[a]
                .1
                .stored_at
                .partial_cmp(&self.entries[b].1.stored_at)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.cmp(&b))
        });
        let mut remaining = self.entries.len();
        let mut dropped = vec![false; self.entries.len()];
        for victim in victims {
            if remaining <= 1 || (remaining <= self.max_packets && bytes <= self.max_bytes as u128)
            {
                break;
            }
            dropped[victim] = true;
            bytes -= self.entries[victim].1.packet_json.len() as u128;
            remaining -= 1;
            self.evicted += 1;
        }
        let mut index = 0;
        self.entries.retain(|_| {
            let keep = !dropped[index];
            index += 1;
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{canonical_json, parse_json_strict};
    use std::cell::Cell;
    use std::rc::Rc;

    // The label seeds a real TTL hash chain: packet_id is the
    // signed commitment and ttl_proof authenticates `ttl`, so a
    // stored packet survives the load-time proof check exactly
    // like a packet a node originated.
    fn id_for(label: &str) -> String {
        crate::ttl_chain_packet_id(&crate::ttl_chain_step(label.as_bytes()))
    }

    fn packet(origin: &str, label: &str, ttl: i32) -> Packet {
        let seed = crate::ttl_chain_step(label.as_bytes());
        let mut ttl_proof = seed;
        for _ in 0..(5 - ttl) {
            ttl_proof = crate::ttl_chain_step(&ttl_proof);
        }
        Packet {
            packet_type: "TEXT".to_string(),
            packet_id: crate::ttl_chain_packet_id(&seed),
            origin: origin.to_string(),
            origin_pubkey: vec![1; 32],
            destination: "dest".to_string(),
            ttl,
            ttl_proof: ttl_proof.to_vec(),
            timestamp: "2026-12-15T00:00:00+00:00".to_string(),
            payload: Value::Map(vec![(
                Value::Text("text".to_string()),
                Value::Text("hi".to_string()),
            )]),
            signature: Some(vec![2; 64]),
        }
    }

    // The same packet carrying a text of a chosen length, so its
    // encoded JSON size is whatever the test measures it to be.
    fn sized_packet(origin: &str, label: &str, ttl: i32, text_len: usize) -> Packet {
        let mut packet = packet(origin, label, ttl);
        packet.payload = Value::Map(vec![(
            Value::Text("text".to_string()),
            Value::Text("x".repeat(text_len)),
        )]);
        packet
    }

    fn json_len(packet: &Packet) -> usize {
        packet.to_json().unwrap().len()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rmp-rs-store-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cap_eviction_expiry_attempts_higher_ttl_replacement() {
        let dir = temp_dir("semantics");
        let now_ms = Rc::new(Cell::new(1_700_000_000_000i64));
        let clock = {
            let now_ms = now_ms.clone();
            move || now_ms.get()
        };
        let packets: Vec<Packet> = (0..3)
            .map(|i| packet("origin-a", &format!("id-{i}"), 5))
            .collect();
        // Cap: the oldest packet is evicted first, and counted.
        let mut capped =
            PacketStore::with_limits(Some(dir.join("capped.json")), 3600.0, 2).unwrap();
        capped.set_clock(clock.clone());
        for packet in &packets {
            assert!(capped.add(packet.clone()).unwrap());
        }
        assert_eq!(capped.len().unwrap(), 2);
        assert_eq!(capped.evicted, 1);
        assert!(!capped.contains(&id_for("id-0"), Some("origin-a")));
        assert!(capped.contains(&id_for("id-2"), Some("origin-a")));

        // A better-TTL copy replaces the stored one, keeping the
        // original stored_at and attempt count; an equal or worse
        // copy changes nothing. Another origin reusing the
        // packet_id is a different packet with its own entry.
        let path = dir.join("store.json");
        let mut store = PacketStore::with_limits(Some(path.clone()), 60.0, 500).unwrap();
        store.set_clock(clock);
        let detour = packet("origin-a", "id-0", 3);
        assert!(store.add(detour.clone()).unwrap());
        store.mark_attempt(&id_for("id-0"), Some("origin-a")).unwrap();
        now_ms.set(now_ms.get() + 10_000);
        assert!(store.add(packets[0].clone()).unwrap()); // TTL 5 beats TTL 3
        assert!(!store.add(packets[0].clone()).unwrap()); // equal: no change
        assert!(!store.add(detour).unwrap()); // worse: no change
        // TTL-only, so no save was requested: memory holds TTL 5,
        // the file still the TTL 3 copy (see
        // `ttl_only_replacement_requests_no_save_and_piggybacks`);
        // the kept stored_at and attempts read the same either way.
        assert_eq!(store.all_pending().unwrap()[0].ttl, 5);
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entry = on_disk.get_text_key(&format!("origin-a:{}", id_for("id-0"))).unwrap();
        assert_eq!(
            entry.get_text_key("packet").unwrap().get_text_key("ttl"),
            Some(&Value::Int(3))
        );
        assert_eq!(entry.get_text_key("attempts"), Some(&Value::Int(1)));
        // First stored, kept (epoch seconds, float spelling).
        assert_eq!(
            entry.get_text_key("stored_at"),
            Some(&Value::Float(1_700_000_000.0))
        );
        let impostor = packet("origin-b", "id-0", 5);
        assert!(store.add(impostor).unwrap());
        assert_eq!(store.len().unwrap(), 2);
        assert!(store.remove(&id_for("id-0"), Some("origin-a")).unwrap());
        assert!(store.contains(&id_for("id-0"), Some("origin-b")));
        // Expiry runs from stored_at on the store's clock: past
        // max_age_seconds the packet is pruned, file included.
        // (contains does not prune, as in the reference.)
        now_ms.set(now_ms.get() + 61_000);
        assert!(store.contains(&id_for("id-0"), Some("origin-b")));
        assert_eq!(store.len().unwrap(), 0);
        assert_eq!(store.all_pending().unwrap(), Vec::<Packet>::new());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn directory_path_is_not_renamed_as_corrupt() {
        // Unreadable is not corrupt: a store path pointing at a
        // directory must not rename the directory aside as
        // quarantine. The error is recorded, the store starts
        // empty (the JavaScript store's semantics, now in all
        // four).
        let dir = temp_dir("dirpath");
        let path = dir.join("queue");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep.txt"), "mine").unwrap();
        let mut store = PacketStore::open(path.clone());
        assert_eq!(store.len().unwrap(), 0);
        assert!(store
            .last_load_error()
            .is_some_and(|e| e.contains("could not read store file")));
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(
            std::fs::read_to_string(path.join("keep.txt")).unwrap(),
            "mine"
        );
        assert!(!dir.join("queue.corrupt").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_file_starts_empty_legacy_keys_rekeyed_malformed_dropped() {
        let dir = temp_dir("corrupt");
        let path = dir.join("store.json");
        std::fs::write(&path, "this is not json {{{").unwrap();
        let mut store = PacketStore::open(path.clone());
        assert_eq!(store.len().unwrap(), 0);
        // The corrupt file is quarantined, not silently dropped:
        // its contents survive at `<path>.corrupt`, the original
        // path is gone until the next save, and the corruption
        // is recorded.
        let quarantined = dir.join("store.json.corrupt");
        assert_eq!(store.quarantined_path(), Some(quarantined.as_path()));
        assert!(store.last_load_error().is_some());
        assert_eq!(
            std::fs::read_to_string(&quarantined).unwrap(),
            "this is not json {{{"
        );
        assert!(!path.exists());
        // The store is usable right away: the next queue change
        // writes a fresh file and leaves the evidence untouched.
        assert!(store.add(packet("origin-a", "id-1", 5)).unwrap());
        let mut reopened = PacketStore::open(path.clone());
        assert_eq!(reopened.len().unwrap(), 1);
        assert_eq!(reopened.quarantined_path(), None);
        assert_eq!(reopened.last_load_error(), None);
        assert_eq!(
            std::fs::read_to_string(&quarantined).unwrap(),
            "this is not json {{{"
        );

        // Malformed entries are dropped on load, a legacy bare
        // packet_id key is rekeyed from the stored packet, and the
        // attempt count survives. A packet stored before
        // authenticated TTL (no ttl_proof field) is dropped too,
        // never resurrected without a proof.
        let stored = packet("origin-a", "id-1", 5);
        let pre_proof = packet("origin-a", "id-old", 5);
        let Value::Map(pre_proof_entries) = pre_proof.to_dict() else {
            panic!("packet dict is a map")
        };
        let pre_proof_dict = Value::Map(
            pre_proof_entries
                .into_iter()
                .filter(|(key, _)| key != &Value::Text("ttl_proof".to_string()))
                .collect(),
        );
        let now_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let file = Value::Map(vec![
            (
                Value::Text("id-1".to_string()), // legacy bare-id key
                Value::Map(vec![
                    (
                        Value::Text("destination".to_string()),
                        Value::Text("dest".to_string()),
                    ),
                    (Value::Text("packet".to_string()), stored.to_dict()),
                    (
                        Value::Text("stored_at".to_string()),
                        Value::Float(now_seconds),
                    ),
                    (Value::Text("attempts".to_string()), Value::Int(2)),
                ]),
            ),
            (Value::Text("junk".to_string()), Value::Int(42)),
            (
                Value::Text("origin-a:id-old".to_string()),
                Value::Map(vec![
                    (
                        Value::Text("destination".to_string()),
                        Value::Text("dest".to_string()),
                    ),
                    (Value::Text("packet".to_string()), pre_proof_dict),
                    (
                        Value::Text("stored_at".to_string()),
                        Value::Float(now_seconds),
                    ),
                    (Value::Text("attempts".to_string()), Value::Int(0)),
                ]),
            ),
            (
                Value::Text("broken".to_string()),
                Value::Map(vec![
                    (
                        Value::Text("packet".to_string()),
                        Value::Map(vec![(Value::Text("nope".to_string()), Value::Bool(true))]),
                    ),
                    (
                        Value::Text("stored_at".to_string()),
                        Value::Float(now_seconds),
                    ),
                    (Value::Text("attempts".to_string()), Value::Int(0)),
                ]),
            ),
            (
                Value::Text("negative".to_string()),
                Value::Map(vec![
                    (
                        Value::Text("destination".to_string()),
                        Value::Text("dest".to_string()),
                    ),
                    (Value::Text("packet".to_string()), stored.to_dict()),
                    (
                        Value::Text("stored_at".to_string()),
                        Value::Float(now_seconds),
                    ),
                    (Value::Text("attempts".to_string()), Value::Int(-1)),
                ]),
            ),
        ]);
        std::fs::write(&path, canonical_json(&file, true).unwrap()).unwrap();
        let mut reloaded = PacketStore::open(path.clone());
        assert_eq!(reloaded.len().unwrap(), 1);
        // A valid JSON object with malformed entries is not
        // corruption: entries drop, nothing is quarantined.
        assert_eq!(reloaded.quarantined_path(), None);
        assert_eq!(reloaded.last_load_error(), None);
        assert!(!dir.join("store.json.corrupt.1").exists());
        assert!(reloaded.contains(&id_for("id-1"), Some("origin-a")));
        assert!(!reloaded.contains(&id_for("id-old"), Some("origin-a")));
        reloaded.mark_attempt(&id_for("id-1"), Some("origin-a")).unwrap();
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entry = on_disk.get_text_key(&format!("origin-a:{}", id_for("id-1"))).unwrap();
        assert_eq!(entry.get_text_key("attempts"), Some(&Value::Int(3)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_quarantine_numbering_non_object_empty_valid_missing() {
        let dir = temp_dir("quarantine");
        let path = dir.join("store.json");

        // A missing file is a clean start: nothing recorded,
        // nothing quarantined.
        let missing = PacketStore::open(dir.join("missing.json"));
        assert_eq!(missing.quarantined_path(), None);
        assert_eq!(missing.last_load_error(), None);
        assert!(!dir.join("missing.json.corrupt").exists());

        // Each later corruption takes the next free suffix and
        // never overwrites an earlier quarantine.
        for (contents, suffix) in [
            ("first corrupt {{{", "store.json.corrupt"),
            ("second corrupt {{{", "store.json.corrupt.1"),
            // Valid JSON, but the top level is not an object.
            ("[1, 2, 3]", "store.json.corrupt.2"),
            // An empty file is corrupt too.
            ("", "store.json.corrupt.3"),
        ] {
            std::fs::write(&path, contents).unwrap();
            let mut store = PacketStore::open(path.clone());
            assert_eq!(store.len().unwrap(), 0);
            let quarantined = dir.join(suffix);
            assert_eq!(store.quarantined_path(), Some(quarantined.as_path()));
            assert!(store.last_load_error().is_some());
            assert_eq!(std::fs::read_to_string(&quarantined).unwrap(), contents);
            assert!(!path.exists());
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("store.json.corrupt")).unwrap(),
            "first corrupt {{{"
        );

        // A valid file loads in place: not quarantined, nothing
        // recorded, contents untouched.
        std::fs::write(&path, "{}").unwrap();
        let mut store = PacketStore::open(path.clone());
        assert_eq!(store.len().unwrap(), 0);
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(store.last_load_error(), None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        assert!(!dir.join("store.json.corrupt.4").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn malformed_store_entries_dropped_load_capped_and_clamped() {
        let dir = temp_dir("load-bounds");
        let path = dir.join("store.json");
        // Load reads the real clock (set_clock comes after), so the
        // fixture times are relative to real now: max_age 3600 s,
        // cap 3. Four valid unexpired entries (old/mid/new plus a
        // future stored_at) exceed the cap by one; one entry is
        // already expired and three are malformed (bad packet,
        // string stored_at, negative attempts). The sample is
        // truncated to milliseconds, as in
        // `future_stored_at_clamp_persisted_at_load_expiry_survives_restart`:
        // the store clock is whole milliseconds, so a sub-millisecond
        // sample sat past the clamped value whenever the load landed
        // in the same millisecond it sampled, and the window
        // assertion below flaked on a clamp that was exactly right.
        // The window still binds at the store's own resolution.
        let now_before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as f64
            / 1000.0;
        let entry = |packet: &Packet, stored_at: Value, attempts: i128| {
            Value::Map(vec![
                (
                    Value::Text("destination".to_string()),
                    Value::Text("dest".to_string()),
                ),
                (Value::Text("packet".to_string()), packet.to_dict()),
                (Value::Text("stored_at".to_string()), stored_at),
                (Value::Text("attempts".to_string()), Value::Int(attempts)),
            ])
        };
        let valid = |label: &str, stored_at: f64| {
            (
                Value::Text(format!("origin-a:{}", id_for(label))),
                entry(&packet("origin-a", label, 5), Value::Float(stored_at), 0),
            )
        };
        let file = Value::Map(vec![
            valid("id-old", now_before - 300.0),
            valid("id-mid", now_before - 200.0),
            valid("id-new", now_before - 100.0),
            valid("id-future", now_before + 100_000.0),
            valid("id-expired", now_before - 7_200.0),
            (
                Value::Text("bad-packet".to_string()),
                Value::Map(vec![
                    (
                        Value::Text("packet".to_string()),
                        Value::Map(vec![(Value::Text("nope".to_string()), Value::Bool(true))]),
                    ),
                    (
                        Value::Text("stored_at".to_string()),
                        Value::Float(now_before),
                    ),
                    (Value::Text("attempts".to_string()), Value::Int(0)),
                ]),
            ),
            (
                Value::Text("string-stored-at".to_string()),
                entry(
                    &packet("origin-a", "id-string", 5),
                    Value::Text("now".to_string()),
                    0,
                ),
            ),
            (
                Value::Text("negative-attempts".to_string()),
                entry(
                    &packet("origin-a", "id-negative", 5),
                    Value::Float(now_before),
                    -1,
                ),
            ),
        ]);
        std::fs::write(&path, canonical_json(&file, true).unwrap()).unwrap();
        // Start wider than 0600 so the save must tighten it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut store = PacketStore::with_limits(Some(path.clone()), 3600.0, 3).unwrap();
        let now_after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();

        // No panic; cap respected keeping the newest, the oldest
        // valid entry evicted, and only that cap eviction counted
        // (expired and malformed drops are not evictions).
        assert_eq!(store.len().unwrap(), 3);
        assert_eq!(store.evicted, 1);
        assert!(!store.contains(&id_for("id-old"), Some("origin-a")));
        assert!(store.contains(&id_for("id-mid"), Some("origin-a")));
        assert!(store.contains(&id_for("id-new"), Some("origin-a")));
        assert!(store.contains(&id_for("id-future"), Some("origin-a")));
        assert!(!store.contains(&id_for("id-expired"), Some("origin-a")));
        assert!(!store.contains(&id_for("id-string"), Some("origin-a")));
        assert!(!store.contains(&id_for("id-negative"), Some("origin-a")));
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(store.last_load_error(), None);

        // Force a save and check what landed on disk: only the
        // three kept entries, the future stored_at clamped to load
        // time, and the file tightened to 0600 on Unix.
        store.mark_attempt(&id_for("id-future"), Some("origin-a")).unwrap();
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let Value::Map(on_disk_entries) = &on_disk else {
            panic!("saved store is not a JSON object");
        };
        assert_eq!(on_disk_entries.len(), 3);
        assert!(on_disk.get_text_key(&format!("origin-a:{}", id_for("id-old"))).is_none());
        assert!(on_disk.get_text_key(&format!("origin-a:{}", id_for("id-expired"))).is_none());
        let future = on_disk.get_text_key(&format!("origin-a:{}", id_for("id-future"))).unwrap();
        let Some(Value::Float(clamped)) = future.get_text_key("stored_at") else {
            panic!("clamped stored_at is not a float");
        };
        assert!(
            *clamped >= now_before && *clamped <= now_after,
            "future stored_at {clamped} not clamped to load time [{now_before}, {now_after}]"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn future_stored_at_clamp_persisted_at_load_expiry_survives_restart() {
        let dir = temp_dir("future-clamp-persisted");
        let path = dir.join("store.json");
        // The clamp must reach the file during load, not wait for
        // some later mutating call: with no such call before
        // shutdown, an in-memory-only clamp leaves the future
        // stored_at on disk, so every restart re-clamps it to that
        // restart's now and the entry never expires (SPEC 4.3:
        // clamped to now so it cannot evade expiry). Load reads
        // the real clock (set_clock comes after) at millisecond
        // resolution, so the window's lower bound is truncated to
        // milliseconds too.
        let now_before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as f64
            / 1000.0;
        let file_with = |label: &str, stored_at: f64| {
            Value::Map(vec![(
                Value::Text(format!("origin-a:{}", id_for(label))),
                Value::Map(vec![
                    (
                        Value::Text("destination".to_string()),
                        Value::Text("dest".to_string()),
                    ),
                    (
                        Value::Text("packet".to_string()),
                        packet("origin-a", label, 5).to_dict(),
                    ),
                    (Value::Text("stored_at".to_string()), Value::Float(stored_at)),
                    (Value::Text("attempts".to_string()), Value::Int(0)),
                ]),
            )])
        };
        // One valid entry stored ten years in the future.
        std::fs::write(
            &path,
            canonical_json(&file_with("id-future", now_before + 315_360_000.0), true).unwrap(),
        )
        .unwrap();

        let store = PacketStore::with_limits(Some(path.clone()), 86_400.0, 500).unwrap();
        let now_after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        // No mutating call at all (contains does not even prune):
        // the entry is present and the clamp is already on disk,
        // inside the load window.
        assert!(store.contains(&id_for("id-future"), Some("origin-a")));
        assert_eq!(store.last_save_error(), None);
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entry = on_disk.get_text_key(&format!("origin-a:{}", id_for("id-future"))).unwrap();
        let Some(Value::Float(clamped)) = entry.get_text_key("stored_at") else {
            panic!("persisted stored_at is not a float");
        };
        let clamped = *clamped;
        assert!(
            clamped >= now_before && clamped <= now_after,
            "future stored_at {clamped} not persisted clamped to load time \
             [{now_before}, {now_after}]"
        );
        drop(store);

        // A restart ages the persisted value instead of
        // re-clamping a future one: thirty days after the load
        // that clamped it, a 24 h queue has expired the entry.
        let mut reloaded = PacketStore::with_limits(Some(path), 86_400.0, 500).unwrap();
        assert!(reloaded.contains(&id_for("id-future"), Some("origin-a")));
        let later_ms = ((clamped + 30.0 * 86_400.0) * 1000.0) as i64;
        reloaded.set_clock(move || later_ms);
        assert_eq!(reloaded.len().unwrap(), 0);
        assert!(!reloaded.contains(&id_for("id-future"), Some("origin-a")));

        // A clean load with nothing to clamp must not rewrite the
        // file. The trailing newline is the tell: a save writes
        // the canonical JSON with no trailing newline, so
        // byte-identical here means no write happened.
        let clean_path = dir.join("clean.json");
        let clean_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as f64
            / 1000.0;
        let clean_bytes = format!(
            "{}\n",
            canonical_json(&file_with("id-clean", clean_now - 100.0), true).unwrap()
        );
        std::fs::write(&clean_path, &clean_bytes).unwrap();
        let clean = PacketStore::with_limits(Some(clean_path.clone()), 86_400.0, 500).unwrap();
        assert!(clean.contains(&id_for("id-clean"), Some("origin-a")));
        assert_eq!(clean.last_save_error(), None);
        assert_eq!(std::fs::read(&clean_path).unwrap(), clean_bytes.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_never_destroys_a_neighbor_tmp_file() {
        // The save temp must be a fresh unique file, never the
        // deterministic stem + ".tmp": for a store at queue.json
        // that name is queue.tmp, which may be a file the user
        // already owns — truncating and renaming it destroyed
        // that file on the first save.
        let dir = temp_dir("neighbor-tmp");
        let neighbor = dir.join("queue.tmp");
        std::fs::write(&neighbor, "IMPORTANT USER NOTES\n").unwrap();
        let path = dir.join("queue.json");
        let mut store = PacketStore::with_limits(Some(path.clone()), 3600.0, 500).unwrap();
        assert!(store.add(packet("origin-a", "id-0", 5)).unwrap());
        assert_eq!(
            std::fs::read_to_string(&neighbor).unwrap(),
            "IMPORTANT USER NOTES\n"
        );
        let mut reloaded = PacketStore::with_limits(Some(path), 3600.0, 500).unwrap();
        assert_eq!(reloaded.len().unwrap(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn store_byte_budget_evicts_oldest_newest_always_kept() {
        // The count cap alone kept 500 packets of up to
        // MAX_PACKET_BYTES each (~500 MB, rewritten whole on every
        // change). The byte budget bounds the total encoded JSON
        // size held instead, oldest evicted first, the just-added
        // packet always kept. The cap here is sized from the
        // packets' measured JSON lengths with half a packet of
        // margin each way: two fit comfortably, three never do.
        assert_eq!(DEFAULT_MAX_STORE_BYTES, 8_000_000);
        assert_eq!(PacketStore::in_memory().max_bytes(), DEFAULT_MAX_STORE_BYTES);
        let packets: Vec<Packet> = (0..4)
            .map(|i| sized_packet("origin-a", &format!("id-{i}"), 5, 600))
            .collect();
        let sizes: Vec<usize> = packets.iter().map(json_len).collect();
        assert!(sizes.iter().all(|size| *size == sizes[0]));
        let cap = 2 * sizes[0] + sizes[0] / 2;
        // Count cap far away, so bytes alone do the evicting.
        let mut store = PacketStore::with_limits_and_bytes(None, 3600.0, 500, cap).unwrap();
        assert_eq!(store.max_bytes(), cap);
        let now_ms = Rc::new(Cell::new(1_700_000_000_000i64));
        let clock = {
            let now_ms = now_ms.clone();
            move || now_ms.get()
        };
        store.set_clock(clock);
        for (index, packet) in packets.iter().enumerate() {
            assert!(store.add(packet.clone()).unwrap());
            now_ms.set(now_ms.get() + 1_000);
            if index == 1 {
                assert_eq!(store.stored_bytes(), sizes[0] + sizes[1]);
                assert_eq!(store.evicted, 0);
            }
        }
        let pending: Vec<String> = store
            .all_pending()
            .unwrap()
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        assert_eq!(pending, vec![id_for("id-2"), id_for("id-3")]);
        assert_eq!(store.evicted, 2);
        assert_eq!(store.stored_bytes(), sizes[2] + sizes[3]);
        assert!(store.stored_bytes() <= cap);
        // Removal and expiry re-account too, and expiry is still
        // not an eviction.
        assert!(store.remove(&id_for("id-2"), Some("origin-a")).unwrap());
        assert_eq!(store.stored_bytes(), sizes[3]);
        now_ms.set(now_ms.get() + 3_601_000);
        assert_eq!(store.len().unwrap(), 0);
        assert_eq!(store.stored_bytes(), 0);
        assert_eq!(store.evicted, 2);

        // A packet larger than the whole cap is still stored
        // alone (the inbox rule): first by itself, then displacing
        // what was there instead of being refused or evicting
        // itself.
        let mut tiny = PacketStore::with_limits_and_bytes(None, 3600.0, 500, 100).unwrap();
        let small = sized_packet("origin-a", "id-small", 5, 10);
        assert!(json_len(&small) > 100);
        assert!(tiny.add(small).unwrap());
        assert_eq!(tiny.len().unwrap(), 1);
        assert_eq!(tiny.evicted, 0);
        let huge = sized_packet("origin-a", "id-huge", 5, 5_000);
        assert!(tiny.add(huge.clone()).unwrap());
        assert_eq!(tiny.len().unwrap(), 1);
        assert!(tiny.contains(&id_for("id-huge"), Some("origin-a")));
        assert!(!tiny.contains(&id_for("id-small"), Some("origin-a")));
        assert_eq!(tiny.evicted, 1);
        assert_eq!(tiny.stored_bytes(), json_len(&huge));
        assert!(tiny.stored_bytes() > tiny.max_bytes());

        // A packet that cannot be spelled as JSON — only a
        // hand-built one can; every wire-decoded packet can — is
        // refused whole, never stored at a silent zero charge.
        let mut unencodable = packet("origin-a", "id-bytes", 5);
        unencodable.payload = Value::Map(vec![(
            Value::Text("blob".to_string()),
            Value::Bytes(vec![1, 2, 3]),
        )]);
        assert!(tiny.add(unencodable).is_err());
        assert_eq!(tiny.len().unwrap(), 1);
        assert_eq!(tiny.stored_bytes(), json_len(&huge));

        // Validated like max_packets.
        assert!(PacketStore::with_limits_and_bytes(None, 3600.0, 500, 0).is_err());
    }

    #[test]
    fn store_better_copy_cannot_grow_queue_past_byte_cap() {
        // The queue key is only (origin, packet_id), so a
        // higher-TTL copy reusing the id can swap a small stored
        // packet for a large one. The replacement is re-accounted
        // and other entries are evicted oldest first — never the
        // replaced entry itself, even though it keeps its original
        // (here oldest) stored_at.
        let small = sized_packet("origin-a", "id-0", 3, 10);
        let middle = sized_packet("origin-a", "id-1", 5, 600);
        let newest = sized_packet("origin-a", "id-2", 5, 600);
        let large = sized_packet("origin-a", "id-0", 5, 1_200);
        // Cap from the measured sizes, with margin each way: the
        // three originals fit, the large copy plus both others
        // does not, the large copy plus the newest does.
        let cap = json_len(&large) + json_len(&newest) + 200;
        assert!(json_len(&small) + json_len(&middle) + json_len(&newest) + 100 <= cap);
        assert!(json_len(&large) + json_len(&middle) + json_len(&newest) >= cap + 100);
        let mut store = PacketStore::with_limits_and_bytes(None, 3600.0, 500, cap).unwrap();
        let now_ms = Rc::new(Cell::new(1_700_000_000_000i64));
        let clock = {
            let now_ms = now_ms.clone();
            move || now_ms.get()
        };
        store.set_clock(clock);
        for packet in [&small, &middle, &newest] {
            assert!(store.add(packet.clone()).unwrap());
            now_ms.set(now_ms.get() + 1_000);
        }
        assert_eq!(store.evicted, 0);
        assert!(store.add(large.clone()).unwrap());
        let pending: Vec<String> = store
            .all_pending()
            .unwrap()
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        assert_eq!(pending, vec![id_for("id-0"), id_for("id-2")]);
        assert_eq!(store.evicted, 1);
        assert_eq!(store.stored_bytes(), json_len(&large) + json_len(&newest));
        assert!(store.stored_bytes() <= cap);
        // First stored, kept: the replaced entry is still the
        // oldest, it was simply never its own eviction victim.
        assert_eq!(store.entries[0].1.stored_at, 1_700_000_000.0);
        // A worse copy, however large, changes nothing.
        assert!(!store.add(sized_packet("origin-a", "id-0", 3, 50_000)).unwrap());
        assert_eq!(store.stored_bytes(), json_len(&large) + json_len(&newest));
        assert_eq!(store.evicted, 1);
    }

    #[test]
    fn store_load_trims_past_byte_cap_without_quarantine() {
        // A legitimate pre-upgrade queue over the byte cap loads
        // and trims once — newest kept, evictions counted — rather
        // than being quarantined or lost to a file-size pre-check.
        let dir = temp_dir("load-byte-cap");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let file_with = |entries: &[(&Packet, f64)]| {
            Value::Map(
                entries
                    .iter()
                    .map(|(packet, stored_at)| {
                        (
                            Value::Text(format!("{}:{}", packet.origin, packet.packet_id)),
                            Value::Map(vec![
                                (
                                    Value::Text("destination".to_string()),
                                    Value::Text("dest".to_string()),
                                ),
                                (Value::Text("packet".to_string()), packet.to_dict()),
                                (Value::Text("stored_at".to_string()), Value::Float(*stored_at)),
                                (Value::Text("attempts".to_string()), Value::Int(0)),
                            ]),
                        )
                    })
                    .collect(),
            )
        };
        let packets: Vec<Packet> = (0..3)
            .map(|i| sized_packet("origin-a", &format!("id-{i}"), 5, 600))
            .collect();
        let size = json_len(&packets[0]);
        let cap = 2 * size + size / 2;
        let path = dir.join("store.json");
        std::fs::write(
            &path,
            canonical_json(
                &file_with(&[
                    (&packets[0], now - 300.0),
                    (&packets[1], now - 200.0),
                    (&packets[2], now - 100.0),
                ]),
                true,
            )
            .unwrap(),
        )
        .unwrap();
        let mut store =
            PacketStore::with_limits_and_bytes(Some(path.clone()), 3600.0, 500, cap).unwrap();
        assert_eq!(store.len().unwrap(), 2);
        assert!(!store.contains(&id_for("id-0"), Some("origin-a")));
        assert!(store.contains(&id_for("id-1"), Some("origin-a")));
        assert!(store.contains(&id_for("id-2"), Some("origin-a")));
        assert_eq!(store.evicted, 1);
        assert_eq!(store.stored_bytes(), json_len(&packets[1]) + json_len(&packets[2]));
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(store.last_load_error(), None);
        assert!(path.exists());
        assert!(!dir.join("store.json.corrupt").exists());

        // A single newest packet over the whole cap survives
        // alone on load too, the older small one evicted.
        let small = sized_packet("origin-a", "id-small", 5, 10);
        let huge = sized_packet("origin-a", "id-huge", 5, 5_000);
        let alone_path = dir.join("alone.json");
        std::fs::write(
            &alone_path,
            canonical_json(
                &file_with(&[(&small, now - 200.0), (&huge, now - 100.0)]),
                true,
            )
            .unwrap(),
        )
        .unwrap();
        let mut alone =
            PacketStore::with_limits_and_bytes(Some(alone_path), 3600.0, 500, 1_000).unwrap();
        assert_eq!(alone.len().unwrap(), 1);
        assert!(alone.contains(&id_for("id-huge"), Some("origin-a")));
        assert_eq!(alone.evicted, 1);
        assert_eq!(alone.stored_bytes(), json_len(&huge));
        assert_eq!(alone.quarantined_path(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn store_save_failure_recorded_queue_survives_next_save_clears() {
        // A full disk must not crash a mutation or lose the
        // in-memory queue: the failure is recorded in
        // last_save_error, the queue stays authoritative, and the
        // next successful save persists everything and clears it.
        // The unwritable directory is a regular file where the
        // store's parent should be, so the save fails for any
        // user, root included.
        let dir = temp_dir("save-failure");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "a file, not a directory").unwrap();
        let path = blocker.join("store.json");
        let mut store = PacketStore::with_limits(Some(path.clone()), 60.0, 500).unwrap();
        let now_ms = Rc::new(Cell::new(1_700_000_000_000i64));
        let clock = {
            let now_ms = now_ms.clone();
            move || now_ms.get()
        };
        store.set_clock(clock);
        let first = sized_packet("origin-a", "id-0", 5, 10);
        assert!(store.add(first.clone()).unwrap());
        assert!(store.last_save_error().is_some());
        assert!(store.contains(&id_for("id-0"), Some("origin-a")));
        assert_eq!(store.stored_bytes(), json_len(&first));
        // Past max_age the next add prunes the expired entry and
        // that prune's save fails too — the new packet is still
        // stored, not aborted by the disk.
        now_ms.set(now_ms.get() + 61_000);
        let second = sized_packet("origin-a", "id-1", 5, 10);
        assert!(store.add(second.clone()).unwrap());
        assert!(!store.contains(&id_for("id-0"), Some("origin-a")));
        assert!(store.contains(&id_for("id-1"), Some("origin-a")));
        assert!(store.last_save_error().is_some());
        now_ms.set(now_ms.get() + 1_000);
        let third = sized_packet("origin-a", "id-2", 5, 10);
        assert!(store.add(third.clone()).unwrap());
        assert_eq!(store.len().unwrap(), 2);
        assert_eq!(store.stored_bytes(), json_len(&second) + json_len(&third));

        // The disk comes back: the next mutation saves the whole
        // in-memory queue and clears the recorded error.
        std::fs::remove_file(&blocker).unwrap();
        store.mark_attempt(&id_for("id-1"), Some("origin-a")).unwrap();
        assert_eq!(store.last_save_error(), None);
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let Value::Map(on_disk_entries) = &on_disk else {
            panic!("saved store is not a JSON object");
        };
        assert_eq!(on_disk_entries.len(), 2);
        let entry = on_disk.get_text_key(&format!("origin-a:{}", id_for("id-1"))).unwrap();
        assert_eq!(entry.get_text_key("attempts"), Some(&Value::Int(1)));
        assert!(on_disk.get_text_key(&format!("origin-a:{}", id_for("id-2"))).is_some());

        // The foreign-PEM refusal is recorded the same way: the
        // packet is held in memory, the identity file untouched.
        let pem_path = dir.join("identity.pem");
        let pem = "-----BEGIN PRIVATE KEY-----\nnot a queue\n-----END PRIVATE KEY-----\n";
        std::fs::write(&pem_path, pem).unwrap();
        let mut foreign = PacketStore::open(pem_path.clone());
        assert!(foreign.add(packet("origin-a", "id-0", 5)).unwrap());
        assert!(foreign.contains(&id_for("id-0"), Some("origin-a")));
        assert!(foreign
            .last_save_error()
            .is_some_and(|error| error.contains("PEM")));
        assert_eq!(std::fs::read_to_string(&pem_path).unwrap(), pem);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pending_order_is_by_stored_at_not_file_order() {
        // Oldest first means by stored_at, not by however the
        // file lists entries: this store saves canonical JSON
        // with sorted keys, so a reloaded queue used to iterate
        // by random packet id, and a hand-edited file can be in
        // any order. This file lists the newest first and the
        // oldest last, written by hand so no encoder reorders
        // it; a same-timestamp pair keeps the order it arrived
        // in (the tie rule eviction uses), in all four
        // implementations.
        let dir = temp_dir("pending-order");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let oldest = packet("origin-a", "id-old", 5);
        let tie_first = packet("origin-a", "id-t1", 5);
        let tie_second = packet("origin-a", "id-t2", 5);
        let newest = packet("origin-a", "id-new", 5);
        let entry = |packet: &Packet, stored_at: f64| {
            format!(
                "\"{}:{}\": {}",
                packet.origin,
                packet.packet_id,
                canonical_json(
                    &Value::Map(vec![
                        (
                            Value::Text("destination".to_string()),
                            Value::Text("dest".to_string()),
                        ),
                        (Value::Text("packet".to_string()), packet.to_dict()),
                        (Value::Text("stored_at".to_string()), Value::Float(stored_at)),
                        (Value::Text("attempts".to_string()), Value::Int(0)),
                    ]),
                    true,
                )
                .unwrap()
            )
        };
        let path = dir.join("store.json");
        std::fs::write(
            &path,
            format!(
                "{{{}}}",
                [
                    entry(&newest, now - 10.0),
                    entry(&tie_first, now - 20.0),
                    entry(&tie_second, now - 20.0),
                    entry(&oldest, now - 30.0),
                ]
                .join(", ")
            ),
        )
        .unwrap();
        let mut store = PacketStore::with_limits(Some(path), 3600.0, 500).unwrap();
        let expected: Vec<String> = [&oldest, &tie_first, &tie_second, &newest]
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        let pending: Vec<String> = store
            .all_pending()
            .unwrap()
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        assert_eq!(pending, expected);
        let for_dest: Vec<String> = store
            .pending_for("dest")
            .unwrap()
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        assert_eq!(for_dest, expected);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_cap_exact_loads_one_byte_over_refused_untouched() {
        // The contract, identical in all four implementations:
        // 4 * max_bytes + 1_000_000 + 65_536, 33,065,536 default.
        assert_eq!(store_file_load_cap(DEFAULT_MAX_STORE_BYTES), 33_065_536);
        assert_eq!(store_file_load_cap(1_000), 1_069_536);
        let dir = temp_dir("load-cap");
        let path = dir.join("store.json");
        let open = |path: &PathBuf| {
            PacketStore::with_limits_and_bytes(Some(path.clone()), 3600.0, 500, 1_000)
                .unwrap()
        };
        let mut store = open(&path);
        assert!(store.add(packet("origin-a", "id-1", 5)).unwrap());
        drop(store);
        let honest = std::fs::read_to_string(&path).unwrap();
        let cap = store_file_load_cap(1_000) as usize;
        // Exactly at the cap loads: the strict parser accepts
        // trailing whitespace, so padding prices size alone.
        let exact = format!("{honest}{}", " ".repeat(cap - honest.len()));
        assert_eq!(exact.len(), cap);
        std::fs::write(&path, &exact).unwrap();
        let mut store = open(&path);
        assert_eq!(store.len().unwrap(), 1);
        assert_eq!(store.last_load_error(), None);
        assert_eq!(store.quarantined_path(), None);
        drop(store);
        // One byte over: refused from metadata alone — empty in
        // memory, size and cap named, no quarantine, and a
        // later save refuses with its own message instead of
        // overwriting the file.
        let over = format!("{exact} ");
        std::fs::write(&path, &over).unwrap();
        let mut store = open(&path);
        assert_eq!(store.len().unwrap(), 0);
        let error = store.last_load_error().unwrap();
        assert!(error.contains(&(cap + 1).to_string()), "{error}");
        assert!(error.contains(&cap.to_string()), "{error}");
        assert!(error.contains("load cap"), "{error}");
        assert_eq!(store.quarantined_path(), None);
        assert!(!dir.join("store.json.corrupt").exists());
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        assert!(store.add(packet("origin-a", "id-2", 5)).unwrap());
        let save_error = store.last_save_error().unwrap();
        assert!(save_error.contains("load cap"), "{save_error}");
        assert!(save_error.contains("refusing to overwrite"), "{save_error}");
        assert!(!save_error.contains("PEM"), "{save_error}");
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        assert!(!dir.join("store.json.corrupt").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn store_entry_caps_refused_intact_exact_caps_load() {
        // The contract, identical in all four implementations:
        // top-level members at 4 * max_packets + 512, container
        // entries in total at 1_040 * max_packets + 65_536,
        // enforced inside the parser on the store load only.
        // Exactly at a cap loads; one entry past either is
        // refused intact, never trimmed to the cap.
        assert_eq!(store_file_entry_caps(1), (516, 66_576));
        assert_eq!(store_file_entry_caps(DEFAULT_MAX_PACKETS), (2_512, 585_536));
        let dir = temp_dir("entry-caps");
        let open = |path: &PathBuf, max_packets: usize| {
            PacketStore::with_limits(Some(path.clone()), 86_400.0, max_packets).unwrap()
        };
        let members = |count: usize| {
            let body: Vec<String> = (0..count).map(|i| format!("\"k{i}\":0")).collect();
            format!("{{{}}}", body.join(","))
        };
        // 516 invalid members, exactly the top-level cap for
        // max_packets=1: loads (each entry dropped as no stored
        // packet), no error, no quarantine, file left as found.
        let path = dir.join("top.json");
        let exact = members(516);
        std::fs::write(&path, &exact).unwrap();
        let mut store = open(&path, 1);
        assert_eq!(store.len().unwrap(), 0);
        assert_eq!(store.last_load_error(), None);
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(std::fs::read(&path).unwrap(), exact.as_bytes());
        drop(store);
        // 517: refused intact — empty in memory, the cap named
        // with no exact count claimed past it, no quarantine,
        // and the bytes identical after the load and after a
        // save attempt, which refuses with its own message.
        let over = members(517);
        std::fs::write(&path, &over).unwrap();
        let mut store = open(&path, 1);
        assert_eq!(store.len().unwrap(), 0);
        let error = store.last_load_error().unwrap();
        assert!(error.contains("more than 516 top-level entries"), "{error}");
        assert!(error.contains("top-level entry load cap"), "{error}");
        assert!(!error.contains("517"), "no exact count: {error}");
        assert_eq!(store.quarantined_path(), None);
        assert!(!dir.join("top.json.corrupt").exists());
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        assert!(store.add(packet("origin-a", "id-new", 5)).unwrap());
        let save_error = store.last_save_error().unwrap();
        assert!(save_error.contains("516"), "{save_error}");
        assert!(save_error.contains("refusing to overwrite"), "{save_error}");
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        assert!(!dir.join("top.json.corrupt").exists());
        drop(store);
        // The total: {"a":{"x":[0 ...]}} is the `a` member, the
        // `x` member and every zero, so 66,574 zeros stand
        // exactly at 66,576 and load; 66,575 are refused intact
        // the same way, the total cap named.
        let path = dir.join("total.json");
        let nested = |zeros: usize| {
            format!("{{\"a\":{{\"x\":[{}]}}}}", vec!["0"; zeros].join(","))
        };
        let exact = nested(66_574);
        std::fs::write(&path, &exact).unwrap();
        let mut store = open(&path, 1);
        assert_eq!(store.len().unwrap(), 0);
        assert_eq!(store.last_load_error(), None);
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(std::fs::read(&path).unwrap(), exact.as_bytes());
        drop(store);
        let over = nested(66_575);
        std::fs::write(&path, &over).unwrap();
        let mut store = open(&path, 1);
        assert_eq!(store.len().unwrap(), 0);
        let error = store.last_load_error().unwrap();
        assert!(
            error.contains("more than 66576 container entries in total"),
            "{error}"
        );
        assert!(error.contains("total entry load cap"), "{error}");
        assert!(!error.contains("66577"), "no exact count: {error}");
        assert_eq!(store.quarantined_path(), None);
        assert!(!dir.join("total.json.corrupt").exists());
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        assert!(store.add(packet("origin-a", "id-new", 5)).unwrap());
        let save_error = store.last_save_error().unwrap();
        assert!(save_error.contains("66576"), "{save_error}");
        assert!(save_error.contains("refusing to overwrite"), "{save_error}");
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        assert!(!dir.join("total.json.corrupt").exists());
        drop(store);
        // Equivalence inside the caps: five valid packets under
        // max_packets=2 trim exactly as before the caps existed.
        // Expected by hand: stored 500..100 seconds ago, oldest
        // first, so the two newest survive in that order and
        // three evictions are counted.
        let path = dir.join("trim.json");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let clock_ms = Rc::new(Cell::new(((now - 500.0) * 1000.0) as i64));
        let mut writer = open(&path, 500);
        writer.set_clock({
            let clock_ms = clock_ms.clone();
            move || clock_ms.get()
        });
        for i in 0..5 {
            assert!(writer.add(packet("origin-a", &format!("id-{i}"), 5)).unwrap());
            clock_ms.set(clock_ms.get() + 100_000);
        }
        drop(writer);
        let mut store = open(&path, 2);
        assert_eq!(store.last_load_error(), None);
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(store.evicted, 3);
        let pending: Vec<String> = store
            .all_pending()
            .unwrap()
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        assert_eq!(pending, vec![id_for("id-3"), id_for("id-4")]);
        // Round-trip: a mutation saves the trimmed queue whole,
        // and it reloads as the same two packets, nothing
        // evicted, nothing refused.
        store.mark_attempt(&id_for("id-4"), Some("origin-a")).unwrap();
        assert_eq!(store.last_save_error(), None);
        drop(store);
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let Value::Map(entries) = &on_disk else {
            panic!("store file is an object")
        };
        assert_eq!(entries.len(), 2);
        let mut reopened = open(&path, 2);
        assert_eq!(reopened.last_load_error(), None);
        assert_eq!(reopened.evicted, 0);
        let pending: Vec<String> = reopened
            .all_pending()
            .unwrap()
            .iter()
            .map(|packet| packet.packet_id.clone())
            .collect();
        assert_eq!(pending, vec![id_for("id-3"), id_for("id-4")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn store_entry_caps_duplicates_malformed_byte_cap_first_saturation() {
        // Extreme configurations saturate instead of wrapping
        // into a small cap that would refuse everything.
        assert_eq!(
            store_file_entry_caps(usize::MAX),
            (usize::MAX, usize::MAX)
        );
        let dir = temp_dir("entry-caps-edges");
        let open = |path: &PathBuf| {
            PacketStore::with_limits(Some(path.clone()), 86_400.0, 1).unwrap()
        };
        // A repeated key counts as encountered: 516 unique
        // members and a repeat of the first as the 517th stop at
        // the cap, refused intact — the parser never read the
        // repeated key. A repeat within the caps is the corrupt
        // JSON it always was, and quarantines.
        let path = dir.join("dup-over.json");
        let body: Vec<String> = (0..516).map(|i| format!("\"k{i}\":0")).collect();
        let over = format!("{{{0},\"k0\":0}}", body.join(","));
        std::fs::write(&path, &over).unwrap();
        let mut store = open(&path);
        assert_eq!(store.len().unwrap(), 0);
        assert!(store
            .last_load_error()
            .is_some_and(|e| e.contains("top-level entry load cap")));
        assert_eq!(store.quarantined_path(), None);
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        drop(store);
        for (name, contents) in [
            ("dup-within.json", "{\"a\":0,\"a\":0}".to_string()),
            ("malformed.json", "{\"a\":}".to_string()),
            ("array-within.json", "[0]".to_string()),
            // Exactly the total cap as a top-level array: not
            // refused (the top-level cap counts object members,
            // and there are none), then quarantined for not being
            // a queue object, as before.
            (
                "array-exact.json",
                format!("[{}]", vec!["0"; 66_576].join(",")),
            ),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, &contents).unwrap();
            let mut store = open(&path);
            assert_eq!(store.len().unwrap(), 0, "{name}");
            assert!(store.quarantined_path().is_some(), "{name}");
            assert!(store
                .last_load_error()
                .is_some_and(|e| e.contains("corrupt store file")), "{name}");
        }
        // One zero past the total in a top-level array is refused
        // intact at the total cap, and damage after a crossing
        // is never reached: 517 members and trailing junk refuse
        // at the cap, not as corruption.
        for (name, contents, cap) in [
            (
                "array-over.json",
                format!("[{}]", vec!["0"; 66_577].join(",")),
                "total entry load cap",
            ),
            (
                "junk-after.json",
                format!(
                    "{{{}}} @@@",
                    (0..517)
                        .map(|i| format!("\"k{i}\":0"))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                "top-level entry load cap",
            ),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, &contents).unwrap();
            let mut store = open(&path);
            assert_eq!(store.len().unwrap(), 0, "{name}");
            assert!(
                store.last_load_error().is_some_and(|e| e.contains(cap)),
                "{name}"
            );
            assert_eq!(store.quarantined_path(), None, "{name}");
            assert_eq!(std::fs::read(&path).unwrap(), contents.as_bytes(), "{name}");
        }
        // The byte cap is judged first, from metadata: a file
        // past both refuses unread under the byte cap's message,
        // and its save refusal is that same mechanism's.
        let path = dir.join("both.json");
        let members = format!(
            "{{{}}}",
            (0..517)
                .map(|i| format!("\"k{i}\":0"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let byte_cap = store_file_load_cap(1_000) as usize;
        let over = format!("{members}{}", " ".repeat(byte_cap + 1 - members.len()));
        std::fs::write(&path, &over).unwrap();
        let mut store =
            PacketStore::with_limits_and_bytes(Some(path.clone()), 86_400.0, 1, 1_000).unwrap();
        assert_eq!(store.len().unwrap(), 0);
        let error = store.last_load_error().unwrap();
        assert!(error.contains("-byte load cap"), "{error}");
        assert!(!error.contains("entry load cap"), "{error}");
        assert_eq!(store.quarantined_path(), None);
        assert!(store.add(packet("origin-a", "id-new", 5)).unwrap());
        assert!(store
            .last_save_error()
            .is_some_and(|e| e.contains("-byte load cap")));
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn honest_file_at_full_byte_budget_is_far_under_load_cap() {
        // A queue filled to exactly max_bytes of encoded packets
        // writes a file well under the load cap (bookkeeping is
        // much smaller than the headroom) and reloads whole.
        let dir = temp_dir("load-cap-honest");
        let path = dir.join("store.json");
        let overhead = json_len(&sized_packet("origin-a", "id-a", 5, 0));
        let budget = 3 * (overhead + 1_000);
        let open = |path: &PathBuf| {
            PacketStore::with_limits_and_bytes(Some(path.clone()), 3600.0, 500, budget)
                .unwrap()
        };
        let mut store = open(&path);
        for label in ["id-a", "id-b", "id-c"] {
            assert!(store
                .add(sized_packet("origin-a", label, 5, 1_000))
                .unwrap());
        }
        assert_eq!(store.stored_bytes(), budget);
        assert!(std::fs::metadata(&path).unwrap().len() < store_file_load_cap(budget));
        drop(store);
        let mut reopened = open(&path);
        assert_eq!(reopened.len().unwrap(), 3);
        assert_eq!(reopened.stored_bytes(), budget);
        assert_eq!(reopened.last_load_error(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tiny_budget_store_reloads_its_own_lone_large_packet() {
        // The 1,000,000 term: one newest packet over the whole
        // budget is kept alone, so a tiny budget writes a file
        // far past 4 * max_bytes + 65,536 (here 69,536); one
        // maximum wire packet plus slack must always fit.
        let dir = temp_dir("load-cap-lone");
        let path = dir.join("store.json");
        let open = |path: &PathBuf| {
            PacketStore::with_limits_and_bytes(Some(path.clone()), 3600.0, 500, 1_000)
                .unwrap()
        };
        let mut store = open(&path);
        assert!(store
            .add(sized_packet("origin-a", "id-big", 5, 300_000))
            .unwrap());
        assert!(std::fs::metadata(&path).unwrap().len() > 69_536);
        drop(store);
        let mut reopened = open(&path);
        assert_eq!(reopened.len().unwrap(), 1);
        assert_eq!(reopened.last_load_error(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // The uncached serializer this round replaced, rebuilt as an
    // independent oracle: the whole queue as one `Value` from the
    // live fields (never the cached packet texts), through the
    // wire layer's canonical encoder. A stale or misjoined cache
    // cannot agree with it by construction.
    fn uncached_file_text(store: &PacketStore) -> String {
        let entries = Value::Map(
            store
                .entries
                .iter()
                .map(|(key, entry)| {
                    (
                        Value::Text(key.clone()),
                        Value::Map(vec![
                            (
                                Value::Text("destination".to_string()),
                                Value::Text(entry.destination.clone()),
                            ),
                            (Value::Text("packet".to_string()), entry.packet.to_dict()),
                            (
                                Value::Text("stored_at".to_string()),
                                Value::Float(entry.stored_at),
                            ),
                            (
                                Value::Text("attempts".to_string()),
                                Value::Int(entry.attempts as i128),
                            ),
                        ]),
                    )
                })
                .collect(),
        );
        canonical_json(&entries, true).unwrap()
    }

    fn assert_file_matches_oracle(store: &PacketStore, path: &Path) {
        assert_eq!(
            std::fs::read(path).unwrap(),
            uncached_file_text(store).as_bytes(),
            "cached save must be byte-identical to the uncached encoder"
        );
        // The byte-cap charge is the cached texts' length; hold it
        // against the live packets, serialized here from scratch.
        let live: usize = store
            .entries
            .iter()
            .map(|(_, entry)| entry.packet.to_json().unwrap().len())
            .sum();
        assert_eq!(store.stored_bytes(), live);
    }

    fn clocked_store(path: &Path, max_age: f64, max_packets: usize) -> (PacketStore, Rc<Cell<i64>>) {
        let now_ms = Rc::new(Cell::new(1_700_000_000_000i64));
        let clock = now_ms.clone();
        let mut store =
            PacketStore::with_limits(Some(path.to_path_buf()), max_age, max_packets).unwrap();
        store.set_clock(move || clock.get());
        (store, now_ms)
    }

    #[test]
    fn batch_sweep_is_one_save_where_unbatched_was_two_per_packet() {
        // The measured defect, by count: a retry sweep counts an
        // attempt and removes the delivered packet, and each
        // mutation used to rewrite the whole file — 80 whole-file
        // saves for 40 packets, quadratic in queue size. The same
        // sweep in one batch is 1.
        let dir = temp_dir("batch-sweep");
        let packets: Vec<Packet> = (0..40)
            .map(|i| sized_packet("origin-a", &format!("id-{i}"), 5, 1_000))
            .collect();
        let sweep = |store: &mut PacketStore| {
            for packet in store.all_pending().unwrap() {
                store
                    .mark_attempt(&packet.packet_id, Some(&packet.origin))
                    .unwrap();
                assert!(store
                    .remove(&packet.packet_id, Some(&packet.origin))
                    .unwrap());
            }
        };

        let old_path = dir.join("old.json");
        let (mut old, _) = clocked_store(&old_path, 3600.0, 500);
        old.batch(|store| {
            for packet in &packets {
                assert!(store.add(packet.clone()).unwrap());
            }
        });
        assert_eq!(old.save_count(), 1, "40 batched adds, one save");
        let before = old.save_count();
        sweep(&mut old); // the old, unbatched path, still reachable
        assert_eq!(old.save_count() - before, 80, "2 saves per packet");
        assert_eq!(std::fs::read_to_string(&old_path).unwrap(), "{}");

        let new_path = dir.join("new.json");
        let (mut new, _) = clocked_store(&new_path, 3600.0, 500);
        new.batch(|store| {
            for packet in &packets {
                assert!(store.add(packet.clone()).unwrap());
            }
        });
        let pre_sweep = std::fs::read(&new_path).unwrap();
        let before = new.save_count();
        let swept = new.batch(|store| {
            sweep(store);
            // Mid-batch the disk still holds the pre-sweep file:
            // that is the crash state — delivered packets retried
            // after a restart, none stored before the batch lost.
            assert_eq!(std::fs::read(&new_path).unwrap(), pre_sweep);
            store.entries.len()
        });
        assert_eq!(swept, 0, "batch returns the closure's value");
        assert_eq!(new.save_count() - before, 1, "one save for the sweep");
        assert_eq!(std::fs::read_to_string(&new_path).unwrap(), "{}");

        // A failed sweep (attempts counted, nobody reached) is
        // also one save, and the attempts are what it persists.
        new.batch(|store| {
            for packet in &packets[..10] {
                assert!(store.add(packet.clone()).unwrap());
            }
        });
        let before = new.save_count();
        new.batch(|store| {
            for packet in store.all_pending().unwrap() {
                store
                    .mark_attempt(&packet.packet_id, Some(&packet.origin))
                    .unwrap();
            }
        });
        assert_eq!(new.save_count() - before, 1);
        assert!(new.entries.iter().all(|(_, entry)| entry.attempts == 1));
        assert_file_matches_oracle(&new, &new_path);

        // Nothing changed, nothing written: an empty batch, a
        // duplicate add, an absent remove and an unbalanced
        // end_batch all write zero times, batched or not.
        let before = new.save_count();
        new.batch(|_| {});
        new.batch(|store| {
            assert!(!store.add(packets[0].clone()).unwrap());
            assert!(!store.remove("absent", Some("origin-a")).unwrap());
            store.mark_attempt("absent", Some("origin-a")).unwrap();
        });
        assert!(!new.add(packets[0].clone()).unwrap());
        new.end_batch();
        assert_eq!(new.save_count(), before);

        // Nesting saves only at the outermost exit; the manual
        // begin/end pair (the node sweep's form) behaves the same.
        let before = new.save_count();
        new.batch(|store| {
            store.batch(|store| {
                assert!(store.add(packets[10].clone()).unwrap());
            });
            assert_eq!(store.save_count(), before, "inner exit wrote nothing");
            assert!(store.add(packets[11].clone()).unwrap());
        });
        assert_eq!(new.save_count() - before, 1);
        let before = new.save_count();
        new.begin_batch();
        assert!(new.add(packets[12].clone()).unwrap());
        assert!(new.remove(&packets[10].packet_id, Some("origin-a")).unwrap());
        assert_eq!(new.save_count(), before);
        new.end_batch();
        assert_eq!(new.save_count() - before, 1);
        assert_file_matches_oracle(&new, &new_path);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn batch_panic_saves_once_and_add_prune_plus_store_is_one_save() {
        let dir = temp_dir("batch-panic");
        let path = dir.join("store.json");
        let (mut store, now_ms) = clocked_store(&path, 60.0, 500);
        assert!(store.add(packet("origin-a", "id-0", 5)).unwrap());

        // A panic inside the closure is not a crash: the batch is
        // ended while unwinding, the one save persists what was
        // done before the panic, the panic propagates, and the
        // store is not left holding an open batch.
        let before = store.save_count();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.batch(|store| {
                store.mark_attempt(&id_for("id-0"), Some("origin-a")).unwrap();
                assert!(store.add(packet("origin-a", "id-1", 5)).unwrap());
                panic!("sweep blew up");
            })
        }));
        assert!(outcome.is_err());
        assert_eq!(store.save_count() - before, 1);
        assert_file_matches_oracle(&store, &path);
        let on_disk: Value = parse_json_strict(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            on_disk
                .get_text_key(&format!("origin-a:{}", id_for("id-0")))
                .unwrap()
                .get_text_key("attempts"),
            Some(&Value::Int(1))
        );
        let before = store.save_count();
        store.mark_attempt(&id_for("id-1"), Some("origin-a")).unwrap();
        assert_eq!(store.save_count() - before, 1, "no batch left open");

        // One add that both prunes expired entries and stores a
        // packet used to rewrite the file twice; it is one save.
        now_ms.set(now_ms.get() + 61_000);
        let before = store.save_count();
        assert!(store.add(packet("origin-a", "id-2", 5)).unwrap());
        assert_eq!(store.save_count() - before, 1);
        assert_eq!(store.entries.len(), 1);
        assert_file_matches_oracle(&store, &path);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cached_save_is_byte_identical_across_mutations_escapes_and_caps() {
        let dir = temp_dir("cache-oracle");
        let path = dir.join("store.json");
        let (mut store, now_ms) = clocked_store(&path, 3600.0, 500);
        now_ms.set(1_700_000_000_123); // a fractional stored_at

        // Non-ASCII origin (in the key), destination and payload,
        // every escape class, an astral character, a control and
        // a DEL, floats in fixed and exponential spelling, a big
        // integer, nesting: the cached join must spell all of it
        // exactly as the canonical encoder does.
        let mut fancy = packet("orig\u{e9}m-\"q\"", "id-fancy", 5);
        fancy.destination = "destino-\u{e7}\u{e3}o \u{1f600}".to_string();
        fancy.payload = Value::Map(vec![
            (
                Value::Text("text".to_string()),
                Value::Text(
                    "a\u{e7}\u{e3}o \u{1f600} \"quoted\" \\ \n\r\t\u{8}\u{c}\u{1}\u{7f} /"
                        .to_string(),
                ),
            ),
            (Value::Text("ratio".to_string()), Value::Float(0.1)),
            (Value::Text("far".to_string()), Value::Float(1.5e20)),
            (Value::Text("near".to_string()), Value::Float(-0.0)),
            (
                Value::Text("big".to_string()),
                Value::Int(123_456_789_012_345_678_901_234_567_890),
            ),
            (
                Value::Text("\u{fc}nested".to_string()),
                Value::Array(vec![
                    Value::Null,
                    Value::Bool(true),
                    Value::Map(vec![(
                        Value::Text("k".to_string()),
                        Value::Text("v".to_string()),
                    )]),
                ]),
            ),
        ]);
        assert!(store.add(fancy).unwrap());
        assert!(store.add(sized_packet("origin-a", "id-big", 3, 50_000)).unwrap());
        assert!(store.add(packet("origin-b", "id-0", 5)).unwrap());
        assert_file_matches_oracle(&store, &path);

        // Attempts mutate only the bookkeeping: the large packet's
        // cached text is reused, the file still matches.
        for _ in 0..3 {
            store.mark_attempt(&id_for("id-big"), Some("origin-a")).unwrap();
        }
        assert_file_matches_oracle(&store, &path);

        // A higher-TTL copy is the cache's one invalidation: a
        // different size, destination and payload, the original
        // stored_at and attempts kept.
        now_ms.set(now_ms.get() + 10_000);
        let mut better = sized_packet("origin-a", "id-big", 5, 70_000);
        better.destination = "elsewhere".to_string();
        assert!(store.add(better).unwrap());
        let entry = &store
            .entries
            .iter()
            .find(|(_, entry)| entry.packet.packet_id == id_for("id-big"))
            .unwrap()
            .1;
        assert_eq!(entry.attempts, 3);
        assert_eq!(entry.stored_at, 1_700_000_000.123);
        assert_eq!(entry.destination, "elsewhere");
        assert_file_matches_oracle(&store, &path);

        // Removal and expiry prune, then the empty queue.
        assert!(store.remove(&id_for("id-0"), Some("origin-b")).unwrap());
        assert_file_matches_oracle(&store, &path);
        now_ms.set(now_ms.get() + 3_601_000);
        assert_eq!(store.len().unwrap(), 0);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        assert_file_matches_oracle(&store, &path);

        // Eviction under both caps: count first, then a byte cap
        // a replacement grows into. The charge after each step is
        // the live packets' exact JSON length (the oracle helper
        // checks it), so the caps decide on the old numbers.
        let capped_path = dir.join("capped.json");
        let (mut capped, _) = clocked_store(&capped_path, 3600.0, 2);
        for i in 0..4 {
            assert!(capped.add(packet("origin-a", &format!("id-{i}"), 5)).unwrap());
            assert_file_matches_oracle(&capped, &capped_path);
        }
        assert_eq!(capped.evicted, 2);
        let bytes_path = dir.join("bytes.json");
        let budget = 2 * json_len(&sized_packet("origin-a", "id-a", 5, 1_000));
        let mut by_bytes =
            PacketStore::with_limits_and_bytes(Some(bytes_path.clone()), 3600.0, 500, budget)
                .unwrap();
        by_bytes.set_clock(|| 1_700_000_000_000);
        assert!(by_bytes.add(sized_packet("origin-a", "id-a", 3, 1_000)).unwrap());
        assert!(by_bytes.add(sized_packet("origin-a", "id-b", 5, 1_000)).unwrap());
        // The better copy of id-a alone exceeds the budget: id-b is
        // evicted, never the replaced entry itself.
        assert!(by_bytes.add(sized_packet("origin-a", "id-a", 5, 5_000)).unwrap());
        assert_eq!(by_bytes.entries.len(), 1);
        assert!(by_bytes.stored_bytes() > budget, "kept alone over the cap");
        assert_file_matches_oracle(&by_bytes, &bytes_path);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_and_reloaded_files_resave_byte_identically() {
        let dir = temp_dir("cache-legacy");
        // A file this implementation wrote, reloaded and resaved,
        // is the same bytes — the cache is rebuilt from the
        // validated packets, not copied from the file.
        let path = dir.join("store.json");
        let (mut store, _) = clocked_store(&path, 315_360_000.0, 500);
        store.batch(|store| {
            assert!(store.add(sized_packet("origin-a", "id-1", 5, 5_000)).unwrap());
            assert!(store.add(packet("orig\u{e9}m", "id-2", 5)).unwrap());
            store.mark_attempt(&id_for("id-1"), Some("origin-a")).unwrap();
        });
        let written = std::fs::read(&path).unwrap();
        drop(store);
        let mut reopened =
            PacketStore::with_limits(Some(path.clone()), 315_360_000.0, 500).unwrap();
        assert_eq!(reopened.entries.len(), 2);
        assert_eq!(reopened.save_count(), 0, "a clean load rewrites nothing");
        reopened.save(); // forced: no mutation to trigger it
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert_file_matches_oracle(&reopened, &path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "owner-only, batch or not"
            );
        }

        // A legacy/foreign spelling: bare packet_id keys, keys in
        // another order, compact separators, an integer stored_at,
        // a destination field that lies, and a future stored_at
        // the load clamps (a timestamp mutation after the cache is
        // filled). It loads, the clamp's write-back is one save,
        // and the file is byte-identical to the uncached encoder —
        // not to the input spelling, exactly as before the cache.
        let legacy_path = dir.join("legacy.json");
        let old = packet("origin-a", "id-old", 5);
        let future = sized_packet("origin-a", "id-future", 5, 2_000);
        let input = format!(
            "{{\"id-old\":{{\"attempts\":2,\"stored_at\":1700000000,\"packet\":{},\"destination\":\"wrong\"}},\
             \"id-future\":{{\"attempts\":0,\"stored_at\":4102444800.5,\"packet\":{},\"destination\":\"wrong\"}}}}",
            old.to_json().unwrap(),
            future.to_json().unwrap()
        );
        std::fs::write(&legacy_path, &input).unwrap();
        let legacy =
            PacketStore::with_limits(Some(legacy_path.clone()), 315_360_000.0, 500).unwrap();
        assert_eq!(legacy.entries.len(), 2);
        assert_eq!(legacy.save_count(), 1, "the clamp write-back, once");
        let text = std::fs::read_to_string(&legacy_path).unwrap();
        assert_ne!(text, input);
        assert!(text.contains("\"stored_at\": 1700000000.0"), "{text}");
        assert!(!text.contains("wrong"), "destination from the packet");
        assert!(text.contains(&format!("origin-a:{}", id_for("id-old"))));
        assert_file_matches_oracle(&legacy, &legacy_path);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ttl_only_replacement_requests_no_save_and_piggybacks() {
        // A better-TTL copy is not charged to the rate limiter, so
        // rewriting the whole queue file for it priced a free frame
        // at a full-store save. A truly TTL-only replacement (equal
        // except ttl/ttl_proof, same encoded size) updates memory
        // only and piggybacks on the next real save; a crash before
        // that leaves the old, still-deliverable entry durable.
        let dir = temp_dir("ttl-only");
        let path = dir.join("store.json");
        let mut store =
            PacketStore::with_limits(Some(path.clone()), 315_360_000.0, 500).unwrap();
        store.set_clock(|| 1_700_000_000_000);
        assert!(store.add(packet("origin-a", "id-0", 3)).unwrap());
        let file_before = std::fs::read_to_string(&path).unwrap();
        let before = store.save_count();
        assert!(store.add(packet("origin-a", "id-0", 5)).unwrap());
        assert_eq!(store.save_count(), before, "TTL-only: no save");
        assert_eq!(store.all_pending().unwrap()[0].ttl, 5, "memory improved");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), file_before, "file old");
        // Reload of the old file loses no mail, only the TTL gain.
        let mut reloaded =
            PacketStore::with_limits(Some(path.clone()), 315_360_000.0, 500).unwrap();
        assert_eq!(reloaded.all_pending().unwrap()[0].ttl, 3);
        // The next real mutation persists the improvement, once.
        assert!(store.add(packet("origin-a", "id-1", 5)).unwrap());
        assert_eq!(store.save_count() - before, 1);
        let mut reloaded =
            PacketStore::with_limits(Some(path.clone()), 315_360_000.0, 500).unwrap();
        let ttls: Vec<i32> = reloaded.all_pending().unwrap().iter().map(|p| p.ttl).collect();
        assert_eq!(ttls, vec![5, 5]);

        // TTL-only alone in a batch: zero saves; with a real
        // mutation: exactly one.
        assert!(store.add(packet("origin-a", "id-2", 3)).unwrap());
        let before = store.save_count();
        store.batch(|s| assert!(s.add(packet("origin-a", "id-2", 5)).unwrap()));
        assert_eq!(store.save_count(), before);
        assert!(store.add(packet("origin-a", "id-3", 3)).unwrap());
        let before = store.save_count();
        store.batch(|s| {
            assert!(s.add(packet("origin-a", "id-3", 5)).unwrap());
            assert!(s.add(packet("origin-a", "id-4", 5)).unwrap());
        });
        assert_eq!(store.save_count() - before, 1);

        // Id-reuse that is not TTL-only saves normally, even at the
        // same encoded size: different payload, different
        // destination; and TTL/proof-only at a changed size
        // (a second TTL digit) saves too.
        for (label, mutate) in [
            ("id-payload", 0u8),
            ("id-dest", 1),
            ("id-size", 2),
        ] {
            assert!(store.add(packet("origin-a", label, 3)).unwrap());
            let mut copy = packet("origin-a", label, 5);
            match mutate {
                0 => {
                    copy.payload = Value::Map(vec![(
                        Value::Text("text".to_string()),
                        Value::Text("yo".to_string()),
                    )]);
                }
                1 => copy.destination = "west".to_string(),
                _ => copy.ttl = 10,
            }
            let before = store.save_count();
            assert!(store.add(copy).unwrap(), "{label}");
            assert_eq!(store.save_count() - before, 1, "{label} must save");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ttl_only_add_pruning_expired_saves_once_and_reload_is_safe() {
        // The add's lazy prune is a real, one-time mutation: it
        // still requests the save (the expired entry is gone from
        // memory, so no later free frame can re-trigger it), and
        // had it not, load drops expired entries anyway.
        let dir = temp_dir("ttl-prune");
        let path = dir.join("store.json");
        let now_ms = Rc::new(Cell::new(1_700_000_000_000i64));
        let clock = { let n = now_ms.clone(); move || n.get() };
        let mut store = PacketStore::with_limits(Some(path.clone()), 60.0, 500).unwrap();
        store.set_clock(clock);
        assert!(store.add(packet("origin-a", "id-old", 5)).unwrap());
        now_ms.set(now_ms.get() + 30_000);
        assert!(store.add(packet("origin-a", "id-live", 3)).unwrap());
        now_ms.set(now_ms.get() + 31_000); // id-old expired, id-live not
        let before = store.save_count();
        assert!(store.add(packet("origin-a", "id-live", 4)).unwrap());
        assert_eq!(store.save_count() - before, 1, "the prune, once");
        assert_eq!(store.len().unwrap(), 1);
        let before = store.save_count();
        assert!(store.add(packet("origin-a", "id-live", 5)).unwrap());
        assert_eq!(store.save_count(), before, "not re-triggerable");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cap_enforcement_matches_the_naive_one_at_a_time_loop() {
        // The oracle is the original loop, transcribed plainly:
        // rescan for the oldest unprotected entry, drop it, repeat
        // while either cap is exceeded and more than one remains.
        // The sorted implementation must leave the same survivors
        // in the same order and count the same evictions, across
        // ties (including -0.0 against 0.0), protected entries
        // that are the oldest, a protected key that is absent,
        // byte caps one packet alone exceeds and queues already
        // within both caps.
        let mut state = 0x2545f4914f6cdd1du64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let stamps = [-0.0, 0.0, 1.0, 1.0, 2.5, 3.0, 3.0, 10.0, 99.0];
        for round in 0..400 {
            let n = next() % 41;
            let rows: Vec<(String, f64, usize)> = (0..n)
                .map(|i| {
                    (
                        format!("k{i}"),
                        stamps[next() % stamps.len()],
                        1 + next() % 900,
                    )
                })
                .collect();
            let max_packets = 1 + next() % 12;
            let max_bytes = 1 + next() % 6000;
            let protected = match next() % 4 {
                0 => None,
                1 => Some("absent".to_string()),
                _ if n > 0 => Some(format!("k{}", next() % n)),
                _ => None,
            };
            // Naive loop.
            let mut oracle = rows.clone();
            let mut oracle_evicted = 0usize;
            while oracle.len() > 1
                && (oracle.len() > max_packets
                    || oracle.iter().map(|r| r.2).sum::<usize>() > max_bytes)
            {
                let mut oldest: Option<usize> = None;
                for (index, (key, stored_at, _)) in oracle.iter().enumerate() {
                    if Some(key.as_str()) == protected.as_deref() {
                        continue;
                    }
                    let older = match oldest {
                        None => true,
                        Some(current) => *stored_at < oracle[current].1,
                    };
                    if older {
                        oldest = Some(index);
                    }
                }
                let Some(oldest) = oldest else { break };
                oracle.remove(oldest);
                oracle_evicted += 1;
            }
            let mut store =
                PacketStore::with_limits_and_bytes(None, 86_400.0, max_packets, max_bytes).unwrap();
            for (key, stored_at, size) in &rows {
                store.entries.push((
                    key.clone(),
                    Entry {
                        destination: "dest".to_string(),
                        packet: packet("origin-a", key, 5),
                        stored_at: *stored_at,
                        attempts: 0,
                        packet_json: "x".repeat(*size),
                    },
                ));
            }
            store.enforce_caps(protected.as_deref());
            let survivors: Vec<&str> = store.entries.iter().map(|(key, _)| key.as_str()).collect();
            let expected: Vec<&str> = oracle.iter().map(|(key, _, _)| key.as_str()).collect();
            assert_eq!(
                survivors, expected,
                "round {round}: {rows:?} caps {max_packets}/{max_bytes} protected {protected:?}"
            );
            assert_eq!(store.evicted, oracle_evicted, "round {round}");
        }
    }

    #[test]
    fn load_rekeyed_duplicate_overwrites_in_place_and_trims_a_large_queue() {
        // Two file keys rekeying to one packet: the later entry's
        // bookkeeping wins, the first insertion position stays
        // (visible where timestamps tie). Then a queue at
        // exactly the top-level entry cap (2,512 at the default
        // 500: the largest file this configuration still parses,
        // one member more being refused intact) loads trimmed to
        // the newest -- the shape whose quadratic load the index
        // and the sorted eviction replaced; correctness here, the
        // timing is recorded in `enforce_caps`.
        let dir = temp_dir("rekey-trim");
        let path = dir.join("store.json");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as f64;
        let entry = |label: &str, attempts: u64, stored_at: f64| {
            format!(
                "{{\"attempts\": {attempts}, \"packet\": {}, \"stored_at\": {stored_at}}}",
                packet("origin-a", label, 5).to_json().unwrap()
            )
        };
        std::fs::write(
            &path,
            format!(
                "{{\"x1\": {}, \"b\": {}, \"x2\": {}}}",
                entry("id-a", 0, now - 100.0),
                entry("id-b", 0, now - 50.0),
                entry("id-a", 7, now - 50.0),
            ),
        )
        .unwrap();
        let store = PacketStore::open(&path);
        assert_eq!(store.entries.len(), 2);
        assert_eq!(store.entries[0].1.packet.packet_id, id_for("id-a"));
        assert_eq!(store.entries[0].1.attempts, 7, "later bookkeeping wins");
        assert_eq!(store.entries[1].1.packet.packet_id, id_for("id-b"));

        let mut text = String::from("{");
        for i in 0..2_512 {
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                "\"k{i}\": {}",
                entry(&format!("id-{i}"), 0, now - 80_000.0 + i as f64)
            ));
        }
        text.push('}');
        std::fs::write(&path, text).unwrap();
        let mut store = PacketStore::open(&path);
        assert_eq!(store.len().unwrap(), DEFAULT_MAX_PACKETS);
        assert_eq!(store.evicted, 2_512 - DEFAULT_MAX_PACKETS);
        assert!(!store.contains(&id_for("id-2011"), Some("origin-a")));
        assert!(store.contains(&id_for("id-2012"), Some("origin-a")));
        assert!(store.contains(&id_for("id-2511"), Some("origin-a")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
