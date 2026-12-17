// ResilientMesh Protocol (RMP) — JavaScript store-and-forward
// queue with JSON persistence (SPEC section 4.3).
//
// Mirrors rmp/store.py PacketStore, including the on-disk format:
// one JSON object keyed by "origin:packet_id" (a packet_id is only
// unique per origin), each value {destination, packet, stored_at,
// attempts} with packet the packet's JSON dict (Packet.toDict) and
// stored_at in epoch seconds. A store file written by the Python
// reference loads here and one written here loads in Python —
// proved both ways by tests/test_js_interop.py. Loading rekeys
// from the stored packet itself, so a file written before the key
// carried the origin (bare packet_id keys) still loads.
//
// Semantics, as in the reference: entries expire after
// maxAgeSeconds (24 h default) and the queue holds at most
// maxPackets (500 default), oldest evicted first; expiry is lazy
// (pruned on add/pendingFor/allPending/destinations/size, not on
// contains) and also applied on load, where already-expired
// entries are dropped (not counted as evictions), a future
// stored_at is clamped to now, and the cap is enforced keeping
// the newest entries (cap evictions on load do count in
// `evicted`); when a clamped entry survives, the normalized
// queue is written back during load, so the clamp cannot be
// undone by a restart and evade expiry (a write-back failure
// lands in `lastSaveError`, never crashing the load, and a
// clean load never rewrites the file). A copy of a stored
// packet with more TTL left replaces the stored one, keeping
// the original stored_at and attempt count; a copy with as much or less
// changes nothing. A corrupt file (unparseable, empty, or not
// a JSON object) is quarantined aside — renamed to
// "<path>.corrupt" (or
// ".corrupt.1", ".corrupt.2", ... when that name is taken) — and
// the store starts empty instead of crashing the node, so the
// next save writes a fresh file without overwriting the corrupt
// evidence; `quarantinedPath` and `lastLoadError` record what
// happened (both null on a clean or missing file, and
// `quarantinedPath` null when the rename itself failed). An
// entry that is not a well-formed stored packet is dropped on
// load rather than crashing a later retry — the one place this
// is stricter than the reference, which keeps such an entry
// until it is touched.
// Saves are atomic (fresh unique temp file + rename) and
// owner-only (mode 0600 where the platform
// supports it, even when a wider-mode file was already there),
// rewritten on every change: simple and robust at this scale,
// no locking — one writer at a time, as in Python.
//
// This is NOT a guaranteed mailbox: stored packets expire and the
// oldest are discarded when full. "Try again later" beats "lose
// the message"; nobody should count on delivery without an ACK.
//
// Node.js standard library only, like the rest of impl-js/.

import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

import { CborFloat, Packet, canonicalJson, parseJsonStrict } from "./rmp.mjs";

export const DEFAULT_MAX_AGE_SECONDS = 24 * 3600;
export const DEFAULT_MAX_PACKETS = 500;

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

// A stored_at read back from JSON: a plain number, or a CborFloat
// when the file spelled it with a fraction/exponent (the strict
// parser keeps that distinction for packet payloads, where the
// signature can depend on it).
function asSeconds(value) {
  if (value instanceof CborFloat) value = value.value;
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export class PacketStore {
  // options: path (JSON file; null/omitted = in memory only, the
  // default), maxAgeSeconds, maxPackets, and now — a millisecond
  // clock like MeshNode's, so tests and the node share one notion
  // of time; stored_at is written in epoch seconds, as Python
  // writes it.
  constructor(options = {}) {
    const {
      path = null,
      maxAgeSeconds = DEFAULT_MAX_AGE_SECONDS,
      maxPackets = DEFAULT_MAX_PACKETS,
      now = () => Date.now(),
    } = options;
    if (path !== null && (typeof path !== "string" || path.length === 0))
      throw new TypeError("path must be a non-empty string or null");
    if (!(typeof maxAgeSeconds === "number" && maxAgeSeconds > 0))
      throw new TypeError("maxAgeSeconds must be a positive number");
    if (!Number.isInteger(maxPackets) || maxPackets < 1)
      throw new TypeError("maxPackets must be a positive integer");
    this.path = path;
    this.maxAgeSeconds = maxAgeSeconds;
    this.maxPackets = maxPackets;
    this._now = now;
    this._entries = new Map(); // "origin:packet_id" -> entry
    // Packets evicted to make room since this store was created
    // (the node's pendingDropped reads this). Expiry is not an
    // eviction and does not count here.
    this.evicted = 0;
    // The last save failure, if the file could not be written
    // (the in-memory queue still holds the packets; only a
    // restart would lose them). A failure is still thrown from
    // the mutating call, as before (the load-time clamp
    // write-back is the exception: never thrown out of the
    // constructor) — but it is also recorded here for the node
    // to surface (`storeError`), as in the
    // Rust store's `last_save_error` / the Kotlin store's
    // `lastSaveError`. Cleared by the next successful save.
    this.lastSaveError = null;
    // Where a corrupt store file was quarantined on load (the
    // "<path>.corrupt" sibling it was renamed to), or null when
    // the file loaded cleanly, was missing, or could not be
    // renamed aside. `lastLoadError` describes the corruption
    // found on load, or is null on a clean/missing file — the
    // load-side mirror of `lastSaveError`, so a corrupt queue is
    // never silently replaced by an empty one.
    this.quarantinedPath = null;
    this.lastLoadError = null;
    // The file at `path` is a PEM identity file, not a queue:
    // never quarantine or overwrite it (see _load).
    this._foreignFile = false;
    if (this.path) this._load();
  }

  // -- persistence ----------------------------------------------------

  _load() {
    let text;
    try {
      text = readFileSync(this.path, "utf8");
    } catch (error) {
      // Missing file (no such path, or a parent that is not a
      // directory): a fresh store, not corruption. Any other
      // read failure also starts empty instead of crashing the
      // node, but is recorded — and not quarantined, since the
      // file could not even be read to judge it corrupt.
      if (error?.code !== "ENOENT" && error?.code !== "ENOTDIR")
        this.lastLoadError =
          `could not read store file: ${error?.message ?? String(error)}`;
      return;
    }
    if (text.trimStart().startsWith("-----BEGIN ")) {
      // A PEM identity file pointed at by mistake (the same path
      // given for identity and store): not a corrupt queue, so
      // no quarantine — and _save must never overwrite it either.
      this._foreignFile = true;
      this.lastLoadError = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file";
      return;
    }
    let data;
    try {
      data = parseJsonStrict(text);
    } catch (error) {
      // Unparseable (an empty file included): corrupt.
      this._quarantineCorrupt(error?.message ?? String(error));
      return;
    }
    if (!isPlainObject(data)) {
      // Valid JSON, but not a store file: corrupt, same handling.
      // (A JSON object with some malformed entries is different:
      // those entries are dropped below, no quarantine.)
      this._quarantineCorrupt("top level is not a JSON object");
      return;
    }
    // Collect the well-formed entries first, in file order, so
    // the load-time expiry/clamp/cap pass below can rank them;
    // a repeated origin:packet_id keeps its later entry.
    const collected = new Map(); // key -> {entry, seq}
    let seq = 0;
    for (const entry of Object.values(data)) {
      // Rekey from the stored packet itself: files written before
      // the key carried the origin used the bare packet_id, and
      // the packet dict names its origin. The packet is validated
      // with the wire layer's exact-type rules; an entry that is
      // not a stored packet (bad packet, no stored_at, negative
      // attempts) is dropped here, not left to crash a retry. An
      // entry written before the ttl_proof chain existed has no
      // ttl_proof field and is dropped the same way: without a
      // proof its TTL cannot be authenticated or forwarded.
      if (!isPlainObject(entry)) continue;
      const storedAt = asSeconds(entry.stored_at);
      if (storedAt === null) continue;
      if (!Number.isInteger(entry.attempts) || entry.attempts < 0) continue;
      let packet;
      try {
        packet = Packet.fromDict(entry.packet);
      } catch {
        continue;
      }
      collected.set(`${packet.origin}:${packet.packet_id}`, {
        entry: {
          destination: packet.destination,
          packet: packet.toDict(),
          stored_at: storedAt,
          attempts: entry.attempts,
        },
        seq: seq++,
      });
    }
    // A hand-edited or long-unopened store file must not resurrect
    // an unbounded, immortal queue: drop entries already expired
    // at load (expiry, not eviction — `evicted` does not count
    // them), clamp a future stored_at to now so it cannot evade
    // expiry forever, then enforce the cap keeping the newest by
    // stored_at (ties keep the later-inserted entry), counting
    // cap evictions in `evicted` as add-time evictions are counted.
    const nowSeconds = this._now() / 1000;
    const clampedKeys = new Set();
    let survivors = [...collected.entries()]
      .sort((a, b) => a[1].seq - b[1].seq)
      .filter(([key, { entry }]) => {
        if (nowSeconds - entry.stored_at > this.maxAgeSeconds)
          return false;
        if (entry.stored_at > nowSeconds) {
          entry.stored_at = nowSeconds;
          clampedKeys.add(key);
        }
        return true;
      });
    if (survivors.length > this.maxPackets) {
      const excess = survivors.length - this.maxPackets;
      const evictKeys = new Set(
        [...survivors]
          .sort(
            (a, b) =>
              a[1].entry.stored_at - b[1].entry.stored_at ||
              a[1].seq - b[1].seq,
          )
          .slice(0, excess)
          .map(([key]) => key),
      );
      survivors = survivors.filter(([key]) => !evictKeys.has(key));
      this.evicted += excess;
    }
    for (const [key, { entry }] of survivors)
      this._entries.set(key, entry);
    // A clamp kept only in memory would not hold: with no
    // mutating call before shutdown the file would still hold
    // the future stored_at, so every restart would re-clamp it
    // to that restart's now and the entry would never expire.
    // Write the normalized queue back now, before the
    // constructor returns — but only when a clamped entry
    // actually survived the cap, so a clean load never rewrites
    // the file. A write-back failure must not crash the load:
    // _save has already recorded it in `lastSaveError` before
    // throwing, and the in-memory queue still holds the packets.
    if (survivors.some(([key]) => clampedKeys.has(key))) {
      try {
        this._save();
      } catch {
        // Recorded in lastSaveError by _save; load goes on.
      }
    }
  }

  // A corrupt store file is renamed aside to the first free
  // "<path>.corrupt" / ".corrupt.1" / ".corrupt.2" / ... name
  // and the store starts empty, so the next save writes a fresh
  // file instead of overwriting the corrupt evidence. If the
  // rename itself fails the store still starts empty, with
  // `quarantinedPath` left null; either way `lastLoadError`
  // describes the corruption.
  _quarantineCorrupt(reason) {
    let quarantinedPath = null;
    try {
      let candidate = `${this.path}.corrupt`;
      let suffix = 1;
      while (existsSync(candidate))
        candidate = `${this.path}.corrupt.${suffix++}`;
      renameSync(this.path, candidate);
      quarantinedPath = candidate;
    } catch {
      quarantinedPath = null;
    }
    this.quarantinedPath = quarantinedPath;
    this.lastLoadError = quarantinedPath
      ? `corrupt store file quarantined to ${quarantinedPath}: ${reason}`
      : `corrupt store file could not be quarantined: ${reason}`;
    this._entries = new Map();
  }

  _save() {
    if (!this.path) return;
    if (this._foreignFile) {
      this.lastSaveError = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file";
      throw new Error(this.lastSaveError);
    }
    try {
      this._saveToFile();
    } catch (error) {
      this.lastSaveError = error?.message ?? String(error);
      throw error;
    }
    this.lastSaveError = null;
  }

  _saveToFile() {
    mkdirSync(dirname(this.path), { recursive: true });
    // Fresh unique temp file in the same directory, renamed over
    // the target so a crash never leaves a half file. The temp
    // name must never be the deterministic stem + ".tmp": for a
    // store at queue.json that is queue.tmp, a file the user may
    // already own, and truncating + renaming it destroyed that
    // file on the first save. canonicalJson spells the same JSON
    // object Python's json.dumps writes (sorted keys here; Python
    // preserves insertion order — both load either). Owner-only:
    // stored packets are private queue contents, created 0600
    // with "wx" so an existing file is never truncated into
    // service as the temp.
    const text = canonicalJson(
      Object.fromEntries(this._entries),
      true,
    );
    const tmp =
      `${this.path}.${process.pid}.` +
      `${randomBytes(6).toString("hex")}.tmp`;
    let fd = -1;
    try {
      fd = openSync(tmp, "wx", 0o600);
      const blob = Buffer.from(text, "utf8");
      let offset = 0;
      while (offset < blob.length)
        offset += writeSync(fd, blob, offset, blob.length - offset);
      closeSync(fd);
      fd = -1;
      renameSync(tmp, this.path);
    } catch (error) {
      if (fd >= 0) closeSync(fd);
      try {
        unlinkSync(tmp);
      } catch {
        // The temp file may never have been created.
      }
      throw error;
    }
    try {
      chmodSync(this.path, 0o600);
    } catch {
      // As above: best effort only.
    }
  }

  // -- operations -----------------------------------------------------

  // Store a packet to try delivering later. Returns true when the
  // store changed: a new packet, or a stored packet replaced by a
  // better (higher-TTL) copy — keeping the original stored_at and
  // attempt count, since the expiry runs from when the packet was
  // first stored and retries already made still count. Returns
  // false when nothing changed. A packet from a different origin
  // reusing the same packet_id is a different packet: its own
  // entry, neither replacing nor blocked by this one.
  add(packet) {
    this._prune();
    const key = `${packet.origin}:${packet.packet_id}`;
    const existing = this._entries.get(key);
    if (existing !== undefined) {
      if (packet.ttl <= existing.packet.ttl) return false;
      existing.packet = packet.toDict();
      existing.destination = packet.destination;
      this._save();
      return true;
    }
    if (this._entries.size >= this.maxPackets) this._evictOldest();
    this._entries.set(key, {
      destination: packet.destination,
      packet: packet.toDict(),
      stored_at: this._now() / 1000,
      attempts: 0,
    });
    this._save();
    return true;
  }

  // Stored packets for a destination, oldest first (insertion
  // order, as in the reference).
  pendingFor(destination) {
    this._prune();
    return [...this._entries.values()]
      .filter((entry) => entry.destination === destination)
      .map((entry) => Packet.fromDict(entry.packet));
  }

  // All stored packets, any destination, oldest first.
  allPending() {
    this._prune();
    return [...this._entries.values()].map((entry) =>
      Packet.fromDict(entry.packet),
    );
  }

  _keysFor(packetId, origin) {
    if (origin !== null && origin !== undefined) {
      const key = `${origin}:${packetId}`;
      return this._entries.has(key) ? [key] : [];
    }
    return [...this._entries.keys()].filter(
      (key) => key.slice(key.lastIndexOf(":") + 1) === packetId,
    );
  }

  // Record that we tried to deliver this packet once more. With
  // origin, only that origin's packet; without, every stored
  // packet carrying this id (callers that know the packet pass its
  // origin — see MeshNode's retry).
  markAttempt(packetId, origin = null) {
    const keys = this._keysFor(packetId, origin);
    for (const key of keys) this._entries.get(key).attempts += 1;
    if (keys.length > 0) this._save();
  }

  // Remove a packet (delivered, or we gave up on it). With origin,
  // only that origin's packet — delivering one origin's packet
  // must not drop another origin's packet that reuses the id;
  // without, every stored packet carrying this id.
  remove(packetId, origin = null) {
    const keys = this._keysFor(packetId, origin);
    for (const key of keys) this._entries.delete(key);
    if (keys.length > 0) {
      this._save();
      return true;
    }
    return false;
  }

  // Number of stored packets (expired ones pruned first, as the
  // reference's __len__ does).
  get size() {
    this._prune();
    return this._entries.size;
  }

  // True when the packet from origin with this id is stored
  // (another origin's packet reusing the id does not count).
  // Without origin, any origin's packet with this id counts. Like
  // the reference, this does not prune expired entries first.
  contains(packetId, origin = null) {
    return this._keysFor(packetId, origin).length > 0;
  }

  // Destinations with packets awaiting delivery.
  destinations() {
    this._prune();
    return new Set(
      [...this._entries.values()].map((entry) => entry.destination),
    );
  }

  // -- cleanup --------------------------------------------------------

  _prune() {
    const nowSeconds = this._now() / 1000;
    let expired = false;
    for (const [key, entry] of this._entries) {
      if (nowSeconds - entry.stored_at > this.maxAgeSeconds) {
        this._entries.delete(key);
        expired = true;
      }
    }
    if (expired) this._save();
  }

  _evictOldest() {
    let oldestKey = null;
    let oldestAt = Infinity;
    for (const [key, entry] of this._entries) {
      if (entry.stored_at < oldestAt) {
        oldestAt = entry.stored_at;
        oldestKey = key;
      }
    }
    if (oldestKey !== null) {
      this._entries.delete(oldestKey);
      this.evicted += 1;
    }
  }
}
