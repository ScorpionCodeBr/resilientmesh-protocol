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
// maxPackets (500 default) and maxBytes of encoded JSON packet
// bytes (8,000,000 default, the inbox's bound), oldest evicted
// first past either cap — except that the entry just added or
// replaced is never the victim, so a single packet larger than
// the whole byte cap is still kept, alone. There is no
// per-origin quota. Expiry is lazy
// (pruned on add/pendingFor/allPending/destinations/size, not on
// contains) and also applied on load, where already-expired
// entries are dropped (not counted as evictions), a future
// stored_at is clamped to now, and both caps are enforced keeping
// the newest entries (cap evictions on load do count in
// `evicted`, and an oversized pre-upgrade queue within the
// declared store-file load cap — 4 * maxBytes + 1,000,000 +
// 65,536 bytes,
// checked by stat before any read — load-and-trims once, never
// quarantined for its size; a file past that cap is refused
// untouched: not read, parsed, quarantined or overwritten by
// later saves, the store starts empty, and `lastLoadError`
// names the actual size and the cap; within the byte cap, two
// entry caps bound the parse itself -- top-level members at
// 4 * maxPackets + 512 and container entries in total at
// 1,040 * maxPackets + 65,536, enforced inside the hand parser
// as each entry is encountered -- and a file crossing either is
// refused intact the same way, never trimmed to the cap and
// never quarantined, `lastLoadError` naming the cap crossed);
// when a clamped entry
// survives, the normalized
// queue is written back during load, so the clamp cannot be
// undone by a restart and evade expiry (a write-back failure
// lands in `lastSaveError`, never crashing the load, and a
// clean load never rewrites the file). A copy of a stored
// packet with more TTL left replaces the stored one, keeping
// the original stored_at and attempt count; a copy with as much or less
// changes nothing. A truly TTL-only improvement (equal except
// ttl and ttl_proof, size unchanged) requests no save -- better
// copies are not rate-charged, so they must not each buy a
// whole-file rewrite -- and piggybacks on the next real save,
// a crash before it losing only the improvement (see add).
// A corrupt file (unparseable, empty, or not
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
// rewritten on every change outside a batch() scope, and once
// at the exit of the outermost batch (the retry sweep, which
// would otherwise rewrite the whole file twice per stored
// packet): simple and robust at this scale,
// no locking — one writer at a time, as in Python. Each
// entry's packet JSON bytes are cached in memory from the
// measurement that charged them, so a save concatenates cached
// bytes instead of re-serializing (or even re-joining and
// re-encoding the text of) every packet; the file is
// byte-identical to the uncached serializer's. A store
// mutation never throws for I/O: a failed save (full disk, the
// foreign-PEM or refused-file refusal) is recorded in
// `lastSaveError`, the
// in-memory queue stays authoritative, and the next successful
// save clears it — the packet was already relayed or queued,
// so crashing the caller would protect nothing.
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
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

import {
  CborFloat,
  JsonEntryCapError,
  Packet,
  canonicalJson,
  encodePacket,
  parseJsonStrict,
} from "./rmp.mjs";

export const DEFAULT_MAX_AGE_SECONDS = 24 * 3600;
export const DEFAULT_MAX_PACKETS = 500;
// The inbox's bound (MAX_INBOX_BYTES in node.mjs): one memorable
// number — 8 max-size packets or 500 ordinary ones, whichever
// cap lands first.
export const DEFAULT_MAX_STORE_BYTES = 8_000_000;

// The declared store-file load cap, the same in all four
// implementations: 4 * maxBytes + 1,000,000 + 65,536 bytes
// (33,065,536 at the default budget). An honest current file
// holds at most maxBytes of encoded packets plus bookkeeping
// far smaller than that -- except that a single newest packet
// larger than the whole budget is kept alone, so the 1,000,000
// term (MAX_PACKET_BYTES, the wire cap in node.mjs; spelled out
// here to avoid a store/node import cycle) allows one maximum
// wire packet even under a tiny custom budget, and 64 KiB is
// bookkeeping slack; without that term the cap could refuse the
// store's own file. A packet handed to the store API directly,
// past the wire cap, is not covered (SPEC 4.3). A legacy
// pre-upgrade queue within the cap still load-and-trims once.
// Past the cap, reading and parsing the file whole would be
// unbounded startup work and memory for a queue that cannot
// be honest, so the size is statted before any read and a
// file over the cap is refused untouched (see _load). A file
// of exactly the cap loads.
export function storeLoadCapBytes(maxBytes) {
  return 4 * maxBytes + 1_000_000 + 65_536;
}

// The declared store-file entry caps, the same in all four
// implementations, enforced inside the hand parser on the store
// load path only (parseJsonStrict's `entryCaps`; the wire packet
// keeps its own 1,024, and no other caller passes them):
// top-level object members at 4 * maxPackets + 512,
// and container entries in total -- object members plus array
// items, the top-level members included -- at 1,040 * maxPackets
// + 65,536. The byte cap alone admits a file of millions of tiny
// members or one array of millions of zeros, seconds of startup
// CPU and many times the file in memory for a queue that cannot
// be honest (measured Dec/2026 in simulation, shared loaded
// machine, CPU time: a roughly 33 MB file of about 2.84 million
// tiny top-level members took about 4.3 s to load and one
// 16.5-million-zero array about 3.6 s, against about 80 ms for
// an honest 500-packet queue); the parser stops at the crossing
// entry, so the same two files then took roughly 60 ms and
// 320 ms of CPU, the read plus the entries up to the cap, never
// the whole parse, and the honest queue was unchanged within
// noise. An honest current file
// sits far inside both: at most maxPackets members, and 1,040
// per packet leaves room for a 1,024-entry wire packet plus its
// store wrapper, with slack besides -- a packet handed to the
// store API directly with a payload past the wire entry cap is
// not covered, as with the byte cap. A legacy queue within both
// caps still load-and-trims once; the declared break is that
// shrinking a configuration past these multiples refuses the
// file intact instead of trimming it (see _load). Exactly a cap
// loads. The caps saturate at Number.MAX_SAFE_INTEGER, so an
// extreme maxPackets never overflows to Infinity or loses
// integer precision in any reachable range: below the saturation
// point the arithmetic is exact, and no text this runtime can
// hold carries anywhere near that many entries.
export function storeLoadEntryCaps(maxPackets) {
  return {
    topLevel: Math.min(Number.MAX_SAFE_INTEGER, 4 * maxPackets + 512),
    total: Math.min(
      Number.MAX_SAFE_INTEGER,
      1_040 * maxPackets + 65_536,
    ),
  };
}

// A packet's stored dict and the size charged for it: the UTF-8
// length of its spaced canonical JSON spelling (Packet.toJson).
// The inbox charges the CBOR-preferred wire encoding; the store
// deliberately charges JSON in every implementation, because
// the store file is JSON. This throws for a packet with no JSON
// spelling (a NaN/Infinity or non-JSON payload value, say), so
// callers measure before mutating anything: an unencodable
// packet is never stored, and never silently charged zero.
function measurePacket(packet) {
  const dict = packet.toDict();
  // The encoded bytes themselves are kept, not just their count:
  // they are exactly the packet's spelling inside the store file,
  // so caching them (see _packetBuffer) means a save never
  // re-serializes a packet that has not changed, and the charged
  // bytes are by construction the bytes that will be written.
  // Encoding here, once per measurement, is also what makes the
  // save cheap: joining the whole queue into one string and
  // UTF-8-encoding it again was most of a save's CPU at the byte
  // cap (measured in simulation, Dec/2026: a save of a roughly
  // 7.9 MB queue fell by roughly two-thirds to three-quarters,
  // from roughly 22-28 ms of CPU to roughly 6-10 ms depending on
  // machine load, write included, shared machine; the 8 MB write
  // itself, and any flash wear it causes, remain).
  const buffer = Buffer.from(canonicalJson(dict, true), "utf8");
  return { dict, buffer, bytes: buffer.length };
}

// Whether two packet dicts are the same packet at a different
// TTL: equal in every field except ttl and ttl_proof, compared
// through the canonical JSON spelling so a float payload value
// (CborFloat), a big integer and key order all judge exactly as
// the file would spell them. The cost is proportional to the
// packet itself, never to the queue -- a sender replaying copies
// pays for the bytes it sent, not for everyone else's mail.
function samePacketExceptTtl(one, other) {
  const strip = ({ ttl, ttl_proof, ...rest }) => rest;
  return canonicalJson(strip(one)) === canonicalJson(strip(other));
}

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
  // default), maxAgeSeconds, maxPackets, maxBytes (encoded JSON
  // packet bytes; store-level only, no node option), and now — a
  // millisecond
  // clock like MeshNode's, so tests and the node share one notion
  // of time; stored_at is written in epoch seconds, as Python
  // writes it.
  constructor(options = {}) {
    const {
      path = null,
      maxAgeSeconds = DEFAULT_MAX_AGE_SECONDS,
      maxPackets = DEFAULT_MAX_PACKETS,
      maxBytes = DEFAULT_MAX_STORE_BYTES,
      now = () => Date.now(),
    } = options;
    if (path !== null && (typeof path !== "string" || path.length === 0))
      throw new TypeError("path must be a non-empty string or null");
    if (!(typeof maxAgeSeconds === "number" && maxAgeSeconds > 0))
      throw new TypeError("maxAgeSeconds must be a positive number");
    if (!Number.isInteger(maxPackets) || maxPackets < 1)
      throw new TypeError("maxPackets must be a positive integer");
    if (!Number.isInteger(maxBytes) || maxBytes < 1)
      throw new TypeError("maxBytes must be a positive integer");
    this.path = path;
    this.maxAgeSeconds = maxAgeSeconds;
    this.maxPackets = maxPackets;
    this.maxBytes = maxBytes;
    this._now = now;
    this._entries = new Map(); // "origin:packet_id" -> entry
    // Per-entry charged bytes, in a side map so the file format
    // stays exactly {destination, packet, stored_at, attempts}:
    // memory only, re-measured on load.
    this._entryBytes = new Map(); // "origin:packet_id" -> bytes
    // Each entry's packet JSON bytes (the spaced canonical
    // spelling measurePacket charged, already UTF-8-encoded), in
    // the same kind of side map: a save concatenates these buffers
    // with each entry's cheap bookkeeping fields instead of
    // re-serializing every packet — or re-joining and re-encoding
    // the whole queue's text — which at the byte cap was most of a
    // save's cost. The packet
    // dict is store-owned (Packet.toDict deep-copies the payload)
    // and, through the store's own operations, only ever replaced
    // whole, by add(); the cached buffer is
    // replaced with it there and dropped in _deleteEntry, so no
    // other mutation can stale it — attempts, destination and
    // stored_at are spelled fresh on every save, which is also
    // why marking an attempt on a large packet stays cheap.
    // Nothing ever mutates a cached buffer in place (a save only
    // copies out of it), so sharing it across saves is safe.
    // Memory only, roughly the file's size again; filled by the
    // measurement on add and on load.
    this._packetBuffer = new Map(); // "origin:packet_id" -> JSON bytes
    this._storedBytes = 0;
    // batch() nesting depth, and whether anything mutated inside
    // the outermost batch and so is owed a save at its exit.
    this._batchDepth = 0;
    this._batchDirty = false;
    // Packets evicted to make room since this store was created
    // (the node's pendingDropped reads this). Expiry is not an
    // eviction and does not count here.
    this.evicted = 0;
    // Entries dropped on load because no receiver could ever
    // accept them: no faithful wire spelling inside the
    // 1,000,000-byte receiver cap (see _load; the Python and
    // Rust stores' undeliverable_dropped). A queue written
    // before the send-size caps is the ordinary source. Not an
    // eviction — nothing made room, the packet was
    // undeliverable — so it counts here, visibly, instead of in
    // `evicted`.
    this.undeliverableDropped = 0;
    // The last save failure, if the file could not be written
    // (the in-memory queue still holds the packets; only a
    // restart would lose them). A store mutation never throws
    // for I/O — the failure is recorded here for the node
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
    // The file at `path` was refused intact on load -- over the
    // declared byte cap at stat time, or crossing a declared
    // entry cap while parsing -- so later saves must not
    // overwrite it either (see _load and _save). Holds the
    // refusal a save records in `lastSaveError`; null otherwise.
    this._refusedFile = null;
    if (this.path) this._load();
  }

  // This store's declared store-file load cap in bytes
  // (storeLoadCapBytes of its maxBytes).
  get loadCapBytes() {
    return storeLoadCapBytes(this.maxBytes);
  }

  // This store's declared store-file entry caps
  // (storeLoadEntryCaps of its maxPackets).
  get loadEntryCaps() {
    return storeLoadEntryCaps(this.maxPackets);
  }

  // -- persistence ----------------------------------------------------

  _load() {
    // Stat before reading: a file past the declared load cap
    // (storeLoadCapBytes) is never read or parsed — that would
    // be unbounded startup work and memory — and never
    // quarantined, renamed or overwritten by later saves
    // either, since unread contents cannot be judged a corrupt
    // queue and may be something the user still wants. The
    // store starts empty and `lastLoadError` names the actual
    // size and the cap. Exactly the cap loads; within the cap
    // everything below (PEM refusal, corruption quarantine,
    // legacy load-and-trim) is unchanged.
    let size;
    try {
      size = statSync(this.path).size;
    } catch (error) {
      // As for a read failure below: a missing file is a fresh
      // store, any other failure starts empty and is recorded.
      if (error?.code !== "ENOENT" && error?.code !== "ENOTDIR")
        this.lastLoadError =
          `could not read store file: ${error?.message ?? String(error)}`;
      return;
    }
    const cap = this.loadCapBytes;
    if (size > cap) {
      // The byte cap is judged first, before any read; the entry
      // caps below only ever see a file within it.
      this._refuseFile(
        `store file is ${size} bytes, over the ${cap}-byte load cap — ` +
          "refusing to read or touch it; move it aside or point the " +
          "store at its own file",
        `store file is ${size} bytes, over the ${cap}-byte load cap — ` +
          "refusing to overwrite a file that was never read; move it " +
          "aside or point the store at its own file",
      );
      return;
    }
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
      data = parseJsonStrict(text, null, this.loadEntryCaps);
    } catch (error) {
      if (error instanceof JsonEntryCapError) {
        // Past a declared entry cap (storeLoadEntryCaps): the
        // parser stopped at the crossing entry, so the rest of
        // the file was never parsed and no exact count for the
        // whole file is known or claimed. Refused intact, never
        // trimmed to the cap and never quarantined -- the file
        // may be an honest queue from a larger configuration,
        // which is exactly the declared break: shrinking
        // maxPackets past the caps' multiples refuses it
        // untouched instead of trimming it, and raising the
        // configuration back loads it whole. The store starts
        // empty and later saves refuse too, the byte cap's
        // mechanism. Repeated keys count as encountered, and a
        // cap crossed before a later syntax error is refused
        // here rather than quarantined for that error, both as
        // the parser declares.
        const which =
          error.scope === "top-level"
            ? `${error.cap}-entry top-level entry cap`
            : `${error.cap}-entry total entry cap`;
        this._refuseFile(
          `store file crosses the ${which} while parsing — ` +
            "refusing to touch it; move it aside, raise " +
            "maxPackets, or point the store at its own file",
          `store file crosses the ${which} while parsing — ` +
            "refusing to overwrite a file that was not loaded; " +
            "move it aside, raise maxPackets, or point the store " +
            "at its own file",
        );
        return;
      }
      // Unparseable (an empty file included), nesting past the
      // parser's depth bound too: corrupt, as before.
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
      let measured;
      try {
        packet = Packet.fromDict(entry.packet);
        // Anything stored must be measurable: an entry whose
        // packet has no JSON spelling is dropped here, never
        // kept at a silent zero bytes.
        measured = measurePacket(packet);
      } catch {
        continue;
      }
      // Undeliverable before any cap pass, judged on the
      // FAITHFUL spelling (encodePacket in rmp.mjs) inside
      // 1,000,000 bytes (MAX_PACKET_BYTES in node.mjs, the
      // receiver cap, spelled out here as the load cap spells
      // it): dropped and counted, never kept. The queue file may
      // predate the send-size caps, and such an entry kept would
      // be transmitted whole for a peer to drop unread (and
      // counted reached where the transport reports the write),
      // or re-encoded on every retry sweep until expiry on a
      // fragmenting profile — and, newest and protected, it
      // would evict valid neighbors to make room for mail nobody
      // can receive, which is why this runs before expiry,
      // clamping and the caps. Faithful is the load-bearing
      // word: a packet whose lossy CBOR form fits the cap while
      // its faithful JSON escapes past it (a payload extra field
      // on a near-cap non-ASCII text) is undeliverable, however
      // compact the frame no receiver can verify is, and one
      // past the 1,024-entry wire cap in either encoding is too,
      // however few bytes it takes -- so every entry is judged,
      // not only one past the cap as JSON. The converse stays: a
      // near-cap non-ASCII packet whose CBOR carries it whole
      // inside the cap while its canonical JSON escapes past it
      // is kept, exactly what the send caps admit. The general
      // cap only, never the 15,104-byte fragmented one: the store
      // does not know which profile will be wired in, and a
      // 20,000-byte packet is deliverable whole. The proof costs
      // one encode, one decode and two canonical forms a loaded
      // packet, bounded by the file caps above.
      if (encodePacket(packet, 1_000_000) === null) {
        this.undeliverableDropped += 1;
        continue;
      }
      collected.set(`${packet.origin}:${packet.packet_id}`, {
        entry: {
          destination: packet.destination,
          packet: measured.dict,
          stored_at: storedAt,
          attempts: entry.attempts,
        },
        bytes: measured.bytes,
        buffer: measured.buffer,
        seq: seq++,
      });
    }
    // A hand-edited or long-unopened store file must not resurrect
    // an unbounded, immortal queue: drop entries already expired
    // at load (expiry, not eviction — `evicted` does not count
    // them), clamp a future stored_at to now so it cannot evade
    // expiry forever, then enforce both caps keeping the newest by
    // stored_at (ties keep the later-inserted entry; a single
    // newest packet over the byte cap is kept alone), counting
    // cap evictions in `evicted` as add-time evictions are counted.
    // No file-size pre-check quarantines anything: a legitimate
    // pre-upgrade queue over the byte budget but within the
    // declared byte and entry caps loads and trims once, it is
    // not lost; past any of those caps the file was refused
    // untouched above, never reaching this pass.
    const nowSeconds = this._now() / 1000;
    const clampedKeys = new Set();
    const live = [...collected.entries()]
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
    for (const [key, { entry, bytes, buffer }] of live) {
      this._entries.set(key, entry);
      this._entryBytes.set(key, bytes);
      this._packetBuffer.set(key, buffer);
      this._storedBytes += bytes;
    }
    // Entries iterate in file order, so the shared cap loop
    // evicts stored_at ties earliest-inserted first; the newest
    // entry by (stored_at, file order) is the protected one.
    const newestKey = [...live].sort(
      (a, b) =>
        a[1].entry.stored_at - b[1].entry.stored_at || a[1].seq - b[1].seq,
    ).at(-1)?.[0];
    this._enforceCaps(newestKey);
    const survivors = [...this._entries.keys()];
    // A clamp kept only in memory would not hold: with no
    // mutating call before shutdown the file would still hold
    // the future stored_at, so every restart would re-clamp it
    // to that restart's now and the entry would never expire.
    // Write the normalized queue back now, before the
    // constructor returns — but only when a clamped entry
    // actually survived the caps, so a clean load never rewrites
    // the file. A write-back failure must not crash the load:
    // _save never throws for I/O, it records the failure in
    // `lastSaveError`, and the in-memory queue still holds the
    // packets.
    // An undeliverable drop writes back for the same reason a clamp
    // does: left only in memory, the file would hold the
    // undeliverable packet through every restart, re-dropped and
    // re-counted each time, until some unrelated mutation saved.
    if (
      survivors.some((key) => clampedKeys.has(key)) ||
      this.undeliverableDropped > 0
    )
      this._save();
  }

  // Refuse the file at `path` intact: the store starts empty
  // (nothing was loaded into it), `lastLoadError` names what was
  // crossed, no quarantine, and _save records `saveError` instead
  // of ever overwriting the file. One mechanism for the byte cap
  // and both entry caps.
  _refuseFile(loadError, saveError) {
    this._refusedFile = { saveError };
    this.lastLoadError = loadError;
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
    this._entryBytes = new Map();
    this._packetBuffer = new Map();
    this._storedBytes = 0;
  }

  // Run `fn` with saves coalesced: mutations inside mark the
  // store dirty instead of rewriting the whole file each, and
  // one atomic save runs at the exit of the outermost batch —
  // in a finally, so the exception path saves too before the
  // exception propagates. Batches nest by depth; only the
  // outermost exit saves, and a batch that changed nothing
  // saves nothing. Returns fn's result. Synchronous only: the
  // scope ends when fn returns, so work an async fn does after
  // an await is outside it (and saves per mutation, as usual).
  //
  // This exists for the retry sweep, which marks an attempt
  // and often removes each stored packet: unbatched that is two
  // whole-file rewrites per packet, quadratic in queue size and
  // measured at seconds of CPU at the caps — a stall of the
  // receive loop in exactly the moment the queue exists for.
  // Batched it is one save.
  //
  // Durability, stated plainly: nothing mutated inside a batch
  // is durable until the exit save (the atomic rename then
  // leaves either the old file or the new one, never a half).
  // A crash mid-batch therefore leaves the pre-batch file. For
  // the sweep that means a delivered packet may be retried
  // after restart and the sweep's attempt increments may be
  // lost — at-least-once, which deduplication already handles —
  // while no packet stored before the sweep is lost, the
  // guarantee that matters. A packet added inside a batch is
  // likewise only durable at exit, so batches should stay
  // short; `lastSaveError` too is only updated by the exit save.
  batch(fn) {
    if (typeof fn !== "function")
      throw new TypeError("batch expects a function");
    this._batchDepth += 1;
    try {
      return fn();
    } finally {
      this._batchDepth -= 1;
      if (this._batchDepth === 0 && this._batchDirty) {
        this._batchDirty = false;
        this._save();
      }
    }
  }

  // Never throws: a failed save (full disk, unwritable path, the
  // foreign-PEM or refused-file refusal) is recorded in
  // `lastSaveError` and the
  // in-memory queue stays authoritative; the next successful
  // save clears it. The mutation already happened in memory, and
  // the packet was already relayed or queued by the caller —
  // crashing that caller over the queue file protects nothing.
  _save() {
    if (this._batchDepth > 0) {
      // Inside a batch(): owed one save at the outermost exit.
      this._batchDirty = true;
      return;
    }
    if (!this.path) return;
    if (this._foreignFile) {
      this.lastSaveError = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file";
      return;
    }
    if (this._refusedFile) {
      // Refused intact at load, unread past the byte cap or
      // unparsed past an entry cap, so its contents are not this
      // queue's to destroy. The in-memory queue stays
      // authoritative, as for any failed save.
      this.lastSaveError = this._refusedFile.saveError;
      return;
    }
    try {
      this._saveToFile();
    } catch (error) {
      this.lastSaveError = error?.message ?? String(error);
      return;
    }
    this.lastSaveError = null;
  }

  // The store file's bytes: byte-identical to the UTF-8 encoding
  // of the uncached canonicalJson(Object.fromEntries(this._entries),
  // true) this replaced — keys sorted the same way (the default
  // string sort), the same ", " / ": " spacing, each entry's four
  // fields in sorted order (attempts, destination, packet,
  // stored_at) — except that each packet's bytes come from the
  // _packetBuffer cache instead of being re-serialized, and only
  // the cheap bookkeeping fields are spelled fresh (through
  // canonicalJson, so a stored_at float and a destination
  // string keep their exact canonical spellings). The parts are
  // concatenated, never joined into a queue-sized string and
  // re-encoded: that join plus encode was most of a save's CPU at
  // the byte cap, while the concatenation is one copy of bytes
  // already in their final form. (A scatter write of the parts
  // measured no better in simulation and would owe partial-write
  // bookkeeping across hundreds of buffers, so the one contiguous
  // write the save always did stays.) Proved byte-identical
  // against that uncached expression in test-node.mjs; if an entry
  // ever gains a field, this spelling and that proof must gain it
  // too.
  _storeBytes() {
    const parts = [Buffer.from("{")];
    let first = true;
    for (const key of [...this._entries.keys()].sort()) {
      const entry = this._entries.get(key);
      let packetBuffer = this._packetBuffer.get(key);
      if (packetBuffer === undefined) {
        // No path should leave an entry uncached (add and load
        // both measure); filling lazily keeps a future path
        // correct instead of writing "undefined".
        packetBuffer = Buffer.from(canonicalJson(entry.packet, true), "utf8");
        this._packetBuffer.set(key, packetBuffer);
      }
      parts.push(
        Buffer.from(
          (first ? "" : ", ") +
            canonicalJson(key) +
            ': {"attempts": ' +
            canonicalJson(entry.attempts) +
            ', "destination": ' +
            canonicalJson(entry.destination) +
            ', "packet": ',
          "utf8",
        ),
        packetBuffer,
        Buffer.from(
          ', "stored_at": ' + canonicalJson(entry.stored_at) + "}",
          "utf8",
        ),
      );
      first = false;
    }
    parts.push(Buffer.from("}"));
    return Buffer.concat(parts);
  }

  _saveToFile() {
    mkdirSync(dirname(this.path), { recursive: true });
    // Fresh unique temp file in the same directory, renamed over
    // the target so a crash never leaves a half file. The temp
    // name must never be the deterministic stem + ".tmp": for a
    // store at queue.json that is queue.tmp, a file the user may
    // already own, and truncating + renaming it destroyed that
    // file on the first save. _storeBytes spells the same JSON
    // object Python's json.dumps writes (sorted keys here; Python
    // preserves insertion order — both load either). Owner-only:
    // stored packets are private queue contents, created 0600
    // with "wx" so an existing file is never truncated into
    // service as the temp.
    const blob = this._storeBytes();
    const tmp =
      `${this.path}.${process.pid}.` +
      `${randomBytes(6).toString("hex")}.tmp`;
    let fd = -1;
    try {
      fd = openSync(tmp, "wx", 0o600);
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
  // entry, neither replacing nor blocked by this one. Past
  // either cap the oldest other entries are evicted; the entry
  // just added or replaced is never the victim, even when a
  // replacement's kept stored_at makes it the oldest, and even
  // when it alone exceeds the byte cap. A packet with no JSON
  // spelling throws from the measurement, before anything is
  // mutated or evicted — that is not an I/O failure, and it is
  // never stored at a silent zero bytes. Save failures never
  // throw (see _save).
  //
  // One change requests no save: a truly TTL-only improvement --
  // the stored packet equal to the new copy except ttl and
  // ttl_proof, encoded size unchanged, nothing evicted. A
  // better-TTL copy is not charged to the rate limiter (an honest
  // mesh delivers better copies naturally), so rewriting the
  // whole queue file for one let replayed copies buy a full-file
  // save each, at the byte cap the most expensive thing the store
  // does. The improvement lands in memory, cached bytes included,
  // and piggybacks on the next real save; a crash before that
  // leaves the old-TTL entry durable -- the improvement is lost,
  // never the mail. An expiry pruned by the same add is a real
  // mutation and keeps its own save, once, in all four
  // implementations -- the expired entry is gone, so no later
  // free copy can re-trigger it (a reload would drop it by its
  // stored_at anyway); the TTL-only improvement itself adds no
  // save on top of it. Inside a
  // batch() a TTL-only improvement alone owes no save at exit;
  // with a real mutation the one exit save includes it. Any other
  // replacement -- an id reusing a different destination, payload
  // or size, even a ttl digit-count change that grows the
  // encoding -- saves normally.
  add(packet) {
    // Prune without saving yet: a saving add's own save covers
    // it (one save for the whole add), while a no-change copy and
    // a TTL-only improvement pay the prune's own save below, as
    // the other implementations do.
    const pruned = this._prune(false);
    const key = `${packet.origin}:${packet.packet_id}`;
    const existing = this._entries.get(key);
    if (existing !== undefined) {
      if (packet.ttl <= existing.packet.ttl) {
        if (pruned) this._save();
        return false;
      }
      // The key is only (origin, packet_id), so an id-reusing
      // better copy can swap a small packet for a large one:
      // re-account its bytes and evict others, never itself.
      const measured = measurePacket(packet);
      const ttlOnly =
        measured.bytes === this._entryBytes.get(key) &&
        samePacketExceptTtl(existing.packet, measured.dict);
      // The prune's save, before the improvement lands: outside a
      // batch the file keeps the old-TTL entry, exactly as in the
      // other implementations, where the prune saves first;
      // inside one it only dirties the scope, and the exit save
      // includes the improvement.
      if (ttlOnly && pruned) this._save();
      existing.packet = measured.dict;
      existing.destination = packet.destination;
      this._storedBytes += measured.bytes - this._entryBytes.get(key);
      this._entryBytes.set(key, measured.bytes);
      this._packetBuffer.set(key, measured.buffer);
      const evictedBefore = this.evicted;
      this._enforceCaps(key);
      // Size and count unchanged, a TTL-only improvement evicts
      // nothing from a queue the caps already held; if one ever
      // did, that eviction is a real mutation and saves.
      if (!ttlOnly || this.evicted !== evictedBefore) this._save();
      return true;
    }
    const measured = measurePacket(packet);
    this._entries.set(key, {
      destination: packet.destination,
      packet: measured.dict,
      stored_at: this._now() / 1000,
      attempts: 0,
    });
    this._entryBytes.set(key, measured.bytes);
    this._packetBuffer.set(key, measured.buffer);
    this._storedBytes += measured.bytes;
    this._enforceCaps(key);
    this._save();
    return true;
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
  _oldestFirst() {
    return [...this._entries.values()].sort(
      (a, b) => a.stored_at - b.stored_at,
    );
  }

  // Stored packets for a destination, oldest first.
  pendingFor(destination) {
    this._prune();
    return this._oldestFirst()
      .filter((entry) => entry.destination === destination)
      .map((entry) => Packet.fromDict(entry.packet));
  }

  // All stored packets, any destination, oldest first.
  allPending() {
    this._prune();
    return this._oldestFirst().map((entry) =>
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
    for (const key of keys) this._deleteEntry(key);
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

  // Encoded JSON packet bytes currently charged against maxBytes
  // (expired ones pruned first, as size does). It can exceed
  // maxBytes only for a single kept packet larger than the cap.
  get storedBytes() {
    this._prune();
    return this._storedBytes;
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

  // Drop expired entries; returns whether any went. add() prunes
  // with persist false and lets its own outcome decide the save
  // (see there); every other caller persists a prune at once.
  _prune(persist = true) {
    const nowSeconds = this._now() / 1000;
    let expired = false;
    for (const [key, entry] of this._entries) {
      if (nowSeconds - entry.stored_at > this.maxAgeSeconds) {
        this._deleteEntry(key);
        expired = true;
      }
    }
    if (expired && persist) this._save();
    return expired;
  }

  // The one place an entry leaves the queue, so the byte
  // accounting cannot drift from the entries.
  _deleteEntry(key) {
    if (!this._entries.delete(key)) return false;
    this._storedBytes -= this._entryBytes.get(key) ?? 0;
    this._entryBytes.delete(key);
    this._packetBuffer.delete(key);
    return true;
  }

  // Evict the oldest entries (by stored_at; ties go to the
  // earliest-inserted, the queue's iteration order) while either
  // cap is exceeded and more than one entry remains — never the
  // protected entry, the one just added or replaced (on load,
  // the newest), so that packet is kept even alone over the
  // byte cap. Evictions count in `evicted`, as they always have.
  //
  // The same evictions the one-at-a-time loop made, chosen in
  // one sort instead of rescanning the whole map per victim, as
  // the Python and Rust stores do: on load the file byte cap
  // admits some 103,000 minimal valid packets against a
  // 500-packet queue, and that loop was quadratic in the excess
  // (measured Dec/2026 in simulation, shared loaded machine,
  // CPU time: loading 20,000 minimal valid entries took about
  // 7.0 s, most of it the rescans, and a file at the cap
  // extrapolated past two minutes at startup, before the node
  // answers anything; sorted once, the same 20,000-entry load
  // took about 1.2 s of CPU, the linear parse and validation
  // only, and an honest 500-packet queue loaded unchanged
  // within noise, about 85 ms either way). The victim order is
  // exactly the loop's: stored_at never changes while caps are
  // enforced, the sort is stable so ties keep insertion order
  // (-0 tying with 0 included, the comparison being the loop's
  // own `<` rather than a subtraction), the protected entry is
  // never among the victims, and the stopping condition is
  // rechecked before every eviction against the running byte
  // total `_deleteEntry` maintains, never a re-summed one. An
  // entry the loop could never pick stays unpickable: its scan
  // started at Infinity and took a strict `<`, so a stored_at
  // of Infinity or NaN — unreachable from a store file, which
  // load refuses non-finite and clamps, but reachable from a
  // broken injected clock on add — is never a victim, even
  // when that leaves the queue over a cap, as before. A queue
  // already within both caps returns before collecting
  // anything, so an ordinary add pays no sort. A check in
  // test-node.mjs holds survivors, order, `evicted` and the
  // byte accounting against the naive loop. The linear part this
  // left -- a file at the byte cap parsing and validating every
  // entry once -- is bounded by the declared entry caps the
  // parser now enforces on load (storeLoadEntryCaps), which stop
  // the parse at the crossing entry.
  _enforceCaps(protectedKey) {
    const overCaps = () =>
      this._entries.size > 1 &&
      (this._entries.size > this.maxPackets ||
        this._storedBytes > this.maxBytes);
    if (!overCaps()) return;
    const victims = [];
    for (const [key, entry] of this._entries) {
      if (key === protectedKey) continue;
      if (!(entry.stored_at < Infinity)) continue;
      victims.push([key, entry.stored_at]);
    }
    victims.sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
    for (const [key] of victims) {
      if (!overCaps()) break;
      this._deleteEntry(key);
      this.evicted += 1;
    }
  }
}
