"""Store-and-forward: keep packets to deliver later (SPEC, section 4.3).

In an emergency mesh network, the recipient is not always within reach
when the message is sent — they may be switched off, out of range, or
behind several hops that do not exist yet. Instead of giving up, the
node keeps the packet and tries again when the recipient reappears (or
when a new neighbor shows up).

This is NOT a guaranteed mailbox: stored packets have an expiry
(storage TTL) and space is limited — when full, the oldest packets are
discarded first. In a real emergency, "try again later" is better than
"lose the message", but nobody should count on guaranteed delivery
without confirmation (ACK).
"""

from __future__ import annotations

import copy
import json
import math
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable

from rmp.packet import (
    MAX_JSON_DEPTH,
    MAX_PACKET_BYTES,
    Packet,
    cbor_wire_bytes,
    json_wire_bytes,
    json_entry_cap_crossed,
    json_entry_upper_bound,
    json_nesting_too_deep,
)

# How long a stored packet stays valid (24h), how many packets fit
# in storage, and how many encoded bytes they may add up to (limits
# against packet floods / local DoS). The count cap alone allowed
# 500 maximum-size packets -- roughly 500 MB of queue, and the JSON
# file is rewritten whole on every change, so that was also a
# ~500 MB write per stored packet. The byte cap is the inbox's
# number (MAX_INBOX_BYTES): one memorable bound, far above honest
# text traffic (500 ordinary messages are well under 1 MB), so it
# only prices large payloads.
DEFAULT_MAX_AGE_SECONDS = 24 * 3600
DEFAULT_MAX_PACKETS = 500
DEFAULT_MAX_STORE_BYTES = 8_000_000

# Declared store-file load cap, the same in all four
# implementations: 4 * max_bytes + 1,000,000 + 64 KiB (33,065,536
# bytes at the default byte budget). A file this software writes
# holds at most max_bytes of encoded packets plus per-entry
# bookkeeping far smaller than the packets -- except that a single
# newest packet larger than the whole budget is kept alone, so the
# 1,000,000 term (MAX_PACKET_BYTES, the wire cap) allows one
# maximum wire packet even under a tiny custom budget, and the
# 64 KiB is bookkeeping slack; without that term the cap could
# refuse the store's own file. (A packet handed to the store API
# directly, past the wire cap, is not covered -- see SPEC 4.3.) A
# pre-byte-cap legacy queue within the cap still
# loads and trims once. Past the cap, reading and parsing would be
# unbounded work and memory at startup -- the caps on the queue
# only apply after the whole file has been parsed -- so the file
# is refused by its stat size, before any of it is read (see
# `_load`).
STORE_FILE_LOAD_SLACK_BYTES = 65_536

# How many cached fragment bytes a save joins before writing
# (see `PacketStore._write_serialized`): large enough that an
# ordinary queue is one or two writes, small enough that a
# byte-cap queue never allocates a whole-queue string.
_SAVE_CHUNK_BYTES = 262_144


def store_file_load_cap_bytes(max_bytes: int) -> int:
    """Largest store file, in bytes, a store with this encoded-
    packet byte budget will read at startup (see
    `STORE_FILE_LOAD_SLACK_BYTES`). A file exactly at the cap
    loads normally; one byte past it is refused untouched."""
    return 4 * max_bytes + MAX_PACKET_BYTES + STORE_FILE_LOAD_SLACK_BYTES


# Declared store-file entry caps, the same in all four
# implementations, beside the byte cap above (which is still
# checked first, by stat, before anything is read). Bytes alone
# did not bound startup work: a file at the default byte cap can
# be ~2.8 million tiny top-level members or one array of ~16.5
# million zeros, and loading either was measured (Dec/2026,
# simulation, shared loaded machine, CPU time) at seconds of CPU
# and hundreds of megabytes of parsed structure, all to keep at
# most `max_packets` packets. So two caps on what the file may
# carry, both scaled to the queue it claims to be:
#
# - top-level members <= 4 * max_packets + 512;
# - container entries in total (every object member and array
#   item in the file, the top level's included) <=
#   1040 * max_packets + 65,536, where 1040 is the wire packet's
#   1,024-entry cap (SPEC section 2.2) plus per-entry bookkeeping.
#
# Exactly at a cap loads normally; one entry past it the file is
# refused intact, never trimmed to the cap -- the same refusal as
# the byte cap (empty in memory, no quarantine, the file
# untouched, later saves refused and recorded), because a file
# that far past the queue it claims to be is not known to be ours
# to rewrite, and trimming it would first pay the parse the caps
# exist to refuse. Declared break, in all four: shrinking
# `max_packets` past these multiples (a queue written under a far
# larger configuration) now refuses the file untouched instead of
# trimming it once; within the multiples, an over-cap honest
# queue still loads and trims exactly as before. A file this
# software writes from wire packets is far inside both (at most
# `max_packets` members, each a <=1,024-entry packet plus a
# handful of bookkeeping members); a packet handed to the store
# API directly, past the wire entry cap, is not covered, as with
# the byte cap. Python integers do not overflow, so an extreme
# `max_packets` only makes the caps extreme, never wraps them.
#
# Where Python enforces them, measured rather than assumed. The
# hand parsers count while parsing; here the platform parser is
# C and the exact token scan is Python, so neither pure shape
# won: counting only after `json.loads` still paid the whole
# hostile parse and its memory (~3.6 s of CPU and ~465 MB peak
# for the tiny-members file above, ~1.0 s and ~200 MB for the
# zeros), while scanning every file by hand added ~39 ms to an
# honest 500-packet load whose parse is ~2 ms. The hybrid in
# `_load` pays neither: three C-speed counts bound the total
# entries (`json_entry_upper_bound`, ~1 ms on that honest file),
# and only a file whose bound passes the total cap -- the only
# kind that could be past it -- pays the exact scan, which stops
# at the crossing entry (the tiny-members file refused in well
# under a tenth of a second, the zeros in under a second, no
# parsed structure either way). A file within the bound is
# within the total cap by construction, repeated keys included,
# so it parses at C speed and only the top-level cap is left,
# which the parsed object answers in O(1).
#
# Two honest edges of that shape. Repeated top-level keys: the
# scan counts text entries, as the hand parsers do, but a file
# within the total bound never meets the scan, and the platform
# parser collapses repeats before the top-level check -- so many
# repeats of one key, under the total cap, load here where the
# strict parsers reject the repeated key itself. That divergence
# predates these caps (this load never rejected repeated keys);
# the caps only bound it. And precedence: a file both past an
# entry cap and malformed or too deep can be refused intact
# rather than quarantined, exactly as a file past the byte cap
# already was; malformed or deep within the caps is quarantined
# as it always was.
def store_file_top_entry_cap(max_packets: int) -> int:
    """Most top-level members a store file for a queue of
    `max_packets` packets may carry (see the entry-cap comment
    above). Exactly at the cap loads; one past it is refused
    intact."""
    return 4 * max_packets + 512


def store_file_total_entry_cap(max_packets: int) -> int:
    """Most container entries in total -- every object member and
    array item, the top level's included -- a store file for a
    queue of `max_packets` packets may carry (see the entry-cap
    comment above). Exactly at the cap loads; one past it is
    refused intact."""
    return 1040 * max_packets + 65_536


def same_file_path(a, b) -> bool:
    """True when two paths name the same file.

    Catches identical spellings, ``./x`` vs ``x``, symlinks and
    hardlinks. A path that does not exist yet (a fresh identity or
    store file) still compares by its resolved absolute spelling,
    so pointing both options at one not-yet-created file is caught
    before anything is written.
    """
    if not a or not b:
        return False
    pa, pb = Path(a), Path(b)
    try:
        if pa.exists() and pb.exists() and os.path.samefile(pa, pb):
            return True
    except OSError:
        pass
    return os.path.normcase(os.path.realpath(pa)) == os.path.normcase(
        os.path.realpath(pb))


def _encoded_size_and_deliverable(packet: Packet) -> tuple[int, bool]:
    """The size the store charges and whether any receiver could
    accept the packet, from one JSON encoding in the ordinary
    case: a faithful JSON spelling IS `packet.to_bytes()` (see
    `json_wire_bytes`), so its length is the charged size and no
    CBOR encode is owed. Only a packet with no JSON spelling pays
    the plain encoding (which still raises for a packet that
    cannot be JSON-encoded at all, as `add` always did) and the
    CBOR judgment."""
    raw = json_wire_bytes(packet)
    if raw is not None:
        return len(raw), True
    return len(packet.to_bytes()), cbor_wire_bytes(packet) is not None


class PacketStore:
    """Queue of packets awaiting retransmission, with JSON persistence.

    Each entry's key is `origin:packet_id` — a `packet_id` is only
    unique per origin, so keying on the id alone let a packet from
    another origin reusing the id replace (or block) the stored
    genuine one; the value holds the serialized
    packet, the destination, when it was stored and how many attempts
    have been made. The file is rewritten whole, atomically, on every
    change -- or once at the end of a `batch()` scope, which is how a
    retry sweep avoids two whole-file rewrites per stored packet --
    and each entry's serialized bytes are cached in memory, so a save
    re-serializes only the entries that changed (simple and robust
    for v0.1; high volumes would call for a database).
    """

    def __init__(
        self,
        path: str | Path | None = None,
        max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
        max_packets: int = DEFAULT_MAX_PACKETS,
        max_bytes: int = DEFAULT_MAX_STORE_BYTES,
    ):
        if max_bytes < 1:
            raise ValueError(f"max_bytes must be >= 1, got {max_bytes}")
        self.path = Path(path) if path else None
        self.max_age_seconds = max_age_seconds
        self.max_packets = max_packets
        self.max_bytes = max_bytes
        self._entries: dict[str, dict] = {}
        # Encoded size per entry, and their sum, cached in memory
        # only: the file format is unchanged and old files load.
        # The size charged is the encoded JSON packet --
        # len(packet.to_bytes()) -- in all four implementations,
        # because the store file is JSON; the Python inbox happens
        # to charge the same bytes, while the JavaScript/Rust/
        # Kotlin inboxes charge the CBOR-preferred length, and the
        # store deliberately does not follow them there. Entry
        # bookkeeping (destination, stored_at, attempts) is not
        # charged, so the file on disk is somewhat larger than
        # `stored_bytes`. Every mutation goes through `_set_entry`
        # / `_drop_entry` so the sum cannot drift from the entries.
        self._sizes: dict[str, int] = {}
        self._stored_bytes = 0
        # Serialized JSON bytes per entry -- the exact
        # `"key": {entry}` fragment `json.dumps(self._entries)`
        # would emit for it, UTF-8-encoded once -- cached in memory
        # only, filled lazily by the first save that needs it and
        # dropped the moment that entry changes (`_set_entry`,
        # `_drop_entry`, `mark_attempt` are the only doors).
        # Re-serializing every queued entry on every save was
        # measured at tens of milliseconds of CPU for one small
        # packet stored at the byte cap, hundreds of times the
        # receive path; writing cached fragments in bounded chunks
        # (see `_write_serialized`) makes a save write-bound. The
        # file is byte-identical to the uncached serializer's (same
        # `json.dumps` defaults, same insertion order, same ASCII
        # escaping), which tests prove against that serializer
        # rebuilt from the logical state. Cached bytes can only
        # go stale if an entry changed behind the store's back, so
        # entries are deep-copied on the way in (`_set_entry` --
        # `Packet.to_dict` shares the packet's payload dict) and
        # the packet dict is deep-copied on the way out
        # (`pending_for`/`all_pending` -- `from_dict` copies the
        # payload only shallowly). The copies walk structure only;
        # the large strings inside are immutable and shared.
        self._entry_bytes: dict[str, bytes] = {}
        # Batch scope state (see `batch`): nesting depth, and
        # whether anything inside the outermost scope changed the
        # queue. No lock of its own -- the store never had one; the
        # node serializes its own paths (rmp/node_lock.py).
        self._batch_depth = 0
        self._batch_dirty = False
        # Queued packets evicted to make room (oldest first) since
        # this store was created. Expiry does not count here; the
        # node's `pending_dropped` reads this (mirrors the
        # JavaScript/Rust stores' `evicted`).
        self.evicted = 0
        # Packets refused or dropped because no receiver could
        # ever accept them (see `has_wire_spelling` in
        # rmp/packet.py): a queue file written before the
        # send-size caps can hold a packet oversized in both
        # encodings, or oversized as JSON and lossy or
        # unencodable as CBOR. Retrying one re-encoded megabytes
        # and rewrote the whole queue file on every sweep until
        # expiry, and over a transport profile wider than the
        # receiver cap it counted as delivered and was deleted
        # without arriving (measured Dec/2026, simulation). Such
        # an entry is dropped at load -- and refused by `add`, the
        # queue's only other door -- counted here, never silently:
        # it is not an eviction to make room and not an expiry, so
        # it has its own counter. A packet within the receiver cap
        # in EITHER encoding is kept, including one past it as
        # JSON but within it as CBOR (exactly what the send caps
        # admit) and one too big for the fragmented LoRa path: the
        # 15,104-byte cap judges a path, not a packet, the queue
        # records no path, and a retry may leave over Wi-Fi or
        # TCP -- dropping by it would destroy ordinary mail.
        self.undeliverable_dropped = 0
        # The last save failure, if the file could not be written
        # (the in-memory queue still holds the packets; only a
        # restart would lose them). Store mutations never raise
        # for I/O: by the time a packet is stored it was already
        # relayed and remembered, so crashing the receive loop
        # over a full disk protects nothing. The failure is
        # recorded here for the node to surface
        # (`Node.store_error`), as in the Rust store's
        # `last_save_error` / the Kotlin store's `lastSaveError`.
        # Cleared by the next successful save; nothing retries a
        # failed save until the next mutation.
        self.last_save_error: str | None = None
        # Corrupt-store quarantine (same spec in all four
        # implementations): when the file on disk cannot be parsed
        # as a JSON object, it is renamed aside instead of being
        # silently overwritten by the next save, so the evidence
        # survives for inspection. `quarantined_path` names where it
        # went (None when nothing was quarantined); `last_load_error`
        # describes the corruption whenever load found any, whether
        # or not the rename succeeded — so an operator can tell
        # "started empty, evidence preserved at X" from "started
        # empty and the evidence could not even be moved aside".
        self.quarantined_path: Path | None = None
        self.last_load_error: str | None = None
        # The file at `path` is a PEM identity file, not a queue:
        # never quarantine or overwrite it (see _load).
        self._foreign_file = False
        # The file at `path` is past a declared load cap -- bytes
        # (never read) or entries (never parsed whole) -- so its
        # content is not known to be this queue (a runaway queue,
        # evidence, or a file that was never a queue at all), and
        # it is never quarantined or overwritten either. Holds the
        # refusal message, naming the cap that was crossed, which
        # every later save records in `last_save_error` instead of
        # writing (see _load and _save).
        self._load_refusal: str | None = None
        if self.path and self.path.exists():
            self._load()

    # -- persistence ----------------------------------------------------

    def _refuse_file(self, message: str) -> None:
        """Refuse the file at `path` intact: empty in memory, no
        quarantine, the file untouched, and every later save
        records `message` in `last_save_error` instead of writing
        (see `_save`). One mechanism for the byte cap and both
        entry caps, so no cap can drift into trimming or
        overwriting what another refuses."""
        self._load_refusal = message
        self.last_load_error = message

    def _entry_cap_refusal(self, crossed: str) -> str:
        """The refusal for an entry cap the exact scan saw crossed.
        The scan stops at the crossing entry, so this names the
        cap and never claims a count it did not finish."""
        if crossed == "top":
            what = (
                f"more than {self.file_top_entry_cap} top-level "
                "entries, past the top-level entry load cap "
                "(4 * max_packets + 512)"
            )
        else:
            what = (
                f"more than {self.file_total_entry_cap} container "
                "entries in total, past the total entry load cap "
                "(1040 * max_packets + 65,536)"
            )
        return (
            f"store file carries {what} — refusing to load, "
            "quarantine, or overwrite it; move or shrink it, "
            "raise max_packets, or point the store at its own file"
        )

    def _load(self) -> None:
        # The declared load cap, checked by stat before any of the
        # file is read: past it, parsing is unbounded work and
        # memory at startup. A refused file is left exactly as
        # found -- not read, not quarantined, and never overwritten
        # by a later save, because unread content may be evidence
        # or a file that was never a queue (an identity file, for
        # instance); the operator must move or shrink it. The
        # store starts empty in memory, with the refusal recorded.
        # A stat failure falls through to the read below, which
        # reports unreadable files exactly as it always has.
        try:
            size = self.path.stat().st_size
        except OSError:
            size = None
        if size is not None and size > self.file_load_cap_bytes:
            self._refuse_file(
                f"store file is {size} bytes, past the "
                f"{self.file_load_cap_bytes}-byte load cap — refusing "
                "to read, quarantine, or overwrite it; move or "
                "shrink it, or point the store at its own file"
            )
            return
        try:
            text = self.path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            # Read fine, but not UTF-8: corrupt content, quarantined
            # like unparseable JSON below.
            self._quarantine_corrupt(f"corrupt store file: {exc}")
            return
        except OSError as exc:
            # Unreadable is not corrupt: the path may be a
            # directory or lack permission, and quarantining would
            # rename something that was never a store file (a
            # `--store` typo pointing at a directory renamed the
            # directory). Record it and start empty, as in the
            # JavaScript store; only content that was read and
            # does not parse is quarantined.
            self.last_load_error = f"could not read store file: {exc}"
            return
        if text.lstrip().startswith("-----BEGIN "):
            # A PEM identity file pointed at by mistake (the same
            # path given for identity and store): not a corrupt
            # queue, so no quarantine — and _save must never
            # overwrite it either.
            self._foreign_file = True
            self.last_load_error = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
            return
        # The entry caps (see their comment at the top), first
        # half: only a file whose C-speed entry bound passes the
        # total cap can be past it, so only that file pays the
        # exact token scan, which judges both caps and stops at
        # the crossing entry -- no parsed structure, however
        # hostile the file. Before the depth scan on purpose: its
        # bracket walk over millions of shallow empty objects was
        # measured at seconds of CPU (a named residual), and a
        # depth-first order would let exactly that shape spend it
        # before the entry caps refused it in a fraction of a
        # second. A file within the bound is within the total cap
        # by construction; its top-level cap is judged after the
        # parse, below.
        if json_entry_upper_bound(text) > self.file_total_entry_cap:
            crossed = json_entry_cap_crossed(
                text,
                self.file_total_entry_cap,
                self.file_top_entry_cap,
            )
            if crossed is not None:
                self._refuse_file(self._entry_cap_refusal(crossed))
                return
        if json_nesting_too_deep(text):
            # Deeper than any queue this software writes (a stored
            # packet nests a handful of levels), and malformed by
            # the other three implementations' parsers: corrupt,
            # quarantined with its evidence, never a crash and
            # never a silent entry-by-entry drop.
            self._quarantine_corrupt(
                "corrupt store file: JSON nesting deeper than "
                f"{MAX_JSON_DEPTH} levels"
            )
            return
        try:
            data = json.loads(text)
        except RecursionError:
            # Backstop for malformed text the depth scan read
            # differently than the parser does: still corrupt,
            # still quarantined, never out of construction.
            self._quarantine_corrupt(
                "corrupt store file: JSON nesting deeper than "
                f"{MAX_JSON_DEPTH} levels"
            )
            return
        except ValueError as exc:
            # Corrupted file (an empty file counts): quarantine it
            # and start empty instead of crashing the node or
            # letting the next save overwrite the evidence.
            self._quarantine_corrupt(f"corrupt store file: {exc}")
            return
        if isinstance(data, dict) and len(data) > self.file_top_entry_cap:
            # The entry caps, second half: this file was within
            # the total bound (or the exact scan cleared it, in
            # which case this cannot fire), so the parse it just
            # paid was bounded by the total cap, and the top-level
            # cap is one O(1) look at the parsed object. The count
            # here is exact -- of distinct keys, the platform
            # parser having collapsed any repeats (the declared
            # edge at the top of this file) -- so the refusal may
            # name it. Refused intact, never trimmed to the cap.
            self._refuse_file(
                f"store file carries {len(data)} top-level entries, "
                f"past the {self.file_top_entry_cap}-entry top-level "
                "entry load cap (4 * max_packets + 512) — refusing "
                "to load, quarantine, or overwrite it; move or "
                "shrink it, raise max_packets, or point the store "
                "at its own file"
            )
            return
        if not isinstance(data, dict):
            self._quarantine_corrupt(
                "corrupt store file: top level is not a JSON object"
            )
            return
        # Rekey from the stored packet itself: files written
        # before the key carried the origin used the bare
        # packet_id, and the packet dict names its origin.
        # Entries inside a valid object are validated with the
        # same rules in all four implementations: the packet must
        # parse with the wire layer's exact-type rules,
        # `stored_at` must be a finite number and `attempts` a
        # non-negative integer; anything else is dropped here,
        # not left to crash a retry (a string `stored_at` used to
        # raise in `_prune`, a missing `destination` in
        # `pending_for`). The destination is derived from the
        # packet, never trusted from the entry. That alone is
        # not corruption of the file: no quarantine.
        now = time.time()
        self._entries = {}
        self._sizes = {}
        self._stored_bytes = 0
        self._entry_bytes = {}
        clamped: set[str] = set()
        for entry in data.values():
            if not isinstance(entry, dict):
                continue
            stored_at = entry.get("stored_at")
            if isinstance(stored_at, bool) or not isinstance(
                stored_at, (int, float)
            ):
                continue
            try:
                stored_at = float(stored_at)
            except OverflowError:
                # A JSON integer with hundreds of digits is valid
                # JSON but no epoch time; converting it used to
                # crash load (and the node with it) instead of
                # dropping the one malformed entry.
                continue
            if not math.isfinite(stored_at):
                continue
            attempts = entry.get("attempts")
            if type(attempts) is not int or attempts < 0:
                continue
            try:
                packet = Packet.from_dict(entry["packet"])
            except (KeyError, TypeError, ValueError):
                continue  # not a stored packet: drop it
            # A future `stored_at` would evade expiry forever;
            # clamp it to now so the storage TTL still runs.
            # Already-expired entries are dropped at load (expiry
            # is not an eviction and does not count as one).
            was_future = stored_at > now
            stored_at = min(stored_at, now)
            if now - stored_at > self.max_age_seconds:
                continue
            size, deliverable = _encoded_size_and_deliverable(packet)
            if not deliverable:
                # No receiver could ever accept this entry (see
                # `undeliverable_dropped`): dropped alone, counted,
                # its valid neighbors untouched. No write-back is
                # needed -- the next load drops it again, and the
                # next real save serializes the queue without it,
                # exactly as for an expired or malformed entry.
                self.undeliverable_dropped += 1
                continue
            key = f"{packet.origin}:{packet.packet_id}"
            if was_future:
                clamped.add(key)
            else:
                clamped.discard(key)
            # A key repeated in the file overwrites, re-accounted
            # by `_set_entry` like any other replacement.
            self._set_entry(key, {
                "destination": packet.destination,
                "packet": packet.to_dict(),
                "stored_at": stored_at,
                "attempts": attempts,
            }, size)
        # Both caps apply on load too: a hand-grown or
        # flood-written file must not resurrect an unbounded
        # queue. Oldest first by `stored_at` (ties evict the
        # earlier-inserted entry), the newest entry always kept
        # -- alone over the byte cap if it must be; cap evictions
        # count in `evicted`, like evictions to make room in
        # `add`. Oversized is not corrupt, so nothing here is
        # quarantined for size: a legitimate pre-byte-cap queue
        # over the byte cap but within the declared file load caps
        # loads and trims once, not lost -- the honest cost is
        # that one load parses the whole file before trimming it,
        # bounded now by the entry caps as well as the bytes.
        # Past any load cap the file was already refused untouched
        # above, never trimmed to the cap.
        if self._entries:
            newest = max(
                enumerate(self._entries),
                key=lambda ik: (
                    self._entries[ik[1]]["stored_at"], ik[0],
                ),
            )[1]
            self._enforce_caps(protected=newest)
        if clamped & self._entries.keys():
            # The clamp must reach the file now, not on some later
            # mutation: a node that loads, mutates nothing and
            # stops left the future `stored_at` on disk, so every
            # restart re-clamped it to that restart's now and the
            # entry never expired (a ten-years-future entry was
            # still pending after restarts 25 hours, 30 days and
            # 5 years later). Expired/malformed/cap drops need no
            # write-back — the next load drops them again — and a
            # clean load rewrites nothing. A failed write-back is
            # recorded in `last_save_error` by `_save`, never
            # raised out of construction: the in-memory queue is
            # already correct, only a restart could re-clamp.
            self._request_save()

    def _quarantine_corrupt(self, reason: str) -> None:
        """Move a corrupt store file aside and start empty.

        The file is renamed to `<path>.corrupt` — or `.corrupt.1`,
        `.corrupt.2`, ... when earlier quarantines are already
        there, so no quarantine ever overwrites another. If the
        rename itself fails, the store still starts empty,
        `quarantined_path` stays None, and `last_load_error` records
        both the corruption and the failed rename.
        """
        self._entries = {}
        self._sizes = {}
        self._stored_bytes = 0
        self._entry_bytes = {}
        self.last_load_error = reason
        candidate = Path(f"{self.path}.corrupt")
        suffix = 0
        while candidate.exists():
            suffix += 1
            candidate = Path(f"{self.path}.corrupt.{suffix}")
        try:
            self.path.rename(candidate)
        except OSError as exc:
            self.last_load_error = (
                f"{reason}; could not quarantine it aside: {exc}"
            )
            return
        self.quarantined_path = candidate

    @contextmanager
    def batch(self):
        """Coalesce a sweep's mutations into one save at scope exit.

        Inside the scope, mutations (add / remove / mark_attempt /
        the expiry prune they trigger) change the in-memory queue
        at once but only mark the store dirty; the outermost exit
        writes the file once, atomically, if anything changed --
        also on the exception path, before the exception
        propagates, so the file never claims packets are queued
        that memory already delivered. Batches nest by depth: an
        inner exit saves nothing. A scope in which nothing changed
        saves nothing.

        Why: a retry sweep marks an attempt and removes each
        delivered packet, and saving per mutation rewrote the
        whole file twice per packet -- quadratic in queue size,
        measured in seconds of CPU at the declared caps, stalling
        the receive loop in exactly the moment a destination
        reappears. One sweep is now one save.

        Durability, stated plainly: a crash (or power loss) inside
        the scope leaves the PRE-scope file. No packet stored
        before the scope is lost -- the guarantee that matters.
        Packets delivered during the scope may be retried after a
        restart (at-least-once; deduplication already handles
        copies), attempt counts may lose the scope's increments,
        and a packet first stored inside the scope -- a re-entrant
        receive during a synchronous transmit, say -- is durable
        only at exit, like every other change the scope made. The
        transmit order is unchanged (the router still marks the
        attempt before transmitting and removes after the
        destination is reached); only when those marks reach the
        file moved, from each step to the end of the sweep. I/O
        failure of the one deferred save is recorded in
        `last_save_error`, never raised, exactly as a per-mutation
        save's was.
        """
        self._batch_depth += 1
        try:
            yield self
        finally:
            self._batch_depth -= 1
            if self._batch_depth == 0 and self._batch_dirty:
                self._batch_dirty = False
                self._save()

    def _request_save(self) -> None:
        """A mutation changed the queue: save now, or -- inside a
        `batch()` scope -- only mark the store dirty for the one
        save at the outermost exit."""
        if self._batch_depth:
            self._batch_dirty = True
            return
        self._save()

    def _write_serialized(self, handle) -> None:
        """Write the file's bytes: cached entry fragments, in
        bounded chunks, never as one whole-queue string.

        Byte-identical to `json.dumps(self._entries).encode()` --
        that call emits `{`, the `"key": {entry}` fragments in
        insertion order separated by `, `, and `}`, with
        `json.dumps` defaults (`, ` / `: ` separators, ASCII
        escaping) inside each fragment, which is exactly how a
        fragment is built here when its entry is new or changed.
        An empty queue is `{}`, as before. Binary mode changes no
        byte on any platform: ASCII-escaped JSON contains no raw
        newline for text mode to have translated.

        Why chunks (measured in simulation, shared machine, CPU
        time, indicative): at the byte cap the old whole-queue
        text join plus text-mode write cost roughly 16 ms a save,
        most of it allocating and copying one ~8 MB string (and
        its encoding), not the write itself; caching each
        fragment's bytes and joining only ~256 KiB at a time cost
        roughly 4 ms, and was no slower for an ordinary
        500-small-packet queue, where writing fragment by
        fragment paid a call per entry. A single fragment larger
        than the chunk is written whole -- it is already one
        cached object, and copying it again would buy nothing.
        Honest limit: the whole file is still rewritten on every
        real change, so the ~8 MB write and its flash wear remain;
        only the in-memory copies went away.
        """
        parts = [b"{"]
        total = 1
        first = True
        for key, entry in self._entries.items():
            if first:
                first = False
            else:
                parts.append(b", ")
                total += 2
            fragment = self._entry_bytes.get(key)
            if fragment is None:
                fragment = (
                    json.dumps(key) + ": " + json.dumps(entry)
                ).encode("utf-8")
                self._entry_bytes[key] = fragment
            if len(fragment) >= _SAVE_CHUNK_BYTES:
                if parts:
                    handle.write(b"".join(parts))
                    parts = []
                    total = 0
                handle.write(fragment)
                continue
            parts.append(fragment)
            total += len(fragment)
            if total >= _SAVE_CHUNK_BYTES:
                handle.write(b"".join(parts))
                parts = []
                total = 0
        parts.append(b"}")
        handle.write(b"".join(parts))

    def _save(self) -> None:
        """Persist the queue, recording any I/O failure in
        `last_save_error` instead of raising it: the in-memory
        queue is authoritative, and a full disk must not crash a
        receive loop for a packet that was already handled. The
        next successful save clears the error."""
        if not self.path:
            return
        if self._foreign_file:
            self.last_save_error = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
            return
        if self._load_refusal is not None:
            # Past a load cap, so never known to be ours to
            # replace: the in-memory queue keeps working, the file
            # on disk stays byte-identical until the operator moves
            # or shrinks it (or raises the configuration) and the
            # store is created again.
            self.last_save_error = self._load_refusal
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Fresh temp file in the same directory, created 0600
            # by mkstemp (queued packets carry metadata — who
            # talks to whom, when — even when payloads are
            # encrypted), then renamed over the target: atomic,
            # never leaves a half file. The temp name must be
            # unique, never the deterministic stem + ".tmp": for
            # --store queue.json that name is queue.tmp, a file
            # the user may already own, and truncating + renaming
            # it destroyed that file on the first save (and two
            # stores sharing a stem, queue.json/queue.txt, would
            # clobber each other's temp).
            import tempfile

            fd, tmp_name = tempfile.mkstemp(
                dir=self.path.parent,
                prefix=self.path.name + ".",
                suffix=".tmp",
            )
            try:
                with os.fdopen(fd, "wb") as handle:
                    self._write_serialized(handle)
                os.replace(tmp_name, self.path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError as exc:
            self.last_save_error = str(exc)
            return
        self.last_save_error = None

    # -- operations -------------------------------------------------------

    def add(self, packet: Packet) -> bool:
        """Store a packet to try delivering later.

        Returns True when the store changed: a new packet, or a stored
        packet replaced by a better copy. Returns False when nothing
        changed (already stored with as much or more TTL left) or the
        packet expired (not worth storing the past).

        A copy of an already-stored packet with more hops left replaces
        the stored one. The first copy a relay hears can arrive via a
        long detour (little TTL left); a later copy via the short path
        has more hops left, and retrying the stale copy would send a
        packet that dies on the first hop. The original storage time
        and the attempt count are kept: the expiry still runs from
        when the packet was first stored, and retries already made
        still count. Copies of one packet differ only in TTL (the
        packet_id, origin, payload and signature are the same), so
        replacing the payload is safe; the destination index moves
        with the packet all the same (as in the other three
        implementations), because the key is only (origin,
        packet_id) and an origin reusing an id can reach this path
        with a different destination — keeping the stale index
        retried the packet only when the old destination
        reappeared. A packet from a DIFFERENT
        origin reusing the same packet_id is a different packet: it
        gets its own entry and can neither replace nor block this
        one (the id travels in cleartext, so anyone can reuse it).
        """
        self._prune()
        key = f"{packet.origin}:{packet.packet_id}"
        existing = self._entries.get(key)
        if existing is not None and packet.ttl <= Packet.from_dict(
            existing["packet"]
        ).ttl:
            return False
        # Measure before mutating anything: a packet that cannot
        # be JSON-encoded at all (no ttl_proof, an unserializable
        # payload) raises here with the queue untouched, so
        # nothing stored is ever unmeasurable -- and no oldest
        # entry is evicted to make room for a packet that then
        # fails to encode, as the old evict-first order did.
        size, deliverable = _encoded_size_and_deliverable(packet)
        if not deliverable:
            # The queue's other door, same rule as load (see
            # `undeliverable_dropped`): a packet no receiver could
            # accept -- hand-built past the caps, or received in a
            # compact spelling this node cannot reproduce within
            # the receiver cap -- is refused counted, with the
            # queue untouched, instead of retried until expiry.
            # The measure above still raises first for a packet
            # that cannot be JSON-encoded at all, as it always did.
            self.undeliverable_dropped += 1
            return False
        packet_dict = packet.to_dict()
        old_size = self._sizes.get(key)
        if existing is not None:
            # The original stored_at and attempts stay (see the
            # docstring), which makes this entry possibly the
            # oldest in the queue: the caps below must evict
            # others, never the copy just accepted. An id-reusing
            # better copy can swap a small packet for a large
            # one, so the bytes are re-accounted here.
            self._set_entry(key, {
                **existing,
                "packet": packet_dict,
                "destination": packet.destination,
            }, size)
        else:
            self._set_entry(key, {
                "destination": packet.destination,
                "packet": packet_dict,
                "stored_at": time.time(),
                "attempts": 0,
            }, size)
        if existing is not None and self._is_ttl_only(
                existing, packet_dict, size, old_size):
            # Truly the same packet with more hops left: the entry
            # above is already updated in memory (and its cached
            # bytes dropped by `_set_entry`), and NO save is
            # requested. A better copy is not charged to the
            # origin's rate limit -- an honest mesh delivers them
            # naturally, and charging would block honest origins --
            # so rewriting the whole file for one made up to four
            # full writes per packet, only the first rate-charged,
            # tens of milliseconds of CPU each at the byte cap. The
            # improvement piggybacks on the next real save, which
            # serializes the current entries; a crash before that
            # leaves the old-TTL entry durable -- no mail lost,
            # only the TTL improvement. Inside a batch this does
            # not dirty the scope either. The expiry prune at the
            # top of `add` keeps its own behavior: drops it made
            # request their own save, and had they not been
            # persisted a reload would simply prune them again.
            return True
        self._enforce_caps(protected=key)
        self._request_save()
        return True

    def _is_ttl_only(self, existing, packet_dict, size, old_size) -> bool:
        """True when a replacement changes nothing but the hops
        left: the stored packet dict and the new one equal except
        `ttl` and `ttl_proof`, the encoded size unchanged, and no
        cap eviction in play. Called after `_set_entry`, so the
        queue read here is the post-replacement one; `existing` is
        the entry as it was. An id-reusing copy with a different
        destination, payload or size is never TTL-only, however
        close -- the dicts are compared, not just the size -- and
        a queue over either cap (a state load and add both trim,
        so only a hand-built one) takes the normal evict-and-save
        path rather than leaving an eviction unpersisted."""
        if size != old_size:
            return False
        old = existing["packet"]
        if {k: v for k, v in old.items()
                if k not in ("ttl", "ttl_proof")} != {
                k: v for k, v in packet_dict.items()
                if k not in ("ttl", "ttl_proof")}:
            return False
        return not (len(self._entries) > 1 and (
            len(self._entries) > self.max_packets
            or self._stored_bytes > self.max_bytes))

    def _oldest_first(self) -> list[dict]:
        # Oldest first by `stored_at`, ties in insertion order
        # (the sort is stable), in all four implementations. Dict
        # order alone is not that order: the Kotlin, JavaScript
        # and Rust stores save canonical JSON with sorted keys, so
        # a queue file from one of them lists entries by
        # "origin:packet_id" -- random packet ids, not age -- and
        # a hand-edited file can list them in any order at all.
        # Sorting on read (the queue holds at most a few hundred
        # entries) makes the documented order hold however the
        # entries arrived, while a same-timestamp tie keeps the
        # order they arrived in, exactly as eviction reads it.
        return sorted(
            self._entries.values(), key=lambda entry: entry["stored_at"]
        )

    def pending_for(self, destination: str) -> list[Packet]:
        """Stored packets for a destination, oldest first."""
        self._prune()
        packets = [
            Packet.from_dict(copy.deepcopy(entry["packet"]))
            for entry in self._oldest_first()
            if entry["destination"] == destination
        ]
        return packets

    def all_pending(self) -> list[Packet]:
        """All stored packets (any destination), oldest first."""
        self._prune()
        return [
            Packet.from_dict(copy.deepcopy(e["packet"]))
            for e in self._oldest_first()
        ]

    def _keys_for(self, packet_id: str, origin: str | None) -> list[str]:
        if origin is not None:
            key = f"{origin}:{packet_id}"
            return [key] if key in self._entries else []
        return [
            key for key in self._entries
            if key.rpartition(":")[2] == packet_id
        ]

    def mark_attempt(self, packet_id: str, origin: str | None = None) -> None:
        """Record that we tried to deliver this packet once more.
        With `origin`, only that origin's packet; without, every
        stored packet carrying this id (callers that know the packet
        pass its origin — see `Router.retry_pending`)."""
        keys = self._keys_for(packet_id, origin)
        for key in keys:
            self._entries[key]["attempts"] += 1
            # The one in-place entry mutation: its cached bytes are
            # stale now (every matched key, not just the first --
            # an origin-less call touches each origin reusing the id).
            self._entry_bytes.pop(key, None)
        if keys:
            self._request_save()

    def remove(self, packet_id: str, origin: str | None = None) -> bool:
        """Remove a packet (delivered, or we gave up on it). With
        `origin`, only that origin's packet — delivering one origin's
        packet must not drop another origin's packet that reuses the
        id; without, every stored packet carrying this id."""
        keys = self._keys_for(packet_id, origin)
        for key in keys:
            self._drop_entry(key)
        if keys:
            self._request_save()
            return True
        return False

    @property
    def file_load_cap_bytes(self) -> int:
        """Declared cap on the store file this store will read at
        startup: 4 * `max_bytes` + 1,000,000 + 64 KiB (see
        `store_file_load_cap_bytes`)."""
        return store_file_load_cap_bytes(self.max_bytes)

    @property
    def file_top_entry_cap(self) -> int:
        """Declared cap on the store file's top-level members:
        4 * `max_packets` + 512 (see `store_file_top_entry_cap`)."""
        return store_file_top_entry_cap(self.max_packets)

    @property
    def file_total_entry_cap(self) -> int:
        """Declared cap on the store file's container entries in
        total: 1040 * `max_packets` + 65,536 (see
        `store_file_total_entry_cap`)."""
        return store_file_total_entry_cap(self.max_packets)

    @property
    def stored_bytes(self) -> int:
        """Encoded JSON bytes of the packets currently queued
        (see `_sizes`); may exceed `max_bytes` only when the one
        remaining packet alone does."""
        self._prune()
        return self._stored_bytes

    def __len__(self) -> int:
        self._prune()
        return len(self._entries)

    def __contains__(self, packet_id: str) -> bool:
        return bool(self._keys_for(packet_id, None))

    def contains(self, packet_id: str, origin: str) -> bool:
        """True when the packet from `origin` with this id is stored
        (another origin's packet reusing the id does not count)."""
        return f"{origin}:{packet_id}" in self._entries

    # -- cleanup ---------------------------------------------------------

    def _prune(self) -> None:
        """Discard packets past their expiry."""
        now = time.time()
        expired = [
            pid
            for pid, entry in self._entries.items()
            if now - entry["stored_at"] > self.max_age_seconds
        ]
        for pid in expired:
            self._drop_entry(pid)
        if expired:
            self._request_save()

    def _set_entry(self, key: str, entry: dict, size: int) -> None:
        self._stored_bytes += size - self._sizes.get(key, 0)
        # Deep copy: the caller may still hold the packet whose
        # payload dict `to_dict` shared, and mutating it later
        # must not rewrite the queue (or stale its cached bytes and
        # charged size) behind the store's back.
        self._entries[key] = copy.deepcopy(entry)
        self._sizes[key] = size
        # New or replaced: any cached bytes describe the old entry.
        # The next save serializes this one entry and caches it.
        self._entry_bytes.pop(key, None)

    def _drop_entry(self, key: str) -> None:
        self._stored_bytes -= self._sizes.pop(key)
        del self._entries[key]
        self._entry_bytes.pop(key, None)

    def _enforce_caps(self, protected: str) -> None:
        """Evict oldest first (FIFO by `stored_at`, ties in
        insertion order) until both the count and the byte cap
        hold -- never `protected`, the entry just added or
        replaced (or, on load, the newest), and never the last
        entry: a packet larger than the whole byte cap is kept
        alone rather than the queue refusing the newest mail.
        No per-origin quota: a flood of large packets evicts
        honest queued mail faster than the count cap did, the
        same trust model as before."""
        # Sorted once, stable, so trimming a hand-grown file on
        # load is not quadratic in its entry count.
        candidates = iter(sorted(
            (k for k in self._entries if k != protected),
            key=lambda k: self._entries[k]["stored_at"],
        ))
        while len(self._entries) > 1 and (
            len(self._entries) > self.max_packets
            or self._stored_bytes > self.max_bytes
        ):
            self._drop_entry(next(candidates))
            self.evicted += 1

    def destinations(self) -> Iterable[str]:
        """Destinations with packets awaiting delivery."""
        self._prune()
        return {entry["destination"] for entry in self._entries.values()}
