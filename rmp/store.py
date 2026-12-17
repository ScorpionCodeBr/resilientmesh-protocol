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

import json
import math
import os
import time
from pathlib import Path
from typing import Iterable

from rmp.packet import Packet

# How long a stored packet stays valid (24h) and how many packets fit
# in storage (a limit against packet floods / local DoS).
DEFAULT_MAX_AGE_SECONDS = 24 * 3600
DEFAULT_MAX_PACKETS = 500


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


class PacketStore:
    """Queue of packets awaiting retransmission, with JSON persistence.

    Each entry's key is `origin:packet_id` — a `packet_id` is only
    unique per origin, so keying on the id alone let a packet from
    another origin reusing the id replace (or block) the stored
    genuine one; the value holds the serialized
    packet, the destination, when it was stored and how many attempts
    have been made. The file is rewritten on every change (simple and
    robust for v0.1; high volumes would call for a database).
    """

    def __init__(
        self,
        path: str | Path | None = None,
        max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
        max_packets: int = DEFAULT_MAX_PACKETS,
    ):
        self.path = Path(path) if path else None
        self.max_age_seconds = max_age_seconds
        self.max_packets = max_packets
        self._entries: dict[str, dict] = {}
        # Queued packets evicted to make room (oldest first) since
        # this store was created. Expiry does not count here; the
        # node's `pending_dropped` reads this (mirrors the
        # JavaScript/Rust stores' `evicted`).
        self.evicted = 0
        # The last save failure, if the file could not be written
        # (the in-memory queue still holds the packets; only a
        # restart would lose them). A failure is still raised from
        # the mutating call, as before — but it is also recorded
        # here for the node to surface (`Node.store_error`), as in
        # the Rust store's `last_save_error` / the Kotlin store's
        # `lastSaveError`. Cleared by the next successful save.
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
        if self.path and self.path.exists():
            self._load()

    # -- persistence ----------------------------------------------------

    def _load(self) -> None:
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
        try:
            data = json.loads(text)
        except ValueError as exc:
            # Corrupted file (an empty file counts): quarantine it
            # and start empty instead of crashing the node or
            # letting the next save overwrite the evidence.
            self._quarantine_corrupt(f"corrupt store file: {exc}")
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
            key = f"{packet.origin}:{packet.packet_id}"
            if was_future:
                clamped.add(key)
            else:
                clamped.discard(key)
            self._entries[key] = {
                "destination": packet.destination,
                "packet": packet.to_dict(),
                "stored_at": stored_at,
                "attempts": attempts,
            }
        # The entry cap applies on load too: a hand-grown or
        # flood-written file must not resurrect an unbounded
        # queue. Keep the newest by `stored_at` (ties keep the
        # later-inserted entry); cap evictions count in
        # `evicted`, like evictions to make room in `add`.
        excess = len(self._entries) - self.max_packets
        if excess > 0:
            by_age = sorted(
                self._entries,
                key=lambda k: self._entries[k]["stored_at"],
            )
            for key in by_age[:excess]:
                del self._entries[key]
            self.evicted += excess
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
            try:
                self._save()
            except OSError:
                pass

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

    def _save(self) -> None:
        if not self.path:
            return
        if self._foreign_file:
            self.last_save_error = "store file looks like a PEM identity file, not a queue — refusing to touch it; point the store at its own file"
            raise OSError(self.last_save_error)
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
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps(self._entries))
                os.replace(tmp_name, self.path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError as exc:
            self.last_save_error = str(exc)
            raise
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
        if existing is not None:
            stored_ttl = Packet.from_dict(existing["packet"]).ttl
            if packet.ttl <= stored_ttl:
                return False
            existing["packet"] = packet.to_dict()
            existing["destination"] = packet.destination
            self._save()
            return True
        if len(self._entries) >= self.max_packets:
            self._evict_oldest()
        self._entries[key] = {
            "destination": packet.destination,
            "packet": packet.to_dict(),
            "stored_at": time.time(),
            "attempts": 0,
        }
        self._save()
        return True

    def pending_for(self, destination: str) -> list[Packet]:
        """Stored packets for a destination, oldest first."""
        self._prune()
        packets = [
            Packet.from_dict(entry["packet"])
            for entry in self._entries.values()
            if entry["destination"] == destination
        ]
        return packets

    def all_pending(self) -> list[Packet]:
        """All stored packets (any destination)."""
        self._prune()
        return [Packet.from_dict(e["packet"]) for e in self._entries.values()]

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
        if keys:
            self._save()

    def remove(self, packet_id: str, origin: str | None = None) -> bool:
        """Remove a packet (delivered, or we gave up on it). With
        `origin`, only that origin's packet — delivering one origin's
        packet must not drop another origin's packet that reuses the
        id; without, every stored packet carrying this id."""
        keys = self._keys_for(packet_id, origin)
        for key in keys:
            del self._entries[key]
        if keys:
            self._save()
            return True
        return False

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
            del self._entries[pid]
        if expired:
            self._save()

    def _evict_oldest(self) -> None:
        """Discard the oldest packet to make room (FIFO policy)."""
        if not self._entries:
            return
        oldest = min(self._entries, key=lambda pid: self._entries[pid]["stored_at"])
        del self._entries[oldest]
        self.evicted += 1

    def destinations(self) -> Iterable[str]:
        """Destinations with packets awaiting delivery."""
        self._prune()
        return {entry["destination"] for entry in self._entries.values()}
