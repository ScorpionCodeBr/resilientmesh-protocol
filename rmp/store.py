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
import time
from pathlib import Path
from typing import Iterable

from rmp.packet import Packet

# How long a stored packet stays valid (24h) and how many packets fit
# in storage (a limit against packet floods / local DoS).
DEFAULT_MAX_AGE_SECONDS = 24 * 3600
DEFAULT_MAX_PACKETS = 500


class PacketStore:
    """Queue of packets awaiting retransmission, with JSON persistence.

    Each entry's key is the `packet_id`; the value holds the serialized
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
        if self.path and self.path.exists():
            self._load()

    # -- persistence ----------------------------------------------------

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._entries = data
        except (OSError, ValueError):
            # Corrupted or unreadable file: start empty instead of crashing the node.
            self._entries = {}

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._entries), encoding="utf-8")
        tmp.replace(self.path)  # atomic write: never leaves a half file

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
        packet_id, payload and signature are the same), so replacing
        the payload is safe.
        """
        self._prune()
        existing = self._entries.get(packet.packet_id)
        if existing is not None:
            stored_ttl = Packet.from_dict(existing["packet"]).ttl
            if packet.ttl <= stored_ttl:
                return False
            existing["packet"] = packet.to_dict()
            self._save()
            return True
        if len(self._entries) >= self.max_packets:
            self._evict_oldest()
        self._entries[packet.packet_id] = {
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

    def mark_attempt(self, packet_id: str) -> None:
        """Record that we tried to deliver this packet once more."""
        if packet_id in self._entries:
            self._entries[packet_id]["attempts"] += 1
            self._save()

    def remove(self, packet_id: str) -> bool:
        """Remove a packet (delivered, or we gave up on it)."""
        if packet_id in self._entries:
            del self._entries[packet_id]
            self._save()
            return True
        return False

    def __len__(self) -> int:
        self._prune()
        return len(self._entries)

    def __contains__(self, packet_id: str) -> bool:
        return packet_id in self._entries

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

    def destinations(self) -> Iterable[str]:
        """Destinations with packets awaiting delivery."""
        self._prune()
        return {entry["destination"] for entry in self._entries.values()}
