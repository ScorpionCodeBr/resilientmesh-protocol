"""Signed presence beacons and neighbor discovery (SPEC, section 4.4).

v0.5: before this version, a node only learned about a neighbor when
that neighbor sent it a message — there was no "hello, I'm here" — and
E2EE keys had to be exchanged out of band. Beacons fix both: each node
periodically announces itself, signed, carrying its X25519 public key,
so neighbors discover it and can encrypt messages to it with no manual
step.

Design decisions (read before changing this file):

* **The beacon is a link-layer frame, not a packet.** Like the ACK
  (``rmp/ack.py``), it is a tiny CBOR map of its own — about 170 bytes
  with a short name, so it fits a 200-byte LoRa frame and a 512-byte
  BLE frame. It is NOT routed: a beacon is heard only by nodes in
  direct radio range. A node never retransmits a beacon it received —
  relaying one would lie about who is nearby, and the neighbor table
  would fill with nodes that are hops away. (Keys for distant nodes
  still need out-of-band exchange; see SPEC section 5.3.)
* **Signed, with a counter.** The beacon carries the node's Ed25519
  public key (the ``node_id`` is its SHA-256, as always), its X25519
  public key, a readable name, a monotonically increasing counter, a
  wall-clock timestamp, and an Ed25519 signature over all of it. A
  forged beacon fails the signature; a replayed beacon fails the
  counter check (the counter must strictly increase per node).
* **Rate limiting happens BEFORE verification.** Verifying a signature
  costs CPU; a flood of beacons from one node could keep a node busy
  verifying forever. So a frame arriving less than
  ``MIN_BEACON_GAP_S`` after the previous frame from the same node is
  dropped without verifying. That bounds the verification work per
  sender. It does not stop a Sybil flood (many fake identities) —
  nothing in v0.5 does; see SPEC section 10.
* **Expiry is by silence, on a monotonic clock.** A neighbor stays
  listed while its beacons keep arriving; after
  ``beacon_interval_s * missed_intervals`` (default 30 s * 3 = 90 s)
  of silence it is removed — and its learned X25519 key is removed
  with it, so automatic encryption stops. Wall-clock time is only
  used to reject beacons dated far in the future (clock-skew guard);
  expiry itself never depends on the wall clock jumping.
* **The counter restarts at 1 when the node restarts.** A neighbor
  that still holds the old entry rejects the restarted node's beacons
  (counter went backwards) until that entry expires — at most 90 s
  later. Persisting the counter across restarts is future work.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import cbor2

from rmp import crypto

# CBOR map keys of a beacon frame (see the module docstring).
_BEACON_MARKER = 1
_BEACON_SIGNING_KEY = 2
_BEACON_ENCRYPTION_KEY = 3
_BEACON_COUNTER = 4
_BEACON_TIMESTAMP_US = 5
_BEACON_NAME = 6
_BEACON_SIGNATURE = 7

#: Marker that identifies a beacon frame (a packet has the int ``2`` at
#: key 1, a fragment has ``"RMP-FRAG"``, an ACK has ``"RMP-ACK"`` — a
#: beacon can never be mistaken for any of them).
BEACON_MARKER = "RMP-BEACON"

#: Largest frame a beacon may occupy (the LoRa frame size, SPEC 6.3).
#: A beacon with a short name is ~170 bytes (verified by the tests).
MAX_BEACON_BYTES = 200

#: Longest readable name carried in a beacon. Longer names are
#: truncated on creation — a display name is not worth a frame that
#: no longer fits LoRa.
MAX_BEACON_NAME_LEN = 32

#: Default beacon period: how often a node announces itself.
DEFAULT_BEACON_INTERVAL_S = 30.0

#: How many beacon intervals of silence before a neighbor is
#: considered gone (default: 3 * 30 s = 90 s).
DEFAULT_MISSED_INTERVALS = 3

#: Largest neighbor table. When full, new nodes are ignored (existing
#: neighbors are never evicted to make room for a stranger).
DEFAULT_MAX_NEIGHBORS = 256

#: Minimum time between two beacon frames from the same node. A frame
#: arriving sooner is dropped WITHOUT verifying its signature
#: (anti-flood: signature verification is the expensive part).
DEFAULT_MIN_BEACON_GAP_S = 0.5

#: How far in the future a beacon's timestamp may be (clock-skew
#: guard). A beacon dated further ahead than this is rejected.
MAX_FUTURE_SKEW_S = 300.0

#: How many distinct senders the rate limiter tracks. Bounded so a
#: flood of beacons from many fake identities cannot grow memory
#: without limit (oldest sender forgotten first).
MAX_TRACKED_SENDERS = 1_024


# ---------------------------------------------------------------------------
# Beacon frame: encode / decode / verify
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Beacon:
    """One signed presence announcement from a node."""

    node_id: str  # SHA-256 of the Ed25519 public key, in hex
    signing_pubkey: bytes  # raw Ed25519 public key (32 bytes)
    encryption_pubkey: bytes  # raw X25519 public key (32 bytes)
    counter: int  # strictly increasing per node (starts at 1)
    timestamp_us: int  # wall-clock time, microseconds since the epoch
    name: str  # readable nickname, display only (at most 32 chars)
    signature: bytes  # Ed25519 signature over the fields above (64 bytes)

    # -- creation -------------------------------------------------------

    @classmethod
    def create(
        cls,
        identity,
        counter: int,
        timestamp_us: int | None = None,
        name: str | None = None,
    ) -> "Beacon":
        """Build and sign a beacon for `identity` with this `counter`.

        `counter` must be larger than the counter of the previous
        beacon from this node — the receiver rejects anything else as
        a replay. The name defaults to the identity's name and is
        truncated to ``MAX_BEACON_NAME_LEN`` characters.
        """
        if counter < 1:
            raise ValueError(f"beacon counter must be >= 1, got {counter}")
        display_name = (identity.name if name is None else name)[:MAX_BEACON_NAME_LEN]
        beacon = cls(
            node_id=identity.node_id,
            signing_pubkey=identity.public_key_bytes,
            encryption_pubkey=identity.encryption_public_key_bytes,
            counter=counter,
            timestamp_us=(
                timestamp_us
                if timestamp_us is not None
                else int(time.time() * 1_000_000)
            ),
            name=display_name,
            signature=b"",
        )
        signature = identity.sign(beacon.signing_bytes())
        return cls(
            node_id=beacon.node_id,
            signing_pubkey=beacon.signing_pubkey,
            encryption_pubkey=beacon.encryption_pubkey,
            counter=beacon.counter,
            timestamp_us=beacon.timestamp_us,
            name=beacon.name,
            signature=signature,
        )

    def signing_bytes(self) -> bytes:
        """The bytes the signature covers: the beacon's fields except
        the signature itself, as canonical CBOR (deterministic, so any
        implementation computes the same bytes)."""
        return cbor2.dumps(
            {
                _BEACON_MARKER: BEACON_MARKER,
                _BEACON_SIGNING_KEY: self.signing_pubkey,
                _BEACON_ENCRYPTION_KEY: self.encryption_pubkey,
                _BEACON_COUNTER: self.counter,
                _BEACON_TIMESTAMP_US: self.timestamp_us,
                _BEACON_NAME: self.name,
            },
            canonical=True,
        )

    def verify(self) -> bool:
        """True when this beacon is genuine: the node_id matches the
        signing key, and the signature is valid for these fields."""
        if crypto.node_id_from_public_key(self.signing_pubkey) != self.node_id:
            return False
        try:
            crypto.verify_signature(
                self.signing_pubkey, self.signature, self.signing_bytes()
            )
            return True
        except Exception:
            return False

    # -- encoding -------------------------------------------------------

    def to_bytes(self) -> bytes:
        """Encode the beacon as CBOR bytes for transmission."""
        return cbor2.dumps(
            {
                _BEACON_MARKER: BEACON_MARKER,
                _BEACON_SIGNING_KEY: self.signing_pubkey,
                _BEACON_ENCRYPTION_KEY: self.encryption_pubkey,
                _BEACON_COUNTER: self.counter,
                _BEACON_TIMESTAMP_US: self.timestamp_us,
                _BEACON_NAME: self.name,
                _BEACON_SIGNATURE: self.signature,
            },
            canonical=True,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Beacon":
        """Decode a beacon frame (raises ValueError if malformed).

        This checks structure only — field types, key lengths, counter
        and name bounds. It does NOT verify the signature: call
        ``verify()`` for that, so the caller can tell "malformed" from
        "forged".
        """
        try:
            data = cbor2.loads(raw)
        except Exception as exc:
            raise ValueError(f"beacon is not valid CBOR: {exc}") from exc
        if not isinstance(data, dict) or data.get(_BEACON_MARKER) != BEACON_MARKER:
            raise ValueError("not a beacon")
        try:
            signing_pubkey = data[_BEACON_SIGNING_KEY]
            encryption_pubkey = data[_BEACON_ENCRYPTION_KEY]
            counter = data[_BEACON_COUNTER]
            timestamp_us = data[_BEACON_TIMESTAMP_US]
            name = data[_BEACON_NAME]
            signature = data[_BEACON_SIGNATURE]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"invalid beacon: {exc}") from exc
        if not isinstance(signing_pubkey, bytes) or len(signing_pubkey) != 32:
            raise ValueError("beacon signing key must be 32 raw bytes")
        if not isinstance(encryption_pubkey, bytes) or len(encryption_pubkey) != 32:
            raise ValueError("beacon encryption key must be 32 raw bytes")
        if isinstance(counter, bool) or not isinstance(counter, int) or counter < 1:
            raise ValueError(f"beacon counter out of range: {counter!r}")
        if (
            isinstance(timestamp_us, bool)
            or not isinstance(timestamp_us, int)
            or timestamp_us <= 0
        ):
            raise ValueError(f"beacon timestamp out of range: {timestamp_us!r}")
        if not isinstance(name, str) or len(name) > MAX_BEACON_NAME_LEN:
            raise ValueError("beacon name must be a string of at most "
                             f"{MAX_BEACON_NAME_LEN} characters")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ValueError("beacon signature must be 64 raw bytes")
        return cls(
            node_id=crypto.node_id_from_public_key(signing_pubkey),
            signing_pubkey=signing_pubkey,
            encryption_pubkey=encryption_pubkey,
            counter=counter,
            timestamp_us=timestamp_us,
            name=name,
            signature=signature,
        )


def is_beacon(raw: bytes) -> bool:
    """True if `raw` looks like a beacon frame (never raises).

    JSON packets start with ``{``; CBOR packets, fragments and ACKs
    have a different value at key 1. Anything that fails to decode as
    a beacon is simply not one.
    """
    if not raw or raw[:1] == b"{":
        return False
    try:
        data = cbor2.loads(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_BEACON_MARKER) == BEACON_MARKER


# ---------------------------------------------------------------------------
# Neighbor table: who is nearby, and when they were last heard
# ---------------------------------------------------------------------------

@dataclass
class NeighborInfo:
    """What a node knows about one neighbor discovered by beacon."""

    node_id: str
    encryption_pubkey: bytes  # X25519 key, learned from the beacon
    name: str
    counter: int  # counter of the newest accepted beacon
    timestamp_us: int  # wall-clock timestamp of that beacon
    last_seen: float  # monotonic time of the newest accepted beacon


class NeighborTable:
    """The neighbor table: nodes in direct radio range, with expiry.

    A neighbor is added when its first valid beacon arrives and stays
    listed while its beacons keep arriving. After
    ``beacon_interval_s * missed_intervals`` of silence it is removed
    by ``prune()``. ``clock`` is the monotonic clock (injectable, so
    tests can control time without sleeping).
    """

    def __init__(
        self,
        beacon_interval_s: float = DEFAULT_BEACON_INTERVAL_S,
        missed_intervals: int = DEFAULT_MISSED_INTERVALS,
        max_neighbors: int = DEFAULT_MAX_NEIGHBORS,
        min_beacon_gap_s: float = DEFAULT_MIN_BEACON_GAP_S,
        clock=None,
    ):
        self.beacon_interval_s = beacon_interval_s
        self.missed_intervals = missed_intervals
        self.max_neighbors = max_neighbors
        self.min_beacon_gap_s = min_beacon_gap_s
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._neighbors: dict[str, NeighborInfo] = {}
        # Last arrival time of a beacon frame per sender (for the rate
        # limiter). Updated on EVERY frame, even a dropped one, so a
        # continuous flood keeps being dropped.
        self._last_frame_at: dict[str, float] = {}

    @property
    def expiry_s(self) -> float:
        """Silence after which a neighbor is considered gone."""
        return self.beacon_interval_s * self.missed_intervals

    # -- updates ---------------------------------------------------------

    def update(self, beacon: Beacon, now: float | None = None) -> str:
        """Process a received beacon. Returns one of:

        * ``"accepted"`` — the neighbor was added or refreshed;
        * ``"rate-limited"`` — arrived too soon after the previous
          frame from this node (dropped before verification);
        * ``"bad-signature"`` — forged or tampered beacon;
        * ``"future-timestamp"`` — dated too far in the future;
        * ``"replay"`` — counter not larger than the last accepted one;
        * ``"table-full"`` — unknown node and the table is full.

        A rejected beacon changes nothing except the rate-limiter
        timestamp: it does not refresh the neighbor's last-seen time.
        """
        now = self._clock() if now is None else now
        with self._lock:
            # Rate limit first (before the expensive signature check).
            last_frame = self._last_frame_at.get(beacon.node_id)
            self._last_frame_at[beacon.node_id] = now
            while len(self._last_frame_at) > MAX_TRACKED_SENDERS:
                self._last_frame_at.pop(next(iter(self._last_frame_at)))
            if last_frame is not None and now - last_frame < self.min_beacon_gap_s:
                return "rate-limited"
            if not beacon.verify():
                return "bad-signature"
            # Clock-skew guard: a beacon from the far future is not
            # credible (and would poison the timestamp ordering).
            if beacon.timestamp_us > int(
                (time.time() + MAX_FUTURE_SKEW_S) * 1_000_000
            ):
                return "future-timestamp"
            existing = self._neighbors.get(beacon.node_id)
            if existing is not None and beacon.counter <= existing.counter:
                return "replay"
            if existing is None and len(self._neighbors) >= self.max_neighbors:
                self._prune_locked(now)
                if len(self._neighbors) >= self.max_neighbors:
                    return "table-full"
            self._neighbors[beacon.node_id] = NeighborInfo(
                node_id=beacon.node_id,
                encryption_pubkey=beacon.encryption_pubkey,
                name=beacon.name,
                counter=beacon.counter,
                timestamp_us=beacon.timestamp_us,
                last_seen=now,
            )
            return "accepted"

    # -- expiry ----------------------------------------------------------

    def prune(self, now: float | None = None) -> list[str]:
        """Remove neighbors silent for longer than ``expiry_s``.

        Returns the removed node_ids. Callers (``Node``) use this to
        drop the learned encryption key with the neighbor.
        """
        now = self._clock() if now is None else now
        with self._lock:
            return self._prune_locked(now)

    def remove(self, node_id: str) -> bool:
        """Remove one neighbor immediately (e.g. its key was revoked —
        see ``rmp/rotation.py``). Returns True when it was listed."""
        with self._lock:
            if node_id in self._neighbors:
                del self._neighbors[node_id]
                return True
            return False

    def _prune_locked(self, now: float) -> list[str]:
        expired = [
            node_id
            for node_id, info in self._neighbors.items()
            if now - info.last_seen > self.expiry_s
        ]
        for node_id in expired:
            del self._neighbors[node_id]
        return expired

    # -- lookups ---------------------------------------------------------

    def get(self, node_id: str) -> NeighborInfo | None:
        """The neighbor's info, or None when unknown."""
        with self._lock:
            return self._neighbors.get(node_id)

    def encryption_key(self, node_id: str) -> bytes | None:
        """The neighbor's X25519 public key, or None when unknown."""
        info = self.get(node_id)
        return info.encryption_pubkey if info is not None else None

    def all(self) -> list[NeighborInfo]:
        """All known neighbors (copy)."""
        with self._lock:
            return list(self._neighbors.values())

    def __contains__(self, node_id: str) -> bool:
        with self._lock:
            return node_id in self._neighbors

    def __len__(self) -> int:
        with self._lock:
            return len(self._neighbors)
