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
* **Rate limiting is measured from the last ACCEPTED beacon.** A
  frame arriving less than ``MIN_BEACON_GAP_S`` after the last
  accepted beacon from the same node is dropped without verifying,
  which bounds how often one identity can make this node accept (and
  verify) beacons. The clock is only ever advanced by an accepted
  beacon — never by a frame that merely claims the node_id. The
  earlier rule timestamped every frame before verification, so a
  flood of forged beacons naming a victim (its public key is public)
  kept renewing the victim's rate-limit window and every genuine
  beacon landed inside it: discovery of that neighbor was suppressed
  for as long as the flood lasted, and the entry expired. A forged
  frame now changes nothing; it costs one verification, like any
  invalid packet (SPEC section 10). It does not stop a Sybil flood
  (many fake identities) — nothing in v0.5 does.
* **Expiry is by silence, on a monotonic clock.** A neighbor stays
  listed while its beacons keep arriving; after
  ``beacon_interval_s * missed_intervals`` (default 30 s * 3 = 90 s)
  of silence it is removed — and its learned X25519 key is removed
  with it, so automatic encryption stops. Wall-clock time is only
  used to reject beacons dated far in the future or far in the past
  (clock-skew / stale-presence guard: presence means *now*, so an
  old beacon proves nothing about who is in range now); expiry
  itself never depends on the wall clock jumping.
* **The counter restarts at 1 when the node restarts.** The signed
  timestamp tells that apart from a replay: a beacon whose counter
  went backwards but whose timestamp is newer than the last accepted
  beacon's was signed after it, so it is accepted as the same node
  announcing a new incarnation (and the link-quality window starts
  fresh). A replayed frame carries its original, older timestamp and
  is still rejected. Only a restart whose clock also went backwards
  waits for the old entry to expire — at most 90 s later.
* **Beacons measure link quality (v0.7, ETX-like).** The counter is
  strictly increasing, so a gap between two accepted beacons means
  beacons were lost on that link. The neighbor table keeps the
  reception of the last ``LINK_QUALITY_WINDOW`` expected beacons per
  neighbor (``NeighborTable.link_quality``) and the router turns the
  ratio into a link cost (``rmp/routing.py``): a link that delivers
  half its beacons costs twice a perfect one, so routes prefer clean
  paths over lossy shortcuts. No frame changes: the counter was
  already in the beacon. A beacon dropped by this node's own rate
  limiter still counts as missed — in practice beacons arrive 30 s
  apart and the 0.5 s gap never triggers for a legitimate neighbor.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field

import cbor2

from rmp import crypto
from rmp.cborframe import (
    MAX_WIRE_COUNTER,
    has_exact_keys,
    loads_frame,
    wire_counter_in_range,
)
from rmp.limits import error_repr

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

#: Default neighbor expiry: silence after which a neighbor is
#: considered gone (3 missed 30 s beacon rounds). The node option
#: `neighbor_expiry_s` overrides it directly, as `neighborExpiryMs`
#: / `neighbor_expiry_ms` do in the other nodes.
DEFAULT_NEIGHBOR_EXPIRY_S = DEFAULT_BEACON_INTERVAL_S * DEFAULT_MISSED_INTERVALS

#: Largest neighbor table. When full, new nodes are ignored (existing
#: neighbors are never evicted to make room for a stranger).
DEFAULT_MAX_NEIGHBORS = 256

#: Minimum time between two ACCEPTED beacons from the same node. A
#: frame arriving sooner after the last accepted one is dropped
#: WITHOUT verifying its signature. Only an accepted beacon advances
#: this clock: timestamping unverified frames let forged beacons
#: naming a victim suppress the victim's genuine beacons.
DEFAULT_MIN_BEACON_GAP_S = 0.5

#: How far in the future a beacon's timestamp may be (clock-skew
#: guard). A beacon dated further ahead than this is rejected.
MAX_FUTURE_SKEW_S = 300.0

#: How old a beacon's timestamp may be. A beacon dated further in
#: the past than this is rejected as stale: presence means *now*,
#: so an old frame (a replay, or a sender whose clock is far
#: behind) proves nothing about who is in range now.
MAX_PAST_SKEW_S = 300.0

#: How many distinct senders the rate limiter tracks. Bounded so a
#: flood of beacons from many fake identities cannot grow memory
#: without limit (oldest sender forgotten first).
MAX_TRACKED_SENDERS = 1_024

#: How many beacons a node was expected to send the link-quality
#: window covers (see ``NeighborTable.link_quality``): a node that
#: received 1 of the last 16 expected beacons measures a reception
#: ratio of 1/16 — the worst the window can report. 16 beacons is 8
#: minutes at the default 30 s interval: long enough to be a real
#: measurement, short enough to notice a link that degrades.
LINK_QUALITY_WINDOW = 16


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
        if not wire_counter_in_range(counter):
            raise ValueError(
                f"beacon counter must be in 1..{MAX_WIRE_COUNTER}, "
                f"got {counter!r}"
            )
        display_name = (identity.name if name is None else name)[:MAX_BEACON_NAME_LEN]
        ts_us = (
            timestamp_us
            if timestamp_us is not None
            else int(time.time() * 1_000_000)
        )
        # The character cap alone does not bound the frame: a
        # 32-character multibyte name encodes far past the
        # 200-byte LoRa budget (SPEC 6.3), and a receiver must
        # reject such a beacon. Shorten by whole characters until
        # the encoded frame fits; the signature placeholder has
        # the real signature's length, so the size is exact.
        while display_name and len(
            cls(
                node_id=identity.node_id,
                signing_pubkey=identity.public_key_bytes,
                encryption_pubkey=identity.encryption_public_key_bytes,
                counter=counter,
                timestamp_us=ts_us,
                name=display_name,
                signature=b"\x00" * 64,
            ).to_bytes()
        ) > MAX_BEACON_BYTES:
            display_name = display_name[:-1]
        beacon = cls(
            node_id=identity.node_id,
            signing_pubkey=identity.public_key_bytes,
            encryption_pubkey=identity.encryption_public_key_bytes,
            counter=counter,
            timestamp_us=ts_us,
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
        """Encode the beacon as CBOR bytes for transmission.

        Refuses a counter outside 1..MAX_WIRE_COUNTER, so a beacon
        assembled directly instead of through ``create`` cannot put
        a frame on the wire that every conforming peer rejects."""
        if not wire_counter_in_range(self.counter):
            raise ValueError(
                f"beacon counter out of range: {self.counter!r}"
            )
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
        if len(raw) > MAX_BEACON_BYTES:
            raise ValueError(
                f"beacon frame over {MAX_BEACON_BYTES} bytes: {len(raw)}"
            )
        try:
            data = loads_frame(raw)
        except Exception as exc:
            raise ValueError(f"beacon is not valid CBOR: {exc}") from exc
        if not isinstance(data, dict) or data.get(_BEACON_MARKER) != BEACON_MARKER:
            raise ValueError("not a beacon")
        if not has_exact_keys(data, range(1, 8)):
            raise ValueError("beacon must carry exactly keys 1..7")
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
        if not wire_counter_in_range(counter):
            raise ValueError(
                f"beacon counter out of range: {error_repr(counter)}"
            )
        if (
            isinstance(timestamp_us, bool)
            or not isinstance(timestamp_us, int)
            or timestamp_us <= 0
        ):
            raise ValueError(
                f"beacon timestamp out of range: {error_repr(timestamp_us)}"
            )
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
    if not raw or len(raw) > MAX_BEACON_BYTES or raw[:1] == b"{":
        return False
    try:
        data = loads_frame(raw)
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
    # Reception of the last LINK_QUALITY_WINDOW beacons this neighbor
    # was expected to send (True = received, False = missed, oldest
    # first): the link-quality measurement (see
    # ``NeighborTable.link_quality``). Carried over on every accepted
    # beacon; a fresh neighbor starts with one received beacon.
    reception: deque = field(default_factory=lambda: deque([True], maxlen=LINK_QUALITY_WINDOW))


class NeighborTable:
    """The neighbor table: nodes in direct radio range, with expiry.

    A neighbor is added when its first valid beacon arrives and stays
    listed while its beacons keep arriving. After
    ``beacon_interval_s * missed_intervals`` of silence it is removed
    by ``prune()`` — or after ``expiry_s`` of silence when that
    explicit override is given (the node's `neighbor_expiry_s`
    option; it wins over the interval product, so a deployment can
    state the horizon directly instead of factoring it into an
    interval and a miss count). ``clock`` is the monotonic clock
    (injectable, so tests can control time without sleeping).
    """

    def __init__(
        self,
        beacon_interval_s: float = DEFAULT_BEACON_INTERVAL_S,
        missed_intervals: int = DEFAULT_MISSED_INTERVALS,
        max_neighbors: int = DEFAULT_MAX_NEIGHBORS,
        min_beacon_gap_s: float = DEFAULT_MIN_BEACON_GAP_S,
        clock=None,
        expiry_s: float | None = None,
    ):
        if expiry_s is not None and (
            isinstance(expiry_s, bool)
            or not isinstance(expiry_s, (int, float))
            or not expiry_s > 0
        ):
            raise ValueError(f"expiry_s must be > 0, got {expiry_s!r}")
        self._expiry_s = expiry_s
        self.beacon_interval_s = beacon_interval_s
        self.missed_intervals = missed_intervals
        self.max_neighbors = max_neighbors
        self.min_beacon_gap_s = min_beacon_gap_s
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._neighbors: dict[str, NeighborInfo] = {}
        # Arrival time of the last ACCEPTED beacon per sender (for
        # the rate limiter). Only an accepted beacon writes here: a
        # forged, replayed, future-dated, stale or table-full frame
        # must not renew the claimed sender's rate-limit window, or
        # a flood of forgeries naming a victim would suppress its
        # genuine
        # beacons (the node_id in a frame is unauthenticated until
        # the signature verifies).
        self._last_accepted_at: dict[str, float] = {}

    @property
    def expiry_s(self) -> float:
        """Silence after which a neighbor is considered gone: the
        explicit `expiry_s` override when given, else
        ``beacon_interval_s * missed_intervals``."""
        if self._expiry_s is not None:
            return self._expiry_s
        return self.beacon_interval_s * self.missed_intervals

    def now(self) -> float:
        """The table's monotonic clock (injectable in tests).

        `Node` timestamps packet-heard neighbors on this same clock,
        so one prune judges beacon silence and packet silence in the
        same time base."""
        return self._clock()

    # -- updates ---------------------------------------------------------

    def update(self, beacon: Beacon, now: float | None = None) -> str:
        """Process a received beacon. Returns one of:

        * ``"accepted"`` — the neighbor was added or refreshed;
        * ``"rate-limited"`` — arrived too soon after the previous
          frame from this node (dropped before verification);
        * ``"bad-signature"`` — forged or tampered beacon;
        * ``"future-timestamp"`` — dated too far in the future;
        * ``"stale-timestamp"`` — dated too far in the past
          (presence means now; an old frame proves nothing about
          who is in range now);
        * ``"replay"`` — signed before the last accepted beacon
          (whatever its counter), or counter not larger than the
          last accepted one and not a restart either (a lower
          counter with a newer signed timestamp is a restarted
          node, accepted);
        * ``"table-full"`` — unknown node and the table is full;
        * ``"counter-out-of-range"`` — the counter is outside
          1..MAX_WIRE_COUNTER (the decoder already rejects such a
          frame whole; this keeps a directly assembled beacon from
          entering the table either);
        * ``"name-too-long"`` — the name is not a string of at most
          MAX_BEACON_NAME_LEN characters, counted as the wire
          decoder counts (``len(name)``). The decoder already
          rejects such a frame whole, and ``Beacon.create``
          truncates; this keeps a directly assembled beacon from
          entering the table with a name no wire frame could carry.

        A rejected beacon changes nothing: it does not refresh the
        neighbor's last-seen time, and it does not advance the
        rate-limiter clock either — only an accepted beacon does, so
        forged frames naming a victim cannot suppress its genuine
        beacons.
        """
        now = self._clock() if now is None else now
        with self._lock:
            if not wire_counter_in_range(beacon.counter):
                return "counter-out-of-range"
            # Before the rate limit and the signature check, like
            # the counter: a name no decoder would accept must not
            # cost a verification, create or refresh a neighbor, or
            # advance the rate-limiter clock. Exactly
            # MAX_BEACON_NAME_LEN characters is accepted.
            if (
                not isinstance(beacon.name, str)
                or len(beacon.name) > MAX_BEACON_NAME_LEN
            ):
                return "name-too-long"
            # Rate limit first (before the expensive signature
            # check), measured from the last ACCEPTED beacon of the
            # claimed sender. Nothing is written here: writing the
            # arrival time of an unverified frame let a forged-beacon
            # flood naming a victim keep renewing the victim's
            # window, so genuine beacons were rate-limited for as
            # long as the flood lasted.
            last_accepted = self._last_accepted_at.get(beacon.node_id)
            if (
                last_accepted is not None
                and now - last_accepted < self.min_beacon_gap_s
            ):
                return "rate-limited"
            if not beacon.verify():
                return "bad-signature"
            # Clock-skew guard: a beacon from the far future is not
            # credible (and would poison the timestamp ordering),
            # and one from the far past proves nothing about who is
            # in range now — presence means now, so a stale frame
            # (a replay, or a sender whose clock is far behind)
            # must not create or refresh a neighbor. Exactly at
            # either 300 s bound is accepted; strictly beyond is
            # rejected. One wall-clock reading judges both bounds.
            wall_now = time.time()
            if beacon.timestamp_us > int(
                (wall_now + MAX_FUTURE_SKEW_S) * 1_000_000
            ):
                return "future-timestamp"
            if beacon.timestamp_us < int(
                (wall_now - MAX_PAST_SKEW_S) * 1_000_000
            ):
                return "stale-timestamp"
            existing = self._neighbors.get(beacon.node_id)
            # The signed timestamp never goes backwards for a known
            # neighbor, whatever the counter says. Without this,
            # two captured frames from two incarnations ping-ponged
            # a ghost neighbor alive far beyond expiry inside the
            # skew window: the old frame (counter 100, older
            # timestamp) won on its larger counter, then the
            # post-restart frame (counter 1, newer timestamp) won
            # back as a "restart", each refreshing last-seen. An
            # EQUAL timestamp stays allowed, so a growing counter
            # signed in the same microsecond still counts. Honest
            # limits: a genuine clock that moved backwards waits
            # for the entry to expire, exactly like a restart whose
            # clock went backwards; and a frame held and delivered
            # once inside the 300 s skew window, when no entry for
            # the node exists, is still accepted — this rule stops
            # replays against a known entry, it does not prove a
            # first delivery was sent now.
            if (
                existing is not None
                and beacon.timestamp_us < existing.timestamp_us
            ):
                return "replay"
            # A restarted node resets its counter to 1 (the counter is
            # in memory; the identity persists). Its first beacons
            # would read as replays until the old entry expires —
            # up to 90 s in which the neighbor list shows a stale
            # entry, then drops it, then rediscovers it. The signed
            # timestamp tells a restart from a replay: a beacon with
            # a lower counter but a NEWER timestamp than the last
            # accepted one was signed after it, so it is the same
            # node announcing a new incarnation, not an old frame
            # being replayed (a replay carries its original, older
            # timestamp and is still rejected; the future-timestamp
            # guard above bounds how far ahead a signed timestamp
            # can be). An equal counter is never a restart — the
            # restarted sequence passes below the old counter first.
            restarted = (
                existing is not None
                and beacon.counter < existing.counter
                and beacon.timestamp_us > existing.timestamp_us
            )
            if (
                existing is not None
                and beacon.counter <= existing.counter
                and not restarted
            ):
                return "replay"
            if existing is None and len(self._neighbors) >= self.max_neighbors:
                self._prune_locked(now)
                if len(self._neighbors) >= self.max_neighbors:
                    return "table-full"
            # Link-quality measurement: the counter gap since the last
            # accepted beacon is the beacons this link lost. The
            # window keeps the last LINK_QUALITY_WINDOW expected
            # beacons (missed ones first, then this one received); a
            # huge gap (the neighbor was silent for a long time) only
            # fills the window once — older misses fell off it anyway.
            if existing is not None and not restarted:
                reception = deque(existing.reception, maxlen=LINK_QUALITY_WINDOW)
                missed = beacon.counter - existing.counter - 1
                for _ in range(min(missed, LINK_QUALITY_WINDOW)):
                    reception.append(False)
                reception.append(True)
            else:
                # A new neighbor — or a restarted one: the old
                # incarnation's misses say nothing about this link
                # now, so the window starts fresh either way.
                reception = deque([True], maxlen=LINK_QUALITY_WINDOW)
            # Accepted: this beacon — and only an accepted one —
            # advances the rate-limiter clock. Refreshing moves the
            # entry to the newest place, so the cap forgets the
            # longest-silent sender first.
            self._last_accepted_at.pop(beacon.node_id, None)
            self._last_accepted_at[beacon.node_id] = now
            while len(self._last_accepted_at) > MAX_TRACKED_SENDERS:
                self._last_accepted_at.pop(
                    next(iter(self._last_accepted_at))
                )
            self._neighbors[beacon.node_id] = NeighborInfo(
                node_id=beacon.node_id,
                encryption_pubkey=beacon.encryption_pubkey,
                name=beacon.name,
                counter=beacon.counter,
                timestamp_us=beacon.timestamp_us,
                last_seen=now,
                reception=reception,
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

    def link_quality(self, node_id: str) -> float | None:
        """The fraction of `node_id`'s beacons received over the last
        ``LINK_QUALITY_WINDOW`` expected beacons (1.0 = every beacon
        arrived, 0.0625 = 1 of the last 16 did), or None when the
        neighbor is unknown.

        This is the ETX-like link-quality measurement (v0.7): the
        beacon counter is strictly increasing, so a gap between two
        accepted beacons means beacons were lost on that link — no
        extra traffic is needed to measure it. A fresh neighbor
        measures 1.0 (one beacon received, none missed yet): a new
        link is assumed good until proven otherwise, exactly as Babel
        assumes. The window starts at the first beacon received, so
        beacons lost before the neighbor was discovered are invisible
        and the ratio can overstate a bad link at first; the estimate
        converges as the window fills, and routes are re-costed on
        every refresh (see ``rmp/routing.py``), so a route learned
        too cheaply is corrected within a few advertisement rounds.
        """
        with self._lock:
            info = self._neighbors.get(node_id)
            if info is None or not info.reception:
                return None
            return sum(info.reception) / len(info.reception)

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
