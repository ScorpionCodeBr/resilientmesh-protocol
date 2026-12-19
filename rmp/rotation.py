"""Key rotation and revocation (SPEC, section 4.6).

v0.7: a node's identity is its Ed25519 key, and the `node_id` is the
hash of that key — so a node cannot "change its key" and stay the
same address. Two things follow from that, and this module is both:

* **Rotation.** A node that wants a fresh key (periodic hygiene, or a
  key it no longer trusts) generates a new key pair and announces
  "old key X is now key Y", signed with the OLD key. Anyone who sees
  the announcement can verify it — the old key is public, the
  signature proves the old owner authorized the move — and from then
  on the new key is the same node under a new address. The
  announcement also carries the new X25519 encryption key, so peers
  encrypt to the new key immediately instead of waiting for the next
  beacon. Three keys plus a signature is what the frame costs: 197
  bytes — it fits a 200-byte LoRa frame, with 3 bytes to spare
  (verified by the tests). That margin is thin on purpose: any future
  field in the frame must shrink something else first.
* **Revocation.** A key that must stop working — compromised, lost,
  or retired — is revoked by a signed statement. Two signers count:
  the key itself (self-revocation: the owner still holds the key and
  kills it before an attacker can use it) or a trusted official key
  (an authority revoking a node or an official key). A revocation is
  permanent: a revoked `node_id` never comes back, and a rotation
  announced by a revoked key is refused — revocation cannot be
  escaped by rotating away from it.

Both are **link-layer frames, not packets** — small CBOR maps of
their own, like the ACK (`rmp/ack.py`) and the beacon
(`rmp/presence.py`). And unlike beacons, they are **flooded**: a
rotation or revocation is only useful if the whole mesh learns it,
so every node forwards a new frame once (deduplicated, TTL 5), like
an ACK. A node that never hears a rotation keeps using the old
address — and that still works, because the rotated node keeps its
old address as an alias (see `Node.rotate_identity`): packets
addressed to the old `node_id` are still delivered.

Design decisions (read before changing this file):

* **First valid announcement wins.** For one old key there is exactly
  one legitimate rotation: the owner signs it once. A second, different
  announcement for the same old key is ignored — an attacker who stole
  the old key could otherwise rotate the identity to themselves, but
  so could the owner; the race is decided by arrival order, and the
  honest defense is to revoke a stolen key, not to out-rotate the
  thief. (See SPEC section 10.)
* **Revocation is checked before routing.** A packet whose origin is
  revoked is dropped on arrival — not delivered, not relayed, not
  stored. Beacons from a revoked node are ignored the same way. The
  check happens in `Node`, not in `Router`: the router does not know
  about keys. One honest gap: fragments carry no origin (see
  `rmp/fragment.py`), so a revoked node's fragments still cost
  reassembly slots until the reassembled packet is dropped — bounded
  by the existing reassembly caps (SPEC section 6.5).
* **Local revocation is a local decision.** `KeyRegistry.revoke_local`
  blocks a `node_id` on this node only, with no signature and no
  broadcast — the equivalent of blocking a contact. It is how a user
  stops hearing from a node they distrust without needing anyone
  else's signature.
* **Bounded memory.** At most 1,024 rotations and 1,024 revocations
  are kept; when full, the oldest entry is forgotten first. Forgetting
  a rotation only means "resolve stops here": packets addressed to the
  old id still reach the node through its alias, and the new id keeps
  working. Forgetting a revocation is worse — the node would accept
  the revoked key again — but 1,024 entries is far above any
  realistic revocation count in a mesh, and the alternative (unbounded
  growth) is a DoS vector of its own.
* **Timestamps are a skew guard, not an expiry.** A rotation or
  revocation dated more than 5 minutes in the future is rejected
  (same guard as beacons). Old announcements stay valid: they travel
  by store-and-forward and can legitimately arrive late.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import cbor2

from rmp import crypto
from rmp.cborframe import has_exact_keys, loads_frame
from rmp.limits import error_repr

# CBOR map keys of a rotation frame (see the module docstring).
_ROT_MARKER = 1
_ROT_OLD_PUBKEY = 2
_ROT_NEW_PUBKEY = 3
_ROT_NEW_ENC_PUBKEY = 4
_ROT_TIMESTAMP_US = 5
_ROT_TTL = 6
_ROT_SIGNATURE = 7

#: Marker that identifies a rotation frame (a packet has the int ``2``
#: at key 1, a fragment has ``"RMP-FRAG"``, an ACK has ``"RMP-ACK"``,
#: a beacon has ``"RMP-BEACON"`` — a rotation can never be mistaken
#: for any of them).
ROTATION_MARKER = "RMP-ROTATE"

#: Largest frame a rotation announcement may occupy (the LoRa frame
#: size, SPEC 6.3). A rotation is 197 bytes (verified by the tests).
MAX_ROTATION_BYTES = 200

# CBOR map keys of a revocation frame (see the module docstring).
_REV_MARKER = 1
_REV_PUBKEY = 2
_REV_REVOKER_PUBKEY = 3
_REV_REASON = 4
_REV_TIMESTAMP_US = 5
_REV_TTL = 6
_REV_SIGNATURE = 7

#: Marker that identifies a revocation frame.
REVOCATION_MARKER = "RMP-REVOKE"

#: Largest frame a revocation may occupy (the LoRa frame size, SPEC
#: 6.3). A revocation with a short reason is 175 bytes (verified by
#: the tests).
MAX_REVOCATION_BYTES = 200

#: Longest revocation reason, in characters. A reason is a short label
#: ("compromised", "lost", "retired") — not a paragraph.
MAX_REASON_LEN = 32

#: How far in the future a rotation/revocation timestamp may be
#: (clock-skew guard, same as beacons). Older frames stay valid:
#: they can legitimately arrive late via store-and-forward.
MAX_FUTURE_SKEW_S = 300.0

#: Maximum hops a rotation/revocation frame travels (same bound as
#: packet TTL and ACK TTL).
MAX_KEY_FRAME_TTL = 5

#: How many rotations and revocations the registry keeps. Bounded so
#: a flood of frames cannot grow memory without limit (oldest entry
#: forgotten first).
DEFAULT_MAX_ROTATIONS = 1_024
DEFAULT_MAX_REVOCATIONS = 1_024

#: How many hops of rotation the resolver follows before giving up
#: (a cycle or an absurd chain resolves to the last id reached).
MAX_RESOLVE_HOPS = 16


# ---------------------------------------------------------------------------
# Rotation announcement: "old key X is now key Y"
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RotationAnnouncement:
    """One signed key rotation, from an old Ed25519 key to a new one.

    Signed with the OLD key: only the current owner of the identity
    can announce its move. `new_pubkey` is the new Ed25519 public key
    (32 bytes) and `new_enc_pubkey` is the new X25519 public key
    (32 bytes), so peers encrypt to the new key immediately.
    """

    old_pubkey: bytes  # raw Ed25519 public key being retired (32 bytes)
    new_pubkey: bytes  # raw Ed25519 public key taking over (32 bytes)
    new_enc_pubkey: bytes  # raw X25519 public key taking over (32 bytes)
    timestamp_us: int  # wall-clock time, microseconds since the epoch
    ttl: int = MAX_KEY_FRAME_TTL  # remaining hops (decreased on forward)
    signature: bytes = b""  # Ed25519 signature by the OLD key (64 bytes)

    # -- creation -------------------------------------------------------

    @classmethod
    def create(
        cls,
        old_identity,
        new_identity,
        timestamp_us: int | None = None,
    ) -> "RotationAnnouncement":
        """Build and sign a rotation from `old_identity` to `new_identity`.

        `old_identity` is the identity being retired (its signing key
        signs the announcement); `new_identity` is the replacement
        (its Ed25519 and X25519 public keys are announced). Rotating
        to the same key is refused — it is not a rotation.
        """
        new_pubkey = new_identity.public_key_bytes
        if new_pubkey == old_identity.public_key_bytes:
            raise ValueError("rotation to the same key is not a rotation")
        announcement = cls(
            old_pubkey=old_identity.public_key_bytes,
            new_pubkey=new_pubkey,
            new_enc_pubkey=new_identity.encryption_public_key_bytes,
            timestamp_us=(
                timestamp_us
                if timestamp_us is not None
                else int(time.time() * 1_000_000)
            ),
        )
        signature = old_identity.sign(announcement.signing_bytes())
        return cls(
            old_pubkey=announcement.old_pubkey,
            new_pubkey=announcement.new_pubkey,
            new_enc_pubkey=announcement.new_enc_pubkey,
            timestamp_us=announcement.timestamp_us,
            ttl=announcement.ttl,
            signature=signature,
        )

    # -- identifiers ----------------------------------------------------

    @property
    def old_node_id(self) -> str:
        """The node_id being retired (SHA-256 of the old public key)."""
        return crypto.node_id_from_public_key(self.old_pubkey)

    @property
    def new_node_id(self) -> str:
        """The node_id taking over (SHA-256 of the new public key)."""
        return crypto.node_id_from_public_key(self.new_pubkey)

    # -- signing --------------------------------------------------------

    def signing_bytes(self) -> bytes:
        """The bytes the signature covers: marker, all three keys and
        the timestamp, as canonical CBOR (deterministic, so any
        implementation computes the same bytes). The TTL is NOT
        covered — forwarders decrease it in transit."""
        return cbor2.dumps(
            {
                _ROT_MARKER: ROTATION_MARKER,
                _ROT_OLD_PUBKEY: self.old_pubkey,
                _ROT_NEW_PUBKEY: self.new_pubkey,
                _ROT_NEW_ENC_PUBKEY: self.new_enc_pubkey,
                _ROT_TIMESTAMP_US: self.timestamp_us,
            },
            canonical=True,
        )

    def verify(self) -> bool:
        """True when this rotation is genuine: the new key differs
        from the old one, and the Ed25519 signature (by the OLD key)
        is valid for these fields. Never raises — a bad rotation is
        simply not trusted."""
        if len(self.old_pubkey) != 32 or len(self.new_pubkey) != 32:
            return False
        if len(self.new_enc_pubkey) != 32:
            return False
        if len(self.signature) != 64:
            return False
        if self.new_pubkey == self.old_pubkey:
            return False
        try:
            crypto.verify_signature(
                self.old_pubkey, self.signature, self.signing_bytes()
            )
            return True
        except Exception:
            return False

    def forwarded(self) -> "RotationAnnouncement":
        """Copy with TTL decreased by 1, ready to forward.

        The signature is preserved: it does not cover the TTL, so a
        forwarder decreases it without invalidating the signature.
        """
        return RotationAnnouncement(
            old_pubkey=self.old_pubkey,
            new_pubkey=self.new_pubkey,
            new_enc_pubkey=self.new_enc_pubkey,
            timestamp_us=self.timestamp_us,
            ttl=self.ttl - 1,
            signature=self.signature,
        )

    # -- encoding -------------------------------------------------------

    def to_bytes(self) -> bytes:
        """Encode the rotation as CBOR bytes for transmission."""
        return cbor2.dumps(
            {
                _ROT_MARKER: ROTATION_MARKER,
                _ROT_OLD_PUBKEY: self.old_pubkey,
                _ROT_NEW_PUBKEY: self.new_pubkey,
                _ROT_NEW_ENC_PUBKEY: self.new_enc_pubkey,
                _ROT_TIMESTAMP_US: self.timestamp_us,
                _ROT_TTL: self.ttl,
                _ROT_SIGNATURE: self.signature,
            },
            canonical=True,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "RotationAnnouncement":
        """Decode a rotation frame (raises ValueError if malformed).

        This checks structure only — field types, key lengths and TTL
        bounds. It does NOT verify the signature: call ``verify()``
        for that, so the caller can tell "malformed" from "forged".
        """
        if len(raw) > MAX_ROTATION_BYTES:
            raise ValueError(
                f"rotation frame over {MAX_ROTATION_BYTES} bytes: {len(raw)}"
            )
        try:
            data = loads_frame(raw)
        except Exception as exc:
            raise ValueError(f"rotation is not valid CBOR: {exc}") from exc
        if not isinstance(data, dict) or data.get(_ROT_MARKER) != ROTATION_MARKER:
            raise ValueError("not a rotation")
        if not has_exact_keys(data, range(1, 8)):
            raise ValueError("rotation must carry exactly keys 1..7")
        try:
            old_pubkey = data[_ROT_OLD_PUBKEY]
            new_pubkey = data[_ROT_NEW_PUBKEY]
            new_enc_pubkey = data[_ROT_NEW_ENC_PUBKEY]
            timestamp_us = data[_ROT_TIMESTAMP_US]
            ttl = data[_ROT_TTL]
            signature = data[_ROT_SIGNATURE]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"invalid rotation: {exc}") from exc
        if not isinstance(old_pubkey, bytes) or len(old_pubkey) != 32:
            raise ValueError("rotation old key must be 32 raw bytes")
        if not isinstance(new_pubkey, bytes) or len(new_pubkey) != 32:
            raise ValueError("rotation new key must be 32 raw bytes")
        if not isinstance(new_enc_pubkey, bytes) or len(new_enc_pubkey) != 32:
            raise ValueError("rotation new encryption key must be 32 raw bytes")
        if (
            isinstance(timestamp_us, bool)
            or not isinstance(timestamp_us, int)
            or timestamp_us <= 0
        ):
            raise ValueError(
                f"rotation timestamp out of range: {error_repr(timestamp_us)}"
            )
        if isinstance(ttl, bool) or not isinstance(ttl, int):
            raise ValueError(f"rotation TTL out of range: {error_repr(ttl)}")
        if ttl < 0 or ttl > MAX_KEY_FRAME_TTL:
            raise ValueError(f"rotation TTL out of range: {ttl}")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ValueError("rotation signature must be 64 raw bytes")
        return cls(
            old_pubkey=old_pubkey,
            new_pubkey=new_pubkey,
            new_enc_pubkey=new_enc_pubkey,
            timestamp_us=timestamp_us,
            ttl=ttl,
            signature=signature,
        )


def is_rotation(raw: bytes) -> bool:
    """True if `raw` looks like a rotation frame (never raises).

    JSON packets start with ``{``; CBOR packets, fragments, ACKs and
    beacons have a different value at key 1. Anything that fails to
    decode as a rotation is simply not one.
    """
    if not raw or len(raw) > MAX_ROTATION_BYTES or raw[:1] == b"{":
        return False
    try:
        data = loads_frame(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_ROT_MARKER) == ROTATION_MARKER


# ---------------------------------------------------------------------------
# Revocation: "this key must stop working"
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Revocation:
    """One signed revocation of an Ed25519 key.

    `pubkey` is the key being revoked (32 bytes); `revoker_pubkey` is
    the key that signed the revocation — either the revoked key itself
    (self-revocation) or a trusted official key (authority
    revocation). `reason` is a short label, display only.
    """

    pubkey: bytes  # raw Ed25519 public key being revoked (32 bytes)
    revoker_pubkey: bytes  # who signed: the key itself, or an official key
    reason: str  # short label, e.g. "compromised" (at most 32 chars)
    timestamp_us: int  # wall-clock time, microseconds since the epoch
    ttl: int = MAX_KEY_FRAME_TTL  # remaining hops (decreased on forward)
    signature: bytes = b""  # Ed25519 signature by the revoker (64 bytes)

    # -- creation -------------------------------------------------------

    @classmethod
    def create(
        cls,
        revoker_identity,
        revoked_pubkey: bytes,
        reason: str = "compromised",
        timestamp_us: int | None = None,
    ) -> "Revocation":
        """Build and sign a revocation of `revoked_pubkey`.

        `revoker_identity` is whoever signs: the owner of the revoked
        key (self-revocation) or an authority (official revocation).
        The reason is truncated to ``MAX_REASON_LEN`` characters.
        """
        if len(revoked_pubkey) != 32:
            raise ValueError("revoked public key must be 32 raw bytes")
        short_reason = reason[:MAX_REASON_LEN]
        ts_us = (
            timestamp_us
            if timestamp_us is not None
            else int(time.time() * 1_000_000)
        )
        # As with beacon names, the character cap alone does not
        # bound the frame: a 32-character multibyte reason encodes
        # past the 200-byte LoRa budget (SPEC 6.3). Shorten by
        # whole characters until the encoded frame fits; the
        # signature placeholder has the real length, so the size
        # is exact.
        while short_reason and len(
            cls(
                pubkey=revoked_pubkey,
                revoker_pubkey=revoker_identity.public_key_bytes,
                reason=short_reason,
                timestamp_us=ts_us,
                signature=b"\x00" * 64,
            ).to_bytes()
        ) > MAX_REVOCATION_BYTES:
            short_reason = short_reason[:-1]
        revocation = cls(
            pubkey=revoked_pubkey,
            revoker_pubkey=revoker_identity.public_key_bytes,
            reason=short_reason,
            timestamp_us=ts_us,
        )
        signature = revoker_identity.sign(revocation.signing_bytes())
        return cls(
            pubkey=revocation.pubkey,
            revoker_pubkey=revocation.revoker_pubkey,
            reason=revocation.reason,
            timestamp_us=revocation.timestamp_us,
            ttl=revocation.ttl,
            signature=signature,
        )

    # -- identifiers ----------------------------------------------------

    @property
    def node_id(self) -> str:
        """The node_id being revoked (SHA-256 of the revoked key)."""
        return crypto.node_id_from_public_key(self.pubkey)

    # -- signing --------------------------------------------------------

    def signing_bytes(self) -> bytes:
        """The bytes the signature covers: marker, revoked key,
        revoker key, reason and timestamp, as canonical CBOR. The TTL
        is NOT covered — forwarders decrease it in transit."""
        return cbor2.dumps(
            {
                _REV_MARKER: REVOCATION_MARKER,
                _REV_PUBKEY: self.pubkey,
                _REV_REVOKER_PUBKEY: self.revoker_pubkey,
                _REV_REASON: self.reason,
                _REV_TIMESTAMP_US: self.timestamp_us,
            },
            canonical=True,
        )

    def verify(self, trusted_official_keys=frozenset()) -> bool:
        """True when this revocation is genuine: the signature is
        valid under the revoker key, AND the revoker is authorized —
        either the revoked key itself (self-revocation) or a key on
        the trusted-official list. A revocation signed by a stranger
        is not trusted, however valid its signature. Never raises.
        """
        if len(self.pubkey) != 32 or len(self.revoker_pubkey) != 32:
            return False
        if len(self.signature) != 64:
            return False
        if (
            self.revoker_pubkey != self.pubkey
            and self.revoker_pubkey not in trusted_official_keys
        ):
            return False
        try:
            crypto.verify_signature(
                self.revoker_pubkey, self.signature, self.signing_bytes()
            )
            return True
        except Exception:
            return False

    def forwarded(self) -> "Revocation":
        """Copy with TTL decreased by 1, ready to forward.

        The signature is preserved: it does not cover the TTL.
        """
        return Revocation(
            pubkey=self.pubkey,
            revoker_pubkey=self.revoker_pubkey,
            reason=self.reason,
            timestamp_us=self.timestamp_us,
            ttl=self.ttl - 1,
            signature=self.signature,
        )

    # -- encoding -------------------------------------------------------

    def to_bytes(self) -> bytes:
        """Encode the revocation as CBOR bytes for transmission."""
        return cbor2.dumps(
            {
                _REV_MARKER: REVOCATION_MARKER,
                _REV_PUBKEY: self.pubkey,
                _REV_REVOKER_PUBKEY: self.revoker_pubkey,
                _REV_REASON: self.reason,
                _REV_TIMESTAMP_US: self.timestamp_us,
                _REV_TTL: self.ttl,
                _REV_SIGNATURE: self.signature,
            },
            canonical=True,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Revocation":
        """Decode a revocation frame (raises ValueError if malformed).

        This checks structure only — field types, key lengths, reason
        length and TTL bounds. It does NOT verify the signature: call
        ``verify()`` for that, so the caller can tell "malformed" from
        "forged".
        """
        if len(raw) > MAX_REVOCATION_BYTES:
            raise ValueError(
                f"revocation frame over {MAX_REVOCATION_BYTES} bytes: {len(raw)}"
            )
        try:
            data = loads_frame(raw)
        except Exception as exc:
            raise ValueError(f"revocation is not valid CBOR: {exc}") from exc
        if not isinstance(data, dict) or data.get(_REV_MARKER) != REVOCATION_MARKER:
            raise ValueError("not a revocation")
        if not has_exact_keys(data, range(1, 8)):
            raise ValueError("revocation must carry exactly keys 1..7")
        try:
            pubkey = data[_REV_PUBKEY]
            revoker_pubkey = data[_REV_REVOKER_PUBKEY]
            reason = data[_REV_REASON]
            timestamp_us = data[_REV_TIMESTAMP_US]
            ttl = data[_REV_TTL]
            signature = data[_REV_SIGNATURE]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"invalid revocation: {exc}") from exc
        if not isinstance(pubkey, bytes) or len(pubkey) != 32:
            raise ValueError("revocation key must be 32 raw bytes")
        if not isinstance(revoker_pubkey, bytes) or len(revoker_pubkey) != 32:
            raise ValueError("revocation revoker key must be 32 raw bytes")
        if not isinstance(reason, str) or len(reason) > MAX_REASON_LEN:
            raise ValueError(
                "revocation reason must be a string of at most "
                f"{MAX_REASON_LEN} characters"
            )
        if (
            isinstance(timestamp_us, bool)
            or not isinstance(timestamp_us, int)
            or timestamp_us <= 0
        ):
            raise ValueError(
                f"revocation timestamp out of range: {error_repr(timestamp_us)}"
            )
        if isinstance(ttl, bool) or not isinstance(ttl, int):
            raise ValueError(f"revocation TTL out of range: {error_repr(ttl)}")
        if ttl < 0 or ttl > MAX_KEY_FRAME_TTL:
            raise ValueError(f"revocation TTL out of range: {ttl}")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ValueError("revocation signature must be 64 raw bytes")
        return cls(
            pubkey=pubkey,
            revoker_pubkey=revoker_pubkey,
            reason=reason,
            timestamp_us=timestamp_us,
            ttl=ttl,
            signature=signature,
        )


def is_revocation(raw: bytes) -> bool:
    """True if `raw` looks like a revocation frame (never raises)."""
    if not raw or len(raw) > MAX_REVOCATION_BYTES or raw[:1] == b"{":
        return False
    try:
        data = loads_frame(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_REV_MARKER) == REVOCATION_MARKER


# ---------------------------------------------------------------------------
# Registry: what this node knows about rotations and revocations
# ---------------------------------------------------------------------------

class KeyRegistry:
    """The key registry: rotations and revocations this node has
    accepted, with the rules for applying new ones.

    Rotations map an old `node_id` to the new one (``resolve`` follows
    the chain); revocations mark a `node_id` as dead forever. Local
    blocks (``revoke_local``) are a third, unsigned kind: this node
    alone refuses to hear from that id. All three are consulted by
    ``is_revoked``. The registry is thread-safe and bounded.
    """

    def __init__(
        self,
        max_rotations: int = DEFAULT_MAX_ROTATIONS,
        max_revocations: int = DEFAULT_MAX_REVOCATIONS,
    ):
        self.max_rotations = max_rotations
        self.max_revocations = max_revocations
        self._lock = threading.Lock()
        # old node_id -> the recorded announcement itself (insertion
        # order, for eviction). The whole signed frame is kept, not
        # just the new id: first valid wins must pin the signed
        # fields -- above all the new X25519 key -- or a relay that
        # applied the genuine rotation would still flood a second
        # valid frame naming the same (old, new) pair with a
        # thief's encryption key (see Node._handle_rotation).
        self._rotations: dict[str, RotationAnnouncement] = {}
        # revoked node_id -> revocation that killed it
        self._revocations: dict[str, Revocation] = {}
        # locally blocked node_id -> reason (unsigned, this node only)
        self._local_blocks: dict[str, str] = {}

    # -- rotations --------------------------------------------------------

    def apply_rotation(self, announcement: RotationAnnouncement) -> str:
        """Process a received rotation announcement. Returns one of:

        * ``"applied"`` — verified and recorded;
        * ``"duplicate"`` — a rotation for this old key is already known;
        * ``"bad-signature"`` — forged or tampered announcement;
        * ``"future-timestamp"`` — dated too far in the future;
        * ``"revoked-origin"`` — the old key is revoked: it cannot rotate.
        """
        with self._lock:
            if announcement.old_node_id in self._rotations:
                return "duplicate"
            if not announcement.verify():
                return "bad-signature"
            if announcement.timestamp_us > int(
                (time.time() + MAX_FUTURE_SKEW_S) * 1_000_000
            ):
                return "future-timestamp"
            if self._is_revoked_locked(announcement.old_node_id):
                return "revoked-origin"
            if len(self._rotations) >= self.max_rotations:
                self._rotations.pop(next(iter(self._rotations)))
            self._rotations[announcement.old_node_id] = announcement
            return "applied"

    def rotation_for(self, old_node_id: str) -> str | None:
        """The node_id `old_node_id` rotated to, or None when unknown."""
        with self._lock:
            recorded = self._rotations.get(old_node_id)
            return recorded.new_node_id if recorded is not None else None

    def recorded_rotation(
        self, old_node_id: str
    ) -> RotationAnnouncement | None:
        """The recorded rotation announcement for `old_node_id`, or
        None when unknown -- the signed fields first-valid-wins
        pinned, so a duplicate copy can be told from a conflicting
        second announcement for the same (old, new) pair."""
        with self._lock:
            return self._rotations.get(old_node_id)

    def resolve(self, node_id: str) -> str:
        """Follow the rotation chain from `node_id` to the current id.

        Returns `node_id` unchanged when no rotation is known. A cycle
        or a chain longer than ``MAX_RESOLVE_HOPS`` stops at the last
        id reached — a rotation chain is short in practice (one hop).
        """
        with self._lock:
            return self._chain_ids_locked(node_id)[-1]

    def chain_ids(self, node_id: str) -> tuple[str, ...]:
        """`node_id` plus every recorded successor, oldest first.

        The same walk `resolve` makes — at most ``MAX_RESOLVE_HOPS``
        hops, stopping before a cycle repeats an id — kept whole
        instead of reduced to its last id. This is what ACK
        acceptance needs (see `AckTracker.record`): a packet built
        for a retired address is answered under the destination's
        current key, and an ACK signed by an intermediate key,
        before a second rotation the sender already learned, is
        just as genuine as one signed by the last key. Accepting
        only `resolve` would refuse it. Every link here was signed
        by the previous key and verified on arrival, so the chain
        trusts no key the destination itself did not vouch for.
        """
        with self._lock:
            return self._chain_ids_locked(node_id)

    def _chain_ids_locked(self, node_id: str) -> tuple[str, ...]:
        ids = [node_id]
        seen = {node_id}
        current = node_id
        for _ in range(MAX_RESOLVE_HOPS):
            recorded = self._rotations.get(current)
            nxt = recorded.new_node_id if recorded is not None else None
            if nxt is None or nxt in seen:
                break
            seen.add(nxt)
            ids.append(nxt)
            current = nxt
        return tuple(ids)

    # -- revocations ------------------------------------------------------

    def apply_revocation(
        self, revocation: Revocation, trusted_official_keys=frozenset()
    ) -> str:
        """Process a received revocation. Returns one of:

        * ``"applied"`` — verified and recorded (permanent);
        * ``"duplicate"`` — this key is already revoked;
        * ``"bad-signature"`` — forged or tampered revocation;
        * ``"future-timestamp"`` — dated too far in the future;
        * ``"untrusted-revoker"`` — signed by a key that is neither
          the revoked key nor a trusted official key.
        """
        with self._lock:
            if revocation.node_id in self._revocations:
                return "duplicate"
            if (
                revocation.revoker_pubkey != revocation.pubkey
                and revocation.revoker_pubkey not in trusted_official_keys
            ):
                return "untrusted-revoker"
            if not revocation.verify(trusted_official_keys):
                return "bad-signature"
            if revocation.timestamp_us > int(
                (time.time() + MAX_FUTURE_SKEW_S) * 1_000_000
            ):
                return "future-timestamp"
            if len(self._revocations) >= self.max_revocations:
                self._revocations.pop(next(iter(self._revocations)))
            self._revocations[revocation.node_id] = revocation
            return "applied"

    def revoke_local(self, node_id: str, reason: str = "blocked") -> bool:
        """Block `node_id` on this node only (no signature, no
        broadcast). Returns True when newly blocked, False when the
        id was already blocked or revoked."""
        with self._lock:
            if self._is_revoked_locked(node_id):
                return False
            self._local_blocks[node_id] = reason[:MAX_REASON_LEN]
            return True

    def revocation_for(self, node_id: str) -> Revocation | None:
        """The revocation that killed `node_id`, or None when it is
        not revoked by a signed revocation (a local block has none)."""
        with self._lock:
            return self._revocations.get(node_id)

    def is_revoked(self, node_id: str) -> bool:
        """True when `node_id` is dead here: signed revocation, local
        block, or it rotated into a revoked id. A revoked id never
        comes back.
        """
        with self._lock:
            return self._is_revoked_locked(node_id)

    def _is_revoked_locked(self, node_id: str) -> bool:
        if node_id in self._revocations or node_id in self._local_blocks:
            return True
        # It rotated: the current id is what matters now.
        resolved = self._chain_ids_locked(node_id)[-1]
        return resolved in self._revocations or resolved in self._local_blocks

    # -- size -------------------------------------------------------------

    def __len__(self) -> int:
        """Rotations + revocations + local blocks recorded."""
        with self._lock:
            return (
                len(self._rotations)
                + len(self._revocations)
                + len(self._local_blocks)
            )
