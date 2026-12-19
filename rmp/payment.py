"""Offline payment intent (SPEC, section 8).

READ CAREFULLY — what this is and what it is NOT:

This IS: a digitally SIGNED payment promise ("I, the payer, commit to
paying X to the payee, on this date, with this unique identifier"). The
intent travels through the mesh like any packet, is kept in a queue
and, when some node gets internet back, the queue can be delivered to
a real settlement system (bank, Pix, etc.).

This is NOT: money, settlement, or proof of balance. Specifically,
v0.1 does NOT stop the same person from promising the same money twice
(double-spending) while offline — that is impossible without a central
ledger or consensus, and no honest protocol promises it offline. The
protection here is different: the signature proves WHO promised and
WHAT, so fraud leaves cryptographic proof and can be pursued later,
when the queue is settled. Any document claiming that the RMP
"validates offline transactions" is lying — see SECURITY.md.
"""

from __future__ import annotations

import base64
import json
import math
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from rmp import crypto
from rmp.identity import Identity
from rmp.limits import error_token
from rmp.packet import (
    MAX_JSON_DEPTH,
    Packet,
    PacketType,
    _b64decode,
    json_entry_cap_crossed,
    json_entry_upper_bound,
    json_nesting_too_deep,
)

#: Largest amount a locally created payment intent may promise, in
#: cents. A local bound, not a settlement rule: without it a typo or
#: a hostile caller could mint intents for absurd sums that every
#: relay then stores and forwards. The same bound applies in every
#: implementation.
MAX_PAYMENT_AMOUNT_CENTS = 1_000_000_000_000_000

#: Largest memo a locally created payment intent may carry, in UTF-8
#: bytes (not characters). Same bound in every implementation.
MAX_PAYMENT_MEMO_BYTES = 1000

_NODE_ID_PATTERN = re.compile(r"[0-9a-f]{64}")
_CURRENCY_PATTERN = re.compile(r"[A-Z0-9]{3,8}")


def validate_unicast_destination(
    destination: object, field: str = "destination"
) -> None:
    """Reject a malformed unicast destination before anything is
    looked up, resolved, stored or sent.

    A node_id is exactly 64 lowercase hex characters. Anything else
    — empty, ``"*"`` (broadcast has its own APIs), uppercase, the
    wrong length, non-hex, not a string at all — can never be
    delivered, so accepting it would only let malformed strings
    occupy the store-and-forward queue. Shared by the node's
    unicast send APIs and `create_intent` so the rule cannot drift
    between them. Raises ValueError.
    """
    if not isinstance(destination, str) or not _NODE_ID_PATTERN.fullmatch(destination):
        raise ValueError(f"{field} must be exactly 64 lowercase hex characters")


def validate_payment_fields(
    amount_cents: object, currency: object, memo: object
) -> None:
    """Reject out-of-bounds payment fields before an intent is
    created, stored or sent (see the MAX_PAYMENT_* constants).
    Shared by `create_intent` and the node's `send_payment_intent`
    so direct and node callers get the same bounds. Raises
    ValueError.
    """
    if (
        isinstance(amount_cents, bool)
        or not isinstance(amount_cents, int)
        or not 1 <= amount_cents <= MAX_PAYMENT_AMOUNT_CENTS
    ):
        raise ValueError(
            "amount_cents must be an integer between 1 and "
            f"{MAX_PAYMENT_AMOUNT_CENTS}"
        )
    if not isinstance(currency, str) or not _CURRENCY_PATTERN.fullmatch(currency):
        raise ValueError("currency must match ^[A-Z0-9]{3,8}$")
    if not isinstance(memo, str):
        raise ValueError(
            f"memo must be a string of at most {MAX_PAYMENT_MEMO_BYTES} UTF-8 bytes"
        )
    try:
        memo_bytes = len(memo.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("memo must be encodable as UTF-8") from None
    if memo_bytes > MAX_PAYMENT_MEMO_BYTES:
        raise ValueError(
            f"memo must be at most {MAX_PAYMENT_MEMO_BYTES} UTF-8 bytes"
        )


@dataclass
class PaymentIntent:
    """A signed payment intent.

    Fields:
    * intent_id — unique identifier (prevents settling the same intent twice).
    * payer / payee — node_ids of who pays and who receives.
    * amount — value, in cents of the given currency (e.g. 1500 = R$ 15.00).
      Cents (integers) avoid floating-point rounding errors.
    * currency — currency code, e.g. "BRL".
    * memo — free-form description ("bread and milk", "flood rescue").
    * created_at / expires_at — Unix timestamps; an expired intent is worthless.
    * signature — the payer's Ed25519 signature over the fields above.
    """

    intent_id: str
    payer: str
    payee: str
    amount: int  # cents, integer, always positive
    currency: str
    memo: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 7 * 24 * 3600)
    signature: bytes | None = None

    # -- signing --------------------------------------------------------

    def _signing_bytes(self) -> bytes:
        """Canonical bytes the payer signs (sorted JSON, no signature)."""
        fields = {
            "intent_id": self.intent_id,
            "payer": self.payer,
            "payee": self.payee,
            "amount": self.amount,
            "currency": self.currency,
            "memo": self.memo,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, identity: Identity) -> "PaymentIntent":
        """Sign this intent with the payer's key."""
        if identity.node_id != self.payer:
            raise ValueError("only the payer can sign their own intent")
        self.signature = identity.sign(self._signing_bytes())
        return self

    def verify(self, payer_pubkey: bytes) -> bool:
        """Verify the signature and the basic rules (positive value,
        payer consistent with the key, not expired).

        Returns False if any of them fails. Does NOT check balance or
        double-spending — that only exists in the settlement system, online.
        """
        if self.signature is None:
            return False
        if self.amount <= 0:
            return False
        if crypto.node_id_from_public_key(payer_pubkey) != self.payer:
            return False
        if time.time() > self.expires_at:
            return False
        try:
            crypto.verify_signature(payer_pubkey, self.signature, self._signing_bytes())
            return True
        except Exception:
            return False

    @property
    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    # -- serialization ------------------------------------------------------

    def to_dict(self) -> dict:
        data = {
            "intent_id": self.intent_id,
            "payer": self.payer,
            "payee": self.payee,
            "amount": self.amount,
            "currency": self.currency,
            "memo": self.memo,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "signature": base64.b64encode(self.signature).decode() if self.signature else None,
        }
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "PaymentIntent":
        amount = data["amount"]
        try:
            amount = int(amount)
        except ValueError as exc:
            if not isinstance(amount, str) or not str(exc).startswith(
                "invalid literal for int()"
            ):
                raise
            # int() quotes the token (the platform trims it only
            # past ~200 characters), and an intent dict can be a
            # peer's: same message, bounded like every other
            # sender token (see rmp.limits.error_token).
            raise ValueError(
                "invalid literal for int() with base 10: "
                f"{error_token(amount, quote=True)}"
            ) from None
        return cls(
            intent_id=str(data["intent_id"]),
            payer=str(data["payer"]),
            payee=str(data["payee"]),
            amount=amount,
            currency=str(data["currency"]),
            memo=str(data.get("memo", "")),
            # Preserve the exact numeric type that was signed: an
            # implementation whose clock lands on a whole second may
            # sign 1765000000 where Python signs 1765000000.0, and
            # coercing here would change the signing bytes and make
            # a genuine intent fail verification.
            created_at=data["created_at"],
            expires_at=data["expires_at"],
            signature=_b64decode(data["signature"]) if data.get("signature") else None,
        )

    def to_packet(self, identity: Identity) -> Packet:
        """Wrap the intent in an RMP PAYMENT_INTENT packet, also signed
        as a packet (double signature: the packet's proves the transport;
        the intent's proves the commitment to pay)."""
        if self.signature is None:
            self.sign(identity)
        # Construction draws the TTL hash-chain seed and sets the
        # signed commitment (packet_id) and proof before signing.
        packet = Packet(
            type=PacketType.PAYMENT_INTENT,
            origin=identity.node_id,
            origin_pubkey=identity.public_key_bytes,
            destination=self.payee,
            payload={"intent": self.to_dict()},
        )
        packet.sign(identity.sign)
        return packet

    @classmethod
    def from_packet(cls, packet: Packet) -> "PaymentIntent":
        """Extract the intent from a received PAYMENT_INTENT packet."""
        if packet.type != PacketType.PAYMENT_INTENT:
            raise ValueError(f"packet is not PAYMENT_INTENT: {packet.type}")
        return cls.from_dict(packet.payload["intent"])


def is_authentic_payment_intent(packet: Packet, now: float | None = None) -> bool:
    """True when a PAYMENT_INTENT packet's intent is genuinely the
    packet origin's signed commitment to the packet destination
    (SPEC section 8).

    The packet signature alone is not enough: anyone can sign a
    packet wrapping an intent that *claims* someone else promised to
    pay, or that inflates a genuine intent's amount — and a screen
    showing "[PAYMENT] 999999" for that would be the fake-payment
    attack the double signature exists to stop. So delivery requires
    the intent's own signature to verify against the packet's origin
    key, with payer == origin, payee == destination, a positive
    integer amount and an expiry still in the future. This proves
    WHO promised WHAT — never balance, settlement, or freedom from
    double-spending (see the module docstring).
    """
    if packet.type != PacketType.PAYMENT_INTENT:
        return False
    intent = packet.payload.get("intent")
    if not isinstance(intent, dict):
        return False
    amount = intent.get("amount")
    created_at = intent.get("created_at")
    expires_at = intent.get("expires_at")
    signature = intent.get("signature")
    if (
        not isinstance(intent.get("intent_id"), str)
        or not intent["intent_id"]
        or intent.get("payer") != packet.origin
        or intent.get("payee") != packet.destination
        or not isinstance(amount, int)
        or isinstance(amount, bool)
        or amount <= 0
        or not isinstance(intent.get("currency"), str)
        or not intent["currency"]
        or not isinstance(intent.get("memo", ""), str)
        or not isinstance(created_at, (int, float))
        or isinstance(created_at, bool)
        or not isinstance(expires_at, (int, float))
        or isinstance(expires_at, bool)
        or not math.isfinite(created_at)
        or not math.isfinite(expires_at)
        or expires_at <= (time.time() if now is None else now)
        or not isinstance(signature, str)
    ):
        return False
    try:
        signature_bytes = base64.b64decode(signature, validate=True)
    except ValueError:
        return False
    # Canonical base64 only, exactly one Ed25519 signature: a second
    # spelling of the same bytes must not become a second intent.
    if len(signature_bytes) != 64 or (
        base64.b64encode(signature_bytes).decode() != signature
    ):
        return False
    if crypto.node_id_from_public_key(packet.origin_pubkey) != packet.origin:
        return False
    fields = {
        "intent_id": intent["intent_id"],
        "payer": intent["payer"],
        "payee": intent["payee"],
        "amount": amount,
        "currency": intent["currency"],
        "memo": intent.get("memo", ""),
        "created_at": created_at,
        "expires_at": expires_at,
    }
    signing_bytes = json.dumps(
        fields, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    try:
        crypto.verify_signature(
            packet.origin_pubkey, signature_bytes, signing_bytes
        )
        return True
    except Exception:
        return False


def create_intent(
    payer: Identity, payee_node_id: str, amount_cents: int,
    currency: str = "BRL", memo: str = "", valid_days: float = 7.0,
) -> PaymentIntent:
    """Create and sign a new payment intent.

    The payee must be a well-formed node_id and the amount,
    currency and memo within the local bounds (see
    `validate_unicast_destination` and `validate_payment_fields`);
    anything else raises ValueError before the intent exists.
    """
    validate_unicast_destination(payee_node_id, field="payee")
    validate_payment_fields(amount_cents, currency, memo)
    if not math.isfinite(valid_days) or valid_days <= 0:
        raise ValueError("the validity must be a positive number of days")
    now = time.time()
    intent = PaymentIntent(
        intent_id=uuid.uuid4().hex,
        payer=payer.node_id,
        payee=payee_node_id,
        amount=amount_cents,
        currency=currency,
        memo=memo,
        created_at=now,
        expires_at=now + valid_days * 24 * 3600,
    )
    intent.sign(payer)
    return intent


# Queue budget (SPEC section 8). The persisted payment queue
# exists only in this Python reference -- the other three
# implementations send and deliver intents, but keep no settlement
# queue -- so there is no parity copy to mirror. The numbers are
# the ones already in the protocol: 10,000 is the node's
# remembered-delivered-intents bound (MAX_DELIVERED_PAYMENT_INTENTS)
# and 8,000,000 is the store/inbox byte budget. An honest intent
# measures 421 JSON bytes with no memo, 1,423 with a maximum ASCII
# memo and 3,421 with a maximum non-ASCII one (escapes), so the
# count binds ordinary traffic and the bytes bind large memos --
# including a received intent whose memo no creation-side bound
# ever measured. Without a budget the queue, and the whole-file
# rewrite on every mutation, grew without limit.
DEFAULT_MAX_PAYMENT_INTENTS = 10_000
DEFAULT_MAX_PAYMENT_QUEUE_BYTES = 8_000_000

# Declared queue-file load cap: 4 * max_bytes + 64 KiB (32,065,536
# bytes at the default budget). A file this software writes holds
# at most max_bytes of intents plus list punctuation far under the
# slack; the 4x is legacy headroom, as in the packet store, so a
# queue grown before the budget existed still loads -- whole,
# never trimmed (see `PaymentQueue._load`). Past the cap, reading
# and parsing would be unbounded work and memory at startup, so
# the file is refused by its stat size, before any of it is read.
PAYMENT_QUEUE_LOAD_SLACK_BYTES = 65_536


def payment_queue_file_load_cap_bytes(max_bytes: int) -> int:
    """Largest payment queue file, in bytes, a queue with this byte
    budget will read at startup (see
    `PAYMENT_QUEUE_LOAD_SLACK_BYTES`). A file exactly at the cap
    loads normally; one byte past it is refused untouched."""
    return 4 * max_bytes + PAYMENT_QUEUE_LOAD_SLACK_BYTES


# Declared queue-file entry caps, beside the byte cap above (which
# is still checked first, by stat, before anything is read), in
# the packet store's design adapted to this file's actual shape.
# Bytes alone did not bound startup work: a file at the default
# byte cap can be ~16.0 million tiny list items or ~10.7 million
# empty objects, and loading either was measured (Dec/2026,
# simulation, shared loaded machine, CPU time, indicative) at
# seconds of CPU -- ~2.7 s and ~210 MB peak for the tiny items,
# ~15.0 s and ~827 MB for the empty objects -- all to keep at
# most `max_intents` promises. So two caps on what the file may
# carry, both scaled to the queue it claims to be:
#
# - top-level list items <= 4 * max_intents + 512 (40,512 at the
#   default), the byte cap's 4x legacy headroom on the count;
# - container entries in total (every object member and array
#   item in the file, the top list's included) <=
#   40 * max_intents + 65,536 (465,536 at the default).
#
# The 40 is this file's own arithmetic, not the store's: an intent
# this software writes is exactly nine object members (the fields
# of `PaymentIntent.to_dict`, whatever the memo's size -- a
# maximum-memo intent measured the same nine) plus its one list
# item, ten entries, so even a queue filled to the top cap with
# honest intents carries 10 * (4 * max_intents + 512) =
# 40 * max_intents + 5,120 entries, and the total cap leaves
# 60,416 entries beyond that for extra fields a hand-edited file
# may carry (dropped on load, as before). A file this software
# writes under its own configuration is far inside both (at most
# `max_intents` items, ten entries each).
#
# Exactly at a cap loads normally; one entry past it the file is
# refused intact, never trimmed to the cap and never salvaged in
# part -- the same refusal as the byte cap (empty in memory, no
# quarantine, the file untouched, a later save refused by
# `_blocked_file_refusal`), because trimming a queue of signed
# promises in silence is what this queue exists not to do, and
# trimming it would first pay the parse the caps exist to refuse.
# Declared break: shrinking `max_intents` past these multiples (a
# queue written under a far larger configuration, or a
# pre-budget queue grown past four times the count now
# configured) refuses the file untouched instead of loading it
# whole; within the multiples, an over-budget honest queue still
# loads whole exactly as before, and raising `max_intents` back
# loads a refused file whole. Python integers do not overflow,
# so an extreme `max_intents` only makes the caps extreme; the
# byte cap still bounds the file first.
#
# Enforcement is the store's measured hybrid (see rmp/store.py):
# three C-speed counts bound the total entries
# (`json_entry_upper_bound`), and only a file whose bound passes
# the total cap -- the only kind that could be past it, string
# content included in the bound -- pays the exact token scan,
# which stops at the crossing entry and builds no parsed
# structure. An honest full queue's bound is far under the total
# cap, so it never meets the scan (its load measured unchanged
# within noise; the hostile files above were refused in ~0.6 s
# and ~1.1 s of CPU at ~88 MB peak, the file text itself, no
# parsed structure). One shape difference from the
# store: this file's top level is a list, and the shared scan's
# top cap counts a top-level object's members, so the list's cap
# is judged after the parse instead -- a parse the total cap has
# already bounded, which makes it one O(1) look at the parsed
# list. Repeated keys inside an intent object: the scan counts
# text entries, but a file within the total bound never meets
# the scan and the platform parser collapses repeats, exactly as
# this load always behaved; the caps only bound it. Precedence,
# as in the store: a file both past an entry cap and malformed or
# too deep can be refused intact rather than quarantined, exactly
# as a file past the byte cap already was; malformed or deep
# within the caps is quarantined as it always was. Honest
# residual: the file is still read whole up to the byte cap, and
# a file within the entry caps is still parsed whole -- the caps
# bound that work, they do not stream it.
def payment_queue_file_top_entry_cap(max_intents: int) -> int:
    """Most top-level list items a payment queue file for a queue
    of `max_intents` intents may carry (see the entry-cap comment
    above). Exactly at the cap loads; one past it is refused
    intact."""
    return 4 * max_intents + 512


def payment_queue_file_total_entry_cap(max_intents: int) -> int:
    """Most container entries in total -- every object member and
    array item, the top list's included -- a payment queue file
    for a queue of `max_intents` intents may carry (see the
    entry-cap comment above). Exactly at the cap loads; one past
    it is refused intact."""
    return 40 * max_intents + 65_536


def _queue_entry_intent(data: object) -> PaymentIntent | None:
    """One queue entry, validated, or None when it is not an intent
    this queue can hold.

    The same shape is required on `add` and on load, so nothing
    this software writes is dropped on the way back in, and one
    malformed entry in a file is dropped alone -- it used to take
    the whole queue with it in silence, and a string `expires_at`
    survived load only to crash `len()` with a TypeError. This is
    shape, not authenticity: the signature must be canonical
    base64 of exactly one Ed25519 signature, but it is not
    reverified here, because the queue does not hold the payer's
    public key (`add` verifies before storing; whoever settles
    verifies again). Extra fields do not survive: an entry is
    kept as the nine intent fields, so a rewrite drops them.
    """
    if not isinstance(data, dict):
        return None
    amount = data.get("amount")
    created_at = data.get("created_at")
    expires_at = data.get("expires_at")
    signature = data.get("signature")
    if (
        not isinstance(data.get("intent_id"), str)
        or not data["intent_id"]
        or not isinstance(data.get("payer"), str)
        or not data["payer"]
        or not isinstance(data.get("payee"), str)
        or not data["payee"]
        or type(amount) is not int
        or amount <= 0
        or not isinstance(data.get("currency"), str)
        or not data["currency"]
        or not isinstance(data.get("memo", ""), str)
        or not isinstance(signature, str)
    ):
        return None
    for moment in (created_at, expires_at):
        if type(moment) not in (int, float):
            return None
        try:
            if not math.isfinite(moment):
                return None
        except OverflowError:
            # A JSON integer with hundreds of digits is valid JSON
            # but no epoch time.
            return None
    try:
        signature_bytes = base64.b64decode(signature, validate=True)
    except ValueError:
        return None
    if len(signature_bytes) != 64 or (
        base64.b64encode(signature_bytes).decode() != signature
    ):
        return None
    return PaymentIntent.from_dict(data)


class PaymentQueue:
    """Queue of payment intents awaiting future settlement.

    It is a queue, not a wallet: storing here transfers nothing. When
    internet returns, an external system reads this queue (the `export`
    method) and tries to settle each intent — and it is THE ONE that
    decides whether there is balance, whether it was already settled
    before (by intent_id) and whether the intent is still valid.

    The queue is budgeted (count and JSON bytes, SPEC section 8),
    and when it is full it REFUSES the new intent -- it never
    evicts a signed promise already held. That is the opposite of
    the packet store, on purpose: evicting old mail loses a retry,
    evicting a promise destroys the evidence of who promised what,
    in silence. Refusing hands the decision back to the caller,
    who can settle, export or raise the budget. There is no
    per-payer quota: one payer can fill the queue with genuine
    promises and later ones are refused, the same trust model as
    the rest of the node, with what is already held protected.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        max_intents: int = DEFAULT_MAX_PAYMENT_INTENTS,
        max_bytes: int = DEFAULT_MAX_PAYMENT_QUEUE_BYTES,
    ):
        if max_intents < 1:
            raise ValueError(f"max_intents must be >= 1, got {max_intents}")
        if max_bytes < 1:
            raise ValueError(f"max_bytes must be >= 1, got {max_bytes}")
        self.path = Path(path) if path else None
        self.max_intents = max_intents
        self.max_bytes = max_bytes
        self._intents: dict[str, PaymentIntent] = {}
        # JSON size per intent, and their sum, cached in memory
        # only: the file format is unchanged and old files load.
        # The size charged is the intent as the file writes it --
        # len(json.dumps(intent.to_dict())) -- so the budget
        # bounds the file and its whole-file rewrites, not an
        # abstraction of them. List punctuation is not charged.
        self._sizes: dict[str, int] = {}
        self._queued_bytes = 0
        # Genuine intents refused because the budget was full,
        # since this queue was created. Duplicates and invalid
        # intents do not count here.
        self.refused_full = 0
        # Corrupt-file quarantine, as in the packet store: a file
        # that was read and does not parse is renamed aside
        # instead of being silently overwritten by the next save.
        # `quarantined_path` names where it went (None when
        # nothing was quarantined); `last_load_error` describes
        # whatever load refused or could not read.
        self.quarantined_path: Path | None = None
        self.last_load_error: str | None = None
        # The file at `path` must not be touched at all: a PEM
        # identity file pointed at by mistake, or a file past the
        # declared load cap whose unread contents are unknown.
        # Holds the refusal message; a mutation that would have
        # to save raises it as an OSError instead of pretending
        # the promise was persisted (see `_save`).
        self._blocked_file_refusal: str | None = None
        if self.path and self.path.exists():
            self._load()

    def add(self, intent: PaymentIntent, payer_pubkey: bytes) -> bool:
        """Add an intent to the queue, if the signature is valid, it
        is not already in the queue and the budget has room.
        Returns False if it is malformed, invalid, a duplicate, or
        refused because the queue is full (`refused_full` counts
        only the last). Expired intents are pruned first: an
        expired promise cannot settle and is never listed or
        exported, so it must not hold the room a live one needs.

        With a `path`, True means persisted: a failed write undoes
        the in-memory change and raises the OSError, rather than
        leaving a promise that only exists until restart.
        """
        self._prune_expired()
        try:
            held = _queue_entry_intent(intent.to_dict())
        except (TypeError, ValueError):
            held = None
        if held is None or held.intent_id in self._intents:
            return False
        if not held.verify(payer_pubkey):
            return False
        size = len(json.dumps(held.to_dict()).encode("utf-8"))
        if (
            len(self._intents) >= self.max_intents
            or self._queued_bytes + size > self.max_bytes
        ):
            # Full -- including one intent larger than the whole
            # byte budget, which gets no "newest kept alone"
            # exception here: that exception exists in the packet
            # store so the newest mail is not refused, and here it
            # would mean evicting every promise held for one.
            self.refused_full += 1
            return False
        snapshot = self._snapshot()
        self._intents[held.intent_id] = held
        self._sizes[held.intent_id] = size
        self._queued_bytes += size
        try:
            self._save()
        except BaseException:
            self._restore(snapshot)
            raise
        return True

    def list_pending(self) -> list[PaymentIntent]:
        """Intents in the queue that have not expired yet."""
        return [i for i in self._intents.values() if not i.is_expired]

    def mark_settled(self, intent_id: str) -> bool:
        """Remove a settled intent from the queue (called by the
        settlement system, external to the RMP). With a `path`,
        True means persisted, as in `add`."""
        if intent_id not in self._intents:
            return False
        snapshot = self._snapshot()
        self._drop(intent_id)
        try:
            self._save()
        except BaseException:
            self._restore(snapshot)
            raise
        return True

    def export(self) -> list[dict]:
        """Export the queue as JSON, for the settlement system to read."""
        return [i.to_dict() for i in self.list_pending()]

    @property
    def file_load_cap_bytes(self) -> int:
        """Declared cap on the queue file this queue will read at
        startup: 4 * `max_bytes` + 64 KiB (see
        `payment_queue_file_load_cap_bytes`)."""
        return payment_queue_file_load_cap_bytes(self.max_bytes)

    @property
    def file_top_entry_cap(self) -> int:
        """Declared cap on the queue file's top-level list items:
        4 * `max_intents` + 512 (see
        `payment_queue_file_top_entry_cap`)."""
        return payment_queue_file_top_entry_cap(self.max_intents)

    @property
    def file_total_entry_cap(self) -> int:
        """Declared cap on the queue file's container entries in
        total: 40 * `max_intents` + 65,536 (see
        `payment_queue_file_total_entry_cap`)."""
        return payment_queue_file_total_entry_cap(self.max_intents)

    @property
    def queued_bytes(self) -> int:
        """JSON bytes of the intents currently held, expired ones
        pruned first. May exceed `max_bytes` only for a legacy
        file loaded whole within the load cap."""
        self._prune_expired()
        return self._queued_bytes

    def __len__(self) -> int:
        return len(self.list_pending())

    def _drop(self, intent_id: str) -> None:
        self._queued_bytes -= self._sizes.pop(intent_id)
        del self._intents[intent_id]

    def _prune_expired(self) -> None:
        now = time.time()
        for intent_id in [
            i.intent_id
            for i in self._intents.values()
            if now > i.expires_at
        ]:
            self._drop(intent_id)

    def _snapshot(self):
        return dict(self._intents), dict(self._sizes), self._queued_bytes

    def _restore(self, snapshot) -> None:
        self._intents, self._sizes, self._queued_bytes = snapshot

    def _save(self) -> None:
        if not self.path:
            return
        if self._blocked_file_refusal is not None:
            raise OSError(self._blocked_file_refusal)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Unique temp name, as in the packet store: the
        # deterministic stem + ".tmp" could be a file the user
        # already owns (queue.json -> queue.tmp), and truncating
        # + renaming it would destroy that file.
        import os
        import tempfile

        fd, tmp_name = tempfile.mkstemp(
            dir=self.path.parent,
            prefix=self.path.name + ".",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        [i.to_dict() for i in self._intents.values()]
                    )
                )
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _refuse_file(self, message: str) -> None:
        """Refuse the file at `path` intact: empty in memory, no
        quarantine, the file untouched, and a later save raises
        `message` as an OSError instead of writing (see `_save`).
        One mechanism for the byte cap, both entry caps and the
        PEM look-alike, so no refusal can drift into trimming or
        overwriting what another refuses."""
        self._blocked_file_refusal = message
        self.last_load_error = message

    def _load(self) -> None:
        # The declared load cap, checked by stat before any of the
        # file is read: past it, parsing is unbounded work and
        # memory at startup. A refused file is left exactly as
        # found -- not read, not quarantined, and never overwritten
        # by a later save, because unread content may be a queue
        # written under a far larger budget, evidence, or a file
        # that was never a queue. The queue starts empty in memory,
        # with the refusal recorded; the operator moves or shrinks
        # the file, or raises the budget, and restarts. A stat
        # failure falls through to the read below.
        try:
            size = self.path.stat().st_size
        except OSError:
            size = None
        if size is not None and size > self.file_load_cap_bytes:
            self._refuse_file(
                f"payment queue file is {size} bytes, past the "
                f"{self.file_load_cap_bytes}-byte load cap — refusing "
                "to read, quarantine, or overwrite it; move or "
                "shrink it, or raise the queue budget"
            )
            return
        try:
            text = self.path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            self._quarantine_corrupt(f"corrupt payment queue file: {exc}")
            return
        except OSError as exc:
            # Unreadable is not corrupt: the path may be a
            # directory or lack permission, and quarantining would
            # rename something that was never a queue file.
            self.last_load_error = f"could not read payment queue file: {exc}"
            return
        if text.lstrip().startswith("-----BEGIN "):
            # A PEM identity file pointed at by mistake: not a
            # corrupt queue, so no quarantine -- and _save must
            # never overwrite it either.
            self._refuse_file("payment queue file looks like a PEM identity file, not a queue — refusing to touch it; point the queue at its own file")
            return
        # The entry caps (see their comment at the top), first
        # half: only a file whose C-speed entry bound passes the
        # total cap can be past it, so only that file pays the
        # exact token scan, which stops at the crossing entry --
        # no parsed structure, however hostile the file. Before
        # the depth scan on purpose, as in the packet store: its
        # bracket walk over millions of shallow empty objects is
        # the expensive shape, and a depth-first order would let
        # exactly that shape spend it before the entry caps
        # refused it. The shared scan's top cap counts a
        # top-level object's members and this file's top level is
        # a list, so the list's cap is judged after the parse,
        # below. The scan stops at the crossing entry, so the
        # refusal names the cap and never claims a count it did
        # not finish.
        if json_entry_upper_bound(text) > self.file_total_entry_cap:
            if json_entry_cap_crossed(
                text, self.file_total_entry_cap
            ) is not None:
                self._refuse_file(
                    "payment queue file carries more than "
                    f"{self.file_total_entry_cap} container entries "
                    "in total, past the total entry load cap "
                    "(40 * max_intents + 65,536) — refusing to "
                    "load, quarantine, or overwrite it; move or "
                    "shrink it, raise max_intents, or point the "
                    "queue at its own file"
                )
                return
        if json_nesting_too_deep(text):
            # Same cap as the wire and the packet store: a file
            # nested tens of thousands deep crashed construction
            # with an uncaught RecursionError.
            self._quarantine_corrupt(
                "corrupt payment queue file: JSON nesting deeper "
                f"than {MAX_JSON_DEPTH} levels"
            )
            return
        try:
            data = json.loads(text)
        except RecursionError:
            self._quarantine_corrupt(
                "corrupt payment queue file: JSON nesting deeper "
                f"than {MAX_JSON_DEPTH} levels"
            )
            return
        except ValueError as exc:
            self._quarantine_corrupt(f"corrupt payment queue file: {exc}")
            return
        if isinstance(data, list) and len(data) > self.file_top_entry_cap:
            # The entry caps, second half: this file was within
            # the total bound (or the exact scan cleared it), so
            # the parse it just paid was bounded by the total cap,
            # and the top-level cap is one O(1) look at the parsed
            # list. The count here is exact, so the refusal may
            # name it. Refused intact, never trimmed to the cap
            # and never salvaged in part.
            self._refuse_file(
                f"payment queue file carries {len(data)} top-level "
                f"entries, past the {self.file_top_entry_cap}-entry "
                "top-level entry load cap (4 * max_intents + 512) "
                "— refusing to load, quarantine, or overwrite it; "
                "move or shrink it, raise max_intents, or point "
                "the queue at its own file"
            )
            return
        if not isinstance(data, list):
            self._quarantine_corrupt(
                "corrupt payment queue file: top level is not a JSON list"
            )
            return
        # Entries are validated one by one (see
        # `_queue_entry_intent`): a malformed entry is dropped
        # alone, an expired one with it, and a repeated intent_id
        # keeps the first, as `add` refuses the later duplicate.
        # No budget is enforced here, on purpose: a legacy queue
        # over the budget but within the load caps (bytes and
        # entries) loads WHOLE -- trimming it would destroy
        # signed promises in silence -- and `add` simply refuses
        # until settled and expired intents bring it back under
        # the budget. The honest cost is that one load within the
        # caps parses the whole file, bounded by them.
        now = time.time()
        for item in data:
            intent = _queue_entry_intent(item)
            if (
                intent is None
                or now > intent.expires_at
                or intent.intent_id in self._intents
            ):
                continue
            size = len(json.dumps(intent.to_dict()).encode("utf-8"))
            self._intents[intent.intent_id] = intent
            self._sizes[intent.intent_id] = size
            self._queued_bytes += size

    def _quarantine_corrupt(self, reason: str) -> None:
        """Move a corrupt queue file aside and start empty, as in
        the packet store: `<path>.corrupt`, or `.corrupt.1`, ...
        when earlier quarantines are already there, so no
        quarantine ever overwrites another. If the rename itself
        fails, the queue still starts empty, `quarantined_path`
        stays None, and `last_load_error` records both."""
        self._intents = {}
        self._sizes = {}
        self._queued_bytes = 0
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


def format_amount(amount_cents: int, currency: str = "BRL") -> str:
    """Format cents for display (1500, BRL -> 'R$ 15,00')."""
    symbols = {"BRL": "R$", "USD": "US$", "EUR": "€"}
    symbol = symbols.get(currency, currency + " ")
    return f"{symbol} {amount_cents // 100},{amount_cents % 100:02d}"
