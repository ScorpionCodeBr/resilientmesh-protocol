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
from rmp.packet import Packet, PacketType, _b64decode, json_nesting_too_deep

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
        return cls(
            intent_id=str(data["intent_id"]),
            payer=str(data["payer"]),
            payee=str(data["payee"]),
            amount=int(data["amount"]),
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


class PaymentQueue:
    """Queue of payment intents awaiting future settlement.

    It is a queue, not a wallet: storing here transfers nothing. When
    internet returns, an external system reads this queue (the `export`
    method) and tries to settle each intent — and it is THE ONE that
    decides whether there is balance, whether it was already settled
    before (by intent_id) and whether the intent is still valid.
    """

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._intents: dict[str, PaymentIntent] = {}
        if self.path and self.path.exists():
            self._load()

    def add(self, intent: PaymentIntent, payer_pubkey: bytes) -> bool:
        """Add an intent to the queue, if the signature is valid and it
        is not already in the queue. Returns False if it is invalid or a duplicate."""
        if intent.intent_id in self._intents:
            return False
        if not intent.verify(payer_pubkey):
            return False
        self._intents[intent.intent_id] = intent
        self._save()
        return True

    def list_pending(self) -> list[PaymentIntent]:
        """Intents in the queue that have not expired yet."""
        return [i for i in self._intents.values() if not i.is_expired]

    def mark_settled(self, intent_id: str) -> bool:
        """Remove a settled intent from the queue (called by the
        settlement system, external to the RMP)."""
        if intent_id in self._intents:
            del self._intents[intent_id]
            self._save()
            return True
        return False

    def export(self) -> list[dict]:
        """Export the queue as JSON, for the settlement system to read."""
        return [i.to_dict() for i in self.list_pending()]

    def __len__(self) -> int:
        return len(self.list_pending())

    def _save(self) -> None:
        if not self.path:
            return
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

    def _load(self) -> None:
        try:
            text = self.path.read_text(encoding="utf-8")
            if json_nesting_too_deep(text):
                # Same cap as the wire and the packet store: a file
                # nested tens of thousands deep crashed construction
                # with an uncaught RecursionError.
                raise ValueError("payment queue JSON nested too deep")
            data = json.loads(text)
            if not isinstance(data, list):
                raise ValueError("payment queue file is not a JSON list")
            for item in data:
                intent = PaymentIntent.from_dict(item)
                self._intents[intent.intent_id] = intent
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            # TypeError: a scalar or object top level, or a non-object
            # entry, used to escape construction the same way.
            self._intents = {}


def format_amount(amount_cents: int, currency: str = "BRL") -> str:
    """Format cents for display (1500, BRL -> 'R$ 15,00')."""
    symbols = {"BRL": "R$", "USD": "US$", "EUR": "€"}
    symbol = symbols.get(currency, currency + " ")
    return f"{symbol} {amount_cents // 100},{amount_cents % 100:02d}"
