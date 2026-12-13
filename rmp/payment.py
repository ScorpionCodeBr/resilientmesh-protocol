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
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from rmp import crypto
from rmp.identity import Identity
from rmp.packet import Packet, PacketType, _b64decode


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
            created_at=float(data["created_at"]),
            expires_at=float(data["expires_at"]),
            signature=_b64decode(data["signature"]) if data.get("signature") else None,
        )

    def to_packet(self, identity: Identity) -> Packet:
        """Wrap the intent in an RMP PAYMENT_INTENT packet, also signed
        as a packet (double signature: the packet's proves the transport;
        the intent's proves the commitment to pay)."""
        if self.signature is None:
            self.sign(identity)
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


def create_intent(
    payer: Identity, payee_node_id: str, amount_cents: int,
    currency: str = "BRL", memo: str = "", valid_days: float = 7.0,
) -> PaymentIntent:
    """Create and sign a new payment intent."""
    if amount_cents <= 0:
        raise ValueError("the amount must be positive")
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
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps([i.to_dict() for i in self._intents.values()]),
            encoding="utf-8",
        )
        tmp.replace(self.path)

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            for item in data:
                intent = PaymentIntent.from_dict(item)
                self._intents[intent.intent_id] = intent
        except (OSError, ValueError, KeyError):
            self._intents = {}


def format_amount(amount_cents: int, currency: str = "BRL") -> str:
    """Format cents for display (1500, BRL -> 'R$ 15,00')."""
    symbols = {"BRL": "R$", "USD": "US$", "EUR": "€"}
    symbol = symbols.get(currency, currency + " ")
    return f"{symbol} {amount_cents // 100},{amount_cents % 100:02d}"
