"""RMP v0.1 packet format (see docs/SPEC.md, section 2).

A packet is a JSON object with the following fields:

    version      int    — protocol version (1 in this version)
    type         str    — TEXT, LOCATION, SOS, BROADCAST, PAYMENT_INTENT, ACK
    packet_id    str    — unique UUID; it is what prevents infinite resending
    origin       str    — node_id of the sender (hash of the public key)
    origin_pubkey str   — sender's Ed25519 public key (base64), included
                         so any node can verify the signature without
                         needing a key server
    destination  str    — recipient's node_id, or "*" (broadcast)
    ttl          int    — "time to live": how many more hops the packet
                         can take; each relay decreases it by 1; at 0,
                         it is discarded
    timestamp    str    — ISO 8601 in UTC, packet creation time
    payload      dict   — content, depends on the type (see SPEC)
    signature    str    — Ed25519 signature (base64) over all the fields
                         above, in canonical form; without it the packet
                         is invalid

Serialization: canonical JSON (sorted keys, no spaces) so the signature
is verifiable by any implementation, in any language.

Since v0.2 there is a second encoding: CBOR (see ``rmp/codec.py``).
The CBOR packet is version 2 and is ~half the size, so it fits a
200-byte LoRa frame. The logical packet is the same in both encodings,
and the signature verifies in both: it covers the semantic content
only (see ``fields_for_signing``), not the wire bytes and not the
version. ``from_bytes`` tells the encodings apart by the first byte
(``{`` = JSON, anything else = CBOR).
"""

from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

PROTOCOL_VERSION = 1
DEFAULT_TTL = 5
BROADCAST_DESTINATION = "*"

#: Receiver cap on one encoded packet frame, in bytes (SPEC 2.2).
#: Aligned with the fragment-reassembly cap (MAX_REASSEMBLED_BYTES):
#: a packet that could never arrive fragmented must not arrive whole
#: either, or the reassembly cap is bypassed by unfragmented frames
#: and the packet-count rate limiter becomes a byte flood. Frames
#: over the cap are malformed at the receiver, rejected before
#: parsing or signature verification, in all four implementations.
MAX_PACKET_BYTES = 1_000_000


class PacketType(str, Enum):
    """RMP v0.1 message types."""

    TEXT = "TEXT"                    # one-to-one text message
    LOCATION = "LOCATION"            # latitude/longitude (+ optional text)
    SOS = "SOS"                      # distress call (broadcast, priority)
    BROADCAST = "BROADCAST"          # authenticated official announcement (see broadcast.py)
    PAYMENT_INTENT = "PAYMENT_INTENT"  # signed payment intent (queue)
    ACK = "ACK"                      # receipt confirmation (optional)


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(data: str) -> bytes:
    # Canonical base64 only. Python's default decoder silently
    # discards characters outside the alphabet, so junk inserted
    # into origin_pubkey/signature (or excess padding, or
    # non-zero trailing bits) decoded to the signed bytes and the
    # signature still verified here, while the Android decoder
    # rejects the same packet — one node relays what the other
    # drops. Require the exact encoding the encoder produces.
    if not isinstance(data, str):
        raise ValueError("base64 field is not a string")
    decoded = base64.b64decode(data.encode("ascii"), validate=True)
    if _b64encode(decoded) != data:
        raise ValueError("base64 field is not in canonical form")
    return decoded


def canonical_bytes(fields: dict[str, Any]) -> bytes:
    """Canonical form of a packet's fields: sorted, compact JSON.

    The signature is computed over these bytes. Changing a single bit
    in any field invalidates the signature.
    """
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class Packet:
    """An RMP packet. Immutable in practice: to relay, create a copy
    with a smaller TTL (see `forwarded()`), never edit the received packet."""

    type: PacketType
    origin: str
    origin_pubkey: bytes  # raw Ed25519 public key (32 bytes)
    destination: str
    payload: dict[str, Any]
    ttl: int = DEFAULT_TTL
    packet_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    signature: bytes | None = None

    # -- construction ------------------------------------------------------

    def fields_for_signing(self) -> dict[str, Any]:
        """All fields that go into the signature (everything except it and the TTL).

        The TTL is deliberately LEFT OUT of the signature: each relay
        decreases the TTL by 1, and if it were signed, the original
        signature would stop being valid at the first hop. The TTL is not
        content — it is just a hop counter — and a malicious node that
        inflated it would gain nothing: each node relays the same
        `packet_id` only once (deduplication, see router.py), so flooding
        stays limited. The receiver must reject packets with a TTL above
        the allowed maximum (DEFAULT_TTL).

        The protocol version is ALSO left out, since v0.2: the signature
        covers the semantic content only, so the same signature verifies
        whether the packet travels as JSON (v1) or as CBOR (v2). That is
        what lets a relay transcode a packet between encodings without
        the sender's private key — e.g. forwarding a Wi-Fi-originated
        packet over LoRa. The version only selects the decoder; changing
        it cannot change what the receiver understands.
        """
        return {
            "type": self.type.value,
            "packet_id": self.packet_id,
            "origin": self.origin,
            "origin_pubkey": _b64encode(self.origin_pubkey),
            "destination": self.destination,
            "timestamp": self.timestamp,
            "payload": self.payload,
        }

    def sign(self, sign_fn) -> "Packet":
        """Sign the packet with `sign_fn(bytes) -> bytes` and store the signature.

        `sign_fn` is usually `identity.sign`. Since the TTL is not part
        of the signature, it stays valid across all relay hops.
        """
        self.signature = sign_fn(canonical_bytes(self.fields_for_signing()))
        return self

    def verify(self, verify_fn) -> bool:
        """Verify the signature with `verify_fn(pubkey, signature, data)`."""
        if self.signature is None:
            return False
        try:
            verify_fn(
                self.origin_pubkey,
                self.signature,
                canonical_bytes(self.fields_for_signing()),
            )
            return True
        except Exception:
            return False

    def to_dict(self) -> dict[str, Any]:
        """Dictionary ready for JSON (bytes become base64).

        The TTL travels along (outside the signature), since each hop
        needs to know how many hops remain. The version travels along
        too (it is not part of the signed fields since v0.2 — see
        `fields_for_signing`).
        """
        data = self.fields_for_signing()
        data["version"] = PROTOCOL_VERSION
        data["ttl"] = self.ttl
        data["signature"] = _b64encode(self.signature) if self.signature else None
        return data

    def to_bytes(self) -> bytes:
        """Packet serialized for transmission (UTF-8 JSON, version 1)."""
        return json.dumps(self.to_dict(), sort_keys=True).encode("utf-8")

    def to_cbor(self) -> bytes:
        """Packet serialized as CBOR (version 2, see `rmp/codec.py`).

        Same logical packet, same signature — about half the size of
        the JSON form, so it fits a 200-byte LoRa frame.
        """
        from rmp.codec import encode_packet

        return encode_packet(self)

    @classmethod
    def from_cbor(cls, raw: bytes) -> "Packet":
        """Rebuild a packet from its CBOR encoding (version 2)."""
        if len(raw) > MAX_PACKET_BYTES:
            raise ValueError(
                f"packet frame of {len(raw)} bytes exceeds the "
                f"{MAX_PACKET_BYTES}-byte receiver cap"
            )
        from rmp.codec import decode_packet

        return decode_packet(raw)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Packet":
        """Rebuild a packet from a dictionary (raises ValueError if a
        required field is missing or the type is unknown)."""
        # Field types are exact, never coerced. Coercion was a second
        # spelling of the signed content: origin/destination/
        # packet_id/timestamp as JSON numbers stringified to the
        # signed strings, a payload as a list of pairs dict()ed to
        # the signed object, ttl as "5"/5.9/true int()ed to a hop
        # count, version true == 1 — all accepted and verified
        # here, all rejected by the Android decoder, so one node
        # relayed what the other dropped (SPEC section 2.2).
        def _str_field(name: str) -> str:
            value = data[name]
            if not isinstance(value, str):
                raise ValueError(f"{name} is not a string")
            return value

        def _int_field(name: str) -> int:
            value = data[name]
            # bool is an int subclass; a float, even integral, is a
            # second spelling of the integer the encoder writes.
            if type(value) is not int or not -(2**31) <= value < 2**31:
                raise ValueError(f"{name} is not an integer in range")
            return value

        expected = {
            "version", "type", "packet_id", "origin", "origin_pubkey",
            "destination", "ttl", "timestamp", "payload", "signature",
        }
        if set(data) != expected:
            # JS/Rust require this exact field set. An unknown field
            # or a missing signature is a second spelling of the
            # packet, not an extension this version can relay.
            raise ValueError("JSON packet fields must match the v1 field set")
        try:
            version = _int_field("version")
            if version != PROTOCOL_VERSION:
                raise ValueError(f"unsupported protocol version: {version}")
            pkt_type = PacketType(_str_field("type"))
            raw_signature = data.get("signature")
            if raw_signature is None:
                signature = None
            elif isinstance(raw_signature, str) and raw_signature:
                signature = _b64decode(raw_signature)
            else:
                raise ValueError("signature is not a base64 string or null")
            payload = data["payload"]
            if not isinstance(payload, dict):
                raise ValueError("payload is not an object")
            return cls(
                type=pkt_type,
                origin=_str_field("origin"),
                origin_pubkey=_b64decode(data["origin_pubkey"]),
                destination=_str_field("destination"),
                payload=dict(payload),
                ttl=_int_field("ttl"),
                packet_id=_str_field("packet_id"),
                timestamp=_str_field("timestamp"),
                signature=signature,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid packet: {exc}") from exc

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Packet":
        """Rebuild a packet from the bytes received from the transport.

        Auto-detects the encoding by the first byte: ``{`` is JSON
        (version 1), anything else is CBOR (version 2, see `rmp/codec.py`).
        A frame over ``MAX_PACKET_BYTES`` is malformed (SPEC 2.2) and
        is rejected before any parsing.
        """
        if len(raw) > MAX_PACKET_BYTES:
            raise ValueError(
                f"packet frame of {len(raw)} bytes exceeds the "
                f"{MAX_PACKET_BYTES}-byte receiver cap"
            )
        from rmp.codec import is_cbor

        if is_cbor(raw):
            return cls.from_cbor(raw)
        def _no_duplicate_keys(pairs):
            # A repeated key is ambiguous: JSON parsers disagree on
            # whether the first or the last entry wins, so the same
            # signed packet once read TTL 5 under one convention and
            # TTL 0 under the other (TTL is not signed, so the
            # signature verified either way) — the JSON twin of the
            # duplicate CBOR map-key rule (SPEC section 2.2).
            # Rejecting the frame is the only reading every
            # implementation shares, at any nesting level.
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError(f"duplicate JSON key: {key!r}")
                obj[key] = value
            return obj

        def _no_non_json_constants(name):
            # NaN / Infinity / -Infinity are not JSON. Python's
            # parser accepts them by default and the canonical
            # signing form spells a non-finite float that way, so a
            # signed LOCATION packet with a NaN latitude verified
            # here while the Android parser rejected the same bytes
            # — one node relays what the other drops (SPEC section
            # 2.2). A non-finite float can still arrive over CBOR,
            # where it is a real float value; it has no JSON
            # spelling.
            raise ValueError(f"non-JSON constant: {name}")

        try:
            data = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_no_non_json_constants,
            )
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            RecursionError,
            ValueError,
        ) as exc:
            # RecursionError: a peer can nest JSON arrays tens of
            # thousands deep inside one frame; that is malformed
            # input to reject, not a crash to propagate into the
            # transport callback that delivered the frame.
            raise ValueError(f"packet is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("packet is not a JSON object")
        return cls.from_dict(data)

    # -- relaying ---------------------------------------------------

    def forwarded(self) -> "Packet":
        """Copy of the packet with TTL decreased by 1, ready to relay.

        The original signature is KEPT: since the TTL is not part of the
        signature, it stays valid across all hops. The `packet_id` is
        also kept — it is what lets other nodes recognize they have
        already seen this packet and not relay it again.
        """
        return Packet(
            type=self.type,
            origin=self.origin,
            origin_pubkey=self.origin_pubkey,
            destination=self.destination,
            payload=self.payload,
            ttl=self.ttl - 1,
            packet_id=self.packet_id,
            timestamp=self.timestamp,
            signature=self.signature,
        )

    def with_ttl(self, ttl: int) -> "Packet":
        """Copy of the packet with `ttl` hops left, signature kept.

        The TTL is not part of the signature, so changing it never
        invalidates the packet. Used by the flood fallback (see
        SPEC section 4.7): when a directed send fails, the fallback
        flood restarts the hop budget instead of spending what the
        routed leg already used up.
        """
        return Packet(
            type=self.type,
            origin=self.origin,
            origin_pubkey=self.origin_pubkey,
            destination=self.destination,
            payload=self.payload,
            ttl=ttl,
            packet_id=self.packet_id,
            timestamp=self.timestamp,
            signature=self.signature,
        )
