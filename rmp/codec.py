"""RMP v0.2 compact packet encoding: CBOR (see docs/SPEC.md, section 2.2).

Why CBOR exists: the v0.1 JSON packet is ~550 bytes with its Ed25519
signature — it does not fit in a 200-byte LoRa frame, even with short
text. The CBOR encoding of the *same* packet is ~195 bytes, so short
messages now travel over (simulated) LoRa. Nothing else changes: the
logical packet — type, ids, origin, destination, timestamp, payload,
signature — is identical in both encodings.

Design decisions (read before changing this file):

* Short integer keys (1-10) instead of field names. The map is:
  ``1`` version (``2``), ``2`` type (int code, see ``_TYPE_CODES``),
  ``3`` packet_id (16 raw bytes), ``4`` origin_pubkey (32 raw bytes),
  ``5`` destination (32 raw bytes, or ``"*"`` for broadcast),
  ``6`` ttl, ``7`` timestamp (int, microseconds since the Unix epoch),
  ``8`` payload (depends on the type), ``9`` signature (64 raw bytes),
  ``10`` ttl_proof (16 raw bytes, the hash-chain proof for the TTL —
  see ``rmp/packet.py``; unsigned, like the TTL it authenticates).
* ``origin`` is NOT encoded: it is the SHA-256 of ``origin_pubkey``
  (see ``crypto.node_id_from_public_key``), so the decoder recomputes
  it. That saves 32 bytes and cannot change the meaning — the origin
  is, by definition, the hash of the key.
* The signature is computed over the *semantic content* of the packet
  (see ``Packet.fields_for_signing``), NOT over the wire bytes and NOT
  over the version. That is what makes the two encodings
  interchangeable: the same signature verifies whether the packet
  arrived as JSON or as CBOR, and a relay can transcode a packet from
  one encoding to the other without holding the sender's private key —
  which is exactly what LoRa forwarding of a Wi-Fi-originated packet
  needs. The version only selects the decoder; flipping it changes
  nothing the receiver understands, so leaving it out of the signature
  loses nothing.
* Payloads are encoded per type, with the smallest shape that
  round-trips exactly (see ``_encode_payload``). Anything else (e.g. a
  PAYMENT_INTENT) falls back to the payload dict as-is — CBOR handles
  it, just less compactly.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

import cbor2

from rmp.cborframe import loads_frame
from rmp.limits import error_repr, error_token
from rmp.packet import (
    BROADCAST_DESTINATION,
    Packet,
    PacketType,
    _b64decode,
    ttl_proof_valid,
)

# The CBOR wire format is protocol version 2. JSON stays version 1.
CBOR_VERSION = 2

# CBOR field keys (see the module docstring).
_KEY_VERSION = 1
_KEY_TYPE = 2
_KEY_PACKET_ID = 3
_KEY_ORIGIN_PUBKEY = 4
_KEY_DESTINATION = 5
_KEY_TTL = 6
_KEY_TIMESTAMP = 7
_KEY_PAYLOAD = 8
_KEY_SIGNATURE = 9
_KEY_TTL_PROOF = 10

# Payload map keys. Each message type has its own key space, so the same
# number means different things in different payloads — never mix them.
# LOCATION: 1 latitude, 2 longitude, 3 note.
# SOS with location: 1 text, 2 latitude, 3 longitude.
# BROADCAST: 1 text, 2 category, 3 official.
_LOC_LATITUDE = 1
_LOC_LONGITUDE = 2
_LOC_NOTE = 3
_SOS_TEXT = 1
_SOS_LATITUDE = 2
_SOS_LONGITUDE = 3
_BC_TEXT = 1
_BC_CATEGORY = 2
_BC_OFFICIAL = 3

# Type codes, in the order of PacketType. New types go at the end —
# never renumber the existing ones, or old packets become unreadable.
_TYPE_CODES: dict[PacketType, int] = {
    PacketType.TEXT: 0,
    PacketType.LOCATION: 1,
    PacketType.SOS: 2,
    PacketType.BROADCAST: 3,
    PacketType.PAYMENT_INTENT: 4,
    PacketType.ACK: 5,
}
_TYPES_BY_CODE: dict[int, PacketType] = {v: k for k, v in _TYPE_CODES.items()}

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Helpers: ids, timestamps
# ---------------------------------------------------------------------------

def _looks_like_hex(value: str) -> bool:
    """True if `value` is an even-length hex string (a node_id or packet_id)."""
    return (
        len(value) > 0
        and len(value) % 2 == 0
        and all(c in "0123456789abcdefABCDEF" for c in value)
    )


def _id_to_cbor(value: str) -> bytes | str:
    """A node_id / packet_id as raw bytes when it is hex, else as text.

    Real ids are hex (64 chars for a node_id, 32 for a packet_id) and go
    as bytes — half the size. Anything else (e.g. ``"*"`` or a test
    name) travels as text, and decodes back unchanged.
    """
    if value == BROADCAST_DESTINATION:
        return value
    if _looks_like_hex(value):
        return bytes.fromhex(value)
    return value


def _id_from_cbor(value: bytes | str) -> str:
    """Inverse of `_id_to_cbor`.

    Exact types only, never coerced (SPEC section 2.2): an integer
    packet_id/destination once stringified here to a second spelling
    of the signed id, while the Android decoder rejected the same
    bytes — one node relayed what the other dropped.
    """
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, str):
        return value
    raise ValueError("id must be bytes or text")


def _exact_int(value: Any, name: str) -> int:
    """A CBOR integer field, exactly as the encoder writes it.

    ``int()`` coercion was a second spelling of the signed/unsigned
    content: version ``2.0``, ttl ``"5"``/``5.9``/``true`` and a
    float or string timestamp all decoded here to the values the
    signature covers (or the hop count) and verified, while the
    Android decoder requires a CBOR integer and dropped the packet.
    """
    if type(value) is not int:  # bool is an int subclass; exclude it
        raise ValueError(f"{name} is not an integer")
    return value


def _exact_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} is not a string")
    return value


def _timestamp_to_micros(iso_timestamp: str) -> int:
    """ISO 8601 timestamp -> integer microseconds since the Unix epoch.

    Integer microseconds (not float seconds) so the round-trip is exact:
    a float would lose the last microsecond digit.
    """
    try:
        parsed = datetime.fromisoformat(iso_timestamp)
    except ValueError as exc:
        if not str(exc).startswith("Invalid isoformat string:"):
            raise
        # fromisoformat quotes the whole string, and a transcoded
        # packet's timestamp is the sender's token: same message,
        # bounded (see rmp.limits.error_token).
        raise ValueError(
            f"Invalid isoformat string: "
            f"{error_token(iso_timestamp, quote=True)}"
        ) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    delta = parsed - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _micros_to_timestamp(micros: int) -> str:
    """Integer microseconds since the Unix epoch -> ISO 8601 timestamp."""
    return (_EPOCH + timedelta(microseconds=micros)).isoformat()


def _b64encode(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


# ---------------------------------------------------------------------------
# Payloads (per type)
# ---------------------------------------------------------------------------

def _encode_payload(pkt_type: PacketType, payload: dict[str, Any]) -> Any:
    """Encode a payload in its smallest round-tripping CBOR shape."""
    if pkt_type is PacketType.TEXT:
        if payload.get("encrypted"):
            # Encrypted text: the envelope as an array of raw bytes.
            return [
                _b64decode(payload["ephemeral_pubkey"]),
                _b64decode(payload["nonce"]),
                _b64decode(payload["ciphertext"]),
            ]
        return payload.get("text", "")
    if pkt_type is PacketType.LOCATION:
        return {
            _LOC_LATITUDE: payload["latitude"],
            _LOC_LONGITUDE: payload["longitude"],
            _LOC_NOTE: payload.get("note", ""),
        }
    if pkt_type is PacketType.SOS:
        if "latitude" in payload and "longitude" in payload:
            return {
                _SOS_TEXT: payload["text"],
                _SOS_LATITUDE: payload["latitude"],
                _SOS_LONGITUDE: payload["longitude"],
            }
        return payload.get("text", "")
    if pkt_type is PacketType.BROADCAST:
        return {
            _BC_TEXT: payload.get("text", ""),
            _BC_CATEGORY: payload.get("category", "alert"),
            _BC_OFFICIAL: bool(payload.get("official", False)),
        }
    # PAYMENT_INTENT, ACK and anything else: the dict as-is. CBOR
    # handles it; it is just less compact than the shapes above.
    return payload


def _decode_payload(pkt_type: PacketType, raw: Any) -> dict[str, Any]:
    """Rebuild the exact payload dict from its CBOR shape.

    Field types are exact, never coerced (SPEC section 2.2): a TEXT
    payload of integer ``123`` once stringified to the signed text
    ``"123"`` and a BROADCAST ``official`` of ``1``/``"yes"`` bool()ed
    to the signed ``True`` — accepted and verified here, rejected by
    the Android decoder. A short encrypted envelope also raised a
    bare IndexError out of the decoder instead of the ValueError a
    malformed frame owes the transport callback.
    """
    if pkt_type is PacketType.TEXT:
        if isinstance(raw, list):
            if len(raw) != 3 or not all(isinstance(item, bytes) for item in raw):
                raise ValueError(
                    "encrypted text envelope must be [ephemeral_pubkey, nonce, ciphertext] bytes"
                )
            return {
                "encrypted": True,
                "ephemeral_pubkey": _b64encode(raw[0]),
                "nonce": _b64encode(raw[1]),
                "ciphertext": _b64encode(raw[2]),
            }
        return {"encrypted": False, "text": _exact_str(raw, "text")}
    if pkt_type is PacketType.LOCATION:
        if not isinstance(raw, dict):
            raise ValueError("LOCATION payload is not a map")
        return {
            "latitude": raw[_LOC_LATITUDE],
            "longitude": raw[_LOC_LONGITUDE],
            "note": _exact_str(raw.get(_LOC_NOTE, ""), "note"),
        }
    if pkt_type is PacketType.SOS:
        if isinstance(raw, dict):
            return {
                "text": _exact_str(raw[_SOS_TEXT], "text"),
                "latitude": raw[_SOS_LATITUDE],
                "longitude": raw[_SOS_LONGITUDE],
            }
        return {"text": _exact_str(raw, "text")}
    if pkt_type is PacketType.BROADCAST:
        if not isinstance(raw, dict):
            raise ValueError("BROADCAST payload is not a map")
        official = raw[_BC_OFFICIAL]
        if type(official) is not bool:
            raise ValueError("official is not a boolean")
        return {
            "text": _exact_str(raw[_BC_TEXT], "text"),
            "category": _exact_str(raw[_BC_CATEGORY], "category"),
            "official": official,
        }
    if isinstance(raw, dict):
        return dict(raw)
    # The payload is the sender's value: quoted bounded, never raw.
    raise ValueError(
        f"unexpected CBOR payload for {pkt_type.value}: {error_repr(raw)}"
    )


# ---------------------------------------------------------------------------
# Packet <-> CBOR
# ---------------------------------------------------------------------------

def is_cbor(raw: bytes) -> bool:
    """True if `raw` looks like CBOR rather than JSON.

    JSON packets always start with ``{``; a CBOR packet starts with a
    map header (0xaa for our 10-field map). One byte is enough to tell
    them apart.
    """
    return bool(raw) and raw[:1] != b"{"


def encode_packet(packet: Packet) -> bytes:
    """Encode a packet as canonical CBOR (protocol version 2).

    Canonical (deterministic) encoding is what makes the wire bytes a
    function of the logical packet alone: a dict-as-is payload
    (PAYMENT_INTENT, ACK) keeps whatever key order it was built or
    decoded with, so without it the same packet re-encoded to
    different bytes depending on whether it arrived as JSON (sorted
    keys) or as CBOR (construction order) — two relays transcoding
    the same packet produced different frames. Decoders accept both
    spellings; encoders now write only the canonical one.
    """
    if not isinstance(packet.ttl_proof, bytes) or len(packet.ttl_proof) != 16:
        # No legacy form: a packet without its proof cannot be
        # encoded at all (see Packet.to_dict).
        raise ValueError("packet has no ttl_proof to encode")
    data = {
        _KEY_VERSION: CBOR_VERSION,
        _KEY_TYPE: _TYPE_CODES[packet.type],
        _KEY_PACKET_ID: _id_to_cbor(packet.packet_id),
        _KEY_ORIGIN_PUBKEY: packet.origin_pubkey,
        _KEY_DESTINATION: _id_to_cbor(packet.destination),
        _KEY_TTL: packet.ttl,
        _KEY_TIMESTAMP: _timestamp_to_micros(packet.timestamp),
        _KEY_PAYLOAD: _encode_payload(packet.type, packet.payload),
        _KEY_SIGNATURE: packet.signature,
        _KEY_TTL_PROOF: packet.ttl_proof,
    }
    return cbor2.dumps(data, canonical=True)


def decode_packet(raw: bytes) -> Packet:
    """Decode a CBOR packet (raises ValueError if it is not a valid one)."""
    try:
        data = loads_frame(raw)
    except Exception as exc:
        raise ValueError(f"packet is not valid CBOR: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("CBOR packet is not a map")
    if set(data) != set(range(1, 11)):
        # JS/Rust already reject unknown packet keys. Accepting one
        # here would relay a second, unsigned spelling of the packet
        # that those nodes drop, so the key set is exact (SPEC 2.2) —
        # key 10 (ttl_proof) included: there is no legacy form
        # without it.
        raise ValueError("CBOR packet keys must be exactly 1 through 10")
    try:
        version = _exact_int(data[_KEY_VERSION], "version")
        if version != CBOR_VERSION:
            raise ValueError(f"unsupported CBOR packet version: {version}")
        pkt_type = _TYPES_BY_CODE[_exact_int(data[_KEY_TYPE], "type")]
        packet_id = _id_from_cbor(data[_KEY_PACKET_ID])
        origin_pubkey = data[_KEY_ORIGIN_PUBKEY]
        if not isinstance(origin_pubkey, bytes) or len(origin_pubkey) != 32:
            raise ValueError("origin_pubkey must be 32 raw bytes")
        destination = _id_from_cbor(data[_KEY_DESTINATION])
        ttl = _exact_int(data[_KEY_TTL], "ttl")
        if not -(2**31) <= ttl < 2**31:
            # The Android decoder's ttl is an Int; a wider value is
            # malformed there, not a hop count to relay here.
            raise ValueError("ttl is not an integer in range")
        timestamp = _micros_to_timestamp(
            _exact_int(data[_KEY_TIMESTAMP], "timestamp")
        )
        payload = _decode_payload(pkt_type, data[_KEY_PAYLOAD])
        signature = data[_KEY_SIGNATURE]
        if signature is not None and (
            not isinstance(signature, bytes) or len(signature) != 64
        ):
            raise ValueError("signature must be 64 raw bytes or null")
        ttl_proof = data[_KEY_TTL_PROOF]
        if not ttl_proof_valid(packet_id, ttl, ttl_proof):
            # The proof authenticates the TTL against the signed
            # commitment; a mismatch is an inflated (or otherwise
            # unauthenticated) hop count — malformed here, before
            # dedup or neighbor learning can record the packet.
            raise ValueError("ttl_proof does not authenticate the ttl")
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        # OverflowError: a timestamp integer outside the representable
        # date range is malformed input, not a crash for the
        # transport callback that delivered the frame.
        raise ValueError(f"invalid CBOR packet: {exc}") from exc
    # The origin is the hash of the public key — recomputed, not trusted
    # from the wire (see the module docstring).
    origin = hashlib.sha256(origin_pubkey).hexdigest()
    return Packet(
        type=pkt_type,
        origin=origin,
        origin_pubkey=origin_pubkey,
        destination=destination,
        payload=payload,
        ttl=ttl,
        packet_id=packet_id,
        timestamp=timestamp,
        signature=signature,
        ttl_proof=ttl_proof,
    )
