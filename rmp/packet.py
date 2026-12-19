"""RMP v0.1 packet format (see docs/SPEC.md, section 2).

A packet is a JSON object with the following fields:

    version      int    — protocol version (1 in this version)
    type         str    — TEXT, LOCATION, SOS, BROADCAST, PAYMENT_INTENT, ACK
    packet_id    str    — hash-chain commitment (see below); it is what
                         prevents infinite resending
    origin       str    — node_id of the sender (hash of the public key)
    origin_pubkey str   — sender's Ed25519 public key (base64), included
                         so any node can verify the signature without
                         needing a key server
    destination  str    — recipient's node_id, or "*" (broadcast)
    ttl          int    — "time to live": how many more hops the packet
                         can take; each relay decreases it by 1; at 0,
                         it is discarded
    ttl_proof    str    — base64 hash-chain proof for the current TTL
                         (see below); not signed, like the TTL itself
    timestamp    str    — ISO 8601 in UTC, packet creation time
    payload      dict   — content, depends on the type (see SPEC)
    signature    str    — Ed25519 signature (base64) over all the fields
                         above, in canonical form; without it the packet
                         is invalid

Serialization: canonical JSON (sorted keys, no spaces) so the signature
is verifiable by any implementation, in any language.

The TTL is authenticated by a hash chain, not by the signature (a relay
must be able to spend a hop without the originator's key). The
originator draws a random 16-byte seed and signs the commitment
``packet_id = hex(step^6(seed))``, where ``step(x)`` is the first 16
bytes of SHA-256(x). At TTL ``t`` the packet carries the unsigned proof
``step^(5-t)(seed)`` (16 bytes): a relay spending one hop advances the
proof by one step, and anyone can check
``step^(t+1)(proof) == bytes.fromhex(packet_id)``. A captured copy
therefore cannot be inflated to a higher TTL — the earlier chain values
that would prove it were never disclosed, and hashing only runs
forward. Spending hops is the only direction the chain allows.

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
import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from rmp.limits import error_token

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

# The nesting cap the JavaScript, Rust and Kotlin strict JSON parsers
# already enforce on the wire and in the store (a value deeper than
# 64 levels is malformed). Python's json module has no cap, and both
# doors showed it: a queue file nested a few tens of thousands of
# arrays deep crashed node construction with an uncaught
# RecursionError (a merely deep one was dropped entry by entry in
# silence where the other three quarantine the evidence), and a
# packet whose payload nested 100 arrays decoded here while the
# other three rejected the same bytes -- one node relaying what the
# others drop, the divergence SPEC 2.2 exists to prevent. The CBOR
# side always had its cap (MAX_FRAME_DEPTH). Same cap, same
# value-depth counting (the top value is level 0, an object key is
# not a value), checked before json.loads ever sees the text.
MAX_JSON_DEPTH = 64

# Most container entries one JSON packet may carry in total (SPEC
# section 2.2) -- the same 1,024 the CBOR frame cap declares
# (MAX_FRAME_ENTRIES in rmp/cborframe.py), counted the same way:
# the sum over every object and array in the packet of that
# container's entries, an object member counting once (its key and
# value are not two), nested containers adding their own, strings
# and scalars not entries however long. JSON keys are strings, so
# no container can hide in a key. The largest JSON packet any
# encoder here produces carries 21 (a payment-intent packet: the
# eleven v1 fields, the one-key payload, the intent's 9 fields),
# but payload extra fields from a newer sender are tolerated, so
# this is generous headroom, not a fit. Without it the
# 1,000,000-byte packet cap still admitted ~450,000 array items or
# 100,000 small objects whose parse cost tens to over a hundred
# milliseconds of CPU before any signature was checked (measured
# Dec/2026). This number caps the wire packet only: the
# store-and-forward file legitimately holds hundreds of packets
# and declares its own, larger entry caps (rmp/store.py, built on
# this one); the payment queue's same shape is a named residual.
MAX_JSON_PACKET_ENTRIES = 1_024

# The pre-parse scans below walk the text once, by hand, in or out
# of a string. They used to tokenize with a regex whose string
# alternative is quadratic on an
# unterminated string full of escaped quotes: the match fails at
# the opening quote, the engine retries at every escaped quote
# after it, and each retry rewalks the rest of the frame
# (measured Dec/2026: a 33 KB unauthenticated frame cost seconds
# of CPU, four times more per doubling, so one frame at the
# 1,000,000-byte cap would have held a node for the better part
# of an hour before any signature was checked). A manual scanner
# has no retries: every character is visited once, an unterminated
# string simply ends the scan (the text is malformed either way
# and `json.loads` is still the judge), and the cost is linear in
# the frame size whatever a peer sends. Single-character searches
# keep the walking at C speed between the characters that matter.
_JSON_SPECIAL = re.compile(r'["{}\[\],:]')  # a string or structure
_JSON_BRACKET_OR_QUOTE = re.compile(r'["{}\[\]]')


def _skip_json_string(text: str, start: int) -> int | None:
    """Index just past the string whose body starts at `start`
    (the character after its opening quote), or None when the
    string never closes. A quote closes the string unless an odd
    run of backslashes stands immediately before it -- on
    well-formed JSON that is exactly the escape rule (each pair
    of backslashes escapes itself); on malformed text it only
    decides where a scan that `json.loads` will overrule anyway
    stops looking. The runs before distinct quotes never overlap,
    so counting them keeps the whole walk linear."""
    pos = start
    while True:
        quote = text.find('"', pos)
        if quote < 0:
            return None  # unterminated: the rest is string body
        run = quote
        while run > start and text[run - 1] == "\\":
            run -= 1
        if (quote - run) % 2 == 0:
            return quote + 1
        pos = quote + 1  # escaped quote; keep looking


def _json_tokens(text: str):
    """The tokens of `text`, once, left to right: one structural
    character, a scalar run, or a whole string -- yielded as the
    single character '"' rather than a slice, since the scans only
    ever ask whether a token is a string, and brackets inside a
    message text are not structure. An unterminated string ends
    the scan: nothing after its opening quote is structure a
    parser would see either. Same token sequence the old regex
    produced on well-formed JSON; malformed text is best effort,
    with `json.loads` the judge."""
    pos = 0
    while True:
        match = _JSON_SPECIAL.search(text, pos)
        if match is None:
            yield from text[pos:].split()  # trailing scalar runs
            return
        if match.start() > pos:
            yield from text[pos:match.start()].split()
        char = match.group()
        if char != '"':
            yield char
            pos = match.end()
            continue
        end = _skip_json_string(text, match.end())
        if end is None:
            return
        yield '"'
        pos = end


def _json_brackets(text: str):
    """The brackets of `text` that sit outside strings, once, left
    to right; an unterminated string ends the scan, as above."""
    pos = 0
    while True:
        match = _JSON_BRACKET_OR_QUOTE.search(text, pos)
        if match is None:
            return
        char = match.group()
        if char != '"':
            yield char
            pos = match.end()
            continue
        end = _skip_json_string(text, match.end())
        if end is None:
            return
        pos = end


def json_nesting_too_deep(text: str) -> bool:
    """True when some JSON value in `text` sits deeper than
    `MAX_JSON_DEPTH`, counted exactly as the other three
    implementations' strict parsers count: the top value is level
    0, an array item or object value is its container's level + 1,
    and an object key is not a value (so 65 empty nested arrays
    pass and 65 arrays around a scalar do not). Best effort on
    malformed text -- `json.loads` is still the judge of validity,
    with its RecursionError caught as a backstop -- but never a
    false verdict on well-formed JSON.

    Two phases, because response speed is part of the point: a
    string-aware bracket count first (a few milliseconds of CPU
    for a full 500-packet queue, measured), and only a file
    whose containers could pass the cap pays the exact token scan
    below. No value sits deeper than the containers around it, so
    a file nesting at most `MAX_JSON_DEPTH` containers is clear
    without another look. An honest packet never even reaches the
    bracket count: passing the cap needs more opening brackets in
    the whole text than the cap itself, and two C-speed counts say
    so."""
    if text.count("[") + text.count("{") <= MAX_JSON_DEPTH:
        return False
    depth = deepest = 0
    for bracket in _json_brackets(text):
        if bracket in "[{":
            depth += 1
            deepest = max(deepest, depth)
            if deepest > MAX_JSON_DEPTH:
                break  # the exact scan decides; no need to count on
        else:
            depth -= 1
    if deepest <= MAX_JSON_DEPTH:
        return False
    stack: list[str] = []
    value_next = True  # the next token starts a value, not a key
    for token in _json_tokens(text):
        if token == "{" or token == "[":
            if len(stack) > MAX_JSON_DEPTH:
                return True
            stack.append(token)
            value_next = token == "["
        elif token == "}" or token == "]":
            if stack:
                stack.pop()
            value_next = False
        elif token == ",":
            value_next = bool(stack) and stack[-1] == "["
        elif token == ":":
            value_next = True
        else:  # a string (key or value) or a scalar
            if value_next and len(stack) > MAX_JSON_DEPTH:
                return True
            value_next = False
    return False



def json_entry_upper_bound(text: str) -> int:
    """An upper bound on the container entries in `text`, from
    three C-speed counts: entries never outnumber the commas plus
    the containers (each non-empty container holds its commas plus
    one), and commas or brackets inside strings only inflate the
    bound, never shrink it. A text whose bound is at or under a
    total-entry cap is within that cap without a scan -- repeated
    keys included, since their commas are counted too. Past the
    cap the bound proves nothing: only the exact scan below can
    tell structure from string content."""
    return text.count(",") + text.count("{") + text.count("[")


def json_entry_cap_crossed(
    text: str, total_cap: int, top_cap: int | None = None
) -> str | None:
    """Which entry cap `text` crosses, by exact token scan:
    ``"total"`` when its container entries in total (every object
    member and array item, nested containers adding their own,
    the top level's members included) pass `total_cap`, ``"top"``
    when `top_cap` is given and the top-level object's members
    pass it (a top level that is not an object has no members),
    else None. Exactly at a cap crosses nothing.

    Counted exactly as the other three implementations' strict
    parsers count while parsing (an object member once, an array
    item once, a repeated key still an entry in the text).
    Brackets, commas and colons inside a string are not structure,
    escapes included. Best effort on malformed text --
    `json.loads` is still the judge of validity -- but never a
    false verdict on well-formed JSON. The scan stops at the entry
    that crosses a cap instead of counting a hostile text whole,
    so a crossed verdict names the cap, never an exact count; a
    member crossing both caps at once is named ``"top"``, the
    narrower fact. Callers clear ordinary text with
    `json_entry_upper_bound` first: this scan is linear, but in
    Python, not at C speed."""
    entries = 0
    top_entries = 0
    stack: list[str] = []
    value_next = True  # the next token starts a value, not a key
    key_next = False  # the next string is an object key
    for token in _json_tokens(text):
        if token == "{" or token == "[":
            if value_next and stack and stack[-1] == "[":
                entries += 1  # this container is an array item
                if entries > total_cap:
                    return "total"
            stack.append(token)
            value_next = token == "["
            key_next = token == "{"
        elif token == "}" or token == "]":
            if stack:
                stack.pop()
            value_next = key_next = False
        elif token == ",":
            value_next = bool(stack) and stack[-1] == "["
            key_next = bool(stack) and stack[-1] == "{"
        elif token == ":":
            value_next = True
            key_next = False
        elif key_next and token.startswith('"'):
            entries += 1  # one object member, key and value together
            if top_cap is not None and len(stack) == 1:
                top_entries += 1  # a member of the top-level object
                if top_entries > top_cap:
                    return "top"
            if entries > total_cap:
                return "total"
            key_next = False
        else:  # a string value or a scalar
            if value_next and stack and stack[-1] == "[":
                entries += 1
                if entries > total_cap:
                    return "total"
            value_next = False
    return None


def json_packet_entries_too_many(text: str) -> bool:
    """True when `text` carries more than `MAX_JSON_PACKET_ENTRIES`
    container entries in total (see `json_entry_cap_crossed` for
    the counting). Two phases, like the depth check above: the
    C-speed upper bound clears an honest packet without a scan,
    and only a text that could pass the cap pays the exact token
    scan."""
    if json_entry_upper_bound(text) <= MAX_JSON_PACKET_ENTRIES:
        return False
    return json_entry_cap_crossed(text, MAX_JSON_PACKET_ENTRIES) is not None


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


def ttl_chain_step(value: bytes) -> bytes:
    """One hash-chain step: the first 16 bytes of SHA-256(value)."""
    return hashlib.sha256(value).digest()[:16]


def _ttl_chain_steps(value: bytes, count: int) -> bytes:
    for _ in range(count):
        value = ttl_chain_step(value)
    return value


def new_ttl_chain(ttl: int = DEFAULT_TTL) -> tuple[str, bytes]:
    """A fresh (packet_id, ttl_proof) pair for a packet created at `ttl`.

    The originator's random 16-byte seed is the proof at TTL 5; the
    signed packet_id is the commitment six steps ahead of the seed, so
    every TTL in 0..5 has a proof exactly ``ttl + 1`` steps short of
    the commitment. A TTL outside 0..5 still gets a pair (the proof is
    the seed, or past the commitment for a negative TTL) so such a
    packet can be encoded and rejected by the receiver as invalid,
    instead of failing to construct.
    """
    seed = secrets.token_bytes(16)
    packet_id = _ttl_chain_steps(seed, DEFAULT_TTL + 1).hex()
    proof = _ttl_chain_steps(seed, max(0, DEFAULT_TTL - ttl))
    return packet_id, proof


def ttl_proof_valid(packet_id: object, ttl: object, proof: object) -> bool:
    """True when `proof` authenticates `ttl` against `packet_id`.

    Exactly the receiver rule: ``0 <= ttl <= 5``, the proof is 16 raw
    bytes, and ``step^(ttl+1)(proof)`` is the signed commitment.
    """
    if type(ttl) is not int or not 0 <= ttl <= DEFAULT_TTL:
        return False
    if not isinstance(proof, bytes) or len(proof) != 16:
        return False
    if not isinstance(packet_id, str):
        return False
    try:
        commitment = bytes.fromhex(packet_id)
    except ValueError:
        return False
    if len(commitment) != 16 or commitment.hex() != packet_id:
        return False
    return _ttl_chain_steps(proof, ttl + 1) == commitment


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
    # None (the default) means "generate a hash chain": __post_init__
    # fills in the commitment and the proof for this TTL. An explicit
    # packet_id with no proof is a placeholder the signer replaces
    # (see `sign`); an explicit id AND proof are kept as given
    # (decoded packets, copies, conformance vectors).
    packet_id: str | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    signature: bytes | None = None
    ttl_proof: bytes | None = None

    def __post_init__(self) -> None:
        if self.packet_id is None:
            if (
                isinstance(self.ttl_proof, bytes)
                and len(self.ttl_proof) == 16
                and type(self.ttl) is int
                and 0 <= self.ttl <= DEFAULT_TTL
            ):
                # A proof without an id: the commitment is the value
                # ttl + 1 steps ahead of the proof.
                self.packet_id = _ttl_chain_steps(
                    self.ttl_proof, self.ttl + 1
                ).hex()
            else:
                self.packet_id, self.ttl_proof = new_ttl_chain(self.ttl)

    # -- construction ------------------------------------------------------

    def fields_for_signing(self) -> dict[str, Any]:
        """All fields that go into the signature (everything except it and the TTL).

        The TTL (and its hash-chain proof) is deliberately LEFT OUT of
        the signature: each relay decreases the TTL by 1, and if it were
        signed, the original signature would stop being valid at the
        first hop. The hop count is authenticated instead by the chain
        committed to in the signed `packet_id` (see the module
        docstring): a relay can advance the proof to spend a hop, but
        nobody can rewind it to inflate the TTL of a captured copy.
        The receiver rejects a TTL outside 0..DEFAULT_TTL and any proof
        that does not hash forward to the commitment.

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
        of the signature, it stays valid across all relay hops. A
        packet built with an explicit `packet_id` but no `ttl_proof`
        gets a fresh hash chain here — the id is replaced by the new
        commitment BEFORE signing, because the commitment is what the
        signature must cover; the explicit id was only a placeholder.
        An explicit id with its proof is kept exactly as given.
        """
        if self.ttl_proof is None:
            self.packet_id, self.ttl_proof = new_ttl_chain(self.ttl)
        self.signature = sign_fn(canonical_bytes(self.fields_for_signing()))
        return self

    def verify(self, verify_fn) -> bool:
        """Verify the signature AND the TTL hash-chain proof.

        Both must hold: the signature covers the commitment in
        `packet_id`, and the proof must authenticate the current TTL
        against that commitment. A captured copy inflated to a higher
        TTL fails here even though its signature is genuine.
        """
        if self.signature is None:
            return False
        if not ttl_proof_valid(self.packet_id, self.ttl, self.ttl_proof):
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
        if not isinstance(self.ttl_proof, bytes) or len(self.ttl_proof) != 16:
            # No legacy form: a packet without its proof cannot be
            # encoded at all, rather than emitting a frame every
            # receiver must reject.
            raise ValueError("packet has no ttl_proof to encode")
        data = self.fields_for_signing()
        data["version"] = PROTOCOL_VERSION
        data["ttl"] = self.ttl
        data["ttl_proof"] = _b64encode(self.ttl_proof)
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
            "destination", "ttl", "ttl_proof", "timestamp", "payload",
            "signature",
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
            type_name = _str_field("type")
            try:
                pkt_type = PacketType(type_name)
            except ValueError:
                # The enum's own message quotes the whole token, and
                # the token is the sender's: same message, bounded
                # (see rmp.limits.error_token).
                raise ValueError(
                    f"{error_token(type_name, quote=True)} is not a "
                    "valid PacketType"
                ) from None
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
            ttl = _int_field("ttl")
            packet_id = _str_field("packet_id")
            ttl_proof = _b64decode(data["ttl_proof"])
            if not ttl_proof_valid(packet_id, ttl, ttl_proof):
                # The proof is part of the wire form, not an optional
                # extra: a missing/mismatched proof (an inflated TTL
                # on a captured copy is exactly that) is malformed,
                # rejected here before dedup or neighbor learning can
                # record anything about the packet.
                raise ValueError("ttl_proof does not authenticate the ttl")
            return cls(
                type=pkt_type,
                origin=_str_field("origin"),
                origin_pubkey=_b64decode(data["origin_pubkey"]),
                destination=_str_field("destination"),
                payload=dict(payload),
                ttl=ttl,
                packet_id=packet_id,
                timestamp=_str_field("timestamp"),
                signature=signature,
                ttl_proof=ttl_proof,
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
        return cls._from_json_bytes(raw)

    @classmethod
    def _from_json_bytes(cls, raw: bytes) -> "Packet":
        """The JSON decoder `from_bytes` runs, without its frame
        cap: every other rule (entries, depth, duplicate keys,
        exact field types, the TTL proof) exactly as a receiver
        applies it. Split out for the faithful-spelling proof
        below, which must judge a spelling past the receiver cap
        too -- a sender refusing an oversized packet names its
        real size, and only a spelling proved faithful has a size
        worth naming. Never a door for wire bytes: `from_bytes`
        holds the cap before calling this."""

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
                    # The key is the sender's token: quoted bounded
                    # (see rmp.limits.error_token), never raw.
                    raise ValueError(
                        f"duplicate JSON key: {error_token(key, quote=True)}"
                    )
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
            text = raw.decode("utf-8")
            if json_packet_entries_too_many(text):
                # The JSON twin of the CBOR entry cap (SPEC 2.2):
                # refused before the entries are materialized, in
                # all four implementations. Wire packet only --
                # the store and payment-queue files hold many
                # packets and are never capped here. Checked
                # before the depth scan, which walks every
                # bracket: nesting that deep carries that many
                # entries too, so this refuses it at entry 1,025
                # instead of after a whole-frame walk.
                raise ValueError(
                    f"JSON packet carries more than "
                    f"{MAX_JSON_PACKET_ENTRIES} container entries"
                )
            if json_nesting_too_deep(text):
                # The other three parsers reject a value deeper
                # than 64 levels; accepting it here relayed what
                # they drop (see MAX_JSON_DEPTH).
                raise ValueError(
                    f"JSON nesting deeper than {MAX_JSON_DEPTH} levels"
                )
            data = json.loads(
                text,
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
        """Copy of the packet with one hop spent, ready to relay.

        The TTL decreases by 1 AND the hash-chain proof advances by one
        step, so the copy proves its smaller TTL against the same
        signed commitment. The original signature is KEPT: since the
        TTL and proof are not part of the signature, it stays valid
        across all hops. The `packet_id` is also kept — it is what
        lets other nodes recognize they have already seen this packet
        and not relay it again. There is deliberately no way to copy a
        packet to a HIGHER TTL: the earlier chain values were never
        disclosed, so nobody — relay, fallback flood, or attacker with
        a captured copy — can rewind the hop budget.
        """
        if not isinstance(self.ttl_proof, bytes) or len(self.ttl_proof) != 16:
            raise ValueError("packet has no ttl_proof to advance")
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
            ttl_proof=ttl_chain_step(self.ttl_proof),
        )


# Faithful wire spellings. Encoding a packet can succeed and still
# produce a frame no receiver can accept, which is worse than an
# exception: the link layer reports the destination reached, the
# receiver drops the frame as invalid, and the packet leaves
# store-and-forward without arriving anywhere (measured Dec/2026,
# simulation: each shape below relayed "successfully" to an empty
# inbox, with nothing left queued).
#
# * CBOR is LOSSY for packets the schema gate tolerates. The
#   per-type shapes drop payload extra fields from a newer sender
#   and fill defaults a bare payload omitted (``{"text": ...}``
#   gains ``"encrypted": False``), and the timestamp travels as
#   integer microseconds, so a signed ``...Z``, ``...+00`` or
#   millisecond spelling decodes as ``...+00:00`` with six digits.
#   The signature covers the original fields, so the transcoded
#   frame fails verification at every receiver. A junk-base64
#   encrypted envelope at least raised; these did not.
# * JSON has no spelling for a non-finite float, but the platform
#   encoder writes the ``NaN``/``Infinity`` literals anyway --
#   exactly what every receiver here rejects as malformed. A
#   non-finite extra field arrives legitimately over CBOR (or as
#   a JSON ``1e999``), verifies, and then poisoned its own JSON
#   relay.
# * Either encoding past ``MAX_PACKET_BYTES`` is dropped at the
#   receiver's door, however wide a transport profile claims to
#   be: a queue written before the send-size caps, retried over a
#   profile wider than the receiver cap, counted its oversized
#   packet delivered and deleted it.
#
# So a transmission (or a queue) asks for a SPELLING, not an
# encoding: bytes within the receiver cap that decode to the very
# fields the signature covers, or None when this packet has none
# in that encoding. None is a property of the packet, never an
# exception for the transport callback that delivered it.

def _carries_whole(packet: Packet, decoded: Packet) -> bool:
    """Whether `decoded` is `packet` whole: the TTL, its proof and
    the signature unchanged, and the signed content as the
    signature's own input -- the canonical signing bytes, the one
    comparison the signature cares about. That covers every lossy
    shape (extra fields dropped, defaults filled, a timestamp
    respelled, an origin the public key does not hash to, a
    non-string dict key coerced exactly as the signing form already
    coerced it) without a hand-kept list of them to drift from the
    codecs. Exact equality answers first, so an ordinary packet
    pays no canonical serialization for the proof; only a packet
    the decoder spells differently without changing the signed
    content (a coerced key, a NaN) reaches the comparison below."""
    if decoded == packet:
        return True
    return (
        decoded.ttl == packet.ttl
        and decoded.ttl_proof == packet.ttl_proof
        and decoded.signature == packet.signature
        and canonical_bytes(decoded.fields_for_signing())
        == canonical_bytes(packet.fields_for_signing())
    )


def _json_spelling(packet: Packet, cap: int | None = None) -> bytes | None:
    try:
        raw = json.dumps(
            packet.to_dict(), sort_keys=True, allow_nan=False
        ).encode("utf-8")
        if cap is not None and len(raw) > cap:
            return None
        decoded = Packet._from_json_bytes(raw)
        return raw if _carries_whole(packet, decoded) else None
    except Exception:
        return None


def _cbor_spelling(packet: Packet, cap: int | None = None) -> bytes | None:
    try:
        raw = packet.to_cbor()
        if cap is not None and len(raw) > cap:
            return None
        from rmp.codec import decode_packet

        decoded = decode_packet(raw)
        return raw if _carries_whole(packet, decoded) else None
    except Exception:
        return None


def json_wire_bytes(packet: Packet) -> bytes | None:
    """`packet` as JSON a receiver can accept, or None.

    Byte-identical to `Packet.to_bytes` when it returns bytes; the
    differences are the refusals, proved by the receiver's own
    decoder rather than listed: a non-finite float anywhere in the
    payload (`allow_nan=False`, instead of the ``NaN``/``Infinity``
    literals receivers reject), a frame past ``MAX_PACKET_BYTES``,
    whatever `to_bytes` itself raises for (no ttl_proof, an
    unserializable payload) -- and, for a packet built in-process
    rather than decoded off the wire, everything that decoder
    refuses (an id that is not the hash-chain commitment, a proof
    that does not authenticate the TTL, entries or nesting past
    the wire caps, a key repeated through JSON's string coercion).
    JSON spells the signed dict itself, so a decoded packet always
    round-trips; the proof is what keeps a hand-built packet no
    receiver could accept from counting as spellable. Its price is
    one decode and two canonical encodings per JSON transmission,
    the same price the CBOR spelling already pays, declared where
    the numbers are recorded."""
    return _json_spelling(packet, MAX_PACKET_BYTES)


def cbor_wire_bytes(packet: Packet) -> bytes | None:
    """`packet` as CBOR a receiver can accept, or None.

    None when CBOR cannot be produced (a junk-base64 envelope, a
    payload value the encoder refuses), when the frame is past
    ``MAX_PACKET_BYTES``, and -- the lossy case in the block
    comment above -- when the frame does not decode back to the
    signed fields (see `_carries_whole`). The price is one decode
    and two canonical encodings per CBOR transmission, declared
    where the numbers are recorded; a packet whose JSON fits its
    transport never pays it."""
    return _cbor_spelling(packet, MAX_PACKET_BYTES)


def faithful_wire_bytes(packet: Packet) -> bytes | None:
    """One spelling that carries `packet` whole, or None when no
    spelling this node writes does. Size is NOT judged here: the
    caller holds the spelling to its own cap, so a sender refusing
    an oversized packet names the faithful size -- never a compact
    form that drops signed content, and never a missing spelling
    for a packet that is merely large.

    CBOR first, as the compact form, when the ids are the canonical
    hex fragment headers and the CBOR form are stated in; a
    free-form destination is spelled JSON first (the form that
    carries any address), with CBOR still answering for a packet
    JSON cannot write at all (a non-finite float). Either way only
    a spelling proved whole by the receiver's own decoder is
    returned, so an id that is not the hash-chain commitment --
    which no decoder accepts in any encoding -- answers None."""
    def lower_hex(value: object, length: int) -> bool:
        return (
            isinstance(value, str)
            and len(value) == length
            and all(c in "0123456789abcdef" for c in value)
        )

    if lower_hex(packet.packet_id, 32) and (
        packet.destination == BROADCAST_DESTINATION
        or lower_hex(packet.destination, 64)
    ):
        spellings = (_cbor_spelling, _json_spelling)
    else:
        spellings = (_json_spelling, _cbor_spelling)
    for spelling in spellings:
        raw = spelling(packet)
        if raw is not None:
            return raw
    return None


def has_wire_spelling(packet: Packet) -> bool:
    """True when some receiver could accept `packet` in at least
    one encoding (see the block comment above). JSON first, so
    an ordinary packet never pays a CBOR encode to answer; a
    packet within the cap only as CBOR -- exactly what the
    send-size caps admit at their boundary -- still answers
    True, and one with no spelling at all (oversized in both, or
    oversized as JSON and lossy or unencodable as CBOR) can
    never be delivered by this node, however long it is queued
    or however often it is retried."""
    return (
        json_wire_bytes(packet) is not None
        or cbor_wire_bytes(packet) is not None
    )
