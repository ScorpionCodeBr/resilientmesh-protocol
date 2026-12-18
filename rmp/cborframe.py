"""Strict CBOR decoding for wire frames (SPEC, section 2.2).

Every CBOR frame decoder (packet, fragment, ACK, beacon, route
update, rotation, revocation) goes through :func:`loads_frame`, so
the Python reference and the Android decoder read the same bytes
the same way. Plain ``cbor2.loads`` did not:

* it ignores **trailing bytes** after the first value, so a signed
  packet or beacon with junk appended decoded and verified here
  while the Android decoder rejected the same frame;
* it accepts **indefinite-length** maps, arrays and strings
  (``0xbf``/``0x9f``/``0x7f``/``0x5f`` ... ``0xff``), a second
  spelling of the definite-length frame the encoder writes, which
  the Android decoder rejects;
* it nests 400 containers deep by default, where the Android
  decoder stops at 64.

A repeated map key was already rejected at every call site
(``allow_duplicate_keys=False``); that rule lives here now too, so
no future frame decoder can forget it.
"""

from __future__ import annotations

import io
from typing import Any

import cbor2

#: Deepest container nesting a frame may carry. Real RMP frames
#: nest a handful of levels; 64 is generous headroom, and it is the
#: bound the Android decoder enforces.
MAX_FRAME_DEPTH = 64

#: Largest beacon counter or route sequence number on the wire:
#: both fields are 1..2,147,483,647, the positive int32 range
#: (SPEC sections 4.4 and 4.7). The bound used to be unstated, so
#: the implementations invented different ranges and a crafted
#: huge route seqno -- the seqno is not origin-authenticated --
#: was stored and re-advertised by honest relays in two-entry
#: chunks that strict neighbors rejected whole, taking the
#: innocent co-chunked destination with it. A value past the cap
#: makes the whole frame malformed at decode, never clamped (a
#: clamped seqno is a generation no origin issued); the table,
#: presence and creation paths refuse it too. No legitimate frame
#: comes close: the beacon counter would need some 2,000 years of
#: uninterrupted uptime, and the route seqno changes only on
#: restart or retraction.
MAX_WIRE_COUNTER = 2_147_483_647


def wire_counter_in_range(value: Any) -> bool:
    """True when `value` is a legal beacon counter / route seqno:
    an int (never a bool -- CBOR ``true`` decodes to ``True``,
    which equals 1) in 1..``MAX_WIRE_COUNTER``."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_WIRE_COUNTER
    )


def has_exact_keys(data: Any, required, optional=()) -> bool:
    """True when `data` is a map carrying exactly the encoder's keys.

    `required` keys must all be present; `optional` keys may be
    present or absent; anything else is malformed (SPEC 6.3: a
    control frame carries no extra fields). Keys must be exact
    ints: CBOR ``true`` decodes to Python ``True``, which equals
    and hashes like ``1``, so a plain set comparison would let a
    boolean key pass as key 1.
    """
    if not isinstance(data, dict):
        return False
    keys = list(data)
    if any(type(key) is not int for key in keys):
        return False
    required_set = set(required)
    return required_set <= set(keys) <= required_set | set(optional)


def loads_frame(raw: bytes) -> Any:
    """Decode exactly one CBOR value from `raw` (raises on malformed).

    The whole input must be the frame: trailing bytes, an
    indefinite-length container or string, a repeated map key, or
    nesting deeper than ``MAX_FRAME_DEPTH`` are all malformed.
    """
    stream = io.BytesIO(raw)
    decoder = cbor2.CBORDecoder(
        stream,
        allow_duplicate_keys=False,
        allow_indefinite=False,
        max_depth=MAX_FRAME_DEPTH,
    )
    value = decoder.decode()
    if stream.read():
        raise ValueError("trailing bytes after CBOR frame")
    return value
