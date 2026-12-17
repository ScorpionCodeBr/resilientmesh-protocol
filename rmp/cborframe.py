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
