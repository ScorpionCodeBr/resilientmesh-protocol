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
  decoder stops at 64;
* it materializes however many container entries a frame declares
  (a ~1 MB map can carry ~200,000), and it interprets CBOR tags
  (an epoch tag reads as a datetime, a bignum tag as an integer),
  where the other decoders reject tags outright.

A repeated map key was already rejected at every call site
(``allow_duplicate_keys=False``); that rule lives here now too, so
no future frame decoder can forget it.
"""

from __future__ import annotations

import io
from typing import Any

import cbor2

from rmp.limits import error_repr, error_token

#: Deepest container nesting a frame may carry. Real RMP frames
#: nest a handful of levels; 64 is generous headroom, and it is the
#: bound the Android decoder enforces.
MAX_FRAME_DEPTH = 64

#: Most container entries one CBOR frame may carry in total
#: (SPEC section 2.2): the sum, over every map and array in the
#: frame, of that container's entries -- a map entry counts once
#: (its key and value are not two), containers nested in keys or
#: values add their own entries, and strings, byte strings and
#: scalars are not entries. The largest frame any encoder here
#: produces carries 20 (a payment-intent packet: 10 packet keys,
#: the one-key payload, the intent's 9 fields; a two-route update
#: carries 12, a fragment at most 8, every other control frame 7),
#: but payload extra fields from a newer sender are tolerated, so
#: no tight bound exists to declare. 1,024 is over fifty times the
#: largest real frame, like the depth bound above is headroom, not
#: a fit. Without it the 1,000,000-byte packet cap still admitted
#: a map of ~200,000 entries whose decode cost hundreds of
#: milliseconds of CPU before any signature was checked
#: (measured Dec/2026) -- the byte cap bounded the radio, not the
#: work. Past the cap the frame is malformed whole, rejected at
#: the container header that crosses it, before its contents are
#: materialized.
MAX_FRAME_ENTRIES = 1_024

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


def _check_frame_entries(raw: bytes) -> None:
    """Refuse a frame past ``MAX_FRAME_ENTRIES`` before decoding it.

    ``cbor2`` has no entry cap and no hook that sees a container
    header before materializing its contents, so this walks the
    item headers of the first value only -- strings are skipped by
    their declared length, nothing is built -- and charges each
    map/array its declared count, raising at the header that
    crosses the cap. The work is bounded by the cap, not by the
    frame: a 200,000-entry map is refused at its five-byte header,
    and many small containers are refused as soon as their sum
    crosses. A CBOR tag is refused here too: no RMP frame carries
    one (SPEC section 2.2), the other three decoders reject tags,
    and ``cbor2`` would otherwise interpret one -- a bignum-tagged
    TTL read as the plain integer, a second spelling only this
    side accepted — or make the scan follow a tag chain no entry
    count bounds.

    Anything the scan cannot walk cleanly — truncation, a
    reserved or indefinite-length header, a break code, a string
    overrunning the frame — is left to ``cbor2`` below, which
    rejects it with its own verdict; by then at most
    ``MAX_FRAME_ENTRIES`` entries precede the bad header, so that
    decode is bounded too. Trailing bytes after the first value
    are likewise the caller's check, never scanned.
    """
    pos = 0
    end = len(raw)
    entries = 0
    expected = 1  # items still owed to finish the first value
    while expected:
        if pos >= end:
            return
        initial = raw[pos]
        pos += 1
        expected -= 1
        major = initial >> 5
        info = initial & 0x1F
        if major == 6:
            raise ValueError("CBOR tags are malformed in RMP frames")
        if info < 24:
            argument = info
        elif info < 28:
            # 24/25/26/27 carry 1/2/4/8 argument bytes -- for major
            # 7 the simple value and the half/single/double float
            # have the same widths, so one rule walks every major.
            width = 1 << (info - 24)
            if pos + width > end:
                return
            argument = int.from_bytes(raw[pos : pos + width], "big")
            pos += width
        else:
            return  # reserved, indefinite or break: cbor2's verdict
        if major in (2, 3):
            pos += argument
            if pos > end:
                return
        elif major in (4, 5):
            entries += argument
            if entries > MAX_FRAME_ENTRIES:
                raise ValueError(
                    f"CBOR frame carries more than {MAX_FRAME_ENTRIES} "
                    "container entries"
                )
            # A map entry is two items on the wire, one entry here.
            expected += argument if major == 4 else 2 * argument


def loads_frame(raw: bytes) -> Any:
    """Decode exactly one CBOR value from `raw` (raises on malformed).

    The whole input must be the frame: trailing bytes, an
    indefinite-length container or string, a repeated map key, a
    CBOR tag, nesting deeper than ``MAX_FRAME_DEPTH``, or more
    than ``MAX_FRAME_ENTRIES`` container entries in total are all
    malformed.
    """
    _check_frame_entries(raw)
    stream = io.BytesIO(raw)
    decoder = cbor2.CBORDecoder(
        stream,
        allow_duplicate_keys=False,
        allow_indefinite=False,
        max_depth=MAX_FRAME_DEPTH,
    )
    try:
        value = decoder.decode()
    except Exception as exc:
        bounded = _bounded_decode_error(exc)
        if bounded is exc:
            raise
        # From None: the original quotes the whole token, so
        # chaining it would print in a traceback exactly what
        # bounding the message kept out.
        raise bounded from None
    if stream.read():
        raise ValueError("trailing bytes after CBOR frame")
    return value


def _bounded_decode_error(exc: Exception) -> Exception:
    """A ``cbor2`` decode error with any sender token bounded.

    The one decode error that quotes input is the duplicate map
    key (``error decoding map: Duplicate map key: <repr>``; tags,
    the other door to a quoted token, are refused before decoding),
    and a packet frame inside every byte cap could mint a
    400,000-character exception through it (measured Dec/2026).
    The key is recovered from the quoted ``repr`` so a short key's
    message stays byte-identical and a long one is truncated with
    its true total (see :func:`rmp.limits.error_repr`); a ``repr``
    that does not read back as a literal is bounded as rendered
    text instead. Every other error passes through untouched.
    """
    message = str(exc)
    marker = "Duplicate map key: "
    head, found, rendered = message.partition(marker)
    if not found:
        return exc
    import ast

    try:
        key = ast.literal_eval(rendered)
    except (SyntaxError, ValueError):
        bounded = error_token(rendered)
    else:
        bounded = error_repr(key)
    if head + marker + bounded == message:
        return exc
    return ValueError(head + marker + bounded)
