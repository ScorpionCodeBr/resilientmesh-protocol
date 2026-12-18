"""The CBOR container-entry cap (SPEC section 2.2), exact boundary.

One frame carries at most 1,024 container entries in total: the sum
over every map and array in it, a map entry counting once,
containers nested in keys or values adding their own, strings and
scalars not entries. The largest frame any encoder here produces
carries 20 (a payment-intent packet), but payload extra fields
from a newer sender are tolerated, so the bound is generous
headroom like the 64-level depth bound. Without it the
1,000,000-byte packet cap still admitted a map of ~200,000 entries
whose decode cost hundreds of milliseconds of CPU before any
signature was checked (measured Dec/2026).

The same constructed cases run in JavaScript (impl-js/test.mjs),
Rust (impl-rs/tests/vectors.rs) and Kotlin (CborTest.kt): the
oracle is the SPEC bound and the fixed construction, never the
decoder's own constant. Decoder level on purpose — a bare array
is not a packet, and a packet-level case would be rejected for its
shape with or without the cap, proving nothing.
"""

import cbor2
import pytest

from rmp.cborframe import loads_frame
from rmp.identity import Identity
from rmp.packet import Packet
from rmp.payment import create_intent

CAP = 1_024  # SPEC section 2.2, spelled out: the test is the oracle


def _zeros(n):
    return [0] * n


def _int_map(n):
    return {i: 0 for i in range(n)}


def _key_container(n):
    # A one-entry map whose key is an array of n zeros: 1 + n entries.
    return b"\xa1" + cbor2.dumps(_zeros(n)) + b"\x00"


AT_CAP = [
    cbor2.dumps(_zeros(CAP)),
    cbor2.dumps(_int_map(CAP)),
    # 2 outer + 511 + 511: the cap is the frame total, not one container.
    cbor2.dumps([_zeros(511), _zeros(511)]),
    # 1 map entry (key and value together) + 1,023 array items.
    cbor2.dumps({1: _zeros(CAP - 1)}),
    _key_container(CAP - 1),
    # Strings are not entries, however long: two items here.
    cbor2.dumps([b"x" * 100_000, "a" * 100_000]),
]

PAST_CAP = [
    cbor2.dumps(_zeros(CAP + 1)),
    cbor2.dumps(_int_map(CAP + 1)),
    cbor2.dumps([_zeros(511), _zeros(512)]),
    cbor2.dumps({1: _zeros(CAP)}),
    _key_container(CAP),
    # No container over 100, 10,100 in total: many small containers
    # are the same attack as one large one.
    cbor2.dumps([_zeros(100)] * 100),
]


@pytest.mark.parametrize("raw", AT_CAP)
def test_frame_at_the_entry_cap_decodes(raw):
    assert loads_frame(raw) is not None


@pytest.mark.parametrize("raw", PAST_CAP)
def test_frame_past_the_entry_cap_is_malformed(raw):
    with pytest.raises(ValueError, match="1024 container entries"):
        loads_frame(raw)


def test_huge_declaration_is_refused_at_its_header():
    # A five-byte header declaring 200,000 map entries, with no body
    # at all: refused for the cap, not after a decode that discovers
    # the truncation entry by entry.
    with pytest.raises(ValueError, match="1024 container entries"):
        loads_frame(b"\xba" + (200_000).to_bytes(4, "big"))


def test_cbor_tag_is_malformed_here_too():
    # SPEC section 2.2 already made tags malformed and the other
    # three decoders reject them, but cbor2 interprets one: an epoch
    # tag read as a datetime and a bignum tag as the plain integer,
    # so a tagged TTL was a second spelling only this side accepted.
    for raw in (b"\xc1\x01", b"\xc2\x41\x05", b"\xa1\x01\xc2\x41\x05"):
        with pytest.raises(ValueError, match="tags are malformed"):
            loads_frame(raw)


def test_largest_real_frame_is_nowhere_near_the_cap():
    # A genuine payment-intent packet, the largest frame any encoder
    # here produces: 10 packet keys + the one-key payload + the
    # intent's 9 fields = 20 entries, counted on the decoded value
    # independently of the decoder's scan.
    payer = Identity.generate("payer")
    payee = Identity.generate("payee")
    packet = create_intent(payer, payee.node_id, 1500, "BRL", "bread").to_packet(payer)
    raw = packet.to_cbor()

    def count(value):
        if isinstance(value, dict):
            return len(value) + sum(count(k) + count(v) for k, v in value.items())
        if isinstance(value, (list, tuple)):
            return len(value) + sum(count(item) for item in value)
        return 0

    assert count(loads_frame(raw)) == 20
    assert Packet.from_cbor(raw).payload == packet.payload
