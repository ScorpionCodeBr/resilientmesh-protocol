"""The JSON packet container-entry cap (SPEC section 2.2), exact boundary.

One JSON packet carries at most 1,024 container entries in total --
the same bound and counting as the CBOR frame cap: the sum over
every object and array, an object member counting once (key and
value together), nested containers adding their own, strings and
scalars not entries however long, brackets and commas inside a
string not structure. The largest JSON packet any encoder here
produces carries 21 (a payment-intent packet), but payload extra
fields from a newer sender are tolerated, so the bound is generous
headroom. Without it the 1,000,000-byte packet cap still admitted
~450,000 array items or 100,000 small objects whose parse cost tens
to over a hundred milliseconds of CPU before any signature was
checked (measured Dec/2026). Wire packet only: the store and
payment-queue files hold many packets and are never capped.

The same constructed cases run in JavaScript (impl-js/test.mjs),
Rust (impl-rs/tests/vectors.rs) and Kotlin (CanonicalJsonTest.kt):
the oracle is the SPEC bound and the fixed construction, never the
parser's own constant. Parse level for the boundary, because a bare
array is not a packet, plus the wire door itself past the cap.
"""

import json

import pytest

from rmp.identity import Identity
from rmp.packet import Packet, json_packet_entries_too_many
from rmp.payment import create_intent

CAP = 1_024  # SPEC section 2.2, spelled out: the test is the oracle


def _zeros(n):
    return "[" + ",".join(["0"] * n) + "]"


def _object(n):
    return "{" + ",".join(f'"k{i}":0' for i in range(n)) + "}"


# Commas, brackets, a colon and an escaped quote, 10,000 times over,
# all inside one string: none of it is structure.
_JUNK_STRING = json.dumps(',[{"\\,:}]' * 10_000)

AT_CAP = [
    _zeros(CAP),
    _object(CAP),
    # 2 outer + 511 + 511: the cap is the packet total, not one container.
    f"[{_zeros(511)},{_zeros(511)}]",
    # 1 object member (key and value together) + 1,023 array items.
    '{"a":' + _zeros(CAP - 1) + "}",
    # Empty containers add nothing of their own: 1,024 items here.
    "[" + ",".join(["[]"] * CAP) + "]",
    # Strings are not entries, however long or structural-looking.
    f'[{_JUNK_STRING},"{ "a" * 100_000 }"]',
]

PAST_CAP = [
    _zeros(CAP + 1),
    _object(CAP + 1),
    f"[{_zeros(511)},{_zeros(512)}]",
    '{"a":' + _zeros(CAP) + "}",
    "[" + ",".join(["[]"] * (CAP + 1)) + "]",
    # No container over 100, 10,100 in total: many small containers
    # are the same attack as one large one.
    "[" + ",".join([_zeros(100)] * 100) + "]",
]


@pytest.mark.parametrize("text", AT_CAP)
def test_packet_at_the_entry_cap_is_clear(text):
    assert json_packet_entries_too_many(text) is False
    assert json.loads(text) is not None  # the case really is JSON


@pytest.mark.parametrize("text", PAST_CAP)
def test_packet_past_the_entry_cap_is_malformed(text):
    assert json_packet_entries_too_many(text) is True


def test_the_wire_door_refuses_past_the_cap_before_parsing():
    # A packet-shaped object past the cap is refused for the cap,
    # not parsed whole and then rejected for its fields.
    with pytest.raises(ValueError, match="1024 container entries"):
        Packet.from_bytes(_object(CAP + 1).encode())
    with pytest.raises(ValueError, match="1024 container entries"):
        Packet.from_bytes(('{"a":' + _zeros(450_000) + "}").encode())


def test_a_many_packet_file_is_not_the_wire():
    # The store/queue shape -- hundreds of packet dicts, thousands of
    # entries -- is past the packet cap and must stay loadable: the
    # check lives at the wire door only, never in a file load. The
    # file loads themselves are covered by the store suites; here the
    # point is that this text really is past the cap, so a cap wired
    # into a shared parse would have broken them.
    text = json.dumps({f"id{i}": {"packet": {"ttl": 5}} for i in range(500)})
    assert json_packet_entries_too_many(text) is True
    assert len(json.loads(text)) == 500


def test_largest_real_json_packet_is_nowhere_near_the_cap():
    # A genuine payment-intent packet, the largest JSON packet any
    # encoder here produces: the eleven v1 fields + the one-key
    # payload + the intent's 9 fields = 21 entries, counted on the
    # decoded value independently of the cap scan. It also still
    # decodes whole through the wire door (equivalence).
    payer = Identity.generate("payer")
    payee = Identity.generate("payee")
    packet = create_intent(payer, payee.node_id, 1500, "BRL", "bread").to_packet(payer)
    raw = packet.to_bytes()

    def count(value):
        if isinstance(value, dict):
            return len(value) + sum(count(v) for v in value.values())
        if isinstance(value, list):
            return len(value) + sum(count(item) for item in value)
        return 0

    assert count(json.loads(raw)) == 21
    assert Packet.from_bytes(raw).payload == packet.payload
