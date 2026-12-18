"""Store-file entry caps (rmp/store.py): two caps refused intact.

The shared conformance case runs in all four implementations with
the same shapes and the same numbers: top-level members at
4 * max_packets + 512 and container entries in total at
1040 * max_packets + 65,536, exactly at a cap loading normally
and one entry past it refused intact -- never trimmed to the cap,
never quarantined, never overwritten by a later save. The rest
pins the Python enforcement shape (a C-speed entry bound, the
exact token scan only for a file that could be past the total
cap, the top-level cap on the parsed object otherwise) and its
declared edges. Simulation only -- no radio, no field claim.
"""

import json
import time

from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.store import (
    PacketStore,
    store_file_top_entry_cap,
    store_file_total_entry_cap,
)


def _packet(ident, dest, text="stored"):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": text},
    )
    pkt.sign(ident.sign)
    return pkt


def _entry(pkt, stored_at, attempts=0):
    return {
        "destination": pkt.destination,
        "packet": pkt.to_dict(),
        "stored_at": stored_at,
        "attempts": attempts,
    }


def _tiny_members(count):
    """A top-level object of `count` tiny invalid members."""
    return "{" + ",".join(f'"{i}":0' for i in range(count)) + "}"


def _zeros(count):
    """{"a": {"x": [0, ...]}} with `count` zeros: the file carries
    count + 2 container entries in total (the top member, the
    "x" member, and every zero)."""
    return '{"a":{"x":[' + ",".join(["0"] * count) + "]}}"


def _assert_refused_intact(store, path, original, ident, dest):
    """The one refusal, whole: empty in memory, the error
    recorded, no quarantine, the file byte-identical after the
    load and after a later mutation whose save is refused and
    recorded -- while the in-memory queue keeps working."""
    assert len(store) == 0
    assert store.last_load_error
    assert store.quarantined_path is None
    assert path.read_bytes() == original
    assert store.add(_packet(ident, dest)) is True
    assert len(store) == 1  # in memory only
    assert store.last_save_error == store.last_load_error
    assert path.read_bytes() == original
    assert not path.with_name(path.name + ".corrupt").exists()


def test_store_entry_caps_refused_intact_exact_caps_load(tmp_path):
    """Shared conformance case, same numbers in all four
    implementations: store entry caps refused intact, exact caps
    load. max_packets=1 makes the caps 516 top-level members
    (4 + 512) and 66,576 entries in total (1040 + 65,536)."""
    assert store_file_top_entry_cap(1) == 516
    assert store_file_total_entry_cap(1) == 66_576
    a = Identity.generate("A")
    b = Identity.generate("B")

    # (1) Exactly 516 tiny invalid top-level members: loads,
    # empty (no member is a stored packet), no error, no
    # quarantine.
    path = tmp_path / "exact-top.json"
    path.write_text(_tiny_members(516), encoding="utf-8")
    store = PacketStore(path, max_packets=1)
    assert len(store) == 0
    assert store.last_load_error is None
    assert store.quarantined_path is None

    # (2) 517: refused intact, the top-level cap named.
    path = tmp_path / "past-top.json"
    path.write_text(_tiny_members(517), encoding="utf-8")
    original = path.read_bytes()
    store = PacketStore(path, max_packets=1)
    assert "top-level entry load cap" in store.last_load_error
    _assert_refused_intact(store, path, original, a, b.node_id)

    # (3) Exactly 66,576 entries in total (66,574 zeros plus the
    # two members around them): loads, empty, no error.
    path = tmp_path / "exact-total.json"
    path.write_text(_zeros(66_574), encoding="utf-8")
    store = PacketStore(path, max_packets=1)
    assert len(store) == 0
    assert store.last_load_error is None
    assert store.quarantined_path is None

    # (4) One zero more, 66,577 in total: refused intact, the
    # total cap named and no exact count claimed (the scan stops
    # at the crossing entry).
    path = tmp_path / "past-total.json"
    path.write_text(_zeros(66_575), encoding="utf-8")
    original = path.read_bytes()
    store = PacketStore(path, max_packets=1)
    assert "total entry load cap" in store.last_load_error
    assert "66577" not in store.last_load_error
    _assert_refused_intact(store, path, original, a, b.node_id)

    # (5) Honest equivalence, expected by hand from the SPEC
    # rules, not from the code: a valid queue above the packet
    # cap but far below the entry caps still trims as it always
    # did. Five valid packets, max_packets=2, stored five, four,
    # three, two and one hundred seconds ago: the two newest
    # survive, oldest first, three evictions counted, no error,
    # no quarantine.
    now = time.time()
    packets = [_packet(a, b.node_id, f"m{i}") for i in range(5)]
    path = tmp_path / "honest-over.json"
    path.write_text(json.dumps({
        f"k{i}": _entry(pkt, now - (5 - i) * 100)
        for i, pkt in enumerate(packets)
    }), encoding="utf-8")
    store = PacketStore(path, max_packets=2)
    assert [p.packet_id for p in store.all_pending()] == [
        packets[3].packet_id, packets[4].packet_id,
    ]
    assert store.evicted == 3
    assert store.last_load_error is None
    assert store.quarantined_path is None

    # And the store's own file round-trips unchanged: a clean
    # load rewrites nothing and keeps every packet.
    path = tmp_path / "own.json"
    written = PacketStore(path, max_packets=2)
    for pkt in packets[:2]:
        assert written.add(pkt) is True
    original = path.read_bytes()
    reloaded = PacketStore(path, max_packets=2)
    assert [p.packet_id for p in reloaded.all_pending()] == [
        packets[0].packet_id, packets[1].packet_id,
    ]
    assert reloaded.last_load_error is None
    assert path.read_bytes() == original


def test_entry_scan_refuses_top_cap_and_ignores_string_structure(tmp_path):
    """The Python hybrid's scan half: a file whose entry bound
    passes the total cap is judged by the exact token scan before
    any parse. 70,000 tiny members cross the top-level cap first
    (named, with no exact count claimed); commas and brackets
    inside a string are not structure, so a file the bound alone
    would condemn still loads."""
    path = tmp_path / "many.json"
    path.write_text(_tiny_members(70_000), encoding="utf-8")
    original = path.read_bytes()
    store = PacketStore(path, max_packets=1)
    assert "more than 516 top-level" in store.last_load_error
    assert "70000" not in store.last_load_error
    assert store.quarantined_path is None
    assert path.read_bytes() == original

    # One member, one long string full of structure characters
    # (and an escaped quote): the C-speed bound is far past the
    # total cap, the exact scan counts one entry.
    path = tmp_path / "stringy.json"
    path.write_text(
        json.dumps({"a": ',{["' * 30_000}), encoding="utf-8")
    store = PacketStore(path, max_packets=1)
    assert len(store) == 0
    assert store.last_load_error is None
    assert store.quarantined_path is None


def test_shrinking_max_packets_past_the_multiples_refuses_intact(tmp_path):
    """The declared break, on a valid queue: 517 real packets trim
    to 500 under the default configuration, but the same file
    under max_packets=1 (top-level cap 516) is refused untouched
    instead of trimmed to one -- the operator raises the
    configuration or moves the file, nothing is silently lost."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    now = time.time()
    path = tmp_path / "queue.json"
    path.write_text(json.dumps({
        f"k{i}": _entry(_packet(a, b.node_id, f"m{i}"), now - 1000 + i)
        for i in range(517)
    }), encoding="utf-8")
    original = path.read_bytes()

    store = PacketStore(path)  # defaults: caps 2,512 / 585,536
    assert len(store) == 500
    assert store.evicted == 17
    assert store.last_load_error is None
    assert path.read_bytes() == original  # a trim rewrites nothing

    shrunk = PacketStore(path, max_packets=1)
    assert "top-level entry load cap" in shrunk.last_load_error
    _assert_refused_intact(shrunk, path, original, a, b.node_id)


def test_malformed_and_deep_within_the_caps_still_quarantine(tmp_path):
    """Within the entry caps nothing about corruption changed:
    unparseable text, nesting past the depth cap and a top level
    that is not an object are quarantined with their evidence,
    exactly as before the caps."""
    cases = {
        "malformed.json": '{"a": }',
        "deep.json": '{"a":' + "[" * 100 + "0" + "]" * 100 + "}",
        "array.json": "[0, 0, 0]",
    }
    for name, text in cases.items():
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        store = PacketStore(path, max_packets=1)
        assert len(store) == 0, name
        assert store.quarantined_path is not None, name
        assert store.quarantined_path.read_text(encoding="utf-8") == text


def test_byte_cap_is_still_checked_first(tmp_path):
    """A file past both the byte cap and the entry caps is refused
    by its stat size, unread, with the byte cap named -- the
    entry caps never make load read what the byte cap refused."""
    path = tmp_path / "huge.json"
    path.write_text(_zeros(600_000), encoding="utf-8")
    original = path.read_bytes()
    store = PacketStore(path, max_packets=1, max_bytes=1)
    assert "-byte load cap" in store.last_load_error
    assert "entry load cap" not in store.last_load_error
    assert store.quarantined_path is None
    assert path.read_bytes() == original


def test_extreme_max_packets_never_wraps_the_caps(tmp_path):
    """Python integers do not overflow: an absurd max_packets
    makes absurd caps, exactly by the formulas, and an ordinary
    file loads under them; zero keeps the slack terms alone."""
    huge = 10**30
    assert store_file_top_entry_cap(huge) == 4 * huge + 512
    assert store_file_total_entry_cap(huge) == 1040 * huge + 65_536
    assert store_file_top_entry_cap(0) == 512
    assert store_file_total_entry_cap(0) == 65_536

    path = tmp_path / "ordinary.json"
    path.write_text(_tiny_members(600), encoding="utf-8")
    store = PacketStore(path, max_packets=huge)
    assert len(store) == 0
    assert store.last_load_error is None
    assert store.file_top_entry_cap == 4 * huge + 512
    assert store.file_total_entry_cap == 1040 * huge + 65_536


def test_repeated_top_keys_under_the_total_cap_are_the_declared_edge(tmp_path):
    """Declared Python divergence, pinned so it cannot drift in
    silence: this load never rejected repeated keys, and a file
    within the total bound never meets the exact scan, so 600
    repeats of one key (past the 516 top-level cap as text, far
    under the total cap) collapse in the platform parser and
    load empty here, where the strict parsers reject the repeated
    key itself. Past the total bound the scan counts text
    entries, repeats included, as they do."""
    path = tmp_path / "repeats.json"
    path.write_text(
        "{" + ",".join(['"a":0'] * 600) + "}", encoding="utf-8")
    store = PacketStore(path, max_packets=1)
    assert len(store) == 0
    assert store.last_load_error is None

    path = tmp_path / "many-repeats.json"
    path.write_text(
        "{" + ",".join(['"a":0'] * 70_000) + "}", encoding="utf-8")
    original = path.read_bytes()
    store = PacketStore(path, max_packets=1)
    assert "top-level entry load cap" in store.last_load_error
    assert store.quarantined_path is None
    assert path.read_bytes() == original


def test_entry_refusal_survives_a_batch(tmp_path):
    """A batch scope defers the save, never the refusal: mutations
    inside it work in memory and the one save at exit records the
    refusal instead of writing."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    path = tmp_path / "past.json"
    path.write_text(_zeros(66_575), encoding="utf-8")
    original = path.read_bytes()
    store = PacketStore(path, max_packets=1)
    with store.batch():
        assert store.add(_packet(a, b.node_id)) is True
    assert len(store) == 1
    assert store.last_save_error == store.last_load_error
    assert path.read_bytes() == original
