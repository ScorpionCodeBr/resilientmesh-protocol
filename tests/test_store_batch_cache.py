"""Save coalescing + per-entry serialization cache (rmp/store.py).

The defect these tests pin down was measured, not guessed: the store
rewrote its whole JSON file on every mutation, so a retry sweep did
two whole-file rewrites per stored packet (mark_attempt + remove) --
quadratic in queue size, seconds of CPU at the declared caps, in
exactly the moment a destination reappears. A single small packet
stored at the byte cap also re-serialized every large entry already
queued.

Two fixes, two kinds of proof here:

1. A batch scope coalesces a sweep's mutations into ONE atomic save
   at scope exit. Proven by COUNTING actual saves (the `_save`
   method, which is the write itself), never by timing.
2. Each entry's serialized JSON bytes are cached in memory and
   invalidated only when that entry changes (written in bounded
   chunks, never as one whole-queue string). The file must stay
   BYTE-IDENTICAL to the uncached serializer this implementation
   always used -- `json.dumps` of the whole entries mapping, with
   its default separators and ASCII escaping. The oracle below
   rebuilds that old serializer independently, from the logical
   state the test itself tracks (keys in insertion order, each
   entry's destination/packet/stored_at/attempts), and never reads
   the store's cache or its private entries.
"""

import copy
import json
import stat
from types import SimpleNamespace

import pytest

import rmp.store as store_module
from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.router import Router
from rmp.store import PacketStore
from tests.conftest import make_node

T0 = 1_700_000_000.1234567


@pytest.fixture
def clock(monkeypatch):
    """A store clock the test moves by hand, so every `stored_at`
    is a value the test chose, not one read back out of the store."""
    now = [T0]
    monkeypatch.setattr(
        store_module, "time", SimpleNamespace(time=lambda: now[0]))
    return now


def _packet(ident, dest, text="stored", ttl=5, payload=None, **kwargs):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload=payload if payload is not None else {"text": text},
        ttl=ttl,
        **kwargs,
    )
    pkt.sign(ident.sign)
    return pkt


def _entry(packet, stored_at, attempts=0):
    """One logical entry, in the field order the file has always
    carried (destination, packet, stored_at, attempts). Deep-copied:
    the oracle is a snapshot, and to_dict shares the payload."""
    return {
        "destination": packet.destination,
        "packet": copy.deepcopy(packet.to_dict()),
        "stored_at": stored_at,
        "attempts": attempts,
    }


def _key(packet):
    return f"{packet.origin}:{packet.packet_id}"


def _old_serializer(logical):
    """The pre-cache file bytes for a logical store: one
    `json.dumps` of the whole mapping, defaults and all, UTF-8.
    This is the oracle; the cached save must match it exactly."""
    return json.dumps(logical).encode("utf-8")


def _count_saves(store):
    """Count actual writes: `_save` is the atomic file write
    itself, so wrapping it counts saves, not save requests."""
    counter = {"n": 0}
    original = store._save

    def counting():
        counter["n"] += 1
        original()

    store._save = counting
    return counter


# -- 1. the sweep -------------------------------------------------------


def test_retry_sweep_saves_once_not_twice_per_packet(tmp_path, clock):
    """30 stored packets, all delivered: ONE save, not 60.

    Against the pre-fix code this counted 60 saves (a mark_attempt
    rewrite and a remove rewrite per packet). The transmit callback
    also pins the durability order: inside the sweep the file is
    still the pre-sweep file, so a crash mid-sweep leaves every
    packet that was stored before it -- delivered copies may be
    retried after a restart (at-least-once; dedup handles copies),
    and nothing stored beforehand is lost.
    """
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, b, d = (Identity.generate(n) for n in "ABD")
    packets = [_packet(a, d.node_id, f"queued {i}") for i in range(30)]
    for pkt in packets:
        assert store.add(pkt) is True
    pre_sweep = path.read_bytes()
    seen_on_disk = []

    def transmit(packet):
        seen_on_disk.append(path.read_bytes())
        return {d.node_id}

    router = Router(b.node_id, lambda pkt: None, transmit, store=store)
    saves = _count_saves(store)
    delivered = router.retry_pending(d.node_id)
    assert delivered == [p.packet_id for p in packets]
    assert saves["n"] == 1
    assert seen_on_disk == [pre_sweep] * 30  # nothing durable mid-sweep
    assert path.read_bytes() == b"{}"
    assert len(store) == 0


def test_undelivered_sweep_saves_once_and_keeps_attempt_counts(
        tmp_path, clock):
    """Nobody reached: the attempts still land, in one save, and the
    file is the old serializer's bytes for the new logical state."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, b, d = (Identity.generate(n) for n in "ABD")
    packets = [_packet(a, d.node_id, f"queued {i}") for i in range(12)]
    for pkt in packets:
        store.add(pkt)
    router = Router(
        b.node_id, lambda pkt: None, lambda pkt: set(), store=store)
    saves = _count_saves(store)
    assert router.retry_pending(d.node_id) == []
    assert saves["n"] == 1
    logical = {_key(p): _entry(p, T0, attempts=1) for p in packets}
    assert path.read_bytes() == _old_serializer(logical)


def test_node_retry_pending_coalesces_across_destinations(tmp_path, clock):
    """Node.retry_pending loops destinations, each looping packets:
    the outer batch makes the whole thing one save."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    node = make_node("B", store=store)
    a = Identity.generate("A")
    dests = [Identity.generate(n).node_id for n in "DEF"]
    for dest in dests:
        for i in range(5):
            store.add(_packet(a, dest, f"queued {i}"))
    saves = _count_saves(store)
    node.retry_pending()  # no medium: nobody reached, attempts land
    assert saves["n"] == 1
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert [e["attempts"] for e in saved.values()] == [1] * 15


def test_empty_sweep_saves_nothing(tmp_path, clock):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, b, d = (Identity.generate(n) for n in "ABD")
    store.add(_packet(a, d.node_id))
    router = Router(
        b.node_id, lambda pkt: None, lambda pkt: set(), store=store)
    saves = _count_saves(store)
    assert router.retry_pending(Identity.generate("X").node_id) == []
    assert saves["n"] == 0


# -- batch scope semantics ----------------------------------------------


def test_batch_defers_the_save_to_scope_exit(tmp_path, clock):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    first = _packet(a, d.node_id, "first")
    store.add(first)
    before = path.read_bytes()
    saves = _count_saves(store)
    more = [_packet(a, d.node_id, f"more {i}") for i in range(4)]
    with store.batch():
        for pkt in more:
            store.add(pkt)
        store.mark_attempt(first.packet_id, first.origin)
        # In memory the queue is current; on disk it is not yet.
        assert len(store) == 5
        assert path.read_bytes() == before
        assert saves["n"] == 0
    assert saves["n"] == 1
    logical = {_key(first): _entry(first, T0, attempts=1)}
    logical.update({_key(p): _entry(p, T0) for p in more})
    assert path.read_bytes() == _old_serializer(logical)


def test_nested_batches_save_once_at_the_outermost_exit(tmp_path, clock):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    packets = [_packet(a, d.node_id, f"p{i}") for i in range(3)]
    saves = _count_saves(store)
    with store.batch():
        store.add(packets[0])
        with store.batch():
            store.add(packets[1])
            with store.batch():
                store.add(packets[2])
        assert saves["n"] == 0  # inner exits save nothing
        assert not path.exists()
    assert saves["n"] == 1
    logical = {_key(p): _entry(p, T0) for p in packets}
    assert path.read_bytes() == _old_serializer(logical)


def test_batch_saves_on_the_exception_path_too(tmp_path, clock):
    """A sweep that blows up halfway must not leave the file saying
    packets are queued that memory already delivered (or the
    reverse): the save runs, then the exception propagates."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    packets = [_packet(a, d.node_id, f"p{i}") for i in range(3)]
    for pkt in packets:
        store.add(pkt)
    saves = _count_saves(store)
    with pytest.raises(RuntimeError, match="radio died"):
        with store.batch():
            store.remove(packets[0].packet_id, packets[0].origin)
            store.mark_attempt(packets[1].packet_id, packets[1].origin)
            raise RuntimeError("radio died")
    assert saves["n"] == 1
    logical = {
        _key(packets[1]): _entry(packets[1], T0, attempts=1),
        _key(packets[2]): _entry(packets[2], T0),
    }
    assert path.read_bytes() == _old_serializer(logical)
    # And the store is usable afterwards, saving per mutation again.
    store.remove(packets[2].packet_id, packets[2].origin)
    assert saves["n"] == 2


def test_no_change_batch_saves_nothing(tmp_path, clock):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    pkt = _packet(a, d.node_id)
    store.add(pkt)
    before = path.read_bytes()
    saves = _count_saves(store)
    with store.batch():
        assert store.add(pkt) is False  # duplicate
        assert store.remove("no-such-id") is False
        store.mark_attempt("no-such-id")
    with store.batch():
        pass
    assert saves["n"] == 0
    assert path.read_bytes() == before


def test_batch_without_a_path_is_harmless(clock):
    store = PacketStore()
    a, d = Identity.generate("A"), Identity.generate("D")
    with store.batch():
        store.add(_packet(a, d.node_id))
    assert len(store) == 1
    assert store.last_save_error is None


# -- 2. cache equivalence, byte for byte ---------------------------------


def test_cached_file_is_byte_identical_through_every_mutation(
        tmp_path, clock):
    """One store, warmed cache, then each kind of change in turn:
    non-ASCII and escapes, an attempt, a better-TTL replacement
    (keeping stored_at/attempts), a removal, a later add with a
    different timestamp. After every step the file equals the old
    uncached serializer's bytes for the tracked logical state."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    tricky = _packet(a, d.node_id, payload={
        "text": "olá \"mundo\" \\ / \n\t\x01 — SOS 🚨 éè",
        "n": 1.5, "big": 2**40, "flag": True, "none": None,
        "list": [1, "é", {"deep": [True, False]}],
    })
    plain = _packet(a, d.node_id, "plain")
    live = _packet(a, d.node_id, "copy", ttl=5)
    stale = live.forwarded().forwarded()  # same id, ttl 3
    logical = {}
    for pkt in (tricky, plain, stale):
        assert store.add(pkt) is True
        logical[_key(pkt)] = _entry(pkt, T0)
        assert path.read_bytes() == _old_serializer(logical)
    # The default serializer escapes non-ASCII; the cache must too.
    assert b"ol\\u00e1" in path.read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    store.mark_attempt(tricky.packet_id, tricky.origin)
    store.mark_attempt(tricky.packet_id, tricky.origin)
    logical[_key(tricky)] = _entry(tricky, T0, attempts=2)
    assert path.read_bytes() == _old_serializer(logical)

    store.mark_attempt(stale.packet_id, stale.origin)
    logical[_key(stale)] = _entry(stale, T0, attempts=1)
    clock[0] = T0 + 60.25
    assert store.add(live) is True  # better copy replaces, in place
    # A TTL-only copy requests no save (see
    # test_store_ttl_frame_saves.py): the file still holds the
    # stale entry, byte for byte, until the next real mutation --
    # the removal below -- writes the improved one, also byte
    # for byte (its cached bytes was dropped with the replacement).
    assert path.read_bytes() == _old_serializer(logical)
    logical[_key(live)] = _entry(live, T0, attempts=1)

    assert store.remove(plain.packet_id, plain.origin) is True
    del logical[_key(plain)]
    assert path.read_bytes() == _old_serializer(logical)

    later = _packet(a, d.node_id, "later")
    assert store.add(later) is True
    logical[_key(later)] = _entry(later, T0 + 60.25)
    assert path.read_bytes() == _old_serializer(logical)

    # A duplicate changes nothing and saves nothing.
    saves = _count_saves(store)
    assert store.add(later) is False
    assert saves["n"] == 0
    assert path.read_bytes() == _old_serializer(logical)


def test_mark_attempt_without_origin_invalidates_every_match(
        tmp_path, clock):
    """Two origins reusing one packet_id: an origin-less
    mark_attempt touches both entries, so both cached bytes must
    go -- a cache that invalidated only the first would write a
    stale attempt count for the second."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, c, d = (Identity.generate(n) for n in "ACD")
    first = _packet(a, d.node_id, "genuine")
    reused = _packet(
        c, d.node_id, "reused id",
        packet_id=first.packet_id, ttl_proof=first.ttl_proof)
    store.add(first)
    store.add(reused)
    store.mark_attempt(first.packet_id)  # no origin: both
    logical = {
        _key(first): _entry(first, T0, attempts=1),
        _key(reused): _entry(reused, T0, attempts=1),
    }
    assert path.read_bytes() == _old_serializer(logical)
    assert store.remove(first.packet_id) is True  # both, again
    assert path.read_bytes() == b"{}"


def test_cap_evictions_stay_byte_identical_and_exactly_accounted(
        tmp_path, clock):
    a, d = Identity.generate("A"), Identity.generate("D")
    # Count cap: oldest leaves, survivors keep order and bytes.
    path = tmp_path / "count.json"
    store = PacketStore(path, max_packets=2)
    packets = [_packet(a, d.node_id, f"p{i}") for i in range(3)]
    for pkt in packets:
        clock[0] += 1.0
        store.add(pkt)
    logical = {
        _key(packets[1]): _entry(packets[1], T0 + 2.0),
        _key(packets[2]): _entry(packets[2], T0 + 3.0),
    }
    assert path.read_bytes() == _old_serializer(logical)
    assert store.evicted == 1

    # Byte cap: the charged bytes are exactly the encoded JSON
    # packet lengths, cache or no cache -- the 8,000,000 budget
    # means what it always meant.
    big = [_packet(a, d.node_id, "z" * 4000 + str(i)) for i in range(3)]
    sizes = [len(p.to_bytes()) for p in big]
    path = tmp_path / "bytes.json"
    store = PacketStore(path, max_bytes=sizes[1] + sizes[2])
    clock[0] = T0
    for pkt in big:
        clock[0] += 1.0
        store.add(pkt)
    assert store.stored_bytes == sizes[1] + sizes[2]
    assert store.evicted == 1
    logical = {
        _key(big[1]): _entry(big[1], T0 + 2.0),
        _key(big[2]): _entry(big[2], T0 + 3.0),
    }
    assert path.read_bytes() == _old_serializer(logical)

    # One packet larger than the whole budget is kept alone.
    store.add(_packet(a, d.node_id, "y" * 20000))
    assert len(store) == 1
    assert store.stored_bytes > sizes[1] + sizes[2]


def test_age_prune_stays_byte_identical(tmp_path, clock):
    path = tmp_path / "store.json"
    store = PacketStore(path, max_age_seconds=100)
    a, d = Identity.generate("A"), Identity.generate("D")
    old, fresh = _packet(a, d.node_id, "old"), _packet(a, d.node_id, "new")
    store.add(old)
    clock[0] = T0 + 90.0
    store.add(fresh)
    clock[0] = T0 + 150.0  # old is past 100 s, fresh is not
    assert [p.packet_id for p in store.pending_for(d.node_id)] == [
        fresh.packet_id]
    logical = {_key(fresh): _entry(fresh, T0 + 90.0)}
    assert path.read_bytes() == _old_serializer(logical)
    assert store.evicted == 0  # expiry is not an eviction


def test_legacy_file_loads_and_resaves_byte_identical(tmp_path, clock):
    """A file the pre-cache code wrote (built here with the old
    serializer) loads untouched, and after an add+remove round
    trip -- which forces real saves through the cache, filled
    lazily for the loaded entries -- the file is byte-identical
    to the one that was loaded."""
    path = tmp_path / "store.json"
    a, d = Identity.generate("A"), Identity.generate("D")
    packets = [
        _packet(a, d.node_id, "olá, arquivo antigo 🚨"),
        _packet(a, d.node_id, "second"),
    ]
    logical = {
        _key(packets[0]): _entry(packets[0], T0 - 500.5, attempts=3),
        _key(packets[1]): _entry(packets[1], T0 - 100.25),
    }
    original = _old_serializer(logical)
    path.write_bytes(original)
    store = PacketStore(path)
    assert len(store) == 2
    assert path.read_bytes() == original  # a clean load rewrites nothing
    extra = _packet(a, d.node_id, "extra")
    store.add(extra)
    assert store.remove(extra.packet_id, extra.origin) is True
    assert path.read_bytes() == original
    # And a mutation of a loaded entry rewrites only its truth.
    store.mark_attempt(packets[0].packet_id, packets[0].origin)
    logical[_key(packets[0])] = _entry(packets[0], T0 - 500.5, attempts=4)
    assert path.read_bytes() == _old_serializer(logical)


def test_bare_id_legacy_keys_and_clamped_future_still_load(tmp_path, clock):
    """Pre-origin-key files (bare packet_id) rekey on load, a future
    stored_at is clamped and written back at once -- through the
    cache, in the old serializer's bytes."""
    path = tmp_path / "store.json"
    a, d = Identity.generate("A"), Identity.generate("D")
    pkt = _packet(a, d.node_id, "from the future")
    path.write_bytes(_old_serializer(
        {pkt.packet_id: _entry(pkt, T0 + 10 * 365 * 24 * 3600)}))
    store = PacketStore(path)
    assert len(store) == 1
    assert path.read_bytes() == _old_serializer(
        {_key(pkt): _entry(pkt, T0)})


def test_corrupt_and_foreign_files_are_still_untouched_by_batches(
        tmp_path, clock):
    """Quarantine and the foreign-file refusal predate the batch;
    a batch must not become a way around either."""
    a, d = Identity.generate("A"), Identity.generate("D")
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    store = PacketStore(corrupt)
    assert store.quarantined_path is not None
    with store.batch():
        store.add(_packet(a, d.node_id))
    assert json.loads(corrupt.read_text(encoding="utf-8"))
    assert store.quarantined_path.read_text(encoding="utf-8") == "{not json"

    pem = tmp_path / "identity.pem"
    pem.write_text("-----BEGIN PRIVATE KEY-----\nx\n", encoding="utf-8")
    before = pem.read_bytes()
    store = PacketStore(pem)
    with store.batch():
        store.add(_packet(a, d.node_id))
    assert pem.read_bytes() == before
    assert store.last_save_error is not None
    assert len(store) == 1  # memory still holds the queue


def test_failed_save_inside_a_batch_is_recorded_not_raised(tmp_path, clock):
    """Store mutations never raise for I/O, batched or not: the one
    deferred save records its failure in `last_save_error`."""
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory", encoding="utf-8")
    store = PacketStore(blocker / "store.json")
    a, d = Identity.generate("A"), Identity.generate("D")
    with store.batch():
        store.add(_packet(a, d.node_id, "one"))
        store.add(_packet(a, d.node_id, "two"))
    assert store.last_save_error is not None
    assert len(store) == 2


def test_sweep_coalesces_the_expiry_prune_too(tmp_path, clock):
    """pending_for prunes expired entries first; that prune used to
    be its own whole-file write before the sweep's 2N more."""
    path = tmp_path / "store.json"
    store = PacketStore(path, max_age_seconds=100)
    a, b, d = (Identity.generate(n) for n in "ABD")
    for i in range(5):
        store.add(_packet(a, d.node_id, f"stale {i}"))
    clock[0] = T0 + 90.0
    fresh = [_packet(a, d.node_id, f"fresh {i}") for i in range(5)]
    for pkt in fresh:
        store.add(pkt)
    clock[0] = T0 + 150.0
    router = Router(
        b.node_id, lambda pkt: None, lambda pkt: {d.node_id}, store=store)
    saves = _count_saves(store)
    assert router.retry_pending(d.node_id) == [p.packet_id for p in fresh]
    assert saves["n"] == 1
    assert path.read_bytes() == b"{}"


def test_packet_stored_reentrantly_during_a_sweep_is_saved_at_exit(
        tmp_path, clock):
    """A synchronous transmit can loop back into a receive that
    stores new mail. It is not in the sweep's snapshot, it is not
    lost, and it does not cost a second write: durable at exit,
    like every other change the scope made (see PacketStore.batch
    for the crash window this states plainly)."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, b, d = (Identity.generate(n) for n in "ABD")
    queued = [_packet(a, d.node_id, f"queued {i}") for i in range(4)]
    for pkt in queued:
        store.add(pkt)
    newcomer = _packet(a, d.node_id, "arrived mid-sweep")
    arrived = []

    def transmit(packet):
        if not arrived:
            arrived.append(store.add(newcomer))
        return {d.node_id}

    router = Router(b.node_id, lambda pkt: None, transmit, store=store)
    saves = _count_saves(store)
    assert router.retry_pending(d.node_id) == [p.packet_id for p in queued]
    assert arrived == [True]
    assert saves["n"] == 1
    assert path.read_bytes() == _old_serializer(
        {_key(newcomer): _entry(newcomer, T0)})


def test_transmit_exception_mid_sweep_still_saves_once(tmp_path, clock):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, b, d = (Identity.generate(n) for n in "ABD")
    packets = [_packet(a, d.node_id, f"p{i}") for i in range(4)]
    for pkt in packets:
        store.add(pkt)
    calls = []

    def transmit(packet):
        calls.append(packet.packet_id)
        if len(calls) == 2:
            raise RuntimeError("radio died")
        return {d.node_id}

    router = Router(b.node_id, lambda pkt: None, transmit, store=store)
    saves = _count_saves(store)
    with pytest.raises(RuntimeError, match="radio died"):
        router.retry_pending(d.node_id)
    assert saves["n"] == 1
    # Delivered one gone, the interrupted one queued with its
    # attempt counted, the rest untouched -- file and memory agree.
    logical = {
        _key(packets[1]): _entry(packets[1], T0, attempts=1),
        _key(packets[2]): _entry(packets[2], T0),
        _key(packets[3]): _entry(packets[3], T0),
    }
    assert path.read_bytes() == _old_serializer(logical)


def test_oversized_file_refusal_survives_a_batch(tmp_path, clock):
    """Past the declared load cap the file was never read, so no
    save -- batched or not -- may overwrite it."""
    from rmp.store import store_file_load_cap_bytes

    path = tmp_path / "store.json"
    path.write_bytes(b"x" * (store_file_load_cap_bytes(10) + 1))
    before = path.read_bytes()
    store = PacketStore(path, max_bytes=10)
    a, d = Identity.generate("A"), Identity.generate("D")
    with store.batch():
        store.add(_packet(a, d.node_id))
    assert path.read_bytes() == before
    assert store.last_save_error is not None
    assert len(store) == 1


def test_mutating_a_packet_outside_the_store_cannot_rewrite_the_queue(
        tmp_path, clock):
    """Packet.to_dict shares the payload dict and from_dict copies
    it only shallowly, so without a deep copy at the store's doors
    a caller mutating a packet after add() -- or one handed out by
    pending_for -- would change the queued entry behind the
    store's back, staling its cached bytes and its charged size."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    pkt = _packet(a, d.node_id, payload={
        "text": "original", "tags": ["sos"]})
    other = _packet(a, d.node_id, "other")
    store.add(pkt)
    store.add(other)
    logical = {_key(pkt): _entry(pkt, T0), _key(other): _entry(other, T0)}
    charged = store.stored_bytes
    pkt.payload["text"] = "tampered after add"
    pkt.payload["tags"].append("x" * 5000)
    handed_out = store.pending_for(d.node_id)[0]
    handed_out.payload["text"] = "tampered after pending_for"
    handed_out.payload["tags"].clear()
    # Force a real save through the cache and check the truth.
    store.mark_attempt(other.packet_id, other.origin)
    logical[_key(other)] = _entry(other, T0, attempts=1)
    assert path.read_bytes() == _old_serializer(logical)
    assert store.stored_bytes == charged
    assert store.pending_for(d.node_id)[0].payload == {
        "text": "original", "tags": ["sos"]}


def test_chunked_bytes_save_is_byte_identical_across_boundaries(
        tmp_path, clock, monkeypatch):
    """The save writes cached fragment bytes in bounded chunks
    instead of joining one whole-queue string (measured in
    simulation at the byte cap: roughly 16 ms of CPU a save for
    the whole-queue text join and text-mode write, roughly 4 ms
    chunked, no slower for an ordinary queue). With the chunk
    shrunk so this small queue crosses several boundaries -- a
    fragment larger than the chunk in the middle, non-ASCII on
    both sides of it -- the bytes written must still be exactly
    the old uncached serializer's, the oversized fragment must go
    out as one write of its own, no other write may carry the
    whole queue, and a mutation after the cache is warm must
    rewrite only the truth."""
    monkeypatch.setattr(store_module, "_SAVE_CHUNK_BYTES", 2000)
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    packets = (
        [_packet(a, d.node_id, f"olá {i} " + "x" * 300) for i in range(5)]
        + [_packet(a, d.node_id, "🚨" + "y" * 5000)]
        + [_packet(a, d.node_id, f"fim {i} " + "z" * 300) for i in range(5)]
    )
    logical = {}
    with store.batch():
        for pkt in packets:
            assert store.add(pkt) is True
            logical[_key(pkt)] = _entry(pkt, T0)
    assert path.read_bytes() == _old_serializer(logical)

    writes = []

    class _Recording:
        def write(self, data):
            writes.append(bytes(data))

    store._write_serialized(_Recording())
    assert b"".join(writes) == _old_serializer(logical)
    huge = [w for w in writes if len(w) > 5000]
    assert len(huge) == 1  # the oversized fragment, written whole
    assert all(len(w) < 2000 + 1000 for w in writes if w is not huge[0])
    assert len(writes) > 3  # boundaries were actually crossed

    # Warm cache, then change entries on both sides of the huge
    # fragment and drop one: still the old serializer's bytes.
    store.mark_attempt(packets[0].packet_id, packets[0].origin)
    logical[_key(packets[0])] = _entry(packets[0], T0, attempts=1)
    assert store.remove(packets[-1].packet_id, packets[-1].origin)
    del logical[_key(packets[-1])]
    assert path.read_bytes() == _old_serializer(logical)

    # Load-then-save through the chunked path, and the empty queue.
    reloaded = PacketStore(path)
    extra = _packet(a, d.node_id, "extra")
    reloaded.add(extra)
    assert reloaded.remove(extra.packet_id, extra.origin) is True
    assert path.read_bytes() == _old_serializer(logical)
    for pkt in packets[:-1]:
        reloaded.remove(pkt.packet_id, pkt.origin)
    assert path.read_bytes() == b"{}"
