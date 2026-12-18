"""A better-TTL copy must not rewrite the store file, and one
received frame must write it at most once.

The defects, measured before the fix: a copy of an already-stored
packet with more hops left is (rightly) not charged to the origin's
rate limit -- an honest mesh naturally delivers better copies, and
charging them would block honest origins -- but `PacketStore.add`
rewrote the whole store file for it, up to four full writes per
packet (one per TTL level) at tens of milliseconds of CPU each at
the byte cap, only the first of them rate-charged. And one received
frame could write the file twice: the new-neighbor discovery sweep
saved in its own batch, then routing the frame itself stored the
packet outside any batch.

The semantics pinned here (the same in all four implementations):
a replacement that is truly TTL-only -- the stored packet and the
new one equal except `ttl` and `ttl_proof`, encoded size unchanged,
no cap eviction in play -- updates the entry in memory and requests
NO save; the improvement piggybacks on the next real save, and a
crash before that leaves the old-TTL entry durable (no mail lost,
only the TTL improvement). Any other replacement saves normally.
One received frame is one batch scope: at most one save.

Proven by counting actual saves (the `_save` write itself), never
by timing. Simulation only; no radio is involved anywhere here.
"""

import json

from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.store import PacketStore
from tests.conftest import make_node


def _packet(ident, dest, text="stored", ttl=5, **kwargs):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": text},
        ttl=ttl,
        **kwargs,
    )
    pkt.sign(ident.sign)
    return pkt


def _copy_at_ttl(packet, ttl):
    copy = packet
    while copy.ttl > ttl:
        copy = copy.forwarded()
    assert copy.ttl == ttl
    return copy


def _count_saves(store):
    counter = {"n": 0}
    original = store._save

    def counting():
        counter["n"] += 1
        original()

    store._save = counting
    return counter


def _file_ttls(path):
    entries = json.loads(path.read_text(encoding="utf-8"))
    return {
        key: entry["packet"]["ttl"] for key, entry in entries.items()
    }


def test_ttl_only_copy_saves_nothing_and_piggybacks_on_next_save(tmp_path):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    live = _packet(a, d.node_id)
    assert store.add(_copy_at_ttl(live, 2)) is True
    key = f"{live.origin}:{live.packet_id}"
    saves = _count_saves(store)

    # Every better level: accepted, in memory at once, no write.
    for ttl in (3, 4, 5):
        assert store.add(_copy_at_ttl(live, ttl)) is True
        assert store.pending_for(d.node_id)[0].ttl == ttl
    assert saves["n"] == 0
    assert _file_ttls(path) == {key: 2}  # the file still holds TTL 2

    # A crash here (a fresh load of that file) loses only the TTL
    # improvement: the old entry is intact, same packet, TTL 2.
    reloaded = PacketStore(path)
    pending = reloaded.pending_for(d.node_id)
    assert [p.packet_id for p in pending] == [live.packet_id]
    assert pending[0].ttl == 2
    assert pending[0].payload == {"text": "stored"}

    # The next real mutation saves once, and the improved TTL --
    # already the in-memory entry -- rides along in that save.
    other = _packet(a, d.node_id, "other mail")
    assert store.add(other) is True
    assert saves["n"] == 1
    assert _file_ttls(path)[key] == 5
    assert PacketStore(path).pending_for(d.node_id)[0].ttl == 5


def test_id_reuse_with_different_payload_still_saves(tmp_path):
    """Same origin and id, same encoded size, different payload:
    not TTL-only, so the replacement is durable at once. The size
    alone must never decide this -- the packet dicts are compared."""
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    first = _packet(a, d.node_id, "aaaaaa")
    assert store.add(_copy_at_ttl(first, 2)) is True
    reused = _packet(
        a, d.node_id, "bbbbbb",
        packet_id=first.packet_id, ttl_proof=first.ttl_proof,
        timestamp=first.timestamp,
    )
    assert len(reused.to_bytes()) == len(first.to_bytes())
    saves = _count_saves(store)
    assert store.add(reused) is True
    assert saves["n"] == 1
    entries = json.loads(path.read_text(encoding="utf-8"))
    assert [e["packet"]["payload"] for e in entries.values()] == [
        {"text": "bbbbbb"}]


def test_id_reuse_with_different_destination_still_saves(tmp_path):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, b, c = (Identity.generate(n) for n in "ABC")
    first = _packet(a, b.node_id)
    assert store.add(_copy_at_ttl(first, 2)) is True
    reused = _packet(
        a, c.node_id,
        packet_id=first.packet_id, ttl_proof=first.ttl_proof,
        timestamp=first.timestamp,
    )
    saves = _count_saves(store)
    assert store.add(reused) is True
    assert saves["n"] == 1
    entries = json.loads(path.read_text(encoding="utf-8"))
    assert [e["destination"] for e in entries.values()] == [c.node_id]


def test_ttl_only_copy_inside_a_batch_does_not_dirty_it(tmp_path):
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a, d = Identity.generate("A"), Identity.generate("D")
    live = _packet(a, d.node_id)
    assert store.add(_copy_at_ttl(live, 2)) is True
    saves = _count_saves(store)

    # Alone in a batch: the exit writes nothing.
    with store.batch():
        assert store.add(_copy_at_ttl(live, 4)) is True
    assert saves["n"] == 0
    assert list(_file_ttls(path).values()) == [2]

    # With a real mutation: exactly the batch's one save, and the
    # improved TTL is in it.
    with store.batch():
        assert store.add(live) is True
        assert store.add(_packet(a, d.node_id, "real")) is True
    assert saves["n"] == 1
    assert _file_ttls(path)[f"{live.origin}:{live.packet_id}"] == 5


def test_one_received_frame_saves_at_most_once(tmp_path):
    """A frame from a new neighbor, with mail already queued for
    that neighbor and the frame itself ending up stored: the
    discovery sweep marks an attempt and routing stores the new
    packet. That was two whole-file writes for one frame; the frame
    is now one batch scope, so it is one."""
    path = tmp_path / "store.json"
    node = make_node("B", store=PacketStore(path))
    a, x, d = (Identity.generate(n) for n in "AXD")
    queued = _packet(a, x.node_id, "waiting for X")
    assert node.store.add(queued) is True
    saves = _count_saves(node.store)

    incoming = _packet(a, d.node_id, "for someone else")
    result = node.receive(incoming.to_bytes(), from_node=x.node_id)

    assert result == "stored"
    assert saves["n"] == 1
    # Both changes are durable in that one save: the sweep's attempt
    # on the queued packet and the newly stored frame.
    entries = json.loads(path.read_text(encoding="utf-8"))
    by_id = {e["packet"]["packet_id"]: e for e in entries.values()}
    assert by_id[queued.packet_id]["attempts"] == 1
    assert incoming.packet_id in by_id


def test_better_copies_are_still_not_rate_charged_and_now_free(tmp_path):
    """The rate limiter is unchanged: with a budget of one packet,
    the first copy pays and every better-TTL copy is still
    processed -- an honest mesh delivers them naturally. What
    changed is only the price: they no longer rewrite the file."""
    path = tmp_path / "store.json"
    node = make_node(
        "B", store=PacketStore(path), rate_limit_packets=1)
    a, d = Identity.generate("A"), Identity.generate("D")
    live = _packet(a, d.node_id)
    assert node.receive(
        _copy_at_ttl(live, 2).to_bytes(), from_node=a.node_id) == "stored"
    saves = _count_saves(node.store)
    for ttl in (3, 4, 5):
        assert node.receive(
            _copy_at_ttl(live, ttl).to_bytes(),
            from_node=a.node_id) == "stored"
    assert saves["n"] == 0
    assert node.store.pending_for(d.node_id)[0].ttl == 5
    # A genuinely new packet from the same origin is over the
    # budget of one: the better copies spent nothing, and the
    # limiter still limits.
    assert node.receive(
        _packet(a, d.node_id, "second").to_bytes(),
        from_node=a.node_id) == "rate_limited"
