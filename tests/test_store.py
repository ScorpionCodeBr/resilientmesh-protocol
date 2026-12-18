"""Store-and-forward tests (rmp/store.py + node integration)."""

import json
import time

from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.store import PacketStore, store_file_load_cap_bytes
from tests.conftest import make_chain, make_node


def _packet(ident, dest):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": "stored"},
    )
    pkt.sign(ident.sign)
    return pkt


def test_store_guarda_e_lista_por_destino():
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    assert store.add(pkt) is True
    assert store.add(pkt) is False  # duplicate doesn't go in twice
    assert len(store) == 1
    assert store.pending_for(b.node_id)[0].packet_id == pkt.packet_id
    assert store.pending_for(a.node_id) == []


def test_store_remove_apos_entrega():
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    store.add(pkt)
    assert store.remove(pkt.packet_id) is True
    assert len(store) == 0
    assert store.remove(pkt.packet_id) is False


def test_store_descarta_expirado():
    """A stored packet past its deadline disappears on its own."""
    store = PacketStore(max_age_seconds=0.05)
    a = Identity.generate("A")
    b = Identity.generate("B")
    store.add(_packet(a, b.node_id))
    assert len(store) == 1
    time.sleep(0.1)
    assert len(store) == 0


def test_store_persiste_em_arquivo(tmp_path):
    """Storage survives restarting the process (JSON file)."""
    path = tmp_path / "store.json"
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    PacketStore(path=path).add(pkt)
    carregado = PacketStore(path=path)
    assert len(carregado) == 1
    assert carregado.pending_for(b.node_id)[0].packet_id == pkt.packet_id


def test_store_limite_descarta_mais_antigo():
    """With storage full, the oldest packet leaves (FIFO)."""
    store = PacketStore(max_packets=2)
    a = Identity.generate("A")
    b = Identity.generate("B")
    p1, p2, p3 = (_packet(a, b.node_id) for _ in range(3))
    store.add(p1)
    store.add(p2)
    store.add(p3)
    assert len(store) == 2
    assert p1.packet_id not in store
    assert p3.packet_id in store


def test_store_and_forward_offline_e_retorno():
    """Full scenario: C offline, B stores; C returns, B resends, C receives."""
    medium, a, b, c = make_chain()
    medium.set_online(c.node_id, False)
    pkt = a.send_text(c.node_id, "I'll wait for you")
    # B stored the packet (unreachable destination).
    assert pkt.packet_id in b.store
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)
    # C returns: B tries again and delivers.
    medium.set_online(c.node_id, True)
    entregues = b.retry_pending()
    assert pkt.packet_id in entregues.get(c.node_id, [])
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    # Once delivered, the packet leaves storage.
    assert pkt.packet_id not in b.store


def test_retry_automatico_quando_vizinho_reaparece():
    """When a new neighbor appears (sends something), the stored packets
    for them are resent automatically."""
    medium, a, b, c = make_chain()
    medium.set_online(c.node_id, False)
    pkt = a.send_text(c.node_id, "I'll wait for you")
    assert pkt.packet_id in b.store
    medium.set_online(c.node_id, True)
    # C "shows up" by sending a message to B (neighbor discovery).
    c.send_text(b.node_id, "I'm back!")
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    assert pkt.packet_id not in b.store


def _packet_with_ttl(ident, dest, ttl):
    """A signed packet created at `ttl` (its hash chain proves it)."""
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": "stored"},
        ttl=ttl,
    )
    pkt.sign(ident.sign)
    return pkt


def _copy_at_ttl(packet, ttl):
    """The same packet after relays spent hops down to `ttl` (same id,
    payload and signature; the proof advanced one step per hop). A
    copy can only be derived downward — nobody can rewind the chain
    to a higher TTL."""
    copy = packet
    while copy.ttl > ttl:
        copy = copy.forwarded()
    assert copy.ttl == ttl
    return copy


def test_store_replaces_with_better_ttl_copy():
    """A later copy with more hops left replaces the stored stale one."""
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    live = _packet_with_ttl(a, b.node_id, ttl=5)
    stale = _copy_at_ttl(live, 1)
    assert store.add(stale) is True
    assert store.add(live) is True  # the store changed: better copy in
    assert len(store) == 1  # still one packet, not two
    assert store.pending_for(b.node_id)[0].ttl == 5


def test_store_better_copy_moves_the_destination_index(tmp_path):
    """A better copy must be listed under ITS destination, not the old one.

    Copies of one honest packet share a destination, but the store key
    is only (origin, packet_id): an origin that reuses an id (a buggy
    or hostile signer can sign two packets under one hash-chain
    commitment) reaches the replacement path with a different
    destination. JavaScript, Rust and Kotlin all move the entry's
    destination with the packet; Python replaced the packet and kept
    the stale index, so the packet was retried only when the OLD
    destination reappeared and never when its real one did — and the
    stale index reached the file, though load derives the destination
    from the packet and quietly healed it on restart.
    """
    path = tmp_path / "store.json"
    store = PacketStore(path)
    a = Identity.generate("A")
    b = Identity.generate("B")
    c = Identity.generate("C")
    first = _packet_with_ttl(a, b.node_id, ttl=5)
    assert store.add(_copy_at_ttl(first, 1)) is True
    reused = Packet(
        type=PacketType.TEXT,
        origin=a.node_id,
        origin_pubkey=a.public_key_bytes,
        destination=c.node_id,
        payload={"text": "stored"},
        ttl=5,
        packet_id=first.packet_id,
        ttl_proof=first.ttl_proof,
    )
    reused.sign(a.sign)
    assert store.add(reused) is True
    assert [p.destination for p in store.pending_for(c.node_id)] == [c.node_id]
    assert store.pending_for(b.node_id) == []
    # The file carries the same destination the packet does.
    entries = json.loads(path.read_text(encoding="utf-8"))
    assert [e["destination"] for e in entries.values()] == [c.node_id]


def test_store_ignores_worse_ttl_copy():
    """A later copy with fewer hops left does not replace the good one."""
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    live = _packet_with_ttl(a, b.node_id, ttl=5)
    assert store.add(live) is True
    stale = _copy_at_ttl(live, 1)
    assert store.add(stale) is False  # nothing changed
    assert store.pending_for(b.node_id)[0].ttl == 5
    # An equal-TTL copy changes nothing either.
    assert store.add(live) is False
    assert len(store) == 1


def test_store_replacement_keeps_storage_time_and_attempts():
    """Replacing the copy keeps the original expiry and retry count."""
    store = PacketStore()
    a = Identity.generate("A")
    b = Identity.generate("B")
    live = _packet_with_ttl(a, b.node_id, ttl=5)
    stale = _copy_at_ttl(live, 1)
    store.add(stale)
    store.mark_attempt(stale.packet_id)
    stored_at = store._entries[f"{a.node_id}:{stale.packet_id}"]["stored_at"]
    assert store.add(live) is True
    entry = store._entries[f"{a.node_id}:{stale.packet_id}"]
    assert entry["stored_at"] == stored_at  # expiry still from first store
    assert entry["attempts"] == 1  # the retry already made still counts
    assert Packet.from_dict(entry["packet"]).ttl == 5


def test_router_stores_best_ttl_copy():
    """End to end: a relay that first stores a stale copy ends up
    storing the live one, so the retry sends a packet that can still
    travel instead of one that dies on the first hop."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    c = make_node("C", medium=medium)
    d = make_node("D", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    medium.set_position(d.node_id, 180, 0)

    live = _packet_with_ttl(a.identity, d.node_id, ttl=5)
    # TTL 2, not 1: a TTL-1 relay copy ends at B unstored (it could
    # only leave at TTL 0, dropped without delivery), so the stale
    # copy a relay can actually store still has a hop beyond B.
    stale = _copy_at_ttl(live, 2)
    assert b.receive(stale.to_bytes()) == "stored"
    assert b.store.pending_for(d.node_id)[0].ttl == 2
    assert b.receive(live.to_bytes()) == "stored"
    assert len(b.store.pending_for(d.node_id)) == 1
    assert b.store.pending_for(d.node_id)[0].ttl == 5


def test_origin_stores_unicast_when_nobody_in_range():
    """A message originated with nobody in range is stored at the
    origin (SPEC 4.3) instead of vanishing, and goes out when the
    destination appears."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 500, 0)  # out of range
    pkt = a.send_text(b.node_id, "hello B, later")
    assert pkt.packet_id in a.store
    # Callers reporting the send's outcome ask is_queued so a queued
    # packet is never reported as transmitted.
    assert a.is_queued(pkt.packet_id)
    assert b.inbox == []
    # B walks into range and speaks: A retries what it stored for B.
    medium.set_position(b.node_id, 10, 0)
    b.send_text(a.node_id, "I'm here")
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert pkt.packet_id not in a.store
    assert not a.is_queued(pkt.packet_id)


def test_origin_stores_sos_when_nobody_in_range():
    """An SOS originated with nobody in range is stored and handed
    to the first neighbor that appears, then leaves the store."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 500, 0)
    sos = a.send_sos("help needed")
    assert sos.packet_id in a.store
    assert a.is_queued(sos.packet_id)
    medium.set_position(b.node_id, 10, 0)
    b.send_text(a.node_id, "I'm here")
    assert any(p.packet_id == sos.packet_id for p in b.inbox)
    assert sos.packet_id not in a.store


def test_queued_packet_retries_on_beacon_round_when_radio_returns():
    """Destination already known, send queued because the path was
    down, path comes back: no new-neighbor event ever fires, so the
    beacon round itself must retry the queued packet. Before this,
    it sat in the store until expiry while the sender had been told
    it would go out."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    b.send_beacon()  # A discovers B first (the BLE-first order)
    assert b.node_id in a.neighbors
    medium.set_online(b.node_id, False)  # the carrying radio is down
    pkt = a.send_text(b.node_id, "queued while the radio was down")
    assert a.is_queued(pkt.packet_id)
    assert b.inbox == []
    medium.set_online(b.node_id, True)  # the radio comes back
    b.send_beacon()  # a known neighbor beaconing again is not "new"
    assert a.is_queued(pkt.packet_id)
    assert b.inbox == []
    # The next beacon round retries it — no manual retry_pending().
    a.start_beaconing(interval_s=0.05)
    try:
        for _ in range(100):
            if any(p.packet_id == pkt.packet_id for p in b.inbox):
                break
            time.sleep(0.02)
    finally:
        a.stop_beaconing()
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert not a.is_queued(pkt.packet_id)


def test_beacon_round_does_not_reflood_packet_for_absent_destination():
    """The per-round retry only fires for destinations with a
    plausible path: a packet for a destination that is neither a
    neighbor nor routed via one stays queued and is not re-flooded
    to the neighbors that happen to be present every round."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    medium.set_position(c.node_id, 500, 0)  # absent, never discovered
    b.send_beacon()
    assert b.node_id in a.neighbors
    medium.set_online(b.node_id, False)
    pkt = a.send_text(c.node_id, "for someone absent")
    assert a.is_queued(pkt.packet_id)
    medium.set_online(b.node_id, True)
    a.start_beaconing(interval_s=0.05)
    try:
        time.sleep(0.3)  # several beacon rounds
    finally:
        a.stop_beaconing()
    assert a.is_queued(pkt.packet_id)
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert c.inbox == []


def test_origin_does_not_store_when_a_neighbor_heard_it():
    """When a relay heard the packet, the relay owns the retry; the
    origin keeps no copy that would linger after delivery."""
    medium, a, b, c = make_chain()
    medium.set_online(c.node_id, False)
    pkt = a.send_text(c.node_id, "via B")
    assert pkt.packet_id not in a.store
    assert pkt.packet_id in b.store


def test_store_packet_id_reused_by_another_origin():
    """The store keyed entries by packet_id alone, so a packet from
    another origin reusing the id (it travels in cleartext) replaced
    the stored genuine packet when its TTL was higher, or blocked it
    from being stored when its TTL was lower — the retry then sent
    the wrong packet, or never sent the genuine one. Entries are
    keyed by (origin, packet_id): both packets are stored, and
    removing one origin's packet leaves the other's."""
    store = PacketStore()
    a = Identity.generate("A")
    attacker = Identity.generate("attacker")
    b = Identity.generate("B")
    genuine = _packet(a, b.node_id)
    reused = _packet(attacker, b.node_id)
    reused.packet_id = genuine.packet_id
    reused.ttl_proof = genuine.ttl_proof  # id+proof travel in cleartext
    reused.ttl = genuine.ttl  # same TTL: used to block the genuine one
    reused.sign(attacker.sign)
    assert store.add(reused) is True
    assert store.add(genuine) is True
    assert len(store) == 2
    assert {p.origin for p in store.pending_for(b.node_id)} == {
        a.node_id, attacker.node_id,
    }
    assert store.contains(genuine.packet_id, a.node_id)
    assert store.remove(genuine.packet_id, a.node_id) is True
    assert not store.contains(genuine.packet_id, a.node_id)
    assert store.contains(genuine.packet_id, attacker.node_id)
    assert len(store) == 1


def test_pending_snapshot_and_eviction_count():
    """Node.pending/pending_dropped parity (JS/Rust already had
    them): the snapshot names own vs relay copies, evictions to
    make room are counted, expiry is not."""
    lonely = make_node("lonely", store=PacketStore(max_packets=2))
    a = Identity.generate("A")
    b = Identity.generate("B")
    first = lonely.send_text(b.node_id, "one")
    assert [(e.packet.packet_id, e.relay) for e in lonely.pending] == [
        (first.packet_id, False)  # originated here
    ]
    assert lonely.pending_dropped == 0
    # A relay copy (another origin) queued here reads as relay.
    lonely.store.add(_packet(a, b.node_id))
    assert [e.relay for e in lonely.pending] == [False, True]
    # A third packet evicts the oldest and the drop is counted.
    lonely.send_text(b.node_id, "two")
    assert len(lonely.pending) == 2
    assert lonely.pending_dropped == 1
    assert first.packet_id not in [e.packet.packet_id for e in lonely.pending]


def test_pending_expiry_is_not_counted_as_dropped():
    store = PacketStore(max_age_seconds=0.05)
    node = make_node("expiring", store=store)
    b = Identity.generate("B")
    node.send_text(b.node_id, "soon gone")
    assert len(node.pending) == 1
    time.sleep(0.1)
    assert node.pending == ()
    assert node.pending_dropped == 0


def test_store_save_failure_is_recorded_and_clears(tmp_path):
    """store_error/last_save_error parity (Rust/Kotlin already had
    them): a save failure is recorded for the operator, never
    raised from the mutating call — the in-memory queue holds the
    packet, only a restart would lose it — and the next successful
    save clears it."""
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    path = blocker / "store.json"
    store = PacketStore(path)
    node = make_node("queued", store=store)
    b = Identity.generate("B")
    pkt = _packet(node.identity, b.node_id)
    assert store.last_save_error is None
    assert node.store_error is None
    assert store.add(pkt) is True  # recorded below, never raised
    assert store.last_save_error
    assert node.store_error == store.last_save_error
    # Still queued in memory.
    assert [e.packet.packet_id for e in node.pending] == [pkt.packet_id]
    # Once the path is writable, the next save lands and clears.
    blocker.unlink()
    store.mark_attempt(pkt.packet_id, pkt.origin)
    assert store.last_save_error is None
    assert node.store_error is None
    assert [p.packet_id for p in PacketStore(path).all_pending()] == [
        pkt.packet_id
    ]


# ---------------------------------------------------------------------------
# Corrupt store quarantine (same spec in all four implementations)
# ---------------------------------------------------------------------------

def test_store_corrupt_file_is_quarantined_and_store_stays_usable(tmp_path):
    """A corrupt store file is renamed aside byte-for-byte instead of
    being silently overwritten by the next save, and the store starts
    empty and usable."""
    path = tmp_path / "store.json"
    corrupt = b"{not json at all\x00\xff"
    path.write_bytes(corrupt)
    store = PacketStore(path)
    assert len(store) == 0
    assert store.quarantined_path == tmp_path / "store.json.corrupt"
    assert store.quarantined_path.read_bytes() == corrupt
    assert store.last_load_error  # the corruption is surfaced
    assert not path.exists()  # moved aside, not copied
    # The store is usable: adding writes a fresh file at the
    # original path and leaves the quarantined evidence untouched.
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    assert store.add(pkt) is True
    assert (tmp_path / "store.json.corrupt").read_bytes() == corrupt
    reloaded = PacketStore(path)
    assert reloaded.quarantined_path is None
    assert reloaded.last_load_error is None
    assert [p.packet_id for p in reloaded.all_pending()] == [pkt.packet_id]


def test_store_second_corruption_gets_numbered_quarantine(tmp_path):
    """A second corruption never overwrites the first quarantine:
    it lands at `.corrupt.1` with both files preserved."""
    path = tmp_path / "store.json"
    path.write_bytes(b"first corruption")
    first = PacketStore(path)
    assert first.quarantined_path == tmp_path / "store.json.corrupt"
    path.write_bytes(b"second corruption")
    second = PacketStore(path)
    assert second.quarantined_path == tmp_path / "store.json.corrupt.1"
    assert (tmp_path / "store.json.corrupt").read_bytes() == b"first corruption"
    assert (tmp_path / "store.json.corrupt.1").read_bytes() == b"second corruption"
    assert len(second) == 0


def test_store_non_dict_and_empty_files_are_quarantined(tmp_path):
    """Valid JSON that is not an object, and an empty file, are both
    corruption for a store: quarantined, starting empty."""
    for name, content in (("list.json", b"[1, 2, 3]"), ("empty.json", b"")):
        path = tmp_path / name
        path.write_bytes(content)
        store = PacketStore(path)
        assert len(store) == 0
        assert store.quarantined_path == tmp_path / f"{name}.corrupt"
        assert store.quarantined_path.read_bytes() == content
        assert store.last_load_error


def test_store_valid_file_is_not_quarantined(tmp_path):
    """A valid store file loads normally — including dropping
    malformed entries inside a valid object, which is not file
    corruption and triggers no quarantine."""
    path = tmp_path / "store.json"
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    PacketStore(path).add(pkt)
    loaded = PacketStore(path)
    assert loaded.quarantined_path is None
    assert loaded.last_load_error is None
    assert [p.packet_id for p in loaded.all_pending()] == [pkt.packet_id]
    assert not (tmp_path / "store.json.corrupt").exists()

    messy = tmp_path / "messy.json"
    messy.write_text(
        json.dumps({"x": {"nope": 1}, "y": 42}), encoding="utf-8"
    )
    store = PacketStore(messy)
    assert len(store) == 0  # malformed entries dropped, as before
    assert store.quarantined_path is None
    assert store.last_load_error is None
    assert messy.exists()  # not moved aside


def test_store_quarantine_rename_failure_still_starts_empty(tmp_path, monkeypatch):
    """If the rename itself fails, the store still starts empty,
    `quarantined_path` stays None, and `last_load_error` records why
    the evidence could not be moved aside."""
    from pathlib import Path

    path = tmp_path / "store.json"
    path.write_bytes(b"{corrupt")

    def refuse_rename(self, target):
        raise OSError("rename refused")

    monkeypatch.setattr(Path, "rename", refuse_rename)
    store = PacketStore(path)
    assert len(store) == 0
    assert store.quarantined_path is None
    assert "rename refused" in store.last_load_error


def test_store_json_nested_past_the_cap_is_quarantined_not_a_crash(tmp_path):
    """A queue file nested deeper than 64 value levels is corrupt in
    all four implementations. The JavaScript, Rust and Kotlin strict
    parsers always said so; Python's json module has no cap, so a
    file nested 20,000 arrays deep crashed node construction with
    an uncaught RecursionError here, and a merely deep one was
    dropped entry by entry in silence where the others quarantine
    the evidence. The boundary is counted as their parsers count:
    the top value is level 0, an object key is not a value, so under
    one object 63 arrays around a scalar (or 64 empty ones) still
    parse and one level more does not."""
    deep = tmp_path / "deep.json"
    content = '{"k": ' + "[" * 20000 + "1" + "]" * 20000 + "}"
    deep.write_text(content, encoding="utf-8")
    store = PacketStore(deep)  # construction must not raise
    assert len(store) == 0
    assert store.quarantined_path == tmp_path / "deep.json.corrupt"
    assert store.quarantined_path.read_text(encoding="utf-8") == content
    assert "deeper than 64" in store.last_load_error

    for name, text, quarantined in (
        ("scalar63", '{"k": ' + "[" * 63 + "1" + "]" * 63 + "}", False),
        ("scalar64", '{"k": ' + "[" * 64 + "1" + "]" * 64 + "}", True),
        ("empty64", '{"k": ' + "[" * 64 + "]" * 64 + "}", False),
        ("empty65", '{"k": ' + "[" * 65 + "]" * 65 + "}", True),
        ("deep100", '{"k": ' + "[" * 100 + "1" + "]" * 100 + "}", True),
    ):
        path = tmp_path / f"{name}.json"
        path.write_text(text, encoding="utf-8")
        loaded = PacketStore(path)
        assert len(loaded) == 0, name
        assert (loaded.quarantined_path is not None) is quarantined, name
        assert path.exists() is not quarantined, name


def test_store_brackets_inside_message_text_are_not_structure(tmp_path):
    """Brackets and escaped quotes inside a stored message are text,
    not nesting: a packet carrying thousands of them loads back
    untouched, with no quarantine."""
    path = tmp_path / "store.json"
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=a.node_id,
        origin_pubkey=a.public_key_bytes,
        destination=b.node_id,
        payload={"text": 'say "hi" ' + "[{" * 5000 + "}]" * 5000},
    )
    pkt.sign(a.sign)
    PacketStore(path).add(pkt)
    loaded = PacketStore(path)
    assert loaded.quarantined_path is None
    assert loaded.last_load_error is None
    assert [p.packet_id for p in loaded.all_pending()] == [pkt.packet_id]


def test_malformed_store_entries_dropped_load_capped_and_clamped(tmp_path):
    """Behavioral-matrix case: a valid-JSON store file with malformed
    entries must not crash load or later retries; the entry cap and
    expiry apply on load, a future stored_at is clamped to now, and
    the saved file is owner-only where modes exist."""
    import os
    import stat

    path = tmp_path / "store.json"
    a = Identity.generate("A")
    b = Identity.generate("B")
    now = time.time()
    packets = [_packet(a, b.node_id) for _ in range(6)]

    def entry(pkt, stored_at, attempts=0):
        return {
            "destination": "f" * 64,  # lying destination: derived, not trusted
            "packet": pkt.to_dict(),
            "stored_at": stored_at,
            "attempts": attempts,
        }

    data = {
        "old": entry(packets[0], now - 300),
        "mid": entry(packets[1], now - 200),
        "new": entry(packets[2], now - 100),
        "future": entry(packets[3], now + 100_000),
        "expired": entry(packets[4], now - 10_000),
        "bad-packet": {"destination": b.node_id, "packet": {"nope": 1},
                       "stored_at": now, "attempts": 0},
        "string-stored-at": entry(packets[5], "yesterday"),
        "negative-attempts": entry(packets[5], now, attempts=-1),
        "not-an-object": 42,
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o644)

    store = PacketStore(path, max_age_seconds=3600, max_packets=3)
    kept = {p.packet_id for p in store.all_pending()}
    # Cap 3 keeps newest (mid/new/future); old evicted by cap,
    # expired dropped by expiry, malformed dropped — no crash.
    assert kept == {packets[i].packet_id for i in (1, 2, 3)}
    assert store.evicted == 1  # cap only; expiry/malformed don't count
    assert store.quarantined_path is None
    # Destination derived from the packet, not the lying entry.
    assert [p.packet_id for p in store.pending_for(b.node_id)] != []
    assert store.pending_for("f" * 64) == []
    # Future stored_at clamped: after a save it is not in the future.
    store.mark_attempt(packets[3].packet_id, a.node_id)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert len(saved) == 3
    assert all(e["stored_at"] <= time.time() for e in saved.values())
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_store_entry_without_ttl_proof_dropped_on_load(tmp_path):
    """A store file written before the TTL hash chain (packet dict
    without `ttl_proof`) does not resurrect: the exact field set in
    `Packet.from_dict` rejects it at load, the entry is dropped, and
    a current entry beside it loads normally."""
    path = tmp_path / "store.json"
    a = Identity.generate("A")
    b = Identity.generate("B")
    legacy = _packet(a, b.node_id)
    current = _packet(a, b.node_id)
    legacy_dict = legacy.to_dict()
    del legacy_dict["ttl_proof"]
    now = time.time()
    data = {
        "legacy": {
            "destination": b.node_id,
            "packet": legacy_dict,
            "stored_at": now,
            "attempts": 0,
        },
        "current": {
            "destination": b.node_id,
            "packet": current.to_dict(),
            "stored_at": now,
            "attempts": 0,
        },
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    store = PacketStore(path=path)
    assert [p.packet_id for p in store.all_pending()] == [current.packet_id]


def test_store_directory_path_is_not_renamed_as_corrupt(tmp_path):
    """Unreadable is not corrupt: a --store typo pointing at a
    directory must not rename the directory aside as quarantine.
    The error is recorded and the store starts empty (the
    JavaScript store's semantics, now in all four)."""
    path = tmp_path / "queue"
    path.mkdir()
    (path / "keep.txt").write_text("mine", encoding="utf-8")
    store = PacketStore(path)
    assert len(store) == 0
    assert store.last_load_error
    assert "could not read store file" in store.last_load_error
    assert store.quarantined_path is None
    assert (path / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert not (tmp_path / "queue.corrupt").exists()


def test_store_save_never_destroys_a_neighbor_tmp_file(tmp_path):
    """The save temp must be a fresh unique file, never the
    deterministic stem + ".tmp": for --store queue.json that name
    is queue.tmp, which may be a file the user already owns —
    truncating and renaming it destroyed that file on the first
    save. The neighbor must survive byte for byte, the queue must
    persist, and no temp may be left behind."""
    neighbor = tmp_path / "queue.tmp"
    neighbor.write_text("IMPORTANT USER NOTES\n", encoding="utf-8")
    a = Identity.generate("A")
    b = Identity.generate("B")
    store = PacketStore(tmp_path / "queue.json")
    assert store.add(_packet(a, b.node_id)) is True
    assert neighbor.read_text(encoding="utf-8") == "IMPORTANT USER NOTES\n"
    assert len(PacketStore(tmp_path / "queue.json")) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "queue.json", "queue.tmp",
    ]


def _five_hop_chain():
    """Simulation only (no radio): six nodes 60 m apart, 100 m range,
    so only adjacent nodes hear each other and the last node is
    exactly 5 hops from the first — the SPEC section 4 limit (TTL 5
    crosses at most 5 transmissions, delivery within TTL 5)."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=1)
    nodes = [make_node(f"N{i}", medium=medium) for i in range(6)]
    for i, node in enumerate(nodes):
        medium.set_position(node.node_id, i * 60, 0)
    return medium, nodes


def _inbox_ttls(node, packet_id):
    return [p.ttl for p in node.inbox if p.packet_id == packet_id]


def test_queued_at_origin_unicast_keeps_its_full_ttl_radius():
    """A packet stored at its origin before any successful
    transmission must go out on retry exactly as it would have live.
    The retry used to spend a hop unconditionally (as a relay would),
    so a destination at exactly 5 hops got a TTL-0 copy and dropped
    it, on every retry. Oracle: the live control on the identical
    chain, and the SPEC promise of delivery within TTL 5."""
    _, live_nodes = _five_hop_chain()
    live = live_nodes[0].send_text(live_nodes[5].node_id, "live unicast")
    live_ttls = _inbox_ttls(live_nodes[5], live.packet_id)
    assert live_ttls  # the control delivers at exactly 5 hops

    medium, nodes = _five_hop_chain()
    medium.set_position(nodes[0].node_id, -1000, 0)  # nobody in range
    queued = nodes[0].send_text(nodes[5].node_id, "queued unicast")
    assert nodes[0].is_queued(queued.packet_id)
    medium.set_position(nodes[0].node_id, 0, 0)  # identical chain again
    nodes[0].retry_pending()
    assert _inbox_ttls(nodes[5], queued.packet_id) == live_ttls


def test_queued_at_origin_sos_reaches_the_fifth_hop():
    """Same defect, worse ending: the queued SOS retry spent a hop,
    missed the node at exactly 5 hops, and the stored copy was then
    deleted because a neighbor had been reached. The queued SOS must
    reach every node the live SOS reaches."""
    _, live_nodes = _five_hop_chain()
    live = live_nodes[0].send_sos("live SOS")
    live_reached = [
        i for i in range(6) if _inbox_ttls(live_nodes[i], live.packet_id)
    ]
    assert live_reached == [1, 2, 3, 4, 5]

    medium, nodes = _five_hop_chain()
    medium.set_position(nodes[0].node_id, -1000, 0)
    queued = nodes[0].send_sos("queued SOS")
    assert nodes[0].is_queued(queued.packet_id)
    medium.set_position(nodes[0].node_id, 0, 0)
    nodes[0].retry_pending()
    reached = [i for i in range(6) if _inbox_ttls(nodes[i], queued.packet_id)]
    assert reached == live_reached
    assert not nodes[0].is_queued(queued.packet_id)


def test_retry_spends_a_hop_only_for_relay_copies():
    """The other half of the rule (SPEC section 4: each retransmission
    decreases the TTL by 1): a relay copy still goes out forwarded, a
    copy originated under a retired alias still goes out as stored,
    and a relay copy with no hops left — only a hand-edited store
    file can hold one — is dropped instead of retried dead until
    expiry. Mirrors the JavaScript and Rust nodes."""
    from rmp.router import Router

    me = Identity.generate("me")
    old_me = Identity.generate("old me")
    other = Identity.generate("other")
    dest = Identity.generate("dest")
    store = PacketStore()
    sent = []

    def transmit(packet):
        sent.append(packet)
        return {dest.node_id}

    router = Router(me.node_id, lambda packet: None, transmit, store=store)
    router.add_alias(old_me.node_id)

    relay = _packet(other, dest.node_id)
    own_alias = _packet(old_me, dest.node_id)
    dead_relay = _copy_at_ttl(_packet(other, dest.node_id), 0)
    for packet in (relay, own_alias, dead_relay):
        assert store.add(packet) is True

    delivered = router.retry_pending(dest.node_id)
    by_id = {p.packet_id: p for p in sent}
    assert by_id[relay.packet_id].ttl == relay.ttl - 1
    assert by_id[own_alias.packet_id].ttl == own_alias.ttl
    assert dead_relay.packet_id not in by_id
    assert dead_relay.packet_id not in delivered
    assert len(store) == 0  # delivered copies and the dead copy all leave


def _fixed_store_clock(monkeypatch, start):
    """Point rmp.store's clock at a hand-advanced fixed time."""
    import types

    import rmp.store as store_module

    clock = {"t": start}
    monkeypatch.setattr(
        store_module, "time", types.SimpleNamespace(time=lambda: clock["t"])
    )
    return clock


def test_future_stored_at_clamp_persisted_at_load_expiry_survives_restart(
    tmp_path, monkeypatch
):
    """Behavioral-matrix case: the load-time clamp of a future
    stored_at reaches the file during load itself. Clamping only
    in memory let a node that mutated nothing before stopping
    leave the future value on disk, so every restart re-clamped
    it and the entry never expired — a ten-years-future entry was
    still pending after restarts 25 hours, 30 days and 5 years
    later, against SPEC 4.3 ("clamped to now so it cannot evade
    expiry"). Fixed oracle times throughout."""
    t0 = 1_760_000_000.0
    clock = _fixed_store_clock(monkeypatch, t0)
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = _packet(a, b.node_id)
    path = tmp_path / "store.json"

    def write(stored_at):
        path.write_text(
            json.dumps(
                {
                    "x": {
                        "destination": b.node_id,
                        "packet": pkt.to_dict(),
                        "stored_at": stored_at,
                        "attempts": 0,
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    # Ten years in the future, 24 h storage TTL. Load makes no
    # mutating call, yet the file itself must already say t0.
    write(t0 + 315_360_000)
    store = PacketStore(path, max_age_seconds=86_400)
    assert [p.packet_id for p in store.all_pending()] == [pkt.packet_id]
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert list(on_disk.values())[0]["stored_at"] == t0

    # Restart 30 days later: the persisted clamp has aged past
    # the 24 h TTL, so the entry is expired, not re-clamped.
    clock["t"] = t0 + 30 * 86_400
    restarted = PacketStore(path, max_age_seconds=86_400)
    assert restarted.all_pending() == []

    # A clean load rewrites nothing: no clamp, byte-identical file.
    clock["t"] = t0
    write(t0 - 60)
    before = path.read_bytes()
    clean = PacketStore(path, max_age_seconds=86_400)
    assert [p.packet_id for p in clean.all_pending()] == [pkt.packet_id]
    assert path.read_bytes() == before

    # A failed write-back is recorded, never raised out of
    # construction; the in-memory queue is correct. (The save's
    # temp-file creation is made to fail directly: a read-only
    # directory does not stop a privileged test runner.)
    write(t0 + 315_360_000)

    def refuse(*args, **kwargs):
        raise OSError("read-only file system (simulated)")

    monkeypatch.setattr("tempfile.mkstemp", refuse)
    unwritable = PacketStore(path, max_age_seconds=86_400)
    assert "read-only" in unwritable.last_save_error
    assert [p.packet_id for p in unwritable.all_pending()] == [pkt.packet_id]


def test_giant_integer_stored_at_dropped_not_a_crash(tmp_path, monkeypatch):
    """A stored_at spelled as a JSON integer with hundreds of
    digits is valid JSON but no epoch time: float() raises
    OverflowError, which used to crash load (and the node) instead
    of dropping the one malformed entry, as SPEC 4.3 promises for
    malformed entries inside a valid object."""
    t0 = 1_760_000_000.0
    _fixed_store_clock(monkeypatch, t0)
    a = Identity.generate("A")
    b = Identity.generate("B")
    good = _packet(a, b.node_id)

    def entry(pkt, stored_at):
        return {
            "destination": b.node_id,
            "packet": pkt.to_dict(),
            "stored_at": stored_at,
            "attempts": 0,
        }

    path = tmp_path / "store.json"
    path.write_text(
        json.dumps(
            {
                "good": entry(good, t0),
                "giant": entry(_packet(a, b.node_id), 10**400),
                "giant-negative": entry(_packet(a, b.node_id), -(10**400)),
            }
        ),
        encoding="utf-8",
    )
    store = PacketStore(path)
    assert [p.packet_id for p in store.all_pending()] == [good.packet_id]
    assert store.quarantined_path is None
    assert store.last_load_error is None


# ---------------------------------------------------------------------------
# Store byte budget + save-error contract (same spec in all four
# implementations). The count cap alone allowed 500 maximum-size
# packets -- roughly 500 MB of queue, rewritten whole on every
# change -- and a failed save raised out of the receive path after
# the packet had already been relayed and remembered.
# ---------------------------------------------------------------------------

def _sized_packet(ident, dest, text_len, ttl=5):
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": "x" * text_len},
        ttl=ttl,
    )
    pkt.sign(ident.sign)
    return pkt


def test_store_byte_budget_evicts_oldest_newest_always_kept():
    """Past the byte cap the oldest packets leave, never the one
    just added -- even a packet larger than the whole cap is kept
    alone. The cap is set from measured encoded sizes with half a
    packet of margin, so no exact-byte boundary is being pinned;
    the oracle is the observable queue."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    packets = [_sized_packet(a, b.node_id, 1000) for _ in range(4)]
    size = len(packets[0].to_bytes())
    cap = 2 * size + size // 2  # two fit comfortably, three never do
    store = PacketStore(max_bytes=cap)
    for pkt in packets:
        assert store.add(pkt) is True
    assert [p.packet_id for p in store.all_pending()] == [
        packets[2].packet_id, packets[3].packet_id,
    ]
    assert store.evicted == 2
    assert store.stored_bytes <= cap
    # Accounting follows removals too, not only inserts.
    before = store.stored_bytes
    assert store.remove(packets[2].packet_id, a.node_id) is True
    assert 0 < store.stored_bytes < before
    # One packet larger than the whole cap: the other entry is
    # evicted and the new packet is kept alone, over the cap,
    # rather than the queue refusing the newest mail.
    big = _sized_packet(a, b.node_id, 2 * cap)
    assert len(big.to_bytes()) > cap
    assert store.add(big) is True
    assert [p.packet_id for p in store.all_pending()] == [big.packet_id]
    assert store.stored_bytes > cap
    assert store.evicted == 3


def test_store_better_copy_cannot_grow_queue_past_byte_cap():
    """The replacement path is where a byte cap is easiest to
    forget: the key is only (origin, packet_id), so an id-reusing
    better-TTL copy can swap the oldest small packet for a large
    one. The bytes must be re-accounted and other entries evicted
    oldest first -- never the replaced entry itself, even though
    it keeps its original (oldest) storage time."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    first = _sized_packet(a, b.node_id, 10)
    middle = [_sized_packet(a, b.node_id, 2000) for _ in range(2)]
    last = _sized_packet(a, b.node_id, 10)
    replacement = Packet(
        type=PacketType.TEXT,
        origin=a.node_id,
        origin_pubkey=a.public_key_bytes,
        destination=b.node_id,
        payload={"text": "x" * 5000},
        ttl=5,
        packet_id=first.packet_id,
        ttl_proof=first.ttl_proof,
    )
    replacement.sign(a.sign)
    # Room for the whole starting queue, and afterwards for the
    # large replacement plus the small last packet -- but never
    # for either middle packet beside it. Hundreds of bytes of
    # margin on every side; no exact boundary.
    cap = len(replacement.to_bytes()) + len(last.to_bytes()) + 300
    store = PacketStore(max_bytes=cap)
    assert store.add(_copy_at_ttl(first, 1)) is True  # oldest, small
    for pkt in middle:
        assert store.add(pkt) is True
    assert store.add(last) is True
    assert store.evicted == 0  # the starting queue fits
    assert store.add(replacement) is True
    pending = store.all_pending()
    assert [p.packet_id for p in pending] == [
        replacement.packet_id, last.packet_id,
    ]
    assert pending[0].ttl == 5  # the better copy, not the stale one
    assert store.evicted == 2
    assert store.stored_bytes <= cap


def test_store_load_trims_past_byte_cap_without_quarantine(tmp_path):
    """A queue file over the byte cap -- a legitimate pre-upgrade
    file, for instance -- loads and trims once, newest kept and
    evictions counted, as long as it is within the declared file
    load cap (past that it is refused untouched, below). No
    file-size pre-check quarantines it: oversized is not corrupt."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    now = time.time()
    packets = [_sized_packet(a, b.node_id, 1000) for _ in range(4)]
    size = len(packets[0].to_bytes())
    cap = 2 * size + size // 2

    def write(path, entries):
        path.write_text(
            json.dumps({
                f"e{i}": {
                    "destination": b.node_id,
                    "packet": pkt.to_dict(),
                    "stored_at": stored_at,
                    "attempts": 0,
                }
                for i, (pkt, stored_at) in enumerate(entries)
            }),
            encoding="utf-8",
        )

    path = tmp_path / "store.json"
    write(path, [(pkt, now - 400 + 100 * i)
                 for i, pkt in enumerate(packets)])
    store = PacketStore(path, max_bytes=cap)
    assert {p.packet_id for p in store.all_pending()} == {
        packets[2].packet_id, packets[3].packet_id,
    }
    assert store.evicted == 2
    assert store.stored_bytes <= cap
    assert store.quarantined_path is None
    assert not (tmp_path / "store.json.corrupt").exists()

    # A single newest packet larger than the whole cap is kept
    # alone on load too, not trimmed away to an empty queue.
    big = _sized_packet(a, b.node_id, 2 * cap)
    write(path, [(packets[0], now - 200), (big, now - 100)])
    store = PacketStore(path, max_bytes=cap)
    assert [p.packet_id for p in store.all_pending()] == [big.packet_id]
    assert store.evicted == 1
    assert store.quarantined_path is None


def test_store_save_failure_recorded_queue_survives_next_save_clears(tmp_path):
    """Store mutations never raise for I/O: the failure is recorded
    in `last_save_error`, the in-memory queue stays authoritative,
    and the next successful save persists everything and clears
    the error. The foreign-PEM refusal is recorded the same way."""
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    path = blocker / "store.json"
    store = PacketStore(path)
    a = Identity.generate("A")
    b = Identity.generate("B")
    first, second = _packet(a, b.node_id), _packet(a, b.node_id)
    assert store.add(first) is True  # no raise, despite the full disk
    assert store.last_save_error
    assert store.add(second) is True  # and the next one does not raise either
    assert [p.packet_id for p in store.all_pending()] == [
        first.packet_id, second.packet_id,
    ]
    # Writable again: the next mutation persists the whole queue,
    # including what was queued while the disk was full.
    blocker.unlink()
    store.mark_attempt(first.packet_id, a.node_id)
    assert store.last_save_error is None
    assert {p.packet_id for p in PacketStore(path).all_pending()} == {
        first.packet_id, second.packet_id,
    }

    # A PEM identity file pointed at by mistake: refused and
    # recorded, never raised, never touched.
    pem = tmp_path / "identity.pem"
    pem.write_text("-----BEGIN PRIVATE KEY-----\nnot a queue\n",
                   encoding="utf-8")
    before = pem.read_bytes()
    foreign = PacketStore(pem)
    assert foreign.add(first) is True
    assert "PEM" in foreign.last_save_error
    assert [p.packet_id for p in foreign.all_pending()] == [first.packet_id]
    assert pem.read_bytes() == before


def test_full_disk_does_not_crash_receive(tmp_path):
    """End to end: a relay whose queue file cannot be written still
    handles an unreachable unicast. The packet was already relayed
    and remembered before the save, so raising there crashed the
    receive loop for a packet that was in fact handled -- and
    every later stored packet raised again while the disk stayed
    full. Now the result is "stored", the packet is pending in
    memory, and `store_error` is the signal."""
    from rmp.transports import SimulatedMedium

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium,
                  store=PacketStore(blocker / "store.json"))
    c = make_node("C", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 500, 0)  # unreachable
    pkt = _packet_with_ttl(a.identity, c.node_id, ttl=5)
    assert b.receive(pkt.to_bytes()) == "stored"
    assert [p.packet_id for p in b.store.all_pending()] == [pkt.packet_id]
    assert b.store_error
    assert b.store_error == b.store.last_save_error


def test_pending_order_is_by_stored_at_not_file_order(tmp_path):
    """Oldest first means by `stored_at`, not by however the file
    lists entries: the Kotlin, JavaScript and Rust stores save
    sorted keys, so a queue file from one of them is ordered by
    random packet id, and a hand-edited file can be in any order.
    This file lists the newest first and the oldest last; a
    same-timestamp pair keeps the order it arrived in (the tie
    rule eviction uses), in all four implementations."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    oldest, tie_first, tie_second, newest = (
        _packet(a, b.node_id) for _ in range(4)
    )
    now = time.time()
    entries = {}
    for packet, stored_at in (
        (newest, now - 10),
        (tie_first, now - 20),
        (tie_second, now - 20),
        (oldest, now - 30),
    ):
        entries[f"{packet.origin}:{packet.packet_id}"] = {
            "destination": b.node_id,
            "packet": packet.to_dict(),
            "stored_at": stored_at,
            "attempts": 0,
        }
    path = tmp_path / "store.json"
    path.write_text(json.dumps(entries), encoding="utf-8")
    store = PacketStore(path=path)
    expected = [
        p.packet_id for p in (oldest, tie_first, tie_second, newest)
    ]
    assert [p.packet_id for p in store.all_pending()] == expected
    assert [p.packet_id for p in store.pending_for(b.node_id)] == expected


# ---------------------------------------------------------------------------
# Declared store-file load cap (same spec in all four implementations):
# 4 * max_bytes + 1,000,000 + 64 KiB, checked by stat before any
# of the file is
# read. The queue's own caps only apply after the whole file has been
# parsed, so without this a runaway or hostile file is unbounded work
# and memory at startup.
# ---------------------------------------------------------------------------

def _honest_store_bytes(tmp_path, max_bytes):
    """Bytes of a real one-packet store file, written by the store
    itself, plus the packet in it."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    packet = _packet(a, b.node_id)
    seed = PacketStore(tmp_path / "seed.json", max_bytes=max_bytes)
    assert seed.add(packet) is True
    return (tmp_path / "seed.json").read_bytes(), packet


def test_store_file_exactly_at_the_load_cap_loads(tmp_path):
    """The boundary is inclusive: a valid file padded with trailing
    whitespace (which the JSON parser accepts) to exactly the cap
    loads normally, with no error and no quarantine. The fixed
    numbers are the declared contract, not the code's own formula
    read back."""
    assert store_file_load_cap_bytes(8_000_000) == 33_065_536
    max_bytes = 2_000
    cap = 1_073_536  # 4 * 2,000 + 1,000,000 + 65,536
    assert PacketStore(max_bytes=max_bytes).file_load_cap_bytes == cap
    content, packet = _honest_store_bytes(tmp_path, max_bytes)
    assert len(content) < cap
    path = tmp_path / "store.json"
    path.write_bytes(content + b" " * (cap - len(content)))
    assert path.stat().st_size == cap
    store = PacketStore(path, max_bytes=max_bytes)
    assert [p.packet_id for p in store.all_pending()] == [packet.packet_id]
    assert store.last_load_error is None
    assert store.quarantined_path is None


def test_store_file_one_byte_past_the_load_cap_is_refused_untouched(tmp_path):
    """One byte past the cap the file is not read, not quarantined
    and never overwritten: unread content may be evidence or a file
    that was never a queue, so the operator must move or shrink it.
    The store starts empty, both errors name the actual size and
    the cap, and the in-memory queue keeps working."""
    max_bytes = 2_000
    cap = 1_073_536
    content, _ = _honest_store_bytes(tmp_path, max_bytes)
    oversized = content + b" " * (cap + 1 - len(content))
    path = tmp_path / "store.json"
    path.write_bytes(oversized)
    store = PacketStore(path, max_bytes=max_bytes)
    assert store.all_pending() == []
    assert str(cap + 1) in store.last_load_error
    assert str(cap) in store.last_load_error
    assert "load cap" in store.last_load_error
    assert store.quarantined_path is None
    assert not (tmp_path / "store.json.corrupt").exists()
    assert path.read_bytes() == oversized

    # A later mutation works in memory but its save refuses, with
    # its own clear message -- not the PEM one -- and the file on
    # disk stays byte-identical.
    a = Identity.generate("A")
    b = Identity.generate("B")
    packet = _packet(a, b.node_id)
    assert store.add(packet) is True
    assert [p.packet_id for p in store.all_pending()] == [packet.packet_id]
    assert store.last_save_error == store.last_load_error
    assert "PEM" not in store.last_save_error
    assert path.read_bytes() == oversized
    assert not (tmp_path / "store.json.corrupt").exists()

    # Content is never even looked at: an oversized file that would
    # be corrupt (and quarantined) within the cap is refused by
    # size alone and left in place.
    garbage = tmp_path / "garbage.json"
    garbage.write_bytes(b"not json " * (cap // 9 + 1))
    assert garbage.stat().st_size > cap
    refused = PacketStore(garbage, max_bytes=max_bytes)
    assert refused.all_pending() == []
    assert "load cap" in refused.last_load_error
    assert refused.quarantined_path is None
    assert not (tmp_path / "garbage.json.corrupt").exists()
    assert garbage.exists()


def test_honest_full_store_file_stays_well_under_the_load_cap(tmp_path):
    """Why the cap never refuses an honest current file, shown
    at the worst honest ratio: a queue full of the smallest packets,
    where per-entry bookkeeping weighs most against the packets.
    The file is the encoded packets plus a few hundred bytes of
    bookkeeping per entry -- far under the cap -- and reloads
    whole."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    path = tmp_path / "store.json"
    store = PacketStore(path, max_packets=100, max_bytes=60_000)
    for _ in range(120):  # more than fits: the queue ends up full
        assert store.add(_packet(a, b.node_id)) is True
    assert len(store) == 100
    assert store.stored_bytes <= 60_000
    size = path.stat().st_size
    assert size <= store.stored_bytes + 100 * 512
    assert size < store.file_load_cap_bytes // 2
    reloaded = PacketStore(path, max_packets=100, max_bytes=60_000)
    assert len(reloaded) == 100
    assert reloaded.last_load_error is None
    assert reloaded.quarantined_path is None


def test_tiny_budget_store_reloads_its_own_lone_large_packet(tmp_path):
    """The 1,000,000 term exists for this case: a single newest
    packet larger than the whole byte budget is kept alone, so a
    tiny custom budget can write a file far past 4 * max_bytes +
    64 KiB (here 69,536). One maximum wire packet
    (MAX_PACKET_BYTES) plus bookkeeping slack must always fit, or
    the load cap would refuse the store's own file."""
    a = Identity.generate("A")
    b = Identity.generate("B")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=a.node_id,
        origin_pubkey=a.public_key_bytes,
        destination=b.node_id,
        payload={"text": "x" * 300_000},
    )
    pkt.sign(a.sign)
    assert len(pkt.to_bytes()) <= 1_000_000  # a legal wire packet
    path = tmp_path / "store.json"
    store = PacketStore(path, max_bytes=1_000)
    assert store.add(pkt) is True
    assert path.stat().st_size > 69_536  # past the old formula
    reloaded = PacketStore(path, max_bytes=1_000)
    assert reloaded.last_load_error is None
    assert [p.packet_id for p in reloaded.all_pending()] == [pkt.packet_id]
