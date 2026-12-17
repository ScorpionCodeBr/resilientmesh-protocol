"""Tests for key rotation and revocation (v0.7, SPEC section 4.6)."""

from __future__ import annotations

import time
from dataclasses import replace

import pytest

from rmp.broadcast import OfficialChannel, is_authentic_official_broadcast
from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.presence import Beacon
from rmp.rotation import (
    MAX_REASON_LEN,
    MAX_REVOCATION_BYTES,
    MAX_ROTATION_BYTES,
    KeyRegistry,
    Revocation,
    RotationAnnouncement,
    is_revocation,
    is_rotation,
)
from rmp.node import MAX_CONTACT_KEYS
from tests.conftest import WIFI_LOSSLESS, make_chain, make_node


def _rotation(old: Identity, new: Identity | None = None, **kwargs):
    """A rotation announcement from `old` to a fresh identity."""
    return RotationAnnouncement.create(old, new or Identity.generate(), **kwargs)


def _revocation(signer: Identity, revoked_pubkey: bytes, **kwargs):
    return Revocation.create(signer, revoked_pubkey, **kwargs)


# ---------------------------------------------------------------------------
# Rotation frame: encode / verify / size
# ---------------------------------------------------------------------------

def test_rotation_roundtrip_and_verify():
    old = Identity.generate("A")
    new = Identity.generate("A")
    ann = _rotation(old, new)
    assert ann.verify()
    assert ann.old_node_id == old.node_id
    assert ann.new_node_id == new.node_id
    assert RotationAnnouncement.from_bytes(ann.to_bytes()) == ann
    assert is_rotation(ann.to_bytes())
    assert not is_rotation(b'{"type": "TEXT"}')
    assert not is_rotation(b"garbage")


def test_rotation_frame_fits_lora():
    ann = _rotation(Identity.generate("A"))
    size = len(ann.to_bytes())
    assert size <= MAX_ROTATION_BYTES, f"rotation frame is {size} bytes"
    # Record the measured size: the SPEC quotes it.
    print(f"\nrotation frame size: {size} bytes (LoRa frame: 200)")


def test_rotation_same_key_refused():
    old = Identity.generate("A")
    with pytest.raises(ValueError, match="same key"):
        RotationAnnouncement.create(old, old)


def test_rotation_tampered_new_key_fails_verify():
    ann = _rotation(Identity.generate("A"))
    tampered = replace(ann, new_pubkey=b"\x00" * 32)
    assert not tampered.verify()


def test_rotation_signed_by_wrong_key_fails_verify():
    old = Identity.generate("A")
    other = Identity.generate("M")
    ann = _rotation(old)
    # Re-sign the same fields with a stranger's key: the old key's
    # signature is what counts, so this forgery must fail.
    forged = replace(ann, signature=other.sign(ann.signing_bytes()))
    assert not forged.verify()


def test_rotation_from_bytes_rejects_malformed():
    ann = _rotation(Identity.generate("A"))
    raw = bytearray(ann.to_bytes())
    raw[-1] ^= 0xFF  # corrupt the signature bytes: still decodes, fails verify
    assert not RotationAnnouncement.from_bytes(bytes(raw)).verify()
    with pytest.raises(ValueError):
        RotationAnnouncement.from_bytes(b"not cbor at all\xff\xfe")
    with pytest.raises(ValueError):
        RotationAnnouncement.from_bytes(b'{"type": "TEXT"}')


# ---------------------------------------------------------------------------
# Revocation frame: encode / verify / size
# ---------------------------------------------------------------------------

def test_revocation_self_roundtrip_and_verify():
    ident = Identity.generate("A")
    rev = _revocation(ident, ident.public_key_bytes, reason="lost")
    assert rev.verify()
    assert rev.node_id == ident.node_id
    assert rev.reason == "lost"
    assert Revocation.from_bytes(rev.to_bytes()) == rev
    assert is_revocation(rev.to_bytes())
    assert not is_revocation(b'{"type": "TEXT"}')


def test_revocation_frame_fits_lora():
    ident = Identity.generate("A")
    rev = _revocation(ident, ident.public_key_bytes, reason="compromised")
    size = len(rev.to_bytes())
    assert size <= MAX_REVOCATION_BYTES, f"revocation frame is {size} bytes"
    print(f"\nrevocation frame size: {size} bytes (LoRa frame: 200)")


def test_revocation_reason_truncated():
    ident = Identity.generate("A")
    rev = _revocation(ident, ident.public_key_bytes, reason="x" * 100)
    assert len(rev.reason) == MAX_REASON_LEN
    assert rev.verify()


def test_revocation_by_stranger_not_trusted():
    victim = Identity.generate("A")
    stranger = Identity.generate("M")
    rev = _revocation(stranger, victim.public_key_bytes)
    # The signature is valid under the stranger's key — but the
    # stranger is neither the victim nor an official key.
    assert not rev.verify()
    assert not rev.verify(trusted_official_keys=frozenset())


def test_revocation_by_official_key_trusted():
    official = OfficialChannel.generate("Civil Defense")
    victim = Identity.generate("A")
    rev = _revocation(official.identity, victim.public_key_bytes, reason="abuse")
    assert not rev.verify()  # without the trust list, nobody counts
    assert rev.verify(trusted_official_keys={official.public_key_bytes})


def test_revocation_tampered_reason_fails_verify():
    ident = Identity.generate("A")
    rev = _revocation(ident, ident.public_key_bytes, reason="lost")
    assert not replace(rev, reason="compromised").verify()


# ---------------------------------------------------------------------------
# Registry: rotations
# ---------------------------------------------------------------------------

def test_registry_applies_rotation_and_resolves():
    registry = KeyRegistry()
    old = Identity.generate("A")
    new = Identity.generate("A")
    ann = _rotation(old, new)
    assert registry.apply_rotation(ann) == "applied"
    assert registry.resolve(old.node_id) == new.node_id
    assert registry.resolve(new.node_id) == new.node_id
    assert registry.resolve("unknown-id") == "unknown-id"


def test_registry_duplicate_rotation_ignored():
    registry = KeyRegistry()
    old = Identity.generate("A")
    ann1 = _rotation(old, Identity.generate("A"))
    ann2 = _rotation(old, Identity.generate("A"))
    assert registry.apply_rotation(ann1) == "applied"
    # First valid announcement wins: a second rotation for the same
    # old key is ignored, even if it is genuine.
    assert registry.apply_rotation(ann2) == "duplicate"
    assert registry.resolve(old.node_id) == ann1.new_node_id


def test_registry_rotation_chain_and_cycle_guard():
    registry = KeyRegistry()
    a = Identity.generate("A")
    b = Identity.generate("B")
    c = Identity.generate("C")
    assert registry.apply_rotation(_rotation(a, b)) == "applied"
    assert registry.apply_rotation(_rotation(b, c)) == "applied"
    assert registry.resolve(a.node_id) == c.node_id
    # A cycle cannot form through apply_rotation (first valid
    # announcement wins per old key), but the resolver still guards
    # against one — e.g. a registry restored from untrusted data.
    # Seed a 2-cycle directly and check resolve terminates.
    registry._rotations[c.node_id] = _rotation(c, a)
    assert registry.resolve(a.node_id) in {a.node_id, b.node_id, c.node_id}


def test_registry_rejects_future_rotation():
    registry = KeyRegistry()
    far_future = int((time.time() + 3600) * 1_000_000)
    ann = _rotation(Identity.generate("A"), timestamp_us=far_future)
    assert registry.apply_rotation(ann) == "future-timestamp"
    assert registry.resolve(ann.old_node_id) == ann.old_node_id


def test_registry_rejects_rotation_from_revoked_key():
    registry = KeyRegistry()
    ident = Identity.generate("A")
    rev = _revocation(ident, ident.public_key_bytes)
    assert registry.apply_revocation(rev) == "applied"
    # A revoked key cannot rotate away from its revocation.
    assert registry.apply_rotation(_rotation(ident)) == "revoked-origin"


def test_registry_bounds_evict_oldest_rotation():
    registry = KeyRegistry(max_rotations=2)
    olds = [Identity.generate(f"N{i}") for i in range(3)]
    for ident in olds:
        assert registry.apply_rotation(_rotation(ident)) == "applied"
    # The first rotation was evicted: its old id no longer resolves.
    assert registry.resolve(olds[0].node_id) == olds[0].node_id
    assert registry.resolve(olds[1].node_id) != olds[1].node_id


# ---------------------------------------------------------------------------
# Registry: revocations
# ---------------------------------------------------------------------------

def test_registry_applies_self_revocation():
    registry = KeyRegistry()
    ident = Identity.generate("A")
    rev = _revocation(ident, ident.public_key_bytes, reason="compromised")
    assert registry.apply_revocation(rev) == "applied"
    assert registry.is_revoked(ident.node_id)
    assert registry.revocation_for(ident.node_id) == rev
    assert registry.apply_revocation(rev) == "duplicate"


def test_registry_rejects_untrusted_revoker():
    registry = KeyRegistry()
    victim = Identity.generate("A")
    stranger = Identity.generate("M")
    rev = _revocation(stranger, victim.public_key_bytes)
    assert registry.apply_revocation(rev) == "untrusted-revoker"
    assert not registry.is_revoked(victim.node_id)


def test_registry_applies_official_revocation():
    registry = KeyRegistry()
    official = OfficialChannel.generate("Civil Defense")
    victim = Identity.generate("A")
    rev = _revocation(official.identity, victim.public_key_bytes)
    assert registry.apply_revocation(rev) == "untrusted-revoker"
    assert registry.apply_revocation(
        rev, trusted_official_keys={official.public_key_bytes}
    ) == "applied"
    assert registry.is_revoked(victim.node_id)


def test_registry_rejects_future_revocation():
    registry = KeyRegistry()
    ident = Identity.generate("A")
    far_future = int((time.time() + 3600) * 1_000_000)
    rev = _revocation(ident, ident.public_key_bytes, timestamp_us=far_future)
    assert registry.apply_revocation(rev) == "future-timestamp"
    assert not registry.is_revoked(ident.node_id)


def test_registry_local_block():
    registry = KeyRegistry()
    ident = Identity.generate("A")
    assert registry.revoke_local(ident.node_id, "blocked") is True
    assert registry.is_revoked(ident.node_id)
    assert registry.revoke_local(ident.node_id) is False  # already blocked
    assert registry.revocation_for(ident.node_id) is None  # unsigned: no frame


def test_registry_revoked_id_stays_revoked_after_rotation():
    registry = KeyRegistry()
    a = Identity.generate("A")
    b = Identity.generate("B")
    assert registry.apply_rotation(_rotation(a, b)) == "applied"
    # The NEW key is revoked: the old id resolves to it, so the old
    # id counts as revoked too.
    rev = _revocation(b, b.public_key_bytes)
    assert registry.apply_revocation(rev) == "applied"
    assert registry.is_revoked(a.node_id)
    assert registry.is_revoked(b.node_id)


# ---------------------------------------------------------------------------
# Node: rotation in a live mesh
# ---------------------------------------------------------------------------

def test_node_rotate_changes_id_and_keeps_old_address():
    medium, a, b, c = make_chain()
    old_id = b.node_id
    announcement = b.rotate_identity()
    assert b.node_id != old_id
    assert b.node_id == announcement.new_node_id
    # The announcement flooded to A and C (via B's own broadcast):
    # both resolve the old address to the new one.
    assert a.resolve(old_id) == b.node_id
    assert c.resolve(old_id) == b.node_id
    # A message to the retired address is re-addressed to the new one
    # (the sender resolves it before sending).
    pkt = a.send_text(old_id, "still you?")
    assert pkt.destination == b.node_id
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    # And a packet that still carries the OLD destination — e.g. one
    # built before the rotation, or from a peer that missed the
    # announcement — is delivered through the router alias.
    stale = Packet(
        type=PacketType.TEXT,
        origin=a.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=old_id,
        payload={"encrypted": False, "text": "old address, still you?"},
    )
    stale.sign(a.identity.sign)
    assert b.receive(stale.to_bytes(), from_node=a.node_id) == "delivered"
    assert any(p.packet_id == stale.packet_id for p in b.inbox)


def test_node_rotation_floods_multi_hop():
    medium, a, b, c = make_chain()
    old_id = a.node_id
    a.rotate_identity()
    # C is out of A's range: the announcement only reaches it because
    # B forwards it (TTL 5, deduplicated).
    assert c.key_registry.rotation_for(old_id) == a.node_id


def test_node_rotation_keeps_e2ee_working():
    medium, a, b, c = make_chain()
    a.send_beacon()
    b.send_beacon()
    assert a.known_encryption_key(b.node_id) is not None
    old_b = b.node_id
    b.rotate_identity()
    # A learned B's NEW encryption key from the rotation announcement
    # itself — no beacon needed — so the next message is still
    # encrypted end to end, to the new key.
    pkt = a.send_text(old_b, "meet at the shelter")
    assert pkt.payload.get("encrypted") is True
    received = next(p for p in b.inbox if p.packet_id == pkt.packet_id)
    assert b.decrypt_text(received) == "meet at the shelter"


def test_node_revoked_origin_packets_dropped():
    medium, a, b, c = make_chain()
    pkt_before = b.send_text(a.node_id, "before revocation")
    assert any(p.packet_id == pkt_before.packet_id for p in a.inbox)
    revocation = b.revoke_self("compromised")
    assert revocation.verify()
    # A learned the revocation from the flood: B is dead there now.
    assert a.key_registry.is_revoked(b.node_id)
    # B cannot send anymore — not even a beacon.
    with pytest.raises(RuntimeError, match="revoked"):
        b.send_text(a.node_id, "after revocation")
    with pytest.raises(RuntimeError, match="revoked"):
        b.send_beacon()
    # A packet signed with B's key, arriving after the revocation, is
    # dropped on arrival: not delivered, not relayed, not stored.
    forged_after = Packet(
        type=PacketType.TEXT,
        origin=b.node_id,
        origin_pubkey=b.identity.public_key_bytes,
        destination=a.node_id,
        payload={"encrypted": False, "text": "I am still here"},
    )
    forged_after.sign(b.identity.sign)
    assert a.receive(forged_after.to_bytes()) == "revoked"
    assert not any(
        p.packet_id == forged_after.packet_id for p in a.inbox
    )
    assert b.node_id not in a.neighbors


def test_node_revoked_beacon_ignored():
    medium, a, b, c = make_chain()
    b.send_beacon()
    assert b.node_id in a.presence
    b.revoke_self("lost")
    assert b.node_id not in a.presence  # dropped when the revocation arrived
    # A fresh beacon from the revoked key is ignored, not re-accepted.
    beacon = Beacon.create(b.identity, 99)
    a.receive(beacon.to_bytes())
    assert b.node_id not in a.presence
    assert a.known_encryption_key(b.node_id) is None


def test_node_local_revoke_blocks_packets():
    medium, a, b, c = make_chain()
    pkt1 = b.send_text(a.node_id, "hello")
    assert any(p.packet_id == pkt1.packet_id for p in a.inbox)
    assert a.revoke_local(b.node_id, "spam") is True
    assert a.revoke_local(b.node_id) is False
    assert b.node_id not in a.neighbors
    pkt2 = b.send_text(a.node_id, "hello again")
    assert a.receive(pkt2.to_bytes()) == "revoked"
    assert not any(p.packet_id == pkt2.packet_id for p in a.inbox)


def test_node_revoke_other_official_path():
    # SPEC section 4.6: an official node originates the revocation
    # of another key through its public API (revoke_other, as in
    # the JS/Rust nodes); it counts only where the official key is
    # trusted, and the official applies it locally at once.
    medium, official, victim, bystander = make_chain()
    # Bystander in range of the official too: the victim itself
    # does not trust the official, so it never relays the frame.
    medium.set_position(bystander.node_id, 60, 0)
    official.trusted_official_keys.add(victim.identity.public_key_bytes)
    bystander.trusted_official_keys.add(
        official.identity.public_key_bytes
    )
    victim.send_beacon()
    assert victim.node_id in official.presence
    assert victim.node_id in bystander.presence
    revocation = official.revoke_other(
        victim.identity.public_key_bytes, "abuse"
    )
    assert revocation.node_id == victim.node_id
    assert revocation.revoker_pubkey == official.identity.public_key_bytes
    # Applied locally: neighbor/presence/trust dropped at once.
    assert official.key_registry.is_revoked(victim.node_id)
    assert victim.node_id not in official.presence
    assert (
        victim.identity.public_key_bytes
        not in official.trusted_official_keys
    )
    # The bystander trusts the official key, so the flooded frame
    # revoked the victim there too; its later packets are dropped.
    assert bystander.key_registry.is_revoked(victim.node_id)
    assert victim.node_id not in bystander.presence
    pkt = victim.send_text(bystander.node_id, "still here")
    assert bystander.receive(pkt.to_bytes()) == "revoked"
    assert not any(p.packet_id == pkt.packet_id for p in bystander.inbox)


def test_node_revoke_other_untrusted_revoker_ignored():
    # A node nobody trusts as official can still sign and flood a
    # revocation of someone else — receivers ignore it (the frame
    # is not self-signed and the revoker is not trusted there).
    medium, stranger, victim, bystander = make_chain()
    medium.set_position(bystander.node_id, 60, 0)
    stranger.revoke_other(victim.identity.public_key_bytes, "abuse")
    assert stranger.key_registry.is_revoked(victim.node_id)
    assert not bystander.key_registry.is_revoked(victim.node_id)
    pkt = victim.send_text(bystander.node_id, "hello")
    assert any(p.packet_id == pkt.packet_id for p in bystander.inbox)


def test_node_revoke_other_own_key_and_revoked_self():
    medium, a, b, c = make_chain()
    # Revoking one's own key is revoke_self.
    revocation = a.revoke_other(a.identity.public_key_bytes, "lost")
    assert revocation.node_id == a.node_id
    with pytest.raises(RuntimeError, match="revoked"):
        a.send_text(b.node_id, "after revocation")
    # A revoked node cannot revoke anyone else either.
    with pytest.raises(RuntimeError, match="revoked"):
        a.revoke_other(b.identity.public_key_bytes, "abuse")
    with pytest.raises(ValueError, match="32 raw bytes"):
        b.revoke_other(b"short", "abuse")


def test_node_official_key_rotation_moves_trust():
    medium, a, b, c = make_chain()
    official = OfficialChannel.generate("Civil Defense")
    # A trusts the official key; the holder node OWNS the official
    # identity and rotates it. (In real life the authority does this
    # out of band and the rotation floods like any other.)
    a.trusted_official_keys.add(official.public_key_bytes)
    from rmp.node import Node

    holder = Node(official.identity, medium=medium, profiles=[WIFI_LOSSLESS])
    holder.rotate_identity()
    # A moved its trust to the new key: announcements from the new
    # key are official, from the old key are not.
    new_official = OfficialChannel(holder.identity)
    assert new_official.public_key_bytes in a.trusted_official_keys
    assert official.public_key_bytes not in a.trusted_official_keys
    announcement = new_official.sign_announcement("shelter open at the gym")
    assert is_authentic_official_broadcast(
        announcement, a.trusted_official_keys
    )
    old_announcement = official.sign_announcement("old key still speaks")
    assert not is_authentic_official_broadcast(
        old_announcement, a.trusted_official_keys
    )


def test_node_cannot_rotate_after_revoke():
    _medium, a, _b, _c = make_chain()
    a.revoke_self()
    with pytest.raises(RuntimeError, match="revoked"):
        a.rotate_identity()
    with pytest.raises(RuntimeError, match="already revoked"):
        a.revoke_self()


def test_contact_keys_are_capped_and_neighbors_survive_rotation_flood():
    """A rotation announcement carries the new X25519 key for a node
    that may never have been a neighbor here, and that key had no
    expiry and no cap: every distinct identity that ever rotated
    left one entry for the whole run (reproduced: 300 rotations, 300
    keys, no neighbors, a far-future prune removed none). The table
    is now capped, least recently learned-or-used first, and a
    current beacon neighbor's key is never the victim while a
    rotation-only key can go — evicting it would silently downgrade
    its next message to plaintext."""
    assert MAX_CONTACT_KEYS == 1_024
    node = make_node("N", max_contact_keys=3)
    neighbor = Identity.generate("B")
    node.receive(Beacon.create(neighbor, 1).to_bytes())
    assert node.known_encryption_key(neighbor.node_id) is not None
    rotated = []
    for _ in range(5):
        new = Identity.generate("Y")
        rotated.append(new)
        node.receive(_rotation(Identity.generate("X"), new).to_bytes())
    # Cap held, the neighbor in range kept its key, and only the two
    # newest rotation-only keys survive beside it.
    assert len(node._contact_keys) == 3
    assert node.known_encryption_key(neighbor.node_id) is not None
    assert [node.known_encryption_key(x.node_id) is not None
            for x in rotated] == [False, False, False, True, True]
    # Writing to a distant contact refreshes its place: the next
    # rotation forgets the now-oldest rotation-only key, not it.
    packet = node.send_text(rotated[3].node_id, "still encrypted?")
    assert packet.payload.get("encrypted") is True
    node.receive(_rotation(Identity.generate("X")).to_bytes())
    assert node.known_encryption_key(rotated[3].node_id) is not None
    assert node.known_encryption_key(rotated[4].node_id) is None
    assert node.known_encryption_key(neighbor.node_id) is not None
    with pytest.raises(ValueError):
        make_node("C", max_contact_keys=0)


def test_forged_rotation_does_not_block_the_genuine_one():
    """The flood seen-set was written before verification, so a
    forged copy of a rotation (same old/new ids, garbage signature)
    racing ahead of the genuine announcement poisoned it: the
    genuine frame read as a duplicate and was never applied or
    flooded here. A rejected frame is now forgotten at once."""
    node = make_node("N")
    old, new = Identity.generate("A"), Identity.generate("A")
    genuine = _rotation(old, new)
    forged = replace(genuine, signature=b"\x00" * 64)
    assert node.receive(forged.to_bytes()) == "rotation"
    assert node.key_registry.rotation_for(old.node_id) is None
    assert node.receive(genuine.to_bytes()) == "rotation"
    assert node.key_registry.rotation_for(old.node_id) == new.node_id
    # And the genuine frame is still deduplicated afterwards.
    assert node.receive(genuine.to_bytes()) == "rotation"
    assert node.key_registry.rotation_for(old.node_id) == new.node_id


def test_forged_revocation_does_not_block_the_genuine_one():
    """Same hole, worse: the revoked node_id is public, so anyone
    could pre-poison the seen-set with a forged revocation naming
    the victim and the genuine revocation of a compromised key
    would never apply here — the compromised key kept working.
    An untrusted revoker's frame must not block it either."""
    node = make_node("N")
    victim = Identity.generate("V")
    genuine = _revocation(victim, victim.public_key_bytes)
    forged = replace(genuine, signature=b"\x00" * 64)
    assert node.receive(forged.to_bytes()) == "revocation"
    assert not node.key_registry.is_revoked(victim.node_id)
    stranger = Identity.generate("S")
    untrusted = _revocation(stranger, victim.public_key_bytes)
    assert node.receive(untrusted.to_bytes()) == "revocation"
    assert not node.key_registry.is_revoked(victim.node_id)
    assert node.receive(genuine.to_bytes()) == "revocation"
    assert node.key_registry.is_revoked(victim.node_id)
