"""Tests for the node trust/query API parity batch: trust_official_key /
remove_trusted_official_key / is_trusted_official (mirroring the Rust
node), plus public is_revoked and link_quality on the Python Node.
Simulation only — no radio involved."""

import pytest

from rmp.broadcast import OfficialChannel
from tests.conftest import make_chain, make_node


def test_trust_then_announcement_delivered_untrust_then_dropped():
    _m, a, b, _c = make_chain()
    canal = OfficialChannel.generate("Civil Defense")
    assert b.is_trusted_official(canal.public_key_bytes) is False
    b.trust_official_key(canal.public_key_bytes)
    b.trust_official_key(canal.public_key_bytes)  # idempotent
    assert b.is_trusted_official(canal.public_key_bytes) is True
    assert canal.public_key_bytes in b.trusted_official_keys

    real = canal.sign_announcement("Shelter open at the gym.")
    a.router.mark_seen(real.packet_id)
    a._transmit(real)
    assert any(p.packet_id == real.packet_id for p in b.inbox)

    b.remove_trusted_official_key(canal.public_key_bytes)
    assert b.is_trusted_official(canal.public_key_bytes) is False
    later = canal.sign_announcement("Shelter closed.")
    a.router.mark_seen(later.packet_id)
    a._transmit(later)
    assert not any(p.packet_id == later.packet_id for p in b.inbox)
    assert b.official_dropped == 1


def test_all_trusted_official_keys_snapshot():
    _m, a, b, _c = make_chain()
    assert b.all_trusted_official_keys() == ()
    canal = OfficialChannel.generate("Civil Defense")
    b.trust_official_key(canal.public_key_bytes)
    b.trust_official_key(a.signing_pubkey)
    b.trust_official_key(a.signing_pubkey)  # idempotent: listed once
    snapshot = b.all_trusted_official_keys()
    assert snapshot == tuple(
        sorted([canal.public_key_bytes, a.signing_pubkey])
    )
    assert all(len(key) == 32 for key in snapshot)
    # A snapshot: the tuple cannot be mutated into the trust list,
    # and later trust changes do not rewrite it.
    b.remove_trusted_official_key(canal.public_key_bytes)
    assert canal.public_key_bytes in snapshot
    assert b.all_trusted_official_keys() == (a.signing_pubkey,)
    # Rotation of a trusted key moves the listing to the new key.
    old_key = a.signing_pubkey
    a.rotate_identity()
    assert b.all_trusted_official_keys() == (a.signing_pubkey,)
    assert old_key not in b.all_trusted_official_keys()


def test_remove_untrusted_is_harmless_and_invalid_key_rejected():
    node = make_node("solo")
    node.remove_trusted_official_key(b"\x01" * 32)  # never trusted
    with pytest.raises((TypeError, ValueError)):
        node.trust_official_key(b"\x01" * 31)
    with pytest.raises((TypeError, ValueError)):
        node.trust_official_key("ab" * 32)  # hex string is not raw bytes
    with pytest.raises((TypeError, ValueError)):
        node.is_trusted_official(b"")
    assert node.trusted_official_keys == set()


def test_is_revoked_and_link_quality_defaults():
    _m, a, b, _c = make_chain()
    assert b.is_revoked(a.node_id) is False
    assert b.link_quality("0" * 64) is None  # unknown neighbor
    assert b.revoke_local(a.node_id) is True
    assert b.is_revoked(a.node_id) is True


def test_route_to_public_query():
    _m, a, b, c = make_chain()
    assert a.route_to(c.node_id) is None  # nothing learned yet
    assert a.route_to(a.node_id) is None  # no route to self
    assert a.route_to("*") is None  # broadcasts never route
    for node in (a, b, c):
        node.send_beacon()
    for _ in range(3):
        for node in (a, b, c):
            node.advertise_routes()
    route = a.route_to(c.node_id)
    assert route is not None
    assert route.destination == c.node_id
    assert route.next_hop == b.node_id
    assert a.route_to("0" * 64) is None  # unknown destination
    # all_routes: the whole live table, sorted by destination.
    snapshot = a.all_routes()
    assert [r.destination for r in snapshot] == sorted(
        r.destination for r in snapshot
    )
    assert c.node_id in [r.destination for r in snapshot]
    snapshot.clear()  # a snapshot: mutating it leaves the table alone
    assert a.all_routes()
    assert make_node("solo").all_routes() == []  # unicast would flood
    # own_seqno: advertised with the node's own route at metric 0,
    # so the route a peer learned to c carries c's value exactly.
    assert c.own_seqno == 1
    assert route.seqno == c.own_seqno
    c.routes.bump_own_seqno()  # origin overrides stale self-info
    assert c.own_seqno == 2
    for _ in range(2):  # c -> b, then b re-advertises to a
        for node in (a, b, c):
            node.advertise_routes()
    assert a.route_to(c.node_id).seqno == 2  # newer generation wins


def test_identity_state_queries_mirror_rust_node():
    _m, a, b, _c = make_chain()
    assert b.is_revoked_self is False
    assert b.old_node_ids == ()
    assert b.rotation_history == ()
    assert b.rotation_for(b.node_id) is None
    assert b.revocation_for(b.node_id) is None

    first_id = b.node_id
    announcement = b.rotate_identity()
    assert b.old_node_ids == (first_id,)
    assert b.rotation_history == (announcement,)
    assert b.rotation_for(first_id) == b.node_id
    # A peer that heard the announcement answers the same query.
    assert a.rotation_for(first_id) == b.node_id
    assert a.old_node_ids == ()  # only own retirements are listed

    second_id = b.node_id
    b.rotate_identity()
    assert b.old_node_ids == (first_id, second_id)  # retirement order
    assert len(b.rotation_history) == 2
    assert b.rotation_for(second_id) == b.node_id

    # A local block is not a signed revocation.
    assert a.revoke_local(_c.node_id) is True
    assert a.revocation_for(_c.node_id) is None

    revocation = b.revoke_self("compromised")
    assert b.is_revoked_self is True
    assert b.revocation_for(b.node_id) is revocation
    assert a.revocation_for(b.node_id).reason == "compromised"


def test_own_pubkey_queries_match_identity_and_rotate():
    from rmp import crypto

    _m, a, b, _c = make_chain()
    assert len(b.signing_pubkey) == 32
    assert len(b.encryption_pubkey) == 32
    # node_id is derived from the signing key others would trust.
    assert crypto.node_id_from_public_key(b.signing_pubkey) == b.node_id
    # A peer that heard b's beacon learned exactly this encryption key.
    b.send_beacon()
    assert a.known_encryption_key(b.node_id) == b.encryption_pubkey
    # The value trust_official_key takes is this same key.
    a.trust_official_key(b.signing_pubkey)
    assert a.is_trusted_official(b.signing_pubkey) is True

    old_signing, old_encryption = b.signing_pubkey, b.encryption_pubkey
    b.rotate_identity()
    assert b.signing_pubkey != old_signing
    assert b.encryption_pubkey != old_encryption
    assert crypto.node_id_from_public_key(b.signing_pubkey) == b.node_id


def test_trusted_official_keys_is_a_constructor_option():
    """Trusted official keys were only settable after construction
    (one trust_official_key call per key), unlike the JavaScript
    node's trustedOfficialKeys option: a deployment that knows its
    official channel up front could not declare it in the node
    options. They are now a validated constructor option; the
    default trusts nobody, duplicates collapse, and an announcement
    from a construction-trusted key is delivered with no trust
    call in between."""
    from rmp.identity import Identity
    from rmp.node import Node

    defaults = Node(Identity.generate("Defaults"))
    assert defaults.trusted_official_keys == set()
    assert defaults.all_trusted_official_keys() == ()

    canal = OfficialChannel.generate("Civil Defense")
    node = Node(
        Identity.generate("A"),
        trusted_official_keys=[
            canal.public_key_bytes,
            canal.public_key_bytes,  # duplicate: listed once
        ],
    )
    assert node.is_trusted_official(canal.public_key_bytes) is True
    assert node.all_trusted_official_keys() == (canal.public_key_bytes,)

    # Invalid keys are refused at construction, exactly as
    # trust_official_key refuses them; a bare single key is not a
    # collection of keys.
    with pytest.raises((TypeError, ValueError)):
        Node(Identity.generate("C"), trusted_official_keys=[b"\x01" * 31])
    with pytest.raises((TypeError, ValueError)):
        Node(Identity.generate("C"), trusted_official_keys=["ab" * 32])
    with pytest.raises(TypeError):
        Node(
            Identity.generate("C"),
            trusted_official_keys=canal.public_key_bytes,
        )

    # Effect: the announcement is delivered, not counted dropped,
    # with no trust call after construction.
    announcement = canal.sign_announcement("Shelter open at the gym.")
    node.receive(announcement.to_bytes())
    assert any(p.packet_id == announcement.packet_id for p in node.inbox)
    assert node.official_dropped == 0
