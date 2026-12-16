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
