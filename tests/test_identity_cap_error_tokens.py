"""The identity-file size cap and bounded error tokens (Dec/2026).

Two doors where a hostile size chose this node's cost:

* ``Identity.load`` read and PEM-parsed a file of any size before
  counting its blocks: 5,000 honest copies in one file (~1.19 MB)
  cost about 519 ms of CPU, ~10 MB about 4.7 s, all to be refused
  for the block count at the end. The file is now capped at 65,536
  bytes -- stat first, refused intact past it, blocks counted
  before any key is parsed -- in all four implementations.
* Error messages quoted sender-chosen tokens raw, so a frame
  inside every byte cap minted a 400,000-character exception (a
  duplicate JSON key; the same through a packet type, a CBOR map
  key and a CBOR payload). A token now appears whole up to 64
  characters -- every honest message byte-identical -- and past
  that as its first 64 characters plus ``... (<N> characters
  total)``.

Every expected message below is written out by hand, never built
by the helper under test. No timing asserts: the numbers above are
the measurement, these tests pin the behavior.
"""

from __future__ import annotations

from types import SimpleNamespace

import cbor2
import pytest

from rmp.codec import _decode_payload, _timestamp_to_micros
from rmp.identity import MAX_IDENTITY_FILE_BYTES, Identity
from rmp.limits import error_repr, error_token
from rmp.packet import Packet, PacketType
from rmp.payment import PaymentIntent


def _honest(tmp_path):
    identity = Identity.generate()
    path = tmp_path / "identity.pem"
    identity.save(path)
    return identity, path, path.read_bytes()


# -- the identity-file cap -------------------------------------------


def test_honest_identity_round_trip_unchanged(tmp_path):
    identity, path, honest = _honest(tmp_path)
    assert len(honest) < 1_000  # two PEM blocks, about 238 bytes
    loaded = Identity.load(path)
    assert loaded.node_id == identity.node_id
    assert (
        loaded.encryption_public_key_bytes
        == identity.encryption_public_key_bytes
    )


def test_missing_identity_file_still_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        Identity.load(tmp_path / "no-such-identity.pem")


def test_identity_file_at_exactly_65536_bytes_loads(tmp_path):
    identity, path, honest = _honest(tmp_path)
    assert MAX_IDENTITY_FILE_BYTES == 65_536
    path.write_bytes(honest + b" " * (65_536 - len(honest)))
    assert path.stat().st_size == 65_536
    assert Identity.load(path).node_id == identity.node_id


def test_identity_file_one_byte_past_the_cap_is_refused_intact(tmp_path):
    _identity, path, honest = _honest(tmp_path)
    over = honest + b" " * (65_537 - len(honest))
    path.write_bytes(over)
    with pytest.raises(ValueError) as caught:
        Identity.load(path)
    assert str(caught.value) == (
        f"invalid identity file: {path} "
        "(65537 bytes, over the 65536-byte cap)"
    )
    assert path.read_bytes() == over  # never trimmed or overwritten


def test_identity_file_past_the_cap_is_not_overwritten_by_the_node_door(
    tmp_path,
):
    # Python has no load-or-create: the node door loads, and a
    # missing file is an instruction to run keygen, never a silent
    # new identity. This pins that an over-cap existing file comes
    # through that door refused and byte-for-byte intact too.
    from rmp.cli import cmd_node

    _identity, path, honest = _honest(tmp_path)
    over = honest * 500  # about 119,000 bytes, well past the cap
    path.write_bytes(over)
    with pytest.raises(ValueError) as caught:
        cmd_node(
            SimpleNamespace(identity=str(path), store=None, name="")
        )
    assert f"({len(over)} bytes, over the 65536-byte cap)" in str(
        caught.value
    )
    assert path.read_bytes() == over


def test_many_blocks_within_the_cap_are_refused_by_count_before_crypto(
    tmp_path,
):
    # Three blocks inside the cap, the third unparseable as a key:
    # parsing it would raise the PEM library's own "Unable to load
    # PEM file..." message, so the exact count refusal below proves
    # the count was judged before any crypto parsing.
    _identity, path, honest = _honest(tmp_path)
    broken = (
        b"-----BEGIN PRIVATE KEY-----\n"
        b"not base64 !!!\n"
        b"-----END PRIVATE KEY-----\n"
    )
    path.write_bytes(honest + broken)
    assert path.stat().st_size <= 65_536
    with pytest.raises(ValueError) as caught:
        Identity.load(path)
    assert str(caught.value) == f"invalid identity file: {path}"


def test_two_block_junk_keeps_its_message(tmp_path):
    # The count first must not change a two-block verdict.
    _identity, path, honest = _honest(tmp_path)
    first, _sep, _rest = honest.partition(b"-----END PRIVATE KEY-----")
    path.write_bytes(
        first + b"-----END PRIVATE KEY-----\njunk\n"
        b"-----END PRIVATE KEY-----\n"
    )
    with pytest.raises(ValueError) as caught:
        Identity.load(path)
    assert str(caught.value) == f"invalid identity file: {path}"


# -- bounded error tokens ---------------------------------------------


def _duplicate_json_key_message(key: str) -> str:
    raw = ('{"' + key + '":1,"' + key + '":2}').encode()
    with pytest.raises(ValueError) as caught:
        Packet.from_bytes(raw)
    return str(caught.value)


def test_short_duplicate_json_key_message_is_identical():
    assert _duplicate_json_key_message("ttl") == (
        "packet is not valid JSON: duplicate JSON key: 'ttl'"
    )


def test_duplicate_json_key_at_64_characters_is_whole():
    key = "a" * 64
    assert _duplicate_json_key_message(key) == (
        "packet is not valid JSON: duplicate JSON key: '"
        + "a" * 64
        + "'"
    )


def test_duplicate_json_key_at_65_characters_is_truncated():
    assert _duplicate_json_key_message("a" * 65) == (
        "packet is not valid JSON: duplicate JSON key: '"
        + "a" * 64
        + "'... (65 characters total)"
    )


def test_400000_character_duplicate_json_key_is_bounded():
    message = _duplicate_json_key_message("a" * 400_000)
    assert message == (
        "packet is not valid JSON: duplicate JSON key: '"
        + "a" * 64
        + "'... (400000 characters total)"
    )
    assert len(message) == 141


def _packet_dict(type_name: str) -> dict:
    return {
        "version": 1,
        "type": type_name,
        "packet_id": "0" * 32,
        "origin": "o",
        "origin_pubkey": "AA==",
        "destination": "d",
        "ttl": 1,
        "ttl_proof": "AA==",
        "timestamp": "t",
        "payload": {},
        "signature": None,
    }


def test_unknown_packet_type_short_and_long():
    with pytest.raises(ValueError) as caught:
        Packet.from_dict(_packet_dict("XYZ"))
    assert str(caught.value) == (
        "invalid packet: 'XYZ' is not a valid PacketType"
    )
    with pytest.raises(ValueError) as caught:
        Packet.from_dict(_packet_dict("X" * 400_000))
    assert str(caught.value) == (
        "invalid packet: '" + "X" * 64
        + "'... (400000 characters total) is not a valid PacketType"
    )


def test_duplicate_cbor_map_key_short_and_long():
    def message(key: str) -> str:
        encoded = cbor2.dumps(key)
        raw = b"\xa2" + encoded + b"\x01" + encoded + b"\x02"
        with pytest.raises(ValueError) as caught:
            Packet.from_bytes(raw)
        return str(caught.value)

    assert message("abc") == (
        "packet is not valid CBOR: error decoding map: "
        "Duplicate map key: 'abc'"
    )
    assert message("a" * 400_000) == (
        "packet is not valid CBOR: error decoding map: "
        "Duplicate map key: '" + "a" * 64
        + "'... (400000 characters total)"
    )


def test_unexpected_cbor_payload_short_and_long():
    with pytest.raises(ValueError) as caught:
        _decode_payload(PacketType.ACK, "junk")
    assert str(caught.value) == "unexpected CBOR payload for ACK: 'junk'"
    with pytest.raises(ValueError) as caught:
        _decode_payload(PacketType.ACK, "a" * 400_000)
    assert str(caught.value) == (
        "unexpected CBOR payload for ACK: '" + "a" * 64
        + "'... (400000 characters total)"
    )


def test_invalid_isoformat_timestamp_short_and_long():
    with pytest.raises(ValueError) as caught:
        _timestamp_to_micros("not-a-time")
    assert str(caught.value) == "Invalid isoformat string: 'not-a-time'"
    with pytest.raises(ValueError) as caught:
        _timestamp_to_micros("x" * 10_000)
    assert str(caught.value) == (
        "Invalid isoformat string: '" + "x" * 64
        + "'... (10000 characters total)"
    )
    # A parseable shape with an impossible month keeps the
    # platform's own message, which quotes no token.
    with pytest.raises(ValueError) as caught:
        _timestamp_to_micros("2026-13-01T00:00:00+00:00")
    assert "month" in str(caught.value)


def test_payment_amount_token_short_and_long():
    def intent(amount):
        return {
            "intent_id": "i",
            "payer": "a" * 64,
            "payee": "b" * 64,
            "amount": amount,
            "currency": "BRL",
            "memo": "",
            "created_at": 1,
            "expires_at": 2,
            "signature": None,
        }

    with pytest.raises(ValueError) as caught:
        PaymentIntent.from_dict(intent("many"))
    assert str(caught.value) == (
        "invalid literal for int() with base 10: 'many'"
    )
    with pytest.raises(ValueError) as caught:
        PaymentIntent.from_dict(intent("x" * 10_000))
    assert str(caught.value) == (
        "invalid literal for int() with base 10: '" + "x" * 64
        + "'... (10000 characters total)"
    )


def test_error_token_and_repr_boundaries_by_hand():
    assert error_token("abc") == "abc"
    assert error_token("a" * 64) == "a" * 64
    assert error_token("a" * 65) == "a" * 64 + "... (65 characters total)"
    assert error_token("a'b", quote=True) == '"a\'b"'
    assert error_repr(5) == "5"
    assert error_repr(True) == "True"
    assert error_repr("abc") == "'abc'"
    assert error_repr(b"ab") == "b'ab'"
    assert error_repr(b"a" * 100) == (
        "b'" + "a" * 64 + "'... (100 characters total)"
    )
    # A container counts the characters of its repr: "[0, 0, ...]"
    # for 100 zeros is 1 + 100 + 99 * 2 + 1 = 300 characters.
    rendered = error_repr([0] * 100)
    assert rendered.endswith("... (300 characters total)")
    assert rendered.startswith("[0, 0, 0,")
    assert len(rendered) == 64 + len("... (300 characters total)")
