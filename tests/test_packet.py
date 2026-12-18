"""Tests for the packet format (rmp/packet.py)."""

import pytest

from rmp import crypto
from rmp.identity import Identity
from rmp.packet import DEFAULT_TTL, Packet, PacketType, ttl_chain_step


def _signed_packet(**kwargs):
    ident = Identity.generate("test")
    pkt = Packet(
        type=kwargs.get("type", PacketType.TEXT),
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=kwargs.get("destination", "destination"),
        payload=kwargs.get("payload", {"text": "hi"}),
        ttl=kwargs.get("ttl", DEFAULT_TTL),
    )
    pkt.sign(ident.sign)
    return ident, pkt


def test_round_trip_serializacao():
    """Packet -> bytes -> packet keeps everything, and the signature stays valid."""
    ident, pkt = _signed_packet()
    restored = Packet.from_bytes(pkt.to_bytes())
    assert restored.packet_id == pkt.packet_id
    assert restored.type == pkt.type
    assert restored.origin == pkt.origin
    assert restored.destination == pkt.destination
    assert restored.payload == pkt.payload
    assert restored.ttl == pkt.ttl
    assert restored.ttl_proof == pkt.ttl_proof
    assert restored.timestamp == pkt.timestamp
    assert restored.verify(crypto.verify_signature)


def test_pacote_sem_assinatura_nao_verifica():
    ident = Identity.generate("test")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination="x",
        payload={"text": "hi"},
    )
    assert pkt.verify(crypto.verify_signature) is False


def test_adulterar_payload_invalida_assinatura():
    """Changing a single character of the content invalidates the signature."""
    ident, pkt = _signed_packet(payload={"text": "original"})
    pkt.payload["text"] = "tampered"
    assert pkt.verify(crypto.verify_signature) is False


def test_adulterar_destino_invalida_assinatura():
    ident, pkt = _signed_packet(destination="alice")
    pkt.destination = "bob"
    assert pkt.verify(crypto.verify_signature) is False


def test_forwarded_diminui_ttl_e_mantem_id_e_assinatura():
    """Relaying decreases the TTL by 1, advances the hash-chain proof
    by one step, keeps the id and the signature valid."""
    ident, pkt = _signed_packet(ttl=5)
    fwd = pkt.forwarded()
    assert fwd.ttl == 4
    assert fwd.packet_id == pkt.packet_id
    assert fwd.ttl_proof == ttl_chain_step(pkt.ttl_proof)
    assert fwd.verify(crypto.verify_signature)
    # All the way down: each version verifies against the commitment.
    version = pkt
    for ttl in (4, 3, 2, 1, 0):
        version = version.forwarded()
        assert version.ttl == ttl
        assert version.verify(crypto.verify_signature)


def test_inflated_ttl_fails_verification():
    """A captured copy inflated past its proven TTL does not verify,
    even though the signature over the commitment is genuine: the
    earlier chain values were never disclosed."""
    from dataclasses import replace

    ident, pkt = _signed_packet(ttl=5)
    captured = pkt.forwarded().forwarded().forwarded()  # TTL 2
    assert captured.verify(crypto.verify_signature)
    inflated = replace(captured, ttl=5)
    assert inflated.verify(crypto.verify_signature) is False
    with pytest.raises(ValueError):
        Packet.from_bytes(inflated.to_bytes())
    with pytest.raises(ValueError):
        Packet.from_bytes(inflated.to_cbor())


def test_explicit_packet_id_without_proof_is_replaced_at_signing():
    """An explicit id with no proof is a placeholder: sign() draws a
    fresh chain and signs the new commitment, never the placeholder."""
    ident = Identity.generate("test")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination="x",
        payload={"text": "hi"},
        packet_id="ab" * 16,
    )
    assert pkt.ttl_proof is None
    with pytest.raises(ValueError):
        pkt.to_bytes()  # no proof: cannot be encoded at all
    with pytest.raises(ValueError):
        pkt.to_cbor()
    pkt.sign(ident.sign)
    assert pkt.packet_id != "ab" * 16
    assert pkt.verify(crypto.verify_signature)
    assert Packet.from_bytes(pkt.to_bytes()).packet_id == pkt.packet_id


def test_from_bytes_rejeita_json_invalido():
    with pytest.raises(ValueError):
        Packet.from_bytes(b"this is not json")


def test_from_bytes_rejects_json_nested_deep_enough_to_overflow_recursion():
    # A peer can nest JSON arrays tens of thousands deep in one
    # frame. That must surface as an invalid packet (ValueError),
    # not as RecursionError escaping into the transport callback.
    raw = b'{"x":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    with pytest.raises(ValueError):
        Packet.from_bytes(raw)


def test_from_bytes_rejects_duplicate_json_keys():
    # A repeated key is ambiguous: parsers disagree on first-vs-last
    # wins, so this signed packet read TTL 5 under one convention and
    # TTL 0 under the other, signature verifying either way (TTL is
    # not signed). Malformed input, like a duplicate CBOR map key —
    # at the top level and nested in the payload alike.
    ident, pkt = _signed_packet(ttl=5)
    raw = pkt.to_bytes().decode()
    for dup in (
        '{"ttl": 0, ' + raw[1:],
        raw[:-1] + ', "ttl": 0}',
        raw.replace('"text": "hi"', '"text": "evil", "text": "hi"'),
    ):
        with pytest.raises(ValueError):
            Packet.from_bytes(dup.encode())


def test_from_bytes_rejects_non_json_constants():
    # NaN / Infinity / -Infinity are not JSON, but Python's parser
    # accepts them by default and the canonical signing form spells
    # a non-finite float that way — so a signed LOCATION packet
    # with a NaN latitude was accepted and verified here while the
    # Android parser rejected the same bytes. One node relayed
    # what the other dropped (SPEC section 2.2).
    import math

    for value in (math.nan, math.inf, -math.inf):
        ident, pkt = _signed_packet(
            type=PacketType.LOCATION,
            payload={"latitude": value, "longitude": 0.0, "note": ""},
        )
        with pytest.raises(ValueError):
            Packet.from_bytes(pkt.to_bytes())


def test_from_bytes_rejects_noncanonical_base64():
    # Python's default base64 decoder discards characters outside
    # the alphabet, so junk inserted into origin_pubkey/signature
    # (or excess padding, or non-zero trailing bits) decoded to
    # the signed bytes and verified here, while the Android
    # decoder rejects the same packet. Only the canonical
    # encoding the encoder produces is well-formed.
    import json

    ident, pkt = _signed_packet()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for field in ("origin_pubkey", "signature", "ttl_proof"):
        value = pkt.to_dict()[field]
        # Flip an unused trailing bit in the char before padding:
        # same decoded bytes, non-canonical spelling.
        i = len(value.rstrip("=")) - 1
        flipped = value[:i] + alphabet[alphabet.index(value[i]) ^ 1] + value[i + 1:]
        for mutated in (
            value[:4] + "! \n" + value[4:],
            value + "===",
            flipped,
        ):
            data = pkt.to_dict()
            data[field] = mutated
            with pytest.raises(ValueError):
                Packet.from_bytes(json.dumps(data).encode())


def test_from_bytes_rejects_coerced_field_types():
    # Field types are exact, never coerced: numbers stringified to
    # the signed origin/destination/packet_id/timestamp, a payload
    # as a list of pairs dict()ed to the signed object, ttl as
    # "5"/5.9/true int()ed to a hop count and version true == 1
    # were all accepted and verified here, while the Android
    # decoder rejects every one — one node relayed what the other
    # dropped. A float spelling of an integer (5.0) and a
    # non-string/empty signature are malformed the same way.
    import json

    ident, pkt = _signed_packet()
    mutations = [
        ("origin", 123),
        ("destination", 456),
        ("packet_id", 789),
        ("timestamp", 2026),
        ("payload", [["text", "hi"]]),
        ("ttl", "5"),
        ("ttl", 5.9),
        ("ttl", 5.0),
        ("ttl", True),
        ("version", True),
        ("version", 1.0),
        ("signature", 123),
        ("signature", ""),
        ("ttl_proof", 123),
        ("ttl_proof", None),
        ("ttl_proof", ""),
    ]
    for field, value in mutations:
        data = pkt.to_dict()
        data[field] = value
        with pytest.raises(ValueError):
            Packet.from_bytes(json.dumps(data).encode())


def test_from_bytes_rejeita_versao_desconhecida():
    ident, pkt = _signed_packet()
    data = pkt.to_dict()
    data["version"] = 99
    import json

    with pytest.raises(ValueError):
        Packet.from_bytes(json.dumps(data).encode())


def test_from_bytes_rejeita_tipo_desconhecido():
    ident, pkt = _signed_packet()
    data = pkt.to_dict()
    data["type"] = "TELEPATHY"
    import json

    with pytest.raises(ValueError):
        Packet.from_bytes(json.dumps(data).encode())


def test_from_bytes_rejeita_campo_faltando():
    ident, pkt = _signed_packet()
    data = pkt.to_dict()
    del data["origin"]
    import json

    with pytest.raises(ValueError):
        Packet.from_bytes(json.dumps(data).encode())


def test_json_nesting_cap_matches_the_other_parsers():
    """A JSON value deeper than 64 levels is malformed in all four
    implementations (SPEC 2.2). The strict JavaScript, Rust and
    Kotlin parsers always enforced it; Python's json module has no
    cap, so a payload nested 100 arrays deep decoded here while the
    others rejected the same bytes. Boundary, measured against the
    JavaScript parser on these exact shapes: the packet object is
    level 0 and the payload object level 1, so 62 arrays around a
    scalar put it at level 64 and parse, and 63 do not. Brackets
    inside message text are not structure at any count."""

    def nested(n):
        value = 1
        for _ in range(n):
            value = [value]
        return value

    _, ok = _signed_packet(payload={"x": nested(62)})
    assert Packet.from_bytes(ok.to_bytes()).packet_id == ok.packet_id
    for n in (63, 100):
        _, deep = _signed_packet(payload={"x": nested(n)})
        with pytest.raises(ValueError, match="deeper than 64"):
            Packet.from_bytes(deep.to_bytes())
    _, texty = _signed_packet(payload={"text": 'say "hi" ' + "[{" * 5000})
    assert Packet.from_bytes(texty.to_bytes()).packet_id == texty.packet_id
