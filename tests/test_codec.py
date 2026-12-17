"""Tests for the compact CBOR packet encoding (rmp/codec.py, v0.2).

The point of CBOR: the JSON packet (~550 bytes with signature) does
not fit a 200-byte LoRa frame; the CBOR packet (~195 bytes, TTL
hash-chain proof included) does — same logical packet, same signature.
"""

import cbor2
import pytest

from rmp import crypto
from rmp.codec import CBOR_VERSION, decode_packet, encode_packet
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from rmp.payment import create_intent


def _signed_packet(pkt_type=PacketType.TEXT, destination=None, payload=None):
    ident = Identity.generate("test")
    pkt = Packet(
        type=pkt_type,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=destination if destination is not None else "destination",
        payload=payload if payload is not None else {"text": "hi"},
    )
    pkt.sign(ident.sign)
    return ident, pkt


def _real_destination():
    return Identity.generate("dest").node_id


def test_cbor_round_trip_texto():
    """CBOR -> packet keeps everything, and the signature stays valid."""
    ident, pkt = _signed_packet(
        destination=_real_destination(), payload={"encrypted": False, "text": "hi"}
    )
    restored = Packet.from_cbor(pkt.to_cbor())
    assert restored.packet_id == pkt.packet_id
    assert restored.type == pkt.type
    assert restored.origin == pkt.origin
    assert restored.destination == pkt.destination
    assert restored.payload == pkt.payload
    assert restored.ttl == pkt.ttl
    assert restored.ttl_proof == pkt.ttl_proof
    assert restored.timestamp == pkt.timestamp
    assert restored.signature == pkt.signature
    assert restored.verify(crypto.verify_signature)


def test_cbor_round_trip_todos_os_tipos():
    """Every message type survives a CBOR round-trip with its payload intact."""
    dest = _real_destination()
    cases = [
        (PacketType.TEXT, dest, {"encrypted": False, "text": "hello mesh"}),
        (PacketType.LOCATION, dest, {"latitude": -16.68, "longitude": -49.25, "note": ""}),
        (PacketType.LOCATION, dest, {"latitude": 0.0, "longitude": 0.0, "note": "shelter"}),
        (PacketType.SOS, BROADCAST_DESTINATION, {"text": "help"}),
        (
            PacketType.SOS,
            BROADCAST_DESTINATION,
            {"text": "help", "latitude": -16.68, "longitude": -49.25},
        ),
        (
            PacketType.BROADCAST,
            BROADCAST_DESTINATION,
            {"text": "bridge closed", "category": "alert", "official": True},
        ),
        (PacketType.ACK, dest, {"packet_id": "abc123"}),
    ]
    for pkt_type, destination, payload in cases:
        ident, pkt = _signed_packet(pkt_type, destination, payload)
        restored = Packet.from_bytes(pkt.to_cbor())
        assert restored.type == pkt.type
        assert restored.payload == pkt.payload, pkt_type
        assert restored.verify(crypto.verify_signature), pkt_type


def test_cbor_round_trip_texto_cifrado():
    """An encrypted TEXT packet round-trips through CBOR and still decrypts."""
    import base64

    sender = Identity.generate("sender")
    receiver = Identity.generate("receiver")
    from rmp.node import Node

    node = Node(receiver)
    # Build the encrypted payload the same way Node.send_text does.
    envelope = crypto.encrypt_for(
        crypto.encryption_public_key_bytes(receiver.encryption_key),
        "secret".encode(),
    )
    pkt = Packet(
        type=PacketType.TEXT,
        origin=sender.node_id,
        origin_pubkey=sender.public_key_bytes,
        destination=receiver.node_id,
        payload={
            "encrypted": True,
            "ephemeral_pubkey": base64.b64encode(envelope["ephemeral_pubkey"]).decode(),
            "nonce": base64.b64encode(envelope["nonce"]).decode(),
            "ciphertext": base64.b64encode(envelope["ciphertext"]).decode(),
        },
    )
    pkt.sign(sender.sign)
    restored = Packet.from_bytes(pkt.to_cbor())
    assert restored.verify(crypto.verify_signature)
    assert node.decrypt_text(restored) == "secret"


def test_cbor_round_trip_pagamento():
    """A signed payment intent travels inside a CBOR packet intact."""
    payer = Identity.generate("payer")
    payee = Identity.generate("payee")
    intent = create_intent(payer, payee.node_id, 1500, memo="bread")
    pkt = intent.to_packet(payer)
    restored = Packet.from_bytes(pkt.to_cbor())
    assert restored.type == PacketType.PAYMENT_INTENT
    assert restored.verify(crypto.verify_signature)
    from rmp.payment import PaymentIntent

    restored_intent = PaymentIntent.from_packet(restored)
    assert restored_intent.amount == 1500
    assert restored_intent.verify(payer.public_key_bytes)


def test_cbor_texto_curto_cabe_no_lora():
    """Short TEXT (unicast): CBOR is 194 bytes — proof included, still
    inside one 200-byte LoRa frame; JSON does not fit."""
    _, pkt = _signed_packet(
        destination=_real_destination(), payload={"encrypted": False, "text": "hi"}
    )
    assert len(pkt.to_bytes()) > 200
    assert len(pkt.to_cbor()) == 194
    assert len(pkt.to_cbor()) < 200


def test_cbor_sos_cabe_no_lora():
    """SOS broadcast: CBOR < 200 bytes, JSON does not fit."""
    _, pkt = _signed_packet(
        PacketType.SOS, BROADCAST_DESTINATION, {"text": "help"}
    )
    assert len(pkt.to_bytes()) > 200
    assert len(pkt.to_cbor()) < 200


def test_cbor_localizacao_curta_excede_um_frame_lora():
    """Short LOCATION (unicast, no note): CBOR is 208 bytes since the
    16-byte TTL proof joined the frame — over one 200-byte LoRa frame,
    so a LOCATION now travels fragmented (two fragments), like a long
    text. It used to fit whole at 190 bytes."""
    _, pkt = _signed_packet(
        PacketType.LOCATION,
        _real_destination(),
        {"latitude": -16.68, "longitude": -49.25, "note": ""},
    )
    assert len(pkt.to_cbor()) == 208
    assert len(pkt.to_cbor()) > 200


def test_cbor_usa_versao_2():
    """The CBOR map carries version 2 (JSON stays version 1)."""
    _, pkt = _signed_packet()
    data = cbor2.loads(pkt.to_cbor())
    assert data[1] == CBOR_VERSION == 2
    assert pkt.to_dict()["version"] == 1


def test_cbor_rejeita_versao_desconhecida():
    """A CBOR packet claiming version 3 is rejected."""
    _, pkt = _signed_packet()
    data = cbor2.loads(pkt.to_cbor())
    data[1] = 3
    with pytest.raises(ValueError):
        decode_packet(cbor2.dumps(data))


def test_cbor_rejeita_tipo_desconhecido():
    """A CBOR packet with an unknown type code is rejected."""
    _, pkt = _signed_packet()
    data = cbor2.loads(pkt.to_cbor())
    data[2] = 99
    with pytest.raises(ValueError):
        decode_packet(cbor2.dumps(data))


def test_cbor_adulterar_payload_invalida_assinatura():
    """Changing the text inside a CBOR packet invalidates the signature."""
    _, pkt = _signed_packet(
        destination=_real_destination(), payload={"encrypted": False, "text": "original"}
    )
    raw = bytearray(pkt.to_cbor())
    # The text "original" travels as a CBOR string: flip one letter.
    idx = bytes(raw).find(b"original")
    assert idx > 0
    raw[idx] = ord("X")
    restored = Packet.from_bytes(bytes(raw))
    assert restored.payload["text"] == "Xriginal"
    assert restored.verify(crypto.verify_signature) is False


def test_cbor_adulterar_assinatura_invalida_assinatura():
    """Flipping one byte of the CBOR signature invalidates it."""
    _, pkt = _signed_packet()
    data = cbor2.loads(pkt.to_cbor())
    signature = bytearray(data[9])
    signature[0] ^= 0xFF
    data[9] = bytes(signature)
    restored = Packet.from_bytes(cbor2.dumps(data, canonical=True))
    assert restored.verify(crypto.verify_signature) is False


def test_cbor_sem_assinatura_nao_verifica():
    """A CBOR packet without a signature does not verify."""
    ident = Identity.generate("test")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination="x",
        payload={"text": "hi"},
    )
    assert Packet.from_bytes(pkt.to_cbor()).verify(crypto.verify_signature) is False


def test_interoperabilidade_json_cbor():
    """JSON -> CBOR -> JSON: same logical packet, same signature, valid in both.

    This is what lets a relay transcode: a packet received as JSON over
    Wi-Fi can be forwarded as CBOR over LoRa without the sender's key.
    """
    _, pkt = _signed_packet(
        destination=_real_destination(), payload={"encrypted": False, "text": "hi"}
    )
    via_json = Packet.from_bytes(pkt.to_bytes())
    via_cbor = Packet.from_bytes(via_json.to_cbor())
    back_to_json = Packet.from_bytes(via_cbor.to_bytes())
    for restored in (via_json, via_cbor, back_to_json):
        assert restored.packet_id == pkt.packet_id
        assert restored.origin == pkt.origin
        assert restored.destination == pkt.destination
        assert restored.payload == pkt.payload
        assert restored.timestamp == pkt.timestamp
        assert restored.signature == pkt.signature
        assert restored.verify(crypto.verify_signature)


def test_from_bytes_detecta_o_formato():
    """from_bytes accepts JSON and CBOR without the caller saying which."""
    _, pkt = _signed_packet()
    assert Packet.from_bytes(pkt.to_bytes()).packet_id == pkt.packet_id
    assert Packet.from_bytes(pkt.to_cbor()).packet_id == pkt.packet_id
    with pytest.raises(ValueError):
        Packet.from_bytes(b"this is not json")
    with pytest.raises(ValueError):
        Packet.from_bytes(b"\xa9\x01\x02")  # truncated CBOR map


def test_cbor_origem_e_derivada_da_chave():
    """The CBOR encoding omits `origin`: the decoder recomputes it from the key."""
    _, pkt = _signed_packet()
    data = cbor2.loads(pkt.to_cbor())
    assert 4 in data  # origin_pubkey is present
    assert crypto.node_id_from_public_key(data[4]) == pkt.origin
    assert Packet.from_cbor(pkt.to_cbor()).origin == pkt.origin


def test_cbor_chave_duplicada_e_rejeitada():
    """A repeated CBOR map key is malformed, not last-one-wins.

    The Kotlin decoder's lookups take the first entry while a dict
    keeps the last, so a signed packet with a second TTL entry read
    TTL 5 on Android and TTL 0 here (the signature verified in both:
    TTL is not signed) — one node relays what the other drops. Both
    implementations now reject the frame.
    """
    _, pkt = _signed_packet(
        destination=_real_destination(), payload={"encrypted": False, "text": "hi"}
    )
    raw = pkt.to_cbor()
    assert raw[0] == 0xAA  # 10-entry map
    dup = bytes([0xAB]) + raw[1:] + bytes([0x06, 0x00])  # second TTL = 0
    with pytest.raises(ValueError):
        Packet.from_cbor(dup)


def test_cbor_rejects_coerced_field_types():
    """CBOR field types are exact, never coerced (SPEC section 2.2).

    The JSON decoder was made exact first; the CBOR decoder still
    int()ed/str()ed/bool()ed its fields, so version 2.0, ttl
    "5"/5.9/true, a float/string timestamp, integer ids, a TEXT
    payload of integer 123 (stringified to the signed "123") and a
    BROADCAST official of 1/"yes" (bool()ed to the signed True) were
    accepted and signature-verified here while the Android decoder
    dropped the same bytes — one node relayed what the other drops.
    A short encrypted envelope also escaped as a bare IndexError
    instead of the ValueError a malformed frame owes the caller.
    """
    _, pkt = _signed_packet(payload={"encrypted": False, "text": "123"})
    base = cbor2.loads(pkt.to_cbor())
    mutations = [
        (1, 2.0),            # version as float
        (2, True),           # type code as bool (True == LOCATION)
        (2, 0.0),            # type code as float
        (3, 123),            # packet_id as int
        (5, 123),            # destination as int
        (6, "5"),            # ttl as string
        (6, 5.9),            # ttl as float
        (6, 5.0),            # ttl as integral float
        (6, True),           # ttl as bool
        (6, 2**31),          # ttl past the Android Int range
        (7, float(base[7])),  # timestamp as float
        (7, str(base[7])),   # timestamp as string
        (7, 10**30),         # timestamp outside any date range
        (8, 123),            # TEXT payload as int, signed text is "123"
        (8, [b"x"]),         # short encrypted envelope (was IndexError)
        (8, [b"a", b"b", b"c", b"d"]),  # envelope with an extra item
        (8, ["a", "b", "c"]),           # envelope items not bytes
        (10, "proof"),                  # ttl_proof as text
        (10, b"short"),                 # ttl_proof not 16 bytes
        (10, 123),                      # ttl_proof as int
        (10, bytes(16)),                # ttl_proof not chaining to the id
        (11, 1),                        # unknown packet key
    ]
    for key, value in mutations:
        data = dict(base)
        data[key] = value
        with pytest.raises(ValueError):
            decode_packet(cbor2.dumps(data))
    # A missing signature key is malformed, not unsigned: the
    # encoder always writes key 9 (null when unsigned). A missing
    # ttl_proof key (10) is malformed the same way: there is no
    # legacy form without the proof.
    for missing_key in (9, 10):
        data = dict(base)
        del data[missing_key]
        with pytest.raises(ValueError):
            decode_packet(cbor2.dumps(data))

    _, bc = _signed_packet(
        PacketType.BROADCAST,
        BROADCAST_DESTINATION,
        {"text": "hi", "category": "alert", "official": True},
    )
    bc_base = cbor2.loads(bc.to_cbor())
    for payload_key, value in [(1, 123), (2, 123), (3, 1), (3, "yes")]:
        data = dict(bc_base)
        payload = dict(bc_base[8])
        payload[payload_key] = value
        data[8] = payload
        with pytest.raises(ValueError):
            decode_packet(cbor2.dumps(data))

    _, loc = _signed_packet(
        PacketType.LOCATION,
        _real_destination(),
        {"latitude": 0.0, "longitude": 0.0, "note": ""},
    )
    loc_base = cbor2.loads(loc.to_cbor())
    data = dict(loc_base)
    payload = dict(loc_base[8])
    payload[3] = 123  # note as int: coerced to "" on Android before
    data[8] = payload
    with pytest.raises(ValueError):
        decode_packet(cbor2.dumps(data))


def test_cbor_rejects_trailing_bytes_and_indefinite_lengths():
    """A frame is exactly one definite-length CBOR value (SPEC 2.2).

    Plain cbor2.loads ignored trailing bytes and accepted
    indefinite-length maps/strings, so a signed packet with junk
    appended — or rewritten as an indefinite-length map — decoded
    and verified here while the Android decoder rejected the same
    bytes. Both spellings are malformed now, in every CBOR frame
    (they share rmp/cborframe.loads_frame).
    """
    _, pkt = _signed_packet(payload={"encrypted": False, "text": "hi"})
    raw = pkt.to_cbor()
    for frame in (raw + b"\x00", raw + b"junk"):
        with pytest.raises(ValueError):
            Packet.from_cbor(frame)
    data = cbor2.loads(raw)
    entries = b"".join(cbor2.dumps(k) + cbor2.dumps(v) for k, v in data.items())
    with pytest.raises(ValueError):
        Packet.from_cbor(b"\xbf" + entries + b"\xff")  # indefinite map
    parts = [
        cbor2.dumps(k) + (b"\x7f\x62hi\xff" if k == 8 else cbor2.dumps(v))
        for k, v in data.items()
    ]
    with pytest.raises(ValueError):
        Packet.from_cbor(bytes([0xA0 | len(data)]) + b"".join(parts))
    # Nesting past the Android decoder's 64-level bound is malformed
    # here too, not a value only one side can read.
    with pytest.raises(ValueError):
        Packet.from_cbor(b"\x81" * 65 + b"\x01")
