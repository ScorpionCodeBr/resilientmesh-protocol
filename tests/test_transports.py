"""Tests for the simulated transports and the medium (rmp/transports.py)."""

from rmp.transports import BLE, LORA, WIFI_DIRECT, SimulatedMedium, TransportProfile
from tests.conftest import make_node


def test_fora_de_alcance_nao_entrega():
    """A node out of radio range receives nothing."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 500, 0)  # 500 m > 100 m Wi-Fi range
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_perda_total_nada_chega():
    """With 100% loss, no packet arrives (bad-radio simulation)."""
    medium = SimulatedMedium(seed=1)
    ruim = TransportProfile(
        name="bad", range_meters=100.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=1.0, max_payload_bytes=1_000_000,
    )
    a = make_node("A", medium=medium, profiles=[ruim])
    b = make_node("B", medium=medium, profiles=[ruim])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_lora_rejeita_pacote_grande():
    """LoRa frames are still 200 bytes — but a long text now arrives
    as fragments instead of being rejected (SPEC 6.5).

    The frame limit itself did not move: a single oversized frame sent
    raw is still rejected by the medium (see the second half).
    """
    # Lossless LoRa, so the fragmented delivery is deterministic
    # (with the real 10% loss, a 5-fragment message often loses a
    # fragment — and there is no retransmission yet).
    lossless_lora = TransportProfile(
        name="lora", range_meters=3000.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=0.0, max_payload_bytes=200,
    )
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[lossless_lora])
    b = make_node("B", medium=medium, profiles=[lossless_lora])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 1000, 0)  # within LoRa range
    texto_longo = "x" * 500
    pkt = a.send_text(b.node_id, texto_longo)
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == texto_longo

    # A single oversized frame, sent raw, is still rejected.
    big = pkt.to_cbor()
    assert len(big) > 200
    reached = medium.transmit(a.node_id, LORA, big, pkt.packet_id)
    assert b.node_id not in reached
    assert any(
        rec.packet_id == pkt.packet_id and "too large" in rec.reason
        for rec in medium.deliveries
    )


def test_lora_pacote_json_nao_cabe_na_v01():
    """HONEST LIMITATION (still true in v0.2 for the JSON encoding): an RMP
    packet in JSON with an Ed25519 signature is ~515 bytes — it doesn't
    fit in a 200-byte LoRa frame, even with short text. Raw JSON bytes
    sent over simulated LoRa are rejected, and the reason is recorded.
    Since v0.2, nodes send CBOR over LoRa instead (see
    `test_lora_cbor_cabe_na_v02`); the JSON encoding itself still
    doesn't fit — see SPEC, section 6.3."""
    from rmp.identity import Identity
    from rmp.packet import Packet, PacketType

    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[LORA])
    b = make_node("B", medium=medium, profiles=[LORA])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 1000, 0)  # within LoRa range
    ident = Identity.generate("legacy")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=b.node_id,
        payload={"encrypted": False, "text": "hi"},
    )
    pkt.sign(ident.sign)
    assert len(pkt.to_bytes()) > LORA.max_payload_bytes
    reached = medium.transmit(a.node_id, LORA, pkt.to_bytes(), pkt.packet_id)
    assert not reached
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(
        rec.packet_id == pkt.packet_id and "too large" in rec.reason
        for rec in medium.deliveries
    )


def test_lora_cbor_cabe_na_v02():
    """v0.2 fix: the same short text, now encoded as CBOR by the node,
    fits the 200-byte LoRa frame and is delivered."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[LORA])
    b = make_node("B", medium=medium, profiles=[LORA])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 1000, 0)  # within LoRa range
    pkt = a.send_text(b.node_id, "hi")
    assert len(pkt.to_cbor()) < LORA.max_payload_bytes
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_lora_cbor_sos_chega():
    """v0.2: an SOS broadcast over LoRa (CBOR) reaches every node in range."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[LORA])
    b = make_node("B", medium=medium, profiles=[LORA])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 1000, 0)  # within LoRa range
    pkt = a.send_sos("help")
    assert len(pkt.to_cbor()) < LORA.max_payload_bytes
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_ble_alcance_curto():
    """BLE (30 m) doesn't reach a node 50 m away; Wi-Fi (100 m) does."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[BLE])
    b = make_node("B", medium=medium, profiles=[BLE])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)

    # Same scenario, with Wi-Fi: it arrives.
    medium2 = SimulatedMedium(seed=1)
    a2 = make_node("A", medium=medium2, profiles=[WIFI_DIRECT])
    b2 = make_node("B", medium=medium2, profiles=[WIFI_DIRECT])
    medium2.set_position(a2.node_id, 0, 0)
    medium2.set_position(b2.node_id, 50, 0)
    pkt2 = a2.send_text(b2.node_id, "hi")
    assert any(p.packet_id == pkt2.packet_id for p in b2.inbox)


def test_no_offline_nao_recebe():
    """An offline node doesn't receive; when it returns, it still lacks the message
    (delivery is the store-and-forward's job, tested in test_store.py)."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    medium.set_online(b.node_id, False)
    pkt = a.send_text(b.node_id, "hi?")
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)
    medium.set_online(b.node_id, True)
    assert not any(p.packet_id == pkt.packet_id for p in b.inbox)


def test_medium_deterministico_mesma_seed():
    """The same seed produces the same result (reproducibility)."""
    resultados = []
    for _ in range(2):
        medium = SimulatedMedium(seed=42)
        meio_ruim = TransportProfile(
            name="medium", range_meters=100.0,
            latency_min_s=0.0, latency_max_s=0.0,
            loss_rate=0.5, max_payload_bytes=1_000_000,
        )
        a = make_node("A", medium=medium, profiles=[meio_ruim])
        b = make_node("B", medium=medium, profiles=[meio_ruim])
        medium.set_position(a.node_id, 0, 0)
        medium.set_position(b.node_id, 10, 0)
        entregues = 0
        for _i in range(10):
            pkt = a.send_text(b.node_id, "hi")
            if any(p.packet_id == pkt.packet_id for p in b.inbox):
                entregues += 1
        resultados.append(entregues)
    assert resultados[0] == resultados[1]


def test_ble_unicast_cifrado_viaja_em_cbor():
    """An encrypted unicast is ~648 bytes as JSON — over BLE's
    512-byte cap — and ~245 as CBOR. With JSON-or-nothing on
    non-LoRa transports it could never ride BLE at all, so the
    field test's unicast depended entirely on Wi-Fi Direct group
    formation. When JSON does not fit a transport but CBOR does,
    the node now sends CBOR there (the receiver auto-detects the
    encoding; the signature verifies in both)."""
    from dataclasses import replace

    lossless_ble = replace(BLE, loss_rate=0.0)
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium, profiles=[lossless_ble])
    b = make_node("B", medium=medium, profiles=[lossless_ble])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    a.send_beacon()
    b.send_beacon()  # beacon key exchange: the unicast is encrypted
    pkt = a.send_text(b.node_id, "hello B")
    assert pkt.payload["encrypted"] is True
    assert len(pkt.to_bytes()) > BLE.max_payload_bytes
    assert len(pkt.to_cbor()) <= BLE.max_payload_bytes
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert b.decrypt_text(received[0]) == "hello B"
    # And the reply rides BLE back the same way.
    reply = b.send_text(a.node_id, "hello A")
    received = [p for p in a.inbox if p.packet_id == reply.packet_id]
    assert len(received) == 1
    assert a.decrypt_text(received[0]) == "hello A"
