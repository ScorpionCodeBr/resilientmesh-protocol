"""Tests for the simulated transports and the medium (rmp/transports.py)."""

import socket
import struct
import threading
import time

import pytest

from rmp.transports import (
    BLE,
    LORA,
    MAX_TCP_CONNECTIONS,
    MAX_TCP_FRAME_BYTES,
    TCP_FRAME_DEADLINE_S,
    TCP_STALL_TIMEOUT_S,
    WIFI_DIRECT,
    LoopbackTCPTransport,
    SimulatedMedium,
    TransportProfile,
)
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
    packet in JSON with an Ed25519 signature is ~550 bytes — it doesn't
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


# ---------------------------------------------------------------------------
# LoopbackTCP slowloris defenses (parity with the JS/Rust transports)
# ---------------------------------------------------------------------------

def _wait_for(predicate, timeout_s=2.0):
    """Poll until `predicate()` holds; fail the test if it never does."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition not met within timeout")


def test_loopback_tcp_slowloris_constants_match_js_rust():
    """The caps are the shared cross-implementation values, not local
    inventions: same names and numbers as JavaScript/Rust."""
    assert MAX_TCP_FRAME_BYTES == 1_000_000
    assert MAX_TCP_CONNECTIONS == 64
    assert TCP_STALL_TIMEOUT_S == 5.0
    assert TCP_FRAME_DEADLINE_S == 30.0


def test_loopback_tcp_stalled_connection_is_dropped():
    """A connection that sends a partial header and then stalls is
    dropped after the stall timeout instead of holding its handler
    forever — and the server still delivers a good frame after it."""
    received = []
    transport = LoopbackTCPTransport(
        0, lambda data, via: received.append(data), stall_timeout_s=0.2
    )
    transport.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", transport.actual_port), timeout=2
        ) as stalled:
            stalled.sendall(b"\x00\x00")  # partial header, then silence
            stalled.settimeout(2)
            # The server closes the stalled connection on its own:
            # recv returns b"" (orderly close), not a timeout here.
            assert stalled.recv(1) == b""
        assert received == []  # the partial frame delivered nothing
        assert LoopbackTCPTransport.send(
            "127.0.0.1", transport.actual_port, b"hello"
        )
        _wait_for(lambda: received == [b"hello"])
    finally:
        transport.stop()


def test_loopback_tcp_drip_connection_is_dropped_at_frame_deadline():
    """A drip connection — one byte every 0.1 s, faster than the
    0.5 s stall timeout, so the stall defense never fires — is still
    dropped at the absolute frame deadline instead of holding its
    handler and connection slot indefinitely. Nothing is delivered,
    and the server still delivers a good frame after it."""
    received = []
    transport = LoopbackTCPTransport(
        0,
        lambda data, via: received.append(data),
        stall_timeout_s=0.5,
        frame_deadline_s=0.35,
    )
    transport.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", transport.actual_port), timeout=2
        ) as drip:
            frame = struct.pack(">I", 100) + b"x" * 100
            stop = threading.Event()

            def trickle():
                try:
                    for byte in frame:
                        if stop.is_set():
                            return
                        drip.sendall(bytes([byte]))
                        time.sleep(0.1)
                except OSError:
                    pass  # server closed the connection: the point

            thread = threading.Thread(target=trickle, daemon=True)
            started = time.monotonic()
            thread.start()
            try:
                drip.settimeout(2)
                # The server closes the drip connection on its own
                # around the 0.35 s deadline despite the activity:
                # recv returns b"" well within 2 s, not a timeout.
                assert drip.recv(1) == b""
                assert time.monotonic() - started < 2.0
            finally:
                stop.set()
                thread.join(timeout=2)
        assert received == []  # the incomplete frame delivered nothing
        assert LoopbackTCPTransport.send(
            "127.0.0.1", transport.actual_port, b"hello"
        )
        _wait_for(lambda: received == [b"hello"])
    finally:
        transport.stop()


def test_loopback_tcp_oversized_header_is_dropped():
    """A header announcing more than MAX_TCP_FRAME_BYTES is dropped
    at the header: the connection is closed and nothing is delivered,
    without the server waiting for (or buffering) the announced body."""
    received = []
    transport = LoopbackTCPTransport(
        0, lambda data, via: received.append(data)
    )
    transport.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", transport.actual_port), timeout=2
        ) as conn:
            conn.sendall(struct.pack(">I", 1_000_001))
            conn.settimeout(2)
            assert conn.recv(1) == b""
        assert received == []
    finally:
        transport.stop()


def test_loopback_tcp_frame_at_exact_cap_is_delivered_intact():
    """A frame of exactly MAX_TCP_FRAME_BYTES is legitimate (it
    equals MAX_PACKET_BYTES) and arrives byte-for-byte intact."""
    received = []
    transport = LoopbackTCPTransport(
        0, lambda data, via: received.append(data)
    )
    transport.start()
    try:
        payload = b"x" * 1_000_000
        assert LoopbackTCPTransport.send(
            "127.0.0.1", transport.actual_port, payload
        )
        _wait_for(lambda: received == [payload])
    finally:
        transport.stop()


def test_loopback_tcp_connection_cap_drops_over_cap_frames():
    """With the cap reached by a stalled connection, a further good
    frame is closed immediately and never delivered (not queued);
    once the stalled connection goes away, frames flow again."""
    received = []
    transport = LoopbackTCPTransport(
        0, lambda data, via: received.append(data), max_connections=1
    )
    transport.start()
    try:
        stalled = socket.create_connection(
            ("127.0.0.1", transport.actual_port), timeout=2
        )
        try:
            stalled.sendall(b"\x00\x00")  # holds the only slot, stalling
            # Accepted connections are handled in connect order, so
            # this frame's connection is the one over the cap.
            LoopbackTCPTransport.send(
                "127.0.0.1", transport.actual_port, b"blocked"
            )
            time.sleep(0.3)  # ample time for a (wrong) delivery
            assert received == []
        finally:
            stalled.close()
        # The slot frees when the handler sees the close; retry the
        # good frame until it lands instead of sleeping a fixed time.
        deadline = time.monotonic() + 2.0
        while b"after" not in received and time.monotonic() < deadline:
            LoopbackTCPTransport.send(
                "127.0.0.1", transport.actual_port, b"after"
            )
            time.sleep(0.05)
        assert b"after" in received
        assert b"blocked" not in received  # dropped, not queued
    finally:
        transport.stop()


def test_loopback_tcp_invalid_options_rejected():
    """A cap below 1 or a non-positive stall timeout / frame deadline
    would make the server useless or undefended; all are refused up
    front."""
    on_receive = lambda data, via: None  # noqa: E731
    for kwargs in (
        {"max_connections": 0},
        {"max_connections": -1},
        {"stall_timeout_s": 0},
        {"stall_timeout_s": -1.0},
        {"frame_deadline_s": 0},
        {"frame_deadline_s": -1},
    ):
        with pytest.raises(ValueError):
            LoopbackTCPTransport(0, on_receive, **kwargs)
