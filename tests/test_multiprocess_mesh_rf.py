"""Multi-process 3-node virtual ANATEL AU915 LoRa mesh test (zero hardware required).

Spawns 4 independent OS processes connected exclusively over local UDP sockets:
  Node A (Origin) --1.6km--> Node B (Relay) --1.6km--> Node C (Destination)
                         ^---- Virtual AU915 RF Air Medium ----^
Direct A <-> C distance is 3.2 km (below SF9 receiver sensitivity), forcing real
multi-hop store-and-forward relaying through Node B, while validating:
  - multi-hop delivery across separate OS processes,
  - hop-TTL exhaustion drop (no infinite broadcast storms),
  - duplicate-frame loop suppression (cache by message ID),
  - tampered frame HMAC-SHA256 rejection.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import multiprocessing as mp
import socket
import time

MESH_KEY = b"rmp-au915-multiprocess-key-32b"
FREQ_MHZ = 916.8
TX_DBM = 14.0
URBAN_CLUTTER_DB = 24.0
SF9_SENS_DBM = -129.0
MAX_LORA_MTU = 222

# Topology (meters): A at 0, B at 1600, C at 3200
# At 916.8 MHz + 24 dB clutter:
#   1600 m -> FSPL ~95.8 dB -> RSSI ~ -105.8 dBm (> -129 dBm => REACHABLE)
#   3200 m -> add extra shadowing (block direct A<->C line of sight, > 28 dB loss) => UNREACHABLE
NODE_POS_M = {"A": 0.0, "B": 1600.0, "C": 3200.0}


def _rssi_dbm(src: str, dst: str) -> float:
    dist = abs(NODE_POS_M[src] - NODE_POS_M[dst])
    if dist <= 0:
        return 0.0
    # Non-line-of-sight urban ridge blocks direct A <-> C path
    if {src, dst} == {"A", "C"}:
        return -142.0
    fspl = 20.0 * math.log10(dist / 1000.0) + 20.0 * math.log10(FREQ_MHZ) + 32.44
    return round(TX_DBM - fspl - URBAN_CLUTTER_DB, 2)


def _sign_frame(msg_id: str, origin: str, dest: str, body: str) -> str:
    raw = f"RMP_AU915_V1|{msg_id}|{origin}|{dest}|{body}".encode("utf-8")
    return hmac.new(MESH_KEY, raw, hashlib.sha256).hexdigest()[:32]


def _make_packet(msg_id: str, origin: str, dest: str, body: str, ttl: int) -> bytes:
    pkt = {
        "id": msg_id,
        "o": origin,
        "d": dest,
        "b": body,
        "t": ttl,
        "h": 0,
        "m": _sign_frame(msg_id, origin, dest, body),
    }
    raw = json.dumps(pkt, separators=(",", ":")).encode("utf-8")
    assert len(raw) <= MAX_LORA_MTU
    return raw


def _reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _rf_air_medium(air_port: int, node_ports: dict[str, int], stop_after_s: float = 1.2) -> None:
    """Broadcasts every transmitted radio frame to all in-range AU915 neighbors."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", air_port))
    sock.settimeout(0.1)
    deadline = time.monotonic() + stop_after_s
    try:
        while time.monotonic() < deadline:
            try:
                raw, _ = sock.recvfrom(4096)
            except TimeoutError:
                continue
            envelope = json.loads(raw.decode("utf-8"))
            sender = envelope["tx_node"]
            wire = envelope["wire"].encode("utf-8")
            if len(wire) > MAX_LORA_MTU:
                continue
            for peer, port in node_ports.items():
                if peer == sender:
                    continue
                if _rssi_dbm(sender, peer) >= SF9_SENS_DBM:
                    sock.sendto(wire, ("127.0.0.1", port))
    finally:
        sock.close()


def _relay_node_b(listen_port: int, air_port: int, out_q: mp.Queue) -> None:
    """Independent OS process acting as LoRa store-and-forward Relay B."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", listen_port))
    sock.settimeout(0.1)
    seen: set[str] = set()
    relayed = 0
    dropped_ttl = 0
    dropped_dup = 0
    deadline = time.monotonic() + 1.1
    try:
        while time.monotonic() < deadline:
            try:
                raw, _ = sock.recvfrom(4096)
            except TimeoutError:
                continue
            pkt = json.loads(raw.decode("utf-8"))
            if pkt["id"] in seen:
                dropped_dup += 1
                continue
            seen.add(pkt["id"])
            if pkt["t"] <= 1:
                dropped_ttl += 1
                continue
            pkt["t"] -= 1
            pkt["h"] += 1
            wire = json.dumps(pkt, separators=(",", ":")).encode("utf-8")
            tx = json.dumps({"tx_node": "B", "wire": wire.decode("utf-8")}).encode("utf-8")
            sock.sendto(tx, ("127.0.0.1", air_port))
            relayed += 1
    finally:
        sock.close()
        out_q.put({"relayed": relayed, "dropped_ttl": dropped_ttl, "dropped_dup": dropped_dup})


def _dest_node_c(listen_port: int, out_q: mp.Queue) -> None:
    """Independent OS process acting as Destination Node C."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", listen_port))
    sock.settimeout(0.1)
    seen: set[str] = set()
    accepted: list[dict] = []
    rejected_sig = 0
    deadline = time.monotonic() + 1.15
    try:
        while time.monotonic() < deadline:
            try:
                raw, _ = sock.recvfrom(4096)
            except TimeoutError:
                continue
            pkt = json.loads(raw.decode("utf-8"))
            if pkt["id"] in seen:
                continue
            seen.add(pkt["id"])
            expected = _sign_frame(pkt["id"], pkt["o"], pkt["d"], pkt["b"])
            if not hmac.compare_digest(expected, pkt["m"]):
                rejected_sig += 1
                continue
            if pkt["d"] == "C":
                accepted.append(pkt)
    finally:
        sock.close()
        out_q.put({"accepted": accepted, "rejected_sig": rejected_sig})


def _origin_node_a(air_port: int, frames: list[bytes]) -> None:
    """Independent OS process acting as Origin Node A."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for wire in frames:
            tx = json.dumps({"tx_node": "A", "wire": wire.decode("utf-8")}).encode("utf-8")
            sock.sendto(tx, ("127.0.0.1", air_port))
            time.sleep(0.02)
    finally:
        sock.close()


def test_multiprocess_3node_au915_multihop_ttl_dup_and_sig() -> None:
    assert _rssi_dbm("A", "B") >= SF9_SENS_DBM
    assert _rssi_dbm("B", "C") >= SF9_SENS_DBM
    assert _rssi_dbm("A", "C") < SF9_SENS_DBM  # Direct path blocked -> MUST hop via B

    valid1 = _make_packet("m1", "A", "C", "socorro-setor-norte", ttl=3)
    valid2 = _make_packet("m2", "A", "C", "agua-ok-ponto-2", ttl=3)
    low_ttl = _make_packet("m_ttl", "A", "C", "nao-deve-repassar", ttl=1)
    tampered = json.loads(_make_packet("m_bad", "A", "C", "original", ttl=3).decode("utf-8"))
    tampered["b"] = "adulterado"
    tampered_bytes = json.dumps(tampered, separators=(",", ":")).encode("utf-8")

    # Send valid1 twice to prove duplicate suppression on Relay B
    frames = [valid1, valid1, valid2, low_ttl, tampered_bytes]

    air_port = _reserve_port()
    port_a = _reserve_port()
    port_b = _reserve_port()
    port_c = _reserve_port()
    node_ports = {"A": port_a, "B": port_b, "C": port_c}

    ctx = mp.get_context("spawn")
    q_b: mp.Queue = ctx.Queue()
    q_c: mp.Queue = ctx.Queue()

    p_air = ctx.Process(target=_rf_air_medium, args=(air_port, node_ports, 1.2))
    p_b = ctx.Process(target=_relay_node_b, args=(port_b, air_port, q_b))
    p_c = ctx.Process(target=_dest_node_c, args=(port_c, q_c))
    p_a = ctx.Process(target=_origin_node_a, args=(air_port, frames))

    p_air.start()
    p_b.start()
    p_c.start()
    time.sleep(0.08)
    p_a.start()

    for p in (p_a, p_b, p_c, p_air):
        p.join(timeout=10)

    b_stats = q_b.get(timeout=5)
    c_stats = q_c.get(timeout=5)

    assert b_stats["dropped_dup"] == 1
    assert b_stats["dropped_ttl"] == 1
    assert b_stats["relayed"] == 3  # m1, m2, m_bad (B forwards opaque signed frame)
    assert c_stats["rejected_sig"] == 1  # C rejects tampered m_bad
    assert [p["id"] for p in c_stats["accepted"]] == ["m1", "m2"]
    assert all(p["h"] == 1 for p in c_stats["accepted"])  # Confirmed hopped via Relay B
