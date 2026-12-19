"""Simulador determinístico de partição de rede híbrida (Wi-Fi / Bluetooth / LoRa).

100% stdlib (não exige ``cbor2``) para permitir ensaios rápidos de cenários
de desastre com *store-and-forward*, limites de fila por nó e métricas exatas
de entrega, descarte e latência por salto em cada transporte.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any

# Latência nominal por salto (segundos) para comparação relativa de cenários.
TRANSPORT_HOP_LATENCY_S: dict[str, float] = {
    "wifi": 0.2,
    "bluetooth": 1.0,
    "lora": 8.0,
}


@dataclass(frozen=True)
class MeshNode:
    node_id: str
    queue_capacity: int = 32

    def __post_init__(self) -> None:
        if not self.node_id.strip():
            raise ValueError("node_id deve ser não vazio")
        if isinstance(self.queue_capacity, bool) or self.queue_capacity <= 0:
            raise ValueError("queue_capacity deve ser inteiro positivo")


@dataclass(frozen=True)
class MeshLink:
    src: str
    dst: str
    transport: str
    active_windows: tuple[tuple[int, int], ...] = ((0, 10**9),)

    def __post_init__(self) -> None:
        if self.transport not in TRANSPORT_HOP_LATENCY_S:
            raise ValueError(
                f"transporte não suportado: {self.transport!r} "
                f"(use {tuple(TRANSPORT_HOP_LATENCY_S)})"
            )

    def is_up(self, tick: int) -> bool:
        return any(start <= tick <= end for start, end in self.active_windows)


def _canonical_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def simulate_partition_scenario(
    nodes: list[MeshNode],
    links: list[MeshLink],
    messages: list[dict[str, Any]],
    *,
    max_ticks: int = 20,
) -> dict[str, Any]:
    """Simula entrega *store-and-forward* com partições temporárias e teto de fila."""
    if not nodes or not messages:
        raise ValueError("nodes e messages não podem ser vazios")
    if isinstance(max_ticks, bool) or max_ticks <= 0:
        raise ValueError("max_ticks deve ser inteiro positivo")

    node_map = {n.node_id: n for n in nodes}
    if len(node_map) != len(nodes):
        raise ValueError("node_id duplicado")

    # Estado: fila por nó [(msg_id, dst, created_tick, hops, latency_s, last_transport)]
    queues: dict[str, list[tuple[str, str, int, int, float, str]]] = {
        n.node_id: [] for n in nodes
    }
    seen_by_node: dict[str, set[str]] = {n.node_id: set() for n in nodes}
    delivered: dict[str, dict[str, Any]] = {}
    dropped_queue_full = 0

    by_tick: dict[int, list[dict[str, Any]]] = {}
    for m in messages:
        t = int(m.get("created_tick", 0))
        by_tick.setdefault(t, []).append(m)

    for tick in range(max_ticks):
        for msg in by_tick.get(tick, ()):
            mid = str(msg["id"])
            src = str(msg["src"])
            dst = str(msg["dst"])
            if src not in node_map or dst not in node_map:
                raise ValueError(f"mensagem {mid!r} referencia nó desconhecido")
            seen_by_node[src].add(mid)
            if src == dst:
                delivered[mid] = {
                    "id": mid,
                    "delivered_tick": tick,
                    "hops": 0,
                    "latency_s": 0.0,
                    "transport": "local",
                }
            elif len(queues[src]) < node_map[src].queue_capacity:
                queues[src].append((mid, dst, tick, 0, 0.0, "origin"))
            else:
                dropped_queue_full += 1

        pending_deliveries: list[tuple[str, tuple[str, str, int, int, float, str]]] = []
        for link in links:
            if not link.is_up(tick):
                continue
            hop_lat = TRANSPORT_HOP_LATENCY_S[link.transport]
            for item in queues.get(link.src, ()):
                mid, dst, c_tick, hops, lat, _ = item
                if mid in seen_by_node[link.dst]:
                    continue
                pending_deliveries.append(
                    (link.dst, (mid, dst, c_tick, hops + 1, lat + hop_lat, link.transport))
                )

        for target_id, item in pending_deliveries:
            mid, dst, _c_tick, hops, lat, transport = item
            if mid in seen_by_node[target_id]:
                continue
            seen_by_node[target_id].add(mid)
            if target_id == dst:
                if mid not in delivered:
                    delivered[mid] = {
                        "id": mid,
                        "delivered_tick": tick,
                        "hops": hops,
                        "latency_s": round(lat, 3),
                        "transport": transport,
                    }
            elif len(queues[target_id]) < node_map[target_id].queue_capacity:
                queues[target_id].append(item)
            else:
                dropped_queue_full += 1

    total = len(messages)
    deliv_count = len(delivered)
    latencies = sorted(d["latency_s"] for d in delivered.values())
    p50 = latencies[len(latencies) // 2] if latencies else None
    p95 = latencies[min(len(latencies) - 1, math.ceil(len(latencies) * 0.95) - 1)] if latencies else None

    core: dict[str, Any] = {
        "schema_version": 1,
        "total_messages": total,
        "delivered_count": deliv_count,
        "delivery_rate": round(deliv_count / total, 4),
        "dropped_queue_full": dropped_queue_full,
        "latency_p50_s": p50,
        "latency_p95_s": p95,
        "delivered": sorted(delivered.values(), key=lambda x: x["id"]),
    }
    return {**core, "sha256": _canonical_sha256(core)}
