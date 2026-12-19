"""Testes unitários para rmp/partition_sim.py (funciona mesmo sem cbor2)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_MOD_PATH = Path(__file__).resolve().parent.parent / "rmp" / "partition_sim.py"
_SPEC = importlib.util.spec_from_file_location("rmp_partition_sim", _MOD_PATH)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["rmp_partition_sim"] = _MOD
_SPEC.loader.exec_module(_MOD)

MeshLink = _MOD.MeshLink
MeshNode = _MOD.MeshNode
simulate_partition_scenario = _MOD.simulate_partition_scenario


def test_store_and_forward_sobrevive_a_particao_temporaria():
    nodes = [MeshNode("A"), MeshNode("B"), MeshNode("C")]
    links = [
        MeshLink("A", "B", "wifi", active_windows=((0, 2),)),
        # B -> C cai entre tick 0..4 e volta no tick 5 via LoRa
        MeshLink("B", "C", "lora", active_windows=((5, 10),)),
    ]
    msgs = [{"id": "m1", "src": "A", "dst": "C", "created_tick": 0}]
    r1 = simulate_partition_scenario(nodes, links, msgs, max_ticks=12)
    r2 = simulate_partition_scenario(nodes, links, msgs, max_ticks=12)

    assert r1["sha256"] == r2["sha256"]
    assert r1["delivered_count"] == 1
    assert r1["delivery_rate"] == 1.0
    assert r1["delivered"][0]["hops"] == 2
    assert r1["delivered"][0]["delivered_tick"] == 5
    assert r1["delivered"][0]["transport"] == "lora"


def test_fila_cheia_contabiliza_descarte_e_valida_transporte():
    nodes = [MeshNode("A", queue_capacity=1), MeshNode("B")]
    links = [MeshLink("A", "B", "bluetooth")]
    msgs = [
        {"id": "m1", "src": "A", "dst": "B", "created_tick": 0},
        {"id": "m2", "src": "A", "dst": "B", "created_tick": 0},
    ]
    res = simulate_partition_scenario(nodes, links, msgs, max_ticks=5)
    assert res["delivered_count"] == 1
    assert res["dropped_queue_full"] == 1

    with pytest.raises(ValueError):
        MeshLink("A", "B", "satelite")
