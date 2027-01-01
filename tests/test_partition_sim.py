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
"""Tests for rmp/partition_sim.py hybrid mesh network partition simulator."""

import pytest
from rmp.partition_sim import MeshNode, MeshLink, simulate_partition_scenario, TRANSPORT_HOP_LATENCY_S


def test_mesh_node_validation():
    node = MeshNode(node_id="node1", queue_capacity=10)
    assert node.node_id == "node1"
    assert node.queue_capacity == 10

    with pytest.raises(ValueError, match="node_id deve ser não vazio"):
        MeshNode(node_id="   ")

    with pytest.raises(ValueError, match="queue_capacity deve ser inteiro positivo"):
        MeshNode(node_id="node1", queue_capacity=0)

    with pytest.raises(ValueError, match="queue_capacity deve ser inteiro positivo"):
        MeshNode(node_id="node1", queue_capacity=-5)


def test_mesh_link_validation():
    link = MeshLink(src="a", dst="b", transport="wifi")
    assert link.src == "a"
    assert link.dst == "b"
    assert link.transport == "wifi"
    assert link.is_up(0) is True
    assert link.is_up(5) is True

    with pytest.raises(ValueError, match="transporte não suportado"):
        MeshLink(src="a", dst="b", transport="satellite")


def test_mesh_link_active_windows():
    link = MeshLink(src="a", dst="b", transport="lora", active_windows=((5, 10), (20, 25)))
    assert link.is_up(4) is False
    assert link.is_up(5) is True
    assert link.is_up(10) is True
    assert link.is_up(15) is False
    assert link.is_up(20) is True
    assert link.is_up(26) is False


def test_simulate_partition_scenario_basic():
    nodes = [
        MeshNode(node_id="n1", queue_capacity=5),
        MeshNode(node_id="n2", queue_capacity=5),
    ]
    links = [
        MeshLink(src="n1", dst="n2", transport="wifi"),
    ]
    messages = [
        {"id": "m1", "src": "n1", "dst": "n2", "created_tick": 0},
    ]
    result = simulate_partition_scenario(nodes, links, messages, max_ticks=5)
    assert result["total_messages"] == 1
    assert result["delivered_count"] == 1
    assert result["delivery_rate"] == 1.0
    assert result["dropped_queue_full"] == 0
    assert len(result["delivered"]) == 1
    assert result["delivered"][0]["id"] == "m1"
    assert "sha256" in result


def test_simulate_partition_scenario_validation_errors():
    with pytest.raises(ValueError, match="nodes e messages não podem ser vazios"):
        simulate_partition_scenario([], [], [])

    with pytest.raises(ValueError, match="max_ticks deve ser inteiro positivo"):
        simulate_partition_scenario([MeshNode("a")], [], [{"id": "m"}], max_ticks=0)

    with pytest.raises(ValueError, match="node_id duplicado"):
        simulate_partition_scenario([MeshNode("a"), MeshNode("a")], [], [{"id": "m"}])
