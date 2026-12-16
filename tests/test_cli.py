"""Tests for the interactive CLI node (rmp/cli.py).

The CLI is how a person actually runs a node, so the key-lifecycle
commands must exist there, not only in the library API: /rotate
(with the new identity persisted over the --identity file),
/revoke-self, /block and /location, plus --store so the
store-and-forward queue survives a restart. Simulation/loopback
only — no radio claim.
"""

from __future__ import annotations

import argparse
import socket

from rmp.cli import cmd_node
from rmp.identity import Identity
from rmp.node import Node
from rmp.store import PacketStore


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _run_cli(monkeypatch, capsys, identity_path, commands, store=None):
    lines = iter(commands + ["/quit"])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    args = argparse.Namespace(
        identity=str(identity_path),
        port=_free_port(),
        peer=[],
        official_key=[],
        store=str(store) if store else None,
    )
    assert cmd_node(args) == 0
    return capsys.readouterr().out


def test_cli_rotate_persists_new_identity(tmp_path, monkeypatch, capsys):
    identity_path = tmp_path / "ana.pem"
    old = Identity.generate("Ana")
    old.save(identity_path)
    out = _run_cli(monkeypatch, capsys, identity_path, ["/rotate"])
    assert "(rotated:" in out
    # A restart loads the CURRENT identity, not the retired key the
    # announcement told peers to stop using.
    reloaded = Identity.load(identity_path)
    assert reloaded.node_id != old.node_id
    assert reloaded.node_id in out


def test_node_rotate_with_identity_path_saves_before_restart(tmp_path):
    identity_path = tmp_path / "node.pem"
    identity = Identity.generate("N")
    identity.save(identity_path)
    node = Node(identity, identity_path=str(identity_path))
    announcement = node.rotate_identity()
    assert Identity.load(identity_path).node_id == announcement.new_node_id
    # Without identity_path rotation stays in-memory (file untouched).
    other_path = tmp_path / "other.pem"
    other = Identity.generate("O")
    other.save(other_path)
    Node(other).rotate_identity()
    assert Identity.load(other_path).node_id == other.node_id


def test_cli_revoke_self_then_sends_refused_not_crash(
    tmp_path, monkeypatch, capsys
):
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    dest = Identity.generate("Bia").node_id
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        ["/revoke-self lost phone", f"/msg {dest} hello", "/sos help"],
    )
    assert "(own key revoked" in out
    assert "(message refused:" in out
    assert "(SOS refused:" in out


def test_cli_block_and_location_and_store(tmp_path, monkeypatch, capsys):
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    store_path = tmp_path / "queue.json"
    dest = Identity.generate("Bia").node_id
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        [
            f"/block {dest} spam",
            f"/block {dest} spam",
            f"/location {dest} -15.79 -47.88 shelter",
            "/location nowhere",
        ],
        store=store_path,
    )
    assert "on this node only)" in out
    assert "was already blocked here)" in out
    # No neighbor: the location queues instead of vanishing, and
    # --store persists the queue across the restart.
    assert "(location queued" in out
    assert "usage: /location" in out
    queued = PacketStore(store_path)
    assert queued.destinations() == {dest}
