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


def test_keygen_refuses_to_overwrite_identity(tmp_path, capsys):
    import argparse as _ap

    from rmp.cli import cmd_keygen

    path = tmp_path / "ana.pem"
    args = _ap.Namespace(out=str(path), name="Ana", force=False)
    assert cmd_keygen(args) == 0
    first = Identity.load(path).node_id
    # Re-running the README must not silently destroy the identity.
    assert cmd_keygen(args) == 1
    assert Identity.load(path).node_id == first
    assert "refusing to overwrite" in capsys.readouterr().err
    args.force = True
    assert cmd_keygen(args) == 0
    assert Identity.load(path).node_id != first


def test_cli_help_and_name_and_beaconing(tmp_path, monkeypatch, capsys):
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    lines = iter(["/help", "/peers", "/quit"])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    args = argparse.Namespace(
        identity=str(identity_path), port=_free_port(), peer=[],
        official_key=[], store=None, name="Ana",
    )
    assert cmd_node(args) == 0
    out = capsys.readouterr().out
    assert "Node Ana online" in out
    assert "/help" in out and "/msg" in out
    assert "beacons go out" in out


def test_identity_load_rejects_swapped_key_types(tmp_path):
    import pytest

    from rmp import crypto

    identity = Identity.generate("Ana")
    path = tmp_path / "ana.pem"
    identity.save(path)
    blocks = path.read_bytes().split(b"-----END PRIVATE KEY-----")
    swapped = (blocks[1].strip() + b"\n-----END PRIVATE KEY-----\n"
               + blocks[0].strip() + b"\n-----END PRIVATE KEY-----\n")
    path.write_bytes(swapped)
    with pytest.raises(ValueError, match="Ed25519"):
        Identity.load(path)
    path.write_bytes(b"junk\n" + swapped)
    with pytest.raises(ValueError):
        Identity.load(path)
    assert crypto is not None  # keep import honest


def test_receive_non_bytes_and_bad_location():
    import pytest

    node = Node(Identity.generate("Ana"))
    assert node.receive(None) == "invalid"
    assert node.receive(42) == "invalid"
    dest = Identity.generate("Bia").node_id
    with pytest.raises(ValueError):
        node.send_location(dest, float("nan"), 0.0)
    with pytest.raises(ValueError):
        node.send_location(dest, 999.0, 0.0)


def test_cli_sanitizes_peer_text(capsys):
    from rmp.cli import _clean

    forged = "\n[OFFICIAL ANNOUNCEMENT] evacuate\x1b[31m"
    cleaned = _clean(forged)
    assert "\n" not in cleaned and "\x1b" not in cleaned
    assert "[OFFICIAL ANNOUNCEMENT]" in cleaned  # visible, not a new line
