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


def _run_cli(monkeypatch, capsys, identity_path, commands, store=None,
             peer=None, port=None, name=""):
    lines = iter(commands + ["/quit"])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    args = argparse.Namespace(
        identity=str(identity_path),
        port=port or _free_port(),
        peer=peer or [],
        official_key=[],
        store=str(store) if store else None,
        name=name,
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
    assert "queued for retry" in out
    assert "usage: /location" in out
    queued = PacketStore(store_path)
    assert queued.destinations() == {dest}


def test_cli_bare_command_shows_usage_not_unknown(
    tmp_path, monkeypatch, capsys
):
    # A known command typed without arguments (hurried /sos) is not
    # an unknown command: reply with that command's usage.
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        ["/sos", "/msg", "/pay", "/block", "/location", "/bogus"],
    )
    assert "usage: /sos <text>" in out
    assert "usage: /msg <node_id|prefix|name> <text>" in out
    assert "usage: /pay <node_id|prefix|name> <cents> <currency> [memo]" in out
    assert "usage: /block <node_id|prefix|name> [reason]" in out
    assert "usage: /location <node_id|prefix|name> <lat> <lon> [note]" in out
    # Only the truly unknown command gets the unknown reply.
    assert out.count("unknown command") == 1


def test_cli_hurried_typing_still_runs_commands(
    tmp_path, monkeypatch, capsys
):
    # Caps lock, a tab, or double spaces must not defeat a command —
    # least of all /SOS in an emergency. Argument text keeps its
    # case; /rotate with stray words shows usage instead of acting.
    identity_path = tmp_path / "ana.pem"
    identity = Identity.generate("Ana")
    identity.save(identity_path)
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        ["/SOS Socorro AQUI", "/sos\tajuda", "/MSG  Bia oi",
         "/pay  Bia  100  BRL", "/INBOX", "/rotate later",
         "/quit now"],
    )
    assert out.count("(SOS queued for retry") == 2
    assert "unknown neighbor 'Bia'" in out
    assert "unknown neighbor ''" not in out
    assert "(inbox empty)" in out
    assert "usage: /rotate" in out
    assert Identity.load(identity_path).node_id == identity.node_id
    assert "unknown command" not in out


def test_resolve_dest_forgives_name_case_and_accents(capsys):
    # /msg bia (or BIA, or joao for João) must reach the known
    # neighbor, not "unknown neighbor" — the name in /peers is
    # "Bia", but nobody types it with exact case/accent in a hurry.
    # An exact name still wins over a folded one, and a folded
    # form matching several neighbors is refused, never guessed.
    from types import SimpleNamespace

    from rmp.cli import _resolve_dest

    def fake_node(*neighbors):
        infos = [
            SimpleNamespace(node_id=nid, name=name)
            for nid, name in neighbors
        ]
        return SimpleNamespace(
            neighbor_infos=lambda: infos,
            heard_neighbors=lambda: [],
        )

    bia, joao = "a" * 64, "b" * 64
    node = fake_node((bia, "Bia"), (joao, "João"))
    assert _resolve_dest(node, "Bia") == bia
    assert _resolve_dest(node, "bia") == bia
    assert _resolve_dest(node, "BIA") == bia
    assert _resolve_dest(node, "joao") == joao
    assert _resolve_dest(node, "JOÃO") == joao
    assert _resolve_dest(node, "nobody") is None

    # Names differing only in case: exact form distinguishes them,
    # a third casing matches both and is refused as ambiguous.
    upper, lower = "c" * 64, "d" * 64
    twins = fake_node((upper, "Bia"), (lower, "bia"))
    assert _resolve_dest(twins, "Bia") == upper
    assert _resolve_dest(twins, "bia") == lower
    assert _resolve_dest(twins, "BIA") is None
    assert "ambiguous" in capsys.readouterr().out


def test_cli_location_and_pay_accept_natural_typing(
    tmp_path, monkeypatch, capsys
):
    # Coordinates pasted from a map ("-15.79, -47.88"), typed with a
    # decimal comma ("-15,79"), and a lowercase currency ("brl")
    # are the same commands, not usage errors.
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    dest = Identity.generate("Bia").node_id
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        [
            f"/location {dest} -15.79, -47.88 shelter",
            f"/location {dest} -15,79 -47,88 shelter",
            f"/pay {dest} 1500 brl lunch",
            f"/location {dest} -1.234,56 -47.88",
        ],
    )
    assert out.count("(location to") == 2
    assert "(payment intent queued for retry" in out
    # Both separators at once stays ambiguous: usage, no send.
    assert out.count("usage: /location") == 1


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


def test_cli_clean_escapes_c1_and_bidi_controls():
    from rmp.cli import _clean

    controls = (
        "".join(chr(code) for code in range(0x80, 0xA0))
        + "".join(chr(code) for code in range(0x202A, 0x202F))
        + "".join(chr(code) for code in range(0x2066, 0x206A))
    )
    cleaned = _clean("safe" + controls + "text")
    for char in controls:
        assert char not in cleaned
    assert "\\x85" in cleaned  # C1 NEL, visible escape
    assert "\\u202e" in cleaned  # right-to-left override
    assert "\\u2066" in cleaned  # left-to-right isolate
    assert cleaned.startswith("safe") and cleaned.endswith("text")


def _packet(packet_type, payload, destination="*" * 1):
    from rmp.packet import Packet

    return Packet(
        type=packet_type,
        origin="a" * 64,
        origin_pubkey=b"\x00" * 32,
        destination=destination,
        payload=payload,
    )


def test_cli_incoming_sos_missing_longitude_and_peer_fields_cleaned(capsys):
    from rmp.cli import _inbox_line, _print_incoming
    from rmp.packet import PacketType

    evil = "\u0085\u202e"
    sos = _packet(
        PacketType.SOS,
        {"text": f"help{evil}", "latitude": f"1{evil}"},  # no longitude
    )
    _print_incoming(sos)  # must not KeyError
    out = capsys.readouterr().out
    assert evil not in out and "\u0085" not in out and "\u202e" not in out
    assert "location: 1\\x85\\u202e, ?" in out
    assert evil not in _inbox_line(None, sos)

    location = _packet(
        PacketType.LOCATION,
        {"latitude": evil, "longitude": evil, "note": evil},
    )
    _print_incoming(location)
    out = capsys.readouterr().out
    assert evil not in out and out.count("\\x85\\u202e") == 3

    payment = _packet(
        PacketType.PAYMENT_INTENT,
        {"intent": {"amount": f"9{evil}", "currency": f"BR{evil}",
                    "memo": f"memo{evil}"}},
    )
    _print_incoming(payment)
    out = capsys.readouterr().out
    assert evil not in out and out.count("\\x85\\u202e") == 3

    # A valid amount with a hostile unknown currency: format_amount
    # embeds the currency, so the shown string must be cleaned too.
    payment2 = _packet(
        PacketType.PAYMENT_INTENT,
        {"intent": {"amount": 1500, "currency": f"X{evil}", "memo": ""}},
    )
    assert evil not in _inbox_line(None, payment2)


def test_cli_peer_and_pending_lines_clean_peer_fields():
    from types import SimpleNamespace

    from rmp.cli import _peer_line, _pending_line
    from rmp.packet import PacketType

    evil = "\u009b\u2066"
    info = SimpleNamespace(node_id="b" * 64, name=f"Eve{evil}")
    line = _peer_line(info, 1.0)
    assert evil not in line and "\\x9b\\u2066" in line
    assert "link 100%" in line

    entry = SimpleNamespace(
        relay=True,
        packet=SimpleNamespace(
            type=PacketType.TEXT,
            destination=f"dest{evil}" + "c" * 32,
            packet_id=f"id{evil}" + "d" * 32,
        ),
    )
    line = _pending_line(entry)
    assert evil not in line and "\\x9b\\u2066" in line


def test_cli_encrypted_text_fallback_never_dumps_envelope(capsys):
    from rmp.cli import _inbox_line, _print_incoming
    from rmp.packet import PacketType

    recipient = Node(Identity.generate("Bia"))
    other = Identity.generate("Cid")
    payload = {
        "encrypted": True,
        "ephemeral_pubkey": "EPHEMERAL-SECRET",
        "nonce": "NONCE-SECRET",
        "ciphertext": "CIPHERTEXT-SECRET",
    }
    # Addressed to somebody else: honest label, no envelope.
    foreign = _packet(PacketType.TEXT, payload, destination=other.node_id)
    _print_incoming(foreign, recipient)
    out = capsys.readouterr().out
    assert "not addressed to this node" in out
    for secret in ("EPHEMERAL-SECRET", "NONCE-SECRET", "CIPHERTEXT-SECRET"):
        assert secret not in out
        assert secret not in _inbox_line(recipient, foreign)
    # Addressed here but undecryptable: honest failure, no envelope.
    broken = _packet(PacketType.TEXT, payload,
                     destination=recipient.node_id)
    _print_incoming(broken, recipient)
    out = capsys.readouterr().out
    assert "could not decrypt on this node" in out
    assert "CIPHERTEXT-SECRET" not in out
    assert "CIPHERTEXT-SECRET" not in _inbox_line(recipient, broken)


def test_cli_pay_bad_cents_and_unknown_input_do_not_crash(
    tmp_path, monkeypatch, capsys
):
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    dest = Identity.generate("Bia").node_id
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        [
            f"/pay {dest} abc BRL",
            f"/pay {dest} " + "9" * 5000 + " BRL huge",
            f"/pay {dest} \u00b2 BRL superscript",
            f"/pay {dest} 9999999999999999 BRL over-cap",
            "hello there",
            "/frobnicate",
        ],
    )
    assert out.count("usage: /pay") == 3
    assert "(payment intent refused:" in out  # over-cap, cleanly refused
    assert out.count("use /msg <name> <text>") == 2


def test_cli_send_feedback_distinguishes_reached_from_queued():
    from types import SimpleNamespace

    from rmp.cli import _send_feedback
    from rmp.packet import PacketType

    packet = _packet(PacketType.TEXT, {"encrypted": False, "text": "hi"})

    def fake_node(queued, neighbors, store_error=None):
        return SimpleNamespace(
            is_queued=lambda packet_id: queued,
            store_error=store_error,
            neighbor_infos=lambda: [
                SimpleNamespace(node_id=f"{i:064d}")
                for i in range(neighbors)
            ],
            heard_neighbors=lambda: [],
        )

    # Reached and not queued.
    out = _send_feedback(fake_node(False, 2), packet,
                         subject="message", peer_count=2)
    assert "sent to 2 known neighbor(s)" in out
    assert "delivery not confirmed yet" in out
    assert "queued" not in out
    # Transmitted to a known neighbor but still queued for retry
    # (first TCP message after beacon discovery): both facts shown,
    # never only "queued".
    out = _send_feedback(fake_node(True, 1), packet,
                         subject="message", peer_count=1)
    assert "sent to 1 known neighbor(s)" in out
    assert "also queued for retry" in out
    # Nobody known: only the queue is claimed.
    out = _send_feedback(fake_node(True, 0), packet,
                         subject="message", peer_count=1)
    assert "queued for retry" in out and "sent to" not in out
    # Known neighbor but no configured peer to transmit to: no
    # "sent" claim either.
    out = _send_feedback(fake_node(True, 1), packet,
                         subject="message", peer_count=0)
    assert "queued for retry" in out and "sent to" not in out
    assert "in memory only" not in out  # the save landed
    # Queued, but the queue file could not be written: store
    # mutations record that in `store_error` instead of raising, so
    # the feedback itself must warn, once, in both queued shapes --
    # nobody in range, and transmitted yet still queued for retry.
    for neighbors, peers in ((0, 1), (1, 1)):
        out = _send_feedback(
            fake_node(True, neighbors,
                      store_error="[Errno 28] No space left on device"),
            packet, subject="message", peer_count=peers)
        assert "queued for retry" in out
        assert out.count("(queued in memory only") == 1
        assert "No space left on device" in out
        assert "survive only until this node restarts" in out
    # A send that reached a neighbor stored nothing, so an earlier
    # save failure must not make it claim it queued in memory;
    # /pending is where that failure still shows.
    out = _send_feedback(
        fake_node(False, 2,
                  store_error="[Errno 28] No space left on device"),
        packet, subject="message", peer_count=2)
    assert "sent to 2 known neighbor(s)" in out
    assert "queued" not in out

def test_cli_two_node_encrypted_text_readable_in_recipient_output(
    tmp_path, monkeypatch, capsys
):
    """End to end over loopback TCP: Ana (library node) sends an
    automatically encrypted text; Bia's CLI terminal shows the
    plaintext live and again in /inbox — never "<encrypted>" and
    never the ciphertext envelope."""
    import time

    bia_path = tmp_path / "bia.pem"
    bia_identity = Identity.generate("Bia")
    bia_identity.save(bia_path)
    ana = Node(Identity.generate("Ana"))
    bia_port = _free_port()
    sent = {}

    def fake_input():
        if "packet" not in sent:
            # Bia's CLI beacon teaches Ana Bia's encryption key.
            deadline = time.time() + 5.0
            while ana.known_encryption_key(bia_identity.node_id) is None:
                assert time.time() < deadline, "beacon never arrived"
                time.sleep(0.02)
            packet = ana.send_text(
                bia_identity.node_id, "meet at the shelter, bring water")
            assert packet.payload.get("encrypted") is True
            sent["packet"] = packet
            time.sleep(0.5)  # let the TCP delivery + callback print
            return "/inbox"
        return "/quit"

    try:
        ana.start_tcp(0)
        ana_port = ana._tcp.actual_port
        ana.add_tcp_peer("127.0.0.1", bia_port)
        monkeypatch.setattr("builtins.input", fake_input)
        args = argparse.Namespace(
            identity=str(bia_path), port=bia_port,
            peer=[f"127.0.0.1:{ana_port}"], official_key=[],
            store=None, name="Bia",
        )
        assert cmd_node(args) == 0
    finally:
        ana.stop_tcp()
    out = capsys.readouterr().out
    # Live callback and /inbox both show the decrypted plaintext.
    assert out.count("meet at the shelter, bring water") >= 2
    assert "<encrypted>" not in out
    assert sent["packet"].payload["ciphertext"] not in out
    assert "ciphertext" not in out


def test_cli_msg_reached_neighbor_feedback(
    tmp_path, monkeypatch, capsys
):
    """Ana's CLI sends to a reachable Bia: feedback says the packet
    reached a known neighbor and delivery is unconfirmed,
    instead of a bare "sent" or only "queued" (the first TCP
    message after beacon discovery is transmitted and queued)."""
    import time

    ana_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(ana_path)
    bia = Node(Identity.generate("Bia"))
    ana_port = _free_port()
    state = {"step": 0}

    def fake_input():
        state["step"] += 1
        if state["step"] == 1:
            bia.send_beacon()  # teach Ana's CLI Bia's name/key
            time.sleep(0.5)
            return "/peers"
        if state["step"] == 2:
            return f"/msg Bia hello from Ana"
        return "/quit"

    try:
        bia.start_tcp(0)
        bia_port = bia._tcp.actual_port
        bia.add_tcp_peer("127.0.0.1", ana_port)
        monkeypatch.setattr("builtins.input", fake_input)
        args = argparse.Namespace(
            identity=str(ana_path), port=ana_port,
            peer=[f"127.0.0.1:{bia_port}"], official_key=[],
            store=None, name="Ana",
        )
        assert cmd_node(args) == 0
        deadline = time.time() + 5.0
        while not bia.inbox and time.time() < deadline:
            time.sleep(0.02)
    finally:
        bia.stop_tcp()
    out = capsys.readouterr().out
    assert "Bia" in out and "link 100%" in out
    assert "sent to 1 known neighbor(s) — delivery not confirmed yet" in out
    assert "also queued for retry" in out
    assert bia.inbox and bia.decrypt_text(bia.inbox[-1]) == "hello from Ana"


def test_cli_port_in_use_suggests_another_port(tmp_path, capsys):
    from rmp.cli import main

    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        rc = main(["node", "--identity", str(identity_path),
                   "--port", str(port)])
    assert rc == 1
    err = capsys.readouterr().err
    assert "already in use" in err and "pick another --port" in err


def test_version_flag_and_module_entry(capsys):
    """`rmp --version` and `python -m rmp` must work for a fresh user."""
    import pytest

    from rmp import __version__
    from rmp.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"rmp {__version__}"

    import rmp.__main__ as module_entry

    assert module_entry.main is main


def test_cli_startup_arguments_fail_fast(tmp_path, capsys):
    """Malformed --port/--peer/--official-key refuse clearly.

    A short official key used to be stored as trust that could
    never match, --port 0 bound an undialable ephemeral port, a
    peer without a port gave a cryptic unpack error, and an
    out-of-range peer port was accepted silently — in each case
    the node looked online while being unreachable/untrusting.
    """
    import pytest

    from rmp.cli import main

    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    base = ["node", "--identity", str(identity_path)]

    with pytest.raises(SystemExit) as exc:
        main(base + ["--port", "0"])
    assert exc.value.code == 2
    assert "--port must be between 1 and 65535" in capsys.readouterr().err

    for extra, needle in [
        (["--peer", "localhost"], "must be host:port"),
        (["--peer", "127.0.0.1:notaport"], "numeric port"),
        (["--peer", "127.0.0.1:99999"], "between 1 and 65535"),
        (["--official-key", "abcd"], "64 hex characters"),
        (["--official-key", "zz" * 32], "64 hex characters"),
    ]:
        rc = main(base + ["--port", str(_free_port())] + extra)
        assert rc == 1, extra
        captured = capsys.readouterr()
        assert needle in captured.err, extra
        assert "online" not in captured.out, extra

    # --peer pointing at this node's own port (copying your own
    # port into --peer) used to start "online" peering with
    # itself: /peers stayed empty and an SOS queued forever.
    own_port = _free_port()
    for host in ("127.0.0.1", "localhost", "0.0.0.0"):
        rc = main(base + ["--port", str(own_port),
                          "--peer", f"{host}:{own_port}"])
        assert rc == 1, host
        captured = capsys.readouterr()
        assert "own address" in captured.err, host
        assert "OTHER node's port" in captured.err, host
        assert "online" not in captured.out, host


def test_parse_peer_refuses_malformed_host_and_port():
    """A malformed --peer must refuse at startup, not start
    "online" with a peer that can never be dialed (an SOS then
    queues forever with no hint why). Splitting on the last
    colon and trusting int() accepted every spelling below."""
    import pytest

    from rmp.cli import _parse_peer

    for peer in [
        "127.0.0.1:19032:9999",   # extra :9999 pasted on
        " 127.0.0.1 :19032",      # space inside the host
        "host name:9002",
        "host: 9002",             # space inside the port
        "[::1]:9002",             # IPv6: transport is IPv4-only
        "::1:9002",
        "host:+9002",             # int() accepts a sign
        "host:-9002",
        "host:9_002",             # int() accepts underscores
        "host:٩٠٠٢",       # Arabic-Indic digits
        "host:９００２",       # fullwidth digits
        "host:²",            # superscript: isdigit, not a port
        ":9002",                  # no host
        "host:",                  # no port
        "host",                   # no separator
        "999.999.1.1:9002",       # IPv4-shaped typo
        "-host:9002",
        "host-:9002",
        ".host:9002",
        "host..local:9002",
        "ho/st:9002",
        "user@host:9002",
        "host:0",
        "host:65536",
        "host:" + "9" * 5000,     # range error, not int() limit
    ]:
        with pytest.raises(ValueError, match="--peer"):
            _parse_peer(peer)

    # The IPv6 refusal says why, not just "malformed".
    with pytest.raises(ValueError, match="IPv6.*IPv4-only"):
        _parse_peer("[::1]:9002")

    # Valid peers keep working: IPv4, hostname, fully qualified
    # name, underscore/hyphen labels, and pasted outer whitespace.
    assert _parse_peer("127.0.0.1:9002") == ("127.0.0.1", 9002)
    assert _parse_peer("localhost:9002") == ("localhost", 9002)
    assert _parse_peer("peer-1.example.local:9002") == (
        "peer-1.example.local", 9002)
    assert _parse_peer("my_host:9002") == ("my_host", 9002)
    assert _parse_peer("localhost.:9002") == ("localhost.", 9002)
    assert _parse_peer(" 127.0.0.1:9002 ") == ("127.0.0.1", 9002)
    assert _parse_peer("host:09002") == ("host", 9002)


def test_cli_malformed_peer_refuses_before_online(tmp_path, capsys):
    # End to end through main(): the refusal is the existing
    # "error: --peer ... must be host:port" shape, exit nonzero,
    # and the node never claims to be online.
    from rmp.cli import main

    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    base = ["node", "--identity", str(identity_path),
            "--port", str(_free_port())]
    for peer in ("127.0.0.1:19032:9999", "[::1]:9002",
                 "host: 9002", "host:+9002"):
        assert main(base + ["--peer", peer]) == 1, peer
        captured = capsys.readouterr()
        assert "error: --peer" in captured.err, peer
        assert "must be host:port" in captured.err, peer
        assert "online" not in captured.out, peer


def test_cli_corrupt_store_warns_at_startup(tmp_path, monkeypatch, capsys):
    """A corrupt --store starts with an empty queue; the CLI must
    say so (and where the evidence was preserved) instead of
    letting queued messages vanish behind an "online" banner."""
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    store_path = tmp_path / "queue.json"
    store_path.write_bytes(b"{not json")
    lines = iter(["/quit"])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    args = argparse.Namespace(
        identity=str(identity_path), port=_free_port(), peer=[],
        official_key=[], store=str(store_path), name="",
    )
    assert cmd_node(args) == 0
    captured = capsys.readouterr()
    assert "warning:" in captured.err
    assert "empty queue" in captured.err
    assert "queue.json.corrupt" in captured.err
    assert (tmp_path / "queue.json.corrupt").read_bytes() == b"{not json"


def test_cli_world_readable_identity_warns_at_startup(
        tmp_path, monkeypatch, capsys):
    """keygen writes the identity 0600, but a hand-made copy often
    lands 0644 — whoever reads it holds both private keys. Starting
    must warn (not refuse: the file may live where POSIX modes do
    not apply), and a 0600 identity must start without the warning."""
    import os

    import pytest

    if os.name != "posix":
        pytest.skip("POSIX permission bits only")
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    os.chmod(identity_path, 0o644)
    lines = iter(["/quit"])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    args = argparse.Namespace(
        identity=str(identity_path), port=_free_port(), peer=[],
        official_key=[], store=None, name="",
    )
    assert cmd_node(args) == 0
    captured = capsys.readouterr()
    assert "warning:" in captured.err
    assert "0644" in captured.err
    assert "chmod 600" in captured.err
    assert "online" in captured.out

    os.chmod(identity_path, 0o600)
    lines = iter(["/quit"])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    args.port = _free_port()
    assert cmd_node(args) == 0
    assert "permissions" not in capsys.readouterr().err


def test_cli_pay_location_block_unknown_name_not_false_success(
    tmp_path, monkeypatch, capsys
):
    # /msg resolves a neighbor name/prefix; /pay, /location and
    # /block must too. Before: /pay and /location refused a name,
    # and /block Bia blocked the literal string "Bia" while
    # claiming success — the neighbor stayed unblocked.
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        [
            "/block Bia spam",
            "/pay Bia 100 BRL lunch",
            "/location Bia -15.79 -47.88 shelter",
        ],
    )
    assert out.count("unknown neighbor 'Bia'") == 3
    assert "on this node only" not in out
    assert "payment intent" not in out
    assert "location to" not in out


def test_multiword_neighbor_name_resolves_longest(capsys):
    # A neighbor named "Ana Maria" was unreachable by name: only
    # the first token was taken, so /msg Ana Maria hello went to
    # a nearby "Ana" with text "Maria hello" (or "unknown
    # neighbor 'Ana'" when no Ana existed). The longest known
    # name whose tail still parses must win; a duplicated
    # multi-word name is ambiguous and refused, never guessed.
    from types import SimpleNamespace

    from rmp.cli import _pay_tail_ok, _split_named_dest

    def fake_node(*neighbors):
        infos = [
            SimpleNamespace(node_id=nid, name=name)
            for nid, name in neighbors
        ]
        return SimpleNamespace(neighbor_infos=lambda: infos)

    ana, ana_maria = "a" * 64, "b" * 64
    node = fake_node((ana, "Ana"), (ana_maria, "Ana Maria"))
    dest, rest, named = _split_named_dest(
        node, "Ana Maria hello shelter", lambda r: bool(r))
    assert (dest, rest, named) == (ana_maria, "hello shelter", True)
    # Case/accent folding applies to the whole name too.
    joao_silva = "c" * 64
    node = fake_node((joao_silva, "João Silva"))
    dest, rest, named = _split_named_dest(
        node, "joao silva oi", lambda r: bool(r))
    assert (dest, rest, named) == (joao_silva, "oi", True)
    # /pay tail must parse: a non-numeric amount does not let the
    # name swallow the arguments.
    node = fake_node((ana, "Ana"), (ana_maria, "Ana Maria"))
    assert _split_named_dest(
        node, "Ana Maria 1500 BRL lunch", _pay_tail_ok
    ) == (ana_maria, "1500 BRL lunch", True)
    assert _split_named_dest(
        node, "Ana Maria lunch BRL", _pay_tail_ok
    ) == (None, "Ana Maria lunch BRL", False)
    # Two neighbors with the same multi-word name: refused.
    twins = fake_node(("d" * 64, "Ana Maria"), ("e" * 64, "Ana Maria"))
    dest, _rest, named = _split_named_dest(
        twins, "Ana Maria hello", lambda r: bool(r))
    assert dest is None and named is True
    assert "ambiguous" in capsys.readouterr().out


def test_cli_msg_to_multiword_neighbor_name_end_to_end(
    tmp_path, monkeypatch, capsys
):
    # Loopback TCP: Ana's CLI messages "Bia Maria" by her full
    # (lowercase-typed) name while a plain "Bia" is also nearby;
    # the text must arrive whole at Bia Maria and not at Bia.
    import time

    ana_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(ana_path)
    bia = Node(Identity.generate("Bia"))
    bia_maria = Node(Identity.generate("Bia Maria"))
    ana_port = _free_port()
    state = {"step": 0}

    def fake_input():
        state["step"] += 1
        if state["step"] == 1:
            bia.send_beacon()
            bia_maria.send_beacon()
            time.sleep(0.5)
            return "/msg bia maria hello shelter"
        return "/quit"

    try:
        bia.start_tcp(0)
        bia_maria.start_tcp(0)
        bia.add_tcp_peer("127.0.0.1", ana_port)
        bia_maria.add_tcp_peer("127.0.0.1", ana_port)
        monkeypatch.setattr("builtins.input", fake_input)
        args = argparse.Namespace(
            identity=str(ana_path), port=ana_port,
            peer=[f"127.0.0.1:{bia._tcp.actual_port}",
                  f"127.0.0.1:{bia_maria._tcp.actual_port}"],
            official_key=[], store=None, name="Ana",
        )
        assert cmd_node(args) == 0
        deadline = time.time() + 5.0
        while not bia_maria.inbox and time.time() < deadline:
            time.sleep(0.02)
    finally:
        bia.stop_tcp()
        bia_maria.stop_tcp()
    out = capsys.readouterr().out
    assert "unknown neighbor" not in out
    assert bia_maria.inbox
    assert bia_maria.decrypt_text(bia_maria.inbox[-1]) == "hello shelter"
    assert not bia.inbox


def test_cli_commands_aimed_at_self_are_refused(
    tmp_path, monkeypatch, capsys
):
    # Pasting your own node_id from /whoami into /msg, /pay or
    # /location queued a packet addressed to yourself that could
    # never deliver, /block on your own id claimed success and
    # marked this node revoked locally, and /revoke-other with
    # your own signing_pubkey permanently revoked your identity.
    # All five are paste mistakes and must be refused; afterwards
    # the node must still send (a broadcast goes to the queue).
    identity_path = tmp_path / "ana.pem"
    identity = Identity.generate("Ana")
    identity.save(identity_path)
    own_id = identity.node_id
    own_key = identity.public_key_bytes.hex()
    out = _run_cli(
        monkeypatch,
        capsys,
        identity_path,
        [
            f"/msg {own_id} hello me",
            f"/pay {own_id} 100 BRL lunch",
            f"/location {own_id} -15.79 -47.88 shelter",
            f"/block {own_id} spam",
            f"/revoke-other {own_key} compromised",
            "/broadcast still alive",
            "/pending",
        ],
    )
    assert out.count("this node's own id") == 4
    assert "this node's own signing key" in out
    assert "queued for retry" not in out.split("broadcast queued")[0]
    assert "on this node only" not in out
    assert "permanent; counts only" not in out
    # The broadcast after the refusals was accepted (queued: no
    # peers), and it is the only thing in the queue.
    assert "broadcast queued for retry" in out
    assert out.count("[BROADCAST] own") == 1


def test_cli_identity_file_errors_say_the_next_step(tmp_path, capsys):
    # First run: keygen skipped or --identity typo'd used to fail
    # with a bare "[Errno 2] No such file or directory" and no hint
    # how to create the file; a directory and a junk file were just
    # as cryptic. Each must name the next step, and keygen --out a
    # directory must not advise --force (which cannot replace it).
    from rmp.cli import main

    missing = tmp_path / "ana.pem"
    assert main(["node", "--identity", str(missing),
                 "--name", "Ana", "--port", "19001"]) == 1
    err = capsys.readouterr().err
    assert "does not exist" in err
    assert f"keygen --out {missing} --name Ana" in err

    directory = tmp_path / "keys"
    directory.mkdir()
    assert main(["node", "--identity", str(directory),
                 "--port", "19001"]) == 1
    assert "is a directory" in capsys.readouterr().err
    assert main(["keygen", "--out", str(directory),
                 "--name", "Ana", "--force"]) == 1
    err = capsys.readouterr().err
    assert "is a directory" in err and "--force" not in err

    junk = tmp_path / "junk.pem"
    junk.write_text("not an identity\n")
    assert main(["node", "--identity", str(junk),
                 "--port", "19001"]) == 1
    err = capsys.readouterr().err
    assert "invalid identity file" in err
    assert "new node_id" in err


def test_cli_identity_and_store_same_file_refused(tmp_path, capsys):
    # --store pointing at the identity file used to quarantine the
    # PEM as a corrupt queue, and the next start silently minted a
    # new identity under a different node_id. Refuse up front, in
    # every spelling of the same file, leaving the identity intact.
    from rmp.cli import main

    identity_path = tmp_path / "ana.pem"
    identity = Identity.generate("Ana")
    identity.save(identity_path)
    before = identity_path.read_bytes()
    for store in (identity_path, tmp_path / "." / "ana.pem"):
        assert main(["node", "--identity", str(identity_path),
                     "--store", str(store), "--port", "19001"]) == 1
        assert "must be different files" in capsys.readouterr().err
        assert identity_path.read_bytes() == before
        assert not (tmp_path / "ana.pem.corrupt").exists()
    # The library guard covers the object form too.
    import pytest

    with pytest.raises(ValueError, match="different files"):
        Node(identity, identity_path=str(identity_path),
             store=_store_on(identity_path))


def _store_on(path):
    # PacketStore(path) on a PEM would quarantine it on load; build
    # the store first, then point it at the identity path, which is
    # the state Node's guard must still refuse (rotation would
    # overwrite the queue, saves would overwrite the identity).
    store = PacketStore()
    store.path = path
    return store


def test_cli_store_that_can_never_persist_refused_at_startup(
    tmp_path, capsys
):
    # --store at a directory (or under a regular file) used to
    # start "online" and then kill the session on the first queued
    # /sos, losing it with the process. Refuse at startup instead.
    from rmp.cli import main

    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    for store, needle in ((tmp_path, "is a directory"),
                          (blocker / "queue.json", "is a file")):
        assert main(["node", "--identity", str(identity_path),
                     "--store", str(store), "--port", "19001"]) == 1
        err = capsys.readouterr().err
        assert needle in err and "--store queue.json" in err


def test_cli_queue_save_failure_keeps_session_alive(
    tmp_path, monkeypatch, capsys
):
    # Disk full / permission lost after startup: every queued send
    # must warn "in memory only" at once and keep the REPL alive,
    # not die with a raw errno and lose the SOS. Store mutations no
    # longer raise for I/O -- the failure is recorded in
    # `node.store_error` and the in-memory queue stays authoritative
    # -- so the CLI has to check that signal after a send instead of
    # waiting for an exception that never comes; /pending alone
    # showing it later is not an immediate warning.
    #
    # A real failure, no monkeypatched store: startup refuses a
    # --store that can never persist (see the test above) and a
    # read-only directory would not stop root, so the queue
    # directory is replaced by a regular file after startup. The
    # failure arrives mid-session, as a full disk would, and every
    # real save then fails.
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    dest = Identity.generate("Bia").node_id
    store_dir = tmp_path / "queue"
    store_dir.mkdir()
    store_path = store_dir / "queue.json"
    # All six send commands, nobody in range, so every one queues.
    commands = iter([
        "/sos help",
        "/broadcast water here",
        "/official shelter open",
        f"/pay {dest} 100 BRL lunch",
        f"/location {dest} -15.79 -47.88 shelter",
        f"/msg {dest} hello",
        "/pending",
        "/whoami",
        "/quit",
    ])
    state = {"sabotaged": False}

    def fake_input():
        if not state["sabotaged"]:
            state["sabotaged"] = True
            store_dir.rmdir()
            store_dir.write_text("not a directory", encoding="utf-8")
        return next(commands)

    monkeypatch.setattr("builtins.input", fake_input)
    args = argparse.Namespace(
        identity=str(identity_path), port=_free_port(), peer=[],
        official_key=[], store=str(store_path), name="Ana",
    )
    assert cmd_node(args) == 0
    out = capsys.readouterr().out
    # Each send queued, and each warned immediately, exactly once:
    # /pending's own warning is worded differently, so six of these
    # can only be the six send replies.
    for queued in (
        "(SOS queued for retry",
        "(broadcast queued for retry",
        "(official announcement queued for retry",
        "(payment intent queued for retry",
        f"(location to {dest[:8]}... queued for retry",
        f"(message to {dest[:8]}... queued for retry",
    ):
        assert queued in out
    assert out.count("(queued in memory only") == 6
    assert "the queue file could not be written:" in out
    assert "queued packets survive only until this node restarts" in out
    # The queue is real in memory, /pending still names the unsaved
    # file, and the session answered /whoami afterwards.
    for kind in ("[SOS] own", "[PAYMENT_INTENT] own",
                 "[LOCATION] own", "[TEXT] own"):
        assert kind in out
    assert out.count("[BROADCAST] own") == 2  # plain + official
    assert "(nothing queued)" not in out
    assert "warning: the queue could not be saved to disk" in out
    assert "signing_pubkey:" in out
    # And nothing ever landed on disk.
    assert not store_path.exists()
