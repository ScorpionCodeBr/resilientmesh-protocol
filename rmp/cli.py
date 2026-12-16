"""Command-line interface for RMP (v1.0 freeze candidate).

Usage:
    python -m rmp.cli keygen --out identity.pem --name "Ana"
        Generate a new identity (keys) and save it to the file.

    python -m rmp.cli demo
        Run the mesh demo (A -> B -> C, SOS and store-and-forward).

    python -m rmp.cli node --identity identity.pem --port 9001 \\
            --peer 127.0.0.1:9002
        Start a real node (TCP localhost) and open an interactive prompt:
        /msg <node_id> <text>    send text to a node
        /sos <text>              send SOS as broadcast
        /broadcast <text>        send a plain broadcast to everyone
        /official <text>         send an official announcement (SPEC
                                 section 9: delivered as official only
                                 at nodes trusting this node's key)
        /pay <node_id> <cents> <currency> [memo]
                                 send a signed payment intent (SPEC
                                 section 8: a provable promise, NOT
                                 money or settlement)
        /revoke-other <pubkey_hex> [reason]
                                 revoke another node's key with this
                                 node's signature (SPEC section 4.6:
                                 counts only at nodes trusting this
                                 key as official; permanent)
        /rotate                  retire this node's key and move to a
                                 fresh one (SPEC section 4.6: peers
                                 follow the signed announcement; the
                                 new identity is saved over the
                                 --identity file, so a restart does
                                 not resurrect the retired key)
        /revoke-self [reason]    revoke this node's own key (permanent:
                                 this node stops sending and peers
                                 drop its packets; use if the key may
                                 be compromised)
        /block <node_id> [reason]
                                 block a node on this node only (no
                                 broadcast; nobody else is told)
        /location <node_id> <lat> <lon> [note]
                                 send your location to a node
        /inbox                   show received messages
        /peers                   show known neighbors
        /trust                   show trusted official keys (hex)
        /quit                    exit

    Two terminals, two identities, different ports: the nodes talk to
    each other for real over TCP. Run `demo` first to see the mesh work.
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time

from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType
from rmp.payment import format_amount
from rmp.store import PacketStore


def _clean(value: object) -> str:
    """Render peer-supplied text safely on a terminal.

    A sender must not be able to forge a local label (a fake
    "[OFFICIAL ANNOUNCEMENT]" line) or drive the terminal with ANSI
    escapes: control characters become visible escapes.
    """
    out = []
    for char in str(value):
        if char in "\n\r\t" or ord(char) < 0x20 or ord(char) == 0x7F:
            out.append("\\n" if char == "\n" else f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


_COMMANDS = (
    "/msg <node_id|prefix|name> <text> | /sos <text> | "
    "/broadcast <text> | /official <text> | "
    "/pay <node_id> <cents> <currency> [memo] | "
    "/revoke-other <pubkey_hex> [reason] | /rotate | "
    "/revoke-self [reason] | /block <node_id> [reason] | "
    "/location <node_id> <lat> <lon> [note] | "
    "/whoami | /inbox | /peers | /routes | /trust | /pending | "
    "/help | /quit"
)


def _resolve_dest(node: Node, token: str) -> str | None:
    """Expand a full node_id, a unique id prefix, or a neighbor name."""
    if len(token) == 64 and all(c in "0123456789abcdef" for c in token.lower()):
        return token.lower()
    matches = {
        info.node_id
        for info in node.neighbor_infos()
        if info.node_id.startswith(token.lower()) or info.name == token
    }
    matches |= {
        nid for nid in node.heard_neighbors()
        if nid.startswith(token.lower())
    }
    if len(matches) == 1:
        return matches.pop()
    if len(matches) > 1:
        print(f"(ambiguous: {token!r} matches {len(matches)} neighbors; "
              "use more characters)")
    else:
        print(f"(unknown neighbor {token!r}: run /peers, or paste the "
              "full 64-character node_id)")
    return None


def _print_incoming(packet: Packet) -> None:
    """Show a message that just arrived (node callback)."""
    payload = packet.payload
    origin = packet.origin[:8]
    if packet.type == PacketType.TEXT:
        text = payload.get("text", "<encrypted>")
        print(f"\n[TEXT from {origin}] {_clean(text)}")
    elif packet.type == PacketType.SOS:
        print(f"\n[SOS from {origin}] {_clean(payload.get('text', ''))}")
        if "latitude" in payload:
            print(f"  location: {payload['latitude']}, {payload['longitude']}")
    elif packet.type == PacketType.LOCATION:
        print(f"\n[LOC from {origin}] {payload.get('latitude')}, "
              f"{payload.get('longitude')} — {_clean(payload.get('note', ''))}")
    elif packet.type == PacketType.BROADCAST:
        # The node only delivers an official announcement signed by
        # a trusted key (SPEC section 9), so an official claim that
        # reaches this printer is authentic; a plain broadcast is
        # just a broadcast and must not borrow the label.
        if payload.get("official"):
            print(f"\n[OFFICIAL ANNOUNCEMENT] {_clean(payload.get('text', ''))}")
        else:
            print(f"\n[BROADCAST from {origin}] {_clean(payload.get('text', ''))}")
    elif packet.type == PacketType.PAYMENT_INTENT:
        # Only an intent whose own signature verifies as the
        # origin's commitment to this node reaches this printer
        # (SPEC section 8) — and even then it is a signed promise,
        # not money received or settled.
        intent = payload.get("intent", {})
        amount = intent.get("amount")
        shown = (format_amount(amount, intent.get("currency", "BRL"))
                 if isinstance(amount, int) else str(amount))
        print(f"\n[PAYMENT INTENT from {origin}] {shown} — "
              f"{_clean(intent.get('memo', ''))} "
              f"(signed promise, not settled)")
    else:
        print(f"\n[{packet.type} from {origin}] {_clean(payload)}")
    print("rmp> ", end="", flush=True)


def cmd_keygen(args) -> int:
    if os.path.exists(args.out) and not getattr(args, "force", False):
        print(f"error: {args.out} already exists — refusing to "
              "overwrite an identity (whoever holds that file IS that "
              "node; replacing it destroys the old identity). "
              "Use --force only if you really mean to replace it.",
              file=sys.stderr)
        return 1
    identity = Identity.generate(name=args.name or "")
    path = identity.save(args.out)
    print(f"Identity created: {identity.node_id}")
    print(f"  name: {identity.name or '(unnamed)'}")
    print(f"  file: {path}  (guard it like a password — whoever holds it is you on the network)")
    return 0


def cmd_demo(_args) -> int:
    from scripts.demo_mesh import run_demo

    summary = run_demo(real_time=True)
    return 0 if summary["ok"] else 1


def cmd_node(args) -> int:
    identity = Identity.load(args.identity, name=getattr(args, "name", "") or "")
    # identity_path: /rotate re-saves the new identity over the file
    # this one was loaded from, so a restart comes back as the
    # current address instead of resurrecting the retired key.
    # --store: the store-and-forward queue survives a restart too;
    # without it the queue is in-memory only.
    node = Node(
        identity,
        on_message=_print_incoming,
        identity_path=args.identity,
        store=PacketStore(args.store) if getattr(args, "store", None) else None,
    )
    for key_hex in args.official_key or []:
        # Official-channel trust is configured out of band (SPEC
        # section 9): without a key here, no official announcement
        # is ever displayed as official on this node.
        node.trusted_official_keys.add(bytes.fromhex(key_hex))
    node.start_tcp(args.port)
    for peer in args.peer or []:
        host, port = peer.rsplit(":", 1)
        node.add_tcp_peer(host, int(port))
    # Presence beacons are how neighbors are discovered (and how the
    # first message to a neighbor gets encrypted automatically);
    # without this the CLI node never announced itself and /peers
    # stayed empty (hidden-client gate, 2026-12-16).
    node.start_beaconing()
    label = f" {identity.name}" if identity.name else ""
    print(f"Node{label} online — node_id: {node.node_id}")
    print(f"  listening on TCP 127.0.0.1:{args.port}")
    if args.peer:
        print(f"  TCP peers: {', '.join(args.peer)}")
    print(f"Commands: {_COMMANDS}")
    print("Tip: /peers shows neighbors once their beacon arrives "
          "(first beacon is immediate, then every 30 s); /msg accepts "
          "a name or a unique node_id prefix from /peers.")
    print("rmp> ", end="", flush=True)

    try:
        while True:
            try:
                line = input()
            except EOFError:
                break
            line = line.strip()
            if not line:
                print("rmp> ", end="", flush=True)
                continue
            if line in ("/quit", "/sair", "/exit"):
                break
            if line in ("/help", "/commands", "?"):
                print(f"Commands: {_COMMANDS}")
            elif line == "/whoami":
                print(f"  node_id: {node.node_id}")
                print(f"  signing_pubkey: {node.signing_pubkey.hex()}")
                print(f"  encryption_pubkey: "
                      f"{node.encryption_pubkey.hex()}")
            elif line == "/inbox":
                if not node.inbox:
                    print("(inbox empty)")
                for pkt in node.inbox:
                    print(f"  [{pkt.type}] from {pkt.origin[:8]}: "
                          f"{_clean(pkt.payload.get('text', pkt.payload))}")
            elif line == "/peers":
                infos = node.neighbor_infos()
                heard_only = node.heard_neighbors()
                if not infos and not heard_only:
                    print("(no known neighbors yet — beacons go out "
                          "immediately at start, then every 30 s; a "
                          "peer must be running and reachable)")
                for info in infos:
                    quality = node.link_quality(info.node_id)
                    quality_text = (
                        f" link {quality:.0%}" if quality is not None else "")
                    name_text = f" {info.name}" if info.name else ""
                    print(f"  {info.node_id}{name_text}{quality_text}")
                for neighbor in heard_only:
                    print(f"  {neighbor} (heard, no beacon yet)")
            elif line == "/routes":
                routes = node.all_routes()
                print(f"(own seqno {node.own_seqno}, advertised at "
                      f"metric 0)")
                if not routes:
                    print("(no routes known yet — unicast floods)")
                for route in sorted(routes, key=lambda r: r.destination):
                    print(f"  {route.destination[:16]}... via "
                          f"{route.next_hop[:16]}... metric {route.metric} "
                          f"seqno {route.seqno}")
            elif line == "/trust":
                keys = node.all_trusted_official_keys()
                if not keys:
                    print("(no trusted official keys — official "
                          "announcements are delivered as ordinary "
                          "broadcasts here)")
                for key in keys:
                    print(f"  {key.hex()}")
            elif line == "/pending":
                pending = node.pending
                if not pending:
                    print("(nothing queued)")
                for entry in pending:
                    kind = "relay" if entry.relay else "own"
                    print(f"  [{entry.packet.type}] {kind} to "
                          f"{entry.packet.destination[:16]}... "
                          f"id {entry.packet.packet_id[:8]}")
                if node.pending_dropped:
                    print(f"  ({node.pending_dropped} queued packet(s) "
                          f"were evicted to make room)")
                if node.store_error:
                    print(f"  (warning: the queue could not be saved "
                          f"to disk — {node.store_error}; queued "
                          f"packets survive only until this node "
                          f"restarts)")
            elif line.startswith("/sos "):
                try:
                    packet = node.send_sos(line[5:].strip())
                except RuntimeError as exc:
                    print(f"(SOS refused: {exc})")
                else:
                    print("(SOS queued for retry — delivery not confirmed yet)"
                          if node.is_queued(packet.packet_id)
                          else "(SOS sent as broadcast)")
            elif line.startswith("/broadcast "):
                try:
                    packet = node.send_broadcast(line[11:].strip())
                except RuntimeError as exc:
                    print(f"(broadcast refused: {exc})")
                else:
                    print("(broadcast queued for retry — delivery not confirmed yet)"
                          if node.is_queued(packet.packet_id)
                          else "(broadcast sent)")
            elif line.startswith("/official "):
                try:
                    packet = node.send_official_announcement(line[10:].strip())
                except RuntimeError as exc:
                    print(f"(official announcement refused: {exc})")
                else:
                    print("(official announcement queued for retry — delivery not "
                          "confirmed yet; delivered as official only where "
                          "this key is trusted)"
                          if node.is_queued(packet.packet_id)
                          else "(official announcement sent; delivered as "
                               "official only where this key is trusted)")
            elif line.startswith("/pay "):
                parts = line[5:].split(" ", 3)
                if len(parts) < 3 or not parts[1].isdigit():
                    print("usage: /pay <node_id> <cents> <currency> [memo]")
                else:
                    dest, cents, currency = parts[0], int(parts[1]), parts[2]
                    memo = parts[3] if len(parts) > 3 else ""
                    try:
                        packet = node.send_payment_intent(
                            dest, cents, currency=currency, memo=memo)
                    except (ValueError, RuntimeError) as exc:
                        print(f"(payment intent refused: {exc})")
                    else:
                        print("(payment intent queued for retry — delivery not "
                              "confirmed yet; signed promise, not money)"
                              if node.is_queued(packet.packet_id)
                              else "(payment intent sent — signed promise, "
                                   "not money or settlement)")
            elif line.startswith("/revoke-other "):
                parts = line[14:].split(" ", 1)
                try:
                    pubkey = bytes.fromhex(parts[0])
                except ValueError:
                    pubkey = b""
                if len(pubkey) != 32:
                    print("usage: /revoke-other <pubkey_hex> [reason] "
                          "(64 hex chars: the raw Ed25519 public key, "
                          "not the node_id)")
                else:
                    reason = parts[1] if len(parts) > 1 else "revoked by official"
                    try:
                        revocation = node.revoke_other(pubkey, reason)
                    except (RuntimeError, ValueError) as exc:
                        print(f"(revocation refused: {exc})")
                    else:
                        print(f"(revoked {revocation.node_id[:8]}... — "
                              "permanent; counts only where this key "
                              "is trusted as official)")
            elif line == "/rotate":
                try:
                    announcement = node.rotate_identity()
                except (RuntimeError, OSError) as exc:
                    print(f"(rotation refused: {exc})")
                else:
                    print(f"(rotated: {announcement.old_node_id[:8]}... -> "
                          f"{node.node_id}; new identity saved to "
                          f"{args.identity}; peers follow the signed "
                          "announcement, the old address still delivers)")
            elif line == "/revoke-self" or line.startswith("/revoke-self "):
                reason = line[len("/revoke-self"):].strip() or "compromised"
                try:
                    node.revoke_self(reason)
                except RuntimeError as exc:
                    print(f"(revocation refused: {exc})")
                else:
                    print("(own key revoked — permanent; this node no "
                          "longer sends and peers drop its packets. "
                          "Generate a fresh identity to rejoin.)")
            elif line.startswith("/block "):
                parts = line[7:].split(" ", 1)
                reason = parts[1] if len(parts) > 1 else "blocked"
                blocked = node.revoke_local(parts[0], reason)
                print(f"(blocked {parts[0][:8]}... on this node only)"
                      if blocked else
                      f"({parts[0][:8]}... was already blocked here)")
            elif line.startswith("/location "):
                parts = line[10:].split(" ", 3)
                try:
                    dest = parts[0]
                    lat, lon = float(parts[1]), float(parts[2])
                except (IndexError, ValueError):
                    print("usage: /location <node_id> <lat> <lon> [note]")
                else:
                    note = parts[3] if len(parts) > 3 else ""
                    try:
                        packet = node.send_location(dest, lat, lon, note)
                    except (RuntimeError, ValueError) as exc:
                        print(f"(location refused: {exc})")
                    else:
                        print("(location queued for retry — delivery not confirmed yet)"
                              if node.is_queued(packet.packet_id)
                              else f"(location sent to {dest[:8]}...)")
            elif line.startswith("/msg "):
                parts = line[5:].split(" ", 1)
                if len(parts) != 2:
                    print("usage: /msg <node_id> <text>")
                else:
                    dest = _resolve_dest(node, parts[0])
                    if dest is None:
                        print("rmp> ", end="", flush=True)
                        continue
                    text = parts[1]
                    try:
                        packet = node.send_text(dest, text)
                    except (RuntimeError, ValueError) as exc:
                        print(f"(message refused: {exc})")
                    else:
                        print("(message queued for retry — delivery not confirmed yet)"
                              if node.is_queued(packet.packet_id)
                              else f"(sent to {dest[:8]}...)")
            else:
                print(f"unknown command. Commands: {_COMMANDS}")
            print("rmp> ", end="", flush=True)
    except KeyboardInterrupt:
        print("\nExiting...")
    finally:
        node.stop_beaconing()
        node.stop_tcp()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rmp", description="ResilientMesh Protocol (RMP) — v1.0 freeze candidate"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="generate a new identity")
    p_keygen.add_argument("--out", required=True, help="file to save the identity to")
    p_keygen.add_argument("--name", default="", help="node nickname")
    p_keygen.add_argument("--force", action="store_true",
                          help="replace an existing identity file "
                               "(destroys the old identity)")
    p_keygen.set_defaults(func=cmd_keygen)

    p_demo = sub.add_parser("demo", help="run the mesh demo")
    p_demo.set_defaults(func=cmd_demo)

    p_node = sub.add_parser("node", help="start an interactive TCP node")
    p_node.add_argument("--identity", required=True, help="identity file (.pem)")
    p_node.add_argument("--port", type=int, required=True, help="local TCP port")
    p_node.add_argument("--name", default="",
                        help="display name for this node (the identity "
                             "file stores keys only, not the name)")
    p_node.add_argument("--peer", action="append", default=[],
                        help="TCP peer host:port (repeatable)")
    p_node.add_argument("--store", default=None,
                        help="store-and-forward queue file (JSON); "
                             "without it the queue is in-memory only "
                             "and queued packets are lost on exit")
    p_node.add_argument("--official-key", action="append", default=[],
                        help="trusted official-channel public key, hex "
                             "(repeatable; SPEC section 9)")
    p_node.set_defaults(func=cmd_node)

    args = parser.parse_args(argv)
    if getattr(args, "port", 0) and not 0 < args.port < 65536:
        parser.error("--port must be between 1 and 65535")
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
