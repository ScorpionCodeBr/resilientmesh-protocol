"""Command-line interface for RMP (v1.0).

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
        /pay <node_id|prefix|name> <cents> <currency> [memo]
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
        /block <node_id|prefix|name> [reason]
                                 block a node on this node only (no
                                 broadcast; nobody else is told)
        /location <node_id|prefix|name> <lat> <lon> [note]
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
import ipaddress
import os
import re
import shlex
import sys
import threading
import time
import unicodedata

from rmp import __version__
from rmp.identity import Identity, identity_file_permissions_warning
from rmp.node import Node
from rmp.packet import Packet, PacketType
from rmp.payment import format_amount
from rmp.store import PacketStore, same_file_path


def _clean(value: object) -> str:
    """Render peer-supplied text safely on a terminal.

    A sender must not be able to forge a local label (a fake
    "[OFFICIAL ANNOUNCEMENT]" line), drive the terminal with ANSI
    escapes, or visually reorder/spoof text: C0/C1 controls and
    Unicode bidirectional controls become visible escapes.
    """
    out = []
    for char in str(value):
        code = ord(char)
        if char == "\n":
            out.append("\\n")
        elif (
            code < 0x20
            or code == 0x7F
            or 0x80 <= code <= 0x9F
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
        ):
            out.append(
                f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"
            )
        else:
            out.append(char)
    return "".join(out)


_COMMANDS = (
    "/msg <node_id|prefix|name> <text> | /sos <text> | "
    "/broadcast <text> | /official <text> | "
    "/pay <node_id|prefix|name> <cents> <currency> [memo] | "
    "/revoke-other <pubkey_hex> [reason] | /rotate | "
    "/revoke-self [reason] | /block <node_id|prefix|name> [reason] | "
    "/location <node_id|prefix|name> <lat> <lon> [note] | "
    "/whoami | /inbox | /peers | /routes | /trust | /pending | "
    "/help | /quit"
)

# Commands that need arguments, for the bare-command usage reply.
_BARE_USAGE = {
    "/msg": "/msg <node_id|prefix|name> <text>",
    "/sos": "/sos <text>",
    "/broadcast": "/broadcast <text>",
    "/official": "/official <text>",
    "/pay": "/pay <node_id|prefix|name> <cents> <currency> [memo]",
    "/revoke-other": "/revoke-other <pubkey_hex> [reason]",
    "/block": "/block <node_id|prefix|name> [reason]",
    "/location": "/location <node_id|prefix|name> <lat> <lon> [note]",
}


def _fold_name(name: str) -> str:
    """Case- and accent-folded name, for hurried typing ("joao")."""
    decomposed = unicodedata.normalize("NFKD", name.casefold())
    return "".join(
        char for char in decomposed
        if not unicodedata.combining(char)
    )


def _resolve_dest(node: Node, token: str) -> str | None:
    """Expand a full node_id, a unique id prefix, or a neighbor name.

    A name typed in a hurry still resolves: case ("bia", "BIA")
    and missing accents ("joao" for "João") are forgiven. An
    exact name wins over a merely folded one, so neighbors whose
    names differ only in case/accents stay distinguishable by
    typing the exact form; a folded form matching several
    neighbors is ambiguous and refused, never guessed.
    """
    if len(token) == 64 and all(c in "0123456789abcdef" for c in token.lower()):
        return token.lower()
    infos = node.neighbor_infos()
    name_matches = {
        info.node_id for info in infos if (info.name or "") == token
    }
    if not name_matches:
        name_matches = {
            info.node_id for info in infos
            if (info.name or "").casefold() == token.casefold()
        }
    if not name_matches:
        name_matches = {
            info.node_id for info in infos
            if info.name and _fold_name(info.name) == _fold_name(token)
        }
    matches = {
        info.node_id
        for info in infos
        if info.node_id.startswith(token.lower())
    } | name_matches
    matches |= {
        nid for nid in node.heard_neighbors()
        if nid.startswith(token.lower())
    }
    if len(matches) == 1:
        return matches.pop()
    if len(matches) > 1:
        print(f"(ambiguous: {_clean(token)!r} matches {len(matches)} "
              "neighbors; use more characters)")
    else:
        print(f"(unknown neighbor {_clean(token)!r}: run /peers, or "
              "paste the full 64-character node_id)")
    return None


def _split_named_dest(node: Node, rest: str, tail_ok):
    """Split a multi-word neighbor name off the front of ``rest``.

    A neighbor named "Ana Maria" must be reachable by that name:
    taking only the first token made her unreachable — and worse,
    with an "Ana" also nearby, /msg Ana Maria hello silently went
    to Ana with the text "Maria hello". The longest known name
    (exact, then case-folded, then accent-folded, as in
    _resolve_dest) whose remaining tail still parses as the
    command's arguments wins. Returns (node_id, remainder, True)
    on a match, (None, remainder, True) when the longest matching
    name is ambiguous (refused, never guessed), and
    (None, rest, False) when no multi-word name matches, leaving
    the single-token parsing to the caller.
    """
    tokens = list(re.finditer(r"\S+", rest))
    if len(tokens) < 2:
        return None, rest, False
    # Index the neighbors' name forms once, and try only the
    # prefix lengths that could match one of them. Trying every
    # prefix of the message against every neighbor -- refolding
    # each ever-longer candidate once per neighbor -- made a long
    # /msg quadratic in words times neighbors (64 neighbors, 401
    # words: seconds), even though no name present came close to
    # that many words.
    #
    # The bound is the spaces in the name forms actually present,
    # not a word count and not the beacon's 32-character cap, so
    # it changes no outcome for any name a caller can hold. A
    # candidate of ``count`` words is joined with ``count - 1``
    # separator spaces, and no tier removes a space (the exact
    # form keeps it, case folding maps it to itself, and the
    # accent fold's decomposition keeps it and it is not a
    # combining mark), so a name form a candidate matches holds
    # at least ``count - 1`` spaces. Counting words instead would
    # be wrong: the accent fold can create a space (a diaeresis
    # decomposes to a space plus a combining mark) and can delete
    # whole tokens of combining marks, so a two-word name can
    # legitimately match a three-word candidate; its folded form
    # carries the extra space that admits that count here. A
    # character-length bound would be wrong for the same reason:
    # combining marks fold away however many are typed. Prefixes
    # above the bound could only fall through every tier, so the
    # longest match whose tail parses, the tier precedence, and
    # the ambiguity refusal below are exactly the ones an
    # exhaustive scan would reach (``tail_ok`` is the callers'
    # pure argument predicate).
    exact: dict[str, set[str]] = {}
    case_folded: dict[str, set[str]] = {}
    accent_folded: dict[str, set[str]] = {}
    for info in node.neighbor_infos():
        normalized = " ".join((info.name or "").split())
        exact.setdefault(normalized, set()).add(info.node_id)
        case_folded.setdefault(
            normalized.casefold(), set()).add(info.node_id)
        if info.name:
            accent_folded.setdefault(
                _fold_name(normalized), set()).add(info.node_id)
    max_count = max(
        (form.count(" ") + 1
         for forms in (exact, case_folded, accent_folded)
         for form in forms),
        default=0,
    )
    for count in range(min(len(tokens), max_count), 1, -1):
        candidate = " ".join(t.group() for t in tokens[:count])
        remainder = rest[tokens[count - 1].end():].strip()
        if not tail_ok(remainder):
            continue
        matches = exact.get(candidate)
        if not matches:
            matches = case_folded.get(candidate.casefold())
        if not matches:
            matches = accent_folded.get(_fold_name(candidate))
        if not matches:
            continue
        if len(matches) > 1:
            print(f"(ambiguous: {_clean(candidate)!r} matches "
                  f"{len(matches)} neighbors; use the node_id "
                  "prefix from /peers)")
            return None, remainder, True
        return next(iter(matches)), remainder, True
    return None, rest, False


def _is_own_id(node: Node, dest: str) -> bool:
    """True when ``dest`` is this node itself (current or rotated-away).

    Pasting your own node_id from /whoami into /msg, /pay or
    /location used to queue a packet addressed to yourself that
    could never deliver (you are never your own neighbor) while
    reporting "queued for retry"; /block on your own id claimed
    success and marked this node revoked locally. The CLI refuses
    all of them: aiming a command at yourself is a paste mistake,
    never an intent — the one deliberate self-action, revoking
    your own key, has its own explicit command (/revoke-self).
    """
    return dest == node.node_id or dest in node.old_node_ids


def _refuse_own_id(action: str) -> None:
    print(f"(that is this node's own id — {action} refused, "
          "nothing was sent or changed; pick the other node's "
          "name or id from /peers)")


def _text_for_display(node: Node | None, packet: Packet) -> str:
    """Readable TEXT body for this terminal, never a raw envelope.

    Encrypted text is decrypted only when it is addressed to this
    node (including an address this node rotated away from; the
    current key may still fail, which is reported honestly). A
    failure or a packet for somebody else yields a plain label —
    ciphertext and envelope fields are never dumped.
    """
    payload = packet.payload if isinstance(packet.payload, dict) else {}
    if not payload.get("encrypted"):
        text = payload.get("text")
        return text if isinstance(text, str) else "<empty or unreadable text>"
    if node is None:
        return "<encrypted — cannot decrypt here>"
    addressed_here = packet.destination == node.node_id or (
        packet.destination in getattr(node, "old_node_ids", ())
    )
    if not addressed_here:
        return "<encrypted — not addressed to this node>"
    try:
        return node.decrypt_text(packet)
    except Exception:
        return "<encrypted — could not decrypt on this node>"


def _payment_for_display(payload: dict) -> str:
    """Clean one-line payment-intent summary (amount, currency, memo)."""
    intent = payload.get("intent")
    if not isinstance(intent, dict):
        return "<unreadable payment intent>"
    amount = intent.get("amount")
    currency = intent.get("currency", "BRL")
    if isinstance(amount, int) and not isinstance(amount, bool) \
            and isinstance(currency, str):
        shown = format_amount(amount, currency)
    else:
        shown = f"{_clean(amount)} {_clean(currency)}"
    return (
        f"{_clean(shown)} — {_clean(intent.get('memo', ''))} "
        "(signed promise, not settled)"
    )


def _packet_body(node: Node | None, packet: Packet) -> str:
    """Safe one-line body summary shared by live print and /inbox."""
    payload = packet.payload if isinstance(packet.payload, dict) else {}
    if packet.type == PacketType.TEXT:
        return _clean(_text_for_display(node, packet))
    if packet.type == PacketType.SOS:
        body = _clean(payload.get("text", ""))
        if "latitude" in payload or "longitude" in payload:
            body += (
                f" (location: {_clean(payload.get('latitude', '?'))}, "
                f"{_clean(payload.get('longitude', '?'))})"
            )
        return body
    if packet.type == PacketType.LOCATION:
        return (
            f"{_clean(payload.get('latitude', '?'))}, "
            f"{_clean(payload.get('longitude', '?'))} — "
            f"{_clean(payload.get('note', ''))}"
        )
    if packet.type == PacketType.BROADCAST:
        return _clean(payload.get("text", ""))
    if packet.type == PacketType.PAYMENT_INTENT:
        return _payment_for_display(payload)
    return f"<{_clean(getattr(packet.type, 'value', packet.type))} packet>"


def _inbox_line(node: Node | None, packet: Packet) -> str:
    kind = _clean(getattr(packet.type, "value", packet.type))
    return (
        f"  [{kind}] from {_clean(str(packet.origin)[:8])}: "
        f"{_packet_body(node, packet)}"
    )


def _peer_line(info, quality: float | None) -> str:
    quality_text = f" link {quality:.0%}" if quality is not None else ""
    name_text = f" {_clean(info.name)}" if info.name else ""
    return f"  {_clean(info.node_id)}{name_text}{quality_text}"


def _pending_line(entry) -> str:
    kind = "relay" if entry.relay else "own"
    packet = entry.packet
    packet_type = _clean(getattr(packet.type, "value", packet.type))
    return (
        f"  [{packet_type}] {kind} to "
        f"{_clean(str(packet.destination)[:16])}... "
        f"id {_clean(str(packet.packet_id)[:8])}"
    )


def _known_neighbor_count(node: Node) -> int:
    try:
        ids = {info.node_id for info in node.neighbor_infos()}
        ids |= set(node.heard_neighbors())
    except Exception:
        return 0
    return len(ids)


def _queue_save_warning(error: str) -> str:
    # The packet is in the in-memory queue when the save fails
    # (disk full, permission lost mid-session): it can still be
    # delivered by this node, it just will not survive a restart.
    # Say that at once -- a queued SOS the operator believes is on
    # disk is worse than one they know lives only in this process.
    return (f"(queued in memory only — the queue file could not be "
            f"written: {_clean(error)}; queued packets survive only "
            f"until this node restarts)")


def _send_feedback(node: Node, packet: Packet, *, subject: str,
                   peer_count: int = 0, extra: str = "") -> str:
    """Honest send outcome from the public Node API.

    The send methods return only the Packet; the reached-neighbor
    set stays inside Node._send and no exact reached count is
    exposed. Two public facts are combined instead:

    * is_queued(): a fresh packet that is not queued reached at
      least one neighbor; a queued packet was not *proven* to
      reach its destination (over TCP, a beacon alone does not
      teach the node that the destination is reachable — SPEC
      section 6.4 — so a first message to a discovered neighbor
      is both transmitted and queued for retry).
    * the known-neighbor count (beacon/heard neighbors), used as
      N when this CLI has a configured TCP peer to transmit to.

    So a send with known neighbors reports "sent to N known
    neighbor(s) — delivery not confirmed yet" and still admits
    the retry queue when the packet is in it, instead of showing
    only "queued" for a packet that did go out. With no known
    neighbor (or no configured peer) it reports only the queue.
    Delivery is never claimed: these sends have no ACK.

    A queued packet whose queue file could not be written gets
    the in-memory-only warning on the next line, here rather than
    at each of the six send commands, so no send can forget it.
    Store mutations never raise for I/O -- the failure is recorded
    in `node.store_error` and the in-memory queue stays
    authoritative -- so this check is the only immediate signal;
    without it a full disk stayed invisible until /pending. Only
    a queued packet warns: the origin stores exactly when the send
    proved no neighbor reached (and the entry just added is
    protected from its own eviction pass), so `queued` is what
    says this send stored, while a send that reached a neighbor
    must not borrow an earlier failure's warning and claim it
    queued. /pending still shows that earlier failure, and the
    next successful save clears it.
    """
    queued = node.is_queued(packet.packet_id)
    neighbors = _known_neighbor_count(node) if peer_count else 0
    if neighbors:
        queue_note = "; also queued for retry" if queued else ""
        feedback = (
            f"({subject} sent to {neighbors} known neighbor(s) — "
            f"delivery not confirmed yet{extra}{queue_note})"
        )
    elif queued:
        feedback = (
            f"({subject} queued for retry — delivery not "
            f"confirmed yet{extra})"
        )
    else:
        feedback = (
            f"({subject} sent to at least 1 neighbor — delivery not "
            f"confirmed yet{extra})"
        )
    if queued and node.store_error:
        feedback += f"\n{_queue_save_warning(node.store_error)}"
    return feedback


def _print_incoming(packet: Packet, node: Node | None = None) -> None:
    """Show a message that just arrived (node callback).

    ``node`` is bound by a closure in cmd_node so encrypted TEXT
    addressed to this node can be decrypted for display.
    """
    payload = packet.payload if isinstance(packet.payload, dict) else {}
    origin = _clean(str(packet.origin)[:8])
    if packet.type == PacketType.TEXT:
        print(f"\n[TEXT from {origin}] {_packet_body(node, packet)}")
    elif packet.type == PacketType.SOS:
        print(f"\n[SOS from {origin}] {_clean(payload.get('text', ''))}")
        if "latitude" in payload or "longitude" in payload:
            print(f"  location: {_clean(payload.get('latitude', '?'))}, "
                  f"{_clean(payload.get('longitude', '?'))}")
    elif packet.type == PacketType.LOCATION:
        print(f"\n[LOC from {origin}] {_packet_body(node, packet)}")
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
        print(f"\n[PAYMENT INTENT from {origin}] "
              f"{_payment_for_display(payload)}")
    else:
        kind = _clean(getattr(packet.type, "value", packet.type))
        print(f"\n[{kind} from {origin}] {_packet_body(node, packet)}")
    print("rmp> ", end="", flush=True)


def _parse_coordinate(token: str) -> float:
    """Parse a /location coordinate as people actually type/paste it.

    Accepts a decimal comma ("-15,79", the pt-BR form) and the
    trailing comma from a pasted map pair ("-15.79, -47.88").
    A token with both separators is ambiguous and refused.
    """
    text = token.strip().rstrip(",")
    if "," in text and "." in text:
        raise ValueError(f"ambiguous coordinate {token!r}")
    return float(text.replace(",", "."))


def _pay_tail_ok(remainder: str) -> bool:
    """True when what follows a multi-word name parses as /pay args."""
    tokens = remainder.split()
    return (
        len(tokens) >= 2
        and tokens[0].isascii()
        and tokens[0].isdigit()
        and len(tokens[0]) <= 16
    )


def _location_tail_ok(remainder: str) -> bool:
    """True when what follows a multi-word name parses as /location args."""
    tokens = remainder.split()
    if len(tokens) < 2:
        return False
    try:
        _parse_coordinate(tokens[0])
        _parse_coordinate(tokens[1])
    except ValueError:
        return False
    return True


def _parse_peer(peer: str) -> tuple[str, int]:
    """Parse a --peer host:port, failing fast with a usable message.

    A malformed peer used to surface as a cryptic unpack error, and
    an out-of-range port was accepted silently — the node looked
    online while that peer could never be reached. Splitting on
    the last colon alone also accepted "127.0.0.1:19032:9999"
    (host "127.0.0.1:19032"), spaces inside the host or port, and
    int() spellings such as "+9002", "9_002" and non-ASCII digits,
    none of which the TCP transport can dial. Outer whitespace is
    forgiven (a pasted value); anything malformed inside is
    refused before the listener opens. The host is validated by
    shape only, never resolved: this node must work offline, and
    a hostname that merely does not resolve yet may still be the
    right peer once the network is up. IPv6 peers are refused
    while the TCP transport is IPv4-only.
    """
    text = peer.strip()
    host, sep, port_text = text.partition(":")
    if not sep or ":" in port_text:
        note = (
            " (IPv6 peers are not supported yet — the TCP "
            "transport is IPv4-only; use an IPv4 address or "
            "hostname)" if text.startswith("[") or "::" in text
            else ""
        )
        raise ValueError(
            f"--peer {peer!r} must be host:port, e.g. 127.0.0.1:9002"
            f"{note}"
        )
    # Hostname/IPv4 shape: dot-separated labels of ASCII letters,
    # digits, hyphens and underscores, no label empty (one
    # trailing dot for a fully qualified name is fine) and none
    # starting or ending with a hyphen. This refuses whitespace,
    # brackets and other punctuation inside the host.
    labels = host.removesuffix(".").split(".")
    if (
        not host
        or len(host) > 253
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(
                char.isascii()
                and (char.isalnum() or char in "-_")
                for char in label
            )
            for label in labels
        )
    ):
        raise ValueError(
            f"--peer {peer!r} must be host:port, e.g. 127.0.0.1:9002"
        )
    # A host made only of digits and dots claims to be an IPv4
    # address; "999.999.1.1" is not a hostname to resolve later,
    # it is a typo that could never be dialed.
    if all(char.isdigit() or char == "." for char in host):
        try:
            ipaddress.IPv4Address(host.removesuffix("."))
        except ValueError:
            raise ValueError(
                f"--peer {peer!r} must be host:port, "
                "e.g. 127.0.0.1:9002"
            ) from None
    # ASCII digits only: int() alone also accepts a sign,
    # underscores, surrounding spaces and non-ASCII digits.
    if not port_text or not port_text.isascii() \
            or not port_text.isdigit():
        raise ValueError(
            f"--peer {peer!r} must be host:port with a numeric port, "
            "e.g. 127.0.0.1:9002"
        )
    # Bound the conversion: an unbounded digit string trips
    # Python's int() digit limit instead of the range message.
    significant = port_text.lstrip("0")
    if len(significant) > 5:
        raise ValueError(
            f"--peer {peer!r} port must be between 1 and 65535"
        )
    port = int(significant) if significant else 0
    if not 0 < port < 65536:
        raise ValueError(
            f"--peer {peer!r} port must be between 1 and 65535"
        )
    return host, port


def _is_self_peer(host: str, port: int, own_port: int) -> bool:
    """True when --peer points at this node's own listener.

    Copying your own port into --peer (the classic two-terminal
    paste mistake) used to start "online" with a peer that is
    yourself: beacons loop back and are ignored, /peers stays
    empty, and an SOS queues for a retry that can never deliver,
    with no hint why. Only loopback/unspecified hosts are judged
    — no DNS lookup (this node must work offline), so a LAN
    hostname resolving to this machine is not caught here.
    """
    if port != own_port:
        return False
    name = host.strip().lower().rstrip(".")
    if name == "localhost":
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def cmd_keygen(args) -> int:
    if os.path.isdir(args.out):
        # --force cannot replace a directory with an identity file;
        # saying "already exists, use --force" sent the user to a
        # second, rawer failure.
        print(f"error: {_clean(args.out)} is a directory — choose a "
              "file path for the identity, e.g. --out ana.pem",
              file=sys.stderr)
        return 1
    if os.path.exists(args.out) and not getattr(args, "force", False):
        print(f"error: {_clean(args.out)} already exists — refusing to "
              "overwrite an identity (whoever holds that file IS that "
              "node; replacing it destroys the old identity). "
              "Use --force only if you really mean to replace it.",
              file=sys.stderr)
        return 1
    identity = Identity.generate(name=args.name or "")
    path = identity.save(args.out)
    print(f"Identity created: {identity.node_id}")
    print(f"  name: {_clean(identity.name) if identity.name else '(unnamed)'}")
    print(f"  file: {_clean(path)}  (guard it like a password — whoever holds it is you on the network)")
    return 0


def cmd_demo(_args) -> int:
    from rmp.demo import run_demo

    summary = run_demo(real_time=True)
    return 0 if summary["ok"] else 1


def _send_io_failed(subject: str, exc: OSError) -> None:
    # Not the queue file: store mutations never raise for I/O any
    # more (the failure is recorded in `node.store_error` and
    # _send_feedback warns about it), the TCP transport already
    # swallows its own socket errors, and no send command touches
    # the identity file -- only /rotate saves it, with its own
    # catch. The realistic remainder is the randomness a packet
    # is minted from, drawn before anything is queued. Keep the
    # session alive all the same, but claim neither outcome:
    # "queued in memory only" for an SOS that was
    # never queued would be false assurance in an emergency.
    print(f"({subject} failed with an I/O error: {_clean(exc)} — "
          f"the session is still alive; /pending shows whether "
          f"anything is queued)")


def _store_path_problem(store: str) -> str | None:
    """Why --store can never persist, or None when it can.

    A directory, or a path under a regular file, loads as an
    empty queue with a warning and then kills the first queued
    send at save time; refuse it at startup instead, like a
    directory --identity.
    """
    from pathlib import Path

    path = Path(store)
    if path.is_dir():
        return (f"--store {_clean(store)} is a directory — "
                "--store must be the queue file, e.g. "
                "--store queue.json")
    for ancestor in path.parents:
        if ancestor.exists():
            if not ancestor.is_dir():
                return (f"--store {_clean(store)} cannot be "
                        f"created: {_clean(ancestor)} is a file, "
                        "not a directory — point --store at a "
                        "queue file in an existing directory, e.g. "
                        "--store queue.json")
            break
    return None


def cmd_node(args) -> int:
    if same_file_path(args.identity, getattr(args, "store", None)):
        # Refuse before PacketStore can quarantine the identity
        # PEM as a corrupt queue file (see Node's same guard).
        raise ValueError(
            "--identity and --store must be different files — "
            f"both point at {_clean(args.identity)}; the queue "
            "would destroy the identity file, so give --store its "
            "own path, e.g. --store queue.json")
    if getattr(args, "store", None):
        problem = _store_path_problem(args.store)
        if problem:
            raise ValueError(problem)
    try:
        identity = Identity.load(
            args.identity, name=getattr(args, "name", "") or "")
    except FileNotFoundError:
        # The most common first-run failure (keygen skipped, or a
        # typo in --identity) used to be a bare "[Errno 2] No such
        # file" with no next step. Name the exact command that
        # creates the file the user asked for.
        name = getattr(args, "name", "") or "Your name"
        raise ValueError(
            f"identity file {_clean(args.identity)} does not exist "
            "— create it first: python -m rmp.cli keygen "
            f"--out {shlex.quote(str(args.identity))} "
            f"--name {shlex.quote(name)} "
            "(or check the --identity path for a typo)"
        ) from None
    except IsADirectoryError:
        raise ValueError(
            f"identity path {_clean(args.identity)} is a directory "
            "— --identity must be the identity file created by "
            "keygen, e.g. --identity ana.pem"
        ) from None
    except PermissionError:
        raise ValueError(
            f"identity file {_clean(args.identity)} cannot be read "
            "(permission denied) — check that it belongs to you and "
            "is readable only by you"
        ) from None
    except ValueError as exc:
        raise ValueError(
            f"{_clean(exc)} — check that --identity points to a "
            "file created by keygen; if the file is damaged, "
            "restore it from a backup (a fresh keygen creates a "
            "new node_id, it does not recover the old identity)"
        ) from None
    permissions_warning = identity_file_permissions_warning(args.identity)
    if permissions_warning:
        # keygen writes the identity 0600, but a hand-made copy often
        # lands world-readable; say so instead of starting silently
        # with private keys anyone on the machine can read.
        print(f"warning: {_clean(permissions_warning)}", file=sys.stderr)
    # identity_path: /rotate re-saves the new identity over the file
    # this one was loaded from, so a restart comes back as the
    # current address instead of resurrecting the retired key.
    # --store: the store-and-forward queue survives a restart too;
    # without it the queue is in-memory only.
    # The callback closes over the node being built (late binding
    # through the holder) so _print_incoming can decrypt encrypted
    # TEXT addressed to this node instead of printing "<encrypted>".
    node_holder: dict[str, Node] = {}

    def _on_message(packet: Packet) -> None:
        _print_incoming(packet, node_holder.get("node"))

    node = Node(
        identity,
        on_message=_on_message,
        identity_path=args.identity,
        store=PacketStore(args.store) if getattr(args, "store", None) else None,
    )
    node_holder["node"] = node
    if node.store.last_load_error:
        # A corrupt/unreadable --store starts with an empty queue;
        # say so at startup instead of letting queued messages
        # vanish silently behind an "online" banner.
        quarantined = node.store.quarantined_path
        print(f"warning: {_clean(node.store.last_load_error)} — "
              "starting with an empty queue"
              + (f"; the corrupt file was preserved at "
                 f"{_clean(quarantined)}" if quarantined else ""),
              file=sys.stderr)
    # Validate every startup argument before opening the listener:
    # a node that looks online with a silently useless official key
    # or an unreachable peer is worse than a clear refusal.
    peers = [_parse_peer(peer) for peer in args.peer or []]
    for host, port in peers:
        if _is_self_peer(host, port, args.port):
            raise ValueError(
                f"--peer {host}:{port} is this node's own address "
                f"(--port {args.port}) — a node cannot be its own "
                "peer; point --peer at the OTHER node's port "
                "(e.g. the second terminal's --port)"
            )
    for key_hex in args.official_key or []:
        # Official-channel trust is configured out of band (SPEC
        # section 9): without a key here, no official announcement
        # is ever displayed as official on this node. Go through
        # trust_official_key so a truncated/typo'd key is refused
        # instead of stored as trust that can never match.
        try:
            key = bytes.fromhex(key_hex)
        except ValueError:
            raise ValueError(
                "--official-key must be 64 hex characters (the raw "
                "32-byte Ed25519 public key, e.g. from /whoami's "
                "signing_pubkey)"
            ) from None
        try:
            node.trust_official_key(key)
        except ValueError:
            raise ValueError(
                "--official-key must be 64 hex characters (the raw "
                "32-byte Ed25519 public key, e.g. from /whoami's "
                "signing_pubkey)"
            ) from None
    node.start_tcp(args.port)
    for host, port in peers:
        node.add_tcp_peer(host, port)
    # Presence beacons are how neighbors are discovered (and how the
    # first message to a neighbor gets encrypted automatically);
    # without this the CLI node never announced itself and /peers
    # stayed empty (hidden-client gate, 2026-12-16).
    node.start_beaconing()
    label = f" {_clean(identity.name)}" if identity.name else ""
    print(f"Node{label} online — node_id: {node.node_id}")
    print(f"  listening on TCP 127.0.0.1:{args.port}")
    if args.peer:
        print(f"  TCP peers: {_clean(', '.join(args.peer))}")
    print(f"Commands: {_COMMANDS}")
    print("Tip: /peers shows neighbors once their beacon arrives "
          "(first beacon is immediate, then every 30 s); /msg, /pay, "
          "/location and /block accept a name or a unique node_id "
          "prefix from /peers.")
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
            # Hurried typing must not defeat a command: the command
            # word is case-insensitive (/SOS with caps lock on is
            # still an SOS) and any whitespace run — tab, double
            # space — separates it from its arguments. Only the
            # command word is folded; argument text keeps its case
            # and inner spacing. Commands that take no arguments
            # ignore trailing words (/quit now still quits);
            # /rotate is the exception — it changes the node's
            # identity, so stray words get its usage, not action.
            head, _, rest = line.partition(" ")
            if "\t" in head:
                head, _, rest = line.partition("\t")
            command = head.lower()
            rest = rest.strip()
            if command == "/rotate" and rest:
                print("usage: /rotate (no arguments — it retires "
                      "this key and moves to a fresh one)")
                print("rmp> ", end="", flush=True)
                continue
            if command in ("/quit", "/sair", "/exit", "/help",
                           "/commands", "?", "/whoami", "/inbox",
                           "/peers", "/routes", "/trust", "/pending"):
                line = command
            else:
                line = command + (" " + rest if rest else "")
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
                    print(_inbox_line(node, pkt))
            elif line == "/peers":
                infos = node.neighbor_infos()
                heard_only = node.heard_neighbors()
                if not infos and not heard_only:
                    print("(no known neighbors yet — beacons go out "
                          "immediately at start, then every 30 s; a "
                          "peer must be running and reachable)")
                for info in infos:
                    print(_peer_line(info, node.link_quality(info.node_id)))
                for neighbor in heard_only:
                    print(f"  {_clean(neighbor)} (heard, no beacon yet — "
                          "the name appears when its beacon arrives, "
                          "within 30 s)")
            elif line == "/routes":
                routes = node.all_routes()
                print(f"(own seqno {node.own_seqno}, advertised at "
                      f"metric 0)")
                if not routes:
                    print("(no routes known yet — unicast floods)")
                for route in sorted(routes, key=lambda r: r.destination):
                    print(f"  {_clean(str(route.destination)[:16])}... via "
                          f"{_clean(str(route.next_hop)[:16])}... metric "
                          f"{_clean(route.metric)} seqno {_clean(route.seqno)}")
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
                    print(_pending_line(entry))
                if node.pending_dropped:
                    print(f"  ({node.pending_dropped} queued packet(s) "
                          f"were evicted to make room)")
                if node.store_error:
                    print(f"  (warning: the queue could not be saved "
                          f"to disk — {_clean(node.store_error)}; queued "
                          f"packets survive only until this node "
                          f"restarts)")
            elif line.startswith("/sos "):
                # ValueError too, like /msg: an over-cap message is
                # refused by the send APIs with its size and the cap
                # named, and the person at the terminal reads that
                # refusal here -- the REPL keeps running, no
                # traceback, no exit.
                try:
                    packet = node.send_sos(line[5:].strip())
                except OSError as exc:
                    _send_io_failed("SOS", exc)
                except (RuntimeError, ValueError) as exc:
                    print(f"(SOS refused: {_clean(exc)})")
                else:
                    print(_send_feedback(
                        node, packet, subject="SOS",
                        peer_count=len(args.peer or [])))
            elif line.startswith("/broadcast "):
                try:
                    packet = node.send_broadcast(line[11:].strip())
                except OSError as exc:
                    _send_io_failed("broadcast", exc)
                except (RuntimeError, ValueError) as exc:
                    print(f"(broadcast refused: {_clean(exc)})")
                else:
                    print(_send_feedback(
                        node, packet, subject="broadcast",
                        peer_count=len(args.peer or [])))
            elif line.startswith("/official "):
                try:
                    packet = node.send_official_announcement(line[10:].strip())
                except OSError as exc:
                    _send_io_failed("official announcement", exc)
                except (RuntimeError, ValueError) as exc:
                    print(f"(official announcement refused: {_clean(exc)})")
                else:
                    print(_send_feedback(
                        node, packet, subject="official announcement",
                        peer_count=len(args.peer or []),
                        extra="; delivered as official only where this "
                              "key is trusted"))
            elif line.startswith("/pay "):
                named_dest, named_rest, named = _split_named_dest(
                    node, line[5:], _pay_tail_ok)
                if named and named_dest is None:
                    print("rmp> ", end="", flush=True)
                    continue
                parts = (
                    [named_dest] + named_rest.split(None, 2)
                    if named else line[5:].split(None, 3)
                )
                # ASCII digits only, bounded before int(): str.isdigit
                # accepts characters int() rejects (e.g. superscripts)
                # and an unbounded digit string trips Python's int
                # conversion limit — both used to crash the REPL.
                # 16 digits covers the payment cap (10^15 cents);
                # anything longer is refused without converting it.
                if len(parts) < 3 or not parts[1].isascii() \
                        or not parts[1].isdigit() or len(parts[1]) > 16:
                    print("usage: /pay <node_id|prefix|name> <cents> <currency> [memo] "
                          "(cents: a whole number, at most "
                          "1000000000000000)")
                else:
                    # Same destination forms as /msg (name/prefix):
                    # a hurried /pay Bia ... must not fail where
                    # /msg Bia ... works.
                    dest = parts[0] if named else _resolve_dest(
                        node, parts[0])
                    if dest is None:
                        print("rmp> ", end="", flush=True)
                        continue
                    if _is_own_id(node, dest):
                        _refuse_own_id("payment intent")
                        print("rmp> ", end="", flush=True)
                        continue
                    # Currency codes are case-insensitive to type
                    # ("brl" is BRL); the wire form stays uppercase.
                    cents, currency = int(parts[1]), parts[2].upper()
                    memo = parts[3] if len(parts) > 3 else ""
                    try:
                        packet = node.send_payment_intent(
                            dest, cents, currency=currency, memo=memo)
                    except OSError as exc:
                        _send_io_failed("payment intent", exc)
                    except (ValueError, RuntimeError) as exc:
                        print(f"(payment intent refused: {_clean(exc)})")
                    else:
                        print(_send_feedback(
                            node, packet, subject="payment intent",
                            peer_count=len(args.peer or []),
                            extra="; signed promise, not money or "
                                  "settlement"))
            elif line.startswith("/revoke-other "):
                parts = line[14:].split(None, 1)
                try:
                    pubkey = bytes.fromhex(parts[0])
                except ValueError:
                    pubkey = b""
                if len(pubkey) != 32:
                    print("usage: /revoke-other <pubkey_hex> [reason] "
                          "(64 hex chars: the raw Ed25519 public key, "
                          "not the node_id)")
                elif pubkey == node.signing_pubkey:
                    # Pasting your own signing_pubkey from /whoami
                    # here permanently revoked your own identity.
                    # The deliberate path is /revoke-self.
                    print("(that is this node's own signing key — "
                          "revocation refused, nothing was changed; "
                          "to revoke your own key on purpose use "
                          "/revoke-self [reason])")
                else:
                    reason = parts[1] if len(parts) > 1 else "revoked by official"
                    try:
                        revocation = node.revoke_other(pubkey, reason)
                    except (RuntimeError, ValueError) as exc:
                        print(f"(revocation refused: {_clean(exc)})")
                    else:
                        print(f"(revoked {_clean(str(revocation.node_id)[:8])}... — "
                              "permanent; counts only where this key "
                              "is trusted as official)")
            elif line == "/rotate":
                try:
                    announcement = node.rotate_identity()
                except (RuntimeError, OSError) as exc:
                    print(f"(rotation refused: {_clean(exc)})")
                else:
                    print(f"(rotated: "
                          f"{_clean(str(announcement.old_node_id)[:8])}... -> "
                          f"{node.node_id}; new identity saved to "
                          f"{_clean(args.identity)}; peers follow the signed "
                          "announcement, the old address still delivers)")
            elif line == "/revoke-self" or line.startswith("/revoke-self "):
                reason = line[len("/revoke-self"):].strip() or "compromised"
                try:
                    node.revoke_self(reason)
                except RuntimeError as exc:
                    print(f"(revocation refused: {_clean(exc)})")
                else:
                    print("(own key revoked — permanent; this node no "
                          "longer sends and peers drop its packets. "
                          "Generate a fresh identity to rejoin.)")
            elif line.startswith("/block "):
                named_dest, named_rest, named = _split_named_dest(
                    node, line[7:], lambda remainder: True)
                if named and named_dest is None:
                    print("rmp> ", end="", flush=True)
                    continue
                parts = (
                    [named_dest, named_rest] if named
                    else line[7:].split(None, 1)
                )
                reason = parts[1] if len(parts) > 1 and parts[1] \
                    else "blocked"
                # Resolve like /msg: blocking the literal string
                # "Bia" would claim success while the neighbor
                # stays unblocked.
                dest = parts[0] if named else _resolve_dest(
                    node, parts[0])
                if dest is None:
                    print("rmp> ", end="", flush=True)
                    continue
                if _is_own_id(node, dest):
                    _refuse_own_id("block")
                    print("rmp> ", end="", flush=True)
                    continue
                blocked = node.revoke_local(dest, reason)
                print(f"(blocked {_clean(dest[:8])}... on this node only)"
                      if blocked else
                      f"({_clean(dest[:8])}... was already blocked here)")
            elif line.startswith("/location "):
                named_dest, named_rest, named = _split_named_dest(
                    node, line[10:], _location_tail_ok)
                if named and named_dest is None:
                    print("rmp> ", end="", flush=True)
                    continue
                parts = (
                    [named_dest] + named_rest.split(None, 2)
                    if named else line[10:].split(None, 3)
                )
                try:
                    lat = _parse_coordinate(parts[1])
                    lon = _parse_coordinate(parts[2])
                except (IndexError, ValueError):
                    print("usage: /location <node_id|prefix|name> <lat> <lon> [note]")
                else:
                    dest = parts[0] if named else _resolve_dest(
                        node, parts[0])
                    if dest is None:
                        print("rmp> ", end="", flush=True)
                        continue
                    if _is_own_id(node, dest):
                        _refuse_own_id("location")
                        print("rmp> ", end="", flush=True)
                        continue
                    note = parts[3] if len(parts) > 3 else ""
                    try:
                        packet = node.send_location(dest, lat, lon, note)
                    except OSError as exc:
                        _send_io_failed("location", exc)
                    except (RuntimeError, ValueError) as exc:
                        print(f"(location refused: {_clean(exc)})")
                    else:
                        print(_send_feedback(
                            node, packet,
                            subject=f"location to {_clean(dest[:8])}...",
                            peer_count=len(args.peer or [])))
            elif line.startswith("/msg "):
                named_dest, named_rest, named = _split_named_dest(
                    node, line[5:], lambda remainder: bool(remainder))
                if named and named_dest is None:
                    print("rmp> ", end="", flush=True)
                    continue
                parts = (
                    [named_dest, named_rest] if named
                    else line[5:].split(None, 1)
                )
                if len(parts) != 2:
                    print("usage: /msg <node_id|prefix|name> <text>")
                else:
                    dest = parts[0] if named else _resolve_dest(
                        node, parts[0])
                    if dest is None:
                        print("rmp> ", end="", flush=True)
                        continue
                    if _is_own_id(node, dest):
                        _refuse_own_id("message")
                        print("rmp> ", end="", flush=True)
                        continue
                    text = parts[1]
                    try:
                        packet = node.send_text(dest, text)
                    except OSError as exc:
                        _send_io_failed("message", exc)
                    except (RuntimeError, ValueError) as exc:
                        print(f"(message refused: {_clean(exc)})")
                    else:
                        print(_send_feedback(
                            node, packet,
                            subject=f"message to {_clean(dest[:8])}...",
                            peer_count=len(args.peer or [])))
            elif line in _BARE_USAGE:
                # A known command typed without its arguments is not
                # "unknown" — say what it needs (a hurried /sos with
                # no text must not read as a typo'd command).
                print(f"usage: {_BARE_USAGE[line]}")
            else:
                print("unknown command — to send a message, use "
                      "/msg <name> <text> (name or node_id prefix from "
                      f"/peers). Commands: {_COMMANDS}")
            print("rmp> ", end="", flush=True)
    except KeyboardInterrupt:
        print("\nExiting...")
    finally:
        node.stop_beaconing()
        node.stop_tcp()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rmp",
        description=f"ResilientMesh Protocol (RMP) — v{__version__}",
    )
    parser.add_argument("--version", action="version",
                        version=f"rmp {__version__}")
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
    # Port 0 included: it binds an ephemeral port nobody can dial,
    # while the banner would still print "listening on ...:0".
    if hasattr(args, "port") and not 0 < args.port < 65536:
        parser.error("--port must be between 1 and 65535")
    try:
        return args.func(args)
    except OSError as exc:
        hint = (" — that port is already in use; pick another "
                "--port (and update the other node's --peer)"
                if exc.errno == 98 else "")
        print(f"error: {_clean(exc)}{hint}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"error: {_clean(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
