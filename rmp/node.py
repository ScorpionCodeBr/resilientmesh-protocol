"""RMP node: a participant in the mesh network (SPEC, section 7).

The node brings all the pieces together:
* `Identity` — who I am (keys + node_id);
* `Router` — what to do with each packet that arrives;
* `PacketStore` — packets kept for delivery later;
* `KeyRegistry` — key rotations and revocations (v0.7);
* transports — where packets go out (simulated medium and/or real TCP).

A node can live in two "worlds" at the same time: the simulated medium
(for tests and for the demo) and the real TCP network on localhost (so
two terminals can talk for real). In v0.6, real radio transports
(BLE / Wi-Fi Direct on Android) join here, in the same place.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable

from rmp import crypto
from rmp.ack import (
    DEFAULT_ACK_WAIT_S,
    DEFAULT_MAX_ATTEMPTS,
    MAX_SEEN_ACKS,
    MAX_TRACKED_PACKETS,
    Ack,
    AckTracker,
    DeliveryResult,
    decode_ack,
    encode_ack,
    is_ack,
)
from rmp.broadcast import (  # noqa: F401  (OfficialChannel re-exported)
    OfficialChannel,
    is_authentic_official_broadcast,
)
from rmp.cborframe import MAX_WIRE_COUNTER
from rmp.fragment import (
    DEFAULT_MAX_CONCURRENT as DEFAULT_REASSEMBLY_MAX_CONCURRENT,
    DEFAULT_MAX_TOTAL_BYTES as DEFAULT_REASSEMBLY_MAX_TOTAL_BYTES,
    DEFAULT_TIMEOUT_SECONDS as DEFAULT_REASSEMBLY_TIMEOUT_S,
    MAX_FRAGMENTED_PACKET_BYTES,
    FragmentReassembler,
    decode_fragment,
    fragment_bytes,
    is_fragment,
    needs_fragmentation,
)
from rmp.identity import Identity
from rmp.limits import (
    DEFAULT_BLOCK_S,
    DEFAULT_MAX_PACKETS as DEFAULT_RATE_LIMIT_PACKETS,
    DEFAULT_MAX_TRACKED_SENDERS,
    DEFAULT_WINDOW_S,
    RateLimiter,
)
from rmp.node_lock import NodeLock
from rmp.packet import (
    BROADCAST_DESTINATION,
    DEFAULT_TTL,
    MAX_PACKET_BYTES,
    Packet,
    PacketType,
    _b64decode,
    cbor_wire_bytes,
    faithful_wire_bytes,
    json_wire_bytes,
    ttl_proof_valid,
)
from rmp.payment import (
    create_intent,
    is_authentic_payment_intent,
    validate_payment_fields,
    validate_unicast_destination,
)
from rmp.presence import (
    DEFAULT_BEACON_INTERVAL_S,
    DEFAULT_MAX_NEIGHBORS,
    DEFAULT_MIN_BEACON_GAP_S,
    DEFAULT_NEIGHBOR_EXPIRY_S,
    Beacon,
    NeighborTable,
    is_beacon,
)
from rmp.rotation import (
    DEFAULT_MAX_REVOCATIONS,
    MAX_KEY_FRAME_TTL,
    DEFAULT_MAX_ROTATIONS,
    KeyRegistry,
    Revocation,
    RotationAnnouncement,
    is_revocation,
    is_rotation,
)
from rmp.router import MAX_SEEN_IDS, Router
from rmp.routing import (
    DEFAULT_MAX_ROUTES,
    DEFAULT_MAX_SEEN_DESTINATIONS,
    DEFAULT_ROUTE_EXPIRY_S,
    INFINITY_METRIC,
    MAX_ROUTE_UPDATE_BYTES,
    MAX_ROUTES_PER_UPDATE,
    RouteTable,
    RouteUpdate,
    decode_route_update,
    encode_route_update,
    is_route_update,
    link_cost_for_quality,
)
from rmp.store import (
    DEFAULT_MAX_AGE_SECONDS,
    DEFAULT_MAX_PACKETS,
    PacketStore,
    same_file_path,
)
from rmp.transports import (
    LOOPBACK,
    LORA,
    MAX_TCP_FRAME_BYTES,
    LoopbackTCPTransport,
    SimulatedMedium,
    TransportProfile,
)

#: How many completed fragmented packets a node remembers (to answer
#: a late duplicate fragment with a full ACK instead of starting a
#: pointless new reassembly — see `_handle_fragment`). Each entry
#: holds one SHA-256 per fragment chunk, so the table costs at most
#: 256 x 128 x 32 bytes of hashes in the worst case.
MAX_COMPLETED_FRAGMENTS = 256


#: How many distinct rotation announcements a node remembers (to
#: forward each one once — see `_handle_rotation`).
MAX_SEEN_ROTATIONS = 256

#: How many distinct revocations a node remembers (same purpose).
MAX_SEEN_REVOCATIONS = 256

#: How many fragment return paths a node remembers for routed ACKs
#: (see `_remember_breadcrumb`): (packet_id, destination) -> the
#: neighbor that delivered the completing fragment of the first
#: verified reassembly of that packet. The destination is part of
#: the key: a packet_id is only unique per origin, so the same id
#: addressed elsewhere is a different packet with a different
#: return path. Recording only a verified completion matters:
#: fragments are unauthenticated, so recording the first fragment
#: let one forged fragment naming a learned packet_id plant the
#: return path at the attacker, and every genuine ACK was then
#: unicast to a reachable wrong neighbor — the flood fallback
#: never fired and the ACK died there.
MAX_ACK_BREADCRUMBS = 256

#: How many packets this node remembers originating (see
#: `_note_sent`): an ACK signed by that packet's destination ends
#: here even when the packet was sent best-effort and has no
#: tracker entry — the node is the ACK's final recipient, so it
#: must not forward it. An ACK for the same packet_id signed by a
#: different destination is another origin's packet (an id is only
#: unique per origin) and is relayed like any other ACK. ACKs
#: arrive within seconds of the send, so 1,000 entries is ample;
#: an evicted entry only means a very late ACK is forwarded once,
#: like any relayed ACK.
MAX_SENT_PACKETS = 1_000

#: How many partial-ACK bitmaps a node remembers (see
#: `_remember_last_ack`): (packet_id, total) -> the fragment
#: indices last ACKed, so a duplicate fragment does not trigger a
#: repeat ACK. The total is part of the key: the same id with a
#: different fragment count is a different packet, and its first
#: partial ACK must not be suppressed by the other packet's.
#: The entry is dropped when the packet completes, but a packet
#: that never completes (its reassembly expires after 60 s) left
#: its entry behind forever, so incomplete packets accumulated
#: one entry each for the whole run. Past the cap the oldest
#: entry is evicted; the only cost is one repeat partial ACK if
#: that packet's fragments ever arrive again.
MAX_LAST_ACK_SENT = 256

#: How many delivered messages the inbox keeps (see `_deliver`).
#: The other tables in the node are capped — neighbors, routes,
#: seen ids, sent ids — but the inbox was not: a long field test, or
#: many fake identities each staying under the per-origin rate limit
#: (30/min), grew it without bound, and the field-test screen copies
#: it every 2 s, so memory and the copy both grew for the whole run.
#: Past the cap the oldest message is dropped and counted in
#: `inbox_dropped`, so the record can say messages were dropped
#: instead of silently showing a shorter history. The newest are
#: kept: in an emergency the latest SOS matters most, and
#: `on_message` still fires for every delivery, so an application
#: that persists messages loses nothing.
MAX_INBOX_MESSAGES = 1_000

#: How many encoded bytes the inbox keeps in total (see
#: `_deliver`). The count cap alone still allows 1,000 packets of
#: up to 1 MB each — about a gigabyte of delivered messages — so
#: this byte cap bounds the memory the inbox can hold. Past the
#: cap the oldest message is evicted and counted in
#: `inbox_dropped`, exactly as for the count cap, and
#: `on_message` still fires for every delivery, so an application
#: that persists messages loses nothing. The just-delivered newest
#: message is always kept, even if it alone exceeds a tiny
#: configured byte cap.
MAX_INBOX_BYTES = 8_000_000

#: How many delivered payment intents a node remembers by
#: (payer, intent_id) so the same signed intent rewrapped in a new
#: packet (new packet_id, evading packet dedup) is not delivered to
#: the inbox/application twice (SPEC section 8). Past the cap the
#: oldest key is forgotten (FIFO); a restart also forgets — the
#: external settlement queue's intent_id dedup remains the authority
#: against settling twice.
MAX_DELIVERED_PAYMENT_INTENTS = 10_000

#: How many neighbors learned from packets alone a node remembers
#: (see `_note_neighbor`). A beacon neighbor is bounded by the
#: presence table (256) and expires after 90 s of silence, but a
#: neighbor learned only because it handed this node a packet was
#: in neither table: it never expired and nothing capped it, so
#: every distinct sender that ever spoke — a peer that walked out
#: of range hours ago, or many fake identities each sending one
#: valid packet — stayed a "current neighbor" for the whole run.
#: That stale set is what the queued-send retry and (on Android)
#: the reached-neighbors approximation read, so a packet for a
#: long-gone peer could count as handed to a neighbor and leave
#: the store-and-forward queue without reaching anyone. Packet-
#: heard neighbors now expire on the same silence horizon as
#: beacon neighbors, and past this cap the longest-silent one is
#: forgotten first (its next packet simply re-teaches it, with the
#: usual new-neighbor retry).
MAX_HEARD_NEIGHBORS = 256

#: How many learned X25519 contact keys a node remembers (see
#: `_remember_contact_key`). A beacon neighbor's key expires with the
#: neighbor, but a rotation announcement is flooded and carries the
#: new key for a node that may never have been a neighbor here — and
#: that key was in no expiry and nothing capped it, so every distinct
#: identity that ever rotated (or many fake identities rotating once
#: each) left one entry for the whole run, even after the rotation
#: registry itself evicted the rotation. Past this cap (the rotation
#: registry's own size) the least recently learned-or-used key that
#: does not belong to a current beacon neighbor is forgotten first,
#: so a flood of rotation-only keys cannot evict a neighbor in range
#: and silently downgrade its messages to plaintext; a forgotten
#: distant key is re-learned from that node's next beacon in range.
MAX_CONTACT_KEYS = 1_024

#: Default global budget for attacker-triggerable control frames
#: (generated ACKs, forwarded ACKs, forwarded rotations and
#: forwarded revocations) per `DEFAULT_CONTROL_FRAME_WINDOW_S`.
#: One maximum-size fragmented packet (128 fragments) legitimately
#: draws up to 128 partial ACKs at its destination, so 256 allows
#: two such packets per minute while capping attacker-triggered
#: control emissions at about 4.3 per second. Frames this node
#: originates on its own decision (its own rotation/revocation,
#: beacons, the periodic full-table route advertisement, packets
#: and fragments) are not charged here. Triggered route updates
#: are NOT in that class -- a current neighbor alternating a
#: destination between a finite metric and a retraction qualifies
#: for one every time -- so they carry their own separate budget
#: below, never this one: sharing it would let a route flip-flop
#: burn the window and then suppress ACKs and rotation/revocation
#: forwarding, a worse failure than the flood itself.
DEFAULT_CONTROL_FRAME_BUDGET = 256

#: Default sliding window, in seconds, for the control-frame
#: budget above. The triggered-route budget below runs on the
#: same window (the `control_frame_window_s` node option): one
#: emission-window duration to tune, two isolated budgets.
DEFAULT_CONTROL_FRAME_WINDOW_S = 60.0

#: Default budget for triggered route-update frames per sliding
#: window (see `_advertise_entries` with `triggered=True`): the
#: updates a table change draws at once -- a new route, a
#: retraction learned from a neighbor, the retractions for a
#: neighbor that expired -- as opposed to the periodic full-table
#: advertisement, which stays exempt as this node's own decision
#: and the safety net for anything suppression held back. A
#: current neighbor can draw triggered updates at whatever rate
#: it can transmit (measured in simulation: 1000 signed frames
#: alternating one destination finite/infinite drew 1000 triggered
#: emissions here and 1000 more downstream, none charged), and the
#: per-origin packet rate limiter never sees them: a route update
#: is a link frame, not a packet. 256 frames a minute covers
#: legitimate convergence (joining a 200-node mesh is roughly
#: 100-165 triggered frames in the first minute, by simulation
#: inference) while capping the aggregate; a full 1024-route table
#: converging at once is throttled to this rate and the rest rides
#: the 30 s periodic -- delay, not loss, for live routes. The
#: local table is ALWAYS applied; only the emission is suppressed,
#: and a suppressed retraction is not repaired by the periodic
#: (it carries live routes only), so a stale downstream copy can
#: live until its own expiry (90 s by default).
DEFAULT_TRIGGERED_ROUTE_BUDGET = 256

#: Triggered route emissions one destination may draw per sliding
#: window (fixed, not a node option). This is what stops the
#: flip-flop shape itself: an aggregate budget alone lets one
#: alternating destination spend the whole window and starve every
#: legitimate update behind it. Four preserves a genuine
#: new -> retract -> new -> retract inside one window, frozen clock
#: included, and turns the measured 1000-frame alternation into 4
#: emissions here and at most 4 downstream, leaving the aggregate
#: budget for everyone else. Only destinations actually emitted
#: are recorded, so the map is bounded by construction (at most
#: MAX_ROUTES_PER_UPDATE destinations per budgeted frame).
MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION = 4

#: How many node_ids a node remembers having heard from directly
#: over TCP (see `_on_tcp_receive`): the set the store-and-forward
#: heuristic reads to count a destination "reached via TCP" (SPEC,
#: section 6.4). Only a genuine, unrelayed packet teaches an entry
#: — the origin used to be recorded before any verification, so a
#: forged packet naming any victim taught it, a later send to that
#: victim counted as reached the moment one TCP peer accepted the
#: frame, and the packet left store-and-forward without reaching
#: anyone; the forged origin was also recorded as a neighbor, and
#: nothing capped the set. Past this cap the least recently heard
#: id is forgotten first; the only cost is that a send to it is
#: queued for retry instead of counted reached, until it speaks
#: over TCP again.
MAX_TCP_KNOWN_IDS = 1_024

#: Relay fragment repair (SPEC section 6.6). A relay's partial is
#: deleted the moment reassembly completes, and the reliable sender
#: resends only the fragments the destination's signed partial ACK
#: says are missing -- so a fragment lost DOWNSTREAM of a relay used
#: to be unrecoverable: the resend could never reassemble the packet
#: at the relay again, and a full resend died in the router's
#: deduplication. The relay now keeps the verified packet it relayed
#: in a small repair cache. The signed partial/reset ACK passing
#: back through is the evidence of what the destination lacks (a
#: partial ACK alone cannot be the trigger: ACKs arrive during the
#: downstream burst, when "missing" still means "not yet arrived",
#: and no new ACK comes after it); the sender's resend of a missing
#: fragment is the timing (a late duplicate alone cannot be the
#: trigger either: duplicate same-version copies are normal in a
#: flood, and re-emitting on each would multiply traffic with no
#: evidence anything was lost). Repair bytes are rebuilt from the
#: cached verified packet, never from the air, and only for a
#: fragment whose chunk hash matches the cache -- a forged chunk
#: draws nothing. Bounds: at most 32 packets (one is at most
#: 128 x 118 = 15,104 encoded bytes, so the byte cap below is the
#: same bound said in bytes), 120 s from completion, at most 4
#: repairs per fragment (the default sender resends twice; this
#: covers a 4-5 attempt sender), every repair charged to the
#: control-frame budget. No time cooldown: retry spacing is a
#: deployment parameter (0.2 s by default in simulation, seconds
#: on real LoRa hops), so a fixed cooldown would either block
#: honest retries or mean nothing; the cap, the budget and the
#: signed-evidence gate are the bound. Honest limits: if every
#: downstream fragment was lost no ACK exists and nothing fires;
#: an expired or evicted entry (FIFO -- a flood of valid signed
#: packets from many origins can push entries out) leaves the
#: resend to die in deduplication, as before; and the destination's
#: own partial expires after 60 s, which bounds the useful window
#: further. Broadcasts are never cached: no one ACKs them.
MAX_RELAY_REPAIR_PACKETS = 32
MAX_RELAY_REPAIR_BYTES = 512_000
RELAY_REPAIR_TTL_S = 120.0
MAX_RELAY_REPAIRS_PER_FRAGMENT = 4


@dataclass
class _RelayRepairEntry:
    """One verified fragmented unicast packet this node relayed,
    kept briefly so a fragment lost downstream can be repaired
    (see MAX_RELAY_REPAIR_PACKETS). `packet` is the received
    version; the downstream twin of a fragment is rebuilt from
    ``packet.forwarded()`` exactly as the router transmitted it.
    `missing` is the last signed statement heard from the
    destination (empty until a partial/reset ACK passes through);
    `repairs` counts re-emissions per fragment index."""

    packet: Packet
    total: int
    chunk_hashes: tuple[bytes, ...]
    encoded_bytes: int
    created_at: float
    missing: set[int]
    repairs: dict[int, int]


def _cbor_once(packet: Packet, cache: list | None) -> bytes | None:
    """`cbor_wire_bytes(packet)`, at most once per transmission.

    `cache` is the one-element list `_transmit` shares across its
    profiles and TCP (empty until first needed, then the spelling
    or None): judging a near-cap packet's CBOR -- encode, decode,
    two canonical forms -- once per profile multiplied a hostile
    packet's cost by the radios present, for byte-identical
    answers. None as the cache itself means no sharing (the relay
    repair path, one profile at a time)."""
    if cache is None:
        return cbor_wire_bytes(packet)
    if not cache:
        cache.append(cbor_wire_bytes(packet))
    return cache[0]


def _encode_for_profile(
    packet: Packet, profile, json_raw: bytes | None,
    cbor_cache: list | None = None,
) -> bytes | None:
    """The wire bytes for `packet` on one transport profile, or
    None when the packet cannot be encoded for it.

    LoRa always gets CBOR (its 200-byte frame is what CBOR exists
    for). Other transports keep JSON when it fits their cap, and
    fall back to CBOR when JSON does not fit but CBOR does — an
    encrypted unicast is ~648 bytes as JSON (over BLE's 512-byte
    cap) and ~245 as CBOR, so without the fallback it could never
    ride BLE. When neither fits, CBOR is returned anyway: it is the
    smaller refusal, and on LoRa it is what fragmentation splits.

    Encoding a received packet can fail even when its signature
    verifies: transcoding JSON to CBOR base64-decodes an encrypted
    TEXT envelope (junk there raises), converts the timestamp, and
    re-encodes payload values the CBOR encoder may refuse. Worse,
    it can SUCCEED lossily -- a payload extra field dropped, a
    ``Z`` timestamp respelled -- producing a frame whose
    signature no receiver can verify, while the link layer still
    reports the destination reached (see `cbor_wire_bytes` in
    rmp/packet.py). Both are properties of the packet, not a crash
    for the transport callback that delivered it and never a
    frame worth emitting: the caller skips this profile, tries
    the others, and the router stores the packet when nobody was
    reached, exactly as for an unreachable destination -- a
    packet LoRa cannot spell may still leave over Wi-Fi or a TCP
    peer that appears later, so it is queued, not discarded.
    `json_raw` is None when the packet has no JSON spelling a
    receiver can accept (a non-finite float, a frame past the
    receiver cap); CBOR is then tried on every profile, since
    receivers auto-detect the encoding. A CBOR frame past the
    receiver cap is no spelling either, however wide the profile
    claims to be, so an oversized packet is skipped here instead
    of counting a destination reached that dropped it at the door.
    """
    if profile.name == LORA.name:
        return _cbor_once(packet, cbor_cache)
    if json_raw is not None and len(json_raw) <= profile.max_payload_bytes:
        return json_raw
    return _cbor_once(packet, cbor_cache)


def _encode_for_tcp(
    packet: Packet, json_raw: bytes | None, cbor_cache: list | None = None
) -> bytes | None:
    """The wire bytes for `packet` on the real loopback TCP
    transport, or None when no encoding of it can be received.

    The same fallback `_encode_for_profile` gives the simulated
    profiles, which real TCP used to miss: it sent the JSON form
    or nothing, while the TCP receiver drops a frame past
    MAX_TCP_FRAME_BYTES at its header and `receive` drops a packet
    past MAX_PACKET_BYTES. A packet within the cap as CBOR but
    past it as JSON -- exactly what the send-size caps below admit
    at their boundary -- was therefore lost on the wire, and the
    socket write could still succeed, so the destination counted
    as reached and the packet left store-and-forward without
    arriving anywhere. A packet JSON cannot spell at all
    (`json_raw` is None) never rode TCP either.

    JSON stays when it fits, so the ordinary path is unchanged;
    otherwise CBOR rides when it fits -- the receiver auto-detects
    the encoding by the first byte (`Packet.from_bytes`, which
    both `_on_tcp_receive` and `receive` go through), and the
    signature verifies in both. When neither fits, or CBOR cannot
    be produced, None: the caller sends nothing over TCP and
    counts nobody reached there, so the router stores the packet
    like any whose destination was not reached, instead of a
    doomed frame reporting success. The cap is the smaller of the
    frame cap and the receiver cap (both 1,000,000 today), because
    a frame either one drops is a frame not worth sending."""
    cap = min(MAX_TCP_FRAME_BYTES, MAX_PACKET_BYTES)
    if json_raw is not None and len(json_raw) <= cap:
        return json_raw
    # A faithful spelling only (`cbor_wire_bytes`): a lossy CBOR
    # transcode over a socket counted the peer reached exactly as
    # it did on a simulated profile.
    cbor = _cbor_once(packet, cbor_cache)
    return cbor if cbor is not None and len(cbor) <= cap else None


# Send-size caps on originated packets. The decision is to refuse
# with a clear error, never to truncate (that would silently corrupt
# the message) and never to accept and then drop or store (silent
# loss, and an undeliverable packet polluting store-and-forward).
# For a packet this node builds, both caps are on the ENCODED CBOR
# packet, the compact encoding: the JSON form of these packets is
# never smaller (field names, hex, base64), CBOR carries them whole
# by construction, and every transport falls back to CBOR when JSON
# does not fit -- the simulated profiles in `_encode_for_profile`,
# real loopback TCP in `_encode_for_tcp` -- so the CBOR size is
# the size that decides whether anyone can receive the packet at
# all. A hand-built packet (`send_reliable`) is judged on its
# faithful spelling instead, which may be the JSON form when CBOR
# would drop signed content.
#
# * General originated packets: at most MAX_PACKET_BYTES (1,000,000)
#   bytes of CBOR, exactly the SPEC 2.2 receiver cap (and the Wi-Fi
#   Direct/loopback max_payload). A packet past it can never be
#   received by anyone. The cap is profile-independent -- a default
#   node has no profiles and still stores what it originates -- so
#   it states deliverability in the protocol, not the radios this
#   node happens to have today.
# * The reliable fragmented LoRa path: at most
#   MAX_FRAGMENTED_PACKET_BYTES (15,104 = 128 fragments x 118
#   payload bytes, SPEC 6.5). `fragment_bytes` already refused
#   past that, but only after the packet was encrypted, signed and
#   copied; the send APIs now refuse earlier, with the size and
#   the cap named.
#
# Two stages, so a giant input is cheap to refuse and a borderline
# one is judged exactly: a lower-bound pre-check on the caller's
# own strings before encrypting, copying or signing anything
# (`_refuse_user_text_over_cap`), then the real encoded length in
# the common packet-creation path, measured before signing with a
# placeholder signature of the real one's length
# (`Node._create_packet`). A refusal stores nothing and marks
# nothing seen or sent.

def _send_cap_reason(cap: int) -> str:
    """Why `cap` is the cap, for the refusal a sender reads."""
    if cap == MAX_FRAGMENTED_PACKET_BYTES:
        return " (128 LoRa fragments carry no more)"
    return " (no receiver accepts a larger packet)"


def _refuse_user_text_over_cap(cap: int, *values: object) -> None:
    """Cheap first stage of the send-size cap: refuse when the
    caller's own strings alone already pass `cap`.

    ``len(str)`` counts code points, and a string's UTF-8 encoding
    is never shorter than that; an encrypted text is no smaller
    either (the ciphertext is the UTF-8 bytes plus the
    authentication tag). The sum over the strings a packet carries
    is therefore a true lower bound on its encoded size, before
    headers and signature add anything -- so a sum past the cap
    proves the packet unsendable without encrypting, copying or
    signing any of it, and a sum within the cap proves nothing
    (the exact encoded check in ``Node._create_packet`` decides).
    Non-strings count nothing here: whatever they are, the exact
    check measures the packet they actually make. Raises
    ValueError naming the lower bound as such, never as the exact
    size it is not."""
    lower_bound = sum(
        len(value) for value in values if isinstance(value, str)
    )
    if lower_bound > cap:
        raise ValueError(
            f"message too large to send: at least {lower_bound} bytes "
            f"encoded, over the {cap}-byte cap"
            f"{_send_cap_reason(cap)}; nothing was sent or stored -- "
            "shorten it"
        )


def _refuse_encoded_over_cap(encoded_bytes: int, cap: int) -> None:
    """Exact second stage of the send-size cap: refuse an encoded
    packet -- CBOR for one this node built, the faithful spelling
    for a hand-built one -- past `cap`, naming its real encoded
    size and the cap. Exactly at the cap is accepted."""
    if encoded_bytes > cap:
        raise ValueError(
            f"message too large to send: {encoded_bytes} bytes "
            f"encoded, over the {cap}-byte cap"
            f"{_send_cap_reason(cap)}; nothing was sent or stored -- "
            "shorten it"
        )


# Canonical packet fields and payload schema (adversarial findings
# F1/F2): a valid signature proves WHO signed a packet, not that
# its fields mean anything. Without this gate a signed packet with
# a non-canonical id/timestamp/destination, a type/destination
# mismatch (a unicast SOS, a broadcast TEXT), or a payload whose
# fields have the wrong types or out-of-range values was delivered
# to the application, relayed and stored like a genuine message —
# and remembered by deduplication, so it could also block a later
# genuine packet reusing its id. The check runs in
# `_handle_packet`, before the router (dedup, rate limit,
# delivery, relay, store), so a malformed packet is simply
# "invalid": not delivered, not stored, not relayed, not
# remembered. It mirrors what the send APIs create — including
# the bare ``{"text": ...}`` TEXT payload older senders/tests use
# alongside ``{"encrypted": False, "text": ...}`` — and the
# payment bounds `validate_payment_fields` enforces at creation.
_PACKET_ID_PATTERN = re.compile(r"[0-9a-f]{32}")
_NODE_ID_PATTERN = re.compile(r"[0-9a-f]{64}")
# ISO 8601 UTC with a "T" separator: the spellings the four
# implementations produce (``+00:00`` from Python/Rust/Kotlin,
# ``Z`` from JavaScript), with or without fractional seconds.
# A naive timestamp or a non-zero offset is not UTC, however
# parseable; the calendar validity (February 30th) is checked by
# parsing below.
_TIMESTAMP_PATTERN = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|\+00:00|\+0000|\+00)"
)

_ENVELOPE_FIELDS = ("ephemeral_pubkey", "nonce", "ciphertext")


def _coordinate_in_range(value: object, low: float, high: float) -> bool:
    """A finite WGS84 coordinate: an int/float (never a bool, which
    is an int subclass but not a coordinate) inside [low, high].
    The range comparison runs before `math.isfinite` so a huge
    JSON integer is refused by comparison, not by the
    OverflowError converting it to float."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and low <= value <= high
        and math.isfinite(value)
    )


def _payload_schema_valid(packet: Packet) -> bool:
    """The payload shape for `packet.type` (see the block comment
    above). Extra fields are tolerated — a newer sender may add
    some — but the fields this version reads must have the types
    and ranges the send APIs produce. ACK is the reserved packet
    type (SPEC section 2): no API creates one, so only its
    unicast destination is checked (in `_packet_schema_valid`)."""
    payload = packet.payload
    if not isinstance(payload, dict):
        return False
    if packet.type is PacketType.TEXT:
        encrypted = payload.get("encrypted", False)
        if type(encrypted) is not bool:
            return False
        if encrypted:
            # The envelope XOR plaintext: an encrypted packet
            # carrying readable text as well is ambiguous about
            # which one the recipient should trust.
            return "text" not in payload and all(
                isinstance(payload.get(field), str)
                for field in _ENVELOPE_FIELDS
            )
        return isinstance(payload.get("text"), str) and not any(
            field in payload for field in _ENVELOPE_FIELDS
        )
    if packet.type is PacketType.SOS:
        if not isinstance(payload.get("text"), str):
            return False
        has_latitude = "latitude" in payload
        has_longitude = "longitude" in payload
        if has_latitude != has_longitude:
            return False
        return not has_latitude or (
            _coordinate_in_range(payload["latitude"], -90.0, 90.0)
            and _coordinate_in_range(payload["longitude"], -180.0, 180.0)
        )
    if packet.type is PacketType.LOCATION:
        return (
            _coordinate_in_range(payload.get("latitude"), -90.0, 90.0)
            and _coordinate_in_range(payload.get("longitude"), -180.0, 180.0)
            and isinstance(payload.get("note", ""), str)
        )
    if packet.type is PacketType.BROADCAST:
        return isinstance(payload.get("text"), str) and type(
            payload.get("official", False)
        ) is bool
    if packet.type is PacketType.PAYMENT_INTENT:
        intent = payload.get("intent")
        if not isinstance(intent, dict):
            return False
        try:
            # The creation bounds exactly: amount an int in
            # 1..10^15, currency [A-Z0-9]{3,8}, memo at most
            # 1000 UTF-8 bytes. The intent's own signature,
            # payer/payee and expiry stay the delivery gate's
            # business (`is_authentic_payment_intent`).
            validate_payment_fields(
                intent.get("amount"),
                intent.get("currency"),
                intent.get("memo", ""),
            )
        except ValueError:
            return False
        return True
    return packet.type is PacketType.ACK


def _packet_schema_valid(packet: Packet) -> bool:
    """Canonical packet fields, type/destination consistency and
    payload schema for a received packet (see the block comment
    above)."""
    if not isinstance(packet.packet_id, str) or not (
        _PACKET_ID_PATTERN.fullmatch(packet.packet_id)
    ):
        return False
    if not ttl_proof_valid(packet.packet_id, packet.ttl, packet.ttl_proof):
        # The hash-chain proof is part of the schema gate: an
        # unauthenticated TTL (a captured copy inflated past what its
        # proof can show, or a TTL outside 0..5) is "invalid" before
        # dedup, delivery, relay, store, neighbor learning and the
        # rate-limit budget — and is not remembered, so the genuine
        # copy behind it still relays. The wire decoders reject this
        # too; this gate covers packets built in-process.
        return False
    if not isinstance(packet.origin, str) or not (
        _NODE_ID_PATTERN.fullmatch(packet.origin)
    ):
        return False
    if packet.destination != BROADCAST_DESTINATION and not (
        isinstance(packet.destination, str)
        and _NODE_ID_PATTERN.fullmatch(packet.destination)
    ):
        return False
    if packet.type in (PacketType.SOS, PacketType.BROADCAST):
        if packet.destination != BROADCAST_DESTINATION:
            return False
    elif packet.destination == BROADCAST_DESTINATION:
        # TEXT, LOCATION, PAYMENT_INTENT (and the reserved ACK)
        # are unicast; a broadcast copy would be delivered to
        # every node as if addressed to it.
        return False
    if not isinstance(packet.timestamp, str) or not (
        _TIMESTAMP_PATTERN.fullmatch(packet.timestamp)
    ):
        return False
    try:
        datetime.fromisoformat(packet.timestamp)
    except ValueError:
        return False
    return _payload_schema_valid(packet)


#: How far in the future a received packet's signed timestamp may
#: be (the same 300 s clock-skew bound as the beacon and rotation
#: guards). A packet dated further ahead than this is "invalid".
#: There is deliberately no lower bound: store-and-forward is
#: legitimate, so a packet signed days ago and carried here since
#: is still delivered — only a timestamp that cannot have happened
#: yet is refused.
MAX_PACKET_FUTURE_SKEW_S = 300.0


def _packet_timestamp_too_far_future(packet: Packet) -> bool:
    """True when `packet`'s signed timestamp is strictly more than
    ``MAX_PACKET_FUTURE_SKEW_S`` ahead of this node's clock (exactly
    at the bound is accepted, mirroring the beacon/rotation guard).
    The caller runs `_packet_schema_valid` first, so the timestamp
    is a parseable ISO 8601 UTC string. Datetimes are compared
    directly, never via epoch seconds, so a year-9999 timestamp is
    simply far in the future instead of an overflow."""
    signed_at = datetime.fromisoformat(packet.timestamp)
    return signed_at > datetime.now(timezone.utc) + timedelta(
        seconds=MAX_PACKET_FUTURE_SKEW_S
    )


def _packet_timestamp_fresh(packet: Packet) -> bool:
    """True when the packet's signed timestamp is within
    ``MAX_PACKET_FUTURE_SKEW_S`` of this node's clock, in either
    direction (age at most 300 s, and not more than 300 s in the
    future).

    Direct-sender learning over TCP requires this on top of a full
    TTL: a captured unrelayed packet replayed later still proves its
    origin signed it once, not that the origin is on this connection
    now — without the freshness bound, replaying an old TTL-5 packet
    taught the heard-via-TCP set and the neighbor table. An
    unparseable timestamp is not fresh (the packet itself is then
    judged by the schema gate in `receive`)."""
    try:
        signed_at = datetime.fromisoformat(packet.timestamp)
    except (TypeError, ValueError):
        return False
    if signed_at.tzinfo is None:
        return False
    age = datetime.now(timezone.utc) - signed_at
    return -timedelta(seconds=MAX_PACKET_FUTURE_SKEW_S) <= age <= timedelta(
        seconds=MAX_PACKET_FUTURE_SKEW_S
    )


@dataclass(frozen=True)
class PendingEntry:
    """One store-and-forward queue entry, as `Node.pending`
    snapshots it. `relay` distinguishes a packet this node
    originated (retried at its stored TTL) from one it was
    relaying (retried with one hop spent, as it would have gone
    out); it is derived from the packet's origin, not stored — a
    packet whose origin is this node (current id or a retired
    alias) was originated here (mirrors the Rust node's
    `PendingEntry` and the JavaScript node's `pending`)."""

    packet: Packet
    relay: bool


class Node:
    """A node in the mesh network."""

    def __init__(
        self,
        identity: Identity,
        medium: SimulatedMedium | None = None,
        profiles: list[TransportProfile] | None = None,
        store: PacketStore | None = None,
        on_message: Callable[[Packet], None] | None = None,
        presence: NeighborTable | None = None,
        rate_limiter: RateLimiter | None = None,
        key_registry: KeyRegistry | None = None,
        route_table: RouteTable | None = None,
        identity_path: str | None = None,
        max_inbox_messages: int = MAX_INBOX_MESSAGES,
        max_inbox_bytes: int = MAX_INBOX_BYTES,
        max_last_ack_sent: int = MAX_LAST_ACK_SENT,
        max_completed_fragments: int = MAX_COMPLETED_FRAGMENTS,
        max_seen_rotations: int = MAX_SEEN_ROTATIONS,
        max_seen_revocations: int = MAX_SEEN_REVOCATIONS,
        max_ack_breadcrumbs: int = MAX_ACK_BREADCRUMBS,
        max_sent_packets: int = MAX_SENT_PACKETS,
        max_seen_acks: int = MAX_SEEN_ACKS,
        max_tracked_packets: int = MAX_TRACKED_PACKETS,
        max_seen_packets: int = MAX_SEEN_IDS,
        max_heard_neighbors: int = MAX_HEARD_NEIGHBORS,
        max_contact_keys: int = MAX_CONTACT_KEYS,
        max_tcp_known_ids: int = MAX_TCP_KNOWN_IDS,
        max_neighbors: int | None = None,
        neighbor_expiry_s: float | None = None,
        min_beacon_gap_s: float | None = None,
        max_routes: int | None = None,
        max_seen_destinations: int | None = None,
        route_expiry_s: float | None = None,
        max_rotations: int | None = None,
        max_revocations: int | None = None,
        max_pending: int | None = None,
        store_max_age_seconds: int | None = None,
        trusted_official_keys: Iterable[bytes] | None = None,
        rate_limit_packets: int | None = None,
        rate_limit_window_s: float | None = None,
        rate_limit_block_s: float | None = None,
        rate_limit_max_tracked_origins: int | None = None,
        reassembly_max_concurrent: int | None = None,
        reassembly_max_total_bytes: int | None = None,
        reassembly_timeout_s: float | None = None,
        control_frame_budget: int = DEFAULT_CONTROL_FRAME_BUDGET,
        control_frame_window_s: float = DEFAULT_CONTROL_FRAME_WINDOW_S,
        triggered_route_budget: int = DEFAULT_TRIGGERED_ROUTE_BUDGET,
    ):
        if max_inbox_messages < 1:
            raise ValueError(
                f"max_inbox_messages must be >= 1, got {max_inbox_messages}"
            )
        if max_inbox_bytes < 1:
            raise ValueError(
                f"max_inbox_bytes must be >= 1, got {max_inbox_bytes}"
            )
        if max_last_ack_sent < 1:
            raise ValueError(
                f"max_last_ack_sent must be >= 1, got {max_last_ack_sent}"
            )
        # The dedup/remember table caps as node options (mirrors
        # the camelCase options in the JavaScript and Kotlin
        # nodes and the NodeOptions fields in the Rust node): a
        # small-memory deployment can shrink them, and a test can
        # reach eviction without flooding hundreds of entries.
        for _name, _cap in (
            ("max_completed_fragments", max_completed_fragments),
            ("max_seen_rotations", max_seen_rotations),
            ("max_seen_revocations", max_seen_revocations),
            ("max_ack_breadcrumbs", max_ack_breadcrumbs),
            ("max_sent_packets", max_sent_packets),
            ("max_seen_acks", max_seen_acks),
            ("max_tracked_packets", max_tracked_packets),
            ("max_seen_packets", max_seen_packets),
        ):
            if _cap < 1:
                raise ValueError(f"{_name} must be >= 1, got {_cap}")
        if max_heard_neighbors < 1:
            raise ValueError(
                f"max_heard_neighbors must be >= 1, got {max_heard_neighbors}"
            )
        if max_contact_keys < 1:
            raise ValueError(
                f"max_contact_keys must be >= 1, got {max_contact_keys}"
            )
        if max_tcp_known_ids < 1:
            raise ValueError(
                f"max_tcp_known_ids must be >= 1, got {max_tcp_known_ids}"
            )
        # The beacon-neighbor table cap, expiry and minimum
        # accepted-beacon gap as node options (mirrors
        # `maxNeighbors`/`neighborExpiryMs`/`minBeaconGapMs` in
        # the JavaScript and Kotlin nodes and
        # `NodeOptions.max_neighbors`/`neighbor_expiry_ms`/
        # `min_beacon_gap_ms` in the Rust node): a deployment can
        # shrink the cap, tune how long a neighbor survives
        # silence, or tune the beacon rate limit (0 disables it)
        # without building a whole NeighborTable just to set
        # three numbers. With an injected table these belong on
        # that table, so passing both is refused instead of one
        # silently winning (the JavaScript node's
        # store/maxPending rule).
        if max_neighbors is not None and max_neighbors < 1:
            raise ValueError(
                f"max_neighbors must be >= 1, got {max_neighbors}"
            )
        if neighbor_expiry_s is not None and (
            isinstance(neighbor_expiry_s, bool)
            or not isinstance(neighbor_expiry_s, (int, float))
            or not neighbor_expiry_s > 0
        ):
            raise ValueError(
                "neighbor_expiry_s must be > 0, "
                f"got {neighbor_expiry_s!r}"
            )
        if min_beacon_gap_s is not None and (
            isinstance(min_beacon_gap_s, bool)
            or not isinstance(min_beacon_gap_s, (int, float))
            or not min_beacon_gap_s >= 0
        ):
            raise ValueError(
                "min_beacon_gap_s must be >= 0, "
                f"got {min_beacon_gap_s!r}"
            )
        if presence is not None and (
            max_neighbors is not None
            or neighbor_expiry_s is not None
            or min_beacon_gap_s is not None
        ):
            raise ValueError(
                "max_neighbors/neighbor_expiry_s/min_beacon_gap_s "
                "belong on the NeighborTable passed as presence"
            )
        # The route-table caps and expiry as node options
        # (mirrors `maxRoutes`/`maxSeenDestinations`/
        # `routeExpiryMs` in the JavaScript node,
        # `maxRoutes`/`maxSeenDestinations`/`routeExpiryMs` in
        # the Kotlin node and `NodeOptions.max_routes`/
        # `max_seen_destinations`/`route_expiry_ms` in the Rust
        # node): a deployment can shrink the caps or tune how
        # long a route lives without a refresh without building
        # a whole RouteTable just to set three numbers. With an
        # injected table the caps and expiry belong on that
        # table, so passing both is refused instead of one
        # silently winning (the `max_neighbors` rule above).
        if max_routes is not None and max_routes < 1:
            raise ValueError(
                f"max_routes must be >= 1, got {max_routes}"
            )
        if max_seen_destinations is not None and max_seen_destinations < 1:
            raise ValueError(
                "max_seen_destinations must be >= 1, "
                f"got {max_seen_destinations}"
            )
        if route_expiry_s is not None and (
            isinstance(route_expiry_s, bool)
            or not isinstance(route_expiry_s, (int, float))
            or not route_expiry_s > 0
        ):
            raise ValueError(
                f"route_expiry_s must be > 0, got {route_expiry_s!r}"
            )
        if route_table is not None and (
            max_routes is not None
            or max_seen_destinations is not None
            or route_expiry_s is not None
        ):
            raise ValueError(
                "max_routes/max_seen_destinations/route_expiry_s "
                "belong on the RouteTable passed as route_table"
            )
        # The key-registry table caps as node options (mirrors
        # `maxRotations`/`maxRevocations` in the JavaScript and
        # Kotlin nodes and `NodeOptions.max_rotations`/
        # `max_revocations` in the Rust node): a small-memory
        # deployment can shrink them without building a whole
        # KeyRegistry just to set two numbers. With an injected
        # registry the caps belong on that registry, so passing
        # both is refused instead of one silently winning (the
        # `max_neighbors` rule above).
        if max_rotations is not None and max_rotations < 1:
            raise ValueError(
                f"max_rotations must be >= 1, got {max_rotations}"
            )
        if max_revocations is not None and max_revocations < 1:
            raise ValueError(
                f"max_revocations must be >= 1, got {max_revocations}"
            )
        if key_registry is not None and (
            max_rotations is not None or max_revocations is not None
        ):
            raise ValueError(
                "max_rotations/max_revocations belong on the "
                "KeyRegistry passed as key_registry"
            )
        # The store-and-forward queue cap and expiry as node
        # options (mirrors `maxPending`/`storeMaxAgeSeconds` in
        # the JavaScript node and `NodeOptions.max_pending`/
        # `store_max_age_seconds` in the Rust node): a
        # small-memory deployment can shrink them without
        # building a whole PacketStore just to set two numbers.
        # With an injected store the cap and expiry belong on
        # that store, so passing both is refused instead of one
        # silently winning (the `max_neighbors` rule above).
        if max_pending is not None and max_pending < 1:
            raise ValueError(
                f"max_pending must be >= 1, got {max_pending}"
            )
        if store_max_age_seconds is not None and store_max_age_seconds <= 0:
            raise ValueError(
                "store_max_age_seconds must be > 0, "
                f"got {store_max_age_seconds}"
            )
        if store is not None and (
            max_pending is not None or store_max_age_seconds is not None
        ):
            raise ValueError(
                "max_pending/store_max_age_seconds belong on the "
                "PacketStore passed as store"
            )
        # The per-origin rate-limiter parameters as node options
        # (mirrors `rateLimitPackets`/`rateLimitWindowMs`/
        # `rateLimitBlockMs`/`rateLimitMaxTrackedOrigins` in the
        # JavaScript node and the `NodeOptions.rate_limit_*`
        # fields in the Rust node; Python takes seconds, as the
        # limiter itself does): a deployment can tune the DoS
        # budget without building a whole RateLimiter just to set
        # four numbers. With an injected limiter the parameters
        # belong on that limiter, so passing both is refused
        # instead of one silently winning (the `max_neighbors`
        # rule above). Validation mirrors `rmp/limits.py`: a
        # budget and a tracked-origin cap of at least 1, a window
        # above 0, and a block of 0 allowed (drop without block).
        if rate_limit_packets is not None and (
            isinstance(rate_limit_packets, bool)
            or not isinstance(rate_limit_packets, int)
            or rate_limit_packets < 1
        ):
            raise ValueError(
                "rate_limit_packets must be >= 1, "
                f"got {rate_limit_packets!r}"
            )
        if rate_limit_window_s is not None and (
            isinstance(rate_limit_window_s, bool)
            or not isinstance(rate_limit_window_s, (int, float))
            or not rate_limit_window_s > 0
        ):
            raise ValueError(
                "rate_limit_window_s must be > 0, "
                f"got {rate_limit_window_s!r}"
            )
        if rate_limit_block_s is not None and (
            isinstance(rate_limit_block_s, bool)
            or not isinstance(rate_limit_block_s, (int, float))
            or not rate_limit_block_s >= 0
        ):
            raise ValueError(
                "rate_limit_block_s must be >= 0, "
                f"got {rate_limit_block_s!r}"
            )
        if rate_limit_max_tracked_origins is not None and (
            isinstance(rate_limit_max_tracked_origins, bool)
            or not isinstance(rate_limit_max_tracked_origins, int)
            or rate_limit_max_tracked_origins < 1
        ):
            raise ValueError(
                "rate_limit_max_tracked_origins must be >= 1, "
                f"got {rate_limit_max_tracked_origins!r}"
            )
        if rate_limiter is not None and (
            rate_limit_packets is not None
            or rate_limit_window_s is not None
            or rate_limit_block_s is not None
            or rate_limit_max_tracked_origins is not None
        ):
            raise ValueError(
                "rate_limit_packets/rate_limit_window_s/"
                "rate_limit_block_s/rate_limit_max_tracked_origins "
                "belong on the RateLimiter passed as rate_limiter"
            )
        # The fragment-reassembly DoS limits as node options
        # (mirrors `reassemblyMaxConcurrent`/
        # `reassemblyMaxTotalBytes`/`reassemblyTimeoutMs` in the
        # JavaScript and Kotlin nodes and the
        # `NodeOptions.reassembly_*` fields in the Rust node;
        # Python takes seconds, as the reassembler itself does):
        # a small-memory deployment can shrink the caps or tune
        # how long an incomplete reassembly is held without
        # building a whole FragmentReassembler just to set three
        # numbers. No node takes an injected reassembler, so
        # there is no both-passed case to refuse.
        for _name, _cap in (
            ("reassembly_max_concurrent", reassembly_max_concurrent),
            ("reassembly_max_total_bytes", reassembly_max_total_bytes),
        ):
            if _cap is not None and (
                isinstance(_cap, bool)
                or not isinstance(_cap, int)
                or _cap < 1
            ):
                raise ValueError(f"{_name} must be >= 1, got {_cap!r}")
        if reassembly_timeout_s is not None and (
            isinstance(reassembly_timeout_s, bool)
            or not isinstance(reassembly_timeout_s, (int, float))
            or not reassembly_timeout_s > 0
        ):
            raise ValueError(
                "reassembly_timeout_s must be > 0, "
                f"got {reassembly_timeout_s!r}"
            )
        # The global control-frame emission budget (see
        # DEFAULT_CONTROL_FRAME_BUDGET): how many
        # attacker-triggerable control frames — generated ACKs,
        # forwarded ACKs, forwarded rotations, forwarded
        # revocations — this node emits per sliding window. The
        # per-origin packet rate limiter does not bound these:
        # fragments are unauthenticated, so one forged fragment
        # addressed here drew one signed ACK, and distinct valid
        # rotations/revocations each drew one flood forward, at
        # whatever rate the attacker could transmit. A budget of
        # at least 1 and a window above 0, like the other limits.
        if (
            isinstance(control_frame_budget, bool)
            or not isinstance(control_frame_budget, int)
            or control_frame_budget < 1
        ):
            raise ValueError(
                "control_frame_budget must be >= 1, "
                f"got {control_frame_budget!r}"
            )
        if (
            isinstance(control_frame_window_s, bool)
            or not isinstance(control_frame_window_s, (int, float))
            or not control_frame_window_s > 0
        ):
            raise ValueError(
                "control_frame_window_s must be > 0, "
                f"got {control_frame_window_s!r}"
            )
        # The separate triggered-route emission budget (see
        # DEFAULT_TRIGGERED_ROUTE_BUDGET), on the same sliding
        # window: at least 1, like the other budgets. The
        # per-destination cap is a fixed constant, not an option.
        if (
            isinstance(triggered_route_budget, bool)
            or not isinstance(triggered_route_budget, int)
            or triggered_route_budget < 1
        ):
            raise ValueError(
                "triggered_route_budget must be >= 1, "
                f"got {triggered_route_budget!r}"
            )
        self.identity = identity
        # Where the current identity persists (the PEM file the
        # caller loaded it from), so `rotate_identity` can re-save
        # the new identity over it; None keeps rotation in-memory
        # only. Mirrors `identityPath` in the Kotlin/JS nodes and
        # `identity_path` in the Rust node — the Python reference
        # was the only one without it, so a CLI node that rotated
        # would resurrect the retired key on restart.
        if identity_path is not None and not str(identity_path):
            raise ValueError("identity_path must be a non-empty path")
        if store is not None and same_file_path(identity_path, store.path):
            # One file cannot be both: the store would quarantine
            # the PEM as corrupt JSON (or overwrite it on save),
            # and the next start would silently mint a new
            # identity under a different node_id.
            raise ValueError(
                "identity_path and the store path must be different "
                "files — pointing both at one file would destroy "
                "the identity")
        self.identity_path = identity_path
        self.medium = medium
        # Simulated transports active on this node (default: Wi-Fi Direct).
        self.profiles = profiles if profiles is not None else []
        self.store = (
            store if store is not None
            else PacketStore(
                max_age_seconds=(
                    store_max_age_seconds
                    if store_max_age_seconds is not None
                    else DEFAULT_MAX_AGE_SECONDS
                ),
                max_packets=(
                    max_pending
                    if max_pending is not None
                    else DEFAULT_MAX_PACKETS
                ),
            )
        )
        self.on_message = on_message
        self.inbox: list[Packet] = []  # messages delivered to this node
        self.max_inbox_messages = max_inbox_messages
        self.max_inbox_bytes = max_inbox_bytes
        # Encoded size of the packets currently in the inbox (see
        # MAX_INBOX_BYTES), kept in step by `_deliver`, the only
        # place the inbox changes.
        self.inbox_bytes = 0
        self.max_last_ack_sent = max_last_ack_sent
        self.max_completed_fragments = max_completed_fragments
        self.max_seen_rotations = max_seen_rotations
        self.max_seen_revocations = max_seen_revocations
        self.max_ack_breadcrumbs = max_ack_breadcrumbs
        self.max_sent_packets = max_sent_packets
        self.max_seen_acks = max_seen_acks
        # Reliable sends tracked at once (see AckTracker): past
        # this cap the oldest tracked send is evicted and its
        # packet queued for store-and-forward, so a deployment
        # sending many long messages at once can raise it and a
        # small-memory one can shrink it (mirrors
        # `maxTrackedPackets` in the JavaScript/Kotlin nodes and
        # `NodeOptions.max_tracked_packets` in the Rust node).
        self.max_tracked_packets = max_tracked_packets
        # Deduplication table cap (see Router): how many
        # (packet_id, origin) pairs are remembered before the
        # oldest is forgotten and a very old copy would be
        # processed again, so a busy deployment can raise it and
        # a small-memory one can shrink it (mirrors
        # `maxSeenPackets` in the JavaScript/Kotlin nodes and
        # `NodeOptions.max_seen_packets` in the Rust node).
        self.max_seen_packets = max_seen_packets
        self.max_heard_neighbors = max_heard_neighbors
        self.max_contact_keys = max_contact_keys
        self.max_tcp_known_ids = max_tcp_known_ids
        # The control-frame budget and the monotonic emission
        # times still inside its sliding window (see
        # `_reserve_control_frame`). Bounded by the budget itself:
        # a suppressed frame records nothing, so the list never
        # holds more than `control_frame_budget` times.
        self.control_frame_budget = control_frame_budget
        self.control_frame_window_s = float(control_frame_window_s)
        self._control_frame_times: list[float] = []
        # The triggered-route budget, the monotonic emission times
        # still inside its sliding window, and the same times per
        # destination actually emitted (see
        # MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION). Both are
        # bounded by the budget itself: a suppressed frame records
        # nothing, for the aggregate or for any destination.
        self.triggered_route_budget = triggered_route_budget
        self._triggered_route_frame_times: list[float] = []
        self._triggered_route_destination_times: dict[str, list[float]] = {}
        # Delivered messages dropped because the inbox was full
        # (oldest first — see MAX_INBOX_MESSAGES).
        self.inbox_dropped = 0
        # Official announcements NOT delivered locally because the
        # signing key is not on this node's trust list (SPEC
        # section 9). They are still relayed — a downstream node may
        # trust a different official — but never shown as official
        # here. Counted so the drop is visible, never silent.
        self.official_dropped = 0
        # Payment intents NOT delivered locally because the intent's
        # own signature did not verify as the origin's commitment to
        # this destination (SPEC section 8) — a forged or inflated
        # "[PAYMENT]" must never reach the inbox. Still relayed: the
        # destination's gate is the one that decides, and a relay
        # dropping it would censor a genuine intent downstream.
        # Counted so the drop is visible, never silent.
        self.payment_dropped = 0
        # Genuine payment intents NOT delivered again because this
        # node already delivered the same (payer, intent_id) — the
        # rewrap replay: a new packet_id around the same signed
        # intent. Counted, never silent; relaying is unchanged.
        self.payment_duplicates = 0
        self._delivered_payment_intents: dict[tuple[str, str], None] = {}
        self.neighbors: set[str] = set()  # nodes we have heard something from
        # Neighbors discovered by signed presence beacon (v0.5, see
        # presence.py): direct radio range, with expiry. `neighbors`
        # above is kept as the plain set for backward compatibility and
        # is kept in sync with this table (see prune_neighbors).
        self.presence = (
            presence if presence is not None
            else NeighborTable(
                max_neighbors=(
                    max_neighbors
                    if max_neighbors is not None
                    else DEFAULT_MAX_NEIGHBORS
                ),
                expiry_s=(
                    neighbor_expiry_s
                    if neighbor_expiry_s is not None
                    else DEFAULT_NEIGHBOR_EXPIRY_S
                ),
                min_beacon_gap_s=(
                    min_beacon_gap_s
                    if min_beacon_gap_s is not None
                    else DEFAULT_MIN_BEACON_GAP_S
                ),
            )
        )
        # Neighbors learned from packets alone (no accepted beacon
        # yet), node_id -> last-heard time on the presence clock,
        # longest-silent first. Bounded and expiring (see
        # MAX_HEARD_NEIGHBORS); an accepted beacon moves the neighbor
        # under the presence table's own expiry and drops it here.
        self._heard_neighbors: dict[str, float] = {}
        # X25519 public keys learned from beacons and rotation
        # announcements, by node_id: the automatic E2EE key exchange
        # (v0.5). A beacon neighbor's key is removed when the neighbor
        # expires (see prune_neighbors); a rotation-only key has no
        # neighbor to expire with, so the table is bounded and
        # least-recently learned-or-used first (see MAX_CONTACT_KEYS).
        self._contact_keys: dict[str, bytes] = {}
        # Counter of the beacons this node sent (starts at 1, strictly
        # increasing; restarts at 1 if the node restarts — see
        # presence.py).
        self._beacon_counter = 0
        # Why a neighbor's beacons are being rejected for a reason the
        # operator can fix (empty when none). A phone whose clock is
        # more than the 300 s skew guard ahead of this one has every
        # beacon rejected as future-dated: it never appears as a
        # neighbor here, while this phone appears normally on it, so
        # discovery looks one-way with no radio cause. The rejection
        # used to be silent; the warning names the clock skew so the
        # field test records a wrong clock, not a discovery failure.
        # Cleared when that neighbor's beacon is accepted again (the
        # clock was fixed). Inference from the code, not a phone
        # measurement.
        self.last_beacon_warning = ""
        self._beacon_warning_node: str | None = None
        self._beacon_thread: threading.Thread | None = None
        self._beacon_stop: threading.Event | None = None
        # Official keys trusted from construction (mirrors the
        # JavaScript node's `trustedOfficialKeys` option): a
        # deployment that knows its official channel up front
        # does not need a separate `trust_official_key` call per
        # key before the first announcement can arrive. Each key
        # is validated exactly as `trust_official_key` validates
        # it (raw 32-byte Ed25519 public key); duplicates collapse
        # in the set, as repeated trust calls do. A single key
        # passed bare (bytes/str) is refused: it is one key, not
        # a collection of keys, and iterating it would fail
        # confusingly byte by byte.
        if trusted_official_keys is None:
            self.trusted_official_keys: set[bytes] = set()
        elif isinstance(
            trusted_official_keys, (bytes, bytearray, memoryview, str)
        ):
            raise TypeError(
                "trusted_official_keys must be an iterable of raw "
                "32-byte Ed25519 public keys"
            )
        else:
            self.trusted_official_keys = {
                self._official_key_bytes(key)
                for key in trusted_official_keys
            }
        # Fragments of large packets arriving over LoRa are reassembled
        # here, before the router sees anything (see fragment.py),
        # under the `reassembly_*` options above.
        self._reassembler = FragmentReassembler(
            max_concurrent=(
                reassembly_max_concurrent
                if reassembly_max_concurrent is not None
                else DEFAULT_REASSEMBLY_MAX_CONCURRENT
            ),
            max_total_bytes=(
                reassembly_max_total_bytes
                if reassembly_max_total_bytes is not None
                else DEFAULT_REASSEMBLY_MAX_TOTAL_BYTES
            ),
            timeout_seconds=(
                reassembly_timeout_s
                if reassembly_timeout_s is not None
                else DEFAULT_REASSEMBLY_TIMEOUT_S
            ),
        )
        # ACKs for fragmented packets this node sent reliably
        # (v0.4, see ack.py): which fragments the receiver confirmed.
        self._ack_tracker = AckTracker(max_tracked=max_tracked_packets)
        # Key rotations and revocations this node knows about (v0.7,
        # see rotation.py): which old addresses moved where, and which
        # keys are dead. A node that never hears a rotation keeps
        # using the old address — which still works, because the
        # rotated node keeps it as an alias (see `rotate_identity`).
        self.key_registry = (
            key_registry if key_registry is not None
            else KeyRegistry(
                max_rotations=(
                    max_rotations
                    if max_rotations is not None
                    else DEFAULT_MAX_ROTATIONS
                ),
                max_revocations=(
                    max_revocations
                    if max_revocations is not None
                    else DEFAULT_MAX_REVOCATIONS
                ),
            )
        )
        # Distance-vector routes (v0.7, see routing.py): destination
        # -> next hop, sequence number, metric. A unicast packet with
        # a known route is sent to its next hop instead of flooded;
        # without a route it floods as before.
        self.routes = (
            route_table if route_table is not None
            else RouteTable(
                self.node_id,
                expiry_s=(
                    route_expiry_s
                    if route_expiry_s is not None
                    else DEFAULT_ROUTE_EXPIRY_S
                ),
                max_routes=(
                    max_routes
                    if max_routes is not None
                    else DEFAULT_MAX_ROUTES
                ),
                max_seen_destinations=(
                    max_seen_destinations
                    if max_seen_destinations is not None
                    else DEFAULT_MAX_SEEN_DESTINATIONS
                ),
            )
        )
        # Sequence number of the route-update frames this node sends
        # (one per frame, never reused): the medium records deliveries
        # by packet_id, so a reused id would make two frames look like
        # one transmission when the scale simulation counts control
        # traffic.
        self._route_frame_seq = 0
        # True once this node's own identity was revoked (see
        # `revoke_self`): a revoked node stops sending.
        self._revoked_self = False
        # Addresses this node retired by rotation (kept as router
        # aliases, so packets addressed to them are still delivered).
        # Dict-as-set: membership checks plus retirement order for
        # the public `old_node_ids` snapshot.
        self._old_node_ids: dict[str, None] = {}
        # Rotations this node already announced (its own history, so
        # it can prove the chain if asked).
        self._rotation_history: list[RotationAnnouncement] = []
        # Rotation/revocation frames already forwarded, as
        # (old_node_id, new_node_id) / node_id -> the best (highest)
        # TTL forwarded at. A copy with no more hops left than that
        # is a duplicate; a strictly healthier copy floods again,
        # the control-frame mirror of the router's better-TTL
        # packet exception (SPEC sections 4.6 and 6.6): the TTL is
        # unsigned, so a deflated TTL-2 copy forwarded at TTL 1
        # must not stand in for the healthy flood behind it.
        self._seen_rotations: dict[tuple[str, str], int] = {}
        self._seen_revocations: dict[str, int] = {}
        # (packet_id, total, bitmap, signer_pubkey): the signer is
        # part of the key, so a forged ACK signed with an attacker's
        # own key cannot deduplicate-block the genuine ACK, and so
        # is the signed total -- a bitmap is ceil(total/8) bytes, so
        # the same bitmap bytes describe different packets at
        # different totals (see _handle_ack).
        self._seen_acks: dict[tuple[str, int, bytes, bytes], int] = {}  # -> best TTL
        # Fragment return paths for routed ACKs (v0.7, see
        # `_remember_breadcrumb`): (packet_id, destination) -> the
        # neighbor that delivered the completing fragment of the
        # first verified reassembly of that packet. The destination
        # sends each ACK to the neighbor that delivered the
        # triggering fragment, and each relay forwards it to its
        # breadcrumb neighbor, so an ACK travels back along the
        # fragments' actual path instead of flooding.
        self._ack_breadcrumbs: dict[tuple[str, str], str] = {}
        # Packets this node originated (see `_note_sent`), as
        # packet_id -> the destinations they were sent to: an ACK
        # signed by one of those destinations ends here, even a late
        # one for a best-effort packet with no tracker entry — this
        # node is the ACK's final recipient, so it must not forward
        # it onward. The destination matters: an id is only unique
        # per origin, so an ACK for the same id signed by another
        # destination answers another origin's packet and must be
        # relayed, not eaten here.
        self._sent_packet_ids: dict[str, set[str]] = {}
        # Fragmented packets already completed and delivered here,
        # as (packet_id, total) -> the SHA-256 of each chunk, in
        # index order. A late duplicate fragment addressed to this
        # node (the sender never saw our "complete" ACK) gets a full
        # ACK back instead of starting a new reassembly — but only
        # when its chunk really is a chunk of the completed packet.
        # The id alone does not prove that: an id is only unique per
        # origin, so another origin's packet reusing it, addressed
        # here, is a different packet. Answering its fragments from
        # this table swallowed them all and signed a complete ACK
        # for a message never delivered (same fragment count), or
        # answered with the wrong total so the sender reported
        # failure for a reachable destination (different count).
        # A fragment with the same id addressed elsewhere is a
        # different packet passing through: it is reassembled and
        # relayed, never answered from this table.
        self._completed_fragments: dict[tuple[str, int], tuple[bytes, ...]] = {}
        # Last bitmap ACKed per (packet_id, total), so a duplicate
        # fragment does not trigger a repeat ACK with the same
        # information. Bounded (see MAX_LAST_ACK_SENT) and dropped
        # on completion: an incomplete packet's reassembly expires,
        # but this entry used to stay for the whole run.
        self._last_ack_sent: dict[tuple[str, int], frozenset[int]] = {}
        # Relay repair cache (see MAX_RELAY_REPAIR_PACKETS), keyed
        # by (packet_id, origin, destination, ttl version, total):
        # an id is only unique per origin, and each TTL version a
        # relay completes is its own entry. Fragments and ACKs do
        # not carry the origin, so their lookups scan this bounded
        # table (at most 32 entries) and the chunk hash / signer
        # decides. Oldest first: eviction is FIFO.
        self._relay_repair: dict[
            tuple[str, str, str, int, int], _RelayRepairEntry
        ] = {}
        # Re-entrant (not a plain Lock): transmission is synchronous and a
        # packet can come back to this same node during its own send
        # (A→B→A); with a plain Lock that would deadlock forever; here the
        # same thread can re-enter. A node on a simulated medium shares the
        # medium's one lock instead of keeping its own (see
        # SimulatedMedium.node_lock): the medium delivers into the
        # neighbor's receive on the sender's thread, so per-node locks
        # let two threads beaconing or relaying to each other deadlock
        # on each other's lock. The medium is constructor-only, so the
        # choice is made once, here. A TCP-only node keeps its own lock:
        # its emission is a socket write and the receiver runs on its
        # own thread, so no cycle can form. Honest cost of sharing: a
        # medium serializes, and a slow TCP peer in hybrid mode stalls
        # the whole simulated airspace for its bounded timeout. The
        # application callback never runs under either lock: delivery
        # defers it here and the outermost release drains it (see
        # rmp/node_lock.py), so a stuck callback stalls only the
        # thread draining it, never the relay.
        self._lock = medium.node_lock if medium is not None else NodeLock()
        self._tcp: LoopbackTCPTransport | None = None
        self._tcp_peers: dict[str, str] = {}  # "host:port" -> known node_id
        # node_ids heard from directly over TCP, least recently
        # heard first. Bounded (see MAX_TCP_KNOWN_IDS) and taught
        # only by a genuine, unrelayed packet (see
        # `_on_tcp_receive`).
        self._tcp_known_ids: dict[str, None] = {}
        # The per-origin rate limiter (SPEC section 4.5): the
        # injected one, or the node's own built from the
        # `rate_limit_*` options above. Kept on the node (the
        # router holds the same object) so the effective
        # parameters are readable below.
        self.rate_limiter = (
            rate_limiter if rate_limiter is not None
            else RateLimiter(
                max_packets=(
                    rate_limit_packets
                    if rate_limit_packets is not None
                    else DEFAULT_RATE_LIMIT_PACKETS
                ),
                window_s=(
                    rate_limit_window_s
                    if rate_limit_window_s is not None
                    else DEFAULT_WINDOW_S
                ),
                block_s=(
                    rate_limit_block_s
                    if rate_limit_block_s is not None
                    else DEFAULT_BLOCK_S
                ),
                max_tracked_senders=(
                    rate_limit_max_tracked_origins
                    if rate_limit_max_tracked_origins is not None
                    else DEFAULT_MAX_TRACKED_SENDERS
                ),
            )
        )
        self.router = Router(
            node_id=self.node_id,
            deliver_fn=self._deliver,
            transmit_fn=self._transmit,
            store=self.store,
            rate_limiter=self.rate_limiter,
            max_seen_packets=max_seen_packets,
        )
        if medium is not None:
            medium.register(self, 0.0, 0.0)

    # -- identity --------------------------------------------------------

    @property
    def node_id(self) -> str:
        return self.identity.node_id

    @property
    def short_id(self) -> str:
        return self.identity.short_id

    @property
    def max_neighbors(self) -> int:
        """The effective beacon-neighbor table cap: the
        `max_neighbors` constructor option, or the injected
        table's own cap when `presence` was passed in (mirrors
        `maxNeighbors` in the JavaScript/Kotlin nodes). Read from
        the table, so it never disagrees with the table in use."""
        return self.presence.max_neighbors

    @property
    def neighbor_expiry_s(self) -> float:
        """The effective neighbor expiry, in seconds: how long a
        neighbor survives silence. The `neighbor_expiry_s`
        constructor option, or the injected table's own expiry
        when `presence` was passed in (mirrors
        `neighborExpiryMs` in the JavaScript/Kotlin nodes). Read
        from the table, so it never disagrees with the table in
        use."""
        return self.presence.expiry_s

    @property
    def min_beacon_gap_s(self) -> float:
        """The effective minimum gap, in seconds, between two
        accepted beacons from the same sender (the beacon rate
        limit; 0 disables it). The `min_beacon_gap_s`
        constructor option, or the injected table's own gap
        when `presence` was passed in (mirrors
        `minBeaconGapMs` in the JavaScript/Kotlin nodes). Read
        from the table, so it never disagrees with the table in
        use."""
        return self.presence.min_beacon_gap_s

    @property
    def max_routes(self) -> int:
        """The effective route-table cap: the `max_routes`
        constructor option, or the injected table's own cap when
        `route_table` was passed in (mirrors `maxRoutes` in the
        JavaScript/Kotlin nodes). Read from the table, so it never
        disagrees with the table in use."""
        return self.routes.max_routes

    @property
    def max_seen_destinations(self) -> int:
        """The effective source-table cap (highest sequence
        number remembered per destination): the
        `max_seen_destinations` constructor option, or the
        injected table's own cap when `route_table` was passed
        in (mirrors `maxSeenDestinations` in the
        JavaScript/Kotlin nodes). Read from the table, so it
        never disagrees with the table in use."""
        return self.routes.max_seen_destinations

    @property
    def route_expiry_s(self) -> float:
        """The effective route expiry, in seconds: how long a
        route lives without a refresh. The `route_expiry_s`
        constructor option, or the injected table's own expiry
        when `route_table` was passed in (mirrors
        `routeExpiryMs` in the JavaScript/Kotlin nodes). Read
        from the table, so it never disagrees with the table in
        use."""
        return self.routes.expiry_s

    @property
    def max_rotations(self) -> int:
        """The effective rotation-table cap: the `max_rotations`
        constructor option, or the injected registry's own cap
        when `key_registry` was passed in (mirrors
        `maxRotations` in the JavaScript/Kotlin nodes). Read from
        the registry, so it never disagrees with the registry in
        use."""
        return self.key_registry.max_rotations

    @property
    def max_revocations(self) -> int:
        """The effective revocation-table cap: the
        `max_revocations` constructor option, or the injected
        registry's own cap when `key_registry` was passed in
        (mirrors `maxRevocations` in the JavaScript/Kotlin
        nodes). Read from the registry, so it never disagrees
        with the registry in use."""
        return self.key_registry.max_revocations

    @property
    def max_pending(self) -> int:
        """The effective store-and-forward queue cap: the
        `max_pending` constructor option, or the injected
        store's own cap when `store` was passed in (mirrors
        `maxPending` in the JavaScript/Kotlin nodes). Read from
        the store, so it never disagrees with the store in
        use."""
        return self.store.max_packets

    @property
    def store_max_age_seconds(self) -> int:
        """The effective store-and-forward queue expiry, in
        seconds: the `store_max_age_seconds` constructor
        option, or the injected store's own expiry when `store`
        was passed in (mirrors `storeMaxAgeSeconds` in the
        JavaScript/Kotlin nodes). Read from the store, so it
        never disagrees with the store in use."""
        return self.store.max_age_seconds

    @property
    def rate_limit_packets(self) -> int:
        """The effective per-origin packet budget: the
        `rate_limit_packets` constructor option, or the injected
        limiter's own budget when `rate_limiter` was passed in
        (mirrors `rateLimitPackets` in the JavaScript node).
        Read from the limiter, so it never disagrees with the
        limiter in use."""
        return self.rate_limiter.max_packets

    @property
    def rate_limit_window_s(self) -> float:
        """The effective rate-limit window, in seconds: the
        `rate_limit_window_s` constructor option, or the
        injected limiter's own window when `rate_limiter` was
        passed in (mirrors `rateLimitWindowMs` in the
        JavaScript node). Read from the limiter."""
        return self.rate_limiter.window_s

    @property
    def rate_limit_block_s(self) -> float:
        """The effective rate-limit block, in seconds: the
        `rate_limit_block_s` constructor option, or the injected
        limiter's own block when `rate_limiter` was passed in
        (mirrors `rateLimitBlockMs` in the JavaScript node).
        Read from the limiter."""
        return self.rate_limiter.block_s

    @property
    def rate_limit_max_tracked_origins(self) -> int:
        """The effective cap on origins the rate limiter tracks:
        the `rate_limit_max_tracked_origins` constructor option,
        or the injected limiter's own cap when `rate_limiter`
        was passed in (mirrors `rateLimitMaxTrackedOrigins` in
        the JavaScript node). Read from the limiter."""
        return self.rate_limiter.max_tracked_senders

    @property
    def reassembly_max_concurrent(self) -> int:
        """The effective cap on simultaneous incomplete
        reassemblies: the `reassembly_max_concurrent`
        constructor option (mirrors `reassemblyMaxConcurrent`
        in the JavaScript/Kotlin nodes). Read from the
        reassembler, so it never disagrees with the one in
        use."""
        return self._reassembler.max_concurrent

    @property
    def reassembly_max_total_bytes(self) -> int:
        """The effective cap on total bytes held across
        incomplete reassemblies: the
        `reassembly_max_total_bytes` constructor option
        (mirrors `reassemblyMaxTotalBytes` in the
        JavaScript/Kotlin nodes). Read from the reassembler."""
        return self._reassembler.max_total_bytes

    @property
    def reassembly_timeout_s(self) -> float:
        """The effective incomplete-reassembly lifetime, in
        seconds: the `reassembly_timeout_s` constructor
        option (mirrors `reassemblyTimeoutMs` in the
        JavaScript/Kotlin nodes). Read from the reassembler."""
        return self._reassembler.timeout_seconds

    @property
    def signing_pubkey(self) -> bytes:
        """This node's raw 32-byte Ed25519 public key — the value
        others pass to `trust_official_key` / `revoke_other` and
        the key `node_id` is derived from. Changes on rotation
        (mirrors the Rust/JS nodes' signing_pubkey/signingPubkey)."""
        return self.identity.public_key_bytes

    @property
    def encryption_pubkey(self) -> bytes:
        """This node's raw 32-byte X25519 public key — what a peer
        needs for manual E2EE key exchange when no beacon has
        carried it yet. Changes on rotation."""
        return self.identity.encryption_public_key_bytes

    def resolve(self, node_id: str) -> str:
        """Follow the rotation chain from `node_id` to the current
        address (v0.7, see `rmp/rotation.py`). Returns `node_id`
        unchanged when no rotation is known — including for the
        broadcast destination ``"*"``."""
        return self.key_registry.resolve(node_id)

    def rotation_for(self, old_node_id: str) -> str | None:
        """The node_id `old_node_id` rotated to, or None when
        unknown (mirrors the Rust node's `rotation_for`). One hop
        only — `resolve` follows the whole chain."""
        return self.key_registry.rotation_for(old_node_id)

    @property
    def is_revoked_self(self) -> bool:
        """True once this node's own identity was revoked: it stops
        sending, and there is no un-revoke (mirrors the Rust node's
        `is_revoked_self`)."""
        return self._revoked_self

    @property
    def old_node_ids(self) -> tuple[str, ...]:
        """Addresses this node retired by rotation, oldest first,
        kept as delivery aliases (mirrors the Rust node's
        `old_node_ids`). A snapshot: mutating it changes nothing."""
        with self._lock:
            return tuple(self._old_node_ids)

    @property
    def rotation_history(self) -> tuple[RotationAnnouncement, ...]:
        """Rotations this node already announced, oldest first
        (mirrors the Rust node's `rotation_history`). A snapshot."""
        with self._lock:
            return tuple(self._rotation_history)

    def rotate_identity(self) -> RotationAnnouncement:
        """Retire this node's key and move to a fresh one (v0.7, SPEC
        section 4.6).

        Generates a new identity, announces the move — signed with
        the OLD key, so anyone can verify the old owner authorized
        it — and switches to the new key. The announcement also
        carries the new X25519 key, so peers encrypt to it at once.
        The old address stays valid as a router alias, so packets
        addressed to it are still delivered, and the beacon counter
        restarts at 1 (the new identity announces itself like a
        restarted node). Returns the announcement that was broadcast.
        """
        with self._lock:
            if self._revoked_self:
                raise RuntimeError("cannot rotate a revoked identity")
            old_identity = self.identity
            new_identity = Identity.generate(name=old_identity.name)
            announcement = RotationAnnouncement.create(
                old_identity, new_identity
            )
            if self.key_registry.apply_rotation(announcement) != "applied":
                raise RuntimeError("own rotation was rejected by the registry")
            self._old_node_ids[old_identity.node_id] = None
            # The retired address is still this node, never a neighbor.
            self.neighbors.discard(old_identity.node_id)
            self._heard_neighbors.pop(old_identity.node_id, None)
            self.presence.remove(old_identity.node_id)
            self._contact_keys.pop(old_identity.node_id, None)
            self.router.add_alias(old_identity.node_id)
            self.identity = new_identity
            self.router.node_id = new_identity.node_id
            # The route table moves to the new address too: updates
            # about the old address are still ignored as self-routes,
            # and routes via the old address are dropped (they fall
            # back to flooding until they expire — see routing.py).
            self.routes.reidentify(new_identity.node_id)
            if self.medium is not None:
                # The simulated medium knows this node under the old
                # address: move the registration, keeping position
                # and online state, so the next transmission is
                # delivered (see `SimulatedMedium.reidentify`).
                self.medium.reidentify(
                    old_identity.node_id, new_identity.node_id
                )
            # With an identity_path, the file must name the CURRENT
            # identity: saved before the announcement goes out, so a
            # restart after a crash here comes back as the new
            # address instead of resurrecting the retired key the
            # announcement just told peers to stop using (the alias
            # itself is not persisted, as in the other nodes). A
            # save failure raises with the rotation applied locally
            # but not yet announced.
            if self.identity_path is not None:
                new_identity.save(self.identity_path)
            self._beacon_counter = 0
            self._rotation_history.append(announcement)
            self._remember_rotation(
                (announcement.old_node_id, announcement.new_node_id),
                announcement.ttl,
            )
            self._broadcast_raw(
                announcement.to_bytes(),
                f"rotation:{announcement.old_node_id}:{announcement.new_node_id}",
            )
            return announcement

    def revoke_self(self, reason: str = "compromised") -> Revocation:
        """Revoke this node's own key (v0.7, SPEC section 4.6).

        Broadcasts a self-signed revocation ("this key must stop
        working") and stops sending: after this, `send_text` and
        friends refuse, and other nodes drop this node's packets.
        A revocation is permanent — there is no un-revoke. Returns
        the revocation that was broadcast.
        """
        with self._lock:
            if self._revoked_self:
                raise RuntimeError("identity already revoked")
            revocation = Revocation.create(
                self.identity, self.identity.public_key_bytes, reason
            )
            if (
                self.key_registry.apply_revocation(revocation) != "applied"
            ):
                raise RuntimeError("own revocation was rejected by the registry")
            self.trusted_official_keys.discard(self.identity.public_key_bytes)
            self._revoked_self = True
            self._remember_revocation(revocation.node_id, revocation.ttl)
            self._broadcast_raw(
                revocation.to_bytes(), f"revocation:{revocation.node_id}"
            )
            return revocation

    def revoke_other(
        self, revoked_pubkey: bytes, reason: str = "revoked by official"
    ) -> Revocation:
        """Revoke another node's key with this node's signature
        (the official-channel path of v0.7, SPEC section 4.6).

        The frame counts only at nodes that trust this key as an
        official key; elsewhere it is an untrusted revoker's frame
        and is ignored. Applied locally too — an official does not
        keep hearing a key it just revoked. Revoking this node's
        own key is `revoke_self`. Returns the revocation that was
        broadcast. Mirrors `revokeOther`/`revoke_other` in the
        JavaScript and Rust nodes, which had this origination
        while the reference could only build the frame by hand
        (`Revocation.create`) and flood it manually.
        """
        if revoked_pubkey == self.identity.public_key_bytes:
            return self.revoke_self(reason)
        with self._lock:
            if self._revoked_self:
                raise RuntimeError(
                    "cannot send: this identity was revoked"
                )
            revocation = Revocation.create(
                self.identity, revoked_pubkey, reason
            )
            # Locally this node's own signature is trusted by
            # definition.
            trusted = self.trusted_official_keys | {
                self.identity.public_key_bytes
            }
            result = self.key_registry.apply_revocation(
                revocation, trusted
            )
            if result not in ("applied", "duplicate"):
                raise RuntimeError(
                    "own revocation was rejected by the registry"
                )
            if result == "applied":
                self.neighbors.discard(revocation.node_id)
                self._heard_neighbors.pop(revocation.node_id, None)
                self._contact_keys.pop(revocation.node_id, None)
                self.presence.remove(revocation.node_id)
                # Routes via the revoked node are dropped silently,
                # as when a revocation arrives from the mesh.
                self.routes.remove_via(revocation.node_id)
                self.trusted_official_keys.discard(revoked_pubkey)
            self._remember_revocation(revocation.node_id, revocation.ttl)
            self._broadcast_raw(
                revocation.to_bytes(),
                f"revocation:{revocation.node_id}",
            )
            return revocation

    def revoke_local(self, node_id: str, reason: str = "blocked") -> bool:
        """Block `node_id` on this node only (v0.7, SPEC section 4.6).

        A local trust decision — no signature, no broadcast: this
        node drops the node's packets and forgets it as a neighbor,
        but nobody else is told. Returns True when newly blocked.
        """
        with self._lock:
            blocked = self.key_registry.revoke_local(node_id, reason)
            if blocked:
                self.neighbors.discard(node_id)
                self._heard_neighbors.pop(node_id, None)
                self._contact_keys.pop(node_id, None)
                self.presence.remove(node_id)
                # Routes via the blocked node are dropped silently
                # (a local decision: no retraction is advertised).
                self.routes.remove_via(node_id)
            return blocked

    def is_revoked(self, node_id: str) -> bool:
        """True when `node_id` is dead here: signed revocation,
        local block, or it rotated into a revoked id. A revoked id
        never comes back."""
        return self.key_registry.is_revoked(node_id)

    def revocation_for(self, node_id: str) -> Revocation | None:
        """The signed revocation that killed `node_id`, or None
        when it is not revoked that way (a local block has none;
        mirrors the Rust node's `revocation_for`)."""
        return self.key_registry.revocation_for(node_id)

    def link_quality(self, node_id: str) -> float | None:
        """Fraction of `node_id`'s beacons received over the last
        ``LINK_QUALITY_WINDOW`` expected beacons (1.0 = every beacon
        arrived), or None when the neighbor is unknown. A fresh
        neighbor measures 1.0: a new link is assumed good until
        proven otherwise (see `rmp/presence.py`)."""
        return self.presence.link_quality(node_id)

    def route_to(self, destination: str):
        """The live route to `destination`, or None when unknown,
        expired, or the destination is this node itself (mirrors
        the Rust node's `route_to`). The destination follows the
        rotation chain first (SPEC section 4.6): a retired address
        uses the route to the current one. Broadcasts never route,
        so the broadcast destination returns None."""
        if destination == BROADCAST_DESTINATION:
            return None
        return self._route_to(destination)

    def all_routes(self):
        """All live routes, sorted by destination (mirrors the Rust
        node's ``routes``; named ``all_routes`` here because
        ``routes`` is the route table itself). Expired routes are
        pruned first, silently — no retraction is advertised. The
        returned list is a snapshot: mutating it does not touch the
        table. An empty list means unicast floods."""
        return self.routes.all_routes()

    @property
    def own_seqno(self) -> int:
        """This node's router sequence number, advertised with its
        own route at metric 0 (mirrors the Rust node's
        ``own_seqno``). It starts at 1 and changes only when the
        origin must override stale information about itself
        (SPEC section 4.7) — never periodically — so a peer's
        route to this node carries exactly this value."""
        return self.routes.own_seqno

    @staticmethod
    def _official_key_bytes(pubkey: bytes) -> bytes:
        """Validate an official key argument: the raw 32-byte
        Ed25519 public key, as the Rust node's ``[u8; 32]``
        parameter enforces by type."""
        if not isinstance(pubkey, (bytes, bytearray, memoryview)):
            raise TypeError(
                "official key must be the raw 32-byte Ed25519 public key"
            )
        key = bytes(pubkey)
        if len(key) != 32:
            raise ValueError(
                "official key must be the raw 32-byte Ed25519 public key"
            )
        return key

    def trust_official_key(self, pubkey: bytes) -> None:
        """Trust an official key (raw Ed25519 public key),
        configured out of band: its announcements are delivered as
        official here, its revocations count, and if it rotates,
        the trust moves to the new key when the announcement
        arrives. Idempotent, like the Rust node."""
        with self._lock:
            self.trusted_official_keys.add(self._official_key_bytes(pubkey))

    def remove_trusted_official_key(self, pubkey: bytes) -> None:
        """Stop trusting an official key locally. Removing a key
        that was never trusted is harmless."""
        with self._lock:
            self.trusted_official_keys.discard(
                self._official_key_bytes(pubkey)
            )

    def is_trusted_official(self, pubkey: bytes) -> bool:
        """True when `pubkey` is a trusted official key here."""
        return self._official_key_bytes(pubkey) in self.trusted_official_keys

    def all_trusted_official_keys(self) -> tuple[bytes, ...]:
        """Every trusted official key, sorted, as raw 32-byte keys
        (mirrors the Rust node's `trusted_official_keys` query,
        which the mutable set attribute cannot offer safely: a
        snapshot, so mutating it changes nothing). Rotation moves
        trust to the new key, revocation removes it — both show
        here exactly as `is_trusted_official` answers."""
        with self._lock:
            return tuple(sorted(self.trusted_official_keys))

    # -- sending (application) ------------------------------------------------

    def _create_packet(
        self,
        pkt_type: PacketType,
        destination: str,
        payload: dict,
        max_encoded_bytes: int = MAX_PACKET_BYTES,
    ) -> Packet:
        """Build and sign a new packet, with origin = this node.

        A revoked node cannot send (see `revoke_self`). The
        destination follows the rotation chain first (v0.7): a message
        to an old address goes to the current one.

        The exact send-size check lives here, in the one path every
        originated packet takes: the packet is encoded as CBOR with
        a placeholder 64-byte signature and its real encoded length
        measured BEFORE signing, so an oversized message is refused
        (ValueError, exact size and cap named) without a signature
        over it, and nothing is stored or marked seen or sent. The
        real Ed25519 signature is 64 bytes too, so signing an
        accepted packet does not change its size. The default cap
        is the general one (MAX_PACKET_BYTES); the reliable LoRa
        path passes the fragmentation cap instead (see
        `_reliable_send_cap`). A payload CBOR cannot encode at all
        (a lone surrogate in the text, say) raises here too: such a
        packet could never take the compact encoding the caps and
        the LoRa/BLE transports are stated in.
        """
        if self._revoked_self:
            raise RuntimeError("cannot send: this identity was revoked")
        # Construction draws the TTL hash-chain seed and sets the
        # signed commitment (packet_id) and proof before signing.
        packet = Packet(
            type=pkt_type,
            origin=self.node_id,
            origin_pubkey=self.identity.public_key_bytes,
            destination=self.key_registry.resolve(destination),
            payload=payload,
        )
        packet.signature = b"\x00" * 64  # the real signature's length
        _refuse_encoded_over_cap(len(packet.to_cbor()), max_encoded_bytes)
        packet.signature = None
        packet.sign(self.identity.sign)
        return packet

    def _lora_profile(self) -> TransportProfile | None:
        """This node's LoRa transport profile, or None."""
        return next((p for p in self.profiles if p.name == LORA.name), None)

    def _reliable_send_cap(self) -> int:
        """The send-size cap of a reliable send from this node.

        When the send will actually take the fragmented LoRa path
        -- a LoRa profile is present and so is a medium, the
        existing condition in `send_reliable` -- the cap is what
        fragmentation can carry (MAX_FRAGMENTED_PACKET_BYTES,
        15,104 bytes of CBOR). Without LoRa or a medium the send is
        best-effort like any other, and the general 1,000,000-byte
        cap applies. A packet small enough for one LoRa frame is
        far under either cap, so the single-frame best-effort case
        needs no third number at the standard 200-byte frame."""
        if self._lora_profile() is not None and self.medium is not None:
            return MAX_FRAGMENTED_PACKET_BYTES
        return MAX_PACKET_BYTES

    def _send(self, packet: Packet) -> set[str]:
        """Originate a packet: mark it as seen (so it is not reprocessed
        when it comes back through the mesh) and transmit it on all
        transports.

        When nobody at all was reached (no neighbor in range, every
        radio refused the frame), the packet is stored for
        store-and-forward (SPEC section 4.3) instead of vanishing:
        the origin is the one node that knows for certain the message
        went nowhere, and a relay can only store what it heard. The
        stored copy is retried when the destination (or, for a
        broadcast/SOS, any neighbor) appears. When at least one
        neighbor was reached the origin does NOT store: the relay
        that heard it owns the retry, and an origin copy would linger
        in the queue long after delivery, evicting packets that
        still need it."""
        with self._lock:
            self._note_sent(packet.packet_id, packet.destination)
            self.router.mark_seen(packet.packet_id)
            reached = self._transmit(packet)
            if not reached:
                self.store.add(packet)
            return reached

    def _note_sent(self, packet_id: str, destination: str) -> None:
        """Remember that this node originated `packet_id` for
        `destination` (v0.7, routed ACKs — see `_handle_ack`): an
        ACK signed by that destination for a packet this node sent
        ends here, even when the packet was sent best-effort and
        has no tracker entry. Without this, the origin would
        forward its own packets' ACKs onward like a relay — the ACK
        would flood the neighborhood again after already arriving.
        The destination is remembered with the id because an id is
        only unique per origin: an ACK for the same id signed by a
        different destination answers another origin's packet, and
        eating it here would leave that sender reporting failure
        for a delivered message. Bounded (oldest entries evicted
        first); a forgotten packet only means a very late ACK is
        forwarded once, which is harmless."""
        self._sent_packet_ids.setdefault(packet_id, set()).add(destination)
        while len(self._sent_packet_ids) > self.max_sent_packets:
            self._sent_packet_ids.pop(next(iter(self._sent_packet_ids)))

    def _text_payload(self, text: str, encrypt_to: bytes | None) -> dict:
        """Payload of a TEXT packet (shared by send_text and
        send_text_reliable). If `encrypt_to` is the recipient's X25519
        public key, the text is encrypted end to end (only the
        recipient can read it). Without it, the text travels readable
        to any node that relays it — signed, but not confidential.
        (Since v0.5, `encrypt_to` is usually filled in automatically
        from the key learned from the recipient's beacon — see
        `_encryption_key_for`; the manual out-of-band key still works
        exactly as before.)"""
        if encrypt_to is not None:
            envelope = crypto.encrypt_for(encrypt_to, text.encode("utf-8"))
            return {
                "encrypted": True,
                "ephemeral_pubkey": base64.b64encode(envelope["ephemeral_pubkey"]).decode(),
                "nonce": base64.b64encode(envelope["nonce"]).decode(),
                "ciphertext": base64.b64encode(envelope["ciphertext"]).decode(),
            }
        return {"encrypted": False, "text": text}

    def _remember_contact_key(self, node_id: str, key: bytes) -> None:
        """Remember a learned X25519 key (bounded, see
        MAX_CONTACT_KEYS). Learning a key again — a neighbor's next
        beacon round — refreshes its place. Past the cap the least
        recently learned-or-used key that is not a current beacon
        neighbor's is forgotten first: evicting a neighbor in range
        would silently downgrade its next message to plaintext, and
        a rotation flood must not be able to do that. Only when every
        remembered key belongs to a current neighbor (a cap smaller
        than the neighbor table) is the oldest of those forgotten;
        its next beacon re-teaches it."""
        self._contact_keys.pop(node_id, None)
        self._contact_keys[node_id] = key
        while len(self._contact_keys) > self.max_contact_keys:
            victim = next(
                (
                    known
                    for known in self._contact_keys
                    if known not in self.presence
                ),
                next(iter(self._contact_keys)),
            )
            del self._contact_keys[victim]

    def _encryption_key_for(
        self, destination: str, encrypt_to: bytes | None
    ) -> bytes | None:
        """The X25519 key to encrypt a message to `destination` with.

        An explicit key (out-of-band exchange, v0.1) always wins. When
        none is given, the key learned from the destination's beacon
        is used (automatic E2EE, v0.5) — so the first message to a
        newly discovered neighbor is already encrypted, with no manual
        step. The destination follows the rotation chain first (v0.7):
        a key learned under an old address still encrypts for the
        current one. Returns None when no key is known: the message
        then travels readable (signed, but not confidential).
        """
        if encrypt_to is not None:
            return encrypt_to
        resolved = self.key_registry.resolve(destination)
        key = self._contact_keys.pop(resolved, None)
        if key is not None:
            # Using a key refreshes its place, so a distant contact
            # this node actually writes to is not the one a rotation
            # flood evicts (see MAX_CONTACT_KEYS).
            self._contact_keys[resolved] = key
        return key

    def send_text(
        self,
        destination: str,
        text: str,
        encrypt_to: bytes | None = None,
    ) -> Packet:
        """Send a text message to a node (best-effort: no ACK, no
        retransmission — see `send_text_reliable` for the reliable
        variant over LoRa).

        When `encrypt_to` is not given and the destination's X25519
        key was learned from its beacon (v0.5), the message is
        encrypted automatically.

        The destination must be a well-formed node_id (exactly 64
        lowercase hex characters; ``"*"`` is broadcast, with its own
        APIs) — anything else raises ValueError before the
        encryption-key lookup, rotation resolution, store or send,
        so a malformed address never occupies the queue.

        A message whose encoded CBOR packet would pass 1,000,000
        bytes -- the receiver cap, so nobody could ever receive it
        -- raises ValueError naming the size and the cap, plain or
        encrypted alike: refused, never truncated, never stored
        (see `_refuse_user_text_over_cap`). Exactly at the cap is
        sent.
        """
        validate_unicast_destination(destination)
        _refuse_user_text_over_cap(MAX_PACKET_BYTES, text)
        payload = self._text_payload(
            text, self._encryption_key_for(destination, encrypt_to)
        )
        packet = self._create_packet(PacketType.TEXT, destination, payload)
        self._send(packet)
        return packet

    def send_text_reliable(
        self,
        destination: str,
        text: str,
        encrypt_to: bytes | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        ack_wait_s: float = DEFAULT_ACK_WAIT_S,
    ) -> tuple[Packet, DeliveryResult]:
        """Send a text message with ACK and retransmission over LoRa
        (v0.4, SPEC section 6.6). Returns ``(packet, result)``.

        The receiver ACKs the fragments it holds (bitmap ACK); this
        node resends only the missing ones, up to `max_attempts`
        rounds with exponential backoff (`ack_wait_s`, doubled each
        round). After the last attempt it gives up, reports which
        fragments are still missing, and stores the packet in
        store-and-forward for a later `retry_pending()`.

        Only fragmented unicast packets over LoRa take the reliable
        path. Anything else — no LoRa transport, or a packet that
        fits in one LoRa frame — is sent best-effort exactly like
        `send_text`, and the result says so (`delivered` False with
        a note): a single frame has no fragments to retransmit, and
        there is nothing to ACK that the sender does not already know.

        Like `send_text`, encrypts automatically when the destination's
        key was learned from its beacon and no explicit key is given.
        A malformed destination raises ValueError before anything is
        looked up, stored or sent (see `send_text`).

        Size: when this send will take the fragmented LoRa path (a
        LoRa profile and a medium are present), an encoded packet
        over 15,104 bytes -- all 128 fragments can carry -- raises
        ValueError before encrypting or signing, instead of being
        signed and copied only for fragmentation to refuse it.
        Without LoRa or a medium the send is best-effort and the
        general 1,000,000-byte cap applies (see `_reliable_send_cap`).
        A refusal stores nothing.
        """
        validate_unicast_destination(destination)
        cap = self._reliable_send_cap()
        _refuse_user_text_over_cap(cap, text)
        payload = self._text_payload(
            text, self._encryption_key_for(destination, encrypt_to)
        )
        packet = self._create_packet(
            PacketType.TEXT, destination, payload, max_encoded_bytes=cap
        )
        result = self.send_reliable(
            packet, max_attempts=max_attempts, ack_wait_s=ack_wait_s
        )
        return packet, result

    def send_reliable(
        self,
        packet: Packet,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        ack_wait_s: float = DEFAULT_ACK_WAIT_S,
    ) -> DeliveryResult:
        """Reliably send an already built (signed) packet over LoRa.

        The reliable path only applies when the packet needs
        fragmentation on a LoRa transport; otherwise the packet is
        sent best-effort (see `send_text_reliable`). The tracker entry
        is created *before* the first transmission: on the simulated
        medium, ACKs arrive synchronously while transmitting, so a
        tracker created afterwards would miss them.

        A hand-built packet passes the same send-size gate as an
        originated one, before anything is sent or stored -- judged
        on the spelling that carries it whole (`faithful_wire_bytes`),
        never on CBOR directly: the per-type CBOR shapes drop a
        signed extra field and re-spell a signed timestamp, so the
        old direct encode tracked fragments the destination had to
        reject whole, burned every attempt, and queued the same
        impossibility. A packet CBOR would spell lossily fragments
        its JSON form instead; the fragmentation cap judges that
        spelling, so a packet whose lossy CBOR would fit 15,104
        bytes and whose faithful JSON does not is refused with the
        faithful size and the cap named, never fragmented dead. A
        packet no spelling carries whole -- a payload value neither
        encoding writes, an id that is not the hash-chain commitment
        (no decoder accepts one), a proof that does not authenticate
        the TTL -- is refused plainly before anything is tracked,
        marked, stored or transmitted. There is no cheap string
        pre-check here: the packet already exists, and the exact
        faithful spelling is the only honest measure.

        Only a canonical unicast packet takes the tracked path, at
        the fragmentation cap. A broadcast (nobody ACKs one) and a
        destination no fragment header can spell (not canonical
        hex) go best-effort at the receiver's 1,000,000-byte bound,
        like a packet with no LoRa transport to fragment on: the
        fragmentation cap is a path cap, not theirs, and no hex
        error escapes the fragment encoder. Whether a receiver
        accepts a free-form address stays its schema gate's answer,
        never this send's claim.
        """
        lora = self._lora_profile()
        encoded = faithful_wire_bytes(packet)
        if encoded is None:
            raise ValueError(
                "packet has no wire spelling that carries it whole; "
                "nothing was sent or stored"
            )
        fragmentable = bool(
            isinstance(packet.packet_id, str)
            and _PACKET_ID_PATTERN.fullmatch(packet.packet_id)
            and isinstance(packet.destination, str)
            and _NODE_ID_PATTERN.fullmatch(packet.destination)
        )
        if lora is None or self.medium is None or not fragmentable:
            _refuse_encoded_over_cap(len(encoded), MAX_PACKET_BYTES)
            if packet.destination == BROADCAST_DESTINATION:
                note = "broadcast: sent best-effort, delivery unknown"
            elif not fragmentable and lora is not None and self.medium is not None:
                note = (
                    "packet_id or destination is not canonical hex: "
                    "sent best-effort, delivery unknown"
                )
            else:
                note = "no LoRa transport: sent best-effort, delivery unknown"
            self._send(packet)
            return DeliveryResult(packet.packet_id, False, 0, 0, note=note)
        _refuse_encoded_over_cap(len(encoded), MAX_FRAGMENTED_PACKET_BYTES)
        if not needs_fragmentation(encoded, lora.max_payload_bytes):
            self._send(packet)
            return DeliveryResult(
                packet.packet_id, False, 0, 0,
                note="packet fits one LoRa frame: sent best-effort, delivery unknown",
            )
        fragments = fragment_bytes(
            encoded,
            packet.packet_id,
            lora.max_payload_bytes,
            destination=packet.destination,
            # Fragment versioning (v0.8): these fragments are the
            # packet's first version — its TTL as created.
            ttl=packet.ttl,
        )
        total = len(fragments)
        # The reliable LoRa path originates the packet here, not via
        # `_send`: note it as sent (see `_note_sent`), so ACKs for it
        # end here even after the tracker entry is forgotten.
        self._note_sent(packet.packet_id, packet.destination)
        self.router.mark_seen(packet.packet_id)
        # The destination is recorded so the tracker can authenticate
        # the ACKs (v0.7): only the destination's signature counts.
        self._ack_tracker.expect(packet.packet_id, total, packet.destination)
        fragments_sent = 0
        attempts_used = 0
        try:
            for attempt in range(1, max_attempts + 1):
                if self._ack_tracker.is_complete(packet.packet_id):
                    # The complete ACK arrived while waiting between
                    # rounds: no round is transmitted here, so none
                    # is counted (`attempts` is rounds actually sent).
                    break
                missing = self._ack_tracker.missing(packet.packet_id)
                if not missing:
                    # Every fragment was confirmed held, yet no single
                    # complete ACK arrived. That is never delivery --
                    # partials only confirm unauthenticated bytes --
                    # and it is not a reason to stop with attempts
                    # unused: the confirmations are stale. The
                    # destination discarded a poisoned reassembly and
                    # its empty-bitmap reset was lost on the air (or
                    # the reassembly expired), then a later partial
                    # completed the union of indices. Clear the
                    # confirmations locally, as the lost reset would
                    # have, and retransmit every fragment; this is a
                    # normal attempt, bounded by the same budget.
                    # `missing` is also empty for an untracked packet,
                    # and clearing refuses that case: an evicted
                    # tracker entry is neither resurrected nor looped
                    # on, and a complete ACK that landed in the
                    # meantime is never un-confirmed.
                    if not self._ack_tracker.clear_confirmations(
                        packet.packet_id
                    ):
                        break
                    missing = list(range(total))
                attempts_used = attempt
                self._transmit_fragments(
                    lora, fragments, missing, packet.packet_id,
                    packet.destination,
                )
                fragments_sent += len(missing)
                if self._ack_tracker.is_complete(packet.packet_id):
                    break
                # Wait for ACKs before the next round. On the
                # synchronous simulated medium they already arrived
                # during transmission; the pause is for real-time
                # transports, where a frame takes time to travel.
                # No pause after the last attempt: there is no next round.
                if attempt < max_attempts:
                    time.sleep(ack_wait_s * (2 ** (attempt - 1)))
            if self._ack_tracker.is_complete(packet.packet_id):
                return DeliveryResult(
                    packet.packet_id, True, attempts_used, fragments_sent
                )
            missing = self._ack_tracker.missing(packet.packet_id)
            # Give up: keep the packet in store-and-forward so a later
            # retry_pending() can try again when the destination
            # reappears, instead of dropping it silently.
            stored = self.store.add(packet)
            # The note names the attempts actually transmitted, not
            # the budget, and an empty missing list without a
            # complete ACK is said plainly: "0 fragments
            # unconfirmed" read as success for a message that was
            # never confirmed delivered.
            note = (
                f"gave up after {attempts_used} attempts; "
                "every fragment was confirmed held but no complete "
                "ACK arrived"
                if not missing
                else f"gave up after {attempts_used} attempts; "
                f"{len(missing)} of {total} fragments unconfirmed"
            )
            return DeliveryResult(
                packet.packet_id,
                False,
                attempts_used,
                fragments_sent,
                missing=missing,
                stored=stored,
                note=note,
            )
        finally:
            self._ack_tracker.forget(packet.packet_id)

    def _transmit_fragments(
        self,
        profile: TransportProfile,
        fragments: list[bytes],
        indices: list[int],
        packet_id: str,
        destination: str,
    ) -> set[str]:
        """Transmit only the selected fragments on one transport.

        Used by the reliable sender: round 1 sends all fragments,
        later rounds send only the ones the receiver has not ACKed.
        Returns the node_ids that received at least one fragment.

        Routed fragments (v0.7): when a route to `destination` is
        known, each fragment is unicast to the next hop instead of
        broadcast; a fragment whose next hop is unreachable falls
        back to flooding, like in `_transmit`. Without a route the
        fragments flood as before. The ACKs that answer them route
        back along the fragments' return path (breadcrumbs, v0.7 —
        see `_handle_ack` and SPEC section 6.6).
        """
        reached: set[str] = set()
        route = (
            self._route_to(destination)
            if self.medium is not None and destination != BROADCAST_DESTINATION
            else None
        )
        if self.medium is not None:
            for index in indices:
                frag = fragments[index]
                if route is not None:
                    got = self.medium.transmit_to(
                        self.node_id, profile, frag,
                        packet_id, route.next_hop,
                    )
                    if got:
                        reached |= got
                        continue
                reached |= self.medium.transmit(
                    self.node_id, profile, frag, packet_id
                )
        return reached

    def send_location(
        self, destination: str, latitude: float, longitude: float, note: str = ""
    ) -> Packet:
        """Send a location (latitude/longitude) to a node.

        A malformed destination raises ValueError before anything is
        stored or sent (see `send_text`), and so does a note that
        takes the encoded packet over the 1,000,000-byte cap.
        """
        validate_unicast_destination(destination)
        _refuse_user_text_over_cap(MAX_PACKET_BYTES, note)
        # Reject coordinates the wire format itself cannot carry
        # (NaN/Infinity are malformed JSON, SPEC section 2.2) or that
        # are outside WGS84, instead of minting a packet every
        # receiver must drop — or worse, delivering nonsense.
        import math

        if not (math.isfinite(latitude) and -90.0 <= latitude <= 90.0):
            raise ValueError(f"latitude out of range: {latitude!r}")
        if not (math.isfinite(longitude) and -180.0 <= longitude <= 180.0):
            raise ValueError(f"longitude out of range: {longitude!r}")
        packet = self._create_packet(
            PacketType.LOCATION,
            destination,
            {"latitude": latitude, "longitude": longitude, "note": note},
        )
        self._send(packet)
        return packet

    def send_sos(
        self, message: str, latitude: float | None = None, longitude: float | None = None
    ) -> Packet:
        """Send an SOS as broadcast: every node receives and relays it.

        The SOS has conceptual priority (in v0.1 it is a broadcast like
        any other — queue prioritization is future work), but it already
        carries optional location for the rescue. A message that
        takes the encoded packet over the 1,000,000-byte cap raises
        ValueError instead of queueing a distress call nobody could
        ever receive (see `send_text`).
        """
        _refuse_user_text_over_cap(MAX_PACKET_BYTES, message)
        payload: dict = {"text": message}
        if latitude is not None and longitude is not None:
            payload["latitude"] = latitude
            payload["longitude"] = longitude
        packet = self._create_packet(PacketType.SOS, BROADCAST_DESTINATION, payload)
        self._send(packet)
        return packet

    def send_broadcast(
        self, text: str, category: str = "alert", official: bool = False
    ) -> Packet:
        """Send a BROADCAST packet: every node receives and relays it.

        A plain broadcast (``official=False``, the default) claims
        nothing and is delivered without any trust list. With
        ``official=True`` this node's key claims the official channel
        (SPEC section 9): receivers deliver it as an official
        announcement only when this key is on their trusted-official
        list — configured out of band — and otherwise count and drop
        it locally while still relaying it. Signing the claim does
        not make it official; the receivers' trust lists decide.
        Like an SOS, a broadcast that reaches nobody is queued in
        store-and-forward and retried when a neighbor appears. Text
        and category together take the encoded packet over the
        1,000,000-byte cap only by raising ValueError (see
        `send_text`); the official announcement shares this path.
        """
        _refuse_user_text_over_cap(MAX_PACKET_BYTES, text, category)
        packet = self._create_packet(
            PacketType.BROADCAST,
            BROADCAST_DESTINATION,
            {"text": text, "category": category, "official": official},
        )
        self._send(packet)
        return packet

    def send_official_announcement(
        self, text: str, category: str = "alert"
    ) -> Packet:
        """Send an official announcement signed with this node's key
        (SPEC section 9; see `send_broadcast`). Delivered as official
        only at nodes that trust this key out of band."""
        return self.send_broadcast(text, category=category, official=True)

    def send_payment_intent(
        self,
        payee: str,
        amount_cents: int,
        currency: str = "BRL",
        memo: str = "",
        valid_days: float = 7.0,
    ) -> Packet:
        """Send a signed payment intent to `payee` (SPEC section 8).

        The intent is signed twice: the intent's own signature is
        the payer's commitment ("I promise to pay `amount_cents`
        cents of `currency` to `payee`, until the expiry"), and the
        packet signature covers its transport. It travels like any
        unicast — routed when a route is known, flooded otherwise,
        queued in store-and-forward when nobody is reached.

        This is NOT money: no balance is checked, nothing settles,
        and promising the same money twice offline cannot be
        prevented — the signature only makes the promise provable
        later, when an external system settles the queue online.
        Receivers deliver it only when the intent's signature
        verifies as this node's commitment to them (see `_deliver`).

        The payee must be a well-formed node_id and the amount,
        currency and memo within the local payment bounds (see
        `rmp.payment`); anything else raises ValueError before the
        rotation chain is resolved or anything is stored or sent.
        The memo is already bounded far under the packet cap, but
        the intent passes the same send-size gate as every other
        originated packet: the cheap string pre-check runs before
        the field validation encodes a giant memo to measure it,
        and `_create_packet` measures the encoded packet exactly.
        """
        validate_unicast_destination(payee, field="payee")
        _refuse_user_text_over_cap(MAX_PACKET_BYTES, memo, currency)
        validate_payment_fields(amount_cents, currency, memo)
        # The payee follows the rotation chain, like every other
        # destination: an intent addressed to a retired address
        # names the current one, so payee == packet destination at
        # the delivery gate. Building through _create_packet also
        # keeps a revoked node from sending.
        payee = self.key_registry.resolve(payee)
        intent = create_intent(
            self.identity, payee, amount_cents,
            currency=currency, memo=memo, valid_days=valid_days,
        )
        packet = self._create_packet(
            PacketType.PAYMENT_INTENT, payee, {"intent": intent.to_dict()}
        )
        self._send(packet)
        return packet

    def decrypt_text(self, packet: Packet) -> str:
        """Decrypt the text of an encrypted TEXT packet, addressed to this node."""
        payload = packet.payload
        if not payload.get("encrypted"):
            return payload.get("text", "")
        envelope = {
            "ephemeral_pubkey": _b64decode(payload["ephemeral_pubkey"]),
            "nonce": _b64decode(payload["nonce"]),
            "ciphertext": _b64decode(payload["ciphertext"]),
        }
        return crypto.decrypt_with(self.identity.encryption_key, envelope).decode("utf-8")

    # -- receiving -------------------------------------------------------

    def receive(self, raw: bytes, via: str = "", from_node: str | None = None) -> str:
        """Receive raw bytes from a transport and hand them to the router.

        Returns the router's decision ("delivered", "relayed", "stored",
        "duplicate", "invalid", "dropped", "rate_limited"), "fragment" when a fragment
        arrived but the packet is not complete yet, "ack" when an ACK
        frame arrived, "beacon" when a presence beacon arrived,
        "rotation" when a key rotation arrived, "revocation" when a
        key revocation arrived, or "revoked" when a packet from a
        revoked origin was dropped.
        Malformed packets or ones with an invalid signature are
        discarded silently — no reply to the sender, so as not to give
        information to attackers.
        """
        if not isinstance(raw, (bytes, bytearray)):
            return "invalid"
        raw = bytes(raw)
        if len(raw) > MAX_PACKET_BYTES:
            # Receiver byte cap (SPEC 2.2), before any parsing: every
            # other frame type is capped at 200 bytes and a packet
            # frame over the reassembly cap could never have arrived
            # fragmented, so nothing legitimate is lost.
            return "invalid"
        # One frame, one store batch: a frame from a new neighbor
        # used to write the store file twice -- the discovery sweep
        # saved in its own batch, then routing the frame itself
        # stored the packet outside any batch. The whole dispatch
        # is the scope (packets and beacons are the paths that
        # mutate the store today; ACK, route, rotation and
        # revocation frames mutate none of it, and fragments reach
        # the store only through `_handle_packet`), so a received
        # frame costs at most one whole-file write, whatever it
        # triggers. Nothing else moves: transmit order inside the
        # frame is unchanged, the batch exits -- and saves, if
        # anything changed, also on the exception path -- before
        # the lock is released and its deferred callbacks drain,
        # and a synchronous transport that loops a transmit back
        # into this node's receive nests by depth (the lock is
        # re-entrant), so the whole cascade still saves once, at
        # the outermost exit. Durability is the batch's, stated in
        # `PacketStore.batch`: a crash mid-frame leaves the
        # pre-frame file, nothing stored beforehand lost.
        with self._lock, self.store.batch():
            # ACK frames first: they are not packets — record them
            # (sender side) and flood them onward (see _handle_ack).
            if is_ack(raw):
                self._handle_ack(raw)
                return "ack"
            # Presence beacons (v0.5): signed "I'm here" frames from a
            # direct neighbor. They are never relayed — a beacon only
            # proves the sender is in direct radio range.
            if is_beacon(raw):
                self._handle_beacon(raw)
                return "beacon"
            # Route updates (v0.7, distance-vector routing): signed
            # route advertisements from a direct neighbor. They are
            # never relayed either — a node only learns routes from
            # its own neighbors.
            if is_route_update(raw):
                self._handle_route_update(raw)
                return "route-update"
            # Key rotation / revocation frames (v0.7): signed key
            # announcements, flooded like ACKs (see _handle_rotation
            # and _handle_revocation).
            if is_rotation(raw):
                self._handle_rotation(raw)
                return "rotation"
            if is_revocation(raw):
                self._handle_revocation(raw)
                return "revocation"
            # Fragments: reassemble the whole packet before the
            # router sees anything. The signature is verified on the
            # reassembled packet, never on a single fragment.
            if is_fragment(raw):
                return self._handle_fragment(raw, from_node)
            try:
                packet = Packet.from_bytes(raw)
            except ValueError:
                return "invalid"
            return self._handle_packet(packet, from_node)

    def _note_neighbor(self, from_node: str | None) -> None:
        """Record that `from_node` spoke to us. A neighbor that
        (re)appears is a chance to deliver what was stored for it.

        This node is never its own neighbor: a relayed copy of its
        own packet (or one addressed to a retired alias) coming back
        must not record it as a peer in range. A sender with no
        accepted beacon is remembered with its last-heard time,
        bounded and expiring like a beacon neighbor (see
        MAX_HEARD_NEIGHBORS); a beacon neighbor's expiry is the
        presence table's job, so it is not tracked here."""
        if not from_node or from_node == self.node_id:
            return
        if from_node in self._old_node_ids:
            return
        is_new = from_node not in self.neighbors
        self.neighbors.add(from_node)
        if from_node not in self.presence:
            # Refresh moves the entry to the newest place, so the
            # cap below forgets the longest-silent sender first.
            self._heard_neighbors.pop(from_node, None)
            self._heard_neighbors[from_node] = self.presence.now()
            while len(self._heard_neighbors) > self.max_heard_neighbors:
                forgotten = next(iter(self._heard_neighbors))
                del self._heard_neighbors[forgotten]
                self.neighbors.discard(forgotten)
        if is_new:
            # Both sweeps in one batch: one store-file write.
            with self.store.batch():
                self.router.retry_pending(from_node)
                # A new neighbor is also the first chance to hand over a
                # broadcast/SOS stored when nobody was in range.
                self.router.retry_pending(BROADCAST_DESTINATION)

    def _handle_packet(self, packet: Packet, from_node: str | None) -> str:
        """A fully decoded packet: note the neighbor, then route it.

        Packets from a revoked origin are dropped before anything
        else (v0.7): not delivered, not relayed, not stored — and the
        sender is not recorded as a neighbor, so nothing stored for
        it is retried either.

        A packet whose canonical fields or payload schema are
        malformed is "invalid" before any of that (see
        `_packet_schema_valid`): before the router, so it is never
        remembered by deduplication and cannot poison a later
        genuine packet reusing its id, never charged to the
        origin's rate-limit budget, and the sender is not recorded
        as a neighbor on its say-so.

        A packet signed more than 300 s in the future is likewise
        "invalid" on the same terms (see
        `_packet_timestamp_too_far_future`), for every packet type,
        official BROADCAST included: a timestamp that cannot have
        happened yet is not credible, and refusing it here — before
        the revoked check, neighbor noting and the router — means
        no dedup poisoning, no store, no relay, no inbox entry and
        no neighbor recorded. Old packets are the opposite case
        and are still delivered: store-and-forward may legitimately
        carry a packet for days.
        """
        if not _packet_schema_valid(packet):
            return "invalid"
        if _packet_timestamp_too_far_future(packet):
            return "invalid"
        if self.key_registry.is_revoked(packet.origin):
            return "revoked"
        self._note_neighbor(from_node)
        return self.router.handle(packet)

    # -- presence beacons (v0.5, SPEC section 4.4) --------------------------

    def send_beacon(self) -> Beacon:
        """Announce this node to direct neighbors: a signed beacon with
        this node's X25519 public key, broadcast on all transports
        (simulated radio and loopback TCP peers alike).
        Neighbors that hear it discover this node and can encrypt
        messages to it automatically. Returns the beacon that was sent
        (with its counter, so tests can track it). A revoked node
        cannot beacon (see `revoke_self`)."""
        with self._lock:
            if self._revoked_self:
                raise RuntimeError("cannot beacon: this identity was revoked")
            self.prune_neighbors()
            # At the wire cap the counter resets to 1 instead of
            # passing it (a frame every peer rejects whole) or
            # throwing inside the beacon loop and going silent:
            # receivers already accept a lower counter with a newer
            # signed timestamp as a restart, so this is a defined
            # path, not new semantics.
            self._beacon_counter = (
                1 if self._beacon_counter >= MAX_WIRE_COUNTER
                else self._beacon_counter + 1
            )
            beacon = Beacon.create(self.identity, self._beacon_counter)
            self._broadcast_raw(
                beacon.to_bytes(), f"beacon:{self.node_id}:{beacon.counter}"
            )
            return beacon

    def start_beaconing(
        self, interval_s: float = DEFAULT_BEACON_INTERVAL_S
    ) -> None:
        """Send a beacon now and then every `interval_s` seconds, in
        the background (daemon thread). Calling it twice does nothing
        the second time; `stop_beaconing()` ends it. A failed beacon
        never kills the node: it is skipped and the next one is still
        sent.

        The first beacon goes out immediately, not after one interval:
        waiting a full 30 s before the first announcement meant a
        freshly started node could not be discovered at all during
        that window, and on a real radio (BLE scan duty cycle, GATT
        connection setup) a link that formed just after a scheduled
        beacon then waited another whole interval for the next one --
        field-test discovery read as failure while the mesh was only
        waiting for its own timer. Inference from the code, not a
        phone measurement."""
        with self._lock:
            if self._beacon_thread is not None and self._beacon_thread.is_alive():
                return
            self._beacon_stop = threading.Event()
            stop = self._beacon_stop

            def _loop() -> None:
                while True:
                    try:
                        self.send_beacon()
                        # Routes are refreshed on the same schedule as
                        # presence (v0.7): a full advertisement each
                        # round, so neighbors and routes expire together.
                        self.advertise_routes()
                        # Queued packets get a retry on the same round
                        # (see _retry_queued_for_known_neighbors): the
                        # radio path can come back while the
                        # destination is already a known neighbor, and
                        # no new-neighbor event will ever fire to
                        # retry them.
                        self._retry_queued_for_known_neighbors()
                    except Exception:
                        pass
                    if stop.wait(interval_s):
                        break

            self._beacon_thread = threading.Thread(target=_loop, daemon=True)
            self._beacon_thread.start()

    def stop_beaconing(self) -> None:
        """Stop the background beacon thread (see `start_beaconing`)."""
        with self._lock:
            if self._beacon_stop is not None:
                self._beacon_stop.set()
            thread = self._beacon_thread
            self._beacon_thread = None
            self._beacon_stop = None
        if thread is not None:
            thread.join(timeout=2)

    def prune_neighbors(self, now: float | None = None) -> list[str]:
        """Remove neighbors silent for longer than the expiry time (see
        `NeighborTable`) — and drop their learned encryption keys with
        them, so automatic encryption stops for a node that is gone.
        Routes via a removed neighbor are dropped too, and a
        retraction is advertised for each of them (through the
        triggered-route budget), so downstream nodes drop their
        copy at once instead of waiting for expiry.
        Returns the removed node_ids. Also keeps the plain `neighbors`
        set in sync with the presence table. Neighbors learned from
        packets alone expire on the same silence horizon (see
        MAX_HEARD_NEIGHBORS): without this they stayed "current"
        forever, so the queued-send retry and the reached-neighbors
        approximation kept treating a long-gone peer as in range."""
        current = self.presence.now() if now is None else now
        removed = self.presence.prune(current)
        expired_heard = [
            node_id
            for node_id, last_heard in self._heard_neighbors.items()
            if current - last_heard > self.presence.expiry_s
        ]
        for node_id in expired_heard:
            del self._heard_neighbors[node_id]
            if node_id not in removed:
                removed.append(node_id)
        retracted: list[tuple[str, int, int]] = []
        for node_id in removed:
            self.neighbors.discard(node_id)
            self._heard_neighbors.pop(node_id, None)
            self._contact_keys.pop(node_id, None)
            for route in self.routes.remove_via(node_id):
                retracted.append(
                    (route.destination, INFINITY_METRIC, route.seqno)
                )
        if retracted:
            # Neighbor-expiry retractions are triggered updates too
            # (time-bounded by the expiry, but a neighbor that
            # keeps expiring and returning still draws them), so
            # they share the triggered-route budget and the
            # per-destination cap. The routes are already dropped
            # locally above, whatever the budget says.
            self._advertise_entries(retracted, triggered=True)
        return removed

    def neighbor_infos(self):
        """Live beacon neighbors, sorted by node_id (mirrors the Rust
        node's ``neighbors``; named ``neighbor_infos`` here because
        ``neighbors`` is the heard-from set). Expired neighbors are
        pruned first — with the same key/route cleanup and
        retractions as `prune_neighbors` — so a neighbor silent past
        the expiry horizon is never listed as current. The returned
        list and its entries are snapshot copies: mutating them does
        not touch the table. Neighbors heard from packets alone (no
        accepted beacon yet) are not listed; they are in
        `heard_neighbors`."""
        self.prune_neighbors()
        return [
            replace(info, reception=type(info.reception)(
                info.reception, maxlen=info.reception.maxlen))
            for info in sorted(
                self.presence.all(), key=lambda info: info.node_id)
        ]

    def heard_neighbors(self) -> list[str]:
        """Node ids heard from directly by packet alone (no accepted
        beacon yet), sorted — mirrors the JavaScript node's
        ``heardNeighbors`` and the Rust node's ``heard_neighbors``.
        Expired entries are pruned first, as in `neighbor_infos`, so
        a sender silent past the horizon is never listed as current.
        Beacon neighbors are not listed here; they are in
        `neighbor_infos`. A snapshot: mutating it does not touch the
        table. (The plain ``neighbors`` set mixes both kinds and
        prunes nothing, so it can list a long-gone peer.)"""
        self.prune_neighbors()
        return sorted(self._heard_neighbors)

    def known_encryption_key(self, node_id: str) -> bytes | None:
        """The X25519 public key learned from `node_id`'s beacon, or
        None when the node was never discovered (or has expired).
        Expired neighbors are pruned first, as in the JavaScript and
        Rust nodes, so a gone neighbor's key is forgotten here even
        when no beacon round has pruned it yet; a rotation-learned
        contact key survives pruning. The id is not resolved through
        the rotation chain (as in Rust): after a rotation the old
        address's key is gone and the new address's is the one
        known."""
        self.prune_neighbors()
        return self._contact_keys.get(node_id)

    def _handle_beacon(self, raw: bytes) -> None:
        """A beacon frame arrived: validate it (signature, counter,
        rate limit — see `NeighborTable.update`) and, when accepted,
        record the neighbor and its X25519 key for automatic E2EE. A
        forged, replayed, stale, or rate-limited beacon is dropped
        silently — a stale one especially gets no clock warning,
        because an old frame is exactly what a replay looks like,
        and warning on it would let a replayed frame accuse a
        neighbor whose clock is fine. A future-dated one (the
        sender's clock far ahead of this phone's) sets
        `last_beacon_warning` instead, because the operator can fix
        a clock and a future frame cannot be a replay from the
        past. Beacons are never relayed: presence means direct
        radio range."""
        try:
            beacon = Beacon.from_bytes(raw)
        except ValueError:
            return
        # A revoked node stays silent here too: its beacons are
        # ignored, so it cannot rejoin the neighbor table (v0.7).
        if self.key_registry.is_revoked(beacon.node_id):
            return
        # This node is never its own neighbor: an echoed copy of its
        # own beacon (current id or a retired alias) must not list
        # it in its own neighbor table or destination choices.
        if beacon.node_id == self.node_id or (
            beacon.node_id in self._old_node_ids
        ):
            return
        self.prune_neighbors()
        result = self.presence.update(beacon)
        if result == "future-timestamp":
            skew_minutes = round(
                (beacon.timestamp_us / 1_000_000 - time.time()) / 60
            )
            self._beacon_warning_node = beacon.node_id
            self.last_beacon_warning = (
                f"A neighbor's clock is about {skew_minutes} minutes "
                "ahead of this phone's clock, so its beacons are "
                "being rejected and it will not appear as a neighbor. "
                "Set both phones to automatic date and time, then "
                "wait for the next beacon round."
            )
            return
        # Every other rejection ("stale-timestamp", "replay",
        # "bad-signature", "rate-limited", "table-full") is a
        # silent drop: no neighbor, no key, no warning change.
        if result != "accepted":
            return
        if self._beacon_warning_node == beacon.node_id:
            self._beacon_warning_node = None
            self.last_beacon_warning = ""
        is_new = beacon.node_id not in self.neighbors
        self.neighbors.add(beacon.node_id)
        # The presence table governs this neighbor's expiry now.
        self._heard_neighbors.pop(beacon.node_id, None)
        self._remember_contact_key(beacon.node_id, beacon.encryption_pubkey)
        if is_new:
            # Both sweeps in one batch: one store-file write.
            with self.store.batch():
                self.router.retry_pending(beacon.node_id)
                self.router.retry_pending(BROADCAST_DESTINATION)

    # -- distance-vector routing (v0.7, SPEC section 4.7) -----------------

    def advertise_routes(self) -> int:
        """Advertise the full route table to direct neighbors: this
        node's own route (metric 0, its own sequence number) plus
        every route it knows, in frames of at most
        MAX_ROUTES_PER_UPDATE entries each. Returns the number of
        frames sent. Expired routes are pruned first (silently — no
        retraction: expiry is lazy and symmetric, so a retraction
        would add traffic for no new information).

        Exempt from the triggered-route budget (see
        DEFAULT_TRIGGERED_ROUTE_BUDGET): this is the node's own
        periodic decision, and the safety net that carries live
        routes whose triggered update suppression held back.

        A revoked node cannot advertise (see `revoke_self`)."""
        with self._lock:
            if self._revoked_self:
                raise RuntimeError("cannot advertise routes: this identity was revoked")
            self.routes.prune()
            entries = [(self.node_id, 0, self.routes.own_seqno)]
            entries += [
                (route.destination, route.metric, route.seqno)
                for route in self.routes.all_routes()
            ]
            return self._advertise_entries(entries)

    def _advertise_entries(
        self, entries: list[tuple[str, int, int]], triggered: bool = False
    ) -> int:
        """Send `entries` — (destination, metric, seqno) triples — to
        direct neighbors as signed route-update frames, at most
        MAX_ROUTES_PER_UPDATE entries per frame (a frame must fit a
        LoRa frame). Returns the number of frames sent. An empty
        list sends nothing.

        `triggered=True` is the budgeted path (see
        DEFAULT_TRIGGERED_ROUTE_BUDGET), for the updates a table
        change draws at once: entries whose destination already
        drew MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION
        triggered emissions inside the sliding window are filtered
        out first, the rest are chunked exactly as the periodic
        path chunks them (the wide-encoding split included), one
        aggregate budget slot is reserved per frame about to go
        out, and only then are that frame's destinations recorded.
        A suppressed frame therefore counts for nobody — neither
        the aggregate nor any destination — and leaves no state
        blocking a later attempt once the window slides. The local
        table was already applied by the caller either way; only
        the emission is ever suppressed. The per-destination cap
        is re-checked per frame, not only at the filter: delivery
        on the simulated medium is synchronous, so a cascade
        re-entering this node between chunks must not be able to
        push a later chunk's destination past the cap.
        """
        if triggered:
            # Expired destinations leave the map once, here, not
            # once per entry (see `_prune_triggered_route_destinations`).
            self._prune_triggered_route_destinations()
            entries = [
                entry for entry in entries
                if self._triggered_route_destination_allowed(entry[0])
            ]
        frames = 0
        chunks = [
            entries[i:i + MAX_ROUTES_PER_UPDATE]
            for i in range(0, len(entries), MAX_ROUTES_PER_UPDATE)
        ]
        while chunks:
            chunk = chunks.pop(0)
            if triggered:
                chunk = [
                    entry for entry in chunk
                    if self._triggered_route_destination_allowed(entry[0])
                ]
                if not chunk:
                    continue
            update = RouteUpdate(
                signer_pubkey=self.identity.public_key_bytes,
                entries=tuple(chunk),
            ).sign(self.identity.sign, self.identity.public_key_bytes)
            raw = encode_route_update(update)
            if len(raw) > MAX_ROUTE_UPDATE_BYTES and len(chunk) > 1:
                # Wide metric/seqno encodings can push a full chunk
                # past the 200-byte frame cap every receiver now
                # enforces (SPEC 6.3): send the entries one per
                # frame instead of emitting a frame peers reject.
                chunks = [[entry] for entry in chunk] + chunks
                continue
            if triggered:
                # Reserve before transmission, record the frame's
                # destinations only on a granted slot, and both
                # before the broadcast: a cascade re-entering this
                # node on the same thread must already see this
                # frame counted, or neither cap would hold.
                reserved_at = self._reserve_triggered_route_frame()
                if reserved_at is None:
                    continue  # suppressed: counts for nobody
                for destination, _metric, _seqno in chunk:
                    self._triggered_route_destination_times.setdefault(
                        destination, []
                    ).append(reserved_at)
            self._broadcast_raw(
                raw, f"route:{self.node_id}:{self._route_frame_seq}"
            )
            self._route_frame_seq += 1
            frames += 1
        return frames

    def _prune_triggered_route_destinations(self) -> None:
        """Drop every triggered-route destination whose emissions
        all fell out of the sliding window (and the expired times
        of the rest), so the map only ever holds destinations
        emitted inside the current window.

        Called once at the start of a triggered advertisement,
        never per entry: the per-destination check below used to
        rebuild this whole map on every call, so one advertisement
        cost its entry count times the map size -- both inside the
        declared caps at once (a full 1,024-route table retracting
        on neighbor expiry, against the 512 destinations 256
        budgeted two-entry frames can record), measured in
        simulation at roughly 415 ms of CPU for an advertisement
        the spent budget then suppressed whole, against roughly
        44 ms with an empty map. The map stays bounded by the same
        construction as before: destinations are recorded only
        inside a triggered advertisement, every triggered
        advertisement prunes the whole map before recording any,
        and one advertisement records at most the destinations of
        its budgeted frames. A destination expiring mid-call (the
        window slides while chunks go out) may linger unqueried
        until the next triggered advertisement prunes it; it can
        neither block nor allow anything meanwhile, because the
        check below always prunes the destination it judges."""
        cutoff = self.presence.now() - self.control_frame_window_s
        self._triggered_route_destination_times = {
            dest: kept
            for dest, times in self._triggered_route_destination_times.items()
            if (kept := [t for t in times if t > cutoff])
        }

    def _triggered_route_destination_allowed(self, destination: str) -> bool:
        """True when `destination` drew fewer than
        MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION triggered
        route emissions inside the sliding window. This
        destination's expired times are pruned on the way (an
        emptied destination leaves the map), so the verdict is
        exactly the one the old whole-map rebuild gave -- the
        other destinations' times never entered it -- while the
        whole map is pruned once per advertisement, in
        `_prune_triggered_route_destinations`."""
        cutoff = self.presence.now() - self.control_frame_window_s
        times = self._triggered_route_destination_times.get(destination)
        if times is None:
            return True
        kept = [t for t in times if t > cutoff]
        if kept:
            self._triggered_route_destination_times[destination] = kept
        else:
            del self._triggered_route_destination_times[destination]
        return len(kept) < MAX_TRIGGERED_ROUTE_EMISSIONS_PER_DESTINATION

    def _reserve_triggered_route_frame(self) -> float | None:
        """Charge one triggered route-update frame against the
        triggered-route budget (see DEFAULT_TRIGGERED_ROUTE_BUDGET),
        with the control budget's semantics: same sliding window,
        same injectable presence clock, one logical frame is one
        count across every profile and TCP peer, charged before
        transmission. Returns the emission time when the frame may
        go out — the caller records that frame's destinations at
        it — or None when the window is full, recording nothing."""
        now = self.presence.now()
        cutoff = now - self.control_frame_window_s
        self._triggered_route_frame_times = [
            t for t in self._triggered_route_frame_times if t > cutoff
        ]
        if len(self._triggered_route_frame_times) >= self.triggered_route_budget:
            return None
        self._triggered_route_frame_times.append(now)
        return now

    def _handle_route_update(self, raw: bytes) -> None:
        """A route-update frame arrived: verify it (signature, sender
        is a current neighbor — see ``rmp/routing.py``), apply each
        entry to the route table, and — when the table changed —
        advertise just the changed entries onward (a triggered
        update, like Babel's, through the triggered-route budget):
        neighbors learn the better route at once instead of waiting
        for the next periodic advertisement.
        A malformed, forged, or out-of-neighborhood update is ignored
        silently. Route updates are never relayed as frames: each
        node advertises its *own* table, so an update only ever
        travels one hop."""
        try:
            update = decode_route_update(raw)
        except ValueError:
            return
        sender_id = crypto.node_id_from_public_key(update.signer_pubkey)
        # A revoked node stays silent here too: its updates are
        # ignored, so it cannot inject routes (v0.7).
        if self.key_registry.is_revoked(sender_id):
            return
        # Only a direct neighbor may advertise routes: an update is
        # accepted only from a node in the presence table (proven
        # nearby by its signed beacons).
        if sender_id not in self.presence:
            return
        if not update.verify(sender_id):
            return
        changed: list[tuple[str, int, int]] = []
        # The cost of the link this update arrived on, from the
        # beacons measured from this neighbor (ETX-like, v0.7): a
        # lossy direct link costs more than a clean two-hop path, so
        # the table prefers the clean path. Unknown neighbors cannot
        # reach this code (only current neighbors may advertise), so
        # the quality is always measured — None still falls back to
        # LINK_COST inside link_cost_for_quality.
        link_cost = link_cost_for_quality(self.presence.link_quality(sender_id))
        for destination, metric, seqno in update.entries:
            if destination == self.node_id:
                continue  # never route to self via a neighbor
            before = self.routes.lookup(destination)
            result = self.routes.update(
                destination, sender_id, seqno, metric, link_cost=link_cost
            )
            after = self.routes.lookup(destination)
            if result == "accepted" and after is not None:
                # Triggered update only when the route is NEW: a
                # better path to a known destination (a new next hop
                # or a lower metric) rides the next periodic
                # advertisement instead. During convergence a node can
                # improve the same route many times (a long detour,
                # then shorter and shorter paths, each through a
                # different neighbor); advertising every improvement
                # would re-flood the mesh for each one — at N=50 that
                # was 41,508 control frames to converge, against
                # 5,600 with this rule. Reachability still converges
                # in one triggered round; only the metric takes a few
                # periodic rounds to settle, and a packet sent in that
                # window takes the longer path it already knows (it
                # still arrives if the path fits TTL 5).
                if before is None:
                    changed.append((destination, after.metric, after.seqno))
            elif result == "retracted" and before is not None:
                # Propagate the retraction downstream: the route is
                # gone here too, so neighbors must drop their copy.
                changed.append((destination, INFINITY_METRIC, seqno))
        if changed:
            # The table above is already applied, whatever happens
            # here: the triggered emission is budgeted in aggregate
            # and per destination (see DEFAULT_TRIGGERED_ROUTE_BUDGET),
            # because a current neighbor alternating one destination
            # finite/infinite qualifies for a triggered update every
            # time. What suppression holds back, the periodic
            # advertisement carries for live routes; a suppressed
            # retraction leaves a stale downstream copy until its
            # own expiry.
            self._advertise_entries(changed, triggered=True)

    # -- key rotation and revocation (v0.7, SPEC section 4.6) -------------

    def _reserve_control_frame(self) -> bool:
        """Charge one attacker-triggerable control frame against
        the global emission budget (see
        DEFAULT_CONTROL_FRAME_BUDGET). True when the frame may be
        emitted — and is then counted, whatever transport carries
        it: one logical frame is one count, across every profile
        and TCP peer, and a unicast that falls back to flooding
        is still one. False when the sliding window is full: the
        caller emits nothing and records nothing, so a suppressed
        frame neither extends the window nor leaves state that
        blocks a later retry once the window slides.

        The window runs on the presence table's monotonic clock
        (injectable in tests), the same clock packet-heard
        neighbors are timestamped on. The charge is recorded
        before transmission: delivery is synchronous on the
        simulated medium, so a frame emitted in reaction to this
        one, re-entering this node on the same thread, must
        already see it counted or the cap would not hold.
        """
        now = self.presence.now()
        cutoff = now - self.control_frame_window_s
        self._control_frame_times = [
            t for t in self._control_frame_times if t > cutoff
        ]
        if len(self._control_frame_times) >= self.control_frame_budget:
            return False
        self._control_frame_times.append(now)
        return True

    def _remember_rotation(self, key: tuple[str, str], ttl: int) -> None:
        """Remember a forwarded rotation and the TTL it was
        forwarded at (bounded flood deduplication). Updating an
        existing entry keeps its eviction place."""
        self._seen_rotations[key] = ttl
        while len(self._seen_rotations) > self.max_seen_rotations:
            self._seen_rotations.pop(next(iter(self._seen_rotations)))

    def _remember_revocation(self, node_id: str, ttl: int) -> None:
        """Remember a forwarded revocation and the TTL it was
        forwarded at (bounded flood deduplication). Updating an
        existing entry keeps its eviction place."""
        self._seen_revocations[node_id] = ttl
        while len(self._seen_revocations) > self.max_seen_revocations:
            self._seen_revocations.pop(next(iter(self._seen_revocations)))

    def _handle_rotation(self, raw: bytes) -> None:
        """A rotation frame arrived: verify it, record it, and flood
        it onward once — unless this node already saw it or its TTL
        is spent. A malformed or forged rotation is ignored silently.

        When applied, the learned X25519 key moves from the old
        address to the new one (so automatic E2EE keeps working), and
        a rotated *official* key moves the trust with it: the old
        official key stops being official, the new one takes over.

        The frame is remembered for flood deduplication only once
        the registry accepts it (applied, or a duplicate of a
        rotation already recorded): remembering it first let a
        forged copy racing ahead of the genuine announcement —
        same old and new ids, garbage signature — poison the
        seen set, so the genuine rotation was dropped as a
        duplicate and never applied or flooded here. A rejected
        frame (forged, future-dated, revoked origin) is forgotten
        at once, so the genuine frame still applies when it
        arrives; the price is one verification per forged copy,
        the same price packets already pay (SPEC section 4.5).

        Forwarding is charged to the control-frame budget (see
        `_reserve_control_frame`): distinct valid rotations are
        cheap to mint, and each one used to draw a flood forward
        here at the attacker's rate. When the budget is spent the
        rotation still applies locally — registry, contact key,
        official trust — but is not forwarded and NOT remembered
        as seen, so a later duplicate copy (the registry calls
        it a duplicate; the seen set does not know it) attempts
        the forward again once the window slides.

        Deduplication remembers the best TTL forwarded at, not
        just the frame: the TTL is unsigned, so a deflated TTL-2
        exact copy (or a long honest detour) forwarded at TTL 1
        used to make the later healthy TTL-5 copy read as a
        duplicate, and nodes beyond the next hop never learned
        the rotation. A strictly healthier exact copy floods
        again -- the router's better-TTL packet exception, for
        control frames -- still through the registry duplicate
        and exact-signed-fields match, still budget-charged, and
        a budget-suppressed healthier copy leaves the stored
        best unchanged so a later copy retries. The staircase
        price is bounded: at most four forwards per frame per
        node (TTL 2, 3, 4, 5), each charged, and inflating to 5
        in one shot was already possible (SPEC section 4.6).
        """
        try:
            announcement = RotationAnnouncement.from_bytes(raw)
        except ValueError:
            return
        key = (announcement.old_node_id, announcement.new_node_id)
        if announcement.ttl <= self._seen_rotations.get(key, -1):
            return  # forwarded already with as many hops left
        # A strictly healthier copy falls through: the registry
        # answers "duplicate" and the exact-signed-fields match
        # below decides, so only the recorded frame re-floods.
        result = self.key_registry.apply_rotation(announcement)
        if result not in ("applied", "duplicate"):
            return
        if result == "duplicate" and (
            self.key_registry.rotation_for(announcement.old_node_id)
            != announcement.new_node_id
        ):
            # A conflicting second rotation for the same old key:
            # the registry keeps the first, and this node does not
            # forward a rotation it did not apply — a downstream
            # node that never saw the first would apply the second
            # and the mesh would diverge. Remembered at the
            # maximum TTL, so no healthier copy re-opens it.
            self._remember_rotation(key, MAX_KEY_FRAME_TTL)
            return
        if result == "duplicate":
            # The registry answers "duplicate" before verifying, and
            # the recorded (old, new) pair alone does not identify
            # the genuine frame: a thief holding the old key can
            # sign a second valid rotation naming the same pair
            # with the THIEF's X25519 key. Flooding that would make
            # downstream nodes that never saw the genuine frame
            # encrypt to the thief -- the mesh diverging on the
            # encryption key. So only an exact copy of the recorded
            # signed fields (TTL may differ hop to hop) falls
            # through, as the retry of a budget-suppressed
            # forwarding. Anything else -- forged, or genuine with
            # different signed fields -- is neither forwarded nor
            # remembered: remembering it under the genuine pair
            # would block the genuine copy's retry (see the budget
            # below). A node whose FIRST copy is the thief's still
            # applies it; that race is the honest limit of SPEC
            # section 4.6, and the defense is revocation.
            known = self.key_registry.recorded_rotation(
                announcement.old_node_id
            )
            if known is None or (
                known.old_pubkey,
                known.new_pubkey,
                known.new_enc_pubkey,
                known.timestamp_us,
                known.signature,
            ) != (
                announcement.old_pubkey,
                announcement.new_pubkey,
                announcement.new_enc_pubkey,
                announcement.timestamp_us,
                announcement.signature,
            ):
                return
        if result == "applied":
            # The announcement carries the new X25519 key: peers
            # encrypt to it immediately, even if they never saw
            # the node's new beacon. The old address's key is
            # dropped with the move.
            self._contact_keys.pop(announcement.old_node_id, None)
            self._remember_contact_key(
                announcement.new_node_id, announcement.new_enc_pubkey
            )
            if announcement.old_pubkey in self.trusted_official_keys:
                self.trusted_official_keys.discard(announcement.old_pubkey)
                self.trusted_official_keys.add(announcement.new_pubkey)
        if announcement.ttl <= 1:
            # Spent TTL: applied locally, but NOT remembered as
            # seen. The TTL is unsigned, so anyone who heard the
            # genuine announcement can re-emit the exact signed
            # fields at TTL 1 (a long honest path delivers such a
            # copy too); remembering it made the later healthy-TTL
            # exact copy read as a duplicate of a frame this node
            # never emitted, and downstream kept encrypting to the
            # retired key (SPEC section 4.6). A repeated spent
            # copy costs one registry-duplicate match against the
            # recorded fields -- no emission, no budget charge.
            return
        if not self._reserve_control_frame():
            return  # applied locally, not forwarded, not seen
        self._remember_rotation(key, announcement.ttl)
        self._broadcast_raw(
            announcement.forwarded().to_bytes(),
            f"rotation:{announcement.old_node_id}:{announcement.new_node_id}",
        )

    def _handle_revocation(self, raw: bytes) -> None:
        """A revocation frame arrived: verify it (self-signed or by a
        trusted official key), record it permanently, drop the node
        locally, and flood it onward once — unless already seen or
        its TTL is spent. A malformed, forged, or untrusted
        revocation is ignored silently.

        A revocation of this node's own key (only possible if the
        signer holds this node's private key, or an official key
        revoked it) stops this node from sending, like `revoke_self`.

        Remembered for flood deduplication only once the registry
        accepts it (applied, or a duplicate of a revocation
        already recorded), like rotations above: the revoked
        node_id is public, so remembering first let anyone
        pre-poison the seen set with a forged revocation naming
        the victim — the genuine revocation of a compromised key
        then read as a duplicate and was never applied or flooded
        here, and the compromised key kept working. A rejected
        frame (forged, untrusted revoker, future-dated) is
        forgotten at once.

        Forwarding is charged to the control-frame budget, like
        rotations above: when the budget is spent the revocation
        still applies locally — registry, neighbor and route
        removal, trust — but is not forwarded and NOT remembered
        as seen, so a later duplicate copy attempts the forward
        again once the window slides.
        """
        try:
            revocation = Revocation.from_bytes(raw)
        except ValueError:
            return
        if revocation.ttl <= self._seen_revocations.get(
            revocation.node_id, -1
        ):
            return  # forwarded already with as many hops left
        # A strictly healthier copy falls through to the registry
        # duplicate and exact-signed-fields match below.
        result = self.key_registry.apply_revocation(
            revocation, self.trusted_official_keys
        )
        if result not in ("applied", "duplicate"):
            return
        if result == "duplicate":
            # The registry answers "duplicate" before verifying.
            # Only a duplicate copy of the recorded revocation
            # itself (same signed fields; TTL may differ hop to
            # hop) falls through, as the retry of a
            # budget-suppressed forwarding. A mismatch is neither
            # forwarded nor remembered, forged or genuine:
            # remembering a different genuine revocation of the
            # same key (the thief who stole it can sign one with
            # another reason) made the recorded copy read as seen,
            # so NO revocation ever flooded from this relay and
            # downstream kept accepting the stolen key.
            known = self.key_registry.revocation_for(revocation.node_id)
            if known is None or (
                known.pubkey,
                known.revoker_pubkey,
                known.reason,
                known.timestamp_us,
                known.signature,
            ) != (
                revocation.pubkey,
                revocation.revoker_pubkey,
                revocation.reason,
                revocation.timestamp_us,
                revocation.signature,
            ):
                return
        if result == "applied":
            self.neighbors.discard(revocation.node_id)
            self._heard_neighbors.pop(revocation.node_id, None)
            self._contact_keys.pop(revocation.node_id, None)
            self.presence.remove(revocation.node_id)
            # Routes via the revoked node are dropped (silently:
            # the revocation itself already floods, and it says
            # nothing about routes — the next periodic
            # advertisement simply omits them).
            self.routes.remove_via(revocation.node_id)
            self.trusted_official_keys.discard(revocation.pubkey)
            if revocation.node_id == self.node_id:
                self._revoked_self = True
        if revocation.ttl <= 1:
            # Spent TTL: applied locally, NOT remembered, like
            # rotations above -- and sharper here: the TTL is
            # unsigned, so the thief could re-emit a stolen key's
            # genuine revocation at TTL 1 and suppress its flood
            # at this relay with one frame, leaving downstream
            # accepting the stolen key (SPEC section 4.6).
            return
        if not self._reserve_control_frame():
            return  # applied locally, not forwarded, not seen
        self._remember_revocation(revocation.node_id, revocation.ttl)
        self._broadcast_raw(
            revocation.forwarded().to_bytes(),
            f"revocation:{revocation.node_id}",
        )

    # -- ACKs (v0.4, SPEC section 6.6) ---------------------------------------

    def _broadcast_raw(self, raw: bytes, packet_id: str) -> None:
        """Transmit raw bytes (a beacon, ACK, route update, rotation
        or revocation frame) on all transports: every simulated
        profile that can carry the frame, and every loopback TCP
        peer. ACK deliveries are recorded by the medium under the
        original packet_id, like the fragments they answer.

        TCP peers used to be excluded here, so two nodes talking
        only over TCP could exchange packets but never discover
        each other's keys, ACK a fragmented send, or learn a
        rotation — the Rust transport (impl-rs/src/transport.rs)
        sending every frame over TCP exposed the asymmetry. A TCP
        peer is a configured direct neighbor; each frame type
        still verifies itself on receipt."""
        if self.medium is not None:
            for profile in self.profiles:
                if len(raw) > profile.max_payload_bytes:
                    continue  # never send a frame a transport cannot carry
                self.medium.transmit(self.node_id, profile, raw, packet_id)
        if self._tcp is not None:
            for addr in list(self._tcp_peers):
                host, port = addr.rsplit(":", 1)
                LoopbackTCPTransport.send(host, int(port), raw)

    def _transmit_raw_to(
        self, raw: bytes, packet_id: str, target_id: str
    ) -> set[str]:
        """Transmit raw bytes (an ACK frame) to ONE node only, on all
        simulated transports that can carry them. Returns the node_ids
        that received the frame (``{target_id}`` when the directed
        transmission reached it, empty when it did not — out of range,
        offline, too large, or lost). The caller falls back to
        flooding when nothing was reached."""
        reached: set[str] = set()
        if self.medium is not None:
            for profile in self.profiles:
                if len(raw) > profile.max_payload_bytes:
                    continue  # never send a frame a transport cannot carry
                reached |= self.medium.transmit_to(
                    self.node_id, profile, raw, packet_id, target_id
                )
        return reached

    def _remember_ack(self, key: tuple[str, int, bytes, bytes], ttl: int) -> None:
        """Remember a forwarded ACK and the TTL it was forwarded
        at (bounded flood deduplication). Updating an existing
        entry keeps its eviction place."""
        self._seen_acks[key] = ttl
        while len(self._seen_acks) > self.max_seen_acks:
            self._seen_acks.pop(next(iter(self._seen_acks)))

    def _addressed_here(self, node_id: str | None) -> bool:
        """True when `node_id` is this node: its current address or
        one it retired by rotation and keeps as a delivery alias.

        Fragment handling treats an alias as this node for
        completion, never for partials (see `_handle_fragment`):
        the router already delivers alias packets here, so a
        completion or a reset is this node's to answer, signed
        with the current key — but fragments are unauthenticated,
        and a sender that never learned the rotation cannot tell
        that signer from a stranger's, so it would reject every
        partial ACK and forward it onward, up to one flood per
        fragment. Alias loss recovery stays coarse by decision:
        whole retransmission rounds, no partial bitmaps.
        """
        return node_id is not None and (
            node_id == self.node_id or node_id in self._old_node_ids
        )

    def _remember_breadcrumb(
        self, packet_id: str, destination: str, from_node: str
    ) -> None:
        """Remember the return path for one fragmented packet (v0.7,
        routed ACKs — see ``rmp/ack.py``): `from_node` is the neighbor
        that delivered the completing fragment of the first verified
        reassembly of `packet_id` addressed to `destination`, so an
        ACK for that packet can be unicast back toward the origin
        instead of flooded. The destination is part of the key — an
        id is only unique per origin, and the ACK's signer names its
        destination, so the same id addressed elsewhere keeps its
        own return path instead of inheriting this one's neighbor
        (a unicast to the wrong neighbor that happens to be
        reachable never falls back to flooding, and the ACK dies
        there). First verified completion wins: later copies of the
        packet arrive from other neighbors (including downstream
        relays), but the first verified path back to the origin is
        kept. The table is bounded (oldest entries evicted first);
        a missing entry is harmless — the ACK falls back to
        flooding.
        """
        key = (packet_id, destination)
        if key not in self._ack_breadcrumbs:
            self._ack_breadcrumbs[key] = from_node
            while len(self._ack_breadcrumbs) > self.max_ack_breadcrumbs:
                self._ack_breadcrumbs.pop(next(iter(self._ack_breadcrumbs)))

    def _breadcrumb_for(self, packet_id: str, signer_id: str) -> str | None:
        """The return-path neighbor for an ACK, or None to flood.

        The exact key wins first, in every implementation: the
        signer is the destination the breadcrumb was stored under,
        so that entry is the return path and no scan runs. Only on
        an exact miss may the destination have rotated since the
        fragments passed -- the breadcrumb names a retired address,
        the ACK is signed by a successor -- so the newest entries
        are scanned for the same packet_id whose stored
        destination's recorded chain contains the signer. The scan
        is bounded at the table's default size
        (``MAX_ACK_BREADCRUMBS``) however large the table was
        configured, and it is pure airtime saving: a relay that
        never learned the rotation, or a packet older than the
        scan, floods exactly as before. The caller has already
        verified the ACK's signature, and every breadcrumb was
        recorded from a verified completion, so the scan trusts
        nothing the exact lookup did not.

        Ambiguity among chain matches floods. An id is only unique
        per origin, so two retired addresses of one chain can hold
        breadcrumbs for the same packet_id through different
        neighbors -- packets reusing the id, built before different
        rotations -- and the ACK itself names neither. Picking the
        newest would unicast to a reachable wrong neighbor, and a
        unicast that reaches somebody never falls back to flooding:
        the ACK would die there and the sender would report failure
        for a delivered message. Only chain matches that agree on
        one neighbor unicast; anything else costs airtime, never
        delivery. (A conflicting entry older than the scan is not
        seen, exactly as a return path older than the scan is not
        found.) An exact entry beside a chain match through another
        neighbor still wins: the scan is a fallback for a missing
        exact entry, never a veto on one. The honest edge is that
        an ACK names the id and the signer, not the packet's
        original address, so a same-id ACK genuinely answering a
        retired-address packet follows the exact entry when both
        are held.
        """
        exact = self._ack_breadcrumbs.get((packet_id, signer_id))
        if exact is not None:
            return exact
        neighbors = set()
        scanned = 0
        for stored_id, destination in reversed(self._ack_breadcrumbs):
            if scanned >= MAX_ACK_BREADCRUMBS:
                break
            scanned += 1
            if stored_id != packet_id:
                continue
            if signer_id in self.key_registry.chain_ids(destination):
                neighbors.add(
                    self._ack_breadcrumbs[(stored_id, destination)]
                )
        if len(neighbors) == 1:
            return neighbors.pop()
        return None

    def _send_ack(self, ack: Ack, next_hop: str | None = None) -> bool:
        """Send an ACK frame for a fragmented packet (partial,
        complete or reset). The ACK is signed with this node's
        identity key (v0.7): only the destination can produce an
        ACK the sender trusts. Marks it as seen first, so the copy
        that comes back through the flood is not forwarded again
        by this node.

        Routed ACKs (v0.7): when `next_hop` is given — the neighbor
        that delivered the fragment this ACK answers — the ACK is
        unicast to that neighbor instead of broadcast, and each relay
        forwards it along its own breadcrumb (see `_handle_ack`). A
        unicast that reaches nobody falls back to flooding, so a dead
        next hop costs airtime, never delivery. Without `next_hop`
        the ACK floods as before.

        Charged to the control-frame budget (see
        `_reserve_control_frame`): fragments are unauthenticated,
        so anyone could draw a signed ACK per forged fragment
        addressed here. Returns False when the budget is spent —
        nothing is signed, emitted or remembered as seen, and the
        caller must not record the ACK as sent (a partial ACK's
        bitmap in `_last_ack_sent`), so a duplicate fragment
        draws the ACK again once the window slides. The
        unicast-with-flood-fallback is one logical frame and is
        charged once.
        """
        if not self._reserve_control_frame():
            return False
        ack = ack.sign(self.identity.sign, self.identity.public_key_bytes)
        self._remember_ack(
            (ack.packet_id, ack.total, ack.bitmap(), ack.signer_pubkey), ack.ttl
        )
        raw = encode_ack(ack)
        if next_hop is not None:
            if self._transmit_raw_to(raw, ack.packet_id, next_hop):
                return True
            # Next hop unreachable: fall back to flooding below.
        self._broadcast_raw(raw, ack.packet_id)
        return True

    def _handle_ack(self, raw: bytes) -> None:
        """An ACK frame arrived: record it if it answers a packet this
        node sent reliably, then forward it onward once — unless this
        node is its final recipient (it originated the packet) or its
        TTL is spent. A malformed ACK is ignored silently; a duplicate
        ACK (same packet, same bitmap) is ignored too.

        Verification happens BEFORE the ACK is remembered (v0.7): a
        forged ACK for a packet this node sent is dropped without
        touching the flood deduplication, so it cannot block the
        genuine ACK with the same bitmap from being accepted later.
        A relay does not know the destination, so it cannot verify
        against it — but it verifies the signature against the
        signer key in the frame (`Ack.verify_signer`) and
        deduplicates per signer. Remembering first under
        (packet_id, bitmap) alone let a forged ACK injected mid-path
        — signed with the attacker's own key, or carrying the
        destination's public key with a garbage signature — poison
        the relay's seen set, so the genuine ACK read as a duplicate
        and was eaten here, and the sender reported failure for a
        delivered message. Now the garbage-signature copy is dropped
        unremembered, the own-key forgery is a different deduplication
        entry from the genuine ACK (and still dies at the origin,
        the trust boundary), and genuine copies — same signer, same
        bitmap — still deduplicate as before.

        A copy whose TTL is spent (<= 1) is neither forwarded nor
        remembered, like a spent rotation or revocation. The TTL
        is unsigned, so anyone who heard the genuine ACK can
        re-emit the exact signed fields at TTL 1 (a long honest
        path delivers such a copy too); remembering it made the
        later healthy-TTL exact copy read as a duplicate of a
        frame this node never emitted, so the sender never learned
        of the delivery — and for the empty-bitmap reset, never
        cleared its stale confirmations or retransmitted
        everything, which puts delivery itself at stake. The price
        is one signature verification per repeated spent copy
        (`verify_signer` runs before the seen and TTL checks, so
        no unverified frame ever writes state, and a spent repeat
        costs no more than a duplicate or forgery already did),
        with no emission and no budget charge. The final recipient
        is unaffected: a tracked packet's ACK is recorded, and a
        self-originated packet's ends here, whatever the TTL.
        The same deflation one step up -- a TTL-2 copy forwarded
        at TTL 1 -- no longer blocks the healthy copy either:
        deduplication remembers the best TTL forwarded at and a
        strictly healthier verified copy forwards again,
        budget-charged, at most four forwards per frame per node
        (see `_handle_rotation`).

        The signed `total` is part of the deduplication key, not
        just the bitmap bytes. A bitmap is ceil(total/8) bytes, so
        one byte string names different frames at different totals:
        0x1F is fragments 0-4 of 8 and also the complete ACK for a
        5-fragment packet. Fragments are unauthenticated and the id
        and destination travel in cleartext, so anyone could feed
        the destination forged fragments at total 8 under the
        victim packet's id and be handed a genuinely signed partial
        ACK with exactly those bitmap bytes; relayed first at full
        TTL, it made the genuine complete ACK read as a duplicate
        at every TTL, and the sender never confirmed a delivered
        message (the empty reset bitmap collided the same way).
        Honest id reuse across origins reached it too -- every
        other ACK table already keys by total or destination. The
        price is one extra bounded entry per distinct signed total,
        each still signature-verified and budget-charged.

        Routed ACKs (v0.7): when this node relayed fragments of the
        packet, its breadcrumb says which neighbor sent them, and the
        ACK is unicast to that neighbor — back along the fragments'
        actual path, one transmission per hop instead of one broadcast
        per node in range. A unicast that reaches nobody, or a packet
        with no breadcrumb, falls back to flooding as before. An ACK
        that arrives by flood is converted back to a unicast here
        whenever a breadcrumb exists, so one failed hop does not make
        the rest of the path flood.

        A retired destination is answered under its current key, so
        everywhere this handler asks "is the signer the destination"
        the recorded rotation chain answers too (see
        `KeyRegistry.chain_ids`): the tracker records a chain ACK
        for a packet built for the old address, a chain ACK for a
        packet this node originated ends here, and a breadcrumb
        stored under the old address still carries the ACK back.
        A node that never learned the rotation knows no chain past
        the old address: at the origin the ACK confirms nothing,
        at a relay it floods — airtime and confirmation are what
        the missing announcement costs, never delivery.
        """
        try:
            ack = decode_ack(raw)
        except ValueError:
            return
        if ack.packet_id in self._ack_tracker and self._ack_tracker.record(
            ack, self.key_registry.chain_ids
        ):
            # I originated the packet and the ACK is genuine (signed
            # by its destination or a recorded successor of it,
            # right fragment count): it ends here. An ACK the
            # tracker rejects is NOT eaten: an id is only unique
            # per origin, so it may answer another origin's packet
            # reusing this id for a different destination — that ACK
            # still has somewhere to go, and it falls through to the
            # relay path below (a forgery signed with the attacker's
            # own key is deduplicated under that key and dies at the
            # genuine origin; a garbage signature is dropped by
            # verify_signer).
            return
        # The ACK's signer is the destination it answers for.
        signer_id = crypto.node_id_from_public_key(ack.signer_pubkey)
        sent_destinations = self._sent_packet_ids.get(ack.packet_id, ())
        if signer_id in sent_destinations:
            # I originated this packet best-effort to that
            # destination (no tracker entry, or the tracker already
            # rejected the ACK above): the ACK ends here too — this
            # node is its final recipient, so forwarding it would
            # flood the neighborhood again after it already arrived.
            # The same id signed by a different destination is
            # another origin's packet and is relayed below.
            return
        if not ack.verify_signer():
            return  # forged signature: neither remembered nor forwarded
        if any(
            signer_id in self.key_registry.chain_ids(destination)
            for destination in sent_destinations
        ):
            # The same ending, widened to the rotation chain: the
            # packet was built for a retired address and its ACK is
            # signed by a recorded successor. Only after
            # verify_signer, unlike the exact match above — the
            # exact shortcut writes no state and eats only the copy
            # in hand, but a widened shortcut must not end ACKs on
            # an unverified claim to be the destination's new key.
            # Id reuse by another origin to the same destination
            # was already eaten by the exact shortcut; this adds
            # only that destination's own later keys.
            return
        # Signed evidence for the relay repair cache, recorded
        # before the dedup/spent-TTL/budget returns below: a spent
        # or duplicate copy is still the destination's signed
        # statement of what it lacks (see MAX_RELAY_REPAIR_PACKETS).
        self._note_repair_evidence(ack, signer_id)
        key = (ack.packet_id, ack.total, ack.bitmap(), ack.signer_pubkey)
        if ack.ttl <= self._seen_acks.get(key, -1):
            return  # forwarded already with as many hops left
        if ack.ttl <= 1:
            # Spent TTL: not forwarded, NOT remembered as seen
            # (see the docstring) — the TTL is unsigned, so this
            # copy must not stand in for a forwarding that never
            # happened and suppress the healthy exact copy.
            return
        # Forwarding is charged to the control-frame budget: a
        # validly signed ACK is cheap for its signer to mint in
        # bulk, and each distinct one used to draw a forward
        # here. When the budget is spent the ACK is neither
        # forwarded nor remembered as seen, so a later copy
        # attempts the forward again once the window slides.
        if not self._reserve_control_frame():
            return
        self._remember_ack(key, ack.ttl)
        forwarded = encode_ack(ack.forwarded())
        next_hop = self._breadcrumb_for(ack.packet_id, signer_id)
        if next_hop is not None:
            if self._transmit_raw_to(forwarded, ack.packet_id, next_hop):
                return
            # Next hop unreachable: fall back to flooding below.
        self._broadcast_raw(forwarded, ack.packet_id)

    # -- fragments (v0.4 ACKs) ------------------------------------------------

    def _remember_completed(
        self, packet_id: str, total: int, chunks: tuple[bytes, ...]
    ) -> None:
        """Remember a completed fragmented packet (bounded), so a late
        duplicate fragment gets a full ACK back instead of starting a
        pointless new reassembly. Only the chunk hashes are kept:
        they are what lets `_handle_fragment` tell a duplicate of
        this packet from a different packet reusing its id."""
        self._completed_fragments.pop((packet_id, total), None)
        self._completed_fragments[(packet_id, total)] = tuple(
            hashlib.sha256(chunk).digest() for chunk in chunks
        )
        while len(self._completed_fragments) > self.max_completed_fragments:
            self._completed_fragments.pop(next(iter(self._completed_fragments)))

    def _remember_last_ack(
        self, packet_id: str, total: int, received: frozenset[int]
    ) -> None:
        """Remember the partial bitmap just ACKed (bounded, oldest
        evicted first — see MAX_LAST_ACK_SENT), keyed by
        (packet_id, total): the same id with a different fragment
        count is a different packet, and its first partial ACK must
        not be suppressed as a repeat of this one's. Re-ACKing a
        packet refreshes its place, so an actively arriving packet
        is not evicted by newer incomplete ones."""
        key = (packet_id, total)
        self._last_ack_sent.pop(key, None)
        self._last_ack_sent[key] = received
        while len(self._last_ack_sent) > self.max_last_ack_sent:
            self._last_ack_sent.pop(next(iter(self._last_ack_sent)))

    def _send_reset_ack(
        self, fragment, from_node: str | None,
        packet_destination: str | None = None,
    ) -> None:
        """Empty-bitmap ACK: "my reassembly of this packet failed
        verification and was discarded -- retransmit everything"
        (see rmp/ack.py). Signed like any ACK, so only the real
        destination can reset a sender's tracker. The partial
        bitmap is forgotten only when the reset actually goes
        out: a budget-suppressed reset leaves the sender still
        believing that bitmap, and this node must not pretend
        otherwise. An alias reset forgets no bitmap: an alias sent
        no partial, and a same-id current packet's entry is not
        this packet's to drop.

        Which destination decides that last part: the reassembled
        packet's, whenever a packet exists (`packet_destination`).
        The fragment header is unauthenticated and anyone can
        relabel it, while the destination inside the packet is a
        signed field -- on the poisoned path the signature itself
        failed, but that field is still the one every branch in
        `_handle_fragment` already judged "addressed here" by, so
        the bitmap guard follows the same address instead of a
        second, weaker one. Only the unparseable reassembly has no
        packet, and there the header is all there is."""
        destination = (
            fragment.destination
            if packet_destination is None
            else packet_destination
        )
        if self._send_ack(
            Ack(fragment.packet_id, fragment.total, frozenset()),
            next_hop=from_node,
        ) and destination == self.node_id:
            self._last_ack_sent.pop(
                (fragment.packet_id, fragment.total), None
            )

    def _purge_relay_repair(self) -> None:
        """Drop repair entries older than RELAY_REPAIR_TTL_S, on the
        presence table's monotonic clock (the control-frame
        budget's clock, injectable in tests)."""
        now = self.presence.now()
        for key in [
            key for key, entry in self._relay_repair.items()
            if now - entry.created_at > RELAY_REPAIR_TTL_S
        ]:
            del self._relay_repair[key]

    def _remember_relay_repair(
        self, packet: Packet, fragment, completed: bytes,
        chunks: tuple[bytes, ...],
    ) -> tuple[str, str, str, int, int] | None:
        """Cache a verified fragmented unicast packet this node is
        about to relay (see MAX_RELAY_REPAIR_PACKETS). Returns the
        key when a NEW entry was created, so the caller can drop it
        if the router does not relay the packet after all; None
        when nothing was created (broadcast, own or aliased
        traffic, TTL under 2, unverified, or an entry for this
        version already exists -- its evidence and counters are
        kept exactly as they are)."""
        if (
            fragment.destination != packet.destination
            or packet.destination == BROADCAST_DESTINATION
            or packet.destination == self.node_id
            or packet.destination in self._old_node_ids
            or packet.origin == self.node_id
            or packet.origin in self._old_node_ids
            or not 2 <= packet.ttl <= DEFAULT_TTL
            or self.key_registry.is_revoked(packet.origin)
            or crypto.node_id_from_public_key(packet.origin_pubkey)
            != packet.origin
            or not packet.verify(crypto.verify_signature)
        ):
            return None
        self._purge_relay_repair()
        key = (
            packet.packet_id, packet.origin, packet.destination,
            packet.ttl, fragment.total,
        )
        if key in self._relay_repair:
            return None
        self._relay_repair[key] = _RelayRepairEntry(
            packet=packet,
            total=fragment.total,
            chunk_hashes=tuple(
                hashlib.sha256(chunk).digest() for chunk in chunks
            ),
            encoded_bytes=len(completed),
            created_at=self.presence.now(),
            missing=set(),
            repairs={},
        )
        # The caps are enforced only once the router keeps the
        # entry (`_trim_relay_repair`): evicting here would let a
        # copy that dies as a duplicate -- the normal echo of every
        # flood -- or a rate-limited packet push an honest entry
        # out without ever being relayed. During one synchronous
        # burst the table can exceed the caps by the entries in
        # flight, which is the cheaper bound to break.
        return key

    def _trim_relay_repair(self) -> None:
        """Evict oldest repair entries until the count and byte
        caps hold (see `_remember_relay_repair` for why this runs
        after routing, not at creation)."""
        while len(self._relay_repair) > MAX_RELAY_REPAIR_PACKETS or (
            sum(e.encoded_bytes for e in self._relay_repair.values())
            > MAX_RELAY_REPAIR_BYTES
            and len(self._relay_repair) > 1
        ):
            self._relay_repair.pop(next(iter(self._relay_repair)))

    def _note_repair_evidence(self, ack: Ack, signer_id: str) -> None:
        """Record a signature-verified ACK as repair evidence: for
        every cached packet it answers (same id, the signer is the
        destination, same fragment count), the missing set becomes
        the ACK's complement -- all of it for an empty-bitmap reset
        (the destination discarded its reassembly, so every resend
        can repair its downstream twin), none of it for a complete
        ACK. The last signed statement heard wins; a replayed stale
        ACK can only draw capped, budget-charged re-emissions of
        genuine fragments.

        "The signer is the destination" follows the recorded
        rotation chain, like the tracker and the breadcrumb: a
        packet cached under a retired address is reset under the
        current key, and without the chain that reset recorded no
        evidence here — the sender's whole retransmission was then
        consumed by this cache as known duplicates, nothing was
        repaired downstream, and a poisoned alias packet could
        never complete through a relay that had already carried it.
        The limit that remains, declared: a relay that never
        learned the rotation knows no chain past the retired
        address, so the current key's reset still records no
        evidence there and a poisoned alias packet does not
        complete through that relay within the sender's attempts
        -- the cache consumes the retransmissions until it expires.
        Nothing here can teach the relay the chain; that is the
        missing announcement's cost, as at the origin.
        """
        self._purge_relay_repair()
        for key, entry in self._relay_repair.items():
            packet_id, _origin, destination, _ttl, total = key
            if (
                packet_id != ack.packet_id
                or signer_id
                not in self.key_registry.chain_ids(destination)
                or total != ack.total
            ):
                continue
            entry.missing = (
                set() if ack.is_complete() else set(ack.missing())
            )

    def _repair_late_fragment(self, fragment) -> bool:
        """A late copy of a fragment of a packet this node already
        relayed: True when it is a known duplicate (consumed here,
        never a new partial), False when the reassembler should
        have it. The downstream twin is re-emitted only when the
        destination's signed ACK says this index is missing and
        the per-fragment cap and the control-frame budget allow it,
        rebuilt from the cached verified packet -- never from the
        bytes that just arrived, so a forged chunk (which does not
        hash to the cache, and is not a hit at all) can neither
        draw a repair nor evict the entry."""
        if (
            fragment.destination is None
            or fragment.destination == self.node_id
        ):
            return False
        self._purge_relay_repair()
        entry = None
        for key, candidate in self._relay_repair.items():
            packet_id, _origin, destination, ttl, total = key
            if (
                packet_id == fragment.packet_id
                and destination == fragment.destination
                and ttl == fragment.ttl
                and total == fragment.total
                and fragment.index < len(candidate.chunk_hashes)
                and hashlib.sha256(fragment.data).digest()
                == candidate.chunk_hashes[fragment.index]
            ):
                entry = candidate
                break
        if entry is None:
            return False
        if (
            fragment.index not in entry.missing
            or entry.repairs.get(fragment.index, 0)
            >= MAX_RELAY_REPAIRS_PER_FRAGMENT
            or self.medium is None
        ):
            return True  # known duplicate; nothing to repair
        # The downstream version, exactly as the router transmitted
        # it: one hop spent, proof advanced, fragmented per LoRa
        # profile. A downstream fragment count that differs from
        # the upstream one would make the index mapping a guess, so
        # that profile emits nothing (CBOR TTL and proof sizes are
        # constant, so honest counts match).
        try:
            forwarded = entry.packet.forwarded()
        except Exception:
            return True
        emissions = []
        for profile in self.profiles:
            if profile.name != LORA.name:
                continue
            profile_raw = _encode_for_profile(forwarded, profile, None)
            if profile_raw is None or not needs_fragmentation(
                profile_raw, profile.max_payload_bytes
            ):
                continue
            try:
                fragments = fragment_bytes(
                    profile_raw,
                    forwarded.packet_id,
                    profile.max_payload_bytes,
                    destination=forwarded.destination,
                    ttl=forwarded.ttl,
                )
            except Exception:
                continue
            if len(fragments) == entry.total:
                emissions.append((profile, fragments[fragment.index]))
        if not emissions:
            return True
        # Attacker-triggerable, so budget-charged like a control
        # frame; a denial counts no repair, so a later resend can
        # try again once the window slides. The count is recorded
        # before transmitting: delivery is synchronous, and a frame
        # re-entering this node on the same thread must already see
        # it counted or the cap would not hold.
        if not self._reserve_control_frame():
            return True
        entry.repairs[fragment.index] = (
            entry.repairs.get(fragment.index, 0) + 1
        )
        route = self._route_for(forwarded)
        for profile, raw in emissions:
            if route is not None and self.medium.transmit_to(
                self.node_id, profile, raw,
                forwarded.packet_id, route.next_hop,
            ):
                continue  # reached the next hop
            self.medium.transmit(
                self.node_id, profile, raw, forwarded.packet_id
            )
        return True

    def _handle_fragment(self, raw: bytes, from_node: str | None) -> str:
        """A fragment arrived. Returns "fragment" while the packet is
        incomplete, or the router's decision once it completes."""
        try:
            fragment = decode_fragment(raw)
        except ValueError:
            return "fragment"  # corrupt fragment: silently ignored
        # No breadcrumb is recorded here: a fragment is
        # unauthenticated (CRC32 only) and its packet_id and
        # destination travel in cleartext, so recording the return
        # path from the first fragment let one forged fragment
        # naming a learned id plant that path at the attacker —
        # every genuine ACK was then unicast to a reachable wrong
        # neighbor, the flood fallback never fired, and the sender
        # reported failure for a delivered message. The breadcrumb
        # is recorded below, only once a reassembly completes and
        # verifies (see `_remember_breadcrumb`).
        # This node may already have this packet: the fragment is a
        # resend whose "complete" ACK was lost. Answer with a full
        # ACK instead of starting a new reassembly — but only when
        # the fragment is addressed here AND its chunk is really a
        # chunk of the completed packet. The same id addressed
        # elsewhere is a different packet passing through (an id is
        # only unique per origin): answering it from this table
        # signed a complete ACK this node had no right to sign and
        # swallowed every fragment, so the packet was never
        # reassembled or relayed onward. The same id addressed
        # here, from another origin, is a different packet too:
        # its chunks differ, so it falls through to reassembly —
        # answering it signed a complete ACK for a message never
        # delivered when the fragment count happened to match, and
        # answered with the completed packet's total, which the
        # sender's tracker rightly ignored, when it did not. A
        # mismatching chunk also drops the entry: a different
        # packet with this id is arriving, and a later chunk that
        # happens to match the completed packet's (the same text
        # at the same position) must not draw a complete ACK
        # mid-stream and swallow that fragment. A genuine duplicate
        # arriving after that reassembles and is confirmed by the
        # router's duplicate decision below. A retired alias counts
        # as addressed here (see `_addressed_here`): the completion
        # was delivered through the alias, so its duplicate is this
        # node's to confirm, under the current key.
        if self._addressed_here(fragment.destination):
            chunk_hashes = self._completed_fragments.get(
                (fragment.packet_id, fragment.total)
            )
            if chunk_hashes is not None:
                if (
                    fragment.index < len(chunk_hashes)
                    and hashlib.sha256(fragment.data).digest()
                    == chunk_hashes[fragment.index]
                ):
                    self._send_ack(
                        Ack(
                            fragment.packet_id,
                            fragment.total,
                            frozenset(range(fragment.total)),
                        ),
                        next_hop=from_node,
                    )
                    return "fragment"
                del self._completed_fragments[
                    (fragment.packet_id, fragment.total)
                ]
        # A known duplicate of a packet this node already relayed
        # is consumed by the repair cache (and repaired downstream
        # when the destination's signed ACK says that fragment is
        # missing) instead of starting a partial that could only
        # ever die in the router's deduplication. A chunk that does
        # not hash to the cached packet is not a hit and falls
        # through to ordinary reassembly below.
        if self._repair_late_fragment(fragment):
            return "fragment"
        completed_with_chunks = self._reassembler.add_with_chunks(raw)
        completed = (
            completed_with_chunks[0]
            if completed_with_chunks is not None
            else None
        )
        if completed is None:
            # Partial: if this fragment is for us, ACK what we hold
            # — but only when the bitmap changed, so a duplicate
            # fragment does not trigger a repeat ACK. The ACK goes
            # straight back to the neighbor that delivered this
            # fragment (the first step of the return path). The
            # snapshot is this fragment's version (v0.8): the ACK
            # answers the version that just arrived, not a mix --
            # and this destination's partial, not a same-id packet
            # addressed elsewhere that this node is relaying. The
            # current address only, never an alias: a sender that
            # never learned the rotation rejects the current key's
            # partial and forwards it, so alias partials would buy
            # up to one flood per fragment for a bitmap the likely
            # sender cannot trust (see `_addressed_here`).
            if fragment.destination == self.node_id:
                snapshot = self._reassembler.snapshot(
                    fragment.packet_id, ttl=fragment.ttl,
                    total=fragment.total, destination=fragment.destination,
                )
                if snapshot is not None:
                    total, received = snapshot
                    if self._last_ack_sent.get(
                        (fragment.packet_id, total)
                    ) != received:
                        # Remembered only when the ACK actually
                        # goes out: a budget-suppressed partial
                        # ACK must not mark this bitmap as ACKed,
                        # or the duplicate fragment that would
                        # re-draw it after the window slides would
                        # be suppressed as a repeat.
                        if self._send_ack(
                            Ack(fragment.packet_id, total, received),
                            next_hop=from_node,
                        ):
                            self._remember_last_ack(
                                fragment.packet_id, total, received
                            )
            return "fragment"
        # The packet completed (or failed verification below): the
        # partial-ACK bitmap has done its job either way. Dropping
        # it here is what keeps completed packets from accumulating
        # one entry each; a late duplicate fragment is answered
        # from _completed_fragments, not from this table. Current
        # address only: an alias sent no partial, so it has no
        # bitmap here to drop — and must not drop a same-id current
        # packet's.
        if fragment.destination == self.node_id:
            self._last_ack_sent.pop(
                (fragment.packet_id, fragment.total), None
            )
        try:
            packet = Packet.from_bytes(completed)
        except ValueError:
            # Unparseable reassembly addressed to us: a forged
            # fragment (valid CRC, wrong bytes) can do this. The
            # partial is already discarded by the reassembler; tell
            # the sender to retransmit everything (empty-bitmap
            # reset ACK, see rmp/ack.py) instead of leaving it to
            # believe the partial bitmaps it already received. A
            # retired alias counts as addressed here (see
            # `_addressed_here`): the packet would have been
            # delivered through the alias, so its reset is this
            # node's to sign too. No packet parsed, so the fragment
            # header is the only address there is.
            if self._addressed_here(fragment.destination):
                self._send_reset_ack(fragment, from_node)
            return "invalid"
        # The fragment header's TTL version must be the reassembled
        # packet's TTL. The header is unauthenticated and is never
        # rewritten in transit (the fallback flood carries fragments
        # unchanged, like whole packets), so a mismatch means the
        # fragments were relabeled or mixed across versions: the
        # completion is invalid on the same terms as a poisoned
        # reassembly — no delivery, relay, store or breadcrumb.
        ttl_version_mismatch = fragment.ttl != packet.ttl
        # Routed ACKs (v0.7): remember the return path, but only
        # now — the reassembly completed, so the packet itself can
        # be verified. `from_node` delivered the completing
        # fragment of a packet that proves its origin, so it is on
        # a real path back toward that origin; a forged fragment
        # (or a poisoned reassembly) records nothing, however early
        # it arrived. The key is the packet's own destination, not
        # the fragment header's claim. Recorded BEFORE routing:
        # relaying is synchronous on the simulated medium, so the
        # destination's first ACK can arrive back here while this
        # node is still relaying the fragments onward. The
        # destination itself needs no breadcrumb (it answers each
        # ACK straight to the delivering neighbor), a broadcast has
        # no ACK to route, and a packet this node originated needs
        # none either — its ACKs end in the tracker.
        if (
            from_node is not None
            and from_node != self.node_id
            and from_node not in self._old_node_ids
            and packet.destination != self.node_id
            and packet.destination != BROADCAST_DESTINATION
            and packet.destination not in self._old_node_ids
            and packet.origin != self.node_id
            and packet.origin not in self._old_node_ids
            and not self.key_registry.is_revoked(packet.origin)
            and 0 < packet.ttl <= DEFAULT_TTL
            and crypto.node_id_from_public_key(packet.origin_pubkey)
            == packet.origin
            and packet.verify(crypto.verify_signature)
            and not ttl_version_mismatch
            and self._ack_tracker.destination(packet.packet_id)
            != packet.destination
        ):
            self._remember_breadcrumb(
                packet.packet_id, packet.destination, from_node
            )
        if ttl_version_mismatch:
            # Invalid completion (see above): never ACK it as
            # delivered and never remember it. Addressed here with
            # hops left, it draws the same empty-bitmap reset as a
            # poisoned reassembly, so the sender retransmits the
            # genuine version; a TTL-0 mismatch is a dead copy and
            # draws nothing. It is not handed to the router at all,
            # so nothing is delivered, relayed, stored or learned.
            # Alias included, like every completion branch here:
            # delivery goes through the alias, so the reset does too.
            if self._addressed_here(packet.destination) and packet.ttl > 0:
                self._send_reset_ack(
                    fragment, from_node, packet.destination
                )
            return "invalid"
        if self._addressed_here(packet.destination) and not (
            0 < packet.ttl <= DEFAULT_TTL
            and crypto.node_id_from_public_key(packet.origin_pubkey)
            == packet.origin
            and packet.verify(crypto.verify_signature)
        ):
            # Poisoned reassembly: fragments are unauthenticated, so
            # one forged fragment with the genuine TTL/total wins a
            # slot and the whole packet fails verification. NEVER
            # ACK or remember this completion -- that told the sender
            # "delivered" for a message dropped here. The partial is
            # already discarded; a signed empty-bitmap reset makes
            # the sender retransmit every fragment. A TTL-0 copy is
            # a dead version, not a poisoning: no reset, so a live
            # version in flight is not disturbed.
            if packet.ttl > 0:
                self._send_reset_ack(
                    fragment, from_node, packet.destination
                )
            return self._handle_packet(packet, from_node)
        if self._addressed_here(packet.destination) and packet.ttl > 0:
            # A retired alias included (see `_addressed_here`): the
            # router delivers alias packets here, so this is also
            # the only place their completion can be remembered --
            # without it the completed-duplicate answer above was
            # dead code for an alias, and a sender that knows the
            # rotation chain still heard silence for a delivered
            # message. The ACK is signed with the current key.
            # Route first, then confirm: the sender stops
            # retransmitting as soon as a complete ACK arrives and
            # counts it as delivery, so the ACK must mean the packet
            # was actually delivered here — not merely reassembled
            # and verified. The router can still drop a verified
            # packet addressed to this node: the origin crossed its
            # rate-limit budget (SPEC 4.5), or its key was revoked.
            # ACKing before routing told the sender "delivered" for
            # a message dropped here, and remembering the completion
            # made every retransmission draw the same complete ACK,
            # so the loss was permanent and invisible. A duplicate
            # was delivered by its first copy (a rate-limited or
            # TTL-0 copy is never remembered), so it confirms too.
            # Anything else gets the empty-bitmap reset, like a
            # poisoned reassembly: the sender retransmits, and if
            # the drop persists it gives up honestly and stores the
            # packet instead of reporting a delivery that never
            # happened.
            result = self._handle_packet(packet, from_node)
            if result in ("delivered", "duplicate"):
                self._remember_completed(
                    packet.packet_id,
                    fragment.total,
                    completed_with_chunks[1],
                )
                self._send_ack(
                    Ack(
                        packet.packet_id,
                        fragment.total,
                        frozenset(range(fragment.total)),
                    ),
                    next_hop=from_node,
                )
            else:
                self._send_reset_ack(
                    fragment, from_node, packet.destination
                )
            return result
        # A TTL-0 completion addressed here is a copy that died en
        # route (v0.8: with fragment versioning the lowest version
        # usually completes first — it has the most copies in
        # flight — and remembering it would make every later, live
        # version look like a duplicate fragment of a packet already
        # had: the live versions would be swallowed by the
        # `_completed_fragments` check above and the message never
        # delivered). It is dropped by the router below without
        # being remembered or ACKed, so a later live version is
        # still accepted.
        # Relay repair cache: the entry is created BEFORE routing,
        # because transmission is synchronous on the simulated
        # medium (and fast on a real one) -- the destination's
        # partial ACKs arrive back while this node is still
        # transmitting the downstream burst, and they are the
        # evidence the cache exists to hold. A packet the router
        # does not actually relay or store (invalid, rate-limited,
        # revoked, duplicate, TTL spent) keeps no entry: the one
        # just created is dropped, a pre-existing one is never
        # touched, so repair counters cannot be reset by resending
        # the whole packet.
        repair_key = self._remember_relay_repair(
            packet, fragment, completed, completed_with_chunks[1]
        )
        result = self._handle_packet(packet, from_node)
        if repair_key is not None:
            if result in ("relayed", "stored"):
                self._trim_relay_repair()
            else:
                self._relay_repair.pop(repair_key, None)
        return result

    def _deliver(self, packet: Packet) -> None:
        """Local delivery: store in the inbox and notify the application.

        The inbox is capped by count and by encoded bytes
        (MAX_INBOX_MESSAGES / MAX_INBOX_BYTES): past either cap the
        oldest message is dropped and counted, never the new one —
        and `on_message` fires either way.

        An official announcement (BROADCAST marked ``official``) is
        delivered only when its signing key is on this node's trust
        list (SPEC section 9): anyone can sign a packet claiming to
        be official, and showing it as an official announcement is
        exactly the fake-announcement attack the channel exists to
        stop. An untrusted official claim is counted in
        ``official_dropped`` and not delivered — relaying is the
        router's separate decision and continues, because a
        downstream node may trust a different official key.
        """
        if (
            packet.type == PacketType.BROADCAST
            and packet.payload.get("official")
            and not is_authentic_official_broadcast(
                packet, self.trusted_official_keys
            )
        ):
            self.official_dropped += 1
            return
        if packet.type == PacketType.PAYMENT_INTENT:
            if not is_authentic_payment_intent(packet):
                self.payment_dropped += 1
                return
            # Only a genuine intent is remembered: a forged first
            # copy must not block the genuine one with the same id.
            intent_key = (
                packet.origin,
                packet.payload["intent"]["intent_id"],
            )
            if intent_key in self._delivered_payment_intents:
                self.payment_duplicates += 1
                return
            self._delivered_payment_intents[intent_key] = None
            while (
                len(self._delivered_payment_intents)
                > MAX_DELIVERED_PAYMENT_INTENTS
            ):
                self._delivered_payment_intents.pop(
                    next(iter(self._delivered_payment_intents))
                )
        self.inbox.append(packet)
        self.inbox_bytes += len(packet.to_bytes())
        while len(self.inbox) > self.max_inbox_messages or (
            self.inbox_bytes > self.max_inbox_bytes
            and len(self.inbox) > 1
        ):
            evicted = self.inbox.pop(0)
            self.inbox_bytes -= len(evicted.to_bytes())
            self.inbox_dropped += 1
        on_message = self.on_message
        if on_message is not None:
            # Deferred, never called here: this runs under the node
            # lock, in the middle of the cascade — the relay the
            # router does next, and any ACK this delivery draws, have
            # not gone out yet. All of the state is recorded above,
            # so the callback is queued on the lock and drained after
            # its outermost release, outside every lock, exactly
            # once and in delivery order, its exception isolated
            # there (see rmp/node_lock.py). The callback captured is
            # the one set at delivery time: replacing `on_message`
            # afterwards neither loses this delivery nor replays it
            # to the new callback.
            self._lock.defer(self, lambda: on_message(packet))

    # -- transmission (the router calls this) ---------------------------------

    def _route_to(self, destination: str):
        """The route to `destination`, or None when it must flood.

        The destination follows the rotation chain first (v0.7): a
        packet to a retired address uses the route to the current
        one. Returns None for this node itself (no route to self).
        """
        destination = self.key_registry.resolve(destination)
        if destination == self.node_id:
            return None
        return self.routes.lookup(destination)

    def _route_for(self, packet: Packet):
        """The route to use for `packet`, or None when it must flood.

        Broadcasts and packets for this node never route (they are
        delivered locally or flooded by design). The destination
        follows the rotation chain first (v0.7): a packet to a retired
        address uses the route to the current one. Returns None when
        no route is known — the packet then floods as before.
        """
        if packet.destination == BROADCAST_DESTINATION:
            return None
        return self._route_to(packet.destination)

    def _transmit(self, packet: Packet) -> set[str]:
        """Transmit a packet on all of this node's transports.

        Returns the node_ids that received the packet (according to the
        simulated medium and known TCP peers). The router uses this to
        decide whether it needs to store the packet for later.

        Distance-vector routing (v0.7, SPEC section 4.7): when a route
        to the destination is known, the packet is sent directly to
        its next hop (one transmission per hop) instead of flooded —
        including packets that need fragmentation over LoRa (routed
        fragments): each fragment is unicast to the next hop, and a
        relay reassembles, then re-fragments and routes onward, so a
        long message costs one transmission per fragment per hop
        instead of one per node in range. When the directed
        transmission reaches nobody — the next hop is out of range,
        offline, or the frame was lost — the packet (or that
        fragment) falls back to flooding on that transport, so it
        still gets a chance through another path. The fallback flood
        carries the packet (or fragment) with its TTL and hash-chain
        proof UNCHANGED: the hop budget cannot be restarted, because
        the earlier chain values that would prove a higher TTL were
        never disclosed (see `rmp/packet.py`) — the same rule that
        stops an attacker inflating a captured copy stops an honest
        relay rewinding one. Hops spent walking toward a dead next
        hop therefore count against the detour, and a packet whose
        remaining TTL cannot cover the live detour dies honestly
        instead of arriving on a rewound budget (the v0.7 churn gap
        is bounded by TTL arithmetic now, not papered over).
        Broadcasts, SOS and packets with no known route flood exactly
        as before.
        """
        # A received packet may have no faithful JSON spelling (a
        # non-finite float, a frame past the receiver cap) or no
        # faithful CBOR one (see `_encode_for_profile` and
        # rmp/packet.py): a missing spelling skips that form or
        # profile, never raises out of the receive path and never
        # emits a frame every receiver must drop. When no profile
        # could carry it, `reached` stays empty and the router
        # stores the packet — the honest outcome, retried like any
        # packet whose destination was not reached.
        raw: bytes | None = json_wire_bytes(packet)
        cbor_cache: list = []  # one CBOR judgment per transmission
        reached: set[str] = set()
        route = self._route_for(packet)
        if self.medium is not None:
            for profile in self.profiles:
                # LoRa frames are only 200 bytes: packets sent over LoRa
                # use the compact CBOR encoding (v0.2, see rmp/codec.py).
                # The other transports keep JSON when it fits — but an
                # encrypted unicast is ~689 bytes as JSON, over BLE's
                # 512-byte cap, while its CBOR form is ~263 bytes: with
                # JSON-or-nothing, an encrypted text could never ride
                # BLE at all and depended entirely on Wi-Fi Direct
                # group formation (the field test's flakiest step).
                # When JSON does not fit a transport but CBOR does,
                # send CBOR there: the receiver auto-detects the
                # encoding and the signature verifies in both (SPEC
                # section 2.2), so this is a transcode, not a format
                # change. A CBOR packet that still does not fit LoRa
                # is split into fragments (see rmp/fragment.py) —
                # each fragment fits the frame, and the receiver
                # reassembles before routing.
                profile_raw = _encode_for_profile(
                    packet, profile, raw, cbor_cache
                )
                if profile_raw is None:
                    continue  # cannot transcode for this profile
                fragmented = profile.name == LORA.name and needs_fragmentation(
                    profile_raw, profile.max_payload_bytes
                )
                if route is not None and not fragmented:
                    got = self.medium.transmit_to(
                        self.node_id, profile, profile_raw,
                        packet.packet_id, route.next_hop,
                    )
                    if got:
                        reached |= got
                        continue  # delivered to the next hop: next transport
                    # Next hop unreachable: fall back to flooding
                    # below with the TTL and proof unchanged (see the
                    # docstring). The flood copy coming back from a
                    # neighbor carries at most the TTL this node
                    # already processed, so dedup reads it as a
                    # duplicate without any extra record.
                if fragmented:
                    try:
                        fragments = fragment_bytes(
                            profile_raw,
                            packet.packet_id,
                            profile.max_payload_bytes,
                            destination=packet.destination,
                            # Fragment versioning (v0.8): this packet's
                            # current TTL — the originator's for a new
                            # packet, the decremented TTL for a packet a
                            # relay forwards — so the next hop's fragments
                            # carry the next version.
                            ttl=packet.ttl,
                        )
                    except Exception:
                        continue  # cannot fragment for this profile
                    for frag in fragments:
                        if route is not None:
                            # Routed fragment (v0.7): unicast to the
                            # next hop; a relay reassembles and routes
                            # onward the same way. A fragment whose
                            # next hop is unreachable falls back to
                            # flooding, like a single-frame packet.
                            got = self.medium.transmit_to(
                                self.node_id, profile, frag,
                                packet.packet_id, route.next_hop,
                            )
                            if got:
                                reached |= got
                                continue
                            # Next hop unreachable: flood this
                            # fragment unchanged — header TTL included
                            # (see the docstring). It stays the same
                            # fragment version the directed send used,
                            # so the reassembler keys it with the
                            # copies already in flight.
                        reached |= self.medium.transmit(
                            self.node_id, profile, frag, packet.packet_id
                        )
                else:
                    reached |= self.medium.transmit(
                        self.node_id, profile, profile_raw, packet.packet_id
                    )
        if self._tcp is not None:
            # Real TCP gets the simulated profiles' fallback (see
            # `_encode_for_tcp`): JSON when it fits the frame cap,
            # CBOR when only CBOR does or JSON cannot spell the
            # packet, and nothing -- nobody counted reached --
            # when neither encoding can be received.
            tcp_raw = _encode_for_tcp(packet, raw, cbor_cache)
            if tcp_raw is not None:
                # TCP: an address cannot be mapped to a node_id with
                # certainty (an incoming connection uses an ephemeral
                # port), so we use an honest heuristic: if we managed
                # to deliver to at least one TCP peer and the
                # destination has already spoken to us via TCP before,
                # we count it as reached. See SPEC, section 6.4.
                sent_ok = False
                for addr in list(self._tcp_peers):
                    host, port = addr.rsplit(":", 1)
                    if LoopbackTCPTransport.send(host, int(port), tcp_raw):
                        sent_ok = True
                if sent_ok and packet.destination in self._tcp_known_ids:
                    reached.add(packet.destination)
        return reached

    # -- store-and-forward ---------------------------------------------------

    def is_queued(self, packet_id: str) -> bool:
        """True while `packet_id` sits in this node's store-and-forward
        queue: the send reached no known neighbor (or a relay copy is
        still waiting for its destination), so it has NOT left this
        node yet and will be retried when a neighbor appears. Callers
        that report a send's outcome must ask this first — claiming
        "sent" for a queued packet records a transmission that never
        happened. Only this node's own packet counts: another
        origin's stored packet reusing the id is not this send."""
        return self.store.contains(packet_id, self.node_id)

    @property
    def pending(self) -> tuple[PendingEntry, ...]:
        """Snapshot of the store-and-forward queue, oldest first.
        Reading prunes expired entries (and rewrites the store
        file when it does), as `len(store)` does. A snapshot:
        mutating it changes nothing."""
        with self._lock:
            return tuple(
                PendingEntry(
                    packet=packet,
                    relay=packet.origin != self.node_id
                    and packet.origin not in self._old_node_ids,
                )
                for packet in self.store.all_pending()
            )

    @property
    def store_error(self) -> str | None:
        """The store-and-forward queue's last save failure, or None
        when the last save landed (mirrors the Rust node's
        `store_error`). The in-memory queue still holds the
        packets; only a restart would lose them, so an operator
        reporting a queued send must be able to say the queue is
        not surviving a restart. Cleared by the next successful
        save."""
        return self.store.last_save_error

    @property
    def pending_dropped(self) -> int:
        """Queued packets evicted to make room (oldest first) since
        this node was created. Expiry does not count here, so a
        shortened queue is never read as the whole record."""
        return self.store.evicted

    def retry_pending(self) -> dict[str, list[str]]:
        """Retry all stored packets, for every destination that has
        something pending. Returns {destination: [delivered packet_ids]}."""
        result: dict[str, list[str]] = {}
        # One batch across destinations (each router sweep nests
        # its own): the whole retry is one store-file write, not
        # one per destination. See PacketStore.batch.
        with self.store.batch():
            for destination in list(self.store.destinations()):
                delivered = self.router.retry_pending(destination)
                if delivered:
                    result[destination] = delivered
        return result

    def _retry_queued_for_known_neighbors(self) -> None:
        """Retry queued packets whose path may exist again.

        The other retry triggers fire only when a NEW neighbor
        appears (see `_note_neighbor` / `_handle_beacon`). That
        misses the ordinary field-test order: the destination is
        discovered first (its beacons arrive over BLE), a send is
        queued because the radio that can carry the frame is not
        up yet (the Wi-Fi Direct group has not converged, or the
        frame does not fit the BLE link), and then that radio
        comes back. The destination never becomes "new" again, so
        nothing ever retransmitted the queued packet — it sat in
        the store until expiry (or a STOP/START erased it, the
        queue being in memory on Android) while the screen had
        promised it would go out. Inference from the code, not a
        phone measurement.

        Called once per beacon round. Only destinations with a
        plausible path are retried — the destination itself is a
        current neighbor, a broadcast with any neighbor present,
        or a route whose next hop is a current neighbor — so a
        packet for an absent destination is not re-flooded every
        round for up to 24 h. A destination with no path yet is
        still retried the moment it (or a neighbor) first appears,
        by the triggers above."""
        if len(self.store) == 0:
            return
        neighbors = set(self.neighbors)
        if not neighbors:
            return
        # One batch for the round, as in retry_pending above.
        with self.store.batch():
            for destination in list(self.store.destinations()):
                resolved = self.key_registry.resolve(destination)
                if (
                    destination == BROADCAST_DESTINATION
                    or resolved in neighbors
                ):
                    self.router.retry_pending(destination)
                    continue
                route = self._route_to(destination)
                if route is not None and route.next_hop in neighbors:
                    self.router.retry_pending(destination)

    # -- real TCP (localhost) ------------------------------------------------

    def start_tcp(self, port: int) -> None:
        """Start this node's real TCP server on the given port."""
        self._tcp = LoopbackTCPTransport(port, on_receive=self._on_tcp_receive)
        self._tcp.start()

    def stop_tcp(self) -> None:
        if self._tcp is not None:
            self._tcp.stop()
            self._tcp = None

    def add_tcp_peer(self, host: str, port: int) -> None:
        """Register a TCP peer (another node) to send to over TCP."""
        self._tcp_peers[f"{host}:{port}"] = ""

    def _on_tcp_receive(self, raw: bytes, via: str) -> None:
        """Packet that arrived over TCP: record who sent it and process it.

        The origin is recorded — as heard via TCP (the
        store-and-forward heuristic, SPEC section 6.4) and as the
        direct sender `receive` notes as a neighbor — only when the
        packet proves it: signature and TTL proof valid, origin
        consistent with its key, not revoked, unrelayed (full TTL)
        and freshly timestamped (within 300 s either way — a replayed
        old unrelayed packet proves nothing about this connection).
        Recording
        the claimed origin before any verification let a forged
        packet naming any victim teach both tables: a later send
        to that victim counted as reached via TCP the moment one
        peer accepted the frame and left store-and-forward without
        reaching anyone, the victim was recorded as a neighbor it
        never was, and distinct forged origins grew the heard set
        without bound. A relayed genuine packet (TTL spent) proves
        its origin exists, not that it spoke over this TCP
        connection, so it teaches neither table; the packet itself
        is still processed either way. This is the Python form of
        the Kotlin core's direct-sender rule for transports that
        cannot name their sender.
        """
        try:
            packet = Packet.from_bytes(raw)
        except ValueError:
            # Not a packet: a beacon, fragment, ACK, route update,
            # rotation or revocation frame. Each verifies itself
            # inside receive(); none of them teaches the TCP
            # heard-set, which only a proven unrelayed packet does.
            # (These used to be dropped here, so a peer sending
            # them over TCP — as the Rust transport does — was
            # silently ignored.)
            self.receive(raw, via=via, from_node=None)
            return
        direct_sender = None
        if (
            packet.ttl == DEFAULT_TTL
            and _packet_timestamp_fresh(packet)
            and packet.origin != self.node_id
            and packet.origin not in self._old_node_ids
            and not self.key_registry.is_revoked(packet.origin)
            and crypto.node_id_from_public_key(packet.origin_pubkey)
            == packet.origin
            and packet.verify(crypto.verify_signature)
        ):
            direct_sender = packet.origin
            # Refresh moves the entry to the newest place, so the
            # cap forgets the least recently heard id first.
            self._tcp_known_ids.pop(packet.origin, None)
            self._tcp_known_ids[packet.origin] = None
            while len(self._tcp_known_ids) > self.max_tcp_known_ids:
                self._tcp_known_ids.pop(next(iter(self._tcp_known_ids)))
        self.receive(raw, via=via, from_node=direct_sender)

    def __repr__(self) -> str:  # pragma: no cover - debugging
        name = f" {self.identity.name!r}" if self.identity.name else ""
        return f"Node({self.short_id}...{name})"
