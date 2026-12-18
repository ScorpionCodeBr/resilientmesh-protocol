"""RMP fragment ACK and retransmission (see docs/SPEC.md, section 6.6).

Why this module exists: fragmentation (v0.3, ``rmp/fragment.py``) made
long messages *possible* on LoRa, not guaranteed. With ~10% frame loss
on the simulated LoRa profile, a 5-fragment message loses at least one
fragment ~40% of the time — and a lost fragment meant a lost message.
This module closes that gap: the receiver tells the sender exactly
which fragments it already has, and the sender resends only the
missing ones, up to a fixed number of attempts.

Design decisions (read before changing this file):

* **The ACK is a link-layer frame, not a packet.** A signed packet
  is ~195 bytes before any payload — a signed ACK carrying a bitmap
  would not fit a 200-byte LoRa frame. The ACK is therefore a small
  CBOR map of its own, signed with Ed25519: the destination's public
  key (32 bytes) rides in the frame, so the sender can check that
  the key hashes to the packet's destination `node_id` and verify
  the signature — no prior key exchange needed, and it works
  multi-hop. A signed ACK is ~153 bytes even for 128 fragments, so
  it still fits a LoRa frame. The signature covers the packet_id,
  the total and the bitmap, but NOT the TTL (forwarders decrease it,
  which would break the signature). A forged ACK can no longer make
  the sender stop retransmitting early: the sender only trusts ACKs
  that verify against the destination, and a forged ACK is dropped
  before it is even remembered, so it cannot poison the flood
  deduplication and block the genuine ACK. A relay cannot check the
  destination, but it can check the signature against the signer key
  in the frame and deduplicate per signer: a forged ACK signed with
  the attacker's own key is then a different entry from the genuine
  one, and a copy carrying the destination's public key with a
  garbage signature fails the relay's check and is neither
  remembered nor forwarded — so a forgery injected mid-path cannot
  eat the genuine ACK at a relay either. A replayed partial ACK
  is harmless: it only re-adds fragments already confirmed. The one
  exception is the empty-bitmap *reset* ACK (see below): replaying
  an old reset un-confirms fragments and costs a retransmission --
  airtime, never a false delivery. The *message
  itself* stays signed end to end, as before: a forged ACK can never
  forge, alter, or deliver a message, and a forged fragment can never
  pass the CRC plus the packet signature. (v0.7: authenticated ACKs;
  before that, ACKs were unsigned and a forged "complete" ACK could
  suppress retransmission — see ROADMAP.md.)
* **Bitmap, not cumulative ACK.** A cumulative ACK ("I have everything
  up to fragment N") forces resending fragments the receiver already
  has whenever a middle fragment is lost. A bitmap says exactly which
  fragments arrived: bit ``i`` set means fragment ``i`` is held. For
  128 fragments the bitmap is 16 bytes — the ACK still fits a LoRa
  frame with room to spare (verified by the tests).
* **ACKs route back along the fragments' return path (v0.7).** An
  ACK has no route table to consult — it is not a packet, and the
  relay that forwards it does not know the packet's origin (the ACK
  carries the destination's key, not the origin's address). Instead,
  every node remembers, for each fragmented packet it relayed, which
  neighbor delivered the completing fragment of its first verified
  reassembly — a *breadcrumb* (``Node._ack_breadcrumbs``). The
  destination sends each ACK directly to the neighbor that
  delivered the fragment that triggered it, and each relay forwards
  the ACK to its breadcrumb neighbor. The chain ends at the origin,
  which records the ACK and stops it. Breadcrumbs are keyed by
  (packet_id, destination) — the packet names its destination and
  the ACK's signer names it too — because an id is only unique per
  origin and the same id addressed elsewhere is a different packet
  with a different return path. A breadcrumb is recorded only from
  a verified reassembly, never from a fragment's arrival:
  fragments are unauthenticated and the id travels in cleartext, so
  recording the first fragment let one forged fragment plant the
  return path at the attacker, and every genuine ACK was unicast
  to that reachable wrong neighbor — the flood fallback never
  fired and the ACK died there, so the sender reported failure for
  a delivered message. A breadcrumb is a fact about the verified
  packet's actual path, so it works for routed fragments (the
  chain is the route) and for flooded ones (the chain is the
  reverse flood tree — still one hop per hop, not one broadcast
  per node in range). Whenever a unicast fails — the next hop is
  out of range, offline, or the frame was lost — or no breadcrumb
  exists, the ACK falls back to flooding, exactly as before. The
  table is bounded (256 entries, first verified completion wins).
  An ACK naming an id this node sent or
  tracks, but signed by a different destination than the one it
  sent that id to, answers another origin's packet reusing the
  id — it is relayed onward, never eaten here. This cut ACK
  traffic from 213–525 transmissions per routed long message to one
  per ACK per hop (see SPEC section 6.6 and
  ``docs/ROUTING_AT_SCALE.md``).
* **A full bitmap means "delivered", partials mean "held bytes".**
  Fragments are unauthenticated (CRC32 only), so a forged fragment
  can win a slot in the destination's reassembly and poison it. The
  destination therefore sends a *complete* ACK only after the
  reassembled packet's signature verifies **and the router
  delivered it** — a verified packet can still be dropped at the
  destination (the origin crossed its rate-limit budget, or its
  key was revoked), and confirming it would report a delivery that
  never happened. The sender counts
  delivery only on a single complete ACK — never on the union of
  partial bitmaps, which can cover every index while no version
  ever verified. When verification fails, or the router drops the
  verified packet, the destination discards the reassembly and
  answers with an empty-bitmap reset
  ACK (signed like any ACK): the tracker clears its confirmed set,
  so the sender retransmits every fragment instead of believing a
  delivery that never happened. A reset is only ever trusted from
  the destination's key, exactly like any other ACK. The reset can
  itself be lost on the air, though (a lost ACK must be harmless,
  SPEC section 6.6): the sender then resends only the fragments
  never confirmed, the destination partial-ACKs the few bytes it
  now holds, and the union of the partials covers every index with
  no complete ACK and nothing actually delivered. An empty missing
  list without a complete ACK therefore never means "done" -- it
  means the confirmations are stale (a reset, or a reassembly
  expiry, was missed), so the sender clears them locally, exactly
  as the lost reset would have, and retransmits every fragment
  while attempts remain. Delivery still counts only on a single
  complete ACK.
* **The sender gives up cleanly.** After ``DEFAULT_MAX_ATTEMPTS``
  rounds (3), the sender stops, reports which fragments are still
  missing -- or, when every fragment was confirmed held but no
  complete ACK ever arrived, says exactly that instead of claiming
  zero fragments unconfirmed -- and stores the packet in
  store-and-forward so a later ``retry_pending()`` can try again
  when the destination reappears. Giving up is a *result*, not a
  silent failure, and the note names the attempts actually used.
* **Only unicast fragmented packets are retransmitted.** Broadcasts
  have no single receiver to ACK them, and short packets that fit in
  one frame take the existing best-effort path unchanged. Reliable
  delivery is an opt-in API (``Node.send_text_reliable``), not a
  change to ``send_text``.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

import cbor2

from rmp import crypto
from rmp.cborframe import has_exact_keys, loads_frame

# CBOR map keys of an ACK frame (see the module docstring).
_ACK_MARKER = 1
_ACK_PACKET_ID = 2
_ACK_TOTAL = 3
_ACK_BITMAP = 4
_ACK_TTL = 5
_ACK_SIGNER = 6
_ACK_SIGNATURE = 7

#: Marker that identifies an ACK frame (a packet has the int ``2`` at
#: key 1, a fragment has ``"RMP-FRAG"`` — an ACK can never be mistaken
#: for either).
ACK_MARKER = "RMP-ACK"

#: Largest frame an ACK may occupy (the LoRa frame size, SPEC 6.3).
#: A signed bitmap ACK for the maximum 128 fragments is ~153 bytes —
#: far inside the budget (verified by ``test_ack_frame_fits_lora``).
MAX_ACK_BYTES = 200

#: Hard cap on fragments an ACK can describe (same as fragmentation).
MAX_ACK_FRAGMENTS = 128

#: How many times the sender transmits (first try + resends) before
#: giving up and reporting failure.
DEFAULT_MAX_ATTEMPTS = 3

#: Seconds to wait for ACKs between attempts. The simulated medium
#: delivers synchronously, so in tests this is just a pause that lets
#: a real-time transport finish; real LoRa hops take 0.5–2 s each,
#: so deployments over more than one hop should raise it.
DEFAULT_ACK_WAIT_S = 0.2

#: Maximum hops an ACK travels (same bound as packet TTL).
MAX_ACK_TTL = 5

#: How many packets a node tracks at once (sender side) and how many
#: distinct ACKs it remembers for flood deduplication (receiver side).
#: Both are bounded so a flood of ACKs cannot grow memory without limit.
MAX_TRACKED_PACKETS = 64
MAX_SEEN_ACKS = 1_000


# ---------------------------------------------------------------------------
# Bitmap: which fragments have arrived
# ---------------------------------------------------------------------------

def bitmap_from_indices(indices: set[int], total: int) -> bytes:
    """Indices of received fragments -> compact bitmap bytes.

    Bit ``i`` (least-significant-bit first within each byte) is set
    when fragment ``i`` has arrived. ``total`` decides the length:
    ``ceil(total / 8)`` bytes, so 128 fragments need 16 bytes.
    """
    if total < 1 or total > MAX_ACK_FRAGMENTS:
        raise ValueError(f"total out of range: {total}")
    bitmap = bytearray((total + 7) // 8)
    for index in indices:
        if index < 0 or index >= total:
            raise ValueError(f"fragment index out of range: {index} of {total}")
        bitmap[index // 8] |= 1 << (index % 8)
    return bytes(bitmap)


def indices_from_bitmap(bitmap: bytes, total: int) -> set[int]:
    """Bitmap bytes -> set of received fragment indices.

    Bits past ``total`` must be zero — a bitmap claiming fragments
    that do not exist is malformed and rejected.
    """
    if total < 1 or total > MAX_ACK_FRAGMENTS:
        raise ValueError(f"total out of range: {total}")
    if len(bitmap) != (total + 7) // 8:
        raise ValueError(
            f"bitmap has {len(bitmap)} bytes, expected {(total + 7) // 8} "
            f"for {total} fragments"
        )
    received: set[int] = set()
    for index in range(total):
        if bitmap[index // 8] & (1 << (index % 8)):
            received.add(index)
    # Any bit past `total` in the last byte must be zero.
    excess_bits = len(bitmap) * 8 - total
    if excess_bits and bitmap[-1] >> (8 - excess_bits):
        raise ValueError("bitmap has bits set past the fragment count")
    return received


# ---------------------------------------------------------------------------
# ACK frame: encode / decode
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ack:
    """One ACK frame: what the receiver of a fragmented packet holds.

    An ACK is signed by the node that holds the fragments (the
    packet's destination) with its Ed25519 identity key. `signer_pubkey`
    is that node's raw public key (32 bytes) and `signature` is its
    Ed25519 signature (64 bytes) over `signing_bytes()`. The sender
    verifies with `verify(destination_node_id)`: the key must hash to
    the destination, so an attacker cannot sign with their own key and
    pass — only the destination can produce an ACK the sender trusts.
    """

    packet_id: str  # hex (32 chars) of the original packet
    total: int  # total number of fragments of the original packet
    received: frozenset[int]  # indices of fragments held by the receiver
    ttl: int = MAX_ACK_TTL  # remaining hops (decreased on each forward)
    signer_pubkey: bytes = b""  # Ed25519 public key of the ACK's author
    signature: bytes = b""  # Ed25519 signature over signing_bytes()

    def bitmap(self) -> bytes:
        """This ACK's received set as bitmap bytes."""
        return bitmap_from_indices(set(self.received), self.total)

    def is_complete(self) -> bool:
        """True when the receiver holds every fragment."""
        return len(self.received) == self.total

    def missing(self) -> list[int]:
        """Indices the receiver is still missing, in order."""
        return [i for i in range(self.total) if i not in self.received]

    def forwarded(self) -> "Ack":
        """Copy with TTL decreased by 1, ready to forward.

        The signature is preserved: it does not cover the TTL, so a
        forwarder decreases it without invalidating the signature.
        """
        return Ack(
            packet_id=self.packet_id,
            total=self.total,
            received=self.received,
            ttl=self.ttl - 1,
            signer_pubkey=self.signer_pubkey,
            signature=self.signature,
        )

    def signing_bytes(self) -> bytes:
        """The bytes the signature covers: marker, packet_id, total
        and bitmap, as canonical CBOR (deterministic, so any
        implementation computes the same bytes). The TTL is NOT
        covered — forwarders decrease it in transit."""
        return cbor2.dumps(
            {
                _ACK_MARKER: ACK_MARKER,
                _ACK_PACKET_ID: bytes.fromhex(self.packet_id),
                _ACK_TOTAL: self.total,
                _ACK_BITMAP: self.bitmap(),
            },
            canonical=True,
        )

    def sign(self, sign_fn, signer_pubkey: bytes) -> "Ack":
        """Return a copy signed by `sign_fn` (an Ed25519 signing
        function, e.g. `Identity.sign`) with `signer_pubkey` the
        signer's raw 32-byte public key."""
        if len(signer_pubkey) != 32:
            raise ValueError("signer public key must be 32 raw bytes")
        return Ack(
            packet_id=self.packet_id,
            total=self.total,
            received=self.received,
            ttl=self.ttl,
            signer_pubkey=signer_pubkey,
            signature=sign_fn(self.signing_bytes()),
        )

    def verify(self, destination_node_id: str) -> bool:
        """True when this ACK genuinely comes from `destination_node_id`.

        Two checks: the signer's public key must hash to the
        destination's node_id (so an attacker signing with their own
        key fails), and the Ed25519 signature must be valid for these
        fields. Never raises — a bad ACK is simply not trusted.
        """
        if len(self.signer_pubkey) != 32 or len(self.signature) != 64:
            return False
        if crypto.node_id_from_public_key(self.signer_pubkey) != destination_node_id:
            return False
        try:
            crypto.verify_signature(
                self.signer_pubkey, self.signature, self.signing_bytes()
            )
            return True
        except Exception:
            return False

    def verify_signer(self) -> bool:
        """True when the signature is valid for the signer key in the
        frame — whoever that signer is. A relay does not know the
        packet's destination, so it cannot run `verify(destination)`;
        this is the check it CAN run before remembering or forwarding
        an ACK. It stops the copy-the-destination's-public-key forgery
        (garbage signature, genuine-looking signer) at the relay; an
        ACK signed with the attacker's own key passes here but is
        deduplicated under that key, so it cannot block the genuine
        ACK (see `Node._handle_ack`), and the origin still drops it.
        Never raises."""
        if len(self.signer_pubkey) != 32 or len(self.signature) != 64:
            return False
        return self.verify(crypto.node_id_from_public_key(self.signer_pubkey))


def encode_ack(ack: Ack) -> bytes:
    """Encode an ACK frame as CBOR bytes (fits in a LoRa frame).

    Raises ValueError for an unsigned ACK: since v0.7, ACKs are
    always signed (see `Ack.sign`) — an unsigned ACK never goes on
    the wire, so a receiver never has to guess whether to trust one.
    """
    if len(ack.signer_pubkey) != 32 or len(ack.signature) != 64:
        raise ValueError("ACK must be signed before encoding (see Ack.sign)")
    return cbor2.dumps(
        {
            _ACK_MARKER: ACK_MARKER,
            _ACK_PACKET_ID: bytes.fromhex(ack.packet_id),
            _ACK_TOTAL: ack.total,
            _ACK_BITMAP: ack.bitmap(),
            _ACK_TTL: ack.ttl,
            _ACK_SIGNER: ack.signer_pubkey,
            _ACK_SIGNATURE: ack.signature,
        },
        canonical=True,
    )


def decode_ack(raw: bytes) -> Ack:
    """Decode and validate one ACK frame (raises ValueError if invalid).

    Validation: CBOR map with the ``"RMP-ACK"`` marker, a 16-byte
    packet_id, ``1 <= total <= 128``, a bitmap of exactly the right
    length with no bits past ``total``, a TTL within bounds, and a
    32-byte signer key plus a 64-byte signature (v0.7: unsigned ACKs
    are rejected here). This checks structure only — whether the
    signature is *genuine* is decided by `Ack.verify`, which needs
    the expected destination node_id.
    """
    if len(raw) > MAX_ACK_BYTES:
        # SPEC 6.3 cap, before any decoding: an oversized frame is
        # malformed however genuine its signature looks.
        raise ValueError(f"ACK frame over {MAX_ACK_BYTES} bytes: {len(raw)}")
    try:
        data = loads_frame(raw)
    except Exception as exc:
        raise ValueError(f"ACK is not valid CBOR: {exc}") from exc
    if not isinstance(data, dict) or data.get(_ACK_MARKER) != ACK_MARKER:
        raise ValueError("not an ACK")
    if not has_exact_keys(data, range(1, 8)):
        raise ValueError("ACK must carry exactly keys 1..7")
    # Field types are exact, never coerced (SPEC section 2.2):
    # total/ttl once went through int(), so a signed ACK carrying
    # total "2" or 2.9 (or ttl "5", 5.9, true) decoded here to the
    # signed values and verified, while the Android decoder
    # requires a CBOR integer and dropped the same bytes.
    def _exact_int(value, name):
        if type(value) is not int:  # bool is an int subclass
            raise ValueError(f"ACK {name} must be an integer")
        return value

    try:
        packet_id_raw = data[_ACK_PACKET_ID]
        total = _exact_int(data[_ACK_TOTAL], "total")
        bitmap = data[_ACK_BITMAP]
        ttl = _exact_int(data[_ACK_TTL], "TTL")
        signer_pubkey = data[_ACK_SIGNER]
        signature = data[_ACK_SIGNATURE]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid ACK: {exc}") from exc
    if not isinstance(packet_id_raw, bytes) or len(packet_id_raw) != 16:
        raise ValueError("ACK packet_id must be 16 raw bytes")
    if not isinstance(bitmap, bytes):
        raise ValueError("ACK bitmap must be bytes")
    if ttl < 0 or ttl > MAX_ACK_TTL:
        raise ValueError(f"ACK TTL out of range: {ttl}")
    if not isinstance(signer_pubkey, bytes) or len(signer_pubkey) != 32:
        raise ValueError("ACK signer key must be 32 raw bytes")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("ACK signature must be 64 raw bytes")
    try:
        received = indices_from_bitmap(bitmap, total)
    except ValueError as exc:
        raise ValueError(f"invalid ACK bitmap: {exc}") from exc
    return Ack(
        packet_id=packet_id_raw.hex(),
        total=total,
        received=frozenset(received),
        ttl=ttl,
        signer_pubkey=signer_pubkey,
        signature=signature,
    )


def is_ack(raw: bytes) -> bool:
    """True if `raw` looks like an ACK frame (never raises).

    JSON packets start with ``{``; CBOR packets and fragments have a
    different value at key 1. Anything that fails to decode as an ACK
    is simply not one.
    """
    if not raw or len(raw) > MAX_ACK_BYTES or raw[:1] == b"{":
        # Oversized junk is never an ACK (SPEC 6.3); refusing it
        # here keeps dispatch from fully decoding large frames
        # once per control type.
        return False
    try:
        data = loads_frame(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_ACK_MARKER) == ACK_MARKER


# ---------------------------------------------------------------------------
# Sender side: tracking what the receiver has confirmed
# ---------------------------------------------------------------------------

@dataclass
class DeliveryResult:
    """The outcome of a reliable send (``Node.send_text_reliable``).

    ``delivered`` is True only when the receiver confirmed every
    fragment. When False, ``missing`` lists the fragments still
    unconfirmed after the last attempt, and ``stored`` says whether
    the packet was kept in store-and-forward for a later retry.
    """

    packet_id: str
    delivered: bool
    attempts: int  # rounds actually transmitted (1 = first try only)
    fragments_sent: int  # fragments transmitted across all attempts
    missing: list[int] = field(default_factory=list)
    stored: bool = False
    note: str = ""


class AckTracker:
    """Tracks ACKs for packets this node sent reliably.

    One entry per packet: how many fragments it has, which ones the
    receiver confirmed, the packet's destination (so ACKs can be
    authenticated — see `record`), and whether it is complete.
    Entries are created before the first transmission (ACKs can arrive
    while the sender is still transmitting — the simulated medium
    delivers synchronously) and forgotten when the send finishes.
    Bounded: when full, the oldest entry is dropped.
    """

    def __init__(self, max_tracked: int = MAX_TRACKED_PACKETS):
        self.max_tracked = max_tracked
        self._lock = threading.Lock()
        # packet_id -> {"total", "received", "destination", "complete"}
        self._states: dict[str, dict] = {}
        self._order: list[str] = []  # insertion order, for eviction

    def expect(self, packet_id: str, total: int, destination: str | None = None) -> None:
        """Start tracking a packet (call before transmitting it).

        `destination` is the packet's destination node_id: without it
        the tracker cannot authenticate ACKs and `record` accepts
        nothing (fail-closed) — pass it whenever the destination is
        known, which it always is for a packet this node sends.
        """
        with self._lock:
            if packet_id not in self._states:
                if len(self._states) >= self.max_tracked:
                    oldest = self._order.pop(0)
                    self._states.pop(oldest, None)
                self._order.append(packet_id)
            self._states[packet_id] = {
                "total": total,
                "received": set(),
                "destination": destination,
                "complete": False,
            }

    def destination(self, packet_id: str) -> str | None:
        """The destination recorded for a tracked packet (None when
        the packet is not tracked, or no destination was given)."""
        with self._lock:
            state = self._states.get(packet_id)
            return state["destination"] if state else None

    def record(self, ack: Ack, chain_ids=None) -> bool:
        """Record an ACK. Returns True when it belongs to a packet
        this node is tracking AND it is genuine: signed by the
        packet's destination (see `Ack.verify`). A forged ACK — signed
        by anyone else, tampered with after signing, or unsigned — is
        rejected and changes nothing, so it can never fake delivery.
        An ACK for a packet nobody tracks, or with a wrong fragment
        count, is ignored as before.

        `chain_ids`, when given, maps a destination to the ids of
        its recorded rotation chain (the destination plus its
        successors — see `KeyRegistry.chain_ids`), and a signer
        anywhere in that chain counts as the destination. A packet
        built for a retired address — built before the rotation
        was learned, or stored and forwarded late — is delivered
        through the destination's alias and answered under its
        current key, so the exact destination alone would refuse
        the genuine ACK and report failure for a delivered message.
        This trusts no new key: every chain link was signed by the
        previous key, and the retired key itself could already ACK
        exactly. A sender that never learned the rotation knows no
        chain past the destination and still gets no confirmation —
        nothing here can tell the current key from a stranger's.
        Revocation is not consulted, exactly as for an exact ACK
        today: a revoked destination's ACK still records.

        Completion needs a single complete ACK: partial bitmaps only
        say which (unauthenticated) fragment bytes the destination
        holds, and their union can cover every index while the
        reassembled packet never verified -- counting that as
        delivery would report success for a message the destination
        dropped. An empty bitmap is the destination's reset: its
        reassembly failed verification (a forged fragment poisoned
        it) and was discarded, so every confirmation is cleared and
        the sender retransmits all fragments."""
        with self._lock:
            state = self._states.get(ack.packet_id)
            if state is None or ack.total != state["total"]:
                return False
            destination = state["destination"]
            if destination is None or len(ack.signer_pubkey) != 32:
                return False
            signer_id = crypto.node_id_from_public_key(ack.signer_pubkey)
            accepted = (
                (destination,)
                if chain_ids is None
                else chain_ids(destination)
            )
            if signer_id not in accepted or not ack.verify(signer_id):
                return False
            if not ack.received:
                state["received"] = set()
                state["complete"] = False
            elif ack.is_complete():
                state["received"] = set(range(state["total"]))
                state["complete"] = True
            else:
                state["received"] |= set(ack.received)
            return True

    def is_complete(self, packet_id: str) -> bool:
        """True only when a single complete ACK arrived -- the
        destination sends one only after the reassembled packet's
        signature verifies and the router delivered it, so this is
        the delivery signal. A union
        of partial bitmaps covering every index is NOT completion."""
        with self._lock:
            state = self._states.get(packet_id)
            return bool(state) and state["complete"]

    def clear_confirmations(self, packet_id: str) -> bool:
        """Clear every confirmation for a tracked packet, as a reset
        ACK would (see `record`), and return True. Returns False
        without changing anything when the packet is not tracked --
        an evicted entry is never resurrected -- or when a complete
        ACK already arrived, since delivery is never un-confirmed
        locally.

        The sender calls this when a retransmission round would
        start with nothing missing and no complete ACK: the
        confirmations can only be stale (the destination's reset
        was lost on the air, or its reassembly expired), because a
        destination really holding a verified copy answers with a
        complete ACK, not partials. Clearing makes the round
        retransmit every fragment instead of stopping with budget
        unused."""
        with self._lock:
            state = self._states.get(packet_id)
            if state is None or state["complete"]:
                return False
            state["received"] = set()
            return True

    def missing(self, packet_id: str) -> list[int]:
        """Indices not yet confirmed for the packet (all of them when
        no ACK has arrived at all). An untracked packet also returns
        an empty list, so an empty result alone never proves every
        fragment was confirmed -- `clear_confirmations` and
        membership distinguish the two."""
        with self._lock:
            state = self._states.get(packet_id)
            if state is None:
                return []
            return [
                i for i in range(state["total"]) if i not in state["received"]
            ]

    def received(self, packet_id: str) -> set[int]:
        """Indices confirmed so far for the packet (copy)."""
        with self._lock:
            state = self._states.get(packet_id)
            return set(state["received"]) if state else set()

    def forget(self, packet_id: str) -> None:
        """Stop tracking a packet (its send is over)."""
        with self._lock:
            if packet_id in self._states:
                del self._states[packet_id]
                self._order.remove(packet_id)

    def __contains__(self, packet_id: str) -> bool:
        with self._lock:
            return packet_id in self._states
