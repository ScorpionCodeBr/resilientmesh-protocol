"""RMP fragmentation with reassembly (see docs/SPEC.md, section 6.5).

Why fragmentation exists: the CBOR encoding (v0.2, ``rmp/codec.py``)
shrinks a short signed packet to ~195 bytes, so it fits a 200-byte
LoRa frame — but a 500-character text is 694 bytes even as CBOR. A
radio frame cannot grow, so the packet must be split: the sender cuts
the encoded packet into small fragments, each one a valid CBOR packet
of its own that fits the frame, and the receiver puts the pieces back
together before the router ever sees the packet.

Design decisions (read before changing this file):

* **A fragment is a CBOR map of its own**, not a packet. Its keys are
  small integers, like the packet encoding:

  | Key | Content |
  |-----|---------|
  | `1` | `"RMP-FRAG"` (marker — this is how a fragment is told apart from a packet: a packet has the int `2` here, a fragment has this string) |
  | `2` | `packet_id` of the original packet, 16 raw bytes |
  | `3` | fragment index (0-based) |
  | `4` | total number of fragments |
  | `5` | the chunk of the original encoded packet, raw bytes |
  | `6` | CRC32 of the chunk (``zlib.crc32``) |
  | `7` | destination `node_id`, 32 raw bytes — present for unicast
          packets (v0.4, so the destination can ACK partial
          reassemblies), omitted for broadcasts |
  | `8` | TTL of the packet version this fragment belongs to (v0.8,
          fragment versioning — see below), omitted for legacy
          fragments created without one |

* **v0.8: fragments carry the TTL of their packet version.** The
  TTL is not signed (a relay must be able to decrement it — see
  SPEC section 6.1; the hash-chain proof authenticates it instead),
  so one packet exists in several versions on the wire at once:
  TTL 5 from the originator, TTL 4 from a relay, and so on,
  differing in the TTL byte and the 16 proof bytes. Before v0.8 the
  reassembler collected fragments by packet_id only and mixed the
  versions — the reassembled packet's TTL was whichever version
  supplied the TTL chunk, not the hop count actually traveled, and
  a branch that reassembled a TTL-0 or TTL-1 mix died early (at 50
  nodes the flood lost 2–3 of 18 within-TTL pairs this way). Each
  fragment now carries its version's TTL (key 8), and the
  reassembler keeps one partial reassembly per (packet_id, TTL,
  total, destination): fragments of different versions never mix,
  and neither do fragments of two packets that reuse one id for
  different destinations (an id is only unique per origin, and
  the destination travels in the fragment header), and the
  reassembled packet's TTL is the true hop count. A relay that reassembles a
  version then re-fragments the forwarded packet with the
  decremented TTL (``Node._transmit`` passes ``packet.ttl``), so
  the next hop's fragments carry the next version. Fragments
  without key 8 (older implementations) still reassemble in the
  reassembler, keyed under TTL ``None`` — they never mix with
  versioned fragments of the same packet — but a node rejects a
  completed reassembly whose fragment header TTL differs from the
  packet's TTL (``None`` included), on poisoned-reassembly terms:
  the header is never rewritten in transit, so a mismatch is a
  relabeled or mixed version. The header TTL is not covered by the
  packet signature or the fragment CRC either: a tampered header
  TTL only moves a fragment to another version's partial, whose
  completion the mismatch check then refuses. That bounds the damage only for tampered TTLs: a forged
  fragment carrying the *same* TTL and total as the genuine version
  wins a slot in the real partial (first writer wins per index),
  and the reassembled packet then fails signature verification.
  The node handles that case explicitly -- it never ACKs a
  completion before verification and asks for a full retransmission
  on failure (see ``Node._handle_fragment`` and ``rmp/ack.py``).
  What remains true: a forged fragment can deny or delay a long
  message, never forge one, and never fake its delivery.

* **The signature is checked on the whole packet, not on fragments.**
  The original packet is signed once, as a whole, before it is split.
  Fragments carry no signature of their own — each one carries only a
  CRC32, which catches accidental corruption (a flipped bit, a bad
  radio frame). After reassembly, the router verifies the Ed25519
  signature of the reassembled packet exactly as if it had arrived in
  one piece, so a fragment that was tampered with in a way the CRC
  missed still cannot forge a message. It *can* poison one
  reassembly (the CRC is not a MAC -- anyone who saw a fragment can
  craft another with a valid CRC), which is why completion is only
  ever confirmed to the sender after verification. Splitting never re-signs
  anything, so a relay can fragment and forward without the sender's
  private key.
* **TTL is a property of the whole packet, not of fragments.** A relay
  reassembles, then routes the packet once, decreasing the TTL by 1 —
  not once per fragment.
* **Retransmission arrived in v0.4.** The receiver ACKs the
  fragments it holds (bitmap ACK, see ``rmp/ack.py``) and the sender
  resends only the missing ones. Before v0.4, a lost fragment meant
  a lost message; the reassembly simply waited and expired. This
  module still only *reassembles* — the ACK and retry logic lives
  in ``rmp/ack.py`` and ``rmp/node.py``.
* **v0.4: the fragment carries its destination.** Key 7 holds the
  destination `node_id` (32 raw bytes) for unicast packets, so the
  destination node knows a fragment is for it *before* the packet
  is reassembled — and can ACK the fragments it already holds
  (see ``rmp/ack.py``). Broadcast fragments omit key 7: a broadcast
  has no single receiver to ACK it. The header grew by ~34 bytes,
  so the payload per fragment shrank from 150 to 118 bytes; a
  500-character text now takes 6 fragments instead of 5.
* **DoS limits are part of the design, not an afterthought.** A
  malicious node could send endless first fragments and fill the
  receiver's memory. The reassembler therefore caps the number of
  simultaneous incomplete reassemblies, the total bytes held, the
  fragments per packet, and the lifetime of an incomplete reassembly
  (see ``FragmentReassembler``). Fragments are unauthenticated, so
  refusing every new packet while the table is full would let a
  handful of junk first fragments block every legitimate fragmented
  packet until they expire — repeatably. Instead, when the table
  is full, a fragment of a new packet evicts the partial that has
  made the least progress (fewest chunks held; ties go to the
  oldest, then the earliest inserted). This does not make flooding
  harmless: a sustained flood still churns slots, and a partial
  that loses the eviction race must be re-created by a later copy
  (reliable retransmission or another flood copy of its fragments).
  What eviction buys is that junk first fragments no longer hold
  slots hostage for the whole timeout, and a partial holding more
  chunks is protected until every other partial catches up with
  it — progress, not arrival order alone, earns a slot.
"""

from __future__ import annotations

import threading
import time
import zlib
from dataclasses import dataclass, field

import cbor2

from rmp.cborframe import has_exact_keys, loads_frame
from rmp.packet import DEFAULT_TTL

# CBOR map keys of a fragment (see the module docstring).
_FRAG_MARKER = 1
_FRAG_PACKET_ID = 2
_FRAG_INDEX = 3
_FRAG_TOTAL = 4
_FRAG_DATA = 5
_FRAG_CRC = 6
_FRAG_DESTINATION = 7
_FRAG_TTL = 8

#: Marker that identifies a fragment (a packet has the int ``2`` here).
FRAGMENT_MARKER = "RMP-FRAG"

#: Largest frame a fragment may occupy (the LoRa frame size, SPEC 6.3).
MAX_FRAGMENT_BYTES = 200

#: Bytes of original packet carried per fragment. The fragment header
#: (marker, packet_id, index, total, CRC, destination — v0.4) costs
#: ~75 bytes, so 118 bytes of payload keeps every fragment under 200
#: bytes (verified by ``fragment_bytes``, which shrinks the chunk and
#: retries if a fragment ever comes out too large). The destination
#: (key 7, 32 raw bytes) is what lets the destination ACK a partial
#: reassembly — it cost 32 bytes of payload per fragment (150 in v0.3).
FRAGMENT_PAYLOAD_BYTES = 118

#: Hard cap on fragments per packet. 128 fragments x 118 bytes = 15,104
#: bytes of encoded packet — about 14,900 characters of text. Anything
#: larger is not a message, it is a file transfer, and RMP is not that.
MAX_FRAGMENTS_PER_PACKET = 128

#: Largest encoded packet fragmentation can carry, in bytes:
#: ``MAX_FRAGMENTS_PER_PACKET * FRAGMENT_PAYLOAD_BYTES`` = 15,104
#: (SPEC 6.5). ``fragment_bytes`` refuses anything larger before
#: slicing or copying it, and the reliable LoRa send path caps an
#: originated packet at this same size before signing it (see
#: ``rmp/node.py``), so a message that can never cross LoRa in
#: fragments is refused with a clear error instead of being signed,
#: copied and only then found unsendable. Exactly this many bytes
#: still fragments at the default frame size: 128 fragments, the
#: largest (destination and TTL in the header) 199 of 200 bytes.
MAX_FRAGMENTED_PACKET_BYTES = MAX_FRAGMENTS_PER_PACKET * FRAGMENT_PAYLOAD_BYTES

#: Hard cap on the total size of one reassembled packet (bytes).
MAX_REASSEMBLED_BYTES = 1_000_000

#: Default limits of the reassembler (see ``FragmentReassembler``).
DEFAULT_MAX_CONCURRENT = 16
DEFAULT_MAX_TOTAL_BYTES = 1_000_000
DEFAULT_TIMEOUT_SECONDS = 60.0


# ---------------------------------------------------------------------------
# Fragment: one piece of a split packet
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Fragment:
    """One fragment of a split encoded packet."""

    packet_id: str  # hex (32 chars) of the original packet
    index: int  # 0-based position of this fragment
    total: int  # total number of fragments of the original packet
    data: bytes  # this fragment's chunk of the original encoded packet
    destination: str | None = None  # hex node_id of the destination (v0.4);
        # None for broadcasts and for fragments created without one —
        # those can never be ACKed, only reassembled (v0.3 behavior).
    ttl: int | None = None  # TTL of the packet version this fragment
        # belongs to (v0.8, fragment versioning); None for legacy
        # fragments created without one — those reassemble under
        # their own version key and never mix with versioned ones.


def _packet_id_to_bytes(packet_id: str) -> bytes:
    """A packet_id (32 hex chars) as 16 raw bytes."""
    raw = bytes.fromhex(packet_id)
    if len(raw) != 16:
        raise ValueError(f"packet_id must be 16 bytes, got {len(raw)}")
    return raw


def encode_fragment(fragment: Fragment) -> bytes:
    """Encode one fragment as canonical CBOR bytes (fits in a LoRa frame)."""
    data: dict = {
        _FRAG_MARKER: FRAGMENT_MARKER,
        _FRAG_PACKET_ID: _packet_id_to_bytes(fragment.packet_id),
        _FRAG_INDEX: fragment.index,
        _FRAG_TOTAL: fragment.total,
        _FRAG_DATA: fragment.data,
        _FRAG_CRC: zlib.crc32(fragment.data) & 0xFFFFFFFF,
    }
    if fragment.destination is not None:
        # Broadcast ("*") has no single destination to ACK: omit it.
        if fragment.destination != "*":
            data[_FRAG_DESTINATION] = bytes.fromhex(fragment.destination)
    if fragment.ttl is not None:
        # Fragment versioning (v0.8): the TTL of the packet version
        # this fragment belongs to, so the reassembler only mixes
        # fragments of the same version. Omitted for legacy fragments.
        data[_FRAG_TTL] = fragment.ttl
    return cbor2.dumps(data, canonical=True)


def decode_fragment(raw: bytes) -> Fragment:
    """Decode and validate one fragment (raises ValueError if invalid).

    Validation: it must be a CBOR map with the ``"RMP-FRAG"`` marker,
    a 16-byte packet_id, ``0 <= index < total``, ``1 <= total`` within
    the cap, a chunk no larger than the payload size, and a CRC32 that
    matches the chunk. A corrupt fragment is rejected here — it never
    reaches the reassembler. Key 7 (destination, v0.4) is optional:
    when present it must be 32 raw bytes. Key 8 (TTL, v0.8) is
    optional too: when present it must be within ``0..DEFAULT_TTL``;
    a fragment without it is a legacy fragment (``ttl`` is None).
    """
    if len(raw) > MAX_FRAGMENT_BYTES:
        raise ValueError(
            f"fragment frame over {MAX_FRAGMENT_BYTES} bytes: {len(raw)}"
        )
    try:
        data = loads_frame(raw)
    except Exception as exc:
        raise ValueError(f"fragment is not valid CBOR: {exc}") from exc
    if not isinstance(data, dict) or data.get(_FRAG_MARKER) != FRAGMENT_MARKER:
        raise ValueError("not a fragment")
    if not has_exact_keys(data, range(1, 7), optional=(7, 8)):
        raise ValueError(
            "fragment must carry keys 1..6 plus optional 7 and/or 8"
        )
    # Field types are exact, never coerced (SPEC section 2.2):
    # index/total/crc once went through int(), so "0", 0.9 and true
    # decoded here to the fragment the sender meant while the
    # Android decoder requires a CBOR integer and dropped the same
    # bytes. The optional keys are exact too: present means the
    # right type — a null destination/TTL is not a second spelling
    # of absent (the Android decoder already rejected a null TTL,
    # and read a non-bytes destination as absent).
    def _exact_int(value, name):
        if type(value) is not int:  # bool is an int subclass
            raise ValueError(f"fragment {name} must be an integer")
        return value

    try:
        packet_id_raw = data[_FRAG_PACKET_ID]
        index = _exact_int(data[_FRAG_INDEX], "index")
        total = _exact_int(data[_FRAG_TOTAL], "total")
        chunk = data[_FRAG_DATA]
        crc = _exact_int(data[_FRAG_CRC], "CRC")
        destination_raw = data[_FRAG_DESTINATION] if _FRAG_DESTINATION in data else None
        ttl_raw = data[_FRAG_TTL] if _FRAG_TTL in data else None
        has_destination = _FRAG_DESTINATION in data
        has_ttl = _FRAG_TTL in data
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid fragment: {exc}") from exc
    if not isinstance(packet_id_raw, bytes) or len(packet_id_raw) != 16:
        raise ValueError("fragment packet_id must be 16 raw bytes")
    if not isinstance(chunk, bytes):
        raise ValueError("fragment data must be bytes")
    if has_destination and (
        not isinstance(destination_raw, bytes) or len(destination_raw) != 32
    ):
        raise ValueError("fragment destination must be 32 raw bytes")
    if has_ttl:
        if type(ttl_raw) is not int:
            raise ValueError("fragment TTL must be an integer")
        if ttl_raw < 0 or ttl_raw > DEFAULT_TTL:
            raise ValueError(f"fragment TTL out of range: {ttl_raw}")
    if total < 1 or total > MAX_FRAGMENTS_PER_PACKET:
        raise ValueError(f"fragment total out of range: {total}")
    if index < 0 or index >= total:
        raise ValueError(f"fragment index out of range: {index} of {total}")
    if len(chunk) > FRAGMENT_PAYLOAD_BYTES:
        raise ValueError(f"fragment chunk too large: {len(chunk)} bytes")
    if zlib.crc32(chunk) & 0xFFFFFFFF != crc:
        raise ValueError("fragment CRC mismatch: chunk is corrupt")
    return Fragment(
        packet_id=packet_id_raw.hex(),
        index=index,
        total=total,
        data=chunk,
        destination=destination_raw.hex() if destination_raw is not None else None,
        ttl=ttl_raw if ttl_raw is not None else None,
    )


def is_fragment(raw: bytes) -> bool:
    """True if `raw` looks like a fragment (never raises).

    JSON packets start with ``{`` and CBOR packets have the int ``2``
    as their first map value — neither is a fragment. Anything that
    fails to decode as a fragment is simply not one.
    """
    if not raw or len(raw) > MAX_FRAGMENT_BYTES or raw[:1] == b"{":
        return False
    try:
        data = loads_frame(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_FRAG_MARKER) == FRAGMENT_MARKER


# ---------------------------------------------------------------------------
# Splitting
# ---------------------------------------------------------------------------

def needs_fragmentation(data: bytes, max_bytes: int = MAX_FRAGMENT_BYTES) -> bool:
    """True if `data` does not fit in one frame of `max_bytes`."""
    return len(data) > max_bytes


def fragment_bytes(
    data: bytes,
    packet_id: str,
    max_bytes: int = MAX_FRAGMENT_BYTES,
    destination: str | None = None,
    ttl: int | None = None,
) -> list[bytes]:
    """Split encoded packet `data` into fragments of at most `max_bytes`.

    Returns the fragments as encoded CBOR bytes, in order. If the data
    already fits in one frame it is returned as a single fragment —
    callers that only want to fragment when needed should check
    ``needs_fragmentation`` first (``Node`` does). The chunk size
    shrinks automatically if a fragment ever comes out too large, so
    the size guarantee holds even for large fragment counts.

    `destination` (v0.4) is the unicast destination `node_id`: it is
    written into every fragment so the destination can ACK a partial
    reassembly (see ``rmp/ack.py``). Omit it for broadcasts (no one
    ACKs a broadcast) or for fragments that never need ACKs.

    `ttl` (v0.8) is the TTL of the packet version being fragmented:
    it is written into every fragment (key 8), so the reassembler
    only mixes fragments of the same version. Pass the packet's
    current TTL — the originator's for a new packet, the
    decremented TTL for a packet a relay forwards. Omit it only
    for legacy fragments (or for callers that merely count
    fragments without transmitting them).

    Data over ``MAX_FRAGMENTED_PACKET_BYTES`` (15,104 bytes) is
    refused before anything is sliced or copied, with the actual
    size and the cap in the error: slicing first copied the whole
    input into chunks only to count them and refuse, so a 100 MB
    input cost a 100 MB copy to say no (measured Dec/2026, about
    200 ms of CPU). Exactly 15,104 bytes is accepted at the default
    frame size. A custom smaller `max_bytes` keeps the shrink/count
    behavior below within the cap: a smaller frame carries fewer
    payload bytes per fragment, so data the cap admits can still
    need more than ``MAX_FRAGMENTS_PER_PACKET`` such frames and is
    refused for that reason instead.
    """
    if not data:
        raise ValueError("cannot fragment empty data")
    if len(data) > MAX_FRAGMENTED_PACKET_BYTES:
        raise ValueError(
            f"packet of {len(data)} bytes exceeds the "
            f"{MAX_FRAGMENTED_PACKET_BYTES}-byte fragmentation cap "
            f"({MAX_FRAGMENTS_PER_PACKET} fragments of "
            f"{FRAGMENT_PAYLOAD_BYTES} bytes)"
        )
    chunk_size = FRAGMENT_PAYLOAD_BYTES
    while True:
        chunks = [
            data[i : i + chunk_size] for i in range(0, len(data), chunk_size)
        ]
        total = len(chunks)
        if total > MAX_FRAGMENTS_PER_PACKET:
            raise ValueError(
                f"packet needs {total} fragments, over the limit of "
                f"{MAX_FRAGMENTS_PER_PACKET}"
            )
        encoded = [
            encode_fragment(
                Fragment(packet_id, i, total, chunk, destination, ttl)
            )
            for i, chunk in enumerate(chunks)
        ]
        if all(len(frag) <= max_bytes for frag in encoded) or chunk_size <= 16:
            return encoded
        chunk_size -= 16  # header grew (large index/total); retry smaller


# ---------------------------------------------------------------------------
# Reassembly
# ---------------------------------------------------------------------------

@dataclass
class _Partial:
    """Fragments received so far for one packet version.

    Keyed by (packet_id, TTL, total, destination) in
    ``FragmentReassembler``: each TTL version of a packet has its
    own partial, so fragments of different versions never mix, a
    forged first fragment claiming a different fragment count
    cannot make the genuine version uncompletable -- it lands in
    its own partial -- and fragments of two packets reusing one
    id for different destinations never mix either (an id is only
    unique per origin; the destination is in the fragment header,
    None for a broadcast). ``ttl`` is None for legacy fragments
    created without key 8.
    """

    total: int
    ttl: int | None
    received_at: float  # monotonic clock, first fragment
    chunks: dict[int, bytes] = field(default_factory=dict)

    def bytes_held(self) -> int:
        return sum(len(chunk) for chunk in self.chunks.values())

    def is_complete(self) -> bool:
        return len(self.chunks) == self.total


def _snapshot_rank(partial: _Partial) -> tuple[int, int]:
    """Rank of a partial for ``snapshot``'s best-version choice:
    most fragments first, ties broken toward the highest TTL (the
    version that traveled the fewest hops). A legacy partial
    (TTL None) ranks below any versioned one."""
    return (len(partial.chunks), partial.ttl if partial.ttl is not None else -1)


class FragmentReassembler:
    """Collects fragments and rebuilds the original encoded packet.

    Versioning (v0.8): partials are keyed by (packet_id, TTL,
    total, destination), so fragments of different TTL versions of
    the same packet never mix -- the reassembled packet's TTL is
    the true hop count -- a conflicting fragment count starts its
    own partial instead of poisoning the genuine one, and two
    packets reusing one id for different destinations (an id is
    only unique per origin, and it travels in cleartext) keep
    separate partials at a relay instead of swallowing each
    other's fragments as duplicates and mixing into a packet
    that fails verification. A
    packet exists in at most ``DEFAULT_TTL + 1`` versions on the
    wire (TTL 5 down to 0), so versioning adds at most 6 partials
    per packet, all still bounded by the limits below.

    Limits (all enforced — this is the DoS protection):
    * `max_concurrent`: simultaneous incomplete reassemblies. When
      the table is full, a fragment that needs a *new* partial
      evicts one victim partial instead of being refused: the
      victim is the partial with the fewest chunks held, ties
      broken toward the oldest `received_at`, then the earliest
      inserted. Fragments are unauthenticated, so refusing new
      packets while full would let `max_concurrent` junk first
      fragments block every legitimate fragmented packet for the
      whole timeout, repeatably. Eviction is not immunity: a
      sustained flood still churns slots, and an evicted partial
      only comes back when a later copy of one of its fragments
      arrives (reliable retransmission or another flood copy
      re-creates it). A partial holding more chunks than the
      others is protected until they all catch up with it.
      `max_concurrent == 0` holds nothing: every new partial is
      refused.
    * `max_total_bytes`: total bytes held across all incomplete
      reassemblies. Fragments that would push the held bytes over the
      budget are ignored, so a packet larger than the budget can never
      complete — the partial is kept (bounded by the budget) until it
      expires. For a fragment that needs a new partial, the budget
      is checked against the bytes that would remain after the
      eviction above, and a refusal evicts nothing and creates no
      partial.
    * `timeout_seconds`: an incomplete reassembly older than this is
      discarded (``expire`` purges it; ``add`` purges lazily first).
    * ``MAX_FRAGMENTS_PER_PACKET`` and ``MAX_REASSEMBLED_BYTES``:
      hard caps, enforced in ``decode_fragment`` / ``fragment_bytes``.

    The clock is injectable (`clock=time.monotonic` by default) so
    tests can move time forward without sleeping.
    """

    def __init__(
        self,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        clock=time.monotonic,
    ):
        self.max_concurrent = max_concurrent
        self.max_total_bytes = max_total_bytes
        self.timeout_seconds = timeout_seconds
        self._clock = clock
        self._partials: dict[tuple[str, int | None, int, str | None], _Partial] = {}
        self._lock = threading.Lock()

    # -- main entry point ------------------------------------------------

    def add(self, raw: bytes) -> bytes | None:
        """Feed one encoded fragment. Returns the reassembled original
        encoded packet when the last missing fragment arrives, else
        ``None`` (still incomplete, duplicate, corrupt, or rejected).

        Corrupt fragments are discarded silently: the sender has no
        retransmission yet, so there is nothing useful to reply — the
        reassembly simply stays incomplete until the good copy arrives
        (or it expires).
        """
        completed = self.add_with_chunks(raw)
        return completed[0] if completed is not None else None

    def add_with_chunks(
        self, raw: bytes
    ) -> tuple[bytes, tuple[bytes, ...]] | None:
        """Like ``add``, but a completion also returns the chunks it
        was reassembled from, in index order. The node hashes them
        into its completed-fragment table, so a late fragment is
        answered as a duplicate only when its chunk is really a
        chunk of the packet that completed — a different packet
        reusing the same packet_id (an id is only unique per
        origin) carries different chunks and must reassemble, not
        draw a complete ACK for a delivery that never happened."""
        try:
            fragment = decode_fragment(raw)
        except ValueError:
            return None  # not a fragment, or corrupt: ignore
        with self._lock:
            self.expire_locked()
            # Versioned reassembly (v0.8): one partial per
            # (packet_id, TTL, total, destination) -- fragments of
            # different versions never mix, a forged fragment
            # claiming a different total cannot block the genuine
            # version, and fragments of a different packet reusing
            # this id for another destination are not duplicates
            # of this packet's fragments.
            key = (
                fragment.packet_id, fragment.ttl, fragment.total,
                fragment.destination,
            )
            partial = self._partials.get(key)
            if partial is None:
                # A new packet version needs a new partial (DoS
                # protection). A zero cap holds nothing at all.
                if self.max_concurrent < 1:
                    return None
                victim_key = None
                victim = None
                if len(self._partials) >= self.max_concurrent:
                    # The table is full: pick the victim to evict
                    # instead of refusing the newcomer — fragments
                    # are unauthenticated, so junk first fragments
                    # must not hold every slot for the whole
                    # timeout. Least progress goes first (fewest
                    # chunks), ties toward the oldest, then the
                    # earliest inserted (dict order).
                    if not self._partials:
                        return None
                    for candidate_key, candidate in (
                        self._partials.items()
                    ):
                        # Strict "<" keeps the earliest inserted
                        # partial on a full tie.
                        if victim is None or (
                            len(candidate.chunks),
                            candidate.received_at,
                        ) < (len(victim.chunks), victim.received_at):
                            victim_key, victim = candidate_key, candidate
                # Byte budget first: a refusal here evicts nothing
                # and creates no partial (an empty partial would
                # still occupy a slot).
                victim_bytes = victim.bytes_held() if victim else 0
                if (
                    self._bytes_held_locked() - victim_bytes
                    + len(fragment.data)
                    > self.max_total_bytes
                ):
                    return None
                if victim_key is not None:
                    del self._partials[victim_key]
                partial = _Partial(
                    total=fragment.total,
                    ttl=fragment.ttl,
                    received_at=self._clock(),
                )
                self._partials[key] = partial
            elif fragment.index in partial.chunks:
                return None  # duplicate fragment: harmless, ignore
            elif (
                self._bytes_held_locked() + len(fragment.data)
                > self.max_total_bytes
            ):
                return None  # would exceed the memory budget: ignore
            partial.chunks[fragment.index] = fragment.data
            if not partial.is_complete():
                return None
            # Complete: join in order and forget the reassembly.
            del self._partials[key]
            chunks = tuple(partial.chunks[i] for i in range(partial.total))
            return b"".join(chunks), chunks

    # -- expiry and inspection ----------------------------------------------

    def expire(self, now: float | None = None) -> int:
        """Discard incomplete reassemblies older than the timeout.
        Returns how many were discarded."""
        with self._lock:
            return self.expire_locked(now)

    def expire_locked(self, now: float | None = None) -> int:
        """``expire`` without taking the lock (callers must hold it)."""
        now = self._clock() if now is None else now
        expired = [
            key
            for key, partial in self._partials.items()
            if now - partial.received_at > self.timeout_seconds
        ]
        for key in expired:
            del self._partials[key]
        return len(expired)

    def pending_count(self) -> int:
        """How many incomplete reassemblies are held right now
        (one per (packet_id, TTL, total, destination) -- see the
        class docstring)."""
        with self._lock:
            return len(self._partials)

    def snapshot(
        self, packet_id: str, ttl: int | None = None,
        total: int | None = None, destination: str | None = None,
    ) -> tuple[int, frozenset[int]] | None:
        """What has arrived for one packet: ``(total, {indices})``.

        Used by the ACK sender (v0.4, see ``rmp/ack.py``): the
        destination reports exactly which fragments it holds, so the
        sender resends only the missing ones. Returns None when
        nothing has arrived for this packet (or it already completed).

        With a `ttl`, the snapshot is that version's (v0.8): the
        caller ACKs the version whose fragment just arrived; pass
        `total` too when several fragment counts compete for the
        same version, so the ACK describes the partial the fragment
        actually joined. `destination` names whose partial it is
        (None for a broadcast): a destination ACKing its own
        partial must pass its own id, or a same-id packet addressed
        elsewhere -- relayed through this node -- could lend it a
        bitmap for fragments it does not hold. Without a `ttl`, the
        best version's -- the most fragments received, ties broken
        toward the highest TTL (the version that traveled the
        fewest hops).
        """
        with self._lock:
            if ttl is not None and total is not None:
                partial = self._partials.get(
                    (packet_id, ttl, total, destination)
                )
                if partial is None:
                    return None
                return (partial.total, frozenset(partial.chunks))
            best: _Partial | None = None
            for key, partial in self._partials.items():
                pid, _version_ttl, _total, _destination = key
                if ttl is not None and _version_ttl != ttl:
                    continue
                if pid != packet_id or _destination != destination:
                    continue
                if best is None or _snapshot_rank(
                    partial
                ) > _snapshot_rank(best):
                    best = partial
            if best is None:
                return None
            return (best.total, frozenset(best.chunks))

    def _bytes_held_locked(self) -> int:
        return sum(partial.bytes_held() for partial in self._partials.values())
