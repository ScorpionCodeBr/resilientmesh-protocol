"""RMP v0.1 routing: controlled flooding (SPEC, section 4).

Since there is no central server or routing table, the RMP uses the
simplest strategy that works in an emergency network: **controlled
flooding**. Each node that receives a packet does the following:

0. Does the hash-chain proof authenticate the TTL against the signed
   `packet_id` commitment (see `rmp/packet.py`)? → If not, discard as
   invalid BEFORE anything is remembered: a captured copy inflated to
   a higher TTL must not poison deduplication against the genuine
   copy that arrives later.
1. Have I seen this (`packet_id`, `origin`) before? → Discard (it is a
   copy; prevents an infinite storm). The origin is part of the key:
   a `packet_id` is only unique per origin (the origin chooses it), so
   keying on the id alone let any node that learned a packet's id —
   it travels in cleartext — race a validly signed packet of its own
   reusing that id ahead of the genuine one, and the genuine packet
   then read as a duplicate here and was neither delivered nor
   relayed. A forged copy claiming the genuine origin still cannot
   poison the entry: only verified packets are remembered (step 2).
   Exception: a copy with MORE hops left than the best copy already
   processed is processed again (relayed further) — otherwise a stale
   copy heard via a long detour starves the nodes behind this one.
1b. Did this copy arrive with TTL 0? → Discard WITHOUT remembering it
   (a dead copy must not poison a later live copy of the same packet —
   see `Router.handle`).
2. Is the signature valid and does the origin match the public key? → If not,
   discard (forged or corrupted packet).
2b. Is the origin inside its packet budget? → If not, discard
   (per-node rate limiting, v0.7 — SPEC section 4.5).
3. Is the packet for me (or broadcast)? → Deliver to the application.
4. Is there a hop left beyond this node (TTL 2 or more)? → Relay to all
   neighbors (except whoever sent it), with TTL decreased by 1. A
   TTL-1 copy ends here: relayed, it could only leave at TTL 0, which
   every node drops without delivery.
5. Was the destination not reached by anyone? → Store it in store-and-forward
   to try again when the destination reappears.

Honest limits of this v0.1: flooding does not scale to thousands of nodes
(every message is relayed by almost everyone) and there is no "best
route" — there is only "it gets there by some path". For a small/medium
emergency network, that is acceptable; protocols like BATMAN/OLSR would
be the next step (see ROADMAP.md).
"""

from __future__ import annotations

from collections import deque
from typing import Callable

from rmp import crypto
from rmp.limits import RateLimiter
from rmp.packet import BROADCAST_DESTINATION, Packet, ttl_proof_valid

# How many (packet_id, origin) pairs we remember for deduplication
# by default (the node's `max_seen_packets` option). When it fills
# up, the oldest ones are forgotten (a very old packet reappearing
# would be relayed again — unlikely, and the TTL would kill it
# quickly).
MAX_SEEN_IDS = 10_000


class Router:
    """Decides what to do with each received packet: deliver, relay,
    store for later or discard."""

    def __init__(
        self,
        node_id: str,
        deliver_fn: Callable[[Packet], None],
        transmit_fn: Callable[[Packet], set[str]],
        store=None,
        rate_limiter: RateLimiter | None = None,
        max_seen_packets: int = MAX_SEEN_IDS,
    ):
        """
        node_id: this node's address.
        deliver_fn: called with packets addressed to this node (or broadcast).
        transmit_fn: called with packets to relay; returns the set
            of node_ids reached by the transmission (to know whether the
            destination was reached or whether it must be stored for later).
        store: PacketStore (optional) for store-and-forward.
        rate_limiter: per-origin DoS defense (v0.7, SPEC section 4.5);
            a default limiter is created when none is given.
        max_seen_packets: deduplication table cap — how many
            (packet_id, origin) pairs are remembered before the
            oldest is forgotten (see MAX_SEEN_IDS).
        """
        if max_seen_packets < 1:
            raise ValueError(
                f"max_seen_packets must be >= 1, got {max_seen_packets}"
            )
        self.max_seen_packets = max_seen_packets
        self.node_id = node_id
        self._deliver = deliver_fn
        self._transmit = transmit_fn
        self.store = store
        self.rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter()
        self._seen: deque[tuple[str, str]] = deque(maxlen=max_seen_packets)
        self._seen_set: set[tuple[str, str]] = set()
        # Best (highest) TTL at which each seen packet was processed.
        # A packet is normally processed once — but in a flooding mesh
        # a node can first hear it via a long detour (low TTL left) and
        # only later via the short path. If the later copy has MORE hops
        # left, the node processes it again (relays it further) instead
        # of discarding it as a duplicate; otherwise a branch of the
        # flood dies early and nodes behind it never get the packet
        # (found by the scale simulation — docs/ROUTING_AT_SCALE.md).
        # The application still receives each packet only once (see
        # `handle`). Entries are pruned together with `_seen`.
        self._best_ttl: dict[tuple[str, str], int] = {}
        # Old addresses of this node (after a key rotation, v0.7 — see
        # `add_alias`): packets addressed to a retired node_id are
        # still delivered here, so a peer that missed the rotation
        # announcement keeps reaching the node.
        self._aliases: set[str] = set()

    def add_alias(self, node_id: str) -> None:
        """Accept packets addressed to `node_id` as if they were for
        this node (a retired address after a key rotation)."""
        self._aliases.add(node_id)

    # -- entry point -------------------------------------------------

    def handle(self, packet: Packet) -> str:
        """Process a received packet. Returns what was done:

        "duplicate" — we had already seen this packet with as many or
            more hops left; discarded.
        "invalid"   — invalid signature, fake origin or absurd TTL.
        "rate_limited" — the origin crossed its packet budget (DoS
            defense, SPEC section 4.5); dropped, not relayed.
        "delivered" — it was for this node (and did not need relaying),
            or a broadcast whose last hop ended here.
        "relayed"   — delivered (broadcast) and/or relayed onward.
        "stored"    — destination not reached; stored to try later.
        "dropped"   — TTL exhausted and it was not for this node (a TTL-0
            copy is dropped without being remembered, so a later live
            copy of the same packet is still processed; a TTL-1 relay
            copy is remembered, so a later better-TTL copy still
            relays, but it is neither transmitted nor stored).
        """
        # 0. TTL proof gate, before deduplication: an unauthenticated
        # hop count (a captured copy inflated past the TTL its proof
        # can show, or a TTL outside 0..5) is invalid and is NOT
        # remembered — otherwise the inflated copy would poison the
        # dedup table and the genuine copy behind it would read as a
        # duplicate and never relay. The wire decoders already reject
        # this; the gate here covers packets handed to the router
        # in-process. A genuine TTL-0 copy passes the gate and is
        # dropped unremembered below, as before.
        if not ttl_proof_valid(packet.packet_id, packet.ttl, packet.ttl_proof):
            return "invalid"

        # 1. Deduplication: a packet is processed once per TTL level.
        # A copy with no more hops left than the best copy already
        # processed is a duplicate. A copy with MORE hops left is
        # processed again (relayed further) — a node that first heard
        # the packet via a long detour must not let that stale copy
        # starve the nodes behind it. A packet this node originated
        # (mark_seen, no best TTL recorded) is always a duplicate.
        key = (packet.packet_id, packet.origin)
        best_ttl = self._best_ttl.get(key)
        if key in self._seen_set and (
            best_ttl is None or packet.ttl <= best_ttl
        ):
            return "duplicate"

        # A copy that arrives with no hops left is dropped WITHOUT being
        # remembered (v0.7 fix, found by the scale simulation — see
        # docs/ROUTING_AT_SCALE.md): in a flooding mesh a node can hear
        # a packet first via a long detour (TTL already spent) and only
        # later via the short path. Remembering the dead copy would make
        # the live copy look like a duplicate and lose the packet.
        if packet.ttl == 0:
            return "dropped"

        # 2. Basic validity: origin consistent with the key. (The TTL
        # range and proof were checked at step 0.)
        if crypto.node_id_from_public_key(packet.origin_pubkey) != packet.origin:
            return "invalid"  # origin does not match the key: forgery
        if not packet.verify(crypto.verify_signature):
            return "invalid"  # invalid signature: altered or forged

        # A packet that reaches here has TTL left: at TTL 1 the hop
        # that brought it here was its last (it can still deliver
        # locally, never relay); a copy with TTL 0 was already dropped
        # above, before remembering, so a dead copy cannot poison a
        # live one.

        # 2b. Per-origin rate limit (v0.7 DoS defense, SPEC section 4.5).
        # Only validly signed packets reach this point, so the origin
        # is trustworthy — a forged packet fails verification first
        # and never counts against (or for) anyone's budget. A packet
        # over the limit is dropped silently: no delivery, no relay,
        # no store-and-forward, no reply. A copy that only improves the
        # TTL of a packet already processed is not charged again: the
        # origin already paid for this packet once.
        already_seen = key in self._seen_set
        if not already_seen and self.rate_limiter.check(packet.origin) != "ok":
            return "rate_limited"

        # From here the packet is processed: record the best TTL and
        # remember it, so a worse copy is a duplicate and a better copy
        # is processed again (but the application still gets it once).
        self._best_ttl[key] = packet.ttl
        self._remember(key)

        is_mine = (
            packet.destination == self.node_id
            or packet.destination in self._aliases
        )
        is_broadcast = packet.destination == BROADCAST_DESTINATION

        # 3. Local delivery (unicast to me, or broadcast/SOS to everyone).
        # Only the first processed copy is delivered: a better-TTL copy
        # is relayed further, not delivered twice.
        if (is_mine or is_broadcast) and not already_seen:
            self._deliver(packet)

        # 4. Relay, if there is anywhere to send it.
        if is_mine:
            return "delivered"  # reached its destination; no need to go on

        if packet.ttl <= 1:
            # The hop that brought this copy here was its last: a
            # relay could only send it on at TTL 0, which every node
            # drops without delivery (SPEC section 4). Transmitting
            # it anyway was dead traffic on every radio — and worse,
            # the link layer reported the destination "reached", so
            # the packet read as relayed (or, stored and retried, as
            # delivered) while the destination had dropped it at the
            # door. A broadcast ends here honestly, delivered above;
            # a unicast for someone else dies here, unstored. The
            # copy stays remembered at TTL 1, so a later copy with
            # more hops left is still processed and relayed.
            return "delivered" if is_broadcast else "dropped"

        reached = self._transmit(packet.forwarded())

        # 5. Store-and-forward: specific destination nobody reached.
        if (
            not is_broadcast
            and self.store is not None
            and packet.destination not in reached
        ):
            if self.store.add(packet) or self.store.contains(
                packet.packet_id, packet.origin
            ):
                return "stored"
            # The queue refused it and holds no copy: no receiver
            # could ever accept a spelling of this packet this
            # node can produce (see `has_wire_spelling`), so
            # "stored" would promise a retry that will never
            # happen. Dropped, counted by the store; the next
            # packet is handled exactly as before.
            return "dropped"
        return "relayed"

    def retry_pending(self, destination: str) -> list[str]:
        """Retry delivering the stored packets for `destination`.

        Called when a neighbor reappears (or periodically). Returns the
        list of packet_ids that were delivered successfully — the rest
        stay stored for the next attempt.

        A packet this node originated (current id or a retired alias)
        was stored before any successful transmission, so it goes out
        at its stored TTL and proof, exactly as it would have live:
        spending a hop here shrank its radius by one, and a node at
        exactly the TTL limit never got it (the queued SOS was even
        deleted after the short retry). A relay copy goes out
        forwarded — one hop spent, proof advanced — as it would have
        when it was heard. This mirrors the JavaScript and Rust nodes.
        """
        if self.store is None:
            return []
        delivered: list[str] = []
        # One batch for the whole sweep: marking attempts and
        # removing delivered packets used to rewrite the whole
        # store file twice per packet -- quadratic in queue size,
        # seconds of CPU at the declared caps, stalling the receive
        # loop in exactly the moment a destination reappears. The
        # order of work is unchanged (attempt marked before the
        # transmit, removal after the destination is reached, the
        # expiry prune inside pending_for included); only the file
        # write moved to the end, once. A crash mid-sweep leaves
        # the pre-sweep file: nothing stored beforehand is lost,
        # delivered copies may simply be retried after a restart
        # (at-least-once; deduplication handles copies) -- see
        # PacketStore.batch.
        with self.store.batch():
            for packet in self.store.pending_for(destination):
                relay = (
                    packet.origin != self.node_id
                    and packet.origin not in self._aliases
                )
                if relay and packet.ttl <= 1:
                    # A relay copy with at most one hop left can never
                    # deliver: forwarded, it leaves at TTL 0, which every
                    # node drops without delivery — yet the link layer
                    # would report the destination reached and the retry
                    # would count it delivered. The router no longer
                    # stores such a copy, but a store file written by an
                    # older version (or by hand) can still hold one. Drop
                    # it honestly instead of transmitting a dead packet,
                    # reporting a false delivery, or retrying it until
                    # expiry. An own copy at TTL 1 is different: it goes
                    # out at its stored TTL and a neighbor still gets it.
                    self.store.remove(packet.packet_id, packet.origin)
                    continue
                self.store.mark_attempt(packet.packet_id, packet.origin)
                reached = self._transmit(
                    packet.forwarded() if relay else packet
                )
                # A broadcast has no single destination to reach: reaching
                # any neighbor hands it to the mesh (which floods it on),
                # so the stored copy has done its job.
                if destination in reached or (
                    destination == BROADCAST_DESTINATION and reached
                ):
                    self.store.remove(packet.packet_id, packet.origin)
                    delivered.append(packet.packet_id)
        return delivered

    # -- utilities -------------------------------------------------------

    def mark_seen(self, packet_id: str, origin: str | None = None) -> None:
        """Mark a packet as seen (used for packets this node itself
        originated, so it does not process its own message when it comes
        back through the mesh). `origin` defaults to this node — the
        originated packet's origin; the deduplication key is the
        (packet_id, origin) pair, like in `handle`."""
        self._remember((packet_id, origin or self.node_id))

    def _remember(self, key: tuple[str, str]) -> None:
        """Mark a (packet_id, origin) pair as seen, forgetting the
        oldest one if full.

        Idempotent: a packet processed again (better-TTL copy) is not
        recorded twice — otherwise the eviction below would forget it
        while a duplicate entry still sits in the queue. Forgetting an
        id also drops its best-TTL record.
        """
        if key in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            oldest = self._seen.popleft()
            self._seen_set.discard(oldest)
            self._best_ttl.pop(oldest, None)
        self._seen.append(key)
        self._seen_set.add(key)

    def seen_count(self) -> int:
        """How many distinct packets this node has seen (useful for debugging)."""
        return len(self._seen_set)
