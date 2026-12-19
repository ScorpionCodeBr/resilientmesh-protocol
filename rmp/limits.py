"""Per-node rate limiting — the first DoS defense (SPEC, section 4.5).

A mesh that floods has no server to hide behind: any node can send
validly signed packets as fast as its radio allows, and every relay
pays to forward them. The `RateLimiter` bounds that cost per origin:
each node may send at most `max_packets` valid packets per `window_s`
seconds; past that, the sender is blocked for `block_s` seconds and
its packets are dropped on arrival — no delivery, no relay, no
store-and-forward.

Design decisions (read before changing this file):

* **Only validly signed packets count.** The limiter runs after
  signature verification (see `Router.handle`), because the origin is
  only trustworthy once the signature checks out — a forged packet
  claims an origin it does not own. The price is honest and
  documented: a flood of *invalid* packets still costs one signature
  verification each. Beacons avoid that cost with a pre-verification
  time gap (see `rmp/presence.py`); packets cannot, because a
  packet's sender is only known after verification.
* **One limit per origin, not per packet type.** An SOS from a node
  that is flooding counts like any other packet. In an emergency
  protocol that is a deliberate trade-off, not an oversight: a
  flooding node could otherwise drown the mesh in "SOS" frames.
  The default budget (30 packets/minute) is far above what a human
  types in an emergency, so a legitimate node never notices it.
* **A block, not just a drop.** Dropping one packet over the limit
  would let a flooder keep the mesh busy at exactly the limit
  forever. Crossing the limit blocks the origin for `block_s`
  seconds, so the attack stops paying off. The block is temporary:
  a node that misbehaved once (a bug, a stuck retry loop) is usable
  again after the cooldown, with a fresh window.
* **Bounded memory.** At most `max_tracked_senders` origins are
  tracked; when the table fills, the least recently active origin
  that is not currently blocked is forgotten first, so a Sybil
  flood (many fake identities, one packet each) cannot evict a
  blocked flooder and erase its block, nor the spent budget of an
  origin that is still sending. Only when every tracked origin is
  blocked is the least recently active blocked one forgotten —
  memory stays bounded either way. A Sybil flood is NOT stopped
  by this — nothing in v0.7 is; see SPEC section 10.
* **Monotonic clock, injectable for tests** — same pattern as
  `NeighborTable` in `rmp/presence.py`.
"""

from __future__ import annotations

import threading
import time

#: Default budget: how many valid packets one origin may send per window.
DEFAULT_MAX_PACKETS = 30
#: Default window for that budget (seconds).
DEFAULT_WINDOW_S = 60.0
#: Default block after crossing the budget (seconds).
DEFAULT_BLOCK_S = 300.0
#: How many distinct origins the limiter tracks. Bounded so a flood
#: from many fake identities cannot grow memory without limit
#: (least recently active unblocked origin forgotten first).
DEFAULT_MAX_TRACKED_SENDERS = 1_024

#: Most characters of an untrusted token an error message may quote.
#: A peer (or a hostile file) chooses tokens like JSON keys, packet
#: types and CBOR map keys, and quoting one raw let a frame inside
#: every byte cap mint a 400,000-character exception (measured
#: Dec/2026) for every log, retained ``last_load_error`` and
#: terminal the message reached. 64 characters identify any honest
#: token -- the longest real one is a 64-character node_id -- and
#: the total length still says how much was left out.
MAX_ERROR_TOKEN_CHARS = 64


def error_token(token: str, *, quote: bool = False) -> str:
    """An untrusted token as an error message may quote it.

    At most ``MAX_ERROR_TOKEN_CHARS`` characters the token is
    rendered exactly as it always was (``repr`` when ``quote``,
    raw otherwise), so every honest message stays byte-identical.
    Past that, only the first 64 characters appear, with the same
    quoting, followed by ``... (<N> characters total)``.
    """
    if len(token) <= MAX_ERROR_TOKEN_CHARS:
        return repr(token) if quote else token
    head = token[:MAX_ERROR_TOKEN_CHARS]
    rendered = repr(head) if quote else head
    return f"{rendered}... ({len(token)} characters total)"


def error_repr(value) -> str:
    """``repr(value)`` bounded like :func:`error_token`, for a wire
    field that was supposed to be a number or a small map and
    arrived as whatever the sender chose. Strings and byte strings
    count their own characters; anything else counts the characters
    of its ``repr``. A short value renders exactly as ``repr``."""
    if isinstance(value, str):
        return error_token(value, quote=True)
    if isinstance(value, (bytes, bytearray)):
        if len(value) <= MAX_ERROR_TOKEN_CHARS:
            return repr(value)
        return (
            f"{repr(bytes(value[:MAX_ERROR_TOKEN_CHARS]))}... "
            f"({len(value)} characters total)"
        )
    rendered = repr(value)
    if len(rendered) <= MAX_ERROR_TOKEN_CHARS:
        return rendered
    return (
        f"{rendered[:MAX_ERROR_TOKEN_CHARS]}... "
        f"({len(rendered)} characters total)"
    )


class RateLimiter:
    """Per-origin sliding-window rate limiter with a temporary block.

    `clock` is the monotonic clock (injectable, so tests can control
    time without sleeping).
    """

    def __init__(
        self,
        max_packets: int = DEFAULT_MAX_PACKETS,
        window_s: float = DEFAULT_WINDOW_S,
        block_s: float = DEFAULT_BLOCK_S,
        max_tracked_senders: int = DEFAULT_MAX_TRACKED_SENDERS,
        clock=None,
    ):
        if max_packets < 1:
            raise ValueError(f"max_packets must be >= 1, got {max_packets}")
        if window_s <= 0:
            raise ValueError(f"window_s must be > 0, got {window_s}")
        if block_s < 0:
            raise ValueError(f"block_s must be >= 0, got {block_s}")
        if max_tracked_senders < 1:
            raise ValueError(
                f"max_tracked_senders must be >= 1, got {max_tracked_senders}"
            )
        self.max_packets = max_packets
        self.window_s = window_s
        self.block_s = block_s
        self.max_tracked_senders = max_tracked_senders
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        # origin -> list of arrival times (monotonic) inside the window.
        self._arrivals: dict[str, list[float]] = {}
        # origin -> monotonic time until which it is blocked.
        self._blocked_until: dict[str, float] = {}

    # -- main entry point ------------------------------------------------

    def check(self, origin: str, now: float | None = None) -> str:
        """Check one packet from `origin`. Returns one of:

        * ``"ok"`` — inside the budget; the packet is counted.
        * ``"rate-limited"`` — the budget was just crossed; the
          origin is now blocked for ``block_s`` seconds.
        * ``"blocked"`` — the origin is still inside a block.

        A packet that returns anything but ``"ok"`` is NOT counted:
        counting it would extend the attacker's window forever.
        """
        now = self._clock() if now is None else now
        with self._lock:
            if self._is_blocked_locked(origin, now):
                # A blocked origin that keeps trying is still
                # active: refresh its place so a Sybil flood cannot
                # evict it and erase the block (see _evict_locked).
                self._touch_locked(origin)
                return "blocked"
            arrivals = self._prune_locked(origin, now)
            self._touch_locked(origin)
            if len(arrivals) >= self.max_packets:
                self._blocked_until[origin] = now + self.block_s
                return "rate-limited"
            arrivals.append(now)
            return "ok"

    def is_blocked(self, origin: str, now: float | None = None) -> bool:
        """True when `origin` is currently blocked."""
        now = self._clock() if now is None else now
        with self._lock:
            return self._is_blocked_locked(origin, now)

    def blocked_until(self, origin: str) -> float | None:
        """Monotonic time until which `origin` is blocked, or None."""
        with self._lock:
            return self._blocked_until.get(origin)

    def packets_in_window(self, origin: str, now: float | None = None) -> int:
        """How many packets from `origin` are inside the current window.

        A pure query: asking about an untracked origin must not
        create an entry for it — creating one could evict a tracked
        origin (and its block) just because somebody looked."""
        now = self._clock() if now is None else now
        with self._lock:
            if origin not in self._arrivals:
                return 0
            return len(self._prune_locked(origin, now))

    def __len__(self) -> int:
        """How many origins are currently tracked (debugging)."""
        with self._lock:
            return len(self._arrivals)

    # -- internals ---------------------------------------------------------

    def _is_blocked_locked(self, origin: str, now: float) -> bool:
        until = self._blocked_until.get(origin)
        if until is None:
            return False
        if now < until:
            return True
        del self._blocked_until[origin]
        return False

    def _touch_locked(self, origin: str) -> None:
        """Move `origin` to the newest place in the table.

        The table is insertion-ordered and eviction takes from the
        front, so an origin that is still sending (or still trying
        while blocked) must not keep the place of its first packet:
        with first-seen order, a Sybil flood of one-packet
        identities evicted the earliest-tracked origin whatever it
        was doing — including a flooder inside its block, whose
        block was erased with the entry, and an active sender,
        whose spent budget reset to zero."""
        arrivals = self._arrivals.pop(origin, None)
        if arrivals is not None:
            self._arrivals[origin] = arrivals

    def _evict_locked(self, now: float) -> None:
        """Forget one tracked origin to make room for a new one.

        The victim is the least recently active origin that is not
        currently blocked. A block is the limiter's whole answer to
        a flooder; letting new identities evict it would hand the
        flooder a fresh budget for the price of a few fake
        identities. Only when every tracked origin is blocked is
        the least recently active of them forgotten, so memory
        stays bounded either way."""
        victim = None
        for candidate in self._arrivals:
            until = self._blocked_until.get(candidate)
            if until is None or now >= until:
                victim = candidate
                break
        if victim is None:
            victim = next(iter(self._arrivals))
        del self._arrivals[victim]
        self._blocked_until.pop(victim, None)

    def _prune_locked(self, origin: str, now: float) -> list[float]:
        """Arrivals of `origin` still inside the window (old ones dropped).

        Creates the entry for a new origin, forgetting one tracked
        origin when the table is full (see `_evict_locked`). The
        caller refreshes a known origin's place (see
        `_touch_locked`); a mere query does not.
        """
        cutoff = now - self.window_s
        arrivals = self._arrivals.get(origin)
        if arrivals is None:
            if len(self._arrivals) >= self.max_tracked_senders:
                self._evict_locked(now)
            arrivals = self._arrivals[origin] = []
        else:
            arrivals[:] = [t for t in arrivals if t > cutoff]
        return arrivals
