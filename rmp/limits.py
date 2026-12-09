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
  tracked; when the table fills, the oldest-tracked origin is
  forgotten first. A Sybil flood (many fake identities) is NOT
  stopped by this — nothing in v0.7 is; see SPEC section 10.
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
#: (oldest-tracked origin forgotten first).
DEFAULT_MAX_TRACKED_SENDERS = 1_024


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
                return "blocked"
            arrivals = self._prune_locked(origin, now)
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
        """How many packets from `origin` are inside the current window."""
        now = self._clock() if now is None else now
        with self._lock:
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

    def _prune_locked(self, origin: str, now: float) -> list[float]:
        """Arrivals of `origin` still inside the window (old ones dropped).

        Creates the entry for a new origin, and forgets the
        oldest-tracked origin when the table is full.
        """
        cutoff = now - self.window_s
        arrivals = self._arrivals.get(origin)
        if arrivals is None:
            if len(self._arrivals) >= self.max_tracked_senders:
                oldest = next(iter(self._arrivals))
                del self._arrivals[oldest]
                self._blocked_until.pop(oldest, None)
            arrivals = self._arrivals[origin] = []
        else:
            arrivals[:] = [t for t in arrivals if t > cutoff]
        return arrivals
