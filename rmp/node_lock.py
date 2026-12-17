"""The node lock, and the application callbacks deferred past it.

A node holds one re-entrant lock across a whole send or receive
cascade: its own, or — on a simulated medium, whose delivery is
synchronous on the sender's thread — the medium's one shared lock
(see ``SimulatedMedium.node_lock``). Protocol state is safe under
that lock; application code is not protocol code. ``on_message``
used to run inline inside it, so a callback that blocked (a slow
disk, a UI thread, a wait on another thread that itself needed the
node) froze relaying for every node sharing the lock, or deadlocked
outright, and the relay of the very packet being delivered waited
behind whatever the application did first.

So a delivery records all of its state, the relay and any ACK go
out, and the callback is deferred here instead of called. The lock
counts its own depth — a plain ``threading.RLock`` cannot say
whether a release is the outermost one — and the outermost release
drains what was deferred, after the lock is actually let go:

* outside every lock: the draining thread holds neither the node
  lock nor the queue mutex below while a callback runs, and the
  medium's own lock is never held across a delivery, so another
  thread can send, receive and relay while a callback is stuck;
* exactly once, first in first out per node: each node has its own
  queue, a callback is removed before it runs, and only one thread
  drains a given node at a time, so one node's callbacks never run
  at the same time or out of order. A node already being drained is
  skipped, not waited for — its drainer picks the new callbacks up
  when the current one returns, and other nodes drain meanwhile;
* isolated: a callback that raises ``Exception`` kills neither the
  relay (already done) nor the callbacks behind it;
* re-entrant: a callback may send or receive on its own node. The
  lock is free, the new cascade defers its own callbacks, and this
  node's next callback runs only after the current one returns —
  so a ping-pong of replies cannot recurse without bound.

Honest limits. Draining is synchronous, on the thread that released
the lock last: a slow callback delays that thread's return (a send
returns after the callbacks it caused, not before) and delays the
later callbacks of its own node, even though the mesh itself keeps
moving on other threads. A callback that never returns leaves its
node's queue growing with every later delivery — the inbox cap does
not cap the queue — until it does. An application that needs its
callbacks off the sending thread entirely should hand the packet to
its own queue inside the callback, which is now safe to do.
"""

from __future__ import annotations

import threading
from collections import deque
from typing import Callable, Hashable


class NodeLock:
    """A re-entrant lock that drains deferred callbacks on release.

    Used only as a context manager (``with node._lock:``), exactly
    as the ``threading.RLock`` it replaces was. ``defer`` is the one
    other door: queue a callback for a node instead of running it.
    """

    def __init__(self) -> None:
        self._rlock = threading.RLock()
        # Depth and owner are written only by the thread holding the
        # lock, so they need no mutex of their own; `defer` reads the
        # owner to tell "I hold it, the release will drain" from
        # "nobody is coming, drain now".
        self._depth = 0
        self._owner: int | None = None
        # Guards the queues and the draining set only. It is taken
        # briefly under the node lock (deferring) and briefly outside
        # it (draining), but never held across a callback or across
        # taking the node lock, so the two cannot form a cycle.
        self._queue_mutex = threading.Lock()
        self._queues: dict[Hashable, deque[Callable[[], None]]] = {}
        self._draining: set[Hashable] = set()

    def __enter__(self) -> NodeLock:
        self._rlock.acquire()
        if self._depth == 0:
            self._owner = threading.get_ident()
        self._depth += 1
        return self

    def __exit__(self, *exc_info) -> None:
        self._depth -= 1
        outermost = self._depth == 0
        if outermost:
            self._owner = None
        self._rlock.release()
        if outermost:
            # Even when the cascade raised: a packet delivered
            # before the failure was still delivered, and its
            # callback is still owed exactly once. Callbacks are
            # isolated in the drain, so this never masks the error
            # on its way out.
            self._drain()

    def defer(self, node: Hashable, callback: Callable[[], None]) -> None:
        """Queue ``callback`` for ``node`` instead of running it now.

        Delivery calls this under the lock, and the outermost release
        drains it. A delivery that somehow happens without this
        thread holding the lock drains at once instead, so a queued
        callback is never left waiting for a release that may not
        come.
        """
        with self._queue_mutex:
            self._queues.setdefault(node, deque()).append(callback)
        if self._owner != threading.get_ident():
            self._drain()

    def _drain(self) -> None:
        """Run every deferred callback this thread may run.

        Nodes are taken in the order their first pending callback
        arrived. A node another thread (or an outer frame of this
        one) is already draining is skipped: that drainer loops
        until the queue is empty, so nothing is lost and nobody
        waits on a stuck callback.
        """
        while True:
            with self._queue_mutex:
                node = next(
                    (
                        candidate
                        for candidate, queue in self._queues.items()
                        if queue and candidate not in self._draining
                    ),
                    None,
                )
                if node is None:
                    return
                self._draining.add(node)
            try:
                while True:
                    with self._queue_mutex:
                        queue = self._queues.get(node)
                        if not queue:
                            # Empty queues are dropped, so the lock
                            # never keeps a node alive after its last
                            # callback ran.
                            self._queues.pop(node, None)
                            break
                        callback = queue.popleft()
                    try:
                        callback()
                    except Exception:
                        # Application code: its bug is not the mesh's.
                        # The packet is in the inbox, the relay is
                        # done, and the callbacks behind this one
                        # still run.
                        pass
            finally:
                # Also on KeyboardInterrupt and friends, which are
                # not swallowed above: the node must not stay marked
                # as draining forever. What is still queued drains
                # at the next release.
                with self._queue_mutex:
                    self._draining.discard(node)
