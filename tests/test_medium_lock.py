"""Two nodes on one simulated medium must not deadlock each other.

The simulated medium delivers synchronously into the neighbor's
``receive`` on the sender's thread, and a node holds its lock while
it sends and receives — so with a lock per node, two threads
beaconing (or relaying) to each other could each wait forever for
the other's lock. The TCP path never had this shape (emission is a
socket write; the receiver runs on its own thread), but two
beaconing nodes on one medium is the most obvious simulation a user
writes. One medium is one simulated airspace, so its nodes share
one re-entrant lock: a cascade serializes exactly as it already did
on one thread, and no second lock exists to form the cycle.

The barrier forces the interleaving instead of depending on machine
load: both first transmissions must be in flight before either is
delivered. With a lock per node both threads reach the barrier and
then deadlock on delivery; with the shared lock only one thread can
be in flight, the barrier times out and breaks, and both beacons
land. Threads are daemons and joins are bounded, so a regression
fails the test instead of hanging the suite. Simulation only.
"""

from __future__ import annotations

import threading

from rmp.transports import SimulatedMedium
from tests.conftest import make_node


class _RendezvousMedium(SimulatedMedium):
    """A medium whose first transmissions wait for each other."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._barrier = threading.Barrier(2)

    def transmit(self, *args, **kwargs):
        try:
            self._barrier.wait(timeout=3.0)
        except threading.BrokenBarrierError:
            # Serialized, as intended: the other thread could not be
            # in flight at the same time, so the rendezvous can never
            # happen. Deliver normally.
            pass
        return super().transmit(*args, **kwargs)


def test_two_nodes_beaconing_to_each_other_do_not_deadlock():
    medium = _RendezvousMedium(seed=1)
    alice = make_node("A", medium=medium)
    bob = make_node("B", medium=medium)
    failures: list[BaseException] = []

    def beacon(node):
        try:
            node.send_beacon()
        except BaseException as exc:  # noqa: BLE001 - reported below
            failures.append(exc)

    threads = [
        threading.Thread(target=beacon, args=(alice,), daemon=True),
        threading.Thread(target=beacon, args=(bob,), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15.0)
    assert not any(thread.is_alive() for thread in threads), (
        "beacon threads deadlocked: nodes on one medium held "
        "separate locks across synchronous delivery"
    )
    assert failures == []
    assert bob.node_id in alice.neighbors
    assert alice.node_id in bob.neighbors
