"""The application callback must never run under a node or medium lock.

Delivery used to call ``on_message`` inline, inside the lock the whole
synchronous cascade holds (the medium's one shared lock, see
``tests/test_medium_lock.py``, or a TCP-only node's own). Application
code is not protocol code: a callback that blocks — writing to a slow
disk, waiting on a UI thread, asking another thread to touch the node
— froze relaying for every node on the medium, and a callback that
waited for a thread that needed the lock deadlocked outright.

So delivery now records all of its state (inbox, dedup, counters),
the relay and any ACK go out, and the callback is queued and drained
only after the outermost lock release: outside every lock, exactly
once, first in first out per node, one callback's exception never
killing the relay or the callbacks behind it, and a callback free to
call back into its own node.

Threads here are daemons and every join and wait is bounded, so a
regression fails a test instead of hanging the suite. Simulation
only; the standalone-node tests cover the TCP-only lock shape without
opening a socket.
"""

from __future__ import annotations

import threading

import pytest

from rmp.transports import SimulatedMedium
from tests.conftest import WIFI_LOSSLESS, make_chain, make_node

TIMEOUT_S = 3.0


def _texts(packets) -> list[str]:
    return [packet.payload["text"] for packet in packets]


def _run_bounded(target) -> threading.Thread:
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout=TIMEOUT_S)
    return thread


def test_callback_runs_after_the_relay_and_outside_every_lock():
    medium, a, b, c = make_chain()
    seen = {}

    def on_message(packet):
        # The relay is already done: C holds the SOS before B's
        # application hears about it.
        seen["relayed_first"] = [p.packet_id for p in c.inbox]
        # Another thread can take the shared node lock (old_node_ids)
        # and the medium's own lock (neighbors_of) right now. Under
        # the old inline call that thread waited for the lock this
        # callback was holding, so the join timed out.
        def touch_the_node():
            seen["old_node_ids"] = b.old_node_ids
            seen["neighbors"] = medium.neighbors_of(b.node_id, WIFI_LOSSLESS)

        worker = _run_bounded(touch_the_node)
        seen["worker_finished"] = not worker.is_alive()

    b.on_message = on_message
    packet = a.send_sos("help")

    assert seen["relayed_first"] == [packet.packet_id]
    assert seen["worker_finished"], (
        "a thread touching the node blocked for the whole callback: "
        "on_message ran under the lock"
    )
    assert seen["old_node_ids"] == ()
    assert set(seen["neighbors"]) == {a.node_id, c.node_id}


def test_blocked_callback_does_not_block_another_threads_relay():
    _medium, a, b, c = make_chain()
    callback_started = threading.Event()
    release_callback = threading.Event()
    b_texts: list[str] = []
    c_texts: list[str] = []

    def blocking(packet):
        b_texts.append(packet.payload["text"])
        if packet.payload["text"] == "first":
            callback_started.set()
            # Bounded, so even a failing test lets the thread go.
            release_callback.wait(timeout=15.0)

    b.on_message = blocking
    c.on_message = lambda packet: c_texts.append(packet.payload["text"])

    first_thread = threading.Thread(
        target=lambda: a.send_sos("first"), daemon=True
    )
    first_thread.start()
    try:
        assert callback_started.wait(timeout=TIMEOUT_S)
        # B's application is stuck in its callback. Another thread
        # must still send, relay through B, and deliver at C — and
        # C's own callbacks must run too, not queue behind B's.
        second_thread = _run_bounded(lambda: a.send_sos("second"))
        assert not second_thread.is_alive(), (
            "the second send blocked behind a stuck callback: the "
            "callback held the medium's lock"
        )
        assert _texts(c.inbox) == ["first", "second"]
        assert c_texts == ["first", "second"]
        # B's second callback waits its turn behind the stuck one:
        # one node's callbacks never run at the same time, and never
        # out of order.
        assert b_texts == ["first"]
    finally:
        release_callback.set()
    first_thread.join(timeout=TIMEOUT_S)
    assert not first_thread.is_alive()
    # Nothing was lost while the callback was stuck, and nothing ran
    # twice: the draining thread picked the queued callback up.
    assert b_texts == ["first", "second"]
    assert c_texts == ["first", "second"]


def test_callback_exception_kills_neither_relay_nor_later_callbacks():
    _medium, a, b, c = make_chain()
    b_texts: list[str] = []
    c_texts: list[str] = []

    def exploding_once(packet):
        if packet.payload["text"] == "boom":
            raise RuntimeError("application bug")
        b_texts.append(packet.payload["text"])

    b.on_message = exploding_once
    c.on_message = lambda packet: c_texts.append(packet.payload["text"])

    a.send_sos("boom")
    # The relay happened before the callback ever ran, the inbox kept
    # the packet, and C's callback in the same drain still fired.
    assert _texts(b.inbox) == ["boom"]
    assert _texts(c.inbox) == ["boom"]
    assert c_texts == ["boom"]

    a.send_sos("after")
    assert b_texts == ["after"]
    assert c_texts == ["boom", "after"]


def test_one_cascade_drains_fifo_exactly_once_after_it_ends():
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_online(b.node_id, False)
    for text in ("one", "two", "three"):
        a.send_sos(text)  # nobody in range: all three are queued at A

    heard: list[str] = []
    inbox_at_callback: list[list[str]] = []

    def on_message(packet):
        heard.append(packet.payload["text"])
        inbox_at_callback.append(_texts(b.inbox))

    b.on_message = on_message
    medium.set_online(b.node_id, True)
    # One cascade: B's beacon makes A retry everything it stored, so
    # all three deliveries land while the lock is held, and only then
    # do the callbacks run — every callback already sees the whole
    # inbox, in the order the messages were delivered, once each.
    b.send_beacon()

    assert heard == ["one", "two", "three"]
    assert inbox_at_callback == [["one", "two", "three"]] * 3


def test_callback_may_send_a_reply_from_its_own_node():
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    a_texts: list[str] = []
    a.on_message = lambda packet: a_texts.append(packet.payload["text"])

    def reply(packet):
        if packet.payload["text"] == "ping":
            b.send_text(a.node_id, "pong")

    b.on_message = reply
    thread = _run_bounded(lambda: a.send_text(b.node_id, "ping"))
    assert not thread.is_alive(), "a reply sent from a callback deadlocked"
    assert _texts(b.inbox) == ["ping"]
    assert _texts(a.inbox) == ["pong"]
    assert a_texts == ["pong"]


def test_callback_still_runs_once_when_the_cascade_raises():
    class ExplodingMedium(SimulatedMedium):
        def transmit(self, *args, **kwargs):
            super().transmit(*args, **kwargs)
            raise RuntimeError("radio died after delivering")

    medium = ExplodingMedium(seed=1)
    a = make_node("A", medium=medium)
    heard: list[str] = []
    b = make_node(
        "B",
        medium=medium,
        on_message=lambda packet: heard.append(packet.payload["text"]),
    )
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)

    # The failure still reaches the sender — the drain never masks it
    # — but the packet was delivered before the radio died, so its
    # callback is still owed, exactly once.
    with pytest.raises(RuntimeError, match="radio died"):
        a.send_text(b.node_id, "delivered anyway")
    assert _texts(b.inbox) == ["delivered anyway"]
    assert heard == ["delivered anyway"]


def test_standalone_node_callback_outside_its_lock_and_reentrant():
    # No medium: the TCP-only shape, one lock of the node's own.
    sender = make_node("S")
    receiver = make_node("R")
    one = sender.send_text(receiver.node_id, "one")
    two = sender.send_text(receiver.node_id, "two")
    heard: list[str] = []
    seen = {}

    def on_message(packet):
        heard.append(packet.payload["text"])
        if packet.payload["text"] != "one":
            return
        worker = _run_bounded(lambda: seen.update(ids=receiver.old_node_ids))
        seen["worker_finished"] = not worker.is_alive()
        # Re-entrance: receiving another packet from inside the
        # callback delivers it at once, and its callback runs after
        # this one returns — still in order, still once.
        seen["receive_result"] = receiver.receive(two.to_bytes())
        seen["heard_inside"] = list(heard)

    receiver.on_message = on_message
    assert receiver.receive(one.to_bytes()) == "delivered"

    assert seen["worker_finished"], (
        "a thread touching the node blocked for the whole callback: "
        "on_message ran under the node's own lock"
    )
    assert seen["receive_result"] == "delivered"
    assert seen["heard_inside"] == ["one"]
    assert heard == ["one", "two"]
    # A second copy is a duplicate, never a second callback.
    assert receiver.receive(one.to_bytes()) == "duplicate"
    assert receiver.receive(two.to_bytes()) == "duplicate"
    assert heard == ["one", "two"]
