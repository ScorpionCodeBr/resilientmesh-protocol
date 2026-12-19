"""Send-size caps on originated packets (rmp/node.py, rmp/fragment.py).

The decision pinned here: an oversized message is refused with a
clear error -- never truncated (that would silently corrupt it),
never accepted and then dropped or stored (silent loss, and an
undeliverable packet polluting store-and-forward). The caps are on
the encoded CBOR packet: 1,000,000 bytes in general (the SPEC 2.2
receiver cap; past it nobody can receive the packet), 15,104 bytes
on the reliable fragmented LoRa path (128 fragments x 118 payload
bytes, SPEC 6.5). Exactly at a cap is sent; one byte past it is
refused, with the size and the cap in the error and nothing stored
or marked sent.

Sizes below are counted bytes, not a replicated formula: a probe
packet's real CBOR length calibrates the text, so a header that
grows or shrinks moves the calibration instead of breaking the
boundary. The LoRa here is the simulated medium, no radio claim;
the TCP boundary is also crossed over real loopback sockets, since
that transport sends its own frames and drops its own oversized
ones.
"""

from __future__ import annotations

import argparse
import socket
import time
from dataclasses import replace

import pytest

from rmp.cli import cmd_node
from rmp.fragment import (
    MAX_FRAGMENTED_PACKET_BYTES,
    FragmentReassembler,
    fragment_bytes,
)
from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import MAX_PACKET_BYTES, Packet, PacketType
from rmp.presence import MAX_BEACON_NAME_LEN, Beacon, NeighborTable
from rmp.transports import (
    MAX_TCP_FRAME_BYTES,
    LoopbackTCPTransport,
    SimulatedMedium,
    TransportProfile,
)
from tests.conftest import WIFI_LOSSLESS, make_chain, make_node

LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)


def _probe_encoded_bytes(sender: Node, destination: str, text: str) -> int:
    """The real CBOR length of a plain TEXT packet carrying `text`,
    measured on a probe packet with a placeholder signature of the
    real one's length (64 bytes)."""
    probe = Packet(
        type=PacketType.TEXT,
        origin=sender.node_id,
        origin_pubkey=sender.identity.public_key_bytes,
        destination=destination,
        payload={"encrypted": False, "text": text},
        signature=b"\x00" * 64,
    )
    return len(probe.to_cbor())


def _text_encoding_to(sender: Node, destination: str, target: int) -> str:
    """ASCII text whose plain TEXT packet encodes to exactly `target`
    CBOR bytes, calibrated by measuring probe packets and adjusting
    by the counted difference (a string-length header that changes
    width is corrected by the next round, never assumed).

    The packet the node then creates carries a fresh timestamp and
    hash chain, and neither moves the size: the ids and proof are
    fixed-width bytes, and the CBOR timestamp is an integer count of
    microseconds -- a 9-byte unsigned integer for every date this
    protocol will see, fractional seconds in the ISO spelling or
    not. The tests still assert the sent packet's counted length,
    so a clock that broke that would fail loudly, not silently
    shift the boundary."""
    length = target - 200
    for _ in range(10):
        size = _probe_encoded_bytes(sender, destination, "x" * length)
        if size == target:
            return "x" * length
        length += target - size
    raise AssertionError(f"could not calibrate text to {target} bytes")


def _hand_built_text(sender: Node, destination: str, text: str) -> Packet:
    """A signed TEXT packet assembled directly, past the send APIs --
    what another implementation, or an attacker, could still build."""
    return Packet(
        type=PacketType.TEXT,
        origin=sender.node_id,
        origin_pubkey=sender.identity.public_key_bytes,
        destination=destination,
        payload={"encrypted": False, "text": text},
    ).sign(sender.identity.sign)


def _lora_pair():
    """Two nodes 50 m apart on the simulated medium, LoRa only."""
    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


# ---------------------------------------------------------------------------
# The general 1,000,000-byte cap
# ---------------------------------------------------------------------------

def test_send_size_cap_exact_encoded_cap_accepted_one_byte_past_refused():
    """Exactly 1,000,000 bytes of CBOR is sent and delivered; one
    byte past it is refused with the exact size and the cap named,
    and the store and the sent record are unchanged."""
    assert MAX_PACKET_BYTES == 1_000_000
    medium = SimulatedMedium(seed=5)
    a = make_node("A", medium=medium, profiles=[WIFI_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[WIFI_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)

    text = _text_encoding_to(a, b.node_id, 1_000_000)
    packet = a.send_text(b.node_id, text)
    assert len(packet.to_cbor()) == 1_000_000  # counted, not assumed
    # Delivered honestly: the JSON form is past the profile's cap, so
    # the CBOR fallback carried it, and the receiver's own 1,000,000
    # cap admits exactly this many bytes.
    assert [p.packet_id for p in b.inbox] == [packet.packet_id]
    assert b.inbox[0].payload["text"] == text
    assert len(a.store) == 0  # reached a neighbor: not queued

    sent_before = dict(a._sent_packet_ids)
    with pytest.raises(ValueError) as refused:
        a.send_text(b.node_id, text + "x")
    message = str(refused.value)
    # The exact encoded size (the cheap string lower bound is still
    # under the cap here, so this is the exact stage speaking).
    assert "1000001" in message and "1000000" in message
    assert "at least" not in message
    assert len(a.store) == 0
    assert a._sent_packet_ids == sent_before
    assert [p.packet_id for p in b.inbox] == [packet.packet_id]


def test_giant_input_refused_by_the_cheap_precheck_before_encrypting(
    monkeypatch,
):
    """20,000,000 characters are refused on the string length alone:
    no encryption, no signing, no store. The error names a lower
    bound as a lower bound, and the cap. A default node -- no medium,
    no profiles -- refuses too: the cap is deliverability in the
    protocol, not the radios present today."""
    def must_not_encrypt(*_args, **_kwargs):
        raise AssertionError("a giant input was encrypted before refusal")

    monkeypatch.setattr("rmp.crypto.encrypt_for", must_not_encrypt)
    node = Node(Identity.generate("A"))
    recipient = Identity.generate("B")
    with pytest.raises(ValueError) as refused:
        node.send_text(
            recipient.node_id,
            "x" * 20_000_000,
            encrypt_to=recipient.encryption_public_key_bytes,
        )
    message = str(refused.value)
    assert "at least 20000000 bytes" in message
    assert "1000000" in message
    assert len(node.store) == 0
    assert node._sent_packet_ids == {}


def test_encrypted_over_cap_refused_and_multibyte_counted_as_bytes():
    """The text that exactly fills the cap in plain form does not fit
    encrypted (ciphertext tag and envelope are real bytes), and
    600,000 two-byte characters are 1,200,000 bytes however few code
    points the cheap pre-check counted."""
    node = Node(Identity.generate("A"))
    recipient = Identity.generate("B")
    text = _text_encoding_to(node, recipient.node_id, 1_000_000)
    with pytest.raises(ValueError) as refused:
        node.send_text(
            recipient.node_id,
            text,
            encrypt_to=recipient.encryption_public_key_bytes,
        )
    assert "1000000" in str(refused.value)
    with pytest.raises(ValueError) as refused:
        node.send_text(recipient.node_id, "é" * 600_000)
    message = str(refused.value)
    assert "1000000" in message and "at least" not in message
    assert len(node.store) == 0
    assert node._sent_packet_ids == {}


def test_broadcast_location_sos_official_and_payment_share_the_gate():
    """Every originated-packet API, not only text: broadcast text and
    category together, a location note, an SOS, an official
    announcement, and a payment intent whose giant memo is refused
    before the field validation encodes it to measure it. A memo
    merely past the payment bound still gets the payment error."""
    node = Node(Identity.generate("A"))
    other = Identity.generate("B")

    # Neither string alone is over the cap; together, encoded, they are.
    with pytest.raises(ValueError, match="1000000"):
        node.send_broadcast("x" * 999_700, category="c" * 200)
    # And together past it as strings alone: the cheap stage.
    with pytest.raises(ValueError, match="at least 1200000 bytes"):
        node.send_broadcast("x" * 600_000, category="c" * 600_000)
    with pytest.raises(ValueError, match="1000000"):
        node.send_location(other.node_id, -16.68, -49.25, note="x" * 999_900)
    with pytest.raises(ValueError, match="1000000"):
        node.send_sos("x" * 999_900, -16.68, -49.25)
    # The text plus the default "alert" category, counted together.
    with pytest.raises(ValueError, match="at least 1000006 bytes"):
        node.send_official_announcement("x" * 1_000_001)
    with pytest.raises(ValueError, match="at least 20000003 bytes"):
        node.send_payment_intent(
            other.node_id, 1500, currency="BRL", memo="x" * 20_000_000
        )
    with pytest.raises(ValueError, match="memo must be at most"):
        node.send_payment_intent(other.node_id, 1500, memo="x" * 1001)
    assert len(node.store) == 0
    assert node._sent_packet_ids == {}


# ---------------------------------------------------------------------------
# The reliable fragmented LoRa cap, and fragmentation itself
# ---------------------------------------------------------------------------

def test_fragment_bytes_cap_exact_accepted_one_past_refused_before_copying():
    """15,104 bytes fragment and reassemble; 15,105 are refused with
    the size and the cap named, before the input is sliced at all."""
    assert MAX_FRAGMENTED_PACKET_BYTES == 15_104
    data = bytes(range(256)) * 59  # exactly 15,104 counted bytes
    assert len(data) == 15_104
    fragments = fragment_bytes(
        data, "00" * 16, destination="ab" * 32, ttl=5
    )
    assert len(fragments) == 128
    assert all(len(fragment) <= 200 for fragment in fragments)
    reassembler = FragmentReassembler()
    rebuilt = None
    for fragment in fragments:
        rebuilt = reassembler.add(fragment) or rebuilt
    assert rebuilt == data

    class NoCopyBytes(bytes):
        """Bytes that fail the test if anything slices them."""

        def __getitem__(self, key):
            raise AssertionError("oversized data was sliced before refusal")

    with pytest.raises(ValueError) as refused:
        fragment_bytes(NoCopyBytes(b"x" * 15_105), "00" * 16)
    message = str(refused.value)
    assert "15105" in message and "15104" in message

    # A custom smaller frame keeps its existing behavior within the
    # cap: the chunk shrinks to fit, and data the byte cap admits can
    # still need more than 128 such frames.
    small = fragment_bytes(b"x" * 1_000, "00" * 16, max_bytes=100)
    assert all(len(fragment) <= 100 for fragment in small)
    with pytest.raises(ValueError, match="fragments"):
        fragment_bytes(data, "00" * 16, max_bytes=100)


def test_reliable_lora_exact_cap_delivers_one_byte_past_refused():
    """On the simulated LoRa path: exactly 15,104 encoded bytes are
    delivered in 128 fragments and confirmed; one byte past, and a
    plainly giant text, are refused before the store."""
    _medium, a, b = _lora_pair()
    text = _text_encoding_to(a, b.node_id, 15_104)

    with pytest.raises(ValueError) as refused:
        a.send_text_reliable(b.node_id, text + "x", ack_wait_s=0)
    message = str(refused.value)
    assert "15105" in message and "15104" in message
    with pytest.raises(ValueError, match="at least 20000 bytes"):
        a.send_text_reliable(b.node_id, "x" * 20_000, ack_wait_s=0)
    assert len(a.store) == 0
    assert a._sent_packet_ids == {}
    assert b.inbox == []

    packet, result = a.send_text_reliable(b.node_id, text, ack_wait_s=0)
    assert len(packet.to_cbor()) == 15_104
    assert result.delivered and result.fragments_sent == 128
    assert [p.payload["text"] for p in b.inbox] == [text]
    assert len(a.store) == 0


def test_reliable_without_lora_or_medium_keeps_the_general_cap():
    """No fragmented path, no fragmentation cap: a 20,000-character
    reliable send is best-effort under the 1,000,000-byte cap, with
    no medium at all and with a LoRa profile but no medium."""
    recipient = Identity.generate("B")
    for node in (
        Node(Identity.generate("A")),
        Node(Identity.generate("A"), profiles=[LORA_LOSSLESS]),
    ):
        packet, result = node.send_text_reliable(
            recipient.node_id, "x" * 20_000, ack_wait_s=0
        )
        assert len(packet.to_cbor()) > 15_104
        assert not result.delivered and "best-effort" in result.note
        assert len(node.store) == 1  # queued honestly, not dropped
        with pytest.raises(ValueError, match="1000000"):
            node.send_text_reliable(
                recipient.node_id, "x" * 1_000_001, ack_wait_s=0
            )
        assert len(node.store) == 1


def test_send_reliable_gates_a_hand_built_packet():
    """A packet assembled past the send APIs passes the same gate in
    `send_reliable`: 15,104 on the fragmented path, 1,000,000
    best-effort, before anything is sent or stored."""
    _medium, a, b = _lora_pair()
    too_big_for_lora = _hand_built_text(a, b.node_id, "x" * 20_000)
    with pytest.raises(ValueError) as refused:
        a.send_reliable(too_big_for_lora, ack_wait_s=0)
    assert "15104" in str(refused.value)
    assert len(a.store) == 0 and b.inbox == []

    alone = Node(Identity.generate("A"))
    giant = _hand_built_text(alone, b.node_id, "x" * 1_100_000)
    with pytest.raises(ValueError) as refused:
        alone.send_reliable(giant, ack_wait_s=0)
    message = str(refused.value)
    assert str(len(giant.to_cbor())) in message and "1000000" in message
    assert len(alone.store) == 0
    assert alone._sent_packet_ids == {}
    # The same 20,000-character packet best-effort is within the
    # general cap and queues like any unreachable send.
    result = alone.send_reliable(
        _hand_built_text(alone, b.node_id, "x" * 20_000), ack_wait_s=0
    )
    assert "best-effort" in result.note
    assert len(alone.store) == 1


# ---------------------------------------------------------------------------
# A directly assembled beacon with an overlong name
# ---------------------------------------------------------------------------

def test_neighbor_table_refuses_directly_assembled_overlong_name():
    """The wire decoder already rejects a name past 32 characters and
    `Beacon.create` truncates; a beacon assembled directly must not
    enter the table either. The refusal comes before the rate limit
    and the signature check and changes nothing -- no neighbor, no
    rate-limiter clock. Exactly 32 characters is accepted."""
    assert MAX_BEACON_NAME_LEN == 32
    identity = Identity.generate("N")
    now_us = int(time.time() * 1_000_000)

    def assembled(name: str, counter: int, sign: bool = True) -> Beacon:
        beacon = Beacon(
            node_id=identity.node_id,
            signing_pubkey=identity.public_key_bytes,
            encryption_pubkey=identity.encryption_public_key_bytes,
            counter=counter,
            timestamp_us=now_us,
            name=name,
            signature=b"\x00" * 64,
        )
        if sign:
            beacon = replace(
                beacon, signature=identity.sign(beacon.signing_bytes())
            )
        return beacon

    table = NeighborTable(clock=lambda: 1_000.0)
    # Overlong and unsigned: the name is judged before the signature,
    # so this is not "bad-signature".
    assert table.update(assembled("n" * 33, 1, sign=False)) == "name-too-long"
    assert table.all() == []
    assert table._last_accepted_at == {}

    # Exactly 32, at the same instant: accepted, which also proves
    # the refusal above advanced no rate-limiter clock.
    assert table.update(assembled("n" * 32, 1)) == "accepted"
    assert table.get(identity.node_id).name == "n" * 32

    # Overlong again, inside the minimum beacon gap: the name is
    # judged before the rate limit too, and the neighbor is untouched.
    assert table.update(assembled("n" * 33, 2)) == "name-too-long"
    neighbor = table.get(identity.node_id)
    assert (neighbor.name, neighbor.counter) == ("n" * 32, 1)


# ---------------------------------------------------------------------------
# The terminal, and the honest small message
# ---------------------------------------------------------------------------

def test_cli_over_cap_send_is_a_clean_refusal_not_a_traceback(
    tmp_path, monkeypatch, capsys
):
    """An over-cap /sos, /broadcast, /official and /msg each print the
    refusal with its cap and the REPL keeps running: the next, small
    command still works."""
    identity_path = tmp_path / "ana.pem"
    Identity.generate("Ana").save(identity_path)
    dest = Identity.generate("Bia").node_id
    giant = "x" * 1_000_001
    lines = iter([
        f"/sos {giant}",
        f"/broadcast {giant}",
        f"/official {giant}",
        f"/msg {dest} {giant}",
        "/sos help at the square",
        "/pending",
        "/quit",
    ])
    monkeypatch.setattr("builtins.input", lambda: next(lines))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    args = argparse.Namespace(
        identity=str(identity_path), port=port, peer=[],
        official_key=[], store=None, name="",
    )
    assert cmd_node(args) == 0
    out = capsys.readouterr().out
    assert "Traceback" not in out
    for label in ("SOS", "broadcast", "official announcement", "message"):
        assert f"({label} refused: message too large to send" in out
    assert out.count("1000000-byte cap") == 4
    # The small SOS after the refusals queued, and it is the only
    # thing in the queue: no refused message was stored.
    assert out.count("[SOS] own") == 1
    assert "[BROADCAST]" not in out and "[TEXT]" not in out


def test_honest_small_message_still_relays_and_delivers():
    """The main path under the caps is the old one: a small plain
    message relays through B to C byte for byte, and a small
    encrypted one decrypts at the destination."""
    _medium, a, _b, c = make_chain()
    packet = a.send_text(c.node_id, "meet at the shelter")
    received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
    assert received.payload == {"encrypted": False, "text": "meet at the shelter"}
    assert received.signature == packet.signature
    secret = a.send_text(
        c.node_id, "bring water",
        encrypt_to=c.identity.encryption_public_key_bytes,
    )
    received = next(p for p in c.inbox if p.packet_id == secret.packet_id)
    assert c.decrypt_text(received) == "bring water"


# ---------------------------------------------------------------------------
# Real loopback TCP at the cap: CBOR when JSON does not fit
# ---------------------------------------------------------------------------

def _wait_for_inbox(node: Node, packet_id: str, timeout_s: float = 10.0) -> bool:
    """Wait until the packet shows up in the node's inbox (TCP is
    asynchronous: delivery happens on a server thread)."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if any(p.packet_id == packet_id for p in node.inbox):
            return True
        time.sleep(0.02)
    return any(p.packet_id == packet_id for p in node.inbox)


def _tcp_sender_with_recorded_sends(monkeypatch, destination: str):
    """A TCP-only node whose outgoing frames are recorded instead of
    written to a socket, with `destination` already heard via TCP --
    so a frame the transport accepted would count it as reached,
    and only the encoding choice can change the outcome. Unit-level
    on purpose: a real receiver drops an oversized frame either way,
    so sockets alone cannot tell "nothing was sent" from "sent and
    dropped", nor name the exact bytes that rode."""
    sent: list[bytes] = []

    def record(host, port, data, timeout=5.0):
        sent.append(data)
        return True

    monkeypatch.setattr(
        LoopbackTCPTransport, "send", staticmethod(record)
    )
    node = Node(Identity.generate("A"))
    node.start_tcp(0)
    node.add_tcp_peer("127.0.0.1", 9)  # never connected: sends record
    node._tcp_known_ids[destination] = None
    return node, sent


def test_real_tcp_falls_back_to_cbor_when_json_passes_the_frame_cap():
    """Real loopback sockets, no simulated medium: a packet of
    exactly 1,000,000 CBOR bytes whose JSON form is past the cap is
    delivered intact. Real TCP used to send only the JSON form, the
    receiver dropped that frame at its header, and the socket write
    could still report success -- the message silently lost and the
    destination counted as reached. Delivery here also proves the
    receiver auto-detects CBOR: the JSON form could not have
    crossed, and the signature arrives unchanged."""
    assert MAX_TCP_FRAME_BYTES == MAX_PACKET_BYTES == 1_000_000
    a = Node(Identity.generate("A"))
    b = Node(Identity.generate("B"))
    try:
        a.start_tcp(0)
        b.start_tcp(0)
        a.add_tcp_peer("127.0.0.1", b._tcp.actual_port)
        b.add_tcp_peer("127.0.0.1", a._tcp.actual_port)
        # B speaks first, so A has heard B via TCP and the reached
        # heuristic (SPEC 6.4) can count the big send.
        hello = b.send_text(a.node_id, "hi A, it's B")
        assert _wait_for_inbox(a, hello.packet_id)
        assert b.node_id in a._tcp_known_ids

        text = _text_encoding_to(a, b.node_id, 1_000_000)
        packet = a.send_text(b.node_id, text)
        assert len(packet.to_cbor()) == 1_000_000  # counted, not assumed
        assert len(packet.to_bytes()) > 1_000_000  # JSON cannot cross
        assert _wait_for_inbox(b, packet.packet_id)
        received = next(
            p for p in b.inbox if p.packet_id == packet.packet_id
        )
        assert received.payload["text"] == text
        assert received.signature == packet.signature
        assert not a.is_queued(packet.packet_id)  # reached, honestly
    finally:
        a.stop_tcp()
        b.stop_tcp()


def test_tcp_wire_bytes_json_when_it_fits_cbor_when_only_cbor_does(
    monkeypatch,
):
    """The exact bytes real TCP is handed (recorded sends, see
    `_tcp_sender_with_recorded_sends`): a small packet keeps its
    JSON form, a packet at the CBOR cap whose JSON is past it rides
    as its CBOR bytes, and a packet JSON cannot spell at all rides
    as CBOR instead of not riding."""
    destination = Identity.generate("B").node_id
    node, sent = _tcp_sender_with_recorded_sends(monkeypatch, destination)
    try:
        small = _hand_built_text(node, destination, "meet at the shelter")
        assert node._transmit(small) == {destination}
        assert sent == [small.to_bytes()]

        text = _text_encoding_to(node, destination, 1_000_000)
        at_cap = _hand_built_text(node, destination, text)
        assert len(at_cap.to_cbor()) == 1_000_000
        assert len(at_cap.to_bytes()) > 1_000_000
        assert node._transmit(at_cap) == {destination}
        assert sent[-1] == at_cap.to_cbor()

        unspellable = _hand_built_text(node, destination, "bring water")
        cbor = unspellable.to_cbor()

        def refuse_json(self):
            raise ValueError("a payload JSON cannot spell")

        # The transmit path asks for a JSON spelling (rmp/packet.py
        # `json_wire_bytes`, built from `to_dict`), not `to_bytes`.
        monkeypatch.setattr(Packet, "to_dict", refuse_json)
        assert node._transmit(unspellable) == {destination}
        assert sent[-1] == cbor
        assert len(sent) == 3
    finally:
        node.stop_tcp()


def test_tcp_sends_nothing_and_reaches_nobody_when_neither_encoding_fits(
    monkeypatch,
):
    """A hand-built packet past the cap in both encodings -- the send
    APIs refuse it, a relay or another implementation could still
    present it -- puts no frame on TCP and counts the destination
    reached by nobody, however well known that destination is, so
    the router stores it instead of a doomed frame reporting
    success. Same when JSON is past the cap and CBOR cannot be
    produced at all. Recorded sends, unit-level: see
    `_tcp_sender_with_recorded_sends`."""
    destination = Identity.generate("B").node_id
    node, sent = _tcp_sender_with_recorded_sends(monkeypatch, destination)
    try:
        giant = _hand_built_text(node, destination, "x" * 1_100_000)
        assert len(giant.to_cbor()) > 1_000_000
        assert len(giant.to_bytes()) > 1_000_000
        assert node._transmit(giant) == set()
        assert sent == []

        def refuse_cbor(self):
            raise ValueError("a payload CBOR cannot encode")

        monkeypatch.setattr(Packet, "to_cbor", refuse_cbor)
        assert node._transmit(giant) == set()
        assert sent == []
    finally:
        node.stop_tcp()
