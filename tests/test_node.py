"""Node integration tests: E2EE, location, demo and real TCP."""

import time
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from rmp import crypto
from rmp.identity import Identity
from rmp.node import (
    MAX_INBOX_BYTES,
    MAX_INBOX_MESSAGES,
    MAX_TCP_KNOWN_IDS,
    Node,
)
from rmp.presence import DEFAULT_MAX_NEIGHBORS, Beacon, NeighborTable
from rmp.transports import SimulatedMedium
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from scripts.demo_mesh import run_demo
from tests.conftest import make_chain, make_node


def test_texto_e2ee_so_destinatario_le():
    """Encrypted text: the recipient reads it; an intermediary does not."""
    _m, a, b, c = make_chain()
    pkt = a.send_text(
        c.node_id, "secret for C",
        encrypt_to=c.identity.encryption_public_key_bytes,
    )
    assert pkt.payload.get("encrypted") is True
    # C decrypts.
    recebido = next(p for p in c.inbox if p.packet_id == pkt.packet_id)
    assert c.decrypt_text(recebido) == "secret for C"
    # B, which relayed it, has the packet in its inbox? No — it wasn't for B.
    # But even if it did, it could not decrypt it:
    with pytest.raises(Exception):
        b.decrypt_text(recebido)


def test_texto_sem_cifra_legivel():
    """Without an encryption key, the text travels readable (signed, but not secret)."""
    _m, a, b, _c = make_chain()
    pkt = a.send_text(b.node_id, "hi, no secret")
    recebido = next(p for p in b.inbox if p.packet_id == pkt.packet_id)
    assert recebido.payload.get("encrypted") is False
    assert b.decrypt_text(recebido) == "hi, no secret"


def test_localizacao_viaja():
    _m, a, b, _c = make_chain()
    pkt = a.send_location(b.node_id, -16.68, -49.25, note="I'm here")
    recebido = next(p for p in b.inbox if p.packet_id == pkt.packet_id)
    assert recebido.type == PacketType.LOCATION
    assert recebido.payload["latitude"] == -16.68
    assert recebido.payload["longitude"] == -49.25


def test_demo_completa_funciona():
    """The demo (3 scenarios) really passes, without real time."""
    summary = run_demo(real_time=False)
    assert summary["ok"] is True
    assert summary["received_after_return"] is True
    assert summary["sos_b"] is True
    assert summary["sos_c"] is True


def _wait_for(node, packet_id, timeout=5.0):
    """Wait until the packet shows up in the node's inbox (TCP is
    asynchronous: delivery happens on a server thread)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(p.packet_id == packet_id for p in node.inbox):
            return True
        time.sleep(0.05)
    return any(p.packet_id == packet_id for p in node.inbox)


def test_tcp_loopback_dois_nos_conversam():
    """Two real nodes, on different TCP ports, really exchange a message."""
    node_a = Node(Identity.generate("A"))
    node_b = Node(Identity.generate("B"))
    try:
        node_a.start_tcp(0)
        node_b.start_tcp(0)
        port_a = node_a._tcp.actual_port
        port_b = node_b._tcp.actual_port
        assert port_a != port_b
        node_a.add_tcp_peer("127.0.0.1", port_b)
        node_b.add_tcp_peer("127.0.0.1", port_a)
        # B first sends something to A, so A learns that B exists via TCP.
        pkt_b = node_b.send_text(node_a.node_id, "hi A, it's B")
        assert _wait_for(node_a, pkt_b.packet_id)
        # Now A replies; since A already knows B via TCP, the delivery counts.
        pkt_a = node_a.send_text(node_b.node_id, "hi B, it's A")
        assert _wait_for(node_b, pkt_a.packet_id)
    finally:
        node_a.stop_tcp()
        node_b.stop_tcp()


def test_no_sem_transporte_nao_quebra():
    """A node with no medium and no TCP: sending doesn't blow up, it just reaches nobody."""
    node = Node(Identity.generate("lonely"))
    # A well-formed node_id that belongs to nobody reachable.
    pkt = node.send_text("0" * 64, "hi?")
    assert pkt.packet_id is not None
    assert node.inbox == []


def test_inbox_tem_teto_e_conta_descartes():
    """The inbox was the one uncapped table in the node: a long test
    (or many fake identities under the per-origin rate limit) grew
    it without bound, and the field-test screen copies it every 2 s.
    Past the cap the oldest are dropped and counted; the newest stay,
    and on_message still fires for every delivery."""
    assert MAX_INBOX_MESSAGES == 1_000
    medium = SimulatedMedium(seed=1)
    delivered = []
    a = make_node("A", medium=medium)
    b = make_node(
        "B", medium=medium, max_inbox_messages=3,
        on_message=lambda pkt: delivered.append(pkt.packet_id),
    )
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    sent = [a.send_text(b.node_id, f"msg {i}") for i in range(5)]
    assert [p.packet_id for p in b.inbox] == [p.packet_id for p in sent[2:]]
    assert b.inbox_dropped == 2
    assert delivered == [p.packet_id for p in sent]
    with pytest.raises(ValueError):
        make_node("C", max_inbox_messages=0)


def test_inbox_byte_budget_evicts_oldest():
    """The count cap alone allows 1,000 large packets; the byte cap
    bounds the memory instead. Past it the oldest are evicted and
    counted, the newest stay within the cap, and on_message still
    fires for every delivery."""
    assert MAX_INBOX_BYTES == 8_000_000
    medium = SimulatedMedium(seed=1)
    delivered = []
    a = make_node("A", medium=medium)
    texts = [f"{i}" + "x" * 2_000 for i in range(3)]
    # Measure a real encoded packet of the same shape (fixed-length
    # ids and signature, same text length) to size a cap that holds
    # exactly two of them, instead of assuming an encoded size.
    probe = a.send_text("0" * 64, texts[0])
    cap = 2 * len(probe.to_bytes())
    b = make_node(
        "B", medium=medium, max_inbox_bytes=cap,
        on_message=lambda pkt: delivered.append(pkt.packet_id),
    )
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    sent = [a.send_text(b.node_id, text) for text in texts]
    assert [p.packet_id for p in b.inbox] == [p.packet_id for p in sent[1:]]
    assert b.inbox_dropped == 1
    assert b.inbox_bytes <= cap
    assert b.inbox_bytes == sum(len(p.to_bytes()) for p in b.inbox)
    assert delivered == [p.packet_id for p in sent]


def test_inbox_byte_budget_keeps_single_oversized_packet():
    """A single packet larger than a tiny configured byte cap is
    still kept: the just-delivered newest is never evicted by the
    byte cap, and nothing is counted as dropped for it."""
    medium = SimulatedMedium(seed=1)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium, max_inbox_bytes=1)
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 10, 0)
    sent = a.send_text(b.node_id, "x" * 2_000)
    assert [p.packet_id for p in b.inbox] == [sent.packet_id]
    assert b.inbox_dropped == 0
    assert b.inbox_bytes == len(sent.to_bytes())
    assert b.inbox_bytes > b.max_inbox_bytes


def test_inbox_byte_budget_rejects_invalid_cap():
    with pytest.raises(ValueError, match="max_inbox_bytes"):
        make_node("C", max_inbox_bytes=0)


def _tcp_packet(ident, destination, ttl=None, timestamp=None):
    kwargs = {}
    if ttl is not None:
        kwargs["ttl"] = ttl
    if timestamp is not None:
        kwargs["timestamp"] = timestamp
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=destination,
        payload={"text": "hi", "encrypted": False},
        **kwargs,
    )
    return pkt.sign(ident.sign)


def test_tcp_origem_forjada_nao_ensina_nem_vira_vizinha():
    """A forged packet over TCP used to teach the heard-via-TCP set
    (and the neighbor table) its claimed origin before any
    verification: a later send to that victim counted as reached
    via TCP and left store-and-forward without reaching anyone.
    Only a genuine, unrelayed packet teaches either table now; the
    packet itself is still processed (and dropped as invalid)."""
    node = Node(Identity.generate("A"))
    victim = Identity.generate("Victim")
    attacker = Identity.generate("Attacker")
    forged = replace(_tcp_packet(attacker, node.node_id), origin=victim.node_id)
    assert not forged.verify(crypto.verify_signature)
    node._on_tcp_receive(forged.to_bytes(), via="tcp")
    assert victim.node_id not in node._tcp_known_ids
    assert victim.node_id not in node.neighbors
    assert node.inbox == []
    # A genuine but relayed packet (TTL spent) proves its origin
    # exists, not that it spoke over this TCP connection.
    relayed = _tcp_packet(victim, node.node_id, ttl=4)
    node._on_tcp_receive(relayed.to_bytes(), via="tcp")
    assert victim.node_id not in node._tcp_known_ids
    assert victim.node_id not in node.neighbors
    # A genuine, unrelayed packet still teaches both tables.
    direct = _tcp_packet(victim, node.node_id)
    node._on_tcp_receive(direct.to_bytes(), via="tcp")
    assert victim.node_id in node._tcp_known_ids
    assert victim.node_id in node.neighbors


def test_tcp_known_ids_tem_teto_e_esquece_o_mais_antigo():
    """Distinct genuine origins heard over TCP grew the heard set
    without bound. Past the cap the least recently heard id is
    forgotten first; hearing it again re-teaches it."""
    assert MAX_TCP_KNOWN_IDS == 1_024
    node = Node(Identity.generate("A"), max_tcp_known_ids=3)
    senders = [Identity.generate(f"S{i}") for i in range(4)]
    for sender in senders:
        node._on_tcp_receive(
            _tcp_packet(sender, node.node_id).to_bytes(), via="tcp"
        )
    assert list(node._tcp_known_ids) == [s.node_id for s in senders[1:]]
    # Re-hearing the oldest survivor refreshes its place.
    node._on_tcp_receive(
        _tcp_packet(senders[1], node.node_id).to_bytes(), via="tcp"
    )
    node._on_tcp_receive(
        _tcp_packet(senders[0], node.node_id).to_bytes(), via="tcp"
    )
    assert list(node._tcp_known_ids) == [
        senders[3].node_id,
        senders[1].node_id,
        senders[0].node_id,
    ]
    with pytest.raises(ValueError):
        Node(Identity.generate("B"), max_tcp_known_ids=0)


def test_max_neighbors_e_opcao_do_no():
    """The beacon-neighbor cap was only reachable by injecting a
    whole NeighborTable, unlike the JavaScript/Rust node options
    (maxNeighbors / NodeOptions.max_neighbors) and the other caps
    here: a small-memory deployment could not shrink it via the
    node options. It is now a validated constructor option wired
    into the table the node creates; with an injected table the
    cap belongs on that table, so passing both is refused instead
    of one silently winning."""
    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_MAX_NEIGHBORS == 256
    assert defaults.max_neighbors == 256
    assert defaults.presence.max_neighbors == 256
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_neighbors=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_neighbors=-1)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            presence=NeighborTable(max_neighbors=2),
            max_neighbors=1,
        )
    # An injected table keeps its own cap, and the node reports it.
    injected = Node(
        Identity.generate("Injected"),
        presence=NeighborTable(max_neighbors=2),
    )
    assert injected.max_neighbors == 2
    # A one-neighbor table takes the first beacon and refuses the
    # second distinct neighbor (table-full): it never appears as
    # a neighbor here.
    node = Node(Identity.generate("A"), max_neighbors=1)
    assert node.max_neighbors == 1
    assert node.presence.max_neighbors == 1
    first = Identity.generate("First")
    second = Identity.generate("Second")
    assert node.receive(Beacon.create(first, counter=1).to_bytes()) == "beacon"
    assert first.node_id in node.presence
    assert node.receive(Beacon.create(second, counter=1).to_bytes()) == "beacon"
    assert second.node_id not in node.presence
    assert [info.node_id for info in node.neighbor_infos()] == [first.node_id]


def test_rate_limit_e_opcao_do_no():
    """The per-origin rate-limiter parameters were node options
    in the JavaScript and Rust nodes (rateLimitPackets/
    rateLimitWindowMs/rateLimitBlockMs/rateLimitMaxTrackedOrigins
    and NodeOptions.rate_limit_*) but only reachable by injecting
    a whole RateLimiter here and in Kotlin: a deployment could
    not tune the DoS budget via the node options. They are now
    validated constructor options wired into the limiter the
    node creates; with an injected limiter the parameters belong
    on that limiter, so passing both is refused instead of one
    silently winning."""
    from rmp.limits import RateLimiter

    defaults = Node(Identity.generate("Defaults"))
    assert defaults.rate_limit_packets == 30
    assert defaults.rate_limit_window_s == 60.0
    assert defaults.rate_limit_block_s == 300.0
    assert defaults.rate_limit_max_tracked_origins == 1024
    assert defaults.rate_limiter is defaults.router.rate_limiter
    for kwargs in (
        {"rate_limit_packets": 0},
        {"rate_limit_packets": True},
        {"rate_limit_window_s": 0},
        {"rate_limit_window_s": "60"},
        {"rate_limit_block_s": -1},
        {"rate_limit_max_tracked_origins": 0},
    ):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), **kwargs)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            rate_limiter=RateLimiter(max_packets=2),
            rate_limit_packets=1,
        )
    # A zero block is allowed, as in the limiter itself.
    assert Node(
        Identity.generate("C"), rate_limit_block_s=0
    ).rate_limit_block_s == 0
    # An injected limiter keeps its own parameters, and the node
    # reports them.
    injected = Node(
        Identity.generate("Injected"),
        rate_limiter=RateLimiter(
            max_packets=2, window_s=10, block_s=20,
            max_tracked_senders=3,
        ),
    )
    assert injected.rate_limit_packets == 2
    assert injected.rate_limit_window_s == 10
    assert injected.rate_limit_block_s == 20
    assert injected.rate_limit_max_tracked_origins == 3
    # A two-packet budget is enforced: the third valid packet
    # from the same origin inside the window is rate-limited
    # and never reaches the inbox.
    node = Node(
        Identity.generate("A"),
        rate_limit_packets=2,
        rate_limit_window_s=60,
        rate_limit_block_s=60,
        rate_limit_max_tracked_origins=4,
    )
    assert node.rate_limit_packets == 2
    assert node.rate_limiter.max_packets == 2
    peer = Identity.generate("Peer")
    for _ in range(2):
        pkt = Packet(
            type=PacketType.TEXT,
            origin=peer.node_id,
            origin_pubkey=peer.public_key_bytes,
            destination=node.node_id,
            payload={"text": "hi"},
        )
        pkt.sign(peer.sign)
        assert node.receive(pkt.to_bytes()) == "delivered"
    pkt = Packet(
        type=PacketType.TEXT,
        origin=peer.node_id,
        origin_pubkey=peer.public_key_bytes,
        destination=node.node_id,
        payload={"text": "hi"},
    )
    pkt.sign(peer.sign)
    assert node.receive(pkt.to_bytes()) == "rate_limited"
    assert len(node.inbox) == 2


def test_reassembly_limits_e_opcao_do_no():
    """The fragment-reassembly DoS limits (simultaneous
    incomplete reassemblies, total bytes held, incomplete
    lifetime) were hardcoded at the reassembler's defaults in
    every node: a small-memory deployment could not shrink
    them, and a node-level test could not reach the cap without
    flooding. They are now validated constructor options in
    all four nodes, wired into the reassembler the node
    creates (no node takes an injected reassembler)."""
    from rmp.fragment import (
        DEFAULT_MAX_CONCURRENT,
        DEFAULT_MAX_TOTAL_BYTES,
        DEFAULT_TIMEOUT_SECONDS,
        Fragment,
        encode_fragment,
    )

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_MAX_CONCURRENT == 16
    assert DEFAULT_MAX_TOTAL_BYTES == 1_000_000
    assert DEFAULT_TIMEOUT_SECONDS == 60.0
    assert defaults.reassembly_max_concurrent == 16
    assert defaults.reassembly_max_total_bytes == 1_000_000
    assert defaults.reassembly_timeout_s == 60.0
    assert defaults._reassembler.max_concurrent == 16
    for kwargs in (
        {"reassembly_max_concurrent": 0},
        {"reassembly_max_concurrent": True},
        {"reassembly_max_total_bytes": 0},
        {"reassembly_max_total_bytes": 1.5},
        {"reassembly_timeout_s": 0},
        {"reassembly_timeout_s": -1},
        {"reassembly_timeout_s": True},
        {"reassembly_timeout_s": "60"},
    ):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), **kwargs)
    # A one-slot table is enforced: the first fragment of packet
    # A is held, and the first fragment of packet B evicts it
    # (least-progress eviction: both hold one chunk, so the
    # oldest goes — junk first fragments must not hold the only
    # slot for the whole timeout). Completing B then frees the
    # slot, and A can start over.
    node = Node(
        Identity.generate("A"),
        reassembly_max_concurrent=1,
        reassembly_max_total_bytes=4096,
        reassembly_timeout_s=5.0,
    )
    assert node.reassembly_max_concurrent == 1
    assert node.reassembly_max_total_bytes == 4096
    assert node.reassembly_timeout_s == 5.0
    assert node._reassembler.max_total_bytes == 4096
    assert node._reassembler.timeout_seconds == 5.0

    def fragment(packet_id, index):
        return encode_fragment(
            Fragment(
                packet_id, index, 2, b"chunk",
                destination=node.node_id, ttl=5,
            )
        )

    assert node.receive(fragment("aa" * 16, 0)) == "fragment"
    assert node._reassembler.pending_count() == 1
    assert node.receive(fragment("bb" * 16, 0)) == "fragment"
    assert node._reassembler.pending_count() == 1
    # B took the only slot; A was evicted.
    assert node._reassembler.snapshot(
        "aa" * 16, ttl=5, total=2, destination=node.node_id
    ) is None
    assert node._reassembler.snapshot(
        "bb" * 16, ttl=5, total=2, destination=node.node_id
    ) == (2, frozenset({0}))
    # Completing B (its chunks are not a real packet, so the
    # reassembly is invalid and nothing delivers) frees the only
    # slot; A's fragment is then held again.
    assert node.receive(fragment("bb" * 16, 1)) == "invalid"
    assert node._reassembler.pending_count() == 0
    assert node.inbox == []
    assert node.receive(fragment("aa" * 16, 0)) == "fragment"
    assert node._reassembler.pending_count() == 1


def test_max_tracked_packets_e_opcao_do_no():
    """Reliable sends tracked at once were hardcoded at the ACK
    tracker's default (64) in every node: a deployment sending
    many long messages at once could not raise it, and a
    small-memory one could not shrink it. It is now a validated
    constructor option in all four nodes, wired into the tracker
    the node creates (no node takes an injected tracker)."""
    from rmp.ack import MAX_TRACKED_PACKETS

    defaults = Node(Identity.generate("Defaults"))
    assert MAX_TRACKED_PACKETS == 64
    assert defaults.max_tracked_packets == 64
    assert defaults._ack_tracker.max_tracked == 64
    for bad in (0, -1):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), max_tracked_packets=bad)
    # A one-slot tracker is enforced: tracking a second reliable
    # send evicts the first (its ACKs then authenticate against
    # nothing and it can never report delivery).
    node = Node(Identity.generate("A"), max_tracked_packets=1)
    assert node.max_tracked_packets == 1
    assert node._ack_tracker.max_tracked == 1
    node._ack_tracker.expect("aa" * 16, 2, "bb" * 32)
    assert "aa" * 16 in node._ack_tracker
    node._ack_tracker.expect("cc" * 16, 2, "bb" * 32)
    assert "aa" * 16 not in node._ack_tracker
    assert "cc" * 16 in node._ack_tracker


def test_max_seen_packets_e_opcao_do_no():
    """The deduplication table cap was hardcoded at 10,000
    (packet_id, origin) pairs in every node: a busy deployment
    could not raise it, and a small-memory one could not shrink
    it. It is now a validated constructor option in all four
    nodes, wired into the router the node creates (no node takes
    an injected router)."""
    from rmp.router import MAX_SEEN_IDS

    defaults = Node(Identity.generate("Defaults"))
    assert MAX_SEEN_IDS == 10_000
    assert defaults.max_seen_packets == 10_000
    assert defaults.router.max_seen_packets == 10_000
    for bad in (0, -1):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), max_seen_packets=bad)
    # A two-slot table is enforced: the third distinct packet
    # evicts the first, whose copy is then processed again
    # instead of reading as a duplicate.
    node = Node(Identity.generate("B"), max_seen_packets=2)
    assert node.max_seen_packets == 2
    assert node.router.max_seen_packets == 2
    peer = Identity.generate("Peer")

    def packet(text):
        pkt = Packet(
            type=PacketType.TEXT,
            origin=peer.node_id,
            origin_pubkey=peer.public_key_bytes,
            destination=node.node_id,
            payload={"text": text},
        )
        pkt.sign(peer.sign)
        return pkt

    first, second, third = packet("one"), packet("two"), packet("three")
    assert node.receive(first.to_bytes()) == "delivered"
    assert node.receive(first.to_bytes()) == "duplicate"
    assert node.receive(second.to_bytes()) == "delivered"
    assert node.receive(third.to_bytes()) == "delivered"
    assert node.router.seen_count() == 2
    assert node.receive(first.to_bytes()) == "delivered"
    assert node.router.seen_count() == 2
    assert len(node.inbox) == 4


def test_neighbor_expiry_e_opcao_do_no():
    """Neighbor expiry was hardcoded at 90 s in the JavaScript and
    Rust nodes and only reachable by injecting a whole
    NeighborTable here and in Kotlin, unlike the neighbor cap: a
    deployment could not tune how long a neighbor survives
    silence via the node options. It is now a validated
    constructor option wired into the table the node creates;
    with an injected table the expiry belongs on that table, so
    passing both is refused instead of one silently winning."""
    from rmp.presence import DEFAULT_NEIGHBOR_EXPIRY_S

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_NEIGHBOR_EXPIRY_S == 90.0
    assert defaults.neighbor_expiry_s == 90.0
    assert defaults.presence.expiry_s == 90.0
    for bad in (0, -1, True, "90"):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), neighbor_expiry_s=bad)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            presence=NeighborTable(expiry_s=5.0),
            neighbor_expiry_s=1.0,
        )
    # An injected table keeps its own expiry, and the node
    # reports it.
    injected = Node(
        Identity.generate("Injected"),
        presence=NeighborTable(expiry_s=5.0),
    )
    assert injected.neighbor_expiry_s == 5.0
    # A short expiry is enforced: the neighbor heard from is
    # still listed just before the horizon and gone just after
    # it (prune judged at explicit times on the table's clock).
    node = Node(Identity.generate("A"), neighbor_expiry_s=5.0)
    assert node.neighbor_expiry_s == 5.0
    assert node.presence.expiry_s == 5.0
    peer = Identity.generate("Peer")
    assert node.receive(Beacon.create(peer, counter=1).to_bytes()) == "beacon"
    last_seen = node.presence.get(peer.node_id).last_seen
    assert node.presence.prune(now=last_seen + 4.0) == []
    assert peer.node_id in node.presence
    assert node.presence.prune(now=last_seen + 6.0) == [peer.node_id]
    assert peer.node_id not in node.presence


def test_min_beacon_gap_e_opcao_do_no():
    """The minimum gap between accepted beacons from one sender
    (SPEC 4.4) was hardcoded at 0.5 s in the Rust node, absent in
    JavaScript, and only reachable by injecting a whole
    NeighborTable here and in Kotlin: a deployment could not
    tune or disable the beacon rate limit via the node options.
    It is now a validated constructor option (0 disables the
    limit) wired into the table the node creates; with an
    injected table the gap belongs on that table, so passing
    both is refused instead of one silently winning."""
    from rmp.presence import DEFAULT_MIN_BEACON_GAP_S

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_MIN_BEACON_GAP_S == 0.5
    assert defaults.min_beacon_gap_s == 0.5
    assert defaults.presence.min_beacon_gap_s == 0.5
    for bad in (-1, -0.1, True, "0.5"):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), min_beacon_gap_s=bad)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            presence=NeighborTable(min_beacon_gap_s=5.0),
            min_beacon_gap_s=1.0,
        )
    # An injected table keeps its own gap, and the node reports it.
    injected = Node(
        Identity.generate("Injected"),
        presence=NeighborTable(min_beacon_gap_s=5.0),
    )
    assert injected.min_beacon_gap_s == 5.0
    # A large gap is enforced: the first beacon from a peer is
    # accepted, a second fresh one right after it is not (receive
    # still reports "beacon", so the accepted counter is the
    # evidence).
    node = Node(Identity.generate("A"), min_beacon_gap_s=60.0)
    assert node.min_beacon_gap_s == 60.0
    assert node.presence.min_beacon_gap_s == 60.0
    peer = Identity.generate("Peer")
    assert node.receive(Beacon.create(peer, counter=1).to_bytes()) == "beacon"
    assert node.neighbor_infos()[0].counter == 1
    assert node.receive(Beacon.create(peer, counter=2).to_bytes()) == "beacon"
    assert node.neighbor_infos()[0].counter == 1
    # A zero gap disables the limit: both beacons are accepted.
    open_node = Node(Identity.generate("B"), min_beacon_gap_s=0)
    assert open_node.min_beacon_gap_s == 0
    assert open_node.receive(Beacon.create(peer, counter=1).to_bytes()) == "beacon"
    assert open_node.neighbor_infos()[0].counter == 1
    assert open_node.receive(Beacon.create(peer, counter=2).to_bytes()) == "beacon"
    assert open_node.neighbor_infos()[0].counter == 2


def test_max_routes_e_opcao_do_no():
    """The route-table caps were only reachable by injecting a
    whole RouteTable, unlike the JavaScript/Rust node options
    (maxRoutes/maxSeenDestinations /
    NodeOptions.max_routes/max_seen_destinations) and the other
    caps here: a small-memory deployment could not shrink them
    via the node options. They are now validated constructor
    options wired into the table the node creates; with an
    injected table the caps belong on that table, so passing
    both is refused instead of one silently winning."""
    from rmp.routing import (
        DEFAULT_MAX_ROUTES,
        DEFAULT_MAX_SEEN_DESTINATIONS,
        INFINITY_METRIC,
        RouteTable,
    )

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_MAX_ROUTES == 1024
    assert DEFAULT_MAX_SEEN_DESTINATIONS == 1024
    assert defaults.max_routes == 1024
    assert defaults.max_seen_destinations == 1024
    assert defaults.routes.max_routes == 1024
    assert defaults.routes.max_seen_destinations == 1024
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_routes=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_routes=-1)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_seen_destinations=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_seen_destinations=-1)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            route_table=RouteTable("self", max_routes=2),
            max_routes=1,
        )
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            route_table=RouteTable("self", max_seen_destinations=2),
            max_seen_destinations=1,
        )
    # An injected table keeps its own caps, and the node reports
    # them.
    injected_id = Identity.generate("Injected")
    injected = Node(
        injected_id,
        route_table=RouteTable(
            injected_id.node_id, max_routes=2, max_seen_destinations=3
        ),
    )
    assert injected.max_routes == 2
    assert injected.max_seen_destinations == 3
    # A one-route table takes the first destination and refuses
    # the second distinct one (table-full).
    node = Node(Identity.generate("A"), max_routes=1)
    assert node.max_routes == 1
    assert node.routes.max_routes == 1
    assert node.routes.update("d1", "n", 1, 0) == "accepted"
    assert node.routes.update("d2", "n", 1, 0) == "rejected"
    assert node.route_to("d1") is not None
    assert node.route_to("d2") is None
    # A one-entry source table forgets the oldest retraction:
    # only the newest generation is remembered.
    seen = Node(Identity.generate("B"), max_seen_destinations=1)
    assert seen.max_seen_destinations == 1
    assert seen.routes.update("r1", "n", 1, INFINITY_METRIC) == "ignored"
    assert seen.routes.update("r2", "n", 1, INFINITY_METRIC) == "ignored"
    assert seen.routes.seen_seqno("r1") is None
    assert seen.routes.seen_seqno("r2") == 1


def test_route_expiry_e_opcao_do_no():
    """Route expiry was hardcoded at 90 s in every node, unlike
    the route-table caps: a deployment could not tune how long
    a route lives without a refresh via the node options. It is
    now a validated constructor option wired into the table
    the node creates; with an injected table the expiry
    belongs on that table, so passing both is refused instead
    of one silently winning."""
    from rmp.routing import DEFAULT_ROUTE_EXPIRY_S, RouteTable

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_ROUTE_EXPIRY_S == 90.0
    assert defaults.route_expiry_s == 90.0
    assert defaults.routes.expiry_s == 90.0
    for bad in (0, -1, True, "90"):
        with pytest.raises(ValueError):
            Node(Identity.generate("C"), route_expiry_s=bad)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            route_table=RouteTable("self", expiry_s=5.0),
            route_expiry_s=1.0,
        )
    # An injected table keeps its own expiry, and the node
    # reports it.
    injected_id = Identity.generate("Injected")
    injected = Node(
        injected_id,
        route_table=RouteTable(injected_id.node_id, expiry_s=5.0),
    )
    assert injected.route_expiry_s == 5.0
    # A short expiry is enforced: the route learned at t=1000
    # is live just before the horizon and gone just after it.
    node = Node(Identity.generate("A"), route_expiry_s=5.0)
    assert node.route_expiry_s == 5.0
    assert node.routes.expiry_s == 5.0
    assert node.routes.update("d1", "n", 1, 0, now=1000.0) == "accepted"
    assert node.routes.lookup("d1", now=1004.0) is not None
    assert node.routes.lookup("d1", now=1006.0) is None


def test_max_rotations_e_opcao_do_no():
    """The key-registry caps were only reachable by injecting a
    whole KeyRegistry, unlike the JavaScript/Rust/Kotlin node
    options (maxRotations/maxRevocations /
    NodeOptions.max_rotations/max_revocations) and the other
    caps here: a small-memory deployment could not shrink them
    via the node options. They are now validated constructor
    options wired into the registry the node creates; with an
    injected registry the caps belong on that registry, so
    passing both is refused instead of one silently winning."""
    from rmp.rotation import (
        DEFAULT_MAX_REVOCATIONS,
        DEFAULT_MAX_ROTATIONS,
        KeyRegistry,
        Revocation,
        RotationAnnouncement,
    )

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_MAX_ROTATIONS == 1024
    assert DEFAULT_MAX_REVOCATIONS == 1024
    assert defaults.max_rotations == 1024
    assert defaults.max_revocations == 1024
    assert defaults.key_registry.max_rotations == 1024
    assert defaults.key_registry.max_revocations == 1024
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_rotations=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_rotations=-1)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_revocations=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_revocations=-1)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            key_registry=KeyRegistry(max_rotations=2),
            max_rotations=1,
        )
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            key_registry=KeyRegistry(max_revocations=2),
            max_revocations=1,
        )
    # An injected registry keeps its own caps, and the node
    # reports them.
    injected = Node(
        Identity.generate("Injected"),
        key_registry=KeyRegistry(max_rotations=2, max_revocations=3),
    )
    assert injected.max_rotations == 2
    assert injected.max_revocations == 3
    # A one-entry registry forgets the oldest rotation and the
    # oldest revocation when the next frame arrives.
    node = Node(
        Identity.generate("A"), max_rotations=1, max_revocations=1
    )
    assert node.max_rotations == 1
    assert node.max_revocations == 1
    assert node.key_registry.max_rotations == 1
    assert node.key_registry.max_revocations == 1
    first_old = Identity.generate("FirstOld")
    first_new = Identity.generate("FirstNew")
    second_old = Identity.generate("SecondOld")
    second_new = Identity.generate("SecondNew")
    first_rotation = RotationAnnouncement.create(first_old, first_new)
    second_rotation = RotationAnnouncement.create(second_old, second_new)
    assert node.receive(first_rotation.to_bytes()) == "rotation"
    assert node.rotation_for(first_old.node_id) == first_new.node_id
    assert node.receive(second_rotation.to_bytes()) == "rotation"
    assert node.rotation_for(first_old.node_id) is None
    assert node.rotation_for(second_old.node_id) == second_new.node_id
    first_dead = Identity.generate("FirstDead")
    second_dead = Identity.generate("SecondDead")
    first_revocation = Revocation.create(
        first_dead, first_dead.public_key_bytes
    )
    second_revocation = Revocation.create(
        second_dead, second_dead.public_key_bytes
    )
    assert node.receive(first_revocation.to_bytes()) == "revocation"
    assert node.is_revoked(first_dead.node_id)
    assert node.receive(second_revocation.to_bytes()) == "revocation"
    assert not node.is_revoked(first_dead.node_id)
    assert node.is_revoked(second_dead.node_id)


def test_max_pending_e_opcao_do_no():
    """The store-and-forward queue cap and expiry were only
    reachable by injecting a whole PacketStore, unlike the
    JavaScript/Rust node options (maxPending/storeMaxAgeSeconds /
    NodeOptions.max_pending/store_max_age_seconds) and the other
    caps here: a small-memory deployment could not shrink them
    via the node options. They are now validated constructor
    options wired into the store the node creates; with an
    injected store the cap and expiry belong on that store, so
    passing both is refused instead of one silently winning."""
    from rmp.store import (
        DEFAULT_MAX_AGE_SECONDS,
        DEFAULT_MAX_PACKETS,
        PacketStore,
    )

    defaults = Node(Identity.generate("Defaults"))
    assert DEFAULT_MAX_PACKETS == 500
    assert DEFAULT_MAX_AGE_SECONDS == 24 * 3600
    assert defaults.max_pending == 500
    assert defaults.store_max_age_seconds == 24 * 3600
    assert defaults.store.max_packets == 500
    assert defaults.store.max_age_seconds == 24 * 3600
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_pending=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), max_pending=-1)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), store_max_age_seconds=0)
    with pytest.raises(ValueError):
        Node(Identity.generate("C"), store_max_age_seconds=-1)
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            store=PacketStore(max_packets=2),
            max_pending=1,
        )
    with pytest.raises(ValueError):
        Node(
            Identity.generate("C"),
            store=PacketStore(max_age_seconds=60),
            store_max_age_seconds=30,
        )
    # An injected store keeps its own cap and expiry, and the
    # node reports them.
    injected = Node(
        Identity.generate("Injected"),
        store=PacketStore(max_packets=2, max_age_seconds=60),
    )
    assert injected.max_pending == 2
    assert injected.store_max_age_seconds == 60
    # A one-packet queue keeps the first queued send and evicts
    # it (counted) when the second is queued: no medium, so both
    # sends stay in store-and-forward.
    node = Node(
        Identity.generate("A"),
        max_pending=1,
        store_max_age_seconds=3600,
    )
    assert node.max_pending == 1
    assert node.store_max_age_seconds == 3600
    assert node.store.max_packets == 1
    assert node.store.max_age_seconds == 3600
    destination = Identity.generate("B")
    first = node.send_text(destination.node_id, "one")
    assert [e.packet.packet_id for e in node.pending] == [
        first.packet_id
    ]
    assert node.pending_dropped == 0
    second = node.send_text(destination.node_id, "two")
    assert [e.packet.packet_id for e in node.pending] == [
        second.packet_id
    ]
    assert node.pending_dropped == 1


def test_oversized_packet_frame_rejected_at_receiver_cap():
    """SPEC 2.2: a valid signed packet over the 1,000,000-byte
    receiver cap is invalid before parsing — the fragment
    reassembly cap cannot be bypassed by an unfragmented frame.
    A large packet under the cap still delivers."""
    from rmp.packet import MAX_PACKET_BYTES

    assert MAX_PACKET_BYTES == 1_000_000
    sender = make_node("Sender")
    receiver = make_node("Receiver")
    # Assembled and signed directly, not through send_text: the send
    # APIs now refuse an over-cap packet before signing it (see
    # tests/test_send_size_caps.py), so only a hand-built packet --
    # another implementation's, or an attacker's -- can still put
    # these bytes in front of a receiver. The receiver assertion is
    # the one this test always made, unchanged.
    oversized = Packet(
        type=PacketType.TEXT,
        origin=sender.node_id,
        origin_pubkey=sender.identity.public_key_bytes,
        destination=receiver.node_id,
        payload={"encrypted": False, "text": "x" * 1_100_000},
    ).sign(sender.identity.sign)
    frame = oversized.to_bytes()
    assert len(frame) > 1_000_000
    assert receiver.receive(frame, from_node=sender.node_id) == "invalid"
    assert receiver.inbox == []
    with pytest.raises(ValueError):
        Packet.from_bytes(frame)
    with pytest.raises(ValueError):
        Packet.from_cbor(oversized.to_cbor())
    large = sender.send_text(receiver.node_id, "y" * 900_000)
    large_frame = large.to_bytes()
    assert len(large_frame) <= 1_000_000
    assert receiver.receive(large_frame, from_node=sender.node_id) == "delivered"
    assert [p.packet_id for p in receiver.inbox] == [large.packet_id]


# ---------------------------------------------------------------------------
# Timestamp freshness on receive: future packets are invalid, old
# packets still deliver (store-and-forward). Timestamps below are
# hand-computed literal offsets from time.time(); the only spec
# constant they encode is the 300 s bound itself.
# ---------------------------------------------------------------------------

def _signed_text_at(sender, destination_id, offset_s, packet_id=None,
                    ttl_proof=None):
    """A properly signed TEXT packet whose timestamp is `offset_s`
    seconds from now (negative = in the past)."""
    overrides = {}
    if packet_id is not None:
        overrides["packet_id"] = packet_id
    if ttl_proof is not None:
        overrides["ttl_proof"] = ttl_proof
    packet = Packet(
        type=PacketType.TEXT,
        origin=sender.node_id,
        origin_pubkey=sender.public_key_bytes,
        destination=destination_id,
        payload={"encrypted": False, "text": "freshness probe"},
        timestamp=datetime.fromtimestamp(
            time.time() + offset_s, tz=timezone.utc
        ).isoformat(),
        **overrides,
    )
    return packet.sign(sender.sign)


def test_future_packet_invalid_and_genuine_same_id_still_delivered():
    # Signed an hour from now: that timestamp cannot have happened
    # yet, so the packet is invalid — not delivered, not stored,
    # not remembered by dedup, sender not noted as a neighbor.
    sender = Identity.generate("future-sender")
    receiver = make_node("Receiver")
    future = _signed_text_at(sender, receiver.node_id, 3600)
    assert (
        receiver.receive(future.to_bytes(), from_node=sender.node_id)
        == "invalid"
    )
    assert receiver.inbox == []
    assert len(receiver.store) == 0
    assert receiver.router.seen_count() == 0
    assert sender.node_id not in receiver.neighbors
    # No dedup poisoning: the genuine packet reusing the same id,
    # signed now, is still delivered.
    genuine = _signed_text_at(
        sender, receiver.node_id, 0,
        packet_id=future.packet_id, ttl_proof=future.ttl_proof,
    )
    assert (
        receiver.receive(genuine.to_bytes(), from_node=sender.node_id)
        == "delivered"
    )
    assert [p.packet_id for p in receiver.inbox] == [future.packet_id]


def test_packet_future_bound_299s_accepted_301s_rejected():
    # The bound is 300 s: 299 s ahead is inside the clock-skew
    # allowance and delivers; 301 s ahead is beyond it and is
    # invalid. (Exact-boundary timing would race the wall clock,
    # so the test brackets the bound by one second on each side.)
    sender = Identity.generate("skewed-sender")
    receiver = make_node("Receiver")
    inside = _signed_text_at(sender, receiver.node_id, 299)
    assert (
        receiver.receive(inside.to_bytes(), from_node=sender.node_id)
        == "delivered"
    )
    assert [p.packet_id for p in receiver.inbox] == [inside.packet_id]
    beyond = _signed_text_at(sender, receiver.node_id, 301)
    assert (
        receiver.receive(beyond.to_bytes(), from_node=sender.node_id)
        == "invalid"
    )
    assert [p.packet_id for p in receiver.inbox] == [inside.packet_id]


def test_old_packet_still_delivered_store_and_forward():
    # Seven days old (7 * 24 * 3600 = 604800 s): store-and-forward
    # may legitimately carry a packet that long, so there is no
    # lower bound — the packet delivers like a fresh one.
    sender = Identity.generate("patient-sender")
    receiver = make_node("Receiver")
    old = _signed_text_at(sender, receiver.node_id, -604800)
    assert (
        receiver.receive(old.to_bytes(), from_node=sender.node_id)
        == "delivered"
    )
    assert [p.packet_id for p in receiver.inbox] == [old.packet_id]


def test_future_official_broadcast_invalid_like_any_packet():
    # The future bound has no official-channel exemption: even a
    # broadcast from a trusted official key, signed an hour from
    # now, is invalid before delivery — and is not counted as an
    # untrusted-official drop either, since it never reaches the
    # delivery gate.
    official = Identity.generate("official")
    receiver = make_node("Receiver")
    receiver.trusted_official_keys.add(official.public_key_bytes)
    packet = Packet(
        type=PacketType.BROADCAST,
        origin=official.node_id,
        origin_pubkey=official.public_key_bytes,
        destination=BROADCAST_DESTINATION,
        payload={"text": "announcement from tomorrow", "official": True},
        timestamp=datetime.fromtimestamp(
            time.time() + 3600, tz=timezone.utc
        ).isoformat(),
    ).sign(official.sign)
    assert (
        receiver.receive(packet.to_bytes(), from_node=official.node_id)
        == "invalid"
    )
    assert receiver.inbox == []
    assert receiver.official_dropped == 0
    assert receiver.router.seen_count() == 0
    assert official.node_id not in receiver.neighbors


def test_tcp_direct_sender_learning_requires_fresh_timestamp():
    """Direct-sender learning over TCP (full TTL) also requires a
    fresh signed timestamp: replaying a captured unrelayed packet
    an hour later (or one dated an hour ahead) must not teach the
    heard-via-TCP set or the neighbor table — it proves the origin
    signed once, not that it is on this connection now. The old
    packet itself is still delivered (store-and-forward)."""
    from datetime import datetime, timedelta, timezone

    node = Node(Identity.generate("A"))
    victim = Identity.generate("Victim")
    now = datetime.now(timezone.utc)
    stale = _tcp_packet(
        victim, node.node_id,
        timestamp=(now - timedelta(seconds=3600)).isoformat(),
    )
    node._on_tcp_receive(stale.to_bytes(), via="tcp")
    assert victim.node_id not in node._tcp_known_ids
    assert victim.node_id not in node.neighbors
    assert [p.packet_id for p in node.inbox] == [stale.packet_id]
    future = _tcp_packet(
        victim, node.node_id,
        timestamp=(now + timedelta(seconds=3600)).isoformat(),
    )
    node._on_tcp_receive(future.to_bytes(), via="tcp")
    assert victim.node_id not in node._tcp_known_ids
    assert victim.node_id not in node.neighbors
    # A fresh unrelayed packet still teaches both tables.
    direct = _tcp_packet(victim, node.node_id)
    node._on_tcp_receive(direct.to_bytes(), via="tcp")
    assert victim.node_id in node._tcp_known_ids
    assert victim.node_id in node.neighbors
