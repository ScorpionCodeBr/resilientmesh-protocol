"""Tests for the authenticated official channel (rmp/broadcast.py)."""

from rmp.broadcast import OfficialChannel, is_authentic_official_broadcast
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from tests.conftest import make_chain, make_node


def test_anuncio_oficial_autentico_aceito():
    canal = OfficialChannel.generate("Civil Defense")
    pkt = canal.sign_announcement("Shelter open at the gym.", category="abrigo")
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is True


def test_anuncio_forjado_rejeitado():
    """An announcement signed by another key (fake official body) is rejected."""
    canal = OfficialChannel.generate("Civil Defense")
    impostor = OfficialChannel.generate("Fake authority")
    pkt = impostor.sign_announcement("Flee via the bridge! (lie)", category="alerta")
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is False


def test_anuncio_adulterado_rejeitado():
    """An official announcement with its text swapped in transit is rejected."""
    canal = OfficialChannel.generate("Civil Defense")
    pkt = canal.sign_announcement("Shelter open at the gym.", category="abrigo")
    pkt.payload["text"] = "Shelter CLOSED, go to the bridge! (tampered)"
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is False


def test_anuncio_comum_nao_passa_por_oficial():
    """An ordinary message (not official) is not accepted as an official announcement:
    the key of any random node is not on the official trust list."""
    canal = OfficialChannel.generate("Civil Defense")
    _m, a, _b, _c = make_chain()
    pkt = Packet(
        type=PacketType.BROADCAST,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=BROADCAST_DESTINATION,
        payload={"text": "I'm official, trust me", "official": True},
    )
    pkt.sign(a.identity.sign)
    # The trust list has ONLY the Civil Defense key — A's key doesn't count.
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is False


def test_anuncio_oficial_viaja_pela_malha():
    """The official announcement crosses the mesh (multi-hop) and stays authentic."""
    _m, a, b, c = make_chain()
    canal = OfficialChannel.generate("Civil Defense")
    # B and C trust the channel out of band (SPEC section 9) — that
    # trust is what lets the node deliver it as official at all.
    b.trusted_official_keys.add(canal.public_key_bytes)
    c.trusted_official_keys.add(canal.public_key_bytes)
    pkt = canal.sign_announcement("Flood alert in neighborhood X.")
    # Node A relays the announcement as it would any broadcast.
    a.router.mark_seen(pkt.packet_id)
    a._transmit(pkt)
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    recebido = next(p for p in c.inbox if p.packet_id == pkt.packet_id)
    assert is_authentic_official_broadcast(recebido, {canal.public_key_bytes}) is True


def test_anuncio_forjado_nao_e_entregue_mas_e_retransmitido():
    """A forged official announcement is never delivered locally
    (SPEC section 9) — but the relay still forwards it, because a
    downstream node may trust a different official key than this
    one. B trusts nobody, C trusts the real channel: the impostor's
    announcement reaches neither inbox, and the real one crosses B
    (undelivered there) into C's inbox."""
    _m, a, b, c = make_chain()
    canal = OfficialChannel.generate("Civil Defense")
    impostor = OfficialChannel.generate("Fake authority")
    c.trusted_official_keys.add(canal.public_key_bytes)

    forged = impostor.sign_announcement("Flee via the bridge! (lie)")
    a.router.mark_seen(forged.packet_id)
    a._transmit(forged)
    assert not any(p.packet_id == forged.packet_id for p in b.inbox)
    assert not any(p.packet_id == forged.packet_id for p in c.inbox)
    assert b.official_dropped == 1
    assert c.official_dropped == 1

    real = canal.sign_announcement("Shelter open at the gym.")
    a.router.mark_seen(real.packet_id)
    a._transmit(real)
    # B does not trust the channel, so B does not display it — but
    # B relayed it, and C, which trusts the channel, received it.
    assert not any(p.packet_id == real.packet_id for p in b.inbox)
    assert b.official_dropped == 2
    assert any(p.packet_id == real.packet_id for p in c.inbox)


def test_broadcast_comum_continua_entregue():
    """A plain BROADCAST that does not claim to be official is an
    ordinary broadcast: delivered without any trust list."""
    _m, a, b, _c = make_chain()
    pkt = Packet(
        type=PacketType.BROADCAST,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=BROADCAST_DESTINATION,
        payload={"text": "neighborhood meeting at 18h", "official": False},
    )
    pkt.sign(a.identity.sign)
    a.router.mark_seen(pkt.packet_id)
    a._transmit(pkt)
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert b.official_dropped == 0


def test_no_envia_broadcast_e_anuncio_oficial_pela_api_publica():
    """A node originates broadcasts through the public API — no
    private _transmit/mark_seen injection. Plain broadcast needs no
    trust; the official claim is delivered only where this node's
    key is trusted, and relayed (undelivered) in between."""
    _m, a, b, c = make_chain()
    c.trusted_official_keys.add(a.identity.public_key_bytes)

    plain = a.send_broadcast("neighborhood meeting at 18h", category="info")
    assert plain.payload == {
        "text": "neighborhood meeting at 18h",
        "category": "info",
        "official": False,
    }
    assert any(p.packet_id == plain.packet_id for p in b.inbox)
    assert any(p.packet_id == plain.packet_id for p in c.inbox)
    assert not a.is_queued(plain.packet_id)  # reached B, so not stored

    official = a.send_official_announcement("Shelter open at the gym.")
    assert official.payload["official"] is True
    assert official.payload["category"] == "alert"
    # B trusts nobody: counted, not delivered, but relayed to C.
    assert not any(p.packet_id == official.packet_id for p in b.inbox)
    assert b.official_dropped == 1
    recebido = next(p for p in c.inbox if p.packet_id == official.packet_id)
    assert is_authentic_official_broadcast(
        recebido, {a.identity.public_key_bytes}
    ) is True


def test_broadcast_sem_vizinho_fica_na_fila():
    """An announcement sent with nobody in range is queued in
    store-and-forward, like an SOS, instead of vanishing."""
    solo = make_node("solo")  # no medium: reaches nobody
    packet = solo.send_official_announcement("Flood alert.")
    assert solo.is_queued(packet.packet_id)
