"""Payment intent tests (rmp/payment.py).

These tests prove what the module promises — valid signature, queue,
expiry — and also what it does NOT promise: no balance check
nor double-spend check offline (see payment.py's docstring).
"""

import pytest

from rmp.identity import Identity
from rmp.payment import PaymentIntent, PaymentQueue, create_intent, format_amount


def test_criar_intencao_assinada_verifica():
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    intent = create_intent(pagador, recebedor.node_id, 1500, "BRL", "bread")
    assert intent.verify(pagador.public_key_bytes) is True
    assert intent.amount == 1500
    assert intent.payer == pagador.node_id
    assert intent.payee == recebedor.node_id


def test_intencao_com_valor_zero_rejeitada():
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    with pytest.raises(ValueError):
        create_intent(pagador, recebedor.node_id, 0)
    with pytest.raises(ValueError):
        create_intent(pagador, recebedor.node_id, -100)


def test_adulterar_valor_invalida_assinatura():
    """Changing the amount after signing invalidates the intent."""
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    intent = create_intent(pagador, recebedor.node_id, 1500)
    intent.amount = 150000  # tried to raise the amount
    assert intent.verify(pagador.public_key_bytes) is False


def test_assinar_com_outra_chave_recusado():
    """Only the payer can sign their own intent: another signer is refused."""
    pagador = Identity.generate("ana")
    impostor = Identity.generate("mallory")
    recebedor = Identity.generate("bia")
    intent = PaymentIntent(
        intent_id="abc",
        payer=pagador.node_id,
        payee=recebedor.node_id,
        amount=1500,
        currency="BRL",
    )
    with pytest.raises(ValueError):
        intent.sign(impostor)


def test_intencao_vencida_nao_verifica():
    """An intent past its validity cannot enter the queue."""
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    intent = create_intent(pagador, recebedor.node_id, 1500, valid_days=7)
    intent.expires_at = 0  # expired long ago
    assert intent.verify(pagador.public_key_bytes) is False


def test_fila_aceita_valida_rejeita_invalida_e_duplicada():
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    fila = PaymentQueue()
    boa = create_intent(pagador, recebedor.node_id, 1500)
    assert fila.add(boa, pagador.public_key_bytes) is True
    assert fila.add(boa, pagador.public_key_bytes) is False  # duplicate
    assert len(fila) == 1
    # Tampered: rejected.
    ruim = create_intent(pagador, recebedor.node_id, 2000)
    ruim.amount = 999999
    assert fila.add(ruim, pagador.public_key_bytes) is False
    assert len(fila) == 1


def test_fila_marca_liquidada_e_exporta():
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    fila = PaymentQueue()
    intent = create_intent(pagador, recebedor.node_id, 1500, memo="rescue")
    fila.add(intent, pagador.public_key_bytes)
    exportado = fila.export()
    assert len(exportado) == 1
    assert exportado[0]["intent_id"] == intent.intent_id
    assert exportado[0]["memo"] == "rescue"
    assert fila.mark_settled(intent.intent_id) is True
    assert len(fila) == 0


def test_fila_persiste_em_arquivo(tmp_path):
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    path = tmp_path / "queue.json"
    fila = PaymentQueue(path=path)
    fila.add(create_intent(pagador, recebedor.node_id, 1500), pagador.public_key_bytes)
    recarregada = PaymentQueue(path=path)
    assert len(recarregada) == 1


def test_intencao_viaja_como_pacote_e_volta():
    """The intent wrapped in an RMP packet reaches the recipient intact."""
    from tests.conftest import make_chain

    _m, a, b, _c = make_chain()
    intent = create_intent(a.identity, b.node_id, 2500, "BRL", "help")
    pkt = intent.to_packet(a.identity)
    a._send(pkt)
    recebido = next(p for p in b.inbox if p.packet_id == pkt.packet_id)
    restaurada = PaymentIntent.from_packet(recebido)
    assert restaurada.intent_id == intent.intent_id
    assert restaurada.amount == 2500
    assert restaurada.verify(a.identity.public_key_bytes) is True


def test_format_amount():
    assert format_amount(1500, "BRL") == "R$ 15,00"
    assert format_amount(99, "BRL") == "R$ 0,99"
    assert format_amount(100, "USD") == "US$ 1,00"


def test_no_envia_intencao_pela_api_publica_e_entrega_verificada():
    """send_payment_intent: the payee's inbox gets the packet only
    because the intent's own signature verifies as the payer's
    commitment to them (SPEC section 8)."""
    from tests.conftest import make_chain

    _m, a, b, _c = make_chain()
    pkt = a.send_payment_intent(b.node_id, 1500, "BRL", "bread and milk")
    recebido = next(p for p in b.inbox if p.packet_id == pkt.packet_id)
    intent = PaymentIntent.from_packet(recebido)
    assert intent.payer == a.node_id
    assert intent.payee == b.node_id
    assert intent.amount == 1500
    assert intent.verify(a.identity.public_key_bytes) is True
    assert b.payment_dropped == 0


def test_intencao_forjada_ou_adulterada_nao_entrega():
    """Anyone can sign a packet wrapping an intent that claims
    someone else promised to pay, or inflating a genuine amount.
    The packet signature verifies; the intent's does not — so it
    never reaches the inbox, and the drop is counted."""
    from rmp.packet import Packet, PacketType
    from tests.conftest import make_chain

    _m, a, b, c = make_chain()
    genuine = create_intent(a.identity, b.node_id, 1500, "BRL", "bread")
    forged = genuine.to_dict()
    forged["amount"] = 999999  # inflated after signing
    pkt = Packet(
        type=PacketType.PAYMENT_INTENT,
        origin=c.identity.node_id,
        origin_pubkey=c.identity.public_key_bytes,
        destination=b.node_id,
        payload={"intent": forged},
    )
    pkt.sign(c.identity.sign)
    c._send(pkt)
    assert all(p.packet_id != pkt.packet_id for p in b.inbox)
    assert b.payment_dropped == 1
    # Even the payer's own packet cannot inflate the amount: the
    # intent signature covers it.
    pkt2 = Packet(
        type=PacketType.PAYMENT_INTENT,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=b.node_id,
        payload={"intent": forged},
    )
    pkt2.sign(a.identity.sign)
    a._send(pkt2)
    assert all(p.packet_id != pkt2.packet_id for p in b.inbox)
    assert b.payment_dropped == 2


def test_intencao_vencida_nao_entrega_e_valor_invalido_recusado():
    from tests.conftest import make_chain

    _m, a, b, _c = make_chain()
    expired = create_intent(a.identity, b.node_id, 1500)
    expired.expires_at = expired.created_at - 1
    expired.signature = None
    expired.sign(a.identity)
    a._send(expired.to_packet(a.identity))
    assert b.inbox == []
    assert b.payment_dropped == 1
    with pytest.raises(ValueError):
        a.send_payment_intent(b.node_id, 0)
    with pytest.raises(ValueError):
        a.send_payment_intent(b.node_id, 1500, valid_days=0)


def test_local_destination_and_payment_validation_bounds():
    """Malformed destinations and out-of-bounds payment fields are
    refused locally, before anything occupies the store.

    The oracle is the literal cross-implementation bound, written
    out here rather than imported: a unicast destination is exactly
    64 lowercase hex characters, the amount is an integer in
    1..10**15 cents, the currency matches ^[A-Z0-9]{3,8}$, and the
    memo is at most 1000 UTF-8 bytes.
    """
    from rmp.node import Node

    sender = Node(Identity.generate("ana"))
    other = Identity.generate("bia")
    store_before = len(sender.store)

    invalid_destinations = [
        "",
        "*",  # broadcast has its own APIs; unicast refuses it
        "AB" * 32,  # uppercase 64-hex
        "a" * 63,
        "a" * 65,
        "g" * 64,  # non-hex
        None,
        123,  # not a string
    ]
    for destination in invalid_destinations:
        with pytest.raises(ValueError):
            sender.send_text(destination, "hi")
        with pytest.raises(ValueError):
            sender.send_text_reliable(destination, "hi")
        with pytest.raises(ValueError):
            sender.send_location(destination, 0.0, 0.0)
        with pytest.raises(ValueError):
            sender.send_payment_intent(destination, 1500)
        with pytest.raises(ValueError):
            create_intent(sender.identity, destination, 1500)

    for amount in [0, -1, 10**15 + 1, 1.5, True]:
        with pytest.raises(ValueError):
            sender.send_payment_intent(other.node_id, amount)
        with pytest.raises(ValueError):
            create_intent(sender.identity, other.node_id, amount)

    for currency in ["", "BR", "brl", "BRL!", "ABCDEFGHI", None]:
        with pytest.raises(ValueError):
            sender.send_payment_intent(other.node_id, 1500, currency=currency)
        with pytest.raises(ValueError):
            create_intent(sender.identity, other.node_id, 1500, currency=currency)

    for memo in ["x" * 1001, "é" * 501, 123, None]:
        with pytest.raises(ValueError):
            sender.send_payment_intent(other.node_id, 1500, memo=memo)
        with pytest.raises(ValueError):
            create_intent(sender.identity, other.node_id, 1500, memo=memo)

    # No refusal above stored (or sent) anything.
    assert len(sender.store) == store_before

    # Boundary values are accepted: the amount cap, an 8-character
    # currency, and a memo of exactly 1000 UTF-8 bytes ("é" is two
    # bytes), addressed to a real other node.
    packet = sender.send_payment_intent(
        other.node_id, 10**15, currency="ABC12345", memo="é" * 500
    )
    assert packet.destination == other.node_id
    intent = PaymentIntent.from_packet(packet)
    assert intent.amount == 10**15
    assert intent.currency == "ABC12345"
    assert intent.memo == "é" * 500
    assert len(intent.memo.encode("utf-8")) == 1000
    # The lower boundary works too, through the direct API.
    smallest = create_intent(sender.identity, other.node_id, 1, currency="ABC")
    assert smallest.amount == 1


def test_payment_intent_rewrap_replay_delivered_once():
    """The same signed intent rewrapped in a new packet (new
    packet_id, evading packet dedup) must not reach the inbox twice;
    a forged first copy must not block the genuine intent, and a
    different genuine intent still delivers (SPEC section 8)."""
    from rmp.packet import Packet, PacketType
    from tests.conftest import make_chain

    _m, a, b, c = make_chain()
    intent = create_intent(a.identity, b.node_id, 1500, "BRL", "bread")
    a._send(intent.to_packet(a.identity))
    assert len(b.inbox) == 1
    # Rewrap: identical intent dict, brand-new packet signed by payer.
    rewrapped = Packet(
        type=PacketType.PAYMENT_INTENT,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=b.node_id,
        payload={"intent": intent.to_dict()},
    )
    assert rewrapped.packet_id != b.inbox[0].packet_id
    rewrapped.sign(a.identity.sign)
    a._send(rewrapped)
    assert len(b.inbox) == 1
    assert b.payment_duplicates == 1
    assert b.payment_dropped == 0
    # A forged copy carrying a fresh intent_id is dropped and NOT
    # remembered: the genuine intent with that id still delivers.
    second = create_intent(a.identity, b.node_id, 2000, "BRL", "milk")
    forged = second.to_dict()
    forged["amount"] = 999999
    forged_pkt = Packet(
        type=PacketType.PAYMENT_INTENT,
        origin=c.identity.node_id,
        origin_pubkey=c.identity.public_key_bytes,
        destination=b.node_id,
        payload={"intent": forged},
    )
    forged_pkt.sign(c.identity.sign)
    c._send(forged_pkt)
    assert len(b.inbox) == 1
    assert b.payment_dropped == 1
    a._send(second.to_packet(a.identity))
    assert len(b.inbox) == 2
    assert b.payment_duplicates == 1


def test_payment_queue_save_never_destroys_a_neighbor_tmp_file(tmp_path):
    """Same temp-name rule as the packet store: queue.json's save
    must not truncate/rename a pre-existing queue.tmp the user
    owns."""
    neighbor = tmp_path / "queue.tmp"
    neighbor.write_text("IMPORTANT USER NOTES\n", encoding="utf-8")
    pagador = Identity.generate("ana")
    recebedor = Identity.generate("bia")
    fila = PaymentQueue(path=tmp_path / "queue.json")
    fila.add(
        create_intent(pagador, recebedor.node_id, 1500),
        pagador.public_key_bytes,
    )
    assert neighbor.read_text(encoding="utf-8") == "IMPORTANT USER NOTES\n"
    assert len(PaymentQueue(path=tmp_path / "queue.json")) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "queue.json", "queue.tmp",
    ]


def test_payment_queue_corrupt_file_never_crashes_construction(tmp_path):
    """A queue file nested tens of thousands deep, a scalar top
    level and an object top level each used to escape construction
    (RecursionError / TypeError); all are simply a corrupt queue,
    starting empty like every other unreadable file here."""
    for name, text in (
        ("deep", "[" * 20000 + "1" + "]" * 20000),
        ("scalar", "123"),
        ("object", '{"a": 1}'),
        ("entries", "[1, 2]"),
    ):
        path = tmp_path / f"{name}.json"
        path.write_text(text, encoding="utf-8")
        assert len(PaymentQueue(path=path)) == 0, name
