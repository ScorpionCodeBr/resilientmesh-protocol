"""Payment queue budget, load cap and quarantine (SPEC section 8).

The persisted queue exists only in the Python reference. The rules
pinned here: a full queue refuses the new intent and never evicts
a signed promise already held; the file has a declared load cap
refused by stat, untouched; a legacy queue over the budget but
within the cap loads whole; corrupt content is quarantined with
its evidence; one malformed entry is dropped alone; and with a
path, True means persisted.
"""

import json
import time

import pytest

from rmp.identity import Identity
from rmp.payment import (
    PaymentIntent,
    PaymentQueue,
    create_intent,
    payment_queue_file_load_cap_bytes,
)


def _pair():
    return Identity.generate("ana"), Identity.generate("bia")


def _intent(payer, payee, cents=1500, memo=""):
    return create_intent(payer, payee.node_id, cents, "BRL", memo)


def test_load_cap_formula_and_defaults():
    # Oracle: the numbers declared in SPEC section 8.
    assert payment_queue_file_load_cap_bytes(8_000_000) == 32_065_536
    queue = PaymentQueue()
    assert queue.max_intents == 10_000
    assert queue.max_bytes == 8_000_000
    assert queue.file_load_cap_bytes == 32_065_536
    with pytest.raises(ValueError):
        PaymentQueue(max_intents=0)
    with pytest.raises(ValueError):
        PaymentQueue(max_bytes=0)


def test_full_queue_refuses_and_never_evicts_a_promise():
    payer, payee = _pair()
    queue = PaymentQueue(max_intents=2)
    first, second, third = (_intent(payer, payee, n) for n in (100, 200, 300))
    assert queue.add(first, payer.public_key_bytes) is True
    assert queue.add(second, payer.public_key_bytes) is True
    assert queue.add(third, payer.public_key_bytes) is False
    assert queue.refused_full == 1
    # What was held is still held, first included: refusing, not
    # evicting the oldest as the packet store does with mail.
    assert {i.intent_id for i in queue.list_pending()} == {
        first.intent_id, second.intent_id,
    }
    # A duplicate or an invalid intent is not a full refusal.
    assert queue.add(first, payer.public_key_bytes) is False
    tampered = _intent(payer, payee, 400)
    tampered.amount = 999999
    assert queue.add(tampered, payer.public_key_bytes) is False
    assert queue.refused_full == 1
    # Settling frees the room and the refused intent fits after all.
    assert queue.mark_settled(first.intent_id) is True
    assert queue.add(third, payer.public_key_bytes) is True


def test_byte_budget_exact_boundary_and_oversized_single():
    payer, payee = _pair()
    intent = _intent(payer, payee, 1500, "bread")
    # The bytes the file itself writes for this intent.
    written = len(json.dumps(intent.to_dict()).encode("utf-8"))
    exact = PaymentQueue(max_bytes=written)
    assert exact.add(intent, payer.public_key_bytes) is True
    assert exact.queued_bytes == written
    assert exact.add(_intent(payer, payee, 100),
                     payer.public_key_bytes) is False
    assert exact.refused_full == 1
    # One intent larger than the whole budget is refused, with no
    # "newest kept alone" exception to evict promises for it.
    tiny = PaymentQueue(max_bytes=written - 1)
    assert tiny.add(intent, payer.public_key_bytes) is False
    assert len(tiny) == 0
    assert tiny.refused_full == 1


def test_expired_intents_do_not_hold_the_room():
    payer, payee = _pair()
    queue = PaymentQueue(max_intents=1)
    brief = create_intent(payer, payee.node_id, 100, "BRL", "",
                          valid_days=0.2 / 86400)
    assert queue.add(brief, payer.public_key_bytes) is True
    time.sleep(0.35)
    assert queue.add(_intent(payer, payee, 200),
                     payer.public_key_bytes) is True
    assert [i.amount for i in queue.list_pending()] == [200]


def test_malformed_intents_never_enter():
    payer, payee = _pair()
    queue = PaymentQueue()
    floating = PaymentIntent(
        intent_id="a" * 32, payer=payer.node_id, payee=payee.node_id,
        amount=1500.5, currency="BRL",
    )
    floating.sign(payer)  # genuinely signed, still not cents
    assert queue.add(floating, payer.public_key_bytes) is False
    unsigned = PaymentIntent(
        intent_id="b" * 32, payer=payer.node_id, payee=payee.node_id,
        amount=1500, currency="BRL",
    )
    assert queue.add(unsigned, payer.public_key_bytes) is False
    assert len(queue) == 0


def test_round_trip_keeps_what_the_software_wrote(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    queue = PaymentQueue(path=path)
    intent = _intent(payer, payee, 1500, "ç" * 500)  # maximum memo
    assert queue.add(intent, payer.public_key_bytes) is True
    reloaded = PaymentQueue(path=path)
    assert len(reloaded) == 1
    held = reloaded.list_pending()[0]
    assert held.to_dict() == intent.to_dict()
    assert reloaded.queued_bytes == queue.queued_bytes
    assert reloaded.last_load_error is None


def test_file_past_the_load_cap_is_refused_untouched(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    text = json.dumps([_intent(payer, payee).to_dict()])
    cap = payment_queue_file_load_cap_bytes(1000)
    # Exactly at the cap loads (trailing spaces are valid JSON).
    path.write_text(text + " " * (cap - len(text)), encoding="utf-8")
    assert len(PaymentQueue(path=path, max_bytes=1000)) == 1
    # One byte past it: not read, not quarantined, not overwritten.
    path.write_text(text + " " * (cap + 1 - len(text)), encoding="utf-8")
    before = path.read_bytes()
    queue = PaymentQueue(path=path, max_bytes=1000)
    assert len(queue) == 0
    assert queue.quarantined_path is None
    assert str(cap + 1) in queue.last_load_error
    assert str(cap) in queue.last_load_error
    with pytest.raises(OSError, match="load cap"):
        queue.add(_intent(payer, payee, 100), payer.public_key_bytes)
    assert len(queue) == 0  # the failed mutation was undone
    assert path.read_bytes() == before
    # Raising the budget is the operator's way back in.
    assert len(PaymentQueue(path=path, max_bytes=8_000_000)) == 1


def test_legacy_queue_over_budget_loads_whole(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    intents = [_intent(payer, payee, n) for n in (100, 200, 300)]
    path.write_text(json.dumps([i.to_dict() for i in intents]),
                    encoding="utf-8")
    queue = PaymentQueue(path=path, max_intents=2)
    assert len(queue) == 3  # no promise trimmed to fit a new budget
    assert queue.add(_intent(payer, payee, 400),
                     payer.public_key_bytes) is False
    assert queue.refused_full == 1
    assert queue.mark_settled(intents[0].intent_id) is True
    assert queue.add(_intent(payer, payee, 400),
                     payer.public_key_bytes) is False  # still at 2
    assert queue.mark_settled(intents[1].intent_id) is True
    assert queue.add(_intent(payer, payee, 400),
                     payer.public_key_bytes) is True


def test_one_malformed_entry_is_dropped_alone(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    good = [_intent(payer, payee, 100 + n).to_dict() for n in range(10)]
    base = _intent(payer, payee, 500).to_dict()
    bad = [
        dict(base, intent_id="f" * 32, amount="not-a-number"),
        dict(base, intent_id="e" * 32, expires_at="soon"),
        dict(base, intent_id="d" * 32, amount=True),
        dict(base, intent_id="c" * 32, signature=None),
        dict(base, intent_id="b" * 32, signature="!!!not-base64!!!"),
        dict(base, intent_id="a" * 32, expires_at=10 ** 400),
        dict(base, intent_id="9" * 32, amount=0),
        "not an entry",
        42,
    ]
    expired = dict(base, intent_id="8" * 32, expires_at=1.0)
    # A repeated intent_id keeps the first, as add refuses the later.
    duplicate = dict(good[0], amount=999999)
    path.write_text(
        json.dumps(good + bad + [expired, duplicate]), encoding="utf-8"
    )
    queue = PaymentQueue(path=path)
    assert len(queue) == 10  # before: one bad entry emptied the queue
    assert queue.quarantined_path is None
    held = {i.intent_id: i.amount for i in queue.list_pending()}
    assert held[good[0]["intent_id"]] == good[0]["amount"]


def test_corrupt_file_is_quarantined_with_its_evidence(tmp_path):
    payer, payee = _pair()
    for name, text in (
        ("broken", "{not json"),
        ("deep", "[" * 20000 + "1" + "]" * 20000),
        ("scalar", "123"),
        ("object", '{"a": 1}'),
        ("empty", ""),
    ):
        path = tmp_path / f"{name}.json"
        path.write_text(text, encoding="utf-8")
        queue = PaymentQueue(path=path)
        assert len(queue) == 0, name
        assert queue.quarantined_path is not None, name
        assert queue.quarantined_path.read_text(encoding="utf-8") == text
        assert not path.exists(), name
        assert queue.last_load_error, name
    # The queue works again at the same path, and a second
    # corruption never overwrites the first quarantine.
    path = tmp_path / "broken.json"
    queue = PaymentQueue(path=path)
    assert queue.add(_intent(payer, payee), payer.public_key_bytes) is True
    path.write_text("{broken again", encoding="utf-8")
    again = PaymentQueue(path=path)
    assert again.quarantined_path.name == "broken.json.corrupt.1"
    assert (tmp_path / "broken.json.corrupt").read_text(
        encoding="utf-8") == "{not json"


def test_non_utf8_is_quarantined_and_a_directory_is_not(tmp_path):
    path = tmp_path / "queue.json"
    path.write_bytes(b"\xff\xfe\x00binary")
    queue = PaymentQueue(path=path)
    assert queue.quarantined_path is not None
    assert queue.quarantined_path.read_bytes() == b"\xff\xfe\x00binary"
    directory = tmp_path / "a-directory"
    directory.mkdir()
    queue = PaymentQueue(path=directory)
    assert len(queue) == 0
    assert queue.quarantined_path is None
    assert directory.is_dir()  # never renamed aside
    assert queue.last_load_error


def test_pem_identity_file_is_refused_untouched(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    pem = "-----BEGIN EXAMPLE-----\nnot a queue\n"
    path.write_text(pem, encoding="utf-8")
    queue = PaymentQueue(path=path)
    assert len(queue) == 0
    assert queue.quarantined_path is None
    with pytest.raises(OSError, match="PEM"):
        queue.add(_intent(payer, payee), payer.public_key_bytes)
    assert path.read_text(encoding="utf-8") == pem


def test_failed_write_undoes_the_mutation(tmp_path, monkeypatch):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    queue = PaymentQueue(path=path)
    first = _intent(payer, payee, 100)
    assert queue.add(first, payer.public_key_bytes) is True
    held_bytes = queue.queued_bytes

    def refuse(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patched:
        patched.setattr("os.replace", refuse)
        with pytest.raises(OSError, match="disk full"):
            queue.add(_intent(payer, payee, 200), payer.public_key_bytes)
        with pytest.raises(OSError, match="disk full"):
            queue.mark_settled(first.intent_id)
    # Neither change survived in memory to be lost at restart, and
    # the file still holds exactly the first promise.
    assert [i.intent_id for i in queue.list_pending()] == [first.intent_id]
    assert queue.queued_bytes == held_bytes
    assert len(PaymentQueue(path=path)) == 1
