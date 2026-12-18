"""Payment queue file entry caps (SPEC section 8).

The persisted queue exists only in the Python reference. Beside
the byte load cap (tests/test_payment_queue_budget.py), the file
may carry at most 4 * max_intents + 512 top-level list items and
40 * max_intents + 65,536 container entries in total -- ten
entries per honest intent (nine object members plus its list
item), four times the configured count, plus slack. The rules
pinned here: exactly at a cap loads, one entry past it the file
is refused intact (empty in memory, no quarantine, bytes
untouched after load and after a later save attempt, never
trimmed or salvaged in part); an honest queue over the budget
but within the multiples still loads whole; string content is
not structure; and the byte cap is still judged first.

Expected counts below are worked out by hand from the declared
numbers and the shapes built, not by re-deriving them from the
implementation.
"""

import json

import pytest

from rmp.identity import Identity
from rmp.payment import (
    PaymentQueue,
    create_intent,
    payment_queue_file_top_entry_cap,
    payment_queue_file_total_entry_cap,
)


def _pair():
    return Identity.generate("ana"), Identity.generate("bia")


def _intent(payer, payee, cents=1500, memo=""):
    return create_intent(payer, payee.node_id, cents, "BRL", memo)


def test_entry_cap_declared_numbers():
    # Oracle: the numbers declared for SPEC section 8. Default
    # queue of 10,000: 40,512 items, 465,536 entries in total. A
    # queue of 2: 520 items, 65,616 entries. A queue of 1: 516
    # items, 65,576 entries.
    assert payment_queue_file_top_entry_cap(10_000) == 40_512
    assert payment_queue_file_total_entry_cap(10_000) == 465_536
    assert payment_queue_file_top_entry_cap(2) == 520
    assert payment_queue_file_total_entry_cap(2) == 65_616
    assert payment_queue_file_top_entry_cap(1) == 516
    assert payment_queue_file_total_entry_cap(1) == 65_576
    queue = PaymentQueue()
    assert queue.file_top_entry_cap == 40_512
    assert queue.file_total_entry_cap == 465_536
    small = PaymentQueue(max_intents=2)
    assert small.file_top_entry_cap == 520
    assert small.file_total_entry_cap == 65_616


def test_honest_file_loads_identically(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    intents = [
        _intent(payer, payee, 100 + n, "memo " + "," * n) for n in range(7)
    ]
    path.write_text(
        json.dumps([i.to_dict() for i in intents]), encoding="utf-8"
    )
    queue = PaymentQueue(path=path, max_intents=2)
    # Over the count budget, well within the multiples: whole,
    # in file order, same intents and same charged bytes (the
    # JSON the file writes per intent, summed by hand here).
    assert [i.intent_id for i in queue.list_pending()] == [
        i.intent_id for i in intents
    ]
    assert [i.to_dict() for i in queue.list_pending()] == [
        i.to_dict() for i in intents
    ]
    assert queue.queued_bytes == sum(
        len(json.dumps(i.to_dict()).encode("utf-8")) for i in intents
    )
    assert queue.last_load_error is None
    assert queue.quarantined_path is None


def test_top_cap_exactly_loads_and_one_past_is_refused_intact(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    # A queue of 2 allows 520 items. 520 honest intents -- far
    # over the budget, exactly at the cap -- load whole.
    intents = [_intent(payer, payee, 100 + n) for n in range(521)]
    path.write_text(
        json.dumps([i.to_dict() for i in intents[:520]]), encoding="utf-8"
    )
    queue = PaymentQueue(path=path, max_intents=2)
    assert len(queue) == 520
    assert queue.last_load_error is None
    # And it is a working queue, not a frozen one.
    assert queue.mark_settled(intents[0].intent_id) is True
    assert len(PaymentQueue(path=path, max_intents=2)) == 519

    # One item past the cap: refused intact, never trimmed to
    # 520 and never salvaged in part.
    path.write_text(
        json.dumps([i.to_dict() for i in intents]), encoding="utf-8"
    )
    before = path.read_bytes()
    refused = PaymentQueue(path=path, max_intents=2)
    assert len(refused) == 0
    assert refused.queued_bytes == 0
    assert refused.quarantined_path is None
    assert "521 top-level entries" in refused.last_load_error
    assert "520-entry top-level entry load cap" in refused.last_load_error
    assert path.read_bytes() == before
    # A later mutation that would have to save raises instead of
    # overwriting the refused promises, and is undone in memory.
    with pytest.raises(OSError, match="top-level entry load cap"):
        refused.add(_intent(payer, payee, 999), payer.public_key_bytes)
    assert len(refused) == 0
    assert path.read_bytes() == before
    # The declared break's way back: raising max_intents loads
    # the same file whole, every promise in order.
    restored = PaymentQueue(path=path, max_intents=1000)
    assert [i.intent_id for i in restored.list_pending()] == [
        i.intent_id for i in intents
    ]
    assert restored.last_load_error is None


def test_total_cap_exactly_loads_and_one_past_is_refused_intact(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    genuine = _intent(payer, payee, 1500, "bread")
    # A queue of 2 allows 65,616 container entries in total. By
    # hand: the genuine intent is 10 (nine members plus its list
    # item), the nested list is 1 more item, so 65,605 tiny items
    # inside it land exactly on the cap. The nested entry is not
    # an intent and is dropped alone; the promise loads.
    path.write_text(
        json.dumps([genuine.to_dict(), [0] * 65_605]), encoding="utf-8"
    )
    queue = PaymentQueue(path=path, max_intents=2)
    assert [i.intent_id for i in queue.list_pending()] == [genuine.intent_id]
    assert queue.last_load_error is None
    assert queue.quarantined_path is None

    # One tiny item more is one entry past the cap: the whole
    # file is refused intact -- the genuine promise inside is
    # not salvaged by trimming, and the file is not quarantined.
    path.write_text(
        json.dumps([genuine.to_dict(), [0] * 65_606]), encoding="utf-8"
    )
    before = path.read_bytes()
    refused = PaymentQueue(path=path, max_intents=2)
    assert len(refused) == 0
    assert refused.quarantined_path is None
    # The scan stops at the crossing entry, so the refusal names
    # the cap without inventing the total it never finished
    # counting (65,617).
    assert "more than 65616 container entries" in refused.last_load_error
    assert "65617" not in refused.last_load_error
    assert path.read_bytes() == before
    with pytest.raises(OSError, match="total entry load cap"):
        refused.add(_intent(payer, payee, 999), payer.public_key_bytes)
    assert len(refused) == 0
    assert path.read_bytes() == before
    # Raising max_intents raises the total cap with it: the same
    # file loads, promise kept, non-intent dropped alone.
    restored = PaymentQueue(path=path, max_intents=1000)
    assert [i.intent_id for i in restored.list_pending()] == [
        genuine.intent_id
    ]


def test_tiny_top_level_items_past_the_total_cap_are_refused(tmp_path):
    # The hostile shape the caps exist for, at small scale: a
    # queue of 2, a flat list of 65,617 zeros -- past the total
    # cap before any parse, refused intact rather than parsed
    # and dropped item by item.
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    path.write_text(json.dumps([0] * 65_617), encoding="utf-8")
    before = path.read_bytes()
    queue = PaymentQueue(path=path, max_intents=2)
    assert len(queue) == 0
    assert queue.quarantined_path is None
    assert "total entry load cap" in queue.last_load_error
    with pytest.raises(OSError, match="total entry load cap"):
        queue.add(_intent(payer, payee), payer.public_key_bytes)
    assert path.read_bytes() == before


def test_string_content_is_not_structure(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    # A memo full of commas and brackets inflates the C-speed
    # bound far past a queue-of-1 total cap (65,576), but the
    # file carries ten entries: the exact scan clears it and the
    # promise loads, memo byte for byte. (No creation-side bound
    # ever measured a received intent's memo; the file is built
    # by hand for that reason.)
    entry = _intent(payer, payee, 1500).to_dict()
    entry["memo"] = ",[{:" * 30_000
    path.write_text(json.dumps([entry]), encoding="utf-8")
    queue = PaymentQueue(path=path, max_intents=1)
    assert len(queue) == 1
    assert queue.list_pending()[0].memo == ",[{:" * 30_000
    assert queue.last_load_error is None


def test_byte_cap_is_judged_first(tmp_path):
    # Past both caps, the stat byte cap speaks: the file is
    # never even read, so no entry verdict is claimed. A byte
    # budget of 1,000 caps the file at 69,536 bytes.
    path = tmp_path / "queue.json"
    path.write_text(json.dumps([0] * 100_000), encoding="utf-8")
    before = path.read_bytes()
    queue = PaymentQueue(path=path, max_intents=2, max_bytes=1000)
    assert len(queue) == 0
    assert queue.quarantined_path is None
    assert "69536-byte load cap" in queue.last_load_error
    assert "entry load cap" not in queue.last_load_error
    assert path.read_bytes() == before


def test_malformed_within_caps_quarantined_past_them_refused(tmp_path):
    # Precedence, as in the packet store: malformed within the
    # caps is corrupt and quarantined with its evidence; a file
    # both past an entry cap and malformed is refused intact,
    # exactly as a file past the byte cap already was.
    broken = tmp_path / "broken.json"
    broken.write_text("[1, 2, ", encoding="utf-8")
    queue = PaymentQueue(path=broken, max_intents=2)
    assert queue.quarantined_path is not None
    assert not broken.exists()

    hostile = tmp_path / "hostile.json"
    text = "[" + "0," * 65_617 + "not json"
    hostile.write_text(text, encoding="utf-8")
    queue = PaymentQueue(path=hostile, max_intents=2)
    assert len(queue) == 0
    assert queue.quarantined_path is None
    assert "total entry load cap" in queue.last_load_error
    assert hostile.read_text(encoding="utf-8") == text


def test_extra_fields_within_the_slack_still_load(tmp_path):
    payer, payee = _pair()
    path = tmp_path / "queue.json"
    # A hand-edited entry carrying extra fields was always kept
    # as the nine intent fields; the total cap's slack keeps
    # that true well past an honest intent's ten entries.
    entry = _intent(payer, payee, 1500, "bread").to_dict()
    entry["notes"] = list(range(1000))
    entry["extra"] = {f"k{n}": n for n in range(1000)}
    path.write_text(json.dumps([entry]), encoding="utf-8")
    queue = PaymentQueue(path=path, max_intents=2)
    assert len(queue) == 1
    assert queue.list_pending()[0].amount == 1500
    assert "notes" not in queue.list_pending()[0].to_dict()
    assert queue.last_load_error is None
