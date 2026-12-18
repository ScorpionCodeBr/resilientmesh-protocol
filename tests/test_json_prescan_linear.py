"""The JSON pre-parse scans are linear, whatever a peer sends.

The depth and entry-cap scans in ``rmp/packet.py`` used to tokenize
with a regex whose string alternative is quadratic on an
unterminated string full of escaped quotes: the match fails at the
opening quote, the engine retries at every escaped quote after it,
and each retry rewalks the rest of the frame. Measured Dec/2026 on
the wire door, unauthenticated: a 17,032-byte frame cost about
1.3 seconds of CPU, a 33,032-byte one about 4.9 -- four times more
per doubling, so one frame at the 1,000,000-byte receiver cap would
have held a node for the better part of an hour before any
signature was checked. A closed string of the same size, or an
unterminated one that never trips the scans' fast paths, was
always milliseconds: the trigger is an unterminated string behind
enough commas/brackets to reach the exact scan.

The scans now walk the text once by hand (in or out of a string, an
unterminated string ends the scan). This suite pins both halves of
that fix: the hostile shapes finish fast at the full frame cap,
and on well-formed JSON the verdicts are exactly what an
independent oracle -- ``json.loads`` plus a recursive count of the
parsed value, never the scanner's own logic -- says they must be,
boundaries, structural-looking strings, escapes and all. Malformed
text stays best effort: the scans must return, and ``json.loads``
remains the judge of validity.
"""

import json
import random
import time

import pytest

from rmp.packet import Packet, json_nesting_too_deep, json_packet_entries_too_many

# SPEC section 2.2, spelled out: the test is the oracle.
DEPTH_CAP = 64
ENTRY_CAP = 1_024
FRAME_CAP = 1_000_000

# Generous on purpose: the linear scans do the 1 MB hostile frames
# below in well under a second of CPU even on a loaded machine
# (about 0.17 s measured under load, milliseconds unloaded), while
# the quadratic regex needed seconds for 33 KB. The bound exists to
# catch a return of superlinear cost, not to grade the machine.
CPU_BOUND_S = 2.0


def _cpu_seconds(fn):
    start = time.process_time()
    result = fn()
    return time.process_time() - start, result


# -- the hostile shapes, at the full frame cap -------------------------

_ESCAPED_QUOTES = '\\"' * 499_000  # never closes: every quote escaped


def _frame(prefix, body=_ESCAPED_QUOTES):
    return (prefix + '"' + body)[:FRAME_CAP]


HOSTILE = {
    # Commas past the entry fast path, then the unterminated string.
    "entries_trigger": _frame("{" + "," * 1_030),
    # Brackets past the depth cap before the string even starts.
    "depth_trigger": _frame("{" + "[" * 70),
    # Past the depth fast path but shallow, so the bracket walk
    # itself has to cross the whole unterminated string.
    "shallow_depth_trigger": _frame(("[" * 32 + "]" * 32) * 2),
    # Escapes but no quote at all after the opening one.
    "no_quote_escapes": _frame("{" + "," * 1_030, "\\n" * 499_000),
    # Long backslash runs before escaped quotes, over and over.
    "backslash_runs": _frame("{" + "," * 1_030, ("\\" * 999 + '"') * 999),
    # A closed string of escaped quotes is honest-shaped and was
    # always fast; it must stay that way.
    "closed_escaped_quotes": "{" + "," * 1_030 + '"' + '\\"' * 200_000 + '"}',
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_frames_finish_fast(name):
    text = HOSTILE[name]
    for scan in (json_packet_entries_too_many, json_nesting_too_deep):
        elapsed, verdict = _cpu_seconds(lambda: scan(text))
        assert isinstance(verdict, bool)
        assert elapsed < CPU_BOUND_S, f"{name}/{scan.__name__}: {elapsed:.2f}s CPU"


def test_hostile_verdicts_and_the_wire_door():
    # 70 open brackets really are too deep, string or no string.
    assert json_nesting_too_deep(HOSTILE["depth_trigger"]) is True
    # Commas with nothing between them are not entries; the frame is
    # malformed, and json.loads -- not the scan -- says so, fast.
    assert json_packet_entries_too_many(HOSTILE["entries_trigger"]) is False
    for name in ("entries_trigger", "depth_trigger", "no_quote_escapes"):
        raw = HOSTILE[name].encode()
        start = time.process_time()
        with pytest.raises(ValueError):
            Packet.from_bytes(raw)
        assert time.process_time() - start < CPU_BOUND_S, name


def test_cost_grows_with_the_frame_not_its_square():
    # The old regex quadrupled per doubling (seconds at 33 KB); a
    # 30x larger frame than that must still cost less than the old
    # 33 KB one did, with room to spare.
    small = _frame("{" + "," * 1_030, '\\"' * 16_000)
    elapsed, _ = _cpu_seconds(lambda: json_packet_entries_too_many(small))
    assert elapsed < 0.5
    elapsed, _ = _cpu_seconds(
        lambda: json_packet_entries_too_many(HOSTILE["entries_trigger"])
    )
    assert elapsed < CPU_BOUND_S


# -- equivalence on well-formed JSON, against an independent oracle ---


def _oracle_too_deep(value, level=0):
    # The top value is level 0, an array item or object value is its
    # container's level + 1, an object key is not a value.
    if level > DEPTH_CAP:
        return True
    if isinstance(value, dict):
        return any(_oracle_too_deep(v, level + 1) for v in value.values())
    if isinstance(value, list):
        return any(_oracle_too_deep(v, level + 1) for v in value)
    return False


def _oracle_entries(value):
    if isinstance(value, dict):
        return len(value) + sum(_oracle_entries(v) for v in value.values())
    if isinstance(value, list):
        return len(value) + sum(_oracle_entries(v) for v in value)
    return 0


# Brackets, commas, colons, quotes, backslashes, controls, accents:
# inside a string, none of it is structure. The long ones also drag
# the text past both fast paths, so the exact scans really run.
_NASTY = [
    '[{"a":1},]]]', 'quote " and backslash \\ and both \\"', "ends in \\",
    "\\\\\\\\", 'tab\tnewline\n', "ação — ünïcode ☃", "," * 3_000,
    "[" * 500 + "{" * 500, '\\"' * 200, "", " ", "null", "123", "true",
]


def _nest(depth, leaf, kind="array"):
    value = leaf
    for i in range(depth):
        if kind == "object" or (kind == "mixed" and i % 2):
            value = {f"k{i}[]\"": value}
        else:
            value = [value]
    return value


def _corpus():
    values = []
    # The depth boundary from every side: empty containers, scalar
    # and string leaves, arrays, objects (a key is not a value),
    # mixed nesting, and a deep branch beside a shallow one.
    for depth in (60, 63, 64, 65, 66, 70):
        for kind in ("array", "object", "mixed"):
            values.append(_nest(depth, 1, kind))
            values.append(_nest(depth, [], kind))
            values.append(_nest(depth, _NASTY[0], kind))
    values.append([_nest(64, 1), _nest(3, "x")])
    values.append({"deep": _nest(65, None), "wide": list(range(50))})
    # Shallow but far past the bracket fast path, and the entry
    # boundary in several shapes (totals, not one container).
    values.append([[i] for i in range(200)])
    values.append({f"id{i}": {"ttl": 5, "text": _NASTY[i % len(_NASTY)]}
                   for i in range(120)})
    for n in (1_000, 1_023, 1_024, 1_025, 1_100):
        values.append(list(range(n)))
        values.append({"a": list(range(n - 1))})
        values.append([[]] * n)
        values.append([{}] * n)
    values.append([list(range(511)), list(range(511))])
    values.append([list(range(511)), list(range(512))])
    # Structural-looking strings and keys, at scan-triggering size.
    values.append({"text": _NASTY[6] + _NASTY[7], "n": 1})
    values.append({_NASTY[0]: _NASTY[8], _NASTY[1]: [_NASTY[6]]})
    values.append([_NASTY] * 90)
    values.append({"a": _NASTY[7], "b": list(range(1_030))})
    # Scalars of every spelling, empty containers, bare values.
    values += [1, "x", None, True, [], {}, [True, False, None, -0.5e10,
               12345678901234567890, 0.1, -1], {"": {"": []}}]
    # Seeded random structures, some wide enough to cross the caps.
    rng = random.Random(20261218)

    def build(depth, width):
        if depth == 0 or rng.random() < 0.3:
            return rng.choice([1, -2.5, None, True] + _NASTY[:6])
        if rng.random() < 0.5:
            return [build(depth - 1, width) for _ in range(rng.randint(0, width))]
        return {f"k{i},{rng.choice(_NASTY[:3])}": build(depth - 1, width)
                for i in range(rng.randint(0, width))}

    for depth, width in ((4, 6), (6, 4), (3, 40), (8, 3), (2, 200)):
        values.extend(build(depth, width) for _ in range(6))
    texts = []
    for value in values:
        texts.append(json.dumps(value))                       # \u escapes
        texts.append(json.dumps(value, ensure_ascii=False))   # raw unicode
    texts.append(json.dumps(values[10], indent=2))           # whitespace
    texts.append(json.dumps({"a": list(range(1_030))}, indent=1))
    texts.append("  \n\t " + json.dumps(_nest(65, 1)) + " \n ")
    return texts


@pytest.mark.parametrize("text", _corpus())
def test_verdicts_match_the_parsed_value(text):
    value = json.loads(text)  # well-formed by construction
    assert json_nesting_too_deep(text) is _oracle_too_deep(value)
    assert json_packet_entries_too_many(text) is (
        _oracle_entries(value) > ENTRY_CAP
    )


def test_a_repeated_key_is_still_an_entry_in_the_text():
    # json.loads collapses repeated keys, so the oracle above cannot
    # speak here; the SPEC counting can: a repeated key is an entry
    # in the text (and malformed at the wire door either way).
    at_cap = "{" + ",".join(['"a":0'] * ENTRY_CAP) + "}"
    past_cap = "{" + ",".join(['"a":0'] * (ENTRY_CAP + 1)) + "}"
    assert json_packet_entries_too_many(at_cap) is False
    assert json_packet_entries_too_many(past_cap) is True


# -- malformed text: return, never hang or crash -----------------------

MALFORMED = [
    "", " ", '"', '"\\', '"abc', '{"a":"unterminated', "[" * 100,
    "]" * 100, "{" + "," * 2_000, '"\\\\', '"\\"', "[1,2", '{"a" 1}',
    "[[[[\"\\\\\\\"", "\x00\x01[\"", "[" * 70 + '"', "{,}" * 600,
    '"' + "\\" * 10_001, "[" + "1," * 600 + '"unterminated',
]


@pytest.mark.parametrize("text", MALFORMED)
def test_malformed_text_never_hangs_or_crashes(text):
    for scan in (json_packet_entries_too_many, json_nesting_too_deep):
        elapsed, verdict = _cpu_seconds(lambda: scan(text))
        assert isinstance(verdict, bool)
        assert elapsed < CPU_BOUND_S
