"""Hand-oracle equivalence cases for the bounded named-destination
split in ``rmp.cli``.

``_split_named_dest`` used to try every word prefix of a message
against every neighbor, refolding each candidate once per neighbor:
a long ``/msg`` cost seconds even when no name present had more
than a few words. It now indexes the neighbors' name forms once
and tries only the prefix lengths the spaces in those forms admit.

These tests pin the outcomes that bound must not change. They use
expected values worked out by hand -- never the old algorithm, and
never a clock: a timing assert on a shared machine would be flaky,
so the speed itself is measured in the maintenance round that
landed the fix, while the structural cases below (a long message,
many neighbors, a name longer than any beacon carries, and the
Unicode forms a word-count or character-length bound would have
broken) keep the bound honest.
"""

from types import SimpleNamespace

from rmp.cli import _location_tail_ok, _pay_tail_ok, _split_named_dest

ANA = "a" * 64
ANA_MARIA = "b" * 64
OTHER = "c" * 64
FOURTH = "d" * 64


def _node(*neighbors):
    infos = [
        SimpleNamespace(node_id=node_id, name=name)
        for node_id, name in neighbors
    ]
    return SimpleNamespace(neighbor_infos=lambda: list(infos))


def _msg_tail(remainder):
    return bool(remainder)


def test_long_message_still_finds_the_short_name_at_its_front():
    # The shape that was quadratic: many neighbors, a long message.
    # The match, the remainder, and a long non-match are unchanged.
    neighbors = [
        (f"{index:064x}", f"Neighbor {index:02d} Silva")
        for index in range(64)
    ]
    node = _node(*neighbors)
    tail = " ".join(f"word{index:03d}" for index in range(398))
    assert _split_named_dest(
        node, f"Neighbor 63 Silva {tail}", _msg_tail
    ) == (f"{63:064x}", tail, True)
    no_match = " ".join(f"word{index:03d}" for index in range(401))
    assert _split_named_dest(node, no_match, _msg_tail) == (
        None, no_match, False)
    assert _split_named_dest(node, no_match, lambda r: True) == (
        None, no_match, False)


def test_name_longer_than_a_beacon_carries_still_matches():
    # Beacon names are capped at 32 characters on the wire, but the
    # split bounds itself by the names actually present, so a
    # longer name handed in by any other path still resolves --
    # including as the whole input, with an always-true tail
    # (the /block shape), and refused as a bare /msg with no text.
    name = "One Two Three Four Five Six Seven Eight Nine Ten"
    assert len(name) > 32
    node = _node((ANA, "One Two"), (OTHER, name))
    assert _split_named_dest(node, f"{name} hello", _msg_tail) == (
        OTHER, "hello", True)
    assert _split_named_dest(node, name, lambda r: True) == (
        OTHER, "", True)
    # No text after the longest name, and the shorter prefix name's
    # remainder is not a name match either way: "One Two" does
    # match, with the rest of the long name as its text.
    assert _split_named_dest(node, name, _msg_tail) == (
        ANA, "Three Four Five Six Seven Eight Nine Ten", True)


def test_longest_prefix_wins_and_ambiguity_never_falls_back(capsys):
    node = _node(
        (ANA, "Ana"), (ANA_MARIA, "Ana Maria"),
        (OTHER, "Ana Maria Silva"))
    assert _split_named_dest(
        node, "Ana Maria Silva hello", _msg_tail
    ) == (OTHER, "hello", True)
    assert _split_named_dest(
        node, "Ana Maria hello", _msg_tail
    ) == (ANA_MARIA, "hello", True)
    # Two neighbors with the longest matching name: refused, never
    # quietly delivered to the shorter unique name.
    twins = _node(
        (ANA_MARIA, "Ana Maria"), (OTHER, "Ana Maria Silva"),
        (FOURTH, "Ana Maria Silva"))
    assert _split_named_dest(
        twins, "Ana Maria Silva hello", _msg_tail
    ) == (None, "hello", True)
    assert "ambiguous: 'Ana Maria Silva' matches 2" in (
        capsys.readouterr().out)


def test_tail_predicate_still_decides_between_overlapping_names():
    # The longest name wins only when what follows parses as the
    # command's arguments; otherwise the shorter name whose tail
    # parses is the match, and when no tail parses nothing matches.
    node = _node((ANA_MARIA, "Ana Maria"), (OTHER, "Ana Maria 100"))
    assert _split_named_dest(
        node, "Ana Maria 100 BRL lunch", _pay_tail_ok
    ) == (ANA_MARIA, "100 BRL lunch", True)
    assert _split_named_dest(
        node, "Ana Maria lunch BRL", _pay_tail_ok
    ) == (None, "Ana Maria lunch BRL", False)
    located = _node((ANA_MARIA, "Ana Maria"))
    assert _split_named_dest(
        located, "Ana Maria -15.79 -47.88 shelter", _location_tail_ok
    ) == (ANA_MARIA, "-15.79 -47.88 shelter", True)
    assert _split_named_dest(
        located, "Ana Maria north shelter", _location_tail_ok
    ) == (None, "Ana Maria north shelter", False)


def test_tier_precedence_exact_then_case_then_accents(capsys):
    # An exact name wins over a merely folded one at the same
    # prefix, a case-folded name wins over an accent-folded one,
    # and a folded form matching two neighbors is ambiguous.
    accented, plain = "e" * 64, "f" * 64
    node = _node((accented, "João Silva"), (plain, "joao silva"))
    assert _split_named_dest(node, "joao silva oi", _msg_tail) == (
        plain, "oi", True)
    assert _split_named_dest(node, "JOAO SILVA oi", _msg_tail) == (
        plain, "oi", True)
    assert _split_named_dest(node, "João Silva oi", _msg_tail) == (
        accented, "oi", True)
    folded_twins = _node((accented, "João Silva"), (plain, "Joao Silvá"))
    assert _split_named_dest(
        folded_twins, "joao silva oi", _msg_tail
    ) == (None, "oi", True)
    assert "ambiguous" in capsys.readouterr().out
    # Case folding that changes length still matches.
    street = _node((OTHER, "Straße West"))
    assert _split_named_dest(street, "STRASSE WEST oi", _msg_tail) == (
        OTHER, "oi", True)


def test_folds_that_create_spaces_or_delete_tokens_still_match():
    # Why the bound counts spaces in the folded forms instead of
    # words or characters: the accent fold turns a diaeresis into
    # a space, so the two-word name "A¨ B" folds to "a  b" and a
    # three-word candidate whose middle token is a lone combining
    # mark folds to the same string; and combining marks fold away
    # however many are typed, so no character-length cap is safe.
    node = _node((OTHER, "A¨ B"))
    assert _split_named_dest(node, "A \u0301 B hello", _msg_tail) == (
        OTHER, "hello", True)
    named = _node((ANA_MARIA, "Ana Maria"))
    typed = "Ana" + "\u0301" * 200 + " Maria hello"
    assert _split_named_dest(named, typed, _msg_tail) == (
        ANA_MARIA, "hello", True)


def test_whitespace_is_normalized_the_same_way():
    # Irregular whitespace in the stored name and in the typed line
    # collapses for the name; the remainder keeps its inner spacing
    # and loses only its outer whitespace.
    node = _node((ANA_MARIA, "  Ana\t  Maria  "))
    assert _split_named_dest(
        node, "Ana\t   Maria   hello   world  ", _msg_tail
    ) == (ANA_MARIA, "hello   world", True)
    non_breaking = _node((ANA_MARIA, "Ana\xa0Maria"))
    assert _split_named_dest(
        non_breaking, "Ana Maria hello", _msg_tail
    ) == (ANA_MARIA, "hello", True)


def test_no_multiword_name_leaves_the_single_token_to_the_caller():
    # One-word, empty, blank, and missing names never match here,
    # however long the message; neither does an empty neighbor
    # table or a single typed word.
    node = _node(
        (ANA, "Ana"), (OTHER, ""), (FOURTH, "   "), ("e" * 64, None))
    assert _split_named_dest(node, "Ana hello shelter", _msg_tail) == (
        None, "Ana hello shelter", False)
    assert _split_named_dest(_node(), "Ana Maria hello", _msg_tail) == (
        None, "Ana Maria hello", False)
    named = _node((ANA_MARIA, "Ana Maria"))
    assert _split_named_dest(named, "Ana", _msg_tail) == (
        None, "Ana", False)
    assert _split_named_dest(named, "Ana Maria", _msg_tail) == (
        None, "Ana Maria", False)
    assert _split_named_dest(named, "Ana Maria", lambda r: True) == (
        ANA_MARIA, "", True)
