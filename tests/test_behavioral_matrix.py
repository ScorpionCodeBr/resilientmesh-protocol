"""The behavioral conformance matrix stays fully proven.

scripts/behavioral_matrix.py pins each named node-behavior case to
the test proving it in each of the four implementations. This test
fails if any cell loses its evidence (test deleted/renamed), so the
parity claim in docs/INTEROP.md cannot silently shrink.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "behavioral_matrix", ROOT / "scripts" / "behavioral_matrix.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_behavioral_case_proven_in_all_four_implementations():
    matrix = _load()
    assert len(matrix.CASES) >= 20
    assert matrix.check() == []


def test_matrix_covers_the_four_implementations():
    matrix = _load()
    for case, cells in matrix.CASES.items():
        assert set(cells) == set(matrix.IMPLS), case
