"""The v1.0 conformance audit script (scripts/conformance_audit.py).

The heavy part — running all four implementations' suites — is the
script's job, not this suite's. What is pinned here is the static
half: the document/tree checks pass on the real tree, and they
actually fail when a freeze claim rots (a stale phrase comes back, a
marker goes undocumented), so the audit cannot quietly become a
rubber stamp.
"""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "conformance_audit", ROOT / "scripts/conformance_audit.py")
audit = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = audit  # dataclasses resolve via sys.modules
_spec.loader.exec_module(audit)


def test_static_checks_pass_on_the_real_tree():
    checks = audit.static_checks(ROOT)
    assert checks, "audit must check something"
    failures = [c for c in checks if c.status != "PASS"]
    assert not failures, failures


def _mini_tree(tmp_path):
    """Smallest tree the static checks can judge."""
    (tmp_path / "docs").mkdir()
    (tmp_path / "android/core/src/test/resources").mkdir(parents=True)
    (tmp_path / "android").mkdir(exist_ok=True)
    vectors = {section: [] for section in audit.EXPECTED_SECTIONS}
    vectors["version"] = 1
    (tmp_path / "android/core/src/test/resources/vectors.json").write_text(
        json.dumps(vectors), encoding="utf-8")
    (tmp_path / "docs/SPEC.md").write_text(
        "v1.0 freeze candidate\n"
        "## 14. Conformance, freeze and adoption (v1.0)\n"
        "14.1 Implementation matrix\n14.2 What conformance means\n"
        "14.3 Freeze rules\n14.4 Post-v1.0 limits\n14.5 Adoption notes\n"
        + " ".join(audit.MARKERS)
        + "\nnever run on a phone; post-v1.0\n", encoding="utf-8")
    (tmp_path / "docs/INTEROP.md").write_text(
        " ".join(f"`{s}`" for s in audit.EXPECTED_SECTIONS),
        encoding="utf-8")
    (tmp_path / "android/BUILD.md").write_text("build notes\n",
                                               encoding="utf-8")
    return tmp_path


def test_static_checks_pass_on_a_clean_tree(tmp_path):
    checks = audit.static_checks(_mini_tree(tmp_path))
    assert all(c.status == "PASS" for c in checks), checks


def test_stale_phrase_fails_the_audit(tmp_path):
    root = _mini_tree(tmp_path)
    spec = root / "docs/SPEC.md"
    spec.write_text(spec.read_text(encoding="utf-8")
                    + "\nthe app never compiled here\n", encoding="utf-8")
    checks = {c.name: c for c in audit.static_checks(root)}
    assert checks["no stale status phrasing"].status == "FAIL"


def test_undocumented_marker_fails_the_audit(tmp_path):
    root = _mini_tree(tmp_path)
    spec = root / "docs/SPEC.md"
    spec.write_text(spec.read_text(encoding="utf-8").replace(
        "RMP-ROUTE", "ROUTE"), encoding="utf-8")
    checks = {c.name: c for c in audit.static_checks(root)}
    assert checks["every frame marker documented in SPEC"].status == "FAIL"


def test_missing_vector_section_fails_the_audit(tmp_path):
    root = _mini_tree(tmp_path)
    path = root / "android/core/src/test/resources/vectors.json"
    vectors = json.loads(path.read_text(encoding="utf-8"))
    del vectors["route_updates"]
    path.write_text(json.dumps(vectors), encoding="utf-8")
    checks = {c.name: c for c in audit.static_checks(root)}
    assert checks["vectors file sections"].status == "FAIL"


def test_summary_extracts_the_count_line():
    assert "44 checks passed" in audit._summary("ok 1\n44 checks passed\n")
    assert "16 passed" in audit._summary("....\n16 passed in 0.35s\n")
    assert audit._summary("") == "(no output)"
    cargo = ("test result: ok. 54 passed; 0 failed; finished in 1s\n"
             "test result: ok. 0 passed; 0 failed; finished in 0s\n")
    assert audit._summary(cargo) == (
        "cargo test: 54 passed, 0 failed across 2 test binaries")
