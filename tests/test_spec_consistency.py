"""Pin the v1.0 freeze-candidate claims in docs/SPEC.md (section 14).

The internal spec review corrected stale status claims that had rotted
silently (an app that "never compiled" long after it built, v0.1 limits
presented as current). These tests keep the freeze claims honest: every
frame marker the code emits is named in the SPEC, every conformance
vector section is documented in docs/INTEROP.md, and the known stale
phrasings cannot come back.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
INTEROP = (ROOT / "docs" / "INTEROP.md").read_text(encoding="utf-8")

MARKERS = [
    "RMP-FRAG",
    "RMP-ACK",
    "RMP-BEACON",
    "RMP-ROTATE",
    "RMP-REVOKE",
    "RMP-ROUTE",
]

STALE = [
    "never compiled here",
    "What v0.1 does NOT protect",
    "184 tests",
    "in progress, Dec/2026) — DoS defenses",
]


def test_spec_is_the_v1_freeze_candidate_with_section_14():
    assert "v1.0 freeze candidate" in SPEC
    assert "## 14. Conformance, freeze and adoption (v1.0)" in SPEC
    for heading in ("14.1 Implementation matrix", "14.2 What conformance means",
                    "14.3 Freeze rules", "14.4 Post-v1.0 limits",
                    "14.5 Adoption notes"):
        assert heading in SPEC


def test_every_frame_marker_is_documented_in_the_spec():
    for marker in MARKERS:
        assert marker in SPEC, marker


def test_every_vector_section_is_documented_in_interop():
    vectors = json.loads(
        (ROOT / "android/core/src/test/resources/vectors.json")
        .read_text(encoding="utf-8"))
    for section in vectors:
        if section in ("version", "generator"):
            continue
        assert f"`{section}`" in INTEROP, section


def test_stale_status_claims_do_not_come_back():
    for phrase in STALE:
        assert phrase not in SPEC, phrase
    # The honest hardware limit stays stated, not softened away.
    assert "never run on a phone" in SPEC
    assert "post-v1.0" in SPEC
