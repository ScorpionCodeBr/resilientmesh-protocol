#!/usr/bin/env python3
"""Final v1.0 conformance audit: all four implementations, one command.

SPEC section 14 defines conformance: decode every vector to the stated
fields, verify each signature for the right party only, re-encode
byte-identically, reject the malformed frames of section 2.2, and
follow the node rules of sections 4-6 for the scope claimed. Each
implementation already has a suite proving its part; this script runs
them together, checks that regenerating the vectors is a no-op (a
silent wire-format drift would show up as a diff), and checks the
freeze claims in the documents against the tree, so the audit result
is one table instead of four scattered claims.

    .venv/bin/python scripts/conformance_audit.py            # everything
    .venv/bin/python scripts/conformance_audit.py --static   # docs only
    .venv/bin/python scripts/conformance_audit.py --full-python

Exit code is 0 only when every check ran and passed. A check that
could not run (no Node, no Cargo, no local Android build script) is
reported as SKIP and makes the audit incomplete (exit 2), never a
silent pass; --allow-skip downgrades that to a warning for machines
that only carry some of the toolchains.

The Kotlin `:core` suite needs a JDK/Gradle setup. On the build
machine that is a local wrapper script; point RMP_BUILD_SCRIPT at an
equivalent `gradle :core:test` runner elsewhere. Nothing here touches
a radio: simulation and emulation results stay labeled as such.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "android/core/src/test/resources/vectors.json"

EXPECTED_SECTIONS = {
    "keys", "identity_pem_alice", "packets", "fragments", "acks",
    "beacons", "rotations", "revocations", "route_updates",
    "negative_cases",
}
MARKERS = ["RMP-FRAG", "RMP-ACK", "RMP-BEACON", "RMP-ROTATE",
           "RMP-REVOKE", "RMP-ROUTE"]
# Phrasings that were once true (or once a typo) and must not come back.
STALE_PHRASES = {
    "docs/SPEC.md": ["never compiled here", "What v0.1 does NOT protect",
                     "mesh demonstration (10 scenarios)"],
    "docs/INTEROP.md": ["reference portable reference"],
    "android/BUILD.md": ["~/.toolchain/"],
    # v1.0/Android status: the spec is frozen and BLE/Wi-Fi Direct exist
    # in the Android app (compile, never run on a phone); only LoRa is
    # simulated. Pre-freeze / pre-Android phrasings must not come back.
    "README.md": ["freeze candidate",
                  "BLE/Wi-Fi Direct/LoRa do not exist",
                  "BLE and Wi-Fi Direct are the remainder of v0.6"],
    "README.pt-BR.md": ["candidata a congelamento",
                        "BLE/Wi-Fi Direct/LoRa reais não existem",
                        "BLE e Wi-Fi Direct reais (Android) são o restante"],
}


@dataclass
class Check:
    name: str
    status: str  # PASS, FAIL or SKIP
    detail: str
    seconds: float = 0.0


def _read(root: Path, rel: str) -> str:
    path = root / rel
    return path.read_text(encoding="utf-8") if path.exists() else ""


def static_checks(root: Path = ROOT) -> list[Check]:
    """Document/tree consistency: no subprocesses, safe anywhere."""
    checks: list[Check] = []
    vectors_path = root / "android/core/src/test/resources/vectors.json"
    try:
        vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
        sections = set(vectors) - {"version", "generator"}
        missing = EXPECTED_SECTIONS - sections
        checks.append(Check(
            "vectors file sections",
            "PASS" if not missing else "FAIL",
            f"{len(sections)} sections"
            + (f"; missing {sorted(missing)}" if missing else "")))
    except Exception as exc:  # unreadable vectors fail the audit, loudly
        checks.append(Check("vectors file sections", "FAIL", repr(exc)))
        sections = set()

    spec = _read(root, "docs/SPEC.md")
    headings = ["## 14. Conformance, freeze and adoption (v1.0)",
                "14.1 Implementation matrix", "14.2 What conformance means",
                "14.3 Freeze rules", "14.4 Post-v1.0 limits",
                "14.5 Adoption notes"]
    absent = [h for h in headings if h not in spec]
    checks.append(Check(
        "SPEC section 14 frozen v1.0",
        "PASS" if not absent and "v1.0, frozen" in spec else "FAIL",
        "all headings present" if not absent else f"missing {absent}"))

    absent = [m for m in MARKERS if m not in spec]
    checks.append(Check(
        "every frame marker documented in SPEC",
        "PASS" if not absent else "FAIL",
        ", ".join(MARKERS) if not absent else f"missing {absent}"))

    interop = _read(root, "docs/INTEROP.md")
    absent = [s for s in sorted(sections) if f"`{s}`" not in interop]
    checks.append(Check(
        "every vector section documented in INTEROP",
        "PASS" if not absent else "FAIL",
        f"{len(sections)} sections" if not absent else f"missing {absent}"))

    stale = [f"{rel}: {phrase!r}"
             for rel, phrases in STALE_PHRASES.items()
             for phrase in phrases if phrase in _read(root, rel)]
    checks.append(Check(
        "no stale status phrasing",
        "PASS" if not stale else "FAIL",
        "clean" if not stale else "; ".join(stale)))

    # The honest hardware limit is part of conformance honesty: it must
    # stay stated wherever the matrix claims a scope.
    checks.append(Check(
        "hardware limit stated, not softened",
        "PASS" if "never run on a phone" in spec
        and "post-v1.0" in spec else "FAIL",
        "SPEC keeps 'never run on a phone' and post-v1.0 limits"))
    return checks


def _summary(output: str) -> str:
    """One-line evidence from a suite's output, counts included."""
    # Cargo prints one "test result" line per test binary, the last
    # often an empty doc-test binary; sum them for real evidence.
    cargo = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed",
                       output)
    if cargo:
        passed = sum(int(p) for p, _ in cargo)
        failed = sum(int(f) for _, f in cargo)
        return f"cargo test: {passed} passed, {failed} failed " \
               f"across {len(cargo)} test binaries"
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    for pattern in (r"\d+ passed", r"\d+ checks passed",
                    r"BUILD SUCCESSFUL", r"test result: ok"):
        hits = [ln for ln in lines if re.search(pattern, ln)]
        if hits:
            return hits[-1][:160]
    return lines[-1][:160] if lines else "(no output)"


def run_suite(name: str, cmd: list[str], timeout: int,
              cwd: Path = ROOT) -> Check:
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True,
                              text=True, timeout=timeout)
    except FileNotFoundError:
        return Check(name, "SKIP", f"{cmd[0]} not found")
    except subprocess.TimeoutExpired:
        return Check(name, "FAIL", f"timed out after {timeout}s",
                     time.monotonic() - started)
    output = proc.stdout + proc.stderr
    status = "PASS" if proc.returncode == 0 else "FAIL"
    detail = _summary(output)
    if status == "FAIL":
        tail = "\n".join(output.splitlines()[-15:])
        detail = f"{detail}\n{tail}"
    return Check(name, status, detail, time.monotonic() - started)


def vectors_determinism() -> Check:
    """Regenerating the vectors must be a byte-identical no-op.

    If it is not, the wire format drifted from the pinned bytes: the
    audit fails and the original file is restored, so running the
    audit never silently rewrites the conformance contract.
    """
    started = time.monotonic()
    original = VECTORS.read_bytes()
    before = hashlib.sha256(original).hexdigest()
    proc = subprocess.run(
        [sys.executable, "android/scripts/gen_vectors.py"],
        cwd=ROOT, capture_output=True, text=True, timeout=300)
    after_bytes = VECTORS.read_bytes()
    after = hashlib.sha256(after_bytes).hexdigest()
    if proc.returncode != 0:
        VECTORS.write_bytes(original)
        return Check("vectors regeneration is a no-op", "FAIL",
                     f"generator exited {proc.returncode}",
                     time.monotonic() - started)
    if after != before:
        VECTORS.write_bytes(original)
        return Check("vectors regeneration is a no-op", "FAIL",
                     f"regeneration changed vectors.json "
                     f"({before[:12]} -> {after[:12]}); original restored. "
                     "A deliberate wire change must regenerate and "
                     "commit the diff (SPEC 14.3).",
                     time.monotonic() - started)
    return Check("vectors regeneration is a no-op", "PASS",
                 f"sha256 {before[:16]}… unchanged",
                 time.monotonic() - started)


def kotlin_check() -> Check:
    script = os.environ.get("RMP_BUILD_SCRIPT") or str(
        Path.home() / "workspace/.toolchain/build-rmp.sh")
    if not Path(script).exists():
        return Check("Kotlin :core suite (383 tests, VectorsTest)",
                     "SKIP",
                     "no local Android build script; set "
                     "RMP_BUILD_SCRIPT to a `gradle :core:test` runner")
    return run_suite("Kotlin :core suite (383 tests, VectorsTest)",
                     [script, ":core:test"], timeout=1800)


def rust_check() -> Check:
    cargo = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
    if not Path(cargo).exists():
        return Check("Rust suite (170 tests, vectors + node + transports)",
                     "SKIP", "cargo not found")
    return run_suite("Rust suite (170 tests, vectors + node + transports)",
                     [cargo, "test", "--quiet"], timeout=1800,
                     cwd=ROOT / "impl-rs")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--static", action="store_true",
                        help="document/tree checks only, no suites")
    parser.add_argument("--full-python", action="store_true",
                        help="run the whole Python suite, not just the "
                             "vector/interop tests")
    parser.add_argument("--allow-skip", action="store_true",
                        help="a SKIP (missing toolchain) does not fail "
                             "the audit")
    args = parser.parse_args(argv)

    checks = static_checks()
    if not args.static:
        checks.append(vectors_determinism())
        python_tests = (["tests/"] if args.full_python else
                        ["tests/test_vectors.py",
                         "tests/test_spec_consistency.py",
                         "tests/test_conformance_audit.py",
                         "tests/test_js_interop.py",
                         "tests/test_rs_interop.py"])
        checks.append(run_suite(
            "Python vectors + spec + live JS/Rust interop"
            + (" (full suite)" if args.full_python else ""),
            [sys.executable, "-m", "pytest", "-q", *python_tests],
            timeout=3600))
        node = shutil.which("node")
        if node:
            checks.append(run_suite(
                "JavaScript wire vectors (75 checks)",
                [node, "impl-js/test.mjs"], timeout=300))
            checks.append(run_suite(
                "JavaScript node behavior (100 checks)",
                [node, "impl-js/test-node.mjs"], timeout=300))
            checks.append(run_suite(
                "JavaScript transports (13 checks, emulated medium + "
                "real loopback TCP)",
                [node, "impl-js/test-transport.mjs"], timeout=300))
        else:
            checks.append(Check("JavaScript suites", "SKIP",
                                "node not found"))
        checks.append(rust_check())
        checks.append(kotlin_check())

    print("| Check | Result | Evidence |")
    print("|---|---|---|")
    for check in checks:
        detail = check.detail.replace("\n", "<br>")
        print(f"| {check.name} | {check.status} | {detail} |")
    failed = [c for c in checks if c.status == "FAIL"]
    skipped = [c for c in checks if c.status == "SKIP"]
    print()
    if failed:
        print(f"AUDIT FAILED: {len(failed)} check(s) failed.")
        return 1
    if skipped and not args.allow_skip:
        print(f"AUDIT INCOMPLETE: {len(skipped)} check(s) skipped "
              "(missing toolchain is not a pass).")
        return 2
    if args.static:
        print("STATIC AUDIT PASSED: documents and tree agree. "
              "Implementation suites were not run.")
    else:
        print("AUDIT PASSED: every implementation conforms for the "
              "scope it claims (SPEC 14.2). Simulation/emulation "
              "only — no radio or field result is claimed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
