# Conformance audit — frozen v1.0 spec

SPEC section 14 defines what conformance means; this page records
dated audit runs of the four implementations against that
definition. Each run below is a snapshot of the tree on that date —
its verdict speaks for that tree, not for today's; re-run the one
command to audit the current tree:

```sh
.venv/bin/python scripts/conformance_audit.py
```

The script runs each implementation's own suite against the same
conformance vectors, checks that regenerating the vectors is a
byte-identical no-op (a silent wire-format drift would show up as a
diff, and the audit restores the pinned file rather than rewriting
the contract), and checks the freeze claims in the documents against
the tree. A missing toolchain is a SKIP and makes the audit
incomplete (exit 2), never a silent pass.

## Run of 2026-12-15

| Check | Result | Evidence |
|---|---|---|
| vectors file sections | PASS | 9 sections |
| SPEC section 14 freeze candidate | PASS | all headings present |
| every frame marker documented in SPEC | PASS | RMP-FRAG, RMP-ACK, RMP-BEACON, RMP-ROTATE, RMP-REVOKE, RMP-ROUTE |
| every vector section documented in INTEROP | PASS | 9 sections |
| no stale status phrasing | PASS | clean |
| hardware limit stated, not softened | PASS | SPEC keeps "never run on a phone" and post-v1.0 limits |
| vectors regeneration is a no-op | PASS | sha256 `099e19c53bda0194…` unchanged |
| Python vectors + spec + live JS/Rust interop | PASS | 32 passed |
| JavaScript wire vectors | PASS | 44 checks passed |
| JavaScript node behavior | PASS | 14 checks passed |
| Rust suite | PASS | cargo test: 115 passed, 0 failed |
| Kotlin `:core` suite | PASS | BUILD SUCCESSFUL (287 tests, `VectorsTest` included) |

Verdict: every implementation conforms for the scope it claims in
the SPEC 14.1 matrix — Python and Rust as full nodes, Kotlin as the
full core node behind the Android transports, JavaScript as the
honestly narrower wire layer plus flooding node.

## Run of 2026-12-17 (freeze run)

All checks PASS on the frozen tree: 10 vector sections, SPEC
section 14 frozen v1.0 headings present, vectors regeneration a
byte-identical no-op (sha256 `fb8d1f55010a209a…`), Python vectors +
spec + live JS/Rust interop 43 passed, JavaScript 75 wire + 95 node
+ 13 transport checks, Rust 165 tests, Kotlin `:core` BUILD
SUCCESSFUL (374 tests). Executed adversarial freeze checks
(TTL-ladder/verbatim replay, 2,000 mutated frames) are in
`tests/test_adversarial_freeze.py`; see `docs/ACCEPTANCE.md`.

## Findings fixed by the audit

- `docs/INTEROP.md` called Rust "the portable Rust/Go reference
  portable reference implementation" — a duplicated phrase from an
  earlier edit; corrected.
- `android/BUILD.md` placed the Android SDK and Gradle under
  `~/.toolchain/`, while the rebuild command in the same file uses
  `~/workspace/.toolchain/` (where they actually are on the build
  machine); corrected, and the audit now fails if the stale path
  comes back.

No wire format changed; the vectors are untouched.

## Limits

This audit is software evidence only: simulation, emulation and
same-computer loopback TCP. No frame has crossed a real BLE, Wi-Fi
Direct or LoRa link, the Android app has never run on a phone, and
external peer review of the specification, a community pilot and
adoption by platforms or banks remain post-v1.0 limits (SPEC 14.4),
recorded there rather than claimed here.
