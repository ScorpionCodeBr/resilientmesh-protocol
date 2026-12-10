# Contributing to the ResilientMesh Protocol (RMP)

Thank you for wanting to help build a network that saves lives when
everything else goes down. This guide applies to v0.1 and will be updated
as the project grows.

## What the project is (and what it is not)

* RMP is an **open protocol** for emergency mesh messaging.
  v0.1 is a proof of concept in Python: the core works, the radios
  (BLE/LoRa) are simulated.
* **Do not promise what the protocol does not do.** Read `docs/SPEC.md`
  (section 10) and `SECURITY.md` before writing any documentation,
  README, or publicity. Exaggerating about safety in an emergency is
  dangerous — and will be rejected in review.

## How to get started

```bash
git clone https://github.com/ScorpionCodeBr/resilientmesh-protocol.git
cd resilientmesh-protocol
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q        # everything must pass
.venv/bin/python scripts/demo_mesh.py  # demo must work
```

Requirements: Python 3.11+ (tested on 3.12), `cryptography`, `pytest`.

## Rules for contributing

1. **Tests first.** Every behavior change comes with a test in
   `tests/` — and `pytest -q` must stay green.
2. **Code commented in simple English.** The project's idealizer does not
   code: comments must explain the **why**, not just the what.
3. **No fake radio.** Do not present a simulated transport as real.
   A new real transport needs a test proving it works.
4. **Document limits.** If your change has a limitation, write it in
   `docs/SPEC.md` (section 10) or in the module's docstring.
5. **No personal data.** Do not include private keys, real identities,
   or anyone's data in commits, issues, or tests.
6. **No secrets in the repository.** Keys, tokens, and credentials never
   go into git — not in history, not "just for testing".

## Process

1. Open an **Issue** describing what you want to do (or pick an
   existing one) — it avoids duplicated work.
2. Fork, create a branch (`feature/...` or `fix/...`), and open a
   Pull Request to the main branch.
3. In the PR, describe: what changed, why it changed, how to test it,
   and what limitations the change has.
4. Review checks: tests passing, SPEC updated (if applicable),
   comments in English, and honesty about limits.

## Areas that most need help

* **Real radio (v0.6):** BLE and Wi-Fi Direct on Android.
* **Routing at scale:** evaluate BATMAN/OLSR/Babel as an evolution of
  controlled flooding.
* **Security:** rate limiting against DoS for packets (beacons alone
  are rate-limited since v0.5), key rotation/revocation, authenticated
  ACKs, key exchange with distant nodes.
* **Field tests:** two real phones exchanging messages without internet.

## Code of Conduct

Be respectful and direct. The goal is to save lives, not to win
arguments. Questions? Open an Issue — we will answer.
