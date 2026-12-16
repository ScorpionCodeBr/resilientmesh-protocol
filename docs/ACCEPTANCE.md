# Acceptance gate — hidden rigorous clients (2026-12-16)

Three independent client personas exercised the published tree
(`a8cf393`) from clean copies, without editing it: (1) a common user
installing from zero using only `README.md`, (2) a rigorous
technician probing for breakage/abuse, (3) a hurried user measuring
ease of use. This page records what they found, what was fixed in
the same round, and what remains open. Simulation/loopback only —
no radio or field claim anywhere in this gate.

## Grades (before fixes)

- Common user: **5/10** — demo excellent; documented full suite
  failed in a clean clone and the two-node TCP example stopped
  before the first message.
- Hurried user: **6/10** — "understand → demo" 9/10, "actually use
  it" 4/10.
- Rigorous technician: core cryptography/protocol held (forgery,
  replay, spoofed origin, tampered timestamp, TTL abuse all
  rejected); failures were at the edges, listed below.

## Findings fixed in this round

1. **CLI never beaconed.** `rmp/cli.py` never called
   `start_beaconing()`, so `/peers` stayed empty and automatic E2EE
   key learning never happened in the documented TCP example. The
   CLI now beacons (immediate first beacon, then every 30 s) and
   stops cleanly on exit.
2. **`keygen` silently overwrote an existing identity.** It now
   refuses and requires `--force`.
3. **Misleading delivery feedback.** "Queued — no neighbor reached
   yet" was printed for messages that had in fact been delivered
   over TCP (queued copy kept because delivery was unconfirmed).
   Wording is now "queued for retry — delivery not confirmed yet",
   and the README explains it.
4. **Clean-clone suite failure.** The Kotlin interop tests ran a
   build script that hardcodes the main checkout, so a fresh clone
   built another tree and failed 10 times (~35 s each). Outside the
   main checkout that script is no longer a build route (clean skip
   without a Gradle route), and a build failure is reported once.
5. **Identity file validation.** Swapped/duplicated key types and
   junk outside the PEM blocks loaded silently and failed later;
   `Identity.load` now requires Ed25519 then X25519 and nothing else.
6. **Terminal injection.** Peer text printed raw could forge a
   local `[OFFICIAL ANNOUNCEMENT]` line or emit ANSI escapes; CLI
   output now escapes control characters.
7. **Local API nonsense.** `receive(None)` raised instead of
   returning `"invalid"`; `send_location` minted packets with
   NaN/out-of-WGS84 coordinates receivers must drop. Both fixed.
8. **Usability:** `/help` in the REPL, `--name` on `node` (the
   identity file stores keys only), `/peers` shows full node_ids
   and explains beacon timing, `/msg` accepts a neighbor name or
   unique id prefix, clean CLI errors instead of tracebacks, port
   range validated, README two-terminal flow completed through the
   first delivered message, demo example labeled an excerpt,
   stale v0.6/version text corrected, JS quickstart snippet added
   (verified running), `android/BUILD.md` no longer tells a fresh
   clone to run a `gradlew` that does not exist.

## Findings recorded, not yet fixed (next rounds)

- ~~**No receiver packet-size cap / byte budget.**~~ Fixed in the
  following round: `MAX_PACKET_BYTES = 1,000,000` (SPEC 2.2) in all
  four implementations — a frame over the cap is rejected before
  parsing, pinned by the 21st behavioral-matrix case (valid signed
  oversized packet rejected, large under-cap packet delivered, in
  Python/Kotlin/JavaScript/Rust). The rate limiter still counts
  packets, but the worst case is now bounded by the cap
  (~30 MB/min per identity at the default 30 packets/min).
- ~~**TCP loopback slowloris.**~~ Fixed in a following round: the
  Python loopback listener now mirrors the JavaScript/Rust caps —
  at most 64 connections handled at once (over-cap closed at once)
  and a 5 s stall timeout drops a connection holding a partial
  frame (`MAX_TCP_CONNECTIONS` / `TCP_STALL_TIMEOUT_S` in
  `rmp/transports.py`, injectable for tests).
- ~~**Corrupt store file.**~~ Fixed in the same round, in all four
  implementations: a store file that does not parse as a JSON object
  is renamed to `<path>.corrupt` (`.corrupt.1`, … first free, never
  overwriting earlier evidence), the store starts empty, and
  `quarantined_path`/`quarantinedPath` + `last_load_error`/
  `lastLoadError` record what happened; the next save writes a fresh
  file and leaves the quarantined evidence untouched. Pinned by the
  22nd behavioral-matrix case (88/88 cells).
- ~~**Local validation gaps.**~~ Fixed in a following round, in all
  four implementations: unicast destinations (text, reliable text,
  location, payment payee) must be exactly 64 lowercase hex
  characters, and payment creation is bounded locally — amount
  1..1,000,000,000,000,000 cents, currency `[A-Z0-9]{3,8}`, memo at
  most 1,000 UTF-8 bytes (SPEC section 8) — refused before anything
  reaches the store. Pinned by the 23rd behavioral-matrix case
  (92/92 cells).
- ~~**Docs.**~~ Fixed in a following round: `docs/CONFORMANCE_AUDIT.md`
  is labeled a dated snapshot with the re-run command up top; Rust
  gained a runnable example (`cargo run --example quickstart`, two
  nodes, beacons, encrypted text, simulation labeled); the Kotlin
  `:core` README gained a quickstart whose exact code is kept
  compiling and passing as `QuickstartTest`; package versions are
  aligned on the freeze candidate (Python 1.0.0rc1, Rust/Android/
  Kotlin 1.0.0-rc.1).

## Verdict

The gate **found real flaws and they were fixed or recorded**; it
does not by itself close v1.0. Remaining closing gates: a final
adversarial pass (after the packet-size cap, slowloris caps and
store quarantine above), re-running
these personas against the fixed tree, and the formal spec freeze.
