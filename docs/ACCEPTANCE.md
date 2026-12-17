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

## Re-run against the fixed tree (2026-12-16, commit `8e67fc4`)

The three personas were re-run from clean copies, plus a final
adversarial pass. Grades before this round's fixes: common user
5/10, hurried user 6/10 (understand 8, demo 9, actually use 4).
Core cryptography held (forgery, replay, spoofed origin, tampered
payload, TTL abuse, oversized frames all rejected); the failures
were at the edges:

- **Encrypted text was unreadable in the CLI** (both user personas,
  high): automatic E2EE delivered `<encrypted>` and `/inbox` dumped
  the raw envelope. Fixed: the CLI decrypts for display when the
  packet is addressed to this node, with honest fallbacks, and an
  end-to-end two-node test now requires readable plaintext in the
  recipient's output. Send feedback now says when a message was
  sent to known neighbors (delivery still unconfirmed) instead of
  only "queued"; README shows both terminals and the up-to-30 s
  discovery asymmetry; JS/Rust/Kotlin quickstarts are linked;
  `android/BUILD.md` no longer instructs outsiders to run an
  author-local toolchain path; Kotlin count corrected to 334.
- **Payload schema / canonical fields** (adversarial F1/F2, high):
  signed-but-malformed payloads could crash a relay's callback,
  poison dedup, inject terminal escapes through latitude/currency/
  beacon-name fields, or break JSON-to-CBOR transcoding. Fixed in
  the Python reference: per-type payload schema and canonical
  packet fields are validated before dedup/delivery/relay/store,
  `on_message` exceptions are isolated from relaying, transcoding
  never raises out of `receive()`, and terminal cleaning covers
  C1/bidi controls on every peer-supplied field printed. Pinned by
  `tests/test_payload_schema.py` (97 tests) and CLI tests.
  **Parity closed in the following round:** the same schema gate
  landed in Kotlin, JavaScript and Rust (each with its own signed-
  malformed test suite), pinned by the 24th behavioral-matrix case
  (96/96 cells).

Remaining adversarial findings at that point, recorded not yet
fixed (next rounds, in order): TTL is unsigned and inflatable on a
captured copy. (Payment-intent rewrap replay, TCP drip slowloris,
timestamp freshness, the inbox byte budget and finally the TTL
itself were fixed in the following rounds below.)

**Store-entry hardening (following round):** malformed entries
inside a valid-JSON store file are dropped at load in all four
implementations (the Python reference previously crashed on a
string `stored_at` or missing `destination` and trusted the
entry's destination), expiry and the entry cap apply on load
(newest kept, cap evictions counted), a future `stored_at` is
clamped to now, and saved store files are owner-only (0600)
where modes exist. Pinned by the 25th behavioral-matrix case
(100/100 cells).

**Control-frame budget (following round):** attacker-triggerable
control emissions — generated ACKs (partial/complete/reset),
forwarded ACKs, forwarded rotations and revocations — are
capped per node at 256 per 60 s by default in all four
implementations (SPEC section 4.5; two maximum-size fragmented
packets' worth of partial ACKs, ~4.3 emissions/s against a
flood). Suppression never blocks local application and leaves
no retry-blocking state; only a genuine duplicate of the
recorded frame may retry a suppressed forward (forged copies
are neither forwarded nor remembered, conflicting rotations/
revocations are remembered and never flooded). Pinned by the
26th behavioral-matrix case (104/104 cells).

**Reassembler slot eviction (following round):** a full
reassembly table no longer refuses new packet versions — the
partial holding the fewest fragments is evicted (ties: oldest
first fragment, then earliest inserted) in all four
implementations (SPEC section 6.5). Sixteen unauthenticated junk
first-fragments previously blocked every legitimate fragmented
packet for the 60 s timeout at a cost of 16 frames a minute; now
junk displaces junk and an advanced partial is protected until
every other partial catches up. A byte-budget refusal creates no
partial and evicts none (it previously left an empty partial
occupying a slot). Honest limit: a sustained flood still churns
the table; an evicted legitimate partial recovers only from a
later copy or reliable retransmission. Pinned by the 27th
behavioral-matrix case (108/108 cells).

**Control-frame size and exact keys (following round):** ACK,
beacon, route-update, rotation, revocation and fragment frames
over 200 bytes are now rejected before CBOR decoding in all four
implementations, and each must carry exactly the encoder's keys
(SPEC sections 2.2/6.3) — an extra key is malformed even on a
genuinely signed frame. Dispatch refuses oversized frames without
decoding them, so large junk reaches only the packet decoder,
once, instead of paying a full decode per control type. Senders
never emit an over-cap frame: multibyte beacon names and
revocation reasons are shortened by whole characters until the
frame fits, and a route chunk with wide metric/seqno encodings
splits into single-entry frames. Pinned by the 28th
behavioral-matrix case (112/112 cells).

**Payment-intent replay by rewrap (following round):** the same
signed intent rewrapped in a new packet (new `packet_id`, evading
packet deduplication) was delivered to the inbox/application
again in all four implementations; `intent_id` deduplication
existed only in the external settlement queue. Delivery is now
deduplicated by (`payer`, `intent_id`) in all four
(`MAX_DELIVERED_PAYMENT_INTENTS` = 10,000 remembered, oldest
forgotten first, counted in `payment_duplicates` /
`paymentDuplicates`; only a genuine intent is remembered, so a
forged first copy cannot block the genuine one; relaying
unchanged). Honest limit: the remembered set is in-memory and
bounded, so after a restart or past the cap a rewrap can deliver
again — the settlement queue's `intent_id` deduplication remains
the authority against settling twice (SPEC section 8). Pinned by
the 29th behavioral-matrix case (116/116 cells).

**TCP drip slowloris (following round):** the loopback TCP
transports (Python, JavaScript, Rust — Kotlin has no TCP
transport; its Android Wi-Fi Direct link is a persistent socket
already capped at 1,000,000-byte frames and 32 relay clients with
a 90 s read timeout, so a dripping group member holds only its own
slot) capped a received frame at 10,000,000 bytes and timed out
only per read, so one byte just inside the 5 s stall timeout held
a connection slot and up to 10 MB of buffer indefinitely (64 slots
= 640 MB forcible). The frame cap is now 1,000,000 bytes — the
section 2.2 packet cap, since no legitimate frame is larger and
control frames are at most 200 bytes — and an absolute 30 s
deadline to complete a frame applies regardless of drip activity
(JavaScript restarts it after each complete frame, as it accepts
several per connection; its chunk-list buffering also removes the
quadratic concat a 1-byte drip forced). Pinned by drip, oversized
and exactly-at-cap tests in each of the three suites (SPEC section
6.1).

**Timestamp freshness (following round):** packets had no
freshness guard and beacons only a future guard, so a
future-dated packet delivered and poisoned deduplication, and a
captured old beacon replayed at a fresh node (no counter history)
invented a neighbor and taught its encryption key. Now in all
four implementations: a packet dated more than 300 s in the
future is invalid before deduplication, neighbor recording,
storage and relay — every type, official announcements included,
so a future-dated copy cannot block a genuine packet reusing its
id — and a beacon dated more than 300 s in the past is
`stale-timestamp`, changing nothing and advancing no rate-limit
clock. Deliberately no packet age limit: store-and-forward days
later is legitimate, so old packets (old official announcements
included) still deliver; replay of old packets stays bounded by
deduplication and payment-intent expiry/deduplication — an honest
limit recorded in SPEC section 10. Pinned by the 30th
behavioral-matrix case (120/120 cells).

**Inbox byte budget (following round):** the inbox was bounded by
count (1,000) but not bytes, so 1,000 maximum-size packets could
hold about a gigabyte for the whole run. All four implementations
now also cap encoded inbox bytes at 8,000,000 by default
(configurable, >= 1; SPEC section 4.5): oldest evicted and counted
in `inbox_dropped`/`inboxDropped`, the just-delivered newest always
kept even alone over a tiny configured cap, and the message
callback still fires for every delivery. Pinned by the 31st
behavioral-matrix case (124/124 cells).

**Authenticated TTL (following round):** the last recorded finding
closed. The TTL was unsigned, and the old justification — inflating
it buys nothing because of deduplication and the cap of 5 — no
longer held: a captured spent copy could be re-inflated to TTL 5
and re-injected in another region forever, re-flooding through the
better-TTL dedup exception uncharged to the origin's budget,
resurrecting into store-and-forward, and teaching a false direct
neighbor at full TTL. All four implementations now authenticate
the TTL with a hash chain whose commitment is the already-signed
`packet_id` (SPEC section 2): originator seed 16 bytes,
`packet_id = hex(step^6(seed))`, unsigned `ttl_proof` advanced one
step per hop, decoders reject a mismatched proof, and the node
answers `invalid` before dedup/neighbor/budget/delivery/relay/store,
remembering nothing. The v0.8 flood-fallback TTL restart was
removed — a legitimate restart is indistinguishable from the
attack — so the fallback floods with the honest remaining TTL
(gap probe 4/5 within TTL at N=50 seed 23, churn at 25 complete;
SPEC section 4.7). Neighbor learning from a full-TTL copy now also
requires a fresh timestamp. Honest residue: verbatim replay at the
captured TTL remains (bounded by dedup/budget/intent expiry), and
ACK/rotation/revocation TTLs stay unsigned under simple dedup and
the control-frame budget. Wire change: pre-chain packets and store
entries are rejected/dropped, vectors regenerated (11 packets
including a TTL-4 vector, 28 negative cases), packets grew
41 bytes JSON / 18 bytes CBOR and a unicast LOCATION now fragments
over LoRa. Pinned by the 32nd behavioral-matrix case (128/128
cells).

Verdict: the gate again **found real flaws; the user-blocking and
relay-crashing ones are fixed and tested**, the rest are recorded
above. v1.0 is **not** closed by this round: the recorded
adversarial fixes have since landed with 4-implementation parity
(the authenticated-TTL round above was the last), so the remaining
closing gates are a persona re-run against the now-fixed tree and
the formal spec freeze.

## Persona re-run against the authenticated-TTL tree (2026-12-17, commit `4e2239b`)

The three personas were re-run from clean copies after the last
recorded adversarial fixes (inbox byte budget, authenticated TTL).
Grades: common user **6/10** (every documented command ran first try;
the grade is low because there is still no installable phone app —
honestly disclosed, a post-v1.0 limit — and the path assumes git, a
terminal and protocol jargon), hurried user **8/10** (understand 8,
demo 9, actually use 7; clone to delivered message in minutes), and
the rigorous-technician persona could not execute its attack script
in its sandbox, so its grade is **withheld** rather than invented;
its code-reading candidates were checked against the SPEC instead:
verbatim/TTL-ladder replay and unauthenticated fragment-chunk
poisoning are now stated explicitly as bounded residues in SPEC
section 10 item 3 (at most six relays per node per packet, delivery
only on the first copy; chunk recovery via reset ACK/retransmission),
joining the already-documented old-packet replay bound. No new
protocol flaw was confirmed. Simulation/loopback only — no radio or
field claim.

Fixed in this round from the personas' findings: README now states
the real prerequisites (terminal, git, Windows `python`/`py`), that
both terminals must be in the cloned folder, that the full pytest
suite is optional/for developers, and that no installable phone app
exists yet; the JS quickstart says where to save the file and how to
run it; a port already in use now suggests picking another `--port`
(pinned by a CLI test); `/peers` explains a heard-but-unbeaconed
neighbor's name arrives within 30 s; stale counts corrected
(Kotlin 334 → 374 tests in `android/BUILD.md` and
`android/core/README.md`; SPEC section 14.1 matrix to 374 Kotlin,
75 JS wire + 95 node + 13 transport checks); demo banner and
`docs/FIELD_TEST.md` title no longer claim v0.5/v0.6/v0.7. Recorded,
not fixed (honest limits, not v1.0 gates): no delivery confirmation
for small packets (SPEC section 10 item 4), no installable APK,
external peer review and a real pilot (SPEC section 14.4).

## Freeze verdict (2026-12-17)

The rigorous-technician candidates that could not execute in that
persona's sandbox were executed against the tree instead
(`tests/test_adversarial_freeze.py`): TTL-ladder replay delivers
once with at most six relays per node, verbatim replay never
re-delivers, and 2,000 deterministic byte mutations/truncations of a
genuine frame never crash the receiver or deliver a forgery — the
SPEC section 10 bounds hold as executed evidence, not only as
reading. With the persona re-run above and the final adversarial
pass recorded, the closing gates are complete and the spec is frozen
as v1.0 (SPEC section 13/14.3, package versions 1.0.0). Post-v1.0
limits stand as recorded: external peer review, a real community
pilot, real-radio behavior on hardware, no installable APK, and no
delivery confirmation for small packets.
