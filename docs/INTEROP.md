# Interoperability — conformance vectors

An independent implementation of RMP proves it speaks the same
protocol by passing the conformance vectors, not by reading the
reference code and hoping. This page says what the vectors are, what
passing means, and how the four implementations in this repository
(Python reference, Kotlin `:core`, JavaScript in `impl-js/`, Rust
in `impl-rs/`) are held to them.

## The vectors

`android/core/src/test/resources/vectors.json` — one JSON file,
generated from the Python reference by
`android/scripts/gen_vectors.py` from **fixed keys, fixed TTL-chain
seeds (packet ids are derived commitments, SPEC section 2) and
fixed timestamps**, so regeneration is deterministic: run the
generator twice and the file is byte-identical.

It contains, for two fixed identities (Alice, Bob):

| Section | Contents |
|---|---|
| `keys` | Signing/encryption public keys and the derived `node_id`s |
| `identity_pem_alice` | Alice's identity file exactly as saved (test keys only — the seeds are in the generator) |
| `packets` | 11 signed packets covering every type: plain (TTL 5 and TTL 4)/unicode/encrypted TEXT, LOCATION, SOS with and without location, BROADCAST, PAYMENT_INTENT, ACK packet, and a 500-character TEXT |
| `fragments` | That long packet's CBOR and its 6 fragments |
| `acks` | Signed full and partial bitmap ACKs |
| `beacons` | Two signed presence beacons (counters 1 and 2) |
| `rotations` | One signed key-rotation announcement |
| `revocations` | Self-revocation and official revocation |
| `route_updates` | Signed route advertisement and retraction |
| `negative_cases` | 28 malformed packet frames (SPEC 2.2) every implementation must reject, including a missing/mismatched `ttl_proof` and an inflated TTL |

Every entry carries both the wire bytes (hex) and the decoded fields,
including the exact signing bytes and signature, so an implementation
can check each layer separately: decode, field values, signature,
re-encode.

## What passing means

For every vector, an implementation must:

1. **Decode** the wire bytes to the stated field values.
2. **Verify** the signature — and only for the right party: an ACK
   verifies for the packet's destination and for nobody else, a
   route update for its signer, an official revocation only under a
   trusted official key.
3. **Re-encode byte-identically.** Wire encoding is canonical CBOR
   (deterministic map order, shortest exact float form) and
   canonical JSON (sorted keys), so the bytes are a function of the
   logical frame alone. In particular a packet decoded from its JSON
   form must re-encode to the same CBOR bytes as the same packet
   decoded from CBOR — dict-as-is payloads (PAYMENT_INTENT, ACK)
   included. (This was not always true: payload key order once leaked
   into the CBOR bytes, so the same packet transcoded differently
   depending on the encoding it arrived in. The vectors caught it
   when the Python suite started consuming them; see below.)
4. **Reject** what the SPEC calls malformed: repeated map keys,
   coerced field types, trailing bytes, indefinite lengths, tags,
   non-canonical base64, unknown or missing packet fields, and the
   rest of SPEC section 2.2. The `negative_cases` section pins 28 of
   those malformed packet frames as exact shared bytes; each suite
   also keeps its own wider negative tests.

Decoders accept the pre-canonical CBOR spelling (construction-order
maps) so older frames still verify and relay; encoders write only
the canonical spelling.

## How this repository is held to them

All four implementations consume the same file in their test suites:

- Kotlin: `android/core/src/test/kotlin/br/dev/scorpioncode/rmp/VectorsTest.kt`
- Python: `tests/test_vectors.py`
- JavaScript: `impl-js/test.mjs` (Node.js standard library only,
  `node impl-js/test.mjs`)
- Rust: `impl-rs/tests/vectors.rs` (`cargo test` in `impl-rs/`)

The JavaScript implementation (`impl-js/`, Dec/2026) is the third,
independent one: written from the SPEC and these vectors rather than
by transliterating the Python or Kotlin code, it decodes, verifies
and re-encodes every vector byte-identically — 81 checks, including
the SPEC 2.2 negative cases (repeated keys, trailing bytes,
indefinite lengths, tags, `undefined`, invalid UTF-8, coerced field
types, non-canonical base64, missing/mismatched `ttl_proof`,
inflated TTL).

The Rust implementation (`impl-rs/`, Dec/2026) is the fourth: a
wire layer with the same honest scope as `impl-js/rmp.mjs`
(canonical CBOR/JSON, packets, fragments, signed ACKs, beacons,
rotation, revocation, route updates, strict Ed25519 verification)
plus a node that started with the same honest scope as
`impl-js/node.mjs` (below) and now also routes, fragments and
ACKs reliably, and rotates and revokes keys, depending on
`ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `hkdf`,
`sha2` and `getrandom` — 207 library tests + 48 vector tests, all passing against the
same vectors. It is the portable reference implementation
for the frozen v1.0 spec
(SPEC section 14): external peer review of the spec is a
post-v1.0 limit, recorded there, not a claim made here.

Vectors alone prove a codebase speaks the frame formats, not that a
node can join a mesh, so the JavaScript implementation also carries
a node (`impl-js/node.mjs`: beacons and neighbor discovery,
automatic E2EE, controlled-flooding relay, deduplication,
distance-vector routing (SPEC section 4.7: feasibility condition,
source table, ETX-like link costs from beacon gaps, signed
neighbor-only route updates, damped triggered updates,
retractions, routed unicast and fragments with the
honest-remaining-TTL flood fallback), rate limiting, fragmentation with reliable
signed bitmap ACKs routed back along breadcrumbs (recorded
only from a verified reassembly, flood fallback when no
breadcrumb exists or the next hop is unreachable), minimal
store-and-forward, key rotation/revocation) and is held to live
exchange with the Python reference: `tests/test_js_interop.py` drives the JS node through
`impl-js/interop-harness.mjs` (JSON lines, hex frames) in a
simulated A (Python) — B (JavaScript) — C (Python) line. Beacons are
exchanged and learned both ways (including each side's X25519 key),
an encrypted text from A is relayed by B — which cannot read it —
and decrypted by C, a JS-originated encrypted text (key learned
from A's beacon) is decrypted by A, A's auto-encrypted reply is
read by B, and a JS SOS broadcast is delivered to both Python
nodes, each side follows the other's key rotation and drops
the other's revoked origin, fragmentation/ACKs cross both
ways (Python fragments a long text to the JS node, whose signed
partial/complete ACKs Python verifies and which come back
directed to the delivering neighbor, not flooded; the
frame-capped JS node fragments a long text back), route tables
converge both ways (Python advertisements teach the JS node, its
advertisements and triggered updates teach A and C their routes
to each other via it), and routed unicast goes directed to the
next hop — A to C
reaching only B on A's medium, where a flood would also reach a
bystander, and B relaying it directed to C — and the two
implementations also
talk over real loopback TCP sockets (`impl-js/transport.mjs`,
SPEC section 6.1 framing: beacons and encrypted texts cross both
ways, no frame handed between processes), and persistence files
cross both ways (a Python-written identity PEM and store JSON
load in the JS node and its retry delivers the queued packet; a
JS-written identity and store, attempt count included, load in
Python and deliver). The JS node's own
suites are `impl-js/test-node.mjs` (168 checks) and
`impl-js/test-transport.mjs` (15 checks: emulated medium plus
loopback TCP between JS nodes). Its limits are stated in
`impl-js/README.md`: no radio (a broadcast-only transport
without a directed-send callback floods unicast and ACKs, even
with a route or breadcrumb known, and a frame whose delivering
neighbor is unknown — loopback TCP included — floods its ACK).

The Rust implementation is held to the same live exchange, and
one step further: `impl-rs/src/node.rs` is a node of the same
scope (identity with signing, signed beacons and neighbor/key
learning, automatic E2EE, controlled-flooding relay,
deduplication, rate limiting, fragment reassembly on receive,
store-and-forward with identity + queue persistence in the
reference's PEM/JSON file formats) plus distance-vector routing (SPEC
section 4.7: feasibility condition, source table, ETX-like link
costs, signed neighbor-only route updates, damped triggered
updates, retractions, routed unicast with flood fallback) and
fragment-sending with reliable signed ACKs (SPEC sections
6.5/6.6: routed fragments, selective retransmission, destination
partial/complete/reset ACKs, breadcrumb ACK relay) and key
rotation and revocation (SPEC section 4.6: bounded key registry,
first valid announcement wins, flooded announcements
deduplicated only once accepted, retired-address aliases,
official-key trust moving on rotation, revoked origins dropped
before routing), and
`tests/test_rs_interop.py` drives it through
`impl-rs/src/bin/interop-harness.rs` — the same JSON-lines,
hex-frames protocol as the JavaScript harness, extended with an
`advertise_routes` command, a route-table snapshot, a
directed-outbox, reliable-send and rotation/revocation commands
and an optional frame sender — in the same simulated A (Python) — B (Rust) —
C (Python) line: beacons learned both ways, an encrypted text
relayed by the Rust node and decrypted by C, a Rust-originated
encrypted text (key learned from A's beacon) decrypted by A, A's
auto-encrypted reply read by B, a Rust SOS delivered to both
Python nodes, route tables converging both ways (Python
advertisements teach B, B's advertisements and triggered updates
teach A and C their routes to each other via B), and routed
unicast going directed to the next hop — A to C reaching only B
on A's medium, where a flood would also reach a bystander, and
B relaying it directed to C, and a long encrypted text sent
reliably in both directions (Rust fragments answered by Python's
signed ACKs; Python's reliable sender completed by Rust ACKs),
and key rotation and revocation in both directions (B rotates
and A follows it to the new address and encryption key, a stale
packet to the retired address still delivered through the
alias; A rotates and revokes and B follows, forwards the flooded
frames and drops the revoked origin's packets and beacons;
official revocations signed by each implementation applied by
the other under its trust list, and persistence files crossing
both ways (a Python-written identity PEM and store JSON load in
the Rust node and its retry delivers the queued packet; a
Rust-written identity and store, attempt count included, load in
Python, the signature verifies, and the packet delivers).
Where the JavaScript node and the
Python reference/SPEC differ, the Rust node follows Python/SPEC:
a restarted node's beacon (lower counter, newer signed
timestamp) is accepted, and beacons arriving less than 0.5 s
after the last accepted beacon from the same node are dropped
before verification (SPEC section 4.4) — the interop test waits
out that gap before its replay check. Its remaining limits are
stated in `impl-rs/README.md`: no radio (emulated medium and
same-computer loopback TCP only), one writer per persistence
file (no locking). One further
interop test puts the Rust node on its real loopback-TCP
transport (`impl-rs/src/transport.rs`, SPEC section 6.1) against
a Python node's: beacons cross over sockets both ways, each
side learns the other's X25519 key, and an encrypted text
crosses each way with no frame handed between processes by the
test. That exposed a real gap — Python dropped non-packet
frames arriving over TCP and never sent beacons/ACKs there —
now fixed on the Python side. The
Python suite skips cleanly when Cargo is not installed.

The Python suite consuming the vectors matters as much as the Kotlin
one. The vectors are generated *from* the Python implementation, so
if only the port checked them, a Python wire-format change plus a
regeneration would pass everywhere and the format would drift
silently. With both suites pinned to the same bytes, any format
change shows up as a deliberate, reviewable diff in
`vectors.json` that both suites judge — which is the minimum a
frozen specification (v1.0) needs.

## Behavioral matrix and live pairs

Vectors prove byte agreement; node behavior is held to one list:
`scripts/behavioral_matrix.py` names 68 behavioral cases (beacon
learning and auto-encryption, multi-hop relay the relay cannot
read, deduplication, TTL, forged-frame drops, beacon
replay/restart, neighbor expiry, SOS, official trust, payment
intents, store-and-forward, reassembly, rate limiting, rotation,
revocation, route feasibility and retraction, ACK breadcrumbs,
reliable retransmission, receiver packet-size cap, corrupt-store
quarantine, local destination/payment validation bounds, signed malformed-payload schema gate, malformed store entries dropped with load cap/clamp, control-frame emission budget, reassembly slot eviction, control-frame 200-byte cap and exact keys, payment-intent replay by rewrap delivered once, timestamp freshness, inbox byte budget, captured copy cannot inflate TTL, TTL-1 relay dropped and never reported delivered, lost reset ACK union of partials never stops retransmission, future stored_at clamp persisted at load so expiry survives restart, captured frames from two incarnations cannot ping-pong presence, same-pair rotation with another encryption key never flooded, different genuine revocation does not block the recorded retry, spent-TTL rotation copy does not block the healthy flood, spent-TTL revocation copy does not block the healthy flood, spent-TTL ACK copy does not block the healthy forward, better-TTL control copy re-floods past a deflated forward, same-bitmap ACK for another total does not block the genuine forward, route metric never reaches infinity with too-far entries rejected unremembered and the ETX crossing dropping and recovering, relay repair of a fragment lost downstream from signed ACK evidence, a throwing application callback cannot kill the relay or the inbox, replayed retraction cannot keep a destination dead, store byte budget evicting oldest with the newest always kept, a better copy unable to grow the store past the byte cap, store load trimming past the byte cap without quarantine, a full disk not crashing receive with the queue kept in memory, retired-alias completion confirmed when the rotation chain is known with no partial ACKs, an unknown rotation delivered honestly unconfirmed, alias ACK forgery and a broken chain refused, triggered route flood capped per destination with nobody starved, triggered route aggregate budget sliding with the periodic round exempt, neighbor-expiry retractions sharing the triggered route budget, route seqno past the int32 cap rejected whole frame, beacon counter past the int32 cap rejected with the cap accepted, own beacon counter resetting at the cap with the peer accepting the restart, a TTL-only better copy saving nothing and piggybacking on the next real save, one received frame rewriting the store file at most once, store entry caps refused intact with the exact caps loading, the identity file cap refused intact with the exact cap loading, untrusted error tokens bounded at 64 characters, the originated send-size cap with the exact encoded cap accepted and one byte past refused, the fragment size cap exact and one past before copying, the neighbor table refusing a directly assembled overlong name, a relay never emitting a lossy dead frame as reached, no faithful spelling inside the cap dropped counted and never stored, a pre-cap queue dropping the undeliverable at load with valid neighbors surviving, and a hand-built reliable send with no faithful spelling refused with nothing tracked) and pins each case to the test proving it
in each of the four implementations — 288/288 cells proven, checked
by `tests/test_behavioral_matrix.py`, so deleting or renaming a
proving test turns the suite red instead of silently shrinking the
parity claim.

Live exchange covers all six pairs of the four implementations,
each node driven through a JSON-lines/hex-frames harness in
simulation (frames handed between processes by the test; no
radio): Python<->JavaScript (`tests/test_js_interop.py`),
Python<->Rust (`tests/test_rs_interop.py`), JavaScript<->Rust
(`tests/test_js_rs_interop.py`: beacons and keys both ways,
encrypted relay unread by the relay, SOS, duplicates, route
convergence and directed unicast), Python<->Kotlin
(`tests/test_kt_interop.py`, harness in
`android/core/src/interop/`, a separate source set that does not
ship in the `:core` jar or the Android app: beacons, encrypted
relay, rotation/revocation, route convergence, payment intents,
and Python-written identity/store files loading in Kotlin), and
Kotlin<->JavaScript plus Kotlin<->Rust
(`tests/test_kt_js_rs_interop.py`: for each pair, beacons and
keys both ways, encrypted text each way decrypted only at the
destination, SOS each way, duplicates dropped, and route
convergence through the Kotlin relay with directed unicast the
relay cannot read). One known vocabulary divergence, behavior
identical:
a rejected beacon's receive status is `"beacon"` in Python/Kotlin
and `"invalid"`/`"dropped"` in JavaScript/Rust — what is learned
(or not) is the same.

## Regenerating

```sh
.venv/bin/python android/scripts/gen_vectors.py
```

Only regenerate when a wire format changes **on purpose**, and say
so in the commit: the diff in `vectors.json` is the format change,
spelled out in bytes. A regeneration with no diff is the expected
result of running it on an unchanged tree.

## Running the whole audit

`.venv/bin/python scripts/conformance_audit.py` runs all four
suites above together, checks that regenerating the vectors is a
byte-identical no-op, and checks the freeze claims in the documents
against the tree; a missing toolchain makes the audit incomplete
rather than passed. The recorded final run is
`docs/CONFORMANCE_AUDIT.md`.

## Limits

The vectors prove byte-level agreement between implementations,
and the live pair exchanges above prove those nodes
interoperate in simulation. Neither proves radio behavior: no
vector or test frame has ever crossed a real BLE, Wi-Fi Direct or
LoRa link, and
field behavior remains inference from datasheets and platform
contracts (see `docs/HARDWARE_EXPECTATIONS.md`), labeled as
inference wherever it is stated.
