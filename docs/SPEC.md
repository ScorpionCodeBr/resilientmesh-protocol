# ResilientMesh Protocol (RMP) Specification — v1.0 (frozen)

> **Status:** v1.0, frozen (Dec/2026), after an internal
> review of this document against the four implementations in this
> repository (Python, Kotlin, JavaScript, Rust — section 14). This
> specification describes what the implementations **actually do** —
> and marks with ⚠️ what they **do not** do. External peer review, a
> community pilot and any real-radio result are **post-v1.0 limits**
> (section 14.4), not claims made here: the Android radio code has
> compiled into a debug APK but has never run on a phone (section
> 6.7), and every LoRa/BLE/Wi-Fi result in this document is simulation
> or labeled inference from datasheets and platform contracts.
> Nothing here is a promise: every claim has a test in `tests/` or a
> demonstration in `scripts/demo_mesh.py`. Earlier behavior is
> preserved except where the changelog (section 13) says otherwise.

Official language of the project: **English**.

---

## 1. Vision and principles

RMP is an open, decentralized hybrid mesh messaging protocol
(Wi-Fi / Bluetooth / LoRa) for emergencies: when cellular networks and the
internet go down, people's own devices form the network.

Principles (unchanged since v0.1):

1. **No central server.** There is no registration, login, or central
   authority to send messages. Identity is the public key.
2. **Always signed.** Every packet is signed. A message without a valid
   signature is garbage and is discarded.
3. **Simplicity before scale.** Routing started as controlled
   flooding and still falls back to it; since v0.7 a known route is
   used directly (Babel-inspired distance-vector, section 4.7) so
   unicast does not pay the flood cost when a next hop is known.
4. **Honesty about limits.** What does not work is written down (see
   section 10). An emergency protocol that exaggerates is dangerous.

---

## 2. Packet format

The packet is a **JSON UTF-8** object with the fields below (version 1).
JSON was chosen in v0.1 for being readable, auditable, and easy to
implement in any language — at the cost of larger packets. Since v0.2
there is a second, compact encoding — **CBOR, version 2** (section 2.2)
— for transports with small frames (LoRa). The logical packet is the
same in both encodings, and the signature verifies in both.

| Field | Type | Description |
|---|---|---|
| `version` | int | Wire version. `1` = JSON, `2` = CBOR. Any other version → packet rejected. |
| `type` | string | `TEXT`, `LOCATION`, `SOS`, `BROADCAST`, `PAYMENT_INTENT`, `ACK` |
| `packet_id` | string | 32 hex: the signed TTL hash-chain commitment (see below), not a freely chosen UUID. Identifies the packet together with `origin` — an id is only unique per origin, so deduplication and store-and-forward key on the (`packet_id`, `origin`) pair (section 4). |
| `origin` | string | `node_id` of the sender (SHA-256 of the public key, section 3). |
| `origin_pubkey` | string | Sender's Ed25519 public key, in base64. It travels along so any node can verify the signature without a key server. |
| `destination` | string | `node_id` of the recipient, or `"*"` (broadcast — everyone receives). |
| `ttl` | int | Remaining hops (default 5, maximum 5). Each retransmission decreases it by 1 and advances `ttl_proof` one hash step. At 0, the packet is discarded. |
| `ttl_proof` | string | Base64 of 16 bytes: the hash-chain proof authenticating `ttl` against the signed `packet_id` commitment (see below). Not signed, like `ttl` itself. |
| `timestamp` | string | ISO 8601 in UTC, creation time. |
| `payload` | object | Content, according to the type (section 2.1). |
| `signature` | string | Ed25519 signature (base64) over the fields above **except `ttl`, `ttl_proof`, the version and the signature itself**, in canonical form (JSON with sorted keys, no spaces). The version is left out since v0.2 so the same signature verifies in JSON and in CBOR (section 2.2). |

### Why is the TTL left out of the signature — and how is it authenticated?

Each retransmission decreases the TTL. If it were signed, the original
signature would stop being valid at the first hop. TTL is not content — it
is a hop counter — but leaving it merely unsigned was a real flaw, not a
free choice: a captured copy could be **inflated** back to TTL 5 and
re-injected in another region, resetting its radius forever (packets have
no age limit, section 10), re-flooding nodes through the better-TTL
dedup exception without charging the origin's budget, resurrecting a
spent copy into store-and-forward, and — at full TTL — teaching the
origin as a direct neighbor on transports that cannot name the sender.
Deduplication and the maximum of 5 bound each injection; they do not
make the radius enforceable.

The TTL is therefore authenticated by a **hash chain** whose commitment
is the already-signed `packet_id`. Let `step(x)` be the first 16 bytes
of SHA-256(x). The originator draws a random 16-byte seed, sets
`packet_id = hex(step^6(seed))`, and sends the packet at TTL 5 with
`ttl_proof = seed`. A relay spending one hop sends TTL−1 with
`ttl_proof` advanced one step, so at TTL `t` the proof is
`step^(5-t)(seed)` and any receiver can check
`step^(t+1)(ttl_proof) == bytes(packet_id)`. Claiming a higher TTL than
the captured copy held requires an earlier chain value — a 128-bit
preimage that was never disclosed; hashing only runs forward. Spending
hops is the only direction the chain allows, so no relay can restart
or raise a TTL either (the v0.8 flood-fallback TTL restart was removed
for exactly this reason — a legitimate restart is indistinguishable
from the attack; section 4.7 records the measured cost). A packet whose
proof does not authenticate its TTL is malformed: decoders reject it,
and the node answers `invalid` before deduplication, neighbor
learning, the origin's budget, delivery, relay or store, remembering
nothing — an inflated copy cannot poison the genuine one.

Honest residue: replaying a captured copy **verbatim, at the TTL it
was captured with**, remains possible — whoever heard the originator
holds the seed and can re-inject that copy at TTL 5. That is replay,
bounded by deduplication, the per-origin budget and (for payment
intents) intent deduplication and expiry; neighbor learning from a
full-TTL copy additionally requires a fresh timestamp (section 4.2),
so an old capture cannot renew a false presence. The ACK, rotation
and revocation frames still carry an unsigned TTL of their own: they
are forwarded under the control-frame budget, at most once per
TTL level per node, so inflating one buys at most one extended
flood per node of an idempotent frame — a recorded residue, bounded by the 200-byte
control-frame cap that a chain proof would break. Deflating is the
other direction: a rotation or revocation copy at a spent TTL
(1 or less) applies locally but is never remembered as seen, so it
cannot stand in for a forwarding that never happened and suppress
the healthy flood (section 4.6). The ACK follows the same rule
(section 6.6): a spent-TTL ACK copy is never remembered either,
so a deflated copy cannot cost a relay its forwarding of the
healthy ACK — which matters most for the empty-bitmap reset,
where the retransmission itself, not just the confirmation, is
at stake. One step up, a deflated-but-not-spent copy
(TTL 2, forwarded at TTL 1) must not block the healthy copy
either: control-frame deduplication remembers the best TTL
forwarded at and a strictly healthier exact copy floods again,
the router's better-TTL packet exception for control frames
(sections 4.6 and 6.6). Every control TTL is rejected outside
0..5 at decode or receipt in all four implementations, so the
staircase price is at most four budget-charged forwards per
frame per node.

### 2.2 CBOR encoding (v0.2) — the compact form

The JSON packet is ~557 bytes with its signature — too big for a
200-byte LoRa frame. The CBOR encoding (``rmp/codec.py``) carries the
same logical packet in ~194 bytes. Measured sizes (signed packets,
Ed25519 signature included):

| Packet | JSON (v1) | CBOR (v2) | Fits LoRa (200 B)? |
|---|---|---|---|
| TEXT `"hi"` (unicast) | 557 B | 194 B | ✅ yes |
| SOS `"help"` (broadcast) | 475 B | 164 B | ✅ yes |
| LOCATION (unicast, no note) | 580 B | 214 B | ❌ no — 2 fragments (section 6.5) |
| BROADCAST (official) | 521 B | 176 B | ✅ yes |
| TEXT, 500 characters | 1,055 B | 694 B | ✅ yes — 6 fragments of at most 200 B each (section 6.5) |

How the size is achieved (a CBOR map with integer keys 1–10):

| Key | Content |
|---|---|
| `1` | version (`2`) |
| `2` | type as an int code (TEXT 0, LOCATION 1, SOS 2, BROADCAST 3, PAYMENT_INTENT 4, ACK 5) |
| `3` | packet_id, 16 raw bytes (not 32 hex characters) |
| `4` | origin_pubkey, 32 raw bytes |
| `5` | destination, 32 raw bytes (or `"*"` for broadcast) |
| `6` | ttl |
| `7` | timestamp, int — microseconds since the Unix epoch (integer, not float, so the round-trip is exact) |
| `8` | payload, encoded per type (TEXT: the bare string; encrypted TEXT: `[ephemeral_pubkey, nonce, ciphertext]`; LOCATION/SOS/BROADCAST: small maps with integer keys; anything else: the dict as-is) |
| `9` | signature, 64 raw bytes (or null when unsigned) |
| `10` | ttl_proof, 16 raw bytes (the TTL hash-chain proof, section 2) |

Two things are deliberately NOT in the CBOR map:

* **`origin`** — it is the SHA-256 of `origin_pubkey` (section 3), so
  the decoder recomputes it. That saves 32 bytes and cannot change the
  meaning.
* **The version in the signature** — the signature covers the semantic
  content only (section 2), so the same signature verifies in JSON and
  in CBOR. A relay can therefore transcode a packet between encodings
  without the sender's private key: a packet received as JSON over
  Wi-Fi is forwarded as CBOR over LoRa, and the signature still
  verifies — when that CBOR spelling is faithful. Not every signed
  packet has one (see the faithful-spelling rule below), and a relay
  must never transcode into a spelling that loses signed content. `Packet.from_bytes` tells the encodings apart by the first
  byte (`{` = JSON, anything else = CBOR).

A CBOR map with a **repeated key** is malformed and must be rejected,
in packets and in every other CBOR frame (fragments, ACKs, beacons,
route updates, rotations, revocations). Decoders disagree on repeats —
a first-entry lookup and a dict's last-entry-wins read different
values from the same bytes — so a signed packet carrying a second
`ttl` entry once read TTL 5 in one implementation and TTL 0 in the
other, with the signature verifying in both (TTL is not signed).
Rejecting the frame is the only reading both sides share. The same
rule holds for the JSON encoding: a JSON object with a repeated key —
at the top level or nested in the payload — is malformed and must be
rejected, for the same reason (first-entry vs last-entry parsers read
different TTLs and different payloads from the same signed bytes).
Encoders write **canonical CBOR** for every frame (packets,
fragments, ACKs, beacons, route updates, rotations, revocations):
deterministic map order and the shortest exact float form, so the
wire bytes are a function of the logical frame alone. A dict-as-is
payload (PAYMENT_INTENT, ACK) once carried its construction key
order into the CBOR bytes, so the same packet re-encoded
differently depending on whether it had arrived as JSON (sorted
keys) or as CBOR — two relays transcoding one packet produced
different frames. Decoders still accept the older
construction-order spelling, so frames written before canonical
encoding verify and relay (and come out canonical). The conformance
vectors both implementations are pinned to are described in
`docs/INTEROP.md`.
Base64 fields (`origin_pubkey`, `signature`, `ttl_proof`, the encrypted-text
envelope, a payment intent's signature) must be in canonical form —
the exact spelling the encoder produces. Junk characters, excess
padding and non-zero trailing bits are a second spelling of the same
signed bytes, and decoders disagree on them (one discards junk, the
other rejects the packet), so a non-canonical spelling is malformed
and must be rejected.
The packet field set is exact in both encodings: CBOR keys are
exactly 1–10 and JSON carries exactly the eleven v1 fields. A missing
`ttl_proof`, or one that does not authenticate the TTL against the
signed `packet_id` commitment, is malformed in both encodings — a
packet from before authenticated TTL is rejected, not relayed as a
second spelling. An unknown
key/field or a missing signature field is malformed, not an extension
one implementation relays while another drops it. The shared
`negative_cases` conformance vectors pin these and the other
malformed spellings below as exact bytes all four implementations
reject.
One encoded packet frame is at most **1,000,000 bytes**
(`MAX_PACKET_BYTES`) at the receiver, in either encoding: a longer
frame is malformed and must be rejected before parsing or signature
verification, with the same silent drop as any malformed frame. The
cap equals the fragment-reassembly cap (section 6.5), so a packet
that could never arrive fragmented cannot arrive whole either —
without it, an unfragmented multi-megabyte packet bypassed the
reassembly cap and the per-origin packet-count rate limit (section
4.5) became a byte flood. Every other frame type — ACK, beacon,
route update, rotation, revocation, fragment — is capped at
**200 bytes** (`MAX_*_BYTES`, section 6.3) at the receiver too: a
longer control frame is malformed and must be rejected before CBOR
decoding, so dispatch on a large frame never pays repeated decodes
trying each control type — large junk reaches only the packet
decoder, once. Control frames also carry exactly the encoder's
keys (ACK/beacon/rotation/revocation 1–7, route update 1–4,
fragment 1–6 plus optional 7/8), with exact-integer keys; an extra
key is malformed even on a genuinely signed frame. Senders must
never emit an over-cap control frame: beacon names and revocation
reasons are shortened by whole characters until the frame fits,
and a route chunk whose wide metric/seqno encodings would exceed
the cap is split into single-entry frames. The behavioral
conformance matrix pins the same oversized-frame case in all four
implementations.
The sender side of that cap is a decision, recorded Dec/2026
(all four implementations): an oversized message is **refused
with a clear error naming the size and the cap — never truncated**
(that would silently corrupt it), **never accepted and then dropped
or stored** (silent loss, and an undeliverable packet polluting
store-and-forward). Every general originated API (text plain or
encrypted, broadcast, SOS, location, official announcement, payment
intent, and the CLI, which reports the refusal cleanly instead of a
traceback) caps the **encoded CBOR packet at exactly 1,000,000
bytes**: exactly the cap is sent, one byte past is refused, and a
refusal stores nothing and marks nothing seen or sent. CBOR is the
measure because it is the compact encoding and every transport can
carry it when JSON does not fit — the simulated Wi-Fi/loopback
profiles fall back to it, the Python reference's real loopback TCP
now does the same (it once sent JSON-or-nothing, so a packet within
the cap as CBOR but past it as JSON was lost on the wire while the
socket write could still report the peer reached; when neither
encoding fits it now sends nothing over TCP and counts nobody
reached there), the JavaScript and Rust nodes are CBOR-first before
their real TCP links ever see a frame (proved by a cap-sized packet
crossing real loopback TCP in each), and the Kotlin core has no TCP
at all. The cap is profile-independent: it states deliverability in
the protocol, not the radios a node happens to have today. Two
stages judge it, so a giant input is cheap to refuse and a
borderline one exact: a lower bound from the caller's own string
lengths, before encrypting, copying or signing anything (worded as
a lower bound, never as the exact size), then the real CBOR length
measured with a placeholder 64-byte signature before signing.
Measured on a shared loaded machine, indicative only: a
20,000,000-character send once cost about 318 ms in Python and was
accepted and stored, about 243–304 ms of CPU in JavaScript and
emitted a 20,000,196-byte frame, 888 ms minimum plain and 3.4 s
encrypted in Rust (release), and about 1,180 ms signed and stored
in Kotlin; each is now refused in well under a millisecond to
about a millisecond, by length alone. The honest price is one extra
CBOR encode per originated packet (about 49 µs for a small Python
message, noisy on that machine; a near-cap Rust packet's encode
roughly doubles, about 5.8 to 9.1 ms minimum, declared). A general
send that is deliverable but too big for one fragmenting profile
never throws for that: Python, JavaScript and Kotlin skip that
profile and the existing reached/store logic queues it honestly;
Rust, whose transmit path was already error-tolerant, instead hands
the whole frame to the caller's transport to judge (the simulated
medium refuses it as too large) — the same no-throw outcome, stated
as the difference it is, not as identical code. The send caps judge
originated and hand-built reliable sends; a packet another
implementation built and this node merely relays is bounded by the
receiver cap above and by the faithful-spelling rule below, and a
queue file written before these caps is judged at load (section
4.3), not kept on an old retry path. Pinned by the
behavioral-matrix case "send size cap: exact encoded cap accepted,
one byte past refused".
**Only a faithful spelling is ever emitted (Dec/2026, all four
implementations).** Encoding can succeed and still lose signed
content: the per-type CBOR form is lossy for a payload extra field
from a newer sender, a bare payload or one relying on defaults, and
timestamp spellings such as `Z`, `+00` or sub-second fractions it
re-spells; JSON has no spelling for a non-finite float. The
signature covers that content, so a lossy frame verifies nowhere —
yet a relay once emitted it and counted a neighbor reached, or
reported the packet relayed, which is silent loss dressed as
progress. Now every transmission — relay, retry, fragmented or
whole — emits only bytes of at most 1,000,000 that decode back to
exactly the signed fields, proved by round trip (the same signing
bytes, plus the same TTL, TTL proof and signature), never assumed
from the encoder succeeding. Originated packets are CBOR-faithful
by construction, so the send caps above are unchanged in effect; a
hand-built reliable packet fragments its faithful spelling, its
caps judge that spelling, a free-form `packet_id` is refused, and a
packet no spelling carries is refused with a clear error and no
side effects (nothing tracked, stored or transmitted). A packet
with no faithful spelling inside the cap at all is dropped and
counted (`undeliverable_dropped` / `undeliverableDropped`) — never
emitted partially, never counted reached, never stored for retries
that can never send it. A packet whose faithful spelling exists but
no configured profile can carry is queued honestly instead. The
declared differences, stated rather than smoothed over: Python and
Kotlin LoRa profiles are CBOR-only, so a JSON-only packet is stored
and waits for a larger radio (their reliable send fragments the
faithful spelling), while the single JavaScript and Rust profile
fragments the faithful spelling itself; and the status word for an
undeliverable broadcast is not identical — Python and Kotlin answer
"relayed", Rust "delivered", JavaScript delivers locally with the
onward failure counted. In Kotlin an encode failure (a `+0000`
timestamp, bad base64, an overlong fraction) skips that transport,
counted in `encodeFailures`, and never brings `receive` down; its
`verify()` answers false when the packet has no canonical JSON
signing spelling. JavaScript's own encode exceptions (Infinity and
kin) are closed the same way. Pinned by the behavioral-matrix cases
"relay never emits a lossy dead frame as reached", "no faithful
spelling inside the cap: dropped counted, never stored" and
"hand-built reliable: no faithful spelling refused, nothing
tracked" — case names that claim only what is true in all four, the
profile and status-word differences above deliberately excluded.
Field types in both encodings are exact and must never be coerced.
In CBOR that means: version, type code, `ttl` and the timestamp are
CBOR integers (not `2.0`, `"5"`, `5.9` or `true`; `ttl` also fits a
signed 32-bit int), packet_id/destination are bytes or text (never an
integer to stringify), TEXT/SOS text, BROADCAST text/category and a
LOCATION note are text, BROADCAST `official` is a boolean (not `1` or
`"yes"`), the encrypted-text envelope is exactly three byte strings,
and key 9 is always present (null when unsigned — a missing key is
not a second spelling of unsigned). The CBOR decoder once coerced
all of these to the signed content and verified packets the other
implementation dropped, exactly as the JSON decoder had. The same
exactness holds in every other CBOR frame: a fragment's
index/total/CRC and an ACK's total/TTL are CBOR integers (a signed
ACK carrying total `"2"` or `2.9` once verified in one
implementation and was dropped by the other), and a fragment's
optional destination/TTL keys, when present, carry their exact
type — a null is not a second spelling of absent, and a non-bytes
destination is malformed, not a fragment with no ACK address.
In the JSON encoding:
`origin`, `destination`, `packet_id` and `timestamp` are strings,
`payload` is an object, `version` and `ttl` are integers (a float
spelling such as `5.0` is malformed, as are `"5"`, `5.9` and `true`),
and `signature` is a base64 string or null (an empty string is not a
second spelling of null). Coercion once made the same signed content
reachable through numbers stringified to the signed strings and a
payload written as a list of pairs — accepted and verified by one
implementation, rejected by the other.
A CBOR frame is exactly one definite-length value: trailing bytes
after the value, an indefinite-length map/array/string
(`0xbf`/`0x9f`/`0x7f`/`0x5f` … `0xff`), a CBOR tag wrapping a field,
the simple value `undefined` (not a second spelling of null), text
that is not valid UTF-8 (never repaired to U+FFFD), and nesting
deeper than 64 levels are all malformed, in packets and in every
other CBOR frame. Each of these once decoded and verified in one
implementation while the other dropped the same bytes: trailing
bytes and indefinite lengths in the Python reference (its CBOR
library ignored/accepted them by default), tags, `undefined` and
invalid UTF-8 in the Android decoder.
The literals `NaN`, `Infinity` and `-Infinity` are not JSON and are
malformed in the JSON encoding, wherever they appear: one parser
accepted them by default (and the canonical signing form spells a
non-finite float that way, so a signed packet with a NaN latitude
verified there), while the other rejected the same bytes. A
non-finite float can still arrive over CBOR, where it is a real
float value; it simply has no JSON spelling.
Nesting has the same cap in both encodings: a JSON value deeper
than 64 levels is malformed, counted by value (the top value is
level 0, an array item or object value is its container's level
plus one, an object key is not a value — so 65 empty nested arrays
parse and 65 arrays around a scalar do not). Three implementations
always enforced it in their strict parsers; the Python reference,
whose JSON module has no cap, decoded a payload nested 100 arrays
deep that the others rejected, and a store file nested tens of
thousands deep crashed its node construction instead of being
quarantined as corrupt like everywhere else.

Entries have a cap too, in both encodings: one frame carries at
most **1,024 container entries in total** (`MAX_FRAME_ENTRIES`) —
the sum, over every map/object and array in the frame, of that
container's entries. A map entry or object member counts once (its
key and value are not two), containers nested in keys or values add
their own entries (JSON keys are strings, so none can hide in a JSON
key), and strings, byte strings and scalars are not entries,
however long — brackets and commas inside a JSON string are not
structure. Past the cap the frame is malformed whole, in packets of
either encoding and in every other CBOR frame, refused at the
container header or entry that crosses it, before its contents are
materialized — many small containers are the same attack as one
large one, so the cap is the frame total, never one container. The
cap is the wire only: a store-and-forward or payment-queue file
legitimately holds hundreds of packets and thousands of entries,
and no file load is capped by it. The bound is headroom, not a fit, like the
64-level depth bound: the largest frame any encoder in this
repository produces carries 20 entries in CBOR and 21 in JSON (a
payment-intent packet: 10 packet keys, or the eleven v1 fields, the
one-key payload, the intent's 9 fields; a
two-route update carries 12, a fragment at most 8, every other
control frame 7, and control frames are byte-capped at 200
besides), but payload extra fields from a newer sender are
tolerated, so no tight bound exists to declare; 1,024 is over fifty
times the largest real frame. It exists because the
1,000,000-byte packet cap bounded the radio, not the work: measured
(Dec/2026, simulation on the reference machine), a ~1 MB CBOR map
of ~200,000 entries cost hundreds of milliseconds of CPU to decode
in the slowest implementation, before any signature was checked,
and every node it was sent to paid it
again, signature or no signature; the JSON shape of the same cost
(~450,000 array items or 100,000 small objects inside the byte cap)
cost tens to over a hundred milliseconds of CPU in the measured
implementations. Past the cap a frame is now refused in a few
milliseconds, at its header or at the entry that crosses.
What the cap does not bound is stated plainly: work proportional to
the bytes themselves (a near-cap packet of long strings still costs
its 1,000,000 bytes to read, hash and verify, and an escape-dense
string costs its escapes). The size of a local store file at load
has its own declared cap (section 4.3), and the payment queue file
has its own (section 8). The exact boundary
(1,024 decodes, 1,025 is malformed, nested, in CBOR keys, as many
small containers, and with structural-looking strings) is pinned by
the same constructed cases in all four implementations, in each
encoding.

Two hostile-cost shapes inside those caps were closed in Dec/2026,
and the acceptance rules are stated here so a fifth implementation
does not rediscover them. A JSON integer past **4,300 digits**
(sign not counted) is malformed in the Python reference and in
JavaScript, refused on its digit count before any conversion:
4,300 digits parse exactly, 4,301 do not, and float spellings are
not digit-capped (their conversion measured fast). The bound is
the Python reference's own integer-string conversion limit, so
both parsers accept and refuse the same integers; an integer of
hundreds of digits still parses, leaving a store entry carrying
one to be dropped as a malformed entry (section 4.3), not a
reason to quarantine the file. Without the JavaScript cap, one
~1,000,000-digit integer inside the byte cap cost hundreds of
milliseconds of synchronous CPU to convert, before any signature
was checked (measured in simulation, shared machine, indicative);
refused on the digit count, the same frame costs a few
milliseconds. Recorded divergences, pre-existing and not hidden:
the Rust strict parser rejects any integer past i128 (section 4.3
states the store-file consequence), and the Kotlin parser falls
back to a double for an integer past a signed 64-bit long, which
is lossy -- no protocol field legitimately carries an integer
anywhere near either bound, so this is a malformed-input
divergence, not a wire one. The residual is also plain: a 1 MB
frame packed with at-cap 4,300-digit integers still costs on the
order of a hundred milliseconds under load in JavaScript, linear
in the bytes, with the same acceptance as the reference. And the
pre-parse scans themselves must be linear: the Python reference's
depth and entry pre-scans once tokenized with a regex that was
quadratic on an unterminated string full of escaped quotes (a
33 KB unauthenticated frame cost seconds of CPU, four times more
per doubling, so one frame at the byte cap could have held a node
for the better part of an hour, lock held, before any signature
was checked). They now walk the text once by hand, every character
visited once, an unterminated string ending the scan with the JSON
parser still the judge of validity; the Kotlin and Rust hand
parsers were checked and are linear by construction (Kotlin
measured through a labeled transcription, Rust by inspection --
its times are unmeasured, and its parser's character vector costs
roughly 4 MB for a 1 MB packet, documented, not a correctness
issue).

### 2.1 Message types and `payload`

| Type | `payload` | Use |
|---|---|---|
| `TEXT` | `{"encrypted": false, "text": "..."}` or `{"encrypted": true, "ephemeral_pubkey": b64, "nonce": b64, "ciphertext": b64}` | 1-to-1 message. Without encryption, the text is readable by anyone who retransmits it (signed, but not secret). |
| `LOCATION` | `{"latitude": float, "longitude": float, "note": "..."}` | Location. Latitude/longitude in decimal degrees (WGS84). |
| `SOS` | `{"text": "...", "latitude"?: float, "longitude"?: float}` | Distress call. Always broadcast (`destination: "*"`). |
| `BROADCAST` | `{"text": "...", "category": "...", "official": true}` | Authenticated official announcement (section 9). `category`: `alerta`, `abrigo`, `rota de fuga`, `fim do alerta`. |
| `PAYMENT_INTENT` | `{"intent": {...}}` | Signed payment intent (section 8). |
| `ACK` | `{"packet_id": "..."}` | Delivery confirmation packet (reserved; v0.4 uses link-layer ACK *frames* for fragment retransmission instead — section 6.6 — and this packet type stays reserved for future end-to-end delivery confirmation). |

---

## 3. Identity and addressing

* Each node generates **two keys** offline: **Ed25519** (signing) and
  **X25519** (receiving encrypted messages). There is no registration or
  certificate authority.
* The **`node_id` is the SHA-256 of the Ed25519 public key, in hexadecimal**
  (64 characters). The address IS the identity: whoever has the public key
  computes the address; whoever does not have the private key cannot sign
  as that node.
* The receiver always verifies: `SHA-256(origin_pubkey) == origin`. If it
  does not match, the packet is a forgery and is discarded.
* Keys are saved in a PEM file with permission `0600` (only the owner reads
  it): two concatenated PKCS#8 blocks, signing key first, written
  atomically (temp file + rename); a corrupt file is an error, never a
  silently generated fresh identity. The honest file is some 238 bytes
  and carries no rotation history, so every implementation refuses an
  identity file past 65,536 bytes by size, before reading or parsing
  it: exactly 65,536 bytes loads, one byte past is refused intact
  (never trimmed or overwritten, including by a load-or-create door),
  the error names the size and the cap, and within the cap the blocks
  are counted before any key is parsed. Only a missing file is ever
  created fresh. **Whoever loses the private key loses
  the identity** — there is no "forgot password" in a decentralized system.

Implementation: `rmp/identity.py`, `rmp/crypto.py`; the same file format in
`impl-js/identity.mjs` and `impl-rs/src/identity.rs` — a file written by one
loads in the others with the same `node_id`.

---

## 4. Routing: controlled flooding, distance-vector since v0.7

Since there is no server or routing table, v0.1 uses **controlled
flooding**. Each node, upon receiving a packet, does the following, in this
order:

1. **Have I seen this (`packet_id`, `origin`) before?** → Discard
   (duplicate). The origin is part of the key: a `packet_id` is only
   unique per origin (the origin chooses it, and it travels in
   cleartext), so keying on the id alone let any node race a validly
   signed packet of its own reusing a learned id ahead of the
   genuine one — the genuine packet then read as a duplicate and was
   neither delivered nor relayed. Store-and-forward keys its entries
   the same way, so the reused id cannot replace or block the stored
   genuine packet either. A forged copy claiming the genuine origin
   still cannot poison the entry: only verified packets are
   remembered (step 2). Each node remembers the last 10,000 pairs
   by default; the cap is a node constructor option with that
   default (`max_seen_packets` in Python, `maxSeenPackets` in
   JavaScript and Kotlin, and the `NodeOptions.max_seen_packets`
   field in Rust; each validated >= 1), so a busy deployment can
   raise it and a small-memory one can shrink it — past the cap
   the oldest pair is forgotten and a very old copy would be
   processed again. This prevents infinite storms, even
   in meshes with cycles (A→B→C→A). Exception: a copy with MORE hops
   left than the best copy already processed is processed again
   (relayed further) — a node that first heard the packet via a long
   detour must not let that stale copy starve the nodes behind it
   (section 4.1, `docs/ROUTING_AT_SCALE.md`).
2. **Valid TTL and proof?** → `ttl < 0` or `ttl > 5`, or a
   `ttl_proof` that does not authenticate the TTL against the signed
   `packet_id` commitment (section 2) → `invalid`, remembered
   nowhere: an inflated copy cannot poison the genuine one, teach a
   neighbor, or charge the origin's budget. `ttl == 0` with a genuine
   proof → discard (hops exhausted) — and a TTL-0 copy is dropped
   WITHOUT being remembered, so a later live copy of the same packet
   is still processed. Invalid packets (steps 3–4) are likewise not
   remembered, so a forged copy cannot make the genuine packet look
   like a duplicate.
3. **Coherent origin?** → `SHA-256(origin_pubkey) != origin` → discard.
4. **Valid signature?** → No → discard, without replying to the sender
   (no information is given to attackers).
5. **Is the origin inside its packet budget?** → No → discard
   (per-node rate limiting, section 4.5). The packet is not delivered,
   not relayed, not stored — and no reply is sent.
6. **Is it for me (or broadcast)?** → Deliver to the application (inbox).
7. **Is there a hop left beyond this node (TTL 2 or more)?** →
   Retransmit to all neighbors with TTL−1 and the `ttl_proof`
   advanced one hash step. A copy that arrives at TTL 1 ends here:
   it is still delivered locally (step 6), but a relay could only
   send it on at TTL 0, which step 2 drops without delivery — so it
   is neither retransmitted nor stored (`dropped` for a unicast
   addressed elsewhere, `delivered` for a broadcast whose last hop
   ended here). It stays remembered at TTL 1, so a later copy with
   more hops left is still processed and relayed.
8. **Specific destination not reached by anyone?** → Store in
   store-and-forward (section 4.3) to try again later.

TTL is the **maximum number of hops (transmissions)**. With TTL 5, a packet
crosses at most 5 transmissions (e.g. A→B→C→D→E→F).

Since v0.7 (section 4.7) a node that knows a route to the destination
sends the packet directly to its next hop instead of flooding it.
Step 7 above ("retransmit to all neighbors") then becomes "send to
the next hop, falling back to flooding when the next hop is
unreachable". Everything else in this section — dedup, TTL,
signature and budget checks, store-and-forward — is unchanged.

### 4.1 Honest limits

* Flooding **does not scale** to thousands of nodes: each message is
  retransmitted by almost the entire network. For a local emergency
  (neighborhood, small town, shelter), it is acceptable. Since v0.7,
  distance-vector routing (section 4.7) sends unicast packets
  directly to their next hop instead — measured cost equals the
  shortest path exactly — but broadcasts, SOS, and packets with no
  known route still flood, and TTL 5 still caps reach. Protocols with
  a routing table (BATMAN, OLSR, Babel) were the next step — see
  ROADMAP.md; Babel-inspired distance-vector is now implemented.
  Measured (`docs/ROUTING_AT_SCALE.md`, `scripts/scale_sim.py`): on a
  grid with ~8 neighbors per node, one flooded message costs 9
  transmissions at 10 nodes and ~79 at 200 nodes (the 5-hop
  neighborhood, capped by TTL 5), 5–25× the shortest path; overall
  delivery falls with size because pairs end up more than 5 hops
  apart, while delivery within TTL 5 is 100%.
* There is a "best route" choice since v0.7 (section 4.7): one route
  per destination, lowest metric wins, with Babel's feasibility
  condition keeping it loop-free. Before v0.7 there was only "it
  arrives by some path".
  (Since v0.7, a node that first hears a packet via a long detour
  re-relays it when a copy with more hops left arrives, so a stale
  copy cannot starve the nodes behind it — see step 1 above.)
* There is no delivery guarantee for small packets or broadcasts:
  the sender does not know whether they arrived. Fragmented unicast
  packets sent with `send_text_reliable` are the exception: the
  receiver ACKs them and the sender resends the missing fragments
  (section 6.6).

### 4.2 Neighbor discovery

A node learns a neighbor in two ways: when it **receives a packet
directly from it** and — since v0.5 — when it
**receives its signed presence beacon** (section 4.4). "Directly"
matters: the origin of a relayed packet may be several hops away, and
the origin of an unverified packet may be forged, so neither makes
the origin a neighbor. Where the transport reports who handed over
the frame, that sender is the neighbor (the Python reference); where
it cannot (the Android radios today), only an unrelayed packet
(full TTL, proof genuine) whose signature verifies **and whose signed
timestamp is fresh** (within 300 s, the beacon window) teaches the
origin as a neighbor — an old captured full-TTL copy still delivers,
but it no longer renews a false presence.
Beacons are how
a node finds out who is in direct radio range *before* anyone sends a
message, and how it learns their X25519 keys for automatic encryption.
A neighbor learned from a packet alone expires after the same
silence horizon as a beacon neighbor (section 4.4) and at most 256
such packet-heard neighbors are remembered, longest-silent forgotten
first — before this, a packet-heard neighbor never expired and
nothing capped it, so every sender that ever spoke stayed a
"current neighbor" for the whole run, and the queued-send retry
(and, on Android, the reached-neighbors approximation) kept
treating a long-gone peer as in range. A node is also never its
own neighbor: a relayed copy of its own packet or an echoed copy
of its own beacon (current id or a retired alias) teaches nothing.
Transmission itself still needs no prior discovery (flooding), but
encryption to a neighbor now does not need a manual step either.
Since v0.7, being a neighbor is also the trust boundary for routing:
a route update is accepted only from a current neighbor (section 4.7).

### 4.3 Store-and-forward

When the destination is not reached (offline, out of range), the node stores
the packet and tries again when the destination reappears — whether because a
neighbor sent something (discovery) or via an explicit attempt
(`node.retry_pending()`).

* Time to live: 24 h (configurable). Capacity: 500 packets **and**
  8,000,000 encoded JSON packet bytes (`DEFAULT_MAX_STORE_BYTES` in
  all four implementations, the inbox's bound; a store option only —
  `max_bytes` / `maxBytes` — not a node option); past either cap it
  discards the oldest first (FIFO by `stored_at`, ties in insertion
  order), never the entry just added or replaced. See the fixed
  entry below for the accounting, the save-error contract and the
  residuals.
* Optional persistence in a JSON file (survives restarting the node):
  one JSON object keyed by `origin:packet_id`, each entry
  `{destination, packet, stored_at, attempts}` with `stored_at` in
  epoch seconds, rewritten atomically (temp file + rename) on every
  change — a retry sweep's many changes coalesce into one rewrite
  at the end of the sweep, one received frame writes at most once,
  and a truly TTL-only better copy requests no rewrite at all --
  see the fixed entries below — owner-only
  (mode 0600) where the platform has file modes;
  a corrupt or unreadable file starts empty (quarantined aside,
  evidence preserved). Inside a valid object, malformed entries
  (unparseable packet, non-numeric `stored_at`, negative
  `attempts`) are dropped at load in all four implementations —
  never left to crash a retry; the destination is derived from
  the packet, not trusted from the entry. Expiry and both
  capacity caps apply on load too (newest kept, cap evictions
  counted; an oversized queue is trimmed, never quarantined for
  its size), and a future `stored_at` is clamped to now so it
  cannot evade expiry — and that clamp is written back during
  load itself, not left for a later mutation: a node that loads,
  mutates nothing and stops otherwise left the future value on
  disk, so every restart re-clamped it and the entry never
  expired (a ten-years-future entry was still pending after
  restarts 25 hours, 30 days and 5 years later; fixed Dec/2026
  in all four implementations, behavioral-matrix case "future
  stored_at clamp persisted at load, expiry survives restart").
  A clean load rewrites nothing, and a failed write-back is
  recorded as the store's save error, never a crash — only a
  restart could then re-clamp. A `stored_at` no epoch time can
  hold (a JSON integer with hundreds of digits) is a malformed
  entry, dropped like the others — with one recorded divergence:
  the Rust strict JSON parser rejects any integer past i128, so
  such a file is quarantined whole there (evidence preserved,
  queue empty) instead of losing only that entry; no
  implementation crashes on it. The Python
  reference (`rmp/store.py`), the JavaScript node
  (`impl-js/store.mjs`) and the Rust node (`impl-rs/src/store.rs`)
  read and write this same format — a file from one loads,
  retries and delivers in the others. Identity persistence is
  the section 3 PEM file, likewise shared (`rmp/identity.py`,
  `impl-js/identity.mjs`, `impl-rs/src/identity.rs`); inbox,
  neighbors, routes, seen ids and the key registry are not
  persisted by any of them, so a restarted node relearns them.
  One writer per file: there is no locking.
* A queue written before the send caps is judged at load, in all
  four implementations (Dec/2026): an entry with no faithful
  spelling of at most 1,000,000 bytes (section 2.2) is dropped and
  counted (`undeliverable_dropped` / `undeliverableDropped`), its
  valid neighbors intact — including a packet past the cap as JSON
  but faithful under it as CBOR, one exactly at the cap, and a
  20,000-byte packet, because 15,104 is a path cap, never a queue
  rule. There is no infinite retry and no false delivered for the
  dropped entry. JavaScript, Kotlin and Rust write the drop back
  during load; Python does not, so the next load drops it again
  (and any real save serializes the queue without it) — a declared
  difference, not identical code. The store's direct `add` door
  differs too: Python and Kotlin refuse the undeliverable there,
  counted, while JavaScript and Rust accept a directly assembled
  entry and the first retry removes it, counted; this section's
  rule covers load and the node paths, not that direct door in all
  four. The payment queue (Python only, section 8) transmits
  nothing and keeps its signed promises whole, large ones included.
  Pinned by the behavioral-matrix case "pre-cap queue drops the
  undeliverable at load, valid neighbors survive".
* This is **not** guaranteed delivery: it is "try again later". For
  fragmented unicast packets, `send_text_reliable` adds ACKs and
  retransmission on top (section 6.6) and stores the packet when it
  gives up, so a later retry can still deliver it.
* Fixed (Dec/2026): a packet originated with nobody in range is
  stored at the origin instead of vanishing. Store-and-forward used
  to apply only at relays — a relay can only store what it heard,
  so a message (or SOS) sent before any neighbor was discovered, or
  with every radio refusing the frame, went nowhere and was kept
  nowhere, while the sending screen cleared the text as if it had
  left the phone. Now the origin stores the packet when the
  transmission reached nobody at all, and retries it when the
  destination appears (for a broadcast/SOS, when any neighbor
  appears; reaching any neighbor hands a broadcast to the mesh and
  removes the stored copy). When at least one neighbor was reached
  the origin does not store: the relay that heard it owns the
  retry, and an origin copy would linger in the queue after
  delivery, evicting packets that still need it. Stored broadcasts
  expire with the same 24 h bound — a day-old SOS is not retried
  forever.
* Fixed (Dec/2026): a queued packet is also retried once per
  beacon round when its destination is already a known neighbor
  (or a broadcast with any neighbor present, or routed via a
  current neighbor). The other retry triggers fire only when a
  *new* neighbor appears, which misses the ordinary order on a
  real phone: the destination is discovered first over BLE, a send
  is queued because the radio that can carry the frame is not up
  yet (Wi-Fi Direct group not converged, frame too large for the
  BLE link), and then that radio comes back — the destination
  never becomes "new" again, so nothing retransmitted the packet
  and it sat queued until expiry (or a restart erased the
  in-memory queue) while the sending screen had promised it would
  go out. The per-round retry is filtered to destinations with a
  plausible path, so a packet for an absent destination is not
  re-flooded every round. Inference from the code, not a phone
  measurement.
* Fixed (Dec/2026): the store keeps the best copy of a packet — a
  copy arriving later with more TTL left replaces the stored one
  (`rmp/store.py`, `PacketStore.add`; mirrored in the Kotlin
  `PacketStore`). The original storage time and retry count are kept,
  so the expiry still runs from the first store. See
  `docs/ROUTING_AT_SCALE.md`.
* Fixed (Dec/2026): a packet queued at its origin keeps its full
  TTL radius on retry. It was stored before any successful
  transmission, but the Python and Kotlin retries spent a hop
  unconditionally, as a relay would, so a node at exactly the TTL
  limit never got it (and the queued SOS copy was deleted after the
  short retry). Own and retired-alias copies now go out at their
  stored TTL and proof, relay copies forwarded, and a dead relay
  copy (TTL at or below 0, which only a hand-edited store file can
  hold) is dropped instead of retried until expiry — mirroring the
  JavaScript and Rust nodes.
* Fixed (Dec/2026): a relay copy at TTL 1 is no longer transmitted,
  stored, or reported delivered, in any of the four implementations.
  Forwarded, it could only leave at TTL 0 — dropped without delivery
  by every node (section 4, step 2) — yet the link layer reported the
  destination reached, so the packet read as relayed, and a stored
  copy retried later was removed and counted delivered while the
  destination's inbox stayed empty (with the destination absent, it
  re-flooded dead on every retry until expiry). A TTL-1 copy now ends
  at the node it reached — delivered locally if it is for that node
  or a broadcast, dropped unstored otherwise, remembered so a
  better-TTL copy still relays — and a legacy store file's TTL-1
  relay copy is dropped on retry without a transmission or a false
  delivery. This node's own queued TTL-1 packet is not a relay copy:
  it still goes out at TTL 1 and a neighbor receives it. Delivery
  reach is unchanged (the TTL-0 copy never delivered); what changed
  is the dead traffic and the false success. Proven by the mirrored
  TTL-1 case in the behavioral matrix (`scripts/behavioral_matrix.py`).

* Fixed (Dec/2026, all four implementations): the queue is bounded
  by bytes as well as by count, and a failed save never crashes a
  node. No wire format, acceptance rule or store-file format
  changed (section 14.3): this is local queue accounting, the file
  carries no sizes, and old files load. The count cap alone allowed
  500 packets of up to the 1,000,000-byte receiver cap (section
  2.2) — roughly 500 MB of queue, and because the JSON file is
  rewritten whole on every change, roughly that much written again
  per stored packet at full size. Frames that large are a Wi-Fi/BLE
  or TCP shape, not a LoRa one, and ordinary text never comes near
  either bound; the byte cap only prices large payloads. A packet
  charges its encoded JSON length in every implementation — the
  spaced, sorted-key spelling the reference writes
  (`json.dumps(sort_keys=True)`; the JavaScript, Kotlin and Rust
  encoders spell the same separators, key order, ASCII escaping and
  float form, so the same packet charges the same bytes) —
  deliberately JSON even where that implementation's inbox charges
  the CBOR-preferred length, because the store file is JSON. Entry
  bookkeeping (`destination`, `stored_at`, `attempts`) is not
  charged, so the file on disk is somewhat larger than the charged
  total; occupancy is exposed (`stored_bytes` / `storedBytes` /
  `stored_bytes()`, with one recorded divergence: the Rust reader
  does not prune expired entries first, the other three do). Sizes
  are cached per entry in memory and re-measured on load. Eviction
  is a loop, not one discard, because one large packet can put the
  queue many packets past the cap: oldest first until both caps
  hold, evictions counted (`evicted`), never the entry just added
  or replaced and never the last entry — a packet larger than a
  (configured) whole byte cap is kept alone rather than the queue
  refusing the newest mail, exactly as the inbox keeps its newest.
  The replacement path is re-accounted too: the key is only
  (`origin`, `packet_id`), so an id-reusing better-TTL copy can swap
  a small packet for a large one, and it keeps its original
  `stored_at`, so the caps evict others, never the copy just
  accepted. A packet JSON cannot spell at all is refused before
  anything is mutated or evicted, never stored at a silent zero
  charge (only direct misuse can build one; a relay copy verified
  first and an originated packet was signed over that spelling).
  Validation has one recorded divergence, matching each store's
  existing `max_packets` rule: Python, JavaScript and Rust refuse a
  byte cap below 1, while a directly built Kotlin store coerces it
  to 0 — "the newest only", never a crash and never unbounded.
  Load applies both caps, newest kept and evictions counted: a
  legitimate pre-upgrade queue over the byte cap but within the
  store-file load cap declared below loads and trims once instead
  of being quarantined and lost. The save-error contract is now the same in
  all four — it used to diverge, Python and JavaScript raising from
  the mutating call while Kotlin recorded the failure and the Rust
  node discarded the store's error, so a full disk crashed the
  Python/JavaScript receive path for a packet that had already been
  relayed and remembered, and crashed it again for every later
  stored packet. Now no store mutation raises or errors for I/O,
  the foreign-PEM refusal included: the failure is recorded
  (`last_save_error` / `lastSaveError`, surfaced as the node's
  `store_error` / `storeError` / `store_error()`), the in-memory
  queue stays authoritative, and the next successful save persists
  it whole and clears the error. The Python CLI says so at once when
  it matters: a send that queued a packet whose queue file could not
  be written adds a "queued in memory only" warning (only a queued
  packet warns, so a send that reached a neighbor never borrows an
  earlier failure's warning; `/pending` still shows that failure),
  and an I/O error before anything was queued is reported as a
  failed send, never as queued. Honest residuals: the whole-file
  rewrite per change remains — bounded near 8 MB plus bookkeeping
  at the default cap (a single kept oversize packet excepted), not
  cheap; a journal or database is post-v1.0. There is no per-origin
  store quota, so a Sybil flood of large packets evicts honest
  queued mail faster than the count cap did — the same trust model
  as before (section 10), declared rather than fixed here. A queue
  held only in memory on a full disk is lost on restart, the
  recorded save error is the only signal, and nothing retries the
  save until the next mutation. And the one-time load of a
  pre-upgrade oversized file within the load cap parses it whole
  before trimming it.
  Pinned by the behavioral conformance matrix (byte budget, better
  copy, load trim and full-disk cases).
* Fixed (Dec/2026, all four implementations): the store file has a
  declared load cap, checked by file size before any of it is read:
  `4 * max_bytes + 1,000,000 + 65,536` bytes — 33,065,536 at the
  default 8,000,000-byte budget. The queue's own count and byte
  caps only apply after the whole file has been parsed, so without
  this a runaway, hand-grown or hostile file was unbounded startup
  work and memory: measured (Dec/2026, shared reference machine,
  so the seconds are indicative, not a benchmark), a 33,348,890-byte
  file of 48,000 entries cost roughly 9 to 19 seconds to parse in
  the Python reference, against under a millisecond to refuse it by
  size — and that file is past the declared default cap. The formula
  is headroom, not a fit: an honest file holds at most the byte
  budget of encoded packets plus much smaller bookkeeping, except
  that a single newest packet larger than the whole budget is kept
  alone (above), so the 1,000,000 term — the wire packet cap,
  section 2.2 — allows one maximum wire packet even under a tiny
  custom budget, and 64 KiB is bookkeeping slack; without that term
  the cap could refuse the store's own file, a case pinned by test
  in all four implementations. A file of exactly the cap loads. One
  byte past it, the file is refused untouched: not read, not parsed,
  not quarantined or renamed, and no later save overwrites it —
  unread contents are neither known corrupt nor known ours to
  replace, and may be a queue written under a far larger budget.
  The store starts empty in memory, the load error names the actual
  size and the cap, and every later save refuses with that reason of
  its own (never the foreign-PEM one) until the operator moves or
  shrinks the file, or raises the budget, and restarts. Within the
  cap, load is unchanged: PEM refusal, corruption quarantine, and a
  legacy pre-byte-cap queue loading and trimming once. No wire
  format or store-file format changed. Honest limits: the size is
  measured once, before reading — one writer at a time is the
  store's model, so a file growing mid-load under a second writer is
  not rechecked; a packet handed to the store API directly, past
  the 1,000,000-byte wire cap no node path accepts, can still write
  a file a tiny budget then refuses at load (refused untouched, not
  lost); and work within the cap is bounded, not cheap — a file at
  the cap still parses whole once. The payment queue file was left
  without a load cap at that point, deliberately: no count or byte
  budget existed for queued intents yet, so a load cap alone could
  have refused a queue the software itself legitimately grew. That
  named item has since landed as one piece — the intent budget, its
  declared load cap and corruption quarantine together (section 8).
* Fixed (Dec/2026, all four implementations): the store file also
  has two declared entry load caps, because the byte cap alone
  admits millions of tiny tokens — measured in simulation on a
  shared loaded machine (CPU time, indicative), a file at the
  33,065,536-byte cap holding roughly 2.8 million tiny top-level
  members, or one array of roughly 16.5 million zeros, cost
  seconds of synchronous CPU and up to roughly twenty times the
  file in memory at startup in every implementation, before the
  queue's own caps could apply. The caps, the same in all four:
  top-level members at `4 * max_packets + 512` and container
  entries in total — object members plus array items, top level
  included — at `1,040 * max_packets + 65,536` (2,512 and 585,536
  at the default 500-packet queue; 1,040 is the wire packet's
  1,024-entry cap of section 2.2 plus entry bookkeeping, so a
  queue this software writes, even of maximum-container packets,
  sits well inside both). Exactly at a cap loads normally. One
  entry past either, the file is refused intact, never trimmed to
  the cap: the same refusal as the byte cap above — empty in
  memory, not quarantined or renamed, no later save overwrites
  it, the load error names the cap crossed without claiming a
  total nobody counted — until the operator moves the file or
  raises the packet cap and restarts. The byte cap is still
  judged first, by size. Declared break: shrinking a
  configuration past those multiples, or a legacy queue grown
  far past them (20,000 valid packets against a 500-packet queue,
  say), is now refused untouched instead of loading and trimming
  once; raising the cap back loads it whole, and nothing is lost
  either way. The hand parsers (Kotlin, JavaScript, Rust) charge
  each entry inside the parse, before building it or reading its
  key — duplicates count as encountered, the top-level cap is
  named when one member crosses both, and the parse stops at the
  crossing entry, so damage later in the file is never reached
  and such a file is refused rather than quarantined. Python
  proves the total cap from a fast upper bound (commas plus
  containers; strings only inflate it) and pays an exact hand
  scan, stopping at the crossing, only for a file that could be
  past it; inside the bound the platform parser runs and the
  top-level cap is the parsed object's size — so repeated
  top-level keys inside the bound still collapse there, the
  pre-existing divergence that this load never rejected
  duplicates, now bounded rather than removed. Malformed or
  over-deep files within the caps quarantine exactly as before,
  in all four. Measured after, same simulation and machine: the
  two hostile shapes refuse in roughly 0.03-0.8 s of CPU
  depending on implementation and shape (from roughly 1.1-4.3 s),
  honest 500-packet queues unchanged within noise. Honest limits:
  the file is still read whole up to the byte cap — the caps bound
  the parse, not the read (Rust also still collects the text into
  a character vector first, roughly four bytes per character);
  work up to a cap is proportional to that cap, by design; a
  packet handed to the store API directly, past the wire entry
  cap, is not covered, as with the byte cap; and the payment
  queue's file keeps its section 8 byte cap without entry caps
  for now, a named residual. Pinned by the behavioral-matrix case
  "store entry caps refused intact, exact caps load" — the same
  exact-cap, one-past, untouched-after-save and honest-trim cases
  in all four implementations.
* Fixed (Dec/2026, all four implementations): pending packets read
  oldest first by `stored_at`, ties in the order the entries
  arrived in — the same tie rule eviction uses. Retrieval used to
  trust map order, but the Kotlin, JavaScript and Rust stores save
  canonical JSON with sorted keys, so a reloaded queue iterated by
  `origin:packet_id` — random packet ids, not age — and a
  hand-edited file could list entries in any order at all; retry
  order after a restart was a coin flip, and two Kotlin queue tests
  passed or failed on the ids they happened to draw. The queue is
  small, so reads sort stably by `stored_at`; no file format
  changed, and same-timestamp entries keep their arrival order
  within one run or one file (a sorted-key save cannot remember
  more than that for a tie).
* Fixed (Dec/2026, all four implementations): a retry sweep writes
  the store file once, not twice per packet, and a save no longer
  re-serializes packets that did not change. The whole-file rewrite
  per change above made the sweep quadratic in queue size — no rate
  limit bounds it, and it fires in exactly the moment the store
  exists for, when a destination reappears. Measured in simulation
  at the declared caps (shared reference machine, CPU time, so the
  numbers are indicative, not a benchmark): a full sweep cost
  roughly 2.0-2.6 s of CPU in the Python reference and 6.5-12.8 s
  in JavaScript, and one small honest packet stored at the byte cap
  cost 27-164 ms across the four, most of it re-spelling unchanged
  packets. Now the store has a batch scope (same semantics in all
  four: mutations inside change the in-memory queue at once and
  mark it dirty; the outermost exit writes once, atomically, if
  anything changed, on the exception path too; batches nest; a
  batch that changed nothing writes nothing), every retry sweep
  runs inside one, and each stored packet's serialized spelling is
  cached in memory and invalidated only when that entry changes,
  so a save is an assembly of cached fragments plus the same atomic
  write (text then; Python and JavaScript have since moved the cache
  to bytes -- the measured item below). The file is
  byte-identical to what the uncached serializer wrote, proven per
  implementation against its own old output across mutations, caps,
  prune, escapes and legacy files; no wire or store-file format
  changed, old files load, and quarantine, caps, the load cap,
  permissions and the save-error contract are untouched. A sweep
  is proven by counting saves, not only by time: 1 where 2 per
  packet ran before. Measured after, same simulation: a sweep that
  delivers the whole queue costs a few milliseconds of CPU in all
  four (a partial sweep pays one save of what remains), a small
  packet stored at the byte cap costs roughly 9-30 ms, and the
  JavaScript load at the cap fell from about 1.7 s to about 0.1 s
  (its string spelling and strict parser no longer walk ordinary
  characters one by one; rejection semantics proven unchanged
  against the old implementations, wire vectors byte-identical).
  Durability, stated plainly: a crash inside a sweep leaves the
  pre-sweep file. No packet stored before the sweep is lost — the
  guarantee that matters. Packets delivered during it may be
  retried after a restart (at-least-once; deduplication already
  handles copies), attempt counts may lose the sweep's increments,
  and a packet first stored inside the scope is durable only at
  its exit, like every other change the scope made (the Kotlin
  store is the one exception: its batch is per-thread and
  transmission runs outside it, so mail a synchronous reply stores
  reaches the file at once). Transmit order is unchanged — the
  attempt is still marked before transmitting and the delivered
  packet removed after; only when those marks reach the file
  moved, from each step to the end of the sweep. Honest limits: a
  single change outside a sweep still rewrites the whole file,
  bounded near 8 MB plus bookkeeping at the default cap — then
  still above roughly 10 ms of CPU at the cap in three of the four,
  which was the recorded trigger to re-examine an append-only
  journal and the in-memory copies a save still made; both were
  re-examined with measurements below (the journal stays rejected:
  a format change in four languages with compaction, torn-tail and
  quarantine semantics). Only the
  Kotlin store fsyncs before the rename; the other three rely on
  the rename alone, so power loss can still lose the newest save
  there, as before. The fragment cache costs memory about the size of
  the file again, and the first save after a load may spell entries
  the load did not. Simulation and code measurement only — no
  phone, radio or field measurement is claimed.

* Fixed (Dec/2026, all four implementations): a truly TTL-only
  better copy requests no store save, and one received frame
  rewrites the store file at most once. A better-TTL copy is not
  charged to the origin's rate limit -- an honest mesh delivers
  better copies naturally, and charging for them would block honest
  origins -- so rewriting the whole queue file for each one priced a
  free, replayable frame at the most expensive thing the store does.
  Now a replacement equal to the stored packet in every field except
  `ttl` and `ttl_proof`, at the same encoded size, with nothing
  evicted, lands in memory (cached spelling included) and requests no
  save: it piggybacks on the next real save, which serializes the
  current queue whole. Durability, plainly: a crash before that save
  leaves the old-TTL entry durable -- the same packet with fewer
  hops left, its original `stored_at` and attempts intact -- so only
  the improvement is lost, never the mail; and inside a batch a
  TTL-only improvement alone does not dirty the scope, while with a
  real mutation the one exit save includes it. Anything else reusing
  the id saves normally: a different destination or payload even at
  the same size (the fields are compared, not just the size), a
  changed encoded size -- a second TTL digit included -- and any cap
  eviction. An expiry pruned by the same add is a real mutation and
  keeps its own save, once, in all four implementations; the expired
  entry is gone, so no later free copy can re-trigger it, and the
  TTL-only improvement itself adds no save on top of it. The rate
  limiter is untouched. Measured in simulation at a full queue
  (shared reference machine, CPU time, indicative): a better-TTL
  copy fell from roughly 21.7 to 0.5 ms in the Python reference and
  from roughly 188 to 2.1 ms in JavaScript (380 packets, a roughly
  7.9 MB file), with the saves counted in tests -- 0 where one per
  copy ran before. The frame scope is the same idea one level up: a
  frame from a new neighbor used to write the file twice, once for
  the discovery sweep and once for storing the frame's own packet;
  the whole receive dispatch now runs inside one store batch, so a
  received frame costs at most one whole-file write, at the outermost
  exit, exception path included, transmit order unchanged and
  application callbacks still observing the frame's mutations already
  on disk. A crash mid-frame leaves the pre-frame file, as a crash
  mid-sweep always did: nothing stored beforehand is lost, and a
  packet the frame stored is durable when receive returns. One
  recorded shape difference, not a divergence of the bound: the
  Kotlin batch is per-thread and transmission runs outside it, so
  mail a synchronous reply stores mid-frame is a second frame with
  its own one save, durable at once. No wire format, acceptance rule
  or store-file format changed (section 14.3); pinned by two
  behavioral-matrix cases (TTL-only better copy, one save per
  received frame). Honest limit, re-examined against these numbers:
  a single real change outside a batch still rewrites the whole store
  file, bounded near 8 MB plus bookkeeping at the default cap.
  Measured in simulation at that cap at that point (shared reference
  machine, CPU time, indicative): an isolated add cost roughly
  24.1 ms in Python, 30.1 ms in JavaScript, 15.4 ms in Kotlin and
  8.8 ms in Rust. The Python and JavaScript figures have since fallen
  by roughly two-thirds to three-quarters without any format change
  (next item); the Kotlin and Rust shapes were measured again there
  and kept. That cap is a large-payload shape -- ordinary text
  reaches the 500-packet cap near 0.4 MB, where a save costs a few
  milliseconds -- and one origin is rate-limited to 30 packets a
  minute, with the rate-free better-TTL hole above now closed, so the
  cost is user-invisible in honest use. Where a fast local link (a
  Wi-Fi or TCP shape, not LoRa) can actually deliver it, sustained
  many-origin flooding at the byte cap can still spend a substantial
  fraction of a core and, where the save fsyncs (Kotlin), amplify
  flash writes far beyond the bytes stored; that is the same Sybil
  regime in which honest queued mail is already evicted (section 10),
  declared rather than fixed. An append-only journal was re-examined
  against these numbers and remains rejected for v1.0, post-v1.0 at
  most: it is a store-format change in four implementations
  (compaction, torn tail, quarantine and cross-implementation
  loading) bought for a regime honest traffic does not reach.
  Revisit if the byte cap is raised, if large-payload
  store-and-forward becomes a primary use, or if a real device
  measurement -- none is claimed here -- shows the save stalling
  honest traffic. Simulation and code measurement only -- no phone,
  radio or field measurement is claimed.

* Fixed/measured (Dec/2026): a save no longer copies the whole queue
  through one string in Python or JavaScript, and the same idea was
  measured and rejected in Rust and Kotlin. Criteria were fixed in
  advance: at least 20% of save CPU saved at the byte cap, and the
  file byte-identical. In Python each entry's fragment is now cached
  as UTF-8 bytes and written in bounded ~256 KiB chunks (a fragment
  larger than the chunk goes out whole); measured in simulation
  (shared machine, CPU medians, indicative; 380 entries, a roughly
  7.9 MB file), a save at the cap fell from roughly 15.8 to 4.0 ms
  and an isolated add from roughly 18.5 to 5.0 ms in the paired run
  -- the cost had been allocating one whole-queue string, not the
  encoding. In JavaScript each packet's bytes are cached from the
  measurement that charged them and a save concatenates buffers into
  the same one contiguous write; two paired runs put a save at the
  cap at roughly 27.8/22.0 ms before and 10.3/6.4 ms after (load
  dependent), an isolated add at roughly 11-13 ms median under load.
  Byte identity is proven per implementation against the uncached
  serializer rebuilt from the logical state, raw bytes included, with
  chunk-boundary and warm-cache mutation cases; no wire or store-file
  format changed, and batch, TTL-only, caps, quarantine, permissions
  and the save-error contract are untouched. Rust was rejected on
  measurement: the serialization copy is only roughly 6-12% of a
  write-bound save (below the 20% gate by construction), and the best
  scatter shape gained 4% on few-large queues while losing 4% on
  many-packet ones, so the single contiguous write stays. Kotlin was
  rejected on an operation-level JVM simulation (labeled as such --
  not the compiled core, not a phone runtime): the best shape saved
  roughly 5-16% of save CPU, ASCII compact strings are already cheap,
  and its fsync before the rename dominates the wall time. One named
  optional candidate is recorded, not implemented: an allocation-free
  code-point comparator for the canonical key sort, a roughly
  1.6-2.0 ms slice, borderline, which needs its own 20% measurement
  on the compiled core before anyone adopts it. Honest limits,
  unchanged: the whole roughly 8 MB file is still rewritten on every
  real change, so the write itself and its flash wear remain exactly
  as before -- only in-memory copies went away; only the Kotlin store
  fsyncs; and an append-only journal remains rejected for v1.0 with
  the same revisit triggers as above (the byte cap raised,
  large-payload store-and-forward as a primary use, or a real device
  measurement -- none claimed here -- showing the save stalling
  honest traffic). Simulation and code measurement only -- no phone,
  radio or field measurement is claimed.

Implementation: `rmp/router.py`, `rmp/store.py`.

### 4.4 Presence beacons and automatic key exchange — v0.5

Before v0.5, two nodes could only exchange messages by hand: there
was no discovery and no automatic key exchange. Beacons close that
gap, with pure protocol work — no hardware needed.

#### The beacon frame

A beacon is a **link-layer frame, not a packet** (like the ACK,
section 6.6): a small signed CBOR map of its own, about 170 bytes with
a short name, so it fits a 200-byte LoRa frame and a 512-byte BLE
frame (`rmp/presence.py`).

| Key | Content |
|---|---|
| `1` | `"RMP-BEACON"` (marker — a packet has the int `2` here, a fragment has `"RMP-FRAG"`, an ACK has `"RMP-ACK"`) |
| `2` | Ed25519 public key, 32 raw bytes (the `node_id` is its SHA-256) |
| `3` | X25519 public key, 32 raw bytes (for receiving encrypted messages) |
| `4` | counter, strictly increasing per node (starts at 1, at most 2,147,483,647 — `MAX_WIRE_COUNTER`, below) |
| `5` | timestamp, wall-clock microseconds since the Unix epoch |
| `6` | readable name (display only, at most 32 characters — longer names are truncated) |
| `7` | Ed25519 signature (64 bytes) over keys 1–6, as canonical CBOR |

#### Rules

* **One hop only.** A beacon is broadcast on all simulated radio
  transports and heard by nodes in direct range. A node **never
  retransmits** a beacon it received: relaying one would lie about
  who is nearby, and the neighbor table would fill with nodes that
  are hops away. Beacons are not sent over TCP (TCP peers are not
  radio neighbors).
* **Periodic.** Default every 30 s (`Node.start_beaconing()` sends
  them in the background; `Node.send_beacon()` sends one now). The
  first beacon goes out immediately when beaconing starts, not after
  one interval — a freshly started node must be discoverable at
  once, not 30 s later.
* **Signed.** A beacon whose signature does not verify, or whose
  `node_id` does not match its signing key, is discarded.
* **The name is at most 32 characters, at the table too.** A sender
  fits its name before signing, and a neighbor name past 32 code
  points is refused however the beacon was assembled, before the
  rate limit and the signature check, changing nothing — no entry,
  no refresh, no rate-limiter clock. The status word is each
  implementation's own vocabulary, not one shared string: Python
  and Kotlin's neighbor table answers `name-too-long` (their wire
  decoders already reject such a frame; the table check closes the
  directly assembled object), while JavaScript and Rust refuse it at
  the node's beacon gate as invalid (their decoders cap only the
  whole frame at 200 bytes, so a genuinely signed overlong name can
  ride one frame and is refused there). Exactly 32 is accepted,
  emoji included. Pinned by the behavioral-matrix case "neighbor
  table refuses a directly assembled overlong name".
* **Replay-bounded by counter and signed timestamp.** A beacon is
  accepted only when its counter is strictly larger than the last
  accepted counter from that node — with one exception, the restart
  below — and, while an entry for that node exists, only when its
  signed timestamp is not older than the last accepted beacon's,
  whatever its counter says (an equal timestamp stays allowed: a
  coarse wall clock can stamp a rising counter twice with the same
  time). Replaying an old beacon — or the newest one twice — is
  rejected, and the rejection refreshes nothing: not last-seen, not
  the rate-limiter clock. Fixed (Dec/2026, all four implementations,
  behavioral-matrix case "captured frames from two incarnations
  cannot ping-pong presence"): the timestamp used to be checked
  only on the restart path, so two captured frames from two
  incarnations ping-ponged a ghost neighbor alive — the old frame
  (counter 100, signed 120 s earlier) won back on its larger
  counter, then the post-restart frame (counter 1, signed 60 s
  earlier) won again as another "restart", each refreshing
  last-seen; alternating them was accepted 5 times out of 5,
  pushing the ghost's horizon to +330 s against a 90 s expiry.
  Honest limits, so this is replay resistance, not an absolute
  replay proof: once the entry has expired and been pruned, the
  same captured frame, still inside the 300 s skew window, can
  create the entry again — with a gap of absence in between, never
  continuous presence, and only until it is more than 300 s stale;
  a withheld frame delivered once inside the window to a table
  that never saw the node likewise still counts, because nothing
  here proves a first delivery was sent now; and a genuine clock
  that stepped backwards waits for the old entry to expire. A beacon
  dated more than 5 minutes in the future is also rejected
  (clock-skew guard), and so is one dated more than 5 minutes in
  the past (`stale-timestamp`): a beacon proves presence *now*, so
  replaying an old captured beacon at a fresh node — which has no
  counter history to reject it by — must not invent a neighbor or
  teach its encryption key. A stale rejection changes nothing and
  records no clock warning (an old frame is what a replay looks
  like; it does not accuse a neighbor's clock). Because that rejection happens after the
  signature verifies, it is a real neighbor with a wrong clock,
  not a forgery — and discovery then looks one-way with no radio
  cause — so every implementation records it in
  `last_beacon_warning` / `lastBeaconWarning`, naming the skew in
  minutes and the fix (automatic date and time on both phones);
  the warning clears when that neighbor's beacon is accepted
  again, and another neighbor's acceptance does not clear it.
* **The counter is a positive int32.** A beacon counter outside
  1..2,147,483,647 (`MAX_WIRE_COUNTER`, the same bound as the route
  sequence number in section 4.7) is malformed in every
  implementation: rejected whole at decode, never clamped, and
  refused again at the presence table and at creation, so no node
  emits what it would refuse. Fixed (Dec/2026, all four): the spec
  once stated no range, so each implementation invented one —
  Kotlin held an int32, Python and Rust accepted without an upper
  bound, and JavaScript silently rounded wire counters above 2^53,
  so one crafted node was a neighbor to some implementations and
  invisible to others. The bound costs nothing legitimate: at the
  default 30 s interval, reaching it takes about 2,000 years of
  uninterrupted uptime. A node whose own counter would pass the cap
  resets it to 1 instead of wrapping — receivers already accept a
  lower counter with a newer signed timestamp as a restart, so this
  is a defined path, not new semantics (if the wall clock has not
  moved since the cap beacon, that one reset beacon is refused as a
  replay and the next, newer-stamped one is the restart). This also
  closes a real Kotlin failure: the counter once wrapped negative,
  creation threw, and because beacons, periodic routes and queue
  retries share one guarded block, the node went permanently silent
  until restart. The cap is a conformance bound, not authentication
  (section 10). Pinned by the behavioral-matrix cases "beacon
  counter past int32 cap rejected, cap accepted" and "own beacon
  counter resets at cap, peer accepts restart" in all four
  implementations, with genuinely signed frames at the exact
  boundary. Simulation only.
* **Expiry by silence.** A neighbor stays listed while its beacons
  keep arriving; after 3 missed intervals (default 90 s) of silence
  it is removed — and its learned X25519 key is removed with it, so
  automatic encryption stops for a node that is gone. Expiry uses a
  monotonic clock, so a wall-clock jump cannot expire (or revive)
  neighbors. Expired entries are pruned when a beacon arrives or is
  sent, or explicitly with `Node.prune_neighbors()`.
* **Rate limiting, measured from the last accepted beacon.** A frame
  arriving less than 0.5 s after the last *accepted* beacon from the
  same node is dropped WITHOUT verifying its signature. Only an
  accepted beacon advances that clock — a rejected frame (forged,
  replayed, future-dated, table-full) changes nothing. The earlier
  rule timestamped every frame before verification, keyed by the
  unauthenticated `node_id` in the frame, so a flood of forged
  beacons naming a victim (its public key is public) kept renewing
  the victim's window and every genuine beacon landed inside it:
  discovery of that neighbor was suppressed for as long as the flood
  lasted, and its entry expired. A forged frame now costs one
  verification, like any invalid packet (section 10); the limiter
  bounds how often one identity can be accepted, and it does not
  stop a Sybil flood (many fake identities) — nothing in v0.5 does.
  The 0.5 s gap is a node option in every implementation
  (`min_beacon_gap_s` in Python, `minBeaconGapMs` in JavaScript
  and Kotlin, `NodeOptions.min_beacon_gap_ms` in Rust; 0
  disables the limit, and where the neighbor table can be
  injected the gap belongs on that table, so passing both is
  refused), with the effective value readable on the node.
* **Bounded table.** At most 256 neighbors; when full, new nodes are
  ignored (existing neighbors are never evicted for a stranger).
* Fixed (Dec/2026): the character caps are code points in every
  implementation. The Kotlin beacon and revocation decoders counted
  UTF-16 units while the sender and the other three implementations
  count code points, so a valid 32-character beacon name or
  revocation reason carrying one astral emoji was rejected —
  including frames the Kotlin sender had just emitted. Both decoders
  now count code points, and the local-block reason truncates by
  whole characters instead of splitting a surrogate pair.

#### Automatic E2EE

When a beacon is accepted, the node records the sender's X25519 key
(`Node.known_encryption_key()`). From then on, `send_text` and
`send_text_reliable` encrypt automatically when no explicit key is
given: the first message to a newly discovered neighbor is already
encrypted, with no manual step. An explicit out-of-band key (v0.1)
still works and always wins. When no key is known at all, the message
travels readable (signed, but not confidential) — exactly the v0.1
behavior. A beacon also wakes delivery: a newly discovered neighbor
triggers a retry of the packets stored for it.

#### What a beacon does NOT prove

* **It does not prove the node is physically near.** It proves that
  *someone* transmitted a beacon signed by that key, and that this
  node heard it — directly or through a relay that re-broadcast it.
  A malicious node can re-broadcast another node's beacon and make
  distant nodes believe the victim is nearby. Presence is a hint
  about radio reachability, not a location proof.
* **It does not prove the name.** The readable name is self-declared
  and unsigned in any trust sense (it is inside the signature, so it
  cannot be altered in transit — but anyone can name themselves
  anything, including "Civil Defense"). Never display a beacon name
  as an authenticated identity.
* **It does not stop Sybil attacks.** Generating a new identity is
  free, so an attacker can announce many fake neighbors and fill the
  table (bounded at 256) or confuse the user interface. The table
  bound limits the damage; it does not prevent it.
* **The counter restarts at 1 when the node restarts.** The signed
  timestamp tells that apart from a replay: a beacon whose counter
  went backwards but whose timestamp is newer than the last
  accepted beacon's was signed after it, so a neighbor accepts it
  at once as the same node announcing a new incarnation (the
  link-quality window starts fresh; an equal counter is never a
  restart). A replayed frame carries its original, older timestamp
  and is still rejected, and the 5-minute future guard bounds how
  far ahead a signed timestamp can be. A restart whose clock also
  went backwards — like any genuine clock that stepped backwards
  past the last accepted timestamp — waits for the old entry to
  expire, at most one expiry period (90 s) later.

Implementation: `rmp/presence.py`, `rmp/node.py` (beacon handling and
automatic encryption).

### 4.5 Per-node rate limiting — DoS defense (v0.7, partial)

A mesh that floods has no server to hide behind: any node can send
validly signed packets as fast as its radio allows, and every relay
pays to forward them. Since v0.7 (partial), each node limits how many
valid packets it accepts from one origin: **30 packets per 60 seconds**
by default. A packet past the budget is dropped on arrival — not
delivered, not relayed, not stored — and the origin is **blocked for
5 minutes**, during which its packets are dropped without counting
against anything. After the block, the origin is usable again with a
fresh window.

Rules:

* **Only validly signed packets count.** The check runs after
  signature verification (step 4 above), because the origin is only
  trustworthy once the signature checks out. A forged packet fails
  verification first and never counts against — or for — anyone's
  budget. The honest price: a flood of *invalid* packets still costs
  one signature verification each. Beacons avoid that cost with a
  pre-verification time gap (section 4.4); packets cannot, because a
  packet's sender is only known after verification.
* **One budget per origin, for every packet type.** An SOS from a
  flooding node counts like any other packet — a deliberate trade-off:
  a flooding node could otherwise drown the mesh in "SOS" frames.
  The default budget is far above what a human types in an emergency,
  so a legitimate node never notices it.
* **A block, not just a drop.** Dropping one packet over the limit
  would let a flooder keep the mesh busy at exactly the limit
  forever. Crossing the limit blocks the origin, so the attack stops
  paying off. The block is temporary: a node that misbehaved once (a
  bug, a stuck retry loop) works again after the cooldown.
* **Bounded memory.** At most 1,024 origins are tracked; when the
  table fills, the least recently active origin that is not
  currently blocked is forgotten first, so a Sybil flood cannot
  evict a blocked flooder and erase its block (only when every
  tracked origin is blocked is the least recently active blocked
  one forgotten).
* **What it does NOT stop:** a Sybil flood (many fake identities,
  each under its own budget), and a flood of invalid packets (see
  above). Those remain open — section 10.

The store-and-forward queue is bounded by count and by bytes (500
packets and 8,000,000 encoded JSON packet bytes, oldest evicted
first, no per-origin quota — section 4.3), and the fragment
reassembler already caps simultaneous reassemblies and total bytes
(section 6.5), so the rate limiter bounds packets accepted for
relay. It does not by itself bound what a node can be made to
*emit*: fragments are unauthenticated, so distinct fragments
addressed to a node each drew a signed partial ACK, and distinct
valid ACK, rotation and revocation frames were each flooded
onward at the sender's rate — a control-frame flood with no
budget at all.

**Control-frame emission budget.** Each node therefore also caps
the control frames a third party can make it emit — generated
ACKs (partial, complete and reset, section 6.6), forwarded ACKs,
forwarded rotation announcements and forwarded revocations
(section 4.6) — at **256 emissions per 60 seconds** by default
(sliding window, one count per logical frame regardless of how
many transports carry it). The default is calibrated to the
fragmentation cap: one maximum-size fragmented packet (128
fragments, section 6.5) legitimately draws up to 128 partial
ACKs, so 256 is two maximum packets per minute, while an
attacker's amplification through this node is capped at about
4.3 emissions per second. Frames a node originates on its own
behalf (its own rotation or revocation, beacons, its periodic
route advertisement) and ordinary packets/fragments are not
charged to this budget. A *triggered* route update is not
self-originated in that sense and carries a budget of its own,
next paragraph. When the budget
is spent the emission is suppressed, but nothing else changes:
a rotation or revocation still applies locally, and suppression
leaves no state that blocks a later retry — a suppressed
partial ACK is not recorded as sent, a suppressed forward is
not marked seen, so a later genuine duplicate copy attempts
the forward again once the window slides. Only an exact copy
of the recorded frame may retry that way: a forged copy (the
registry answers "duplicate" before verifying) is neither
forwarded nor remembered; a conflicting rotation naming a
different new key is remembered under its own old/new pair and
never flooded, which cannot block the recorded pair; and a
same-pair rotation or a revocation whose signed fields differ
from the recorded frame is dropped unremembered and unflooded,
valid or not, because remembering it would mark the recorded
frame's suppressed forwarding as done (first valid wins in the
registry, section 4.6). The budget and window
are node options in all four implementations
(`control_frame_budget`/`control_frame_window_s`,
`controlFrameBudget`/`controlFrameWindowMs`,
`NodeOptions.control_frame_budget`/`control_frame_window_ms`;
budget >= 1, window > 0), pinned by the behavioral conformance
matrix. What it does not stop: the inbound cost of receiving
and verifying the flood itself (one signature verification per
forged frame, as above), and a Sybil flood's aggregate across
many victim nodes — each node's own emissions are bounded,
the attacker's transmissions are not.

**Triggered route-update budget.** A triggered route update
(section 4.7) only looks self-originated: a current neighbor
alternating one destination between a finite metric and a
retraction, sequence number rising, qualifies as new or retracted
on every frame, and measured before this rule 1,000 such frames
drew 1,000 emissions from the victim and 1,000 more downstream,
none charged to any budget. Triggered emissions — new/retracted
updates a neighbor's frame drew, and the one-shot retractions a
neighbor expiry draws — therefore carry a **separate** budget:
**256 frames per control window** by default (the node's
`control_frame_window_s`/`controlFrameWindowMs`/
`NodeOptions.control_frame_window_ms`, 60 seconds unless tuned;
sliding, one count per frame however many entries it carries, an
emission stops counting exactly one window after it went out),
plus a **fixed cap of 4 triggered emissions per destination per
window**, not an option. Separate, because sharing the
control-frame budget would let a route flip-flop suppress ACKs and
rotation/revocation forwarding for the whole window, and
legitimate large-mesh convergence (roughly 100-165 triggered
frames in a joining node's first minute at 200 nodes, simulation
inference) does not fit a budget sized for two maximum fragmented
packets per minute. Four per destination preserves an honest
new, retract, new, retract sequence, a frozen clock included,
while the 1,000-frame flood above draws exactly 4 emissions here
and at most 4 downstream, leaving the aggregate to the legitimate
destinations behind it. The order is part of the contract:
entries whose destination spent its cap are filtered first, so a
flipping destination never takes a frame slot from the entry
beside it; the rest are chunked exactly as the periodic round
chunks them (the wide-encoding split included, never charged for
the split itself); one aggregate slot is reserved per frame about
to go out; and only then are that frame's destinations recorded.
A suppressed frame counts for nobody — neither the aggregate nor
any destination — and leaves nothing blocking a later attempt
once the window slides. The local route table is **always**
applied; only the emission is ever suppressed. The contract is
that neither cap is ever exceeded, re-entrant synchronous delivery
included; how an implementation guarantees that (planning a round
whole under its lock, re-checking per frame, recording before
transmission) is its own detail. The own periodic advertisement
stays exempt, the declared safety net: nobody else can make this
node run its own schedule, and it carries every live route a
suppressed triggered update left behind. The aggregate is a node
option in all four implementations (`triggered_route_budget`,
`triggeredRouteBudget`, `NodeOptions.triggered_route_budget`;
>= 1), pinned by the behavioral conformance matrix. Honest
residuals: the inbound cost is uncapped (one signature
verification per neighbor route frame, no beacon-style pre-verify
gap; Sybil neighbors multiply destinations up to the per-victim
aggregate); a suppressed retraction is **not** repaired by the
periodic round, which carries live routes only, so a stale
downstream copy can live until route expiry (90 seconds by
default); a full-table (1,024-route) triggered convergence is
throttled to 256 frames per window with the rest riding the
periodic round — delay, not loss, for live routes; a malicious
neighbor can still lie inside the budget, since this limits
volume, not truth (sections 4.7, 10); and the own periodic round
is uncapped by design, about 513 frames every 30 seconds at a
full table — a separate question if an air budget ever exists.

**Inbox byte budget.** The delivered-message inbox is bounded by
bytes as well as by count: at most **1,000 messages** and at most
**8,000,000 encoded bytes** by default (`MAX_INBOX_MESSAGES` /
`MAX_INBOX_BYTES` in all four implementations; node options
`max_inbox_messages`/`max_inbox_bytes`,
`maxInboxMessages`/`maxInboxBytes`, `maxInbox`/`maxInboxBytes`,
`NodeOptions.max_inbox`/`max_inbox_bytes`; each >= 1). The count cap
alone allowed 1,000 packets of up to the 1,000,000-byte receiver cap
(section 2.2) — about a gigabyte held for the whole run. A packet
charges its encoded length (JSON in the Python reference; CBOR with
JSON fallback in the other three, where a packet that encodes in
neither charges 0 and is bounded by the count cap) — so the same
packet can charge the Python inbox more bytes than the others.
Past either cap the oldest message is evicted and counted
(`inbox_dropped`/`inboxDropped`); the just-delivered newest is
always kept, even alone over a tiny configured byte cap, and the
message callback still fires for every delivery, so an application
that persists messages loses nothing. Current occupancy is exposed
(`inbox_bytes`/`inboxBytes`/`inbox_bytes()`). Pinned by the
behavioral conformance matrix.

Implementation: `rmp/limits.py` (`RateLimiter`), `rmp/router.py`
(the check), `rmp/node.py` (optional `rate_limiter` parameter);
`Limits.kt` (`RateLimiter`) and the `Router` in `MeshNode.kt` in the
Kotlin core (the Android port had no limiter until Dec/2026 — the
field-test phones accepted every valid packet; the two
implementations now agree, eviction rule included). The
JavaScript and Rust nodes take the same four parameters as
constructor options (`rateLimitPackets`/`rateLimitWindowMs`/
`rateLimitBlockMs`/`rateLimitMaxTrackedOrigins` and the
`NodeOptions.rate_limit_*` fields), with the same defaults and
validation (packets >= 1, window > 0, block >= 0, tracked
origins >= 1).

Measured (demo scenario 7, simulated Wi-Fi): a node flooding 12
messages through a relay with a budget of 5 per minute delivers
exactly 5 to the destination, is then blocked, and a legitimate
message from another node still arrives.

---

### 4.6 Key rotation and revocation — v0.7

A node's identity is its Ed25519 key, and the `node_id` is the hash
of that key — so a node cannot "change its key" and stay the same
address. Rotation and revocation close that gap:

* **Rotation.** A node that wants a fresh key (periodic hygiene, or a
  key it no longer trusts) generates a new key pair and announces
  "old key X is now key Y", signed with the OLD key. Anyone who sees
  the announcement can verify it — the old key is public, the
  signature proves the old owner authorized the move — and from then
  on the new key is the same node under a new address. The
  announcement also carries the new X25519 encryption key, so peers
  encrypt to the new key immediately instead of waiting for the next
  beacon. The frame is 197 bytes — it fits a 200-byte LoRa frame,
  with 3 bytes to spare. The rotated node keeps its old address as a
  router alias, so packets addressed to it are still delivered — a
  peer that never heard the rotation keeps reaching the node. When
  the node knows the identity file it was loaded from
  (`identity_path`/`identityPath` in every implementation), rotation
  re-saves the new identity over that file before the announcement
  is broadcast, so a restart comes back as the current address
  instead of resurrecting the retired key; without a path, rotation
  is in-memory only. The alias and the registry are not persisted.
* **Revocation.** A key that must stop working — compromised, lost,
  or retired — is revoked by a signed statement (175 bytes). Two
  signers count: the key itself (self-revocation: the owner still
  holds the key and kills it before an attacker can use it) or a
  trusted official key (an authority revoking a node or an official
  key). A revocation is permanent: a revoked `node_id` never comes
  back, and a rotation announced by a revoked key is refused —
  revocation cannot be escaped by rotating away from it. A node can
  also block a `node_id` locally, with no signature and no broadcast
  (`revoke_local`): a local trust decision, not a network statement.
  Every implementation's node can originate both signed forms
  (`revoke_self`/`revokeSelf` and `revoke_other`/`revokeOther`; the
  CLI's `/revoke-other <pubkey_hex> [reason]`, `/rotate`,
  `/revoke-self [reason]` and `/block <node_id> [reason]`): the
  official form is
  applied locally at once and counts elsewhere only where the
  revoker's key is trusted as official — a revocation signed by a
  key nobody trusts is ignored by receivers, and a node that does
  not trust the revoker does not relay the frame either.
* **Frame markers.** Both are CBOR maps whose key `1` is a string
  marker — `"RMP-ROTATE"` for a rotation, `"RMP-REVOKE"` for a
  revocation — so neither can be mistaken for a packet (int `2` at
  key `1`) or for any other frame type (sections 4.4, 4.7, 6.5, 6.6).
* **Flooding, not beacons.** Rotation and revocation frames are
  flooded (deduplicated, TTL 5): they are only useful if
  the whole mesh learns them. A node that never hears a rotation
  keeps using the old address — and that still works, through the
  alias above.
* **Checked before routing.** A packet whose origin is revoked is
  dropped on arrival — not delivered, not relayed, not stored — and
  beacons from a revoked node are ignored. A revoked node stops
  sending (`revoke_self` refuses further sends and beacons). An
  official key that rotates moves the trust with it: nodes that hear
  the rotation stop trusting the old official key and trust the new
  one instead.

Rules:

* **First valid announcement wins.** For one old key there is exactly
  one legitimate rotation: the owner signs it once. A second,
  different announcement for the same old key is ignored. The win
  pins the **signed fields**, not just the (old, new) pair: a thief
  holding the old key can sign a second valid rotation naming the
  same pair with the thief's X25519 key, and a relay that applied
  the genuine frame must never flood that one — downstream nodes
  would encrypt to the thief and the mesh would diverge on the
  encryption key. Only an exact copy of the recorded signed fields
  (TTL may differ hop to hop) counts as a duplicate worth
  forwarding, as the retry of a budget-suppressed emission; a
  mismatch is neither flooded nor remembered, for rotations and
  revocations alike — remembering a different genuine revocation
  of the same key once made the recorded copy read as seen, so no
  revocation flooded from that relay at all. A node whose *first*
  copy is the thief's still applies it: that race is the honest
  limit below, and the defense is revocation. The pin is the exact
  signed fields, not the X25519 key alone, on purpose: the owner
  signs once and no implementation has a re-signing path, so a
  re-signed copy at a different timestamp can only come from
  whoever holds the old private key, and an exact copy inherits
  the verification the recorded frame already passed (the same
  rule revocations already used). The price is stated plainly: if
  the exact frame is lost everywhere a relay suppressed it, a
  re-signed variant will not revive forwarding there — the
  recorded frame itself must arrive again. The pin lives only in
  the in-memory registry: a restarted node (the registry is not
  persisted), or one that evicted the entry at the 1,024 cap
  below, has forgotten the first frame and first valid wins again
  from whatever copy arrives next.
* **Timestamps are a skew guard, not an expiry.** A rotation or
  revocation dated more than 5 minutes in the future is rejected
  (same guard as beacons). Old announcements stay valid: they travel
  by store-and-forward and can legitimately arrive late.
* **Bounded memory.** At most 1,024 rotations and 1,024 revocations
  are kept; when full, the oldest entry is forgotten first.
  Forgetting a rotation means "resolve stops here" -- packets
  addressed to the old id still reach the node through its alias --
  and, as stated above, the exact-copy pin is gone with the entry:
  the next valid copy for that old key wins again.
* **Flood deduplication is written only for accepted frames.** A
  rotation/revocation is remembered as "seen" only once the
  registry applies it (or it duplicates one already recorded).
  Remembering first let a forged revocation naming the victim —
  the revoked `node_id` is public — pre-poison the seen set, so
  the genuine revocation of a compromised key read as a duplicate
  and was never applied or flooded; a forged rotation copy racing
  ahead of the genuine announcement did the same. A rejected frame
  (forged, untrusted revoker, future-dated) is forgotten at once,
  at the price of one verification per forged copy — the same
  price packets already pay (section 4.5).
* **A spent-TTL copy never writes the seen set.** The frame TTL is
  unsigned (forwarders decrease it in transit, section 2), so
  anyone who hears a genuine rotation or revocation can re-emit
  the exact signed fields at TTL 1 — and a long honest path
  delivers such a copy too. That copy applies locally, floods
  nothing, and is **not** remembered as seen: remembering it made
  the later healthy-TTL exact copy read as a duplicate of a frame
  the node never emitted, so downstream kept encrypting to the
  retired key — or, sharper, the thief suppressed a stolen key's
  own revocation at a relay with one deflated frame and downstream
  kept accepting the key. Both orders are pinned in all four
  implementations (spent after a budget-suppressed forwarding, and
  spent as the first arrival; two behavioral-matrix cases): the
  healthy exact copy still floods exactly once, and a frame
  actually forwarded stays seen, fresh budget or not. The price is
  small and bounded: a repeated spent copy reads as a registry
  duplicate and is matched against the recorded signed fields,
  with no emission and no control-frame budget charge. What this
  does not change: if no healthy-TTL copy ever reaches the relay,
  nothing floods from it — the frame must still arrive with hops
  left, and TTL 5 still caps reach.
* **A healthier copy re-floods past a deflated forward.**
  Deduplication remembers the best TTL a rotation or revocation
  was forwarded at, not just the frame. The spent rule above
  left the same deflation one step up open: an exact copy at
  TTL 2 — re-emitted by anyone who heard the genuine frame, or
  delivered first by a long honest detour — was forwarded at
  TTL 1 and remembered flat, so the later healthy TTL-5 copy
  read as a duplicate and nodes beyond the next hop never
  learned the rotation or kept accepting the revoked key. A
  strictly healthier copy now floods again, through the same
  registry-duplicate and exact-signed-fields match (a thief's
  same-pair variant or a different genuine revocation at a
  better TTL still never forwards), still budget-charged; a
  budget-suppressed healthier copy leaves the stored best
  unchanged, so a later copy retries, and an equal or worse
  copy stays a duplicate. Frames a node originates are
  remembered at their originated TTL and a conflicting second
  rotation at the maximum, so neither re-opens. The price is
  bounded: TTLs outside 0..5 are rejected in all four
  implementations, so at most four forwards per frame per node
  (the TTL 2, 3, 4, 5 staircase), each charged — and inflating
  straight to 5 was already possible. Pinned in all four
  implementations (one behavioral-matrix case covering
  rotation, revocation and ACK), with the relay's actual
  emissions and the far node's state as oracles.
* **A retired alias delivers; it does not keep the old keys.**
  Fragmented packets to an alias are confirmed or reset under the
  current key, never partial-ACKed, and accepted only by a sender
  that knows the recorded rotation chain — the mechanism and its
  confirmation limits are in section 6.6. One limit belongs here,
  plainly: a sender that had learned the old beacon and
  auto-encrypted to the retired X25519 key delivers ciphertext the
  rotated node can no longer decrypt, because rotation drops the
  old private keys; any ACK means the bytes were delivered, never
  that the message is readable or was read. The alias, the node's
  own rotation history and the registry all die at restart, so a
  restarted node no longer treats the retired address as its own.
  There is no re-announcement on an alias packet, by decision:
  deduplication would eat an exact re-emission at relays that saw
  the original, and the exception needed to revive it would leave
  a permanent replay-triggered emission surface.
* **What it does NOT solve:** a stolen key can be rotated by the
  thief before the owner revokes it — the race is decided by arrival
  order, and the honest defense is to revoke a stolen key, not to
  out-rotate the thief. A node that missed a revocation keeps
  accepting the revoked key until the frame reaches it. And fragments
  carry no origin, so a revoked node's fragments still cost
  reassembly slots until the reassembled packet is dropped — bounded
  by the existing reassembly caps (section 6.5). See section 10.

Implementation: `rmp/rotation.py` (`RotationAnnouncement`,
`Revocation`, `KeyRegistry`), `rmp/node.py` (`rotate_identity`,
`revoke_self`, `revoke_other`, `revoke_local`, `resolve`), `rmp/router.py` (address
aliases), `rmp/transports.py` (`SimulatedMedium.reidentify`). The
Kotlin port mirrors the frames, the registry and the node wiring
(`Rotation.kt`, `MeshNode.kt`), with cross-language vectors.

Measured (demo scenario 9, simulated Wi-Fi): B rotates; A learns
the new address and the new encryption key from the announcement
and the next message is still encrypted end to end; a packet
addressed to B's retired address still arrives; then a node revokes
its own compromised key, the revocation floods, and its later
packets are dropped.

### 4.7 Distance-vector routing — v0.7 (Babel-inspired)

Controlled flooding (section 4) still works, but it costs a
transmission per node per message — 9 transmissions at 10 nodes,
~79 at 200 (`docs/ROUTING_AT_SCALE.md`). Since v0.7 a node that
knows a route sends a unicast packet **directly to its next hop**
instead, one transmission per hop — including a packet that needs
fragmentation over LoRa: each fragment is unicast to the next hop,
and a relay reassembles, then re-fragments and routes onward (see
section 6.5). Flooding stays as the fallback: broadcasts, SOS,
packets with no known route, and any fragment whose next hop is
unreachable. Routing fixes cost, not reach: TTL stays 5, so a
destination more than 5 hops away is still unreachable (see
`docs/ROUTING_AT_SCALE.md`).

**The route table.** One route per destination: next hop, sequence
number, metric. The metric is in Babel units — one perfect hop
costs 256 (`LINK_COST`), infinity is 65,535. The cost of a link is
ETX-like: a node measures the beacon-reception ratio of each
neighbor (a gap in the strictly increasing beacon counter means
beacons were lost — section 4.4, no extra traffic) and the link
costs `256 / ratio`, capped at 4,096 (a link that delivers 1 beacon
in 16, the worst the 16-beacon window can measure). A node
advertises its own route at metric 0; each hop adds its own link
cost — so a lossy direct link can cost more than a clean two-hop
path, and the table prefers the clean path (see
`docs/ROUTING_AT_SCALE.md`). A new neighbor is assumed good (ratio
1.0 after its first beacon) until its beacons prove otherwise.

**The feasibility condition (loop freedom).** An update is accepted
when its sequence number is *newer* than anything seen for that
destination, or the *same* sequence number with a strictly lower
metric (or an equal metric from the same next hop, which only
refreshes the expiry). The sequence number changes only when the
origin restarts (back to 1) or retracts — never periodically — so a
metric can never count upward around a loop. One exception, and it
is not a loop risk: when the same neighbor re-advertises the same
destination at the same advertised metric, only this node's
measured link cost may have moved, so the stored metric is
re-costed in place (a degrading link gets more expensive at once
instead of waiting for the route to expire). The next hop never
changes on a refresh, and a higher metric *advertised by the
neighbor* is still rejected. This is Babel's rule, simplified: no
periodic sequence numbers, no source-specific routing. The honest
limit is downstream: a neighbor that learned this route keeps the
old lower metric until the route expires or a new sequence number
arrives, because it rejects a higher metric for the same
generation — so a metric *increase* propagates slowly, one expiry
window at a time.

**A real route never reaches infinity.** The largest metric a real
route may have is 65,534 (`MAX_ROUTE_METRIC`). Decode always
rejected an advertised metric above 65,535, but the table once
added the local link cost uncapped: a ghost advertised at 65,534
was stored at 65,790, returned by lookup for forwarding, and the
next re-advertisement chunk carrying it was rejected whole by every
conforming peer — taking the innocent route in the same 2-entry
chunk with it, so the victim could vanish from its neighbors' route
tables while the ghost was refreshed. No attacker is required: 17
hops at the maximum link cost already pass infinity, so an honest
node in a large lossy mesh would eventually advertise frames every
peer rejects. The rule is rejection, never clamping: a clamped
metric is a metric no path actually has, it hides how far the
destination really is, and equal clamped values on both sides of a
path can close a forwarding loop the feasibility condition exists
to prevent. A finite entry whose advertised metric plus the local
link cost reaches 65,535 is rejected **without remembering its
sequence number**, so a clean path at that same sequence number
from another neighbor is accepted at once instead of being blocked
until expiry; an older live route simply stays until it expires.
The refresh crossing is defined separately: when the same neighbor
re-advertises the same metric and only the measured local link cost
carried the route to infinity, the route is dropped (`unreachable`)
with no triggered retraction — downstream copies stop being
refreshed and expire — and the generation is kept but not locked
like a retraction. It returns at the same sequence number only
through a strictly better clean path than the dropped route (a
worse same-generation path may run through this node, so
feasibility is not waived by the drop) or through the very same
path once the local link improves enough; older generations stay
rejected. Honest residual: a destination genuinely beyond metric
range has no routed unicast here — but TTL 5 already bounds reach
far inside that range (five worst-case links cost 20,480), so the
rejection removes only routes no packet could have used, plus the
poisoned ones. Pinned by the same behavioral case in all four
implementations, including the exact boundary (65,534 stored,
65,535 not a real route) and, in the reference, the node-level
ghost that no longer erases the victim's own advertisement.
Simulation only.

**The sequence number is a positive int32.** A route entry whose
seqno is outside 1..2,147,483,647 (`MAX_WIRE_COUNTER`, the same
bound as the beacon counter in section 4.4) makes the whole frame
malformed in every implementation — rejected at decode, never
clamped, for the metric's reason above: a clamped seqno is a
generation no origin issued, and equal clamped values can close
what feasibility exists to prevent. The table refuses it again,
unremembered (a past-cap retraction plants no tombstone), and
creation refuses to emit it. Fixed (Dec/2026, all four): with no
range stated, Kotlin alone held an int32 while Python, JavaScript
and Rust accepted far larger seqnos, so a malicious neighbor could
poison one honest non-Kotlin node with a ghost at seqno 3,000,000,000
and let honest periodic traffic do the rest — every Kotlin neighbor
rejected the re-advertisement chunk whole, every round, and the
innocent destination sharing the 2-entry chunk expired from their
tables while other implementations kept it. Implementations silently
diverged on reachability, caused by an honest node's traffic; that
is the same failure shape the metric rule above already closed,
left open for seqno. Every legitimate seqno today is 1 (nothing in
production bumps it), so the bound invalidates no honest frame ever
produced; encoding is untouched — this is a tightening, not a
wire-format change. A node's own seqno saturates at the cap rather
than wrapping: a node at the cap must rotate identity to issue a
newer generation, and rotation starts the new origin's seqno (like
its beacon counter) at 1 in all four — before this fix rotation
inherited the old seqno, so the documented way out would have
arrived already capped. Honest residuals: a malicious neighbor can
still poison a destination at any seqno from 2 to the cap until
expiry — the cap is a conformance bound, not authentication, and
the Babel trust model in section 10 stands; a tombstone at the
maximum seqno has no strictly-greater successor, so non-renewal
(below) makes it die at expiry definitively; and a future version
that actually bumps seqnos must revisit persistence (restart-at-1
against remembered tombstones) before relying on generations.
Pinned by the behavioral-matrix case "route seqno past int32 cap
rejected whole frame" in all four implementations, exact boundary
included, and in the reference by the chunk-collateral case: the
poisoned relay never stores the ghost, so its periodic
advertisement installs the innocent destination at the victim.
Simulation only.

**The route-update frame.** A signed CBOR link-layer frame, like a
beacon or an ACK — not a packet — so it is never forwarded and has
no TTL field:

| Key | Content |
|---|---|
| `1` | `"RMP-ROUTE"` (marker) |
| `2` | Ed25519 public key, 32 raw bytes (the advertiser) |
| `3` | Entries: an array of `[destination node_id (32 bytes), metric, seqno]` (seqno 1..2,147,483,647, above) |
| `4` | Ed25519 signature (64 bytes) over keys 1–3, as canonical CBOR |

At most **2 entries per frame**: 1 entry is 153 bytes, 2 entries
are 192 bytes (inside a 200-byte LoRa frame), 3 entries are 231
bytes (do not fit). A node advertises its full table chunked into
frames of 2, and re-advertises it on the same schedule as its
beacons (every 30 s), so routes and neighbors expire together.

**Only neighbors may advertise.** An update is accepted only from
a node in the presence table (section 4.4) whose signature verifies
— a stranger's update, signed or not, is ignored. The update is
authenticated to the *neighbor that sent it*, not to the route's
origin: a malicious neighbor can lie about routes and blackhole
traffic, exactly as in Babel. Packets stay end-to-end signed, so it
can delay or drop a message but never forge or read one. See
section 10.

**Triggered updates are damped.** A node advertises changed entries
at once **only when a route is NEW or was RETRACTED**. A better path
to a destination it already knows rides the next periodic
advertisement. Damping alone does not bound volume — a neighbor
alternating one destination qualifies on every frame — so these
emissions, and the neighbor-expiry retractions below, are budgeted
in aggregate and per destination (section 4.5); the table is always
applied, only the emission can be suppressed, and the periodic
round stays exempt as the safety net for live routes. Advertising every improvement costs 41,508 control
frames to converge at 50 nodes (seed 11); triggering on next-hop
changes too costs 23,544; triggering only on new routes and
retractions costs **5,600** — and reachability still converges in
one triggered round. Packets in the window before the better path
is advertised take the longer known path, and still arrive if
within TTL 5. The price is slow metric settling: an improvement
propagates about one hop per periodic round, so after the 3
convergence rounds the simulation uses, routes at 200 nodes can sit
far from shortest (12 hops for an 8-hop destination, 43 for a
9-hop one — `docs/ROUTING_AT_SCALE.md`), and a 6-hop route for a
4-hop destination is killed by TTL 5. Measured
(`scripts/measure_churn.py`, `docs/ROUTING_AT_SCALE.md`): TTL-5
delivery is 100% at every size once the TTL-relevant routes have
settled — 5 rounds at 25–200 nodes, far fewer than the ~15 a
200-node mesh needs for its farthest routes, because a route only
matters if a within-TTL pair uses it. Under churn, a dead relay is
detected in 4 rounds (120 s: 90 s expiry plus one advertisement
round), metrics re-settle in ~9–12 rounds at 25–50 nodes, a
newcomer joins in ~4–6 rounds, and delivery after reconvergence is
complete. One gap was diagnosed (Dec/2026,
`scripts/diagnose_gap.py`, `docs/ROUTING_AT_SCALE.md`): messages
sent the moment the relay dies delivered 18/19 within TTL at 50
nodes — a message whose route dies with its relay can be lost even
though a live path within TTL exists. The mechanism is TTL
exhaustion at the flood fallback: the routed leg spends hops
walking toward the dead relay (3 of 5 in the diagnosed case), the
flood restarts at its neighbor with what TTL is left (2), and the
shortest live detour from there is longer (3 hops) — so the copy
runs out one hop short (as measured then, the copy reached the
destination with TTL 0 and was dropped at the doorstep; a TTL-1
relay copy is no longer transmitted at all, section 4 — same
delivery outcome, no dead transmission). The loss is
intermittent (about half the runs with the same seed): at the node
where the detour diverges, the via-victim route and the detour tie
exactly, and the route table keeps the first-arrived — so the pair
delivers when the route avoids the victim and is lost when it goes
via it. v0.8 briefly fixed this by restarting the flood fallback's
TTL to `DEFAULT_TTL` (5), and the gap probe delivered 5/5 within TTL
at N=50 seed 23 — at 8.2 transmissions per delivered message, up
from 4.5. That restart was then **removed** when the TTL became
hash-chain authenticated (section 2): a relay that can raise a TTL
is indistinguishable from an attacker inflating a captured copy, and
the chain makes raising impossible by construction. The fallback
flood now carries the packet (or fragment) with its honest remaining
TTL and proof, unchanged. Measured cost of the trade: the gap probe
is back to **4/5** within TTL at N=50 seed 23
(`tests/test_gap_diagnosis.py` — the fixed-topology pair dies at TTL 0
on the 3-hop detour with 2 hops left, and delivers whenever the
detour fits what remains), churn at 25 nodes stays complete, and
delivery after reconvergence is still complete at every size. The
loss window is narrow — messages sent in the ~120 s before a dead
relay is detected, whose live detour is longer than the TTL the
routed leg left — and store-and-forward plus reliable retransmission
recover the fragmented unicast case late rather than never. What the
trade buys is that TTL 5 is an enforceable radius again: no captured
copy can be re-inflated into a fresh flood. The two other candidates
remain set aside, not rejected: TTL applying only to floods would
lift routed reach to the whole mesh but removes TTL as the safety
net against transient routing loops during convergence, and keeping
alternate routes reduces how often the fallback triggers but does
not fix the case where no valid alternate exists (a distance-vector
node cannot see whether its alternate traverses the dead relay).
Convergence rounds should scale with the network diameter, or metric
improvements should trigger updates too — the next routing step,
now with the churn numbers to weigh it against.

**Retractions and expiry.** A route lives 90 s without refresh
(`DEFAULT_ROUTE_EXPIRY_S`). When a neighbor is lost (section 4.4,
pruning), the node drops every route via that neighbor and sends a
one-shot retraction for each: metric infinity, with the route's own
sequence number. A retraction only removes a route whose next hop
is the sender — without that check, one node's retraction would
kill another node's direct route to the same destination. Expired
routes are pruned silently, with no retraction: expiry is lazy and
symmetric, so both sides forget at the same time. A source table
remembers the highest sequence number seen per destination even
after the route is gone, so a stale re-advertisement cannot
resurrect a retracted route; the entry expires after 90 s, and a
live destination is then re-learnable from scratch. The source
table is capped at 1,024 destinations
(`DEFAULT_MAX_SEEN_DESTINATIONS`): a retraction for a destination
with no route still stores an entry, so without the cap one
neighbor advertising retractions for ever-new destinations grew
it without bound inside the expiry window. Past the cap the
oldest entry with no live route is evicted — an entry backing a
live route is never evicted — and a retraction that cannot be
remembered is simply ignored; an evicted destination can be
re-learned from a stale advertisement, exactly as after expiry.

A retraction is one-shot state, never a refresh. Route-update
frames carry no timestamp and no nonce, so a captured retraction
can be replayed byte for byte while its signer remains a neighbor
of the victim; renewing the tombstone on every repeat would let
one captured frame a minute suppress a live destination's route
indefinitely, with no key and no neighbor status of the replayer's
own. The table rule, in every implementation: a retraction that
removes a live route stores the tombstone with a fresh 90 s expiry;
a retraction for a destination never seen still creates the
tombstone (a stale finite copy arriving just after must not
resurrect it), born non-renewable; a strictly higher sequence
number is genuinely newer information and replaces the tombstone
with its own window; and a repeat of the remembered generation
with no live route left to remove changes nothing at all — no
expiry renewal and no eviction-place touch — except that a
distance-drop marker for that generation is still locked, keeping
the original expiry. Honest residuals, declared and not fixed
here: an *active* malicious neighbor can still re-retract with
increasing sequence numbers or simply blackhole traffic (the
declared Babel trust model, section 10); the same captured frame
replayed *after* the destination has been re-learned removes the
live route again, because without a timestamp or nonce it is
indistinguishable from a genuine retraction by the next hop — so
an active replayer can force repeated suppression windows, but
must catch each re-learning and can never hold a tombstone open by
replaying into an empty table; and replay of *finite* entries
(a captured periodic frame keeping a dead route alive while the
signer remains a neighbor) is indistinguishable from honest
refresh — a periodic re-advertisement of an unchanged table is
byte-identical — so fixing it would require a wire change
(timestamp or nonce in route frames), a spec-version decision,
not a maintenance rule. Delivery is degraded, never lost, in all
of these: a suppressed or stale route falls back to controlled
flooding within TTL 5.

**Forwarding.** The route decision lives in the transmit path, so
origination, relay, and store-and-forward retries all route
automatically. A unicast packet with a known route goes to its next
hop on a transport that can address one peer
(`SimulatedMedium.transmit_to` in the reference; see below for the
Kotlin port) — including a packet that needs fragmentation over LoRa,
whose fragments are unicast one by one (section 6.5). If the directed
transmission reaches nobody, the packet (or that fragment) falls back
to flooding on that transport — and is stored if nobody was reached
at all (section 4.3). The destination follows
the rotation chain first (section 4.6): a packet to a retired
address uses the route to the current one.

**Rotation and revocation.** Rotating an identity moves the route
table to the new address; revoking a node (locally or by
announcement) drops every route via it, silently — the revocation
itself already floods, and the next periodic advertisement simply
omits the dead routes. A revoked node cannot advertise routes, and
its updates are ignored.

Implementation: `rmp/routing.py` (`RouteTable`, `RouteUpdate`,
`encode_route_update`, `decode_route_update`), `rmp/node.py`
(`advertise_routes`, `_handle_route_update`, `_route_for`,
`_transmit`), `rmp/transports.py`
(`SimulatedMedium.transmit_to`). The Kotlin port mirrors the table,
the frame (byte-identical — cross-language vectors), and the node
wiring (`Routing.kt`, `MeshNode.kt`); the JavaScript node mirrors
it too (`impl-js/routing.mjs`, `impl-js/node.mjs`: feasibility
condition, source table, ETX link costs from beacon gaps, damped
triggered updates, retractions, routed unicast and fragments with
the honest-remaining-TTL flood fallback — in simulation over the emulated
medium and live against the Python reference, never a radio
result). Its transport is the caller's: a directed send needs a
`transmitTo` callback naming the next hop (the emulated medium
provides one); a broadcast-only transport floods instead. Its
ACKs take routed breadcrumbs like the reference's (section 6.6)
when the delivering neighbor is named on receive — the emulated
medium and the in-memory link name it — and flood when no
breadcrumb or sender is known or the directed send reaches
nobody. A transport that knows node identities addresses one
peer by node_id
(`RmpTransport.supportsUnicast`); a real radio cannot — it knows
only the immediate peer's radio address — so the BLE and Wi-Fi
Direct transports report that address as an opaque *peer handle*
and send directed to one handle (`RmpTransport.reportsPeerHandles`
/ `unicastToPeer`), and the node binds handle to node_id itself,
only from a verified presence beacon that arrived on that handle
(section 6.6). A transport that can do neither broadcasts instead,
and the node counts the delivery as a broadcast. One port difference: the
Kotlin transport API cannot report recipients, so after a failed
unicast the flood fallback does **not** count the failed next hop
as reached — the packet is stored rather than silently lost, and a
later retry that finds the next hop back delivers it (a duplicate
copy is dropped by packet_id).

Measured (`docs/ROUTING_AT_SCALE.md`, `scripts/scale_sim.py`, 3 seeds
× 8 random pairs per size): routed transmissions per delivered
message equal the shortest path at 10, 25, 50 and 200 nodes (1.67,
2.50, 2.55 and 3.17 against the same oracle), and 1.02× at 100
nodes (3.76 against 3.69 — one packet took a longer path before its
route's metric had settled; see the doc). Delivery within TTL 5 is
100% at 10–100 nodes and 6/7 at 200 nodes (one pair 4 hops apart had
a 6-hop route, so TTL 5 killed it — metrics settle about one hop per
periodic round, so 3 rounds do not cover a ~20-hop diameter; see the
doc).
Control traffic to converge is 220 / 1,419 / 5,600 / 22,450 /
~93,000 route-update frames for 10 / 25 / 50 / 100 / 200 nodes.
Demo scenario 10 (simulated Wi-Fi): routes converge on
an A–B–C line, A→C costs 2 transmissions, and a message to a node
that never advertised falls back to flooding.

---

## 5. Cryptography

Library: **`cryptography`** (Python). It is a mandatory dependency — there
is no "no cryptography" mode, because an emergency protocol without
signatures would allow forging an SOS or an official announcement.

### 5.1 Signing — Ed25519

* Every message is signed with the sender's Ed25519 key.
* The signature covers all packet fields except `ttl` and itself
  (see section 2).
* Verification: any node, using the public key that travels in the packet.

### 5.2 End-to-end encryption (E2EE) — X25519 + HKDF + ChaCha20-Poly1305

* The sender generates a **new ephemeral key per message**, combines it with
  the recipient's X25519 public key (Diffie-Hellman), derives the cipher key
  with HKDF-SHA256 (label `rmp-v1-e2ee`), and encrypts with
  ChaCha20-Poly1305 (which authenticates: any alteration is detected).
* Only the recipient decrypts. An intermediary node that retransmits does
  not read the content — but **knows a message exists, who sent it, and to
  whom** (metadata is not encrypted in v0.1; see SECURITY.md).
* The envelope travels in the TEXT packet's `payload` (`encrypted: true`).

### 5.3 Key distribution — automatic for direct neighbors (v0.5)

**There is no PKI.** To send encrypted, the sender needs the
recipient's X25519 public key — and since v0.5 it usually gets it
from the recipient's signed presence beacon (section 4.4): a node
that discovers a neighbor automatically learns its key, and the
first message to it is already encrypted. The manual out-of-band
exchange (QR code, prior contact, etc.) still works and is still
needed for **distant nodes**: beacons travel one hop only, so a node
three hops away never announces its key to you. Unencrypted messages
keep working normally — signed, but readable by whoever retransmits
them. A rotation announcement (section 4.6) is the exception: it is
flooded and carries the new X25519 key, so a node you already knew
learns its replacement key even from hops away. Learned keys are
bounded as a table: at most 1,024 are remembered (the rotation
registry's own size), least recently learned-or-used forgotten
first, and a current beacon neighbor's key is never forgotten while
a rotation-only key can go instead — a beacon neighbor's key still
expires with the neighbor (section 4.4), but a rotation-only key
belongs to no neighbor and had no expiry and no cap, so every
identity that ever rotated left one entry for the whole run.

---

## 6. Transports

A transport is "the radio" over which packets travel. RMP defines a
single abstraction (`TransportProfile`: range, latency, loss, maximum
size) and four implementations:

| Transport | Status | Range | Latency | Loss | Max packet |
|---|---|---|---|---|---|
| `loopback-tcp` | ✅ **REAL** (TCP localhost) | — | ~0 | 0 | 1 MB |
| `wifi-direct` | 🟡 **SIMULATED** | 100 m | 10–50 ms | 1% | 1 MB |
| `ble` | 🟡 **SIMULATED** | 30 m | 50–300 ms | 5% | 512 B |
| `lora` | 🟡 **SIMULATED** (CBOR since v0.2) | 3 km | 0.5–2 s | 10% | 200 B |

### 6.1 LoopbackTCP (real)

A real TCP server on `127.0.0.1:port`. Each message is a frame
(4 bytes of size, big-endian, + the frame bytes). Two nodes in
different terminals really talk — see `python -m rmp.cli node`. It
is the only real transport in v0.2 and serves to validate the
protocol outside the simulation. Every frame type rides it —
packets, beacons, fragments, ACKs, route updates, rotation and
revocation frames — so two TCP-only nodes discover each other's
keys and ACK fragmented sends exactly as radio neighbors do
(Dec/2026: the Python node used to drop non-packet frames arriving
over TCP and never sent them there; the Rust transport below
exposed the asymmetry). The Rust implementation
(`impl-rs/src/transport.rs`) speaks the same framing, binds
loopback only, caps a received frame at 1,000,000 bytes (the
section 2.2 packet cap — no legitimate frame is larger, control
frames are at most 200 bytes), handles at most 64 connections at
once, drops a connection that stalls mid-frame after 5 s, and
enforces an absolute 30 s deadline to complete a frame, so a
drip-feed of one byte just inside the stall timeout cannot hold a
connection slot (and its frame buffer) indefinitely. The Python
reference enforces the same caps and deadline, and the JavaScript
implementation (`impl-js/transport.mjs`) speaks it too, with the
same caps (its deadline restarts after each complete frame, since
it accepts several frames per connection), and
refuses non-loopback peers outright; because its node's transmit
contract is synchronous while a TCP send is not, a failed send
marks the peer down (later transmissions report it unreached, so
the node queues instead of believing a dead peer) and a later
successful probe retries the queued packets.

### 6.2 Simulated medium (`SimulatedMedium`)

The "world" of tests and the demo: nodes with position (x, y), range per
transport, random latency and loss (fixed seed = reproducible),
online/offline nodes. Each delivery (or loss) is recorded, so the demo
can reconstruct the path taken. Nothing here uses a real radio — and
nothing here pretends to. The Rust implementation emulates the same
medium with the same profiles and delivery records, returning the
deliveries for the caller to feed into each node instead of
delivering re-entrantly; its seeded draw reproduces a Rust run, not
a Python one. The JavaScript implementation
(`impl-js/transport.mjs`) emulates it as well — same profiles,
range/size/offline/loss checks, per-pair loss and delivery
records, delivering into attached nodes like Python and re-keying
a registration when its node rotates; its seeded draw reproduces
a JavaScript run, not a Python or Rust one.

### 6.3 LoRa and packet size — fixed for short messages in v0.2

**What v0.1 found (still true for JSON):** an RMP packet in JSON with
an Ed25519 signature is **~557 bytes** — it does not fit in a 200-byte
LoRa frame, even with short text. Raw JSON bytes sent over simulated
LoRa are still rejected (the test
`test_lora_pacote_json_nao_cabe_na_v01` proves it).

**What v0.2 fixed:** the CBOR encoding (section 2.2) shrinks the same
packet to **~194 bytes**, so short TEXT, SOS and BROADCAST packets
travel over (simulated) LoRa in one frame; a unicast LOCATION
(214 bytes since the TTL proof joined the packet) travels as two
fragments. Nodes send CBOR on LoRa and
keep JSON on the other transports when it fits their frame cap; when
JSON does not fit but CBOR does — an encrypted unicast is ~689 bytes
as JSON, over BLE's 512-byte cap, and ~263 as CBOR — the node sends
CBOR on that transport too, so an encrypted text can ride BLE instead
of depending entirely on Wi-Fi Direct. `Packet.from_bytes` accepts
both, and the signature verifies in either encoding.
The tests `test_lora_cbor_cabe_na_v02` and `test_lora_cbor_sos_chega`
prove the delivery.

**What is still not fixed:** a single *frame* is still 200 bytes —
fragmentation works around that, it does not change it. Lost fragments
are now retransmitted (section 6.6), so a long message over lossy LoRa
usually arrives — but "usually" is not "always": after 3 attempts the
sender gives up. Nothing here uses a real LoRa radio yet — the
transport is simulated.

### 6.4 Note on TCP and store-and-forward

TCP does not allow mapping an address to a `node_id` with certainty (an
incoming connection uses an ephemeral port). Therefore, in v0.1, a node
considers a destination "reached via TCP" if it successfully sent to at
least one TCP peer **and** has already received something from that
destination via TCP before. It is an honest heuristic, documented in the
code (`rmp/node.py`). Only a genuine, unrelayed packet counts as
"received from that destination": signature valid, origin consistent
with its key, not revoked, full TTL with a genuine proof, and a fresh
signed timestamp (within 300 s) — an old captured copy cannot renew
the heuristic. The claimed origin used to be
recorded before any verification, so a forged packet naming any victim
taught the heuristic (and the neighbor table) and a later send to that
victim left store-and-forward without reaching anyone. The heard set is
capped at 1,024 ids, least recently heard forgotten first; forgetting
only queues a send for retry instead of counting it reached.

Implementation: `rmp/transports.py`.

### 6.5 Fragmentation and reassembly — long packets over LoRa

A CBOR packet larger than a LoRa frame is split into **fragments**
(`rmp/fragment.py`). Each fragment is a CBOR map of its own that fits
the frame, and the receiver rebuilds the original packet before the
router sees it.

| Key | Content |
|---|---|
| `1` | `"RMP-FRAG"` (marker — a packet has the int `2` here, so a fragment can never be mistaken for a packet) |
| `2` | `packet_id` of the original packet, 16 raw bytes |
| `3` | fragment index (0-based) |
| `4` | total number of fragments |
| `5` | the chunk of the original encoded packet, raw bytes (at most 118) |
| `6` | CRC32 of the chunk |
| `7` | destination `node_id`, 32 raw bytes — present for unicast packets
(v0.4, so the destination can ACK a partial reassembly), omitted for
broadcasts |
| `8` | TTL of the packet version this fragment belongs to (v0.8,
fragment versioning — see below); a fragment without it no longer completes a packet at a node (see below) |

Rules:

* **Split on send, join on receive.** `Node._transmit` fragments a
  CBOR packet that does not fit the LoRa frame; `Node.receive`
  reassembles before calling the router. Small packets and JSON on
  other transports take the existing path, unfragmented.
* **Order does not matter, duplicates are harmless.** Fragments are
  stored by index; a duplicate is ignored.
* **Corruption is caught twice.** A fragment whose CRC32 does not
  match its chunk is discarded. And the Ed25519 signature is verified
  on the *reassembled whole packet* — never on a fragment — so even a
  corruption the CRC missed cannot forge a message: the signature
  would fail and the router would discard the packet.
* **TTL counts hops, not fragments.** A relay reassembles, then
  routes the packet once, decreasing the TTL by 1 — not once per
  fragment.
* **Fragment versioning (v0.8).** The TTL decreases per hop (section
  2), so one packet exists in several versions on the wire at
  once (TTL 5 from the originator, TTL 4 from a relay, and so on),
  differing in one byte. Before v0.8 the reassembler collected
  fragments by packet_id only and mixed the versions — the
  reassembled packet's TTL was whichever version supplied the TTL
  chunk, not the hop count actually traveled, and a branch that
  reassembled a TTL-0 or TTL-1 mix died early (at 50 nodes the
  flood lost 2–3 of 18 within-TTL pairs this way). Each fragment
  now carries its version's TTL (key 8), and the reassembler keeps
  one partial reassembly per (packet_id, TTL, total, destination):
  fragments of different versions never mix, and the reassembled
  packet's TTL is the true hop count. The destination is part of
  the key for the same reason it is part of the ACK tables'
  (section 6.6): a packet_id is only unique per origin, so two
  packets reusing one id for different destinations -- the id
  travels in cleartext, and the destination travels in the
  fragment header (key 7, absent for a broadcast) -- must keep
  separate partials at a relay. Keyed without it, their
  interleaved fragments swallowed each other as duplicates
  (first writer per index), only one packet ever completed, and
  a destination could snapshot -- and partial-ACK -- a bitmap
  lent by a same-id packet addressed elsewhere that it was
  relaying. The snapshot a destination ACKs from names its own
  destination for the same reason. A relay that reassembles a version then
  re-fragments the forwarded packet with the decremented TTL and
  the advanced proof, so the next hop's fragments carry the next
  version. The header TTL is unauthenticated and is never rewritten
  in transit — the flood fallback carries fragments unchanged, like
  whole packets — so a completed reassembly whose header TTL differs
  from the reassembled packet's own TTL (including a legacy fragment
  with no key 8) is invalid at the node: no delivery, relay, store
  or ACK breadcrumb, and the same empty-bitmap reset as a poisoned
  reassembly when it was addressed here with hops left. A tampered
  header TTL therefore only moves a fragment to another version's
  partial, whose completion then fails that check. That bounds
  tampered TTLs only: a forged fragment with the *same* TTL and
  total as the genuine version wins a slot in the real partial
  (fragments are unauthenticated -- CRC32 is not a MAC), and the
  reassembled packet then fails verification. Section 6.6 covers
  that case: no completion is confirmed before verification, and
  a signed empty-bitmap reset asks for a full retransmission. A
  forged fragment claiming a different total lands in its own
  partial and cannot make the genuine version uncompletable. A
  second half of the fix, found while testing versioning: with
  versions, the *lowest* version usually completes first (it has
  the most copies in flight), so the destination often reassembles
  the dead TTL-0 copy before any live one — and remembering that
  completion as "already have it" made every later live version
  look like a duplicate fragment, so the message was never
  delivered. A TTL-0 completion is therefore not remembered and
  not ACKed: the router drops it without remembering it (like the
  v0.7 TTL-0 rule), so a later live version is still accepted.
  Measured (`docs/ROUTING_AT_SCALE.md`,
  `scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs):
  flooded delivery within TTL 5 is now 100% at 10, 25 and 50 nodes
  (19/19 within-TTL pairs at 50 nodes, against 16/19 before). The
  price is flood traffic: a node now forwards each version it
  completes (each better copy is re-relayed, like the v0.7
  best-TTL rule), so flooded fragments cost ~2.2× more than before
  (636, 2,414 and 4,629 transmissions per delivered 500-character
  text at 10, 25 and 50 nodes, against 270, 1,013 and 2,118) and
  flooded ACKs ~2.4× more (90, 129 and 145 per message, against
  29, 50 and 61). Routed fragments are unchanged — still exactly
  the oracle (10.2, 13.8, 16.2) — because a routed fragment
  travels one path, so each relay sees one version.
* **The fragmentation cap is a send refusal, not a copy first.**
  Dec/2026, the sender decision of section 2.2 applied here: the
  fragment function itself refuses data past **15,104 bytes**
  (128 × 118) by length, before copying or splitting any of it —
  exactly the cap still fragments — and a reliable send that will
  actually take the fragmented LoRa path is capped at the same
  15,104 encoded CBOR bytes through the same two stages (cheap
  string-length bound, then exact CBOR before signing), instead of
  being encrypted, signed and copied only for fragmentation to
  refuse it. A hand-built reliable packet meets the same gate on
  its faithful spelling (section 2.2) — the spelling it will
  actually fragment, never a lossy twin — and gets no cheap string
  stage, since it already exists whole; no faithful spelling is a
  clear refusal with no side effects, and a free-form `packet_id`
  is refused too. Measured,
  shared loaded machine, indicative: fragmenting 100 MB once cost
  about 209 ms in Python, about 327–502 ms of CPU in JavaScript and
  1.35 ms in Rust (release), and 20 MB about 142 ms in Kotlin; the
  refusal is now length-only, from under a microsecond to a few
  hundredths of a millisecond. The edges are stated per
  implementation, because they are not identical: a custom frame
  smaller than 200 bytes carries less than 15,104 in 128 fragments,
  so a packet inside the cap can still be refused on fragment count;
  Python caps a reliable send by the presence of a LoRa-named
  profile and a medium, so a custom LoRa-named frame larger than
  15,104 bytes still answers to 15,104 even for a packet that would
  fit one such frame, while Kotlin's LoRa-like test is a transport
  of at most 200 bytes (no such large-frame case exists there),
  JavaScript judges by size (a broadcast, or a packet fitting one
  configured frame, keeps the general cap), and Rust defines the
  reliable text API over fragments at the smaller of its frame cap
  and 200 bytes whatever transport is wired, so that API answers to
  15,104 without a LoRa profile to be present. Best-effort sends
  are never capped here: a deliverable packet too big for LoRa is
  queued or handed whole to the transport exactly as section 2.2
  states. Pinned by the behavioral-matrix case "fragment size cap:
  exact accepted, one past refused before copying".
* **Incomplete reassemblies expire.** After 60 seconds without
  completion, the partial reassembly is discarded and its memory freed.
* **DoS limits.** At most 16 simultaneous incomplete reassemblies,
  at most 1,000,000 bytes held in total, at most 128 fragments per
  packet (128 × 118 bytes = 15,104 bytes of encoded packet — about
  **14,900 characters of text**, measured: a 14,928-character text
  crosses simulated LoRa; a 5,000-character text is 5,176 bytes as
  CBOR, 44 fragments). When the reassembler is full and a fragment
  of a new packet version arrives, the partial holding the fewest
  fragments is evicted to make room (ties: the oldest first
  fragment, then the earliest inserted) instead of refusing the
  newcomer. Fragments are unauthenticated, so refusal let 16 junk
  first-fragments block every legitimate fragmented packet for the
  whole 60-second timeout, repeatably at 16 frames a minute;
  eviction means junk displaces junk, and a partial that has
  already collected several fragments is protected until every
  other partial catches up — evicting it costs an attacker a full
  table of equally advanced partials. The honest limit: a
  sustained flood still churns the table, and a legitimate partial
  evicted early is recovered only by a later copy (flood duplicate
  or reliable retransmission, section 6.6), never by the
  reassembler remembering it. A fragment refused by the byte
  budget creates no partial and evicts none, so a refusal never
  occupies a slot or destroys held work. All three limits are node
  constructor options with those defaults, so a small-memory deployment can
  shrink them (`reassembly_max_concurrent`/
  `reassembly_max_total_bytes`/`reassembly_timeout_s` in Python,
  `reassemblyMaxConcurrent`/`reassemblyMaxTotalBytes`/
  `reassemblyTimeoutMs` in JavaScript and Kotlin, and the
  `NodeOptions.reassembly_*` fields in Rust; each validated
  >= 1 / > 0 as its unit requires).
* **Retransmission (v0.4, section 6.6).** A lost fragment no longer
  means a lost message for unicast packets sent with
  `send_text_reliable`: the destination ACKs the fragments it holds
  and the sender resends only the missing ones. Before v0.4, a long
  message over *lossy* LoRa (the real profile loses ~10% of frames)
  often did not arrive: with 6 fragments, the chance of losing at
  least one is ~47%. Measured over 10 seeds at 10% loss on a direct
  link, best-effort delivery of a 500-character text was 6/10; with
  retransmission it was 10/10 (multi-hop numbers, lower, are in
  section 6.6). Fragmentation makes long messages *possible* on LoRa;
  retransmission makes them *likely* — not guaranteed: after 3
  attempts the sender gives up (and stores the packet for later).
  Reliable sends tracked at once are capped (64 by default; past
  the cap the oldest tracked send is evicted and its packet
  queued for store-and-forward), and the cap is a node
  constructor option with that default (`max_tracked_packets`
  in Python, `maxTrackedPackets` in JavaScript and Kotlin, and
  the `NodeOptions.max_tracked_packets` field in Rust; each
  validated >= 1), so a deployment sending many long messages
  at once can raise it and a small-memory one can shrink it.
* **Routed fragments (v0.7, section 4.7).** A fragmented unicast
  packet with a known route sends each fragment directly to its next
  hop instead of broadcasting it; a relay reassembles, then
  re-fragments and routes onward the same way, and a fragment whose
  next hop is unreachable falls back to flooding (per fragment, like
  a single-frame packet). The reliable sender routes its fragments
  the same way. Measured (`docs/ROUTING_AT_SCALE.md`,
  `scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs): routed
  fragments cost exactly the oracle — 6 fragments × the shortest
  path — at 10, 25 and 50 nodes (10.2, 13.8 and 16.2 transmissions
  per delivered 500-character text), against 636, 2,414 and 4,629
  flooded (v0.8; the flood got more expensive when fragments were
  versioned — see the versioning bullet below). The ACKs that answer
  the fragments route back along the fragments' return path
  (breadcrumbs, v0.7 — see section 6.6): one transmission per ACK
  per hop, the same as the fragments (10.2, 13.8 and 16.2 ACK
  transmissions per delivered message, against 90, 129 and 145
  when they flood).
* **Flooded fragments mixed TTL versions (fixed in v0.8, see the
  versioning bullet above).** Before the fix the reassembler
  collected fragments by packet_id only and could not tell the
  versions apart, so in a flood it mixed them — the reassembled
  packet's TTL was whichever version supplied the TTL chunk, not
  the hop count actually traveled. Routed fragments never suffered
  it (one path, one version). See `docs/ROUTING_AT_SCALE.md`.

---

## 6.6 ACK and retransmission of lost fragments — v0.4

When a node sends a fragmented unicast packet reliably
(`Node.send_text_reliable`, `Node.send_reliable`), the receiver
answers with **ACK frames** and the sender resends only the missing
fragments (`rmp/ack.py`).

### The ACK frame

An ACK is a **link-layer frame, not a packet**: a signed packet is
~175 bytes before any payload, so a signed ACK carrying a bitmap
would not fit a 200-byte LoRa frame. The ACK is a small signed CBOR
map — ~153 bytes even for the maximum 128 fragments, so it still
fits a LoRa frame:

| Key | Content |
|---|---|
| `1` | `"RMP-ACK"` (marker — a packet has the int `2` here, a fragment has `"RMP-FRAG"`) |
| `2` | `packet_id` of the original packet, 16 raw bytes |
| `3` | total number of fragments |
| `4` | bitmap of received fragments, raw bytes (bit `i` set = fragment `i` held; 128 fragments need 16 bytes) |
| `5` | TTL (remaining hops, decreased on each forward, maximum 5) |
| `6` | signer's Ed25519 public key, 32 raw bytes (v0.7) |
| `7` | Ed25519 signature, 64 raw bytes (v0.7) |

### Why a bitmap, and why signed (v0.7)

* **Bitmap, not cumulative ACK.** A cumulative ACK ("I have everything
  up to fragment N") forces resending fragments the receiver already
  has whenever a middle fragment is lost. A bitmap says exactly which
  fragments arrived, so the sender resends only the missing ones.
* **Signed by the destination.** The ACK's author is the packet's
  destination, and its Ed25519 public key rides in the frame (key 6),
  so the sender can check that the key hashes to the destination
  `node_id` and verify the signature (key 7) — no prior key exchange
  needed, and it works multi-hop. The signature covers the packet_id,
  the total and the bitmap, but NOT the TTL (forwarders decrease it,
  which would break the signature). The sender only trusts ACKs that
  verify against the destination: a forged ACK — signed by anyone
  else, tampered with after signing, or unsigned — is dropped and
  changes nothing, so it can no longer make the sender stop
  retransmitting early and report a delivery that never happened.
  An ACK the originator's tracker rejects is relayed onward like
  any ACK for another destination (from there, a forgery
  targeting its packet and a genuine ACK for another origin's
  packet reusing the id are indistinguishable), deduplicated per
  signer, so a forgery cannot block the genuine ACK there. A relay does not know the destination, so it
  cannot verify against it — but it verifies the signature against
  the signer key in the frame and deduplicates per signer
  (`packet_id` + signed `total` + bitmap + signer key): a forged ACK injected
  mid-path carrying the destination's public key with a garbage
  signature fails that check and is neither remembered nor
  forwarded, and one signed with the attacker's own key is a
  different deduplication entry from the genuine ACK, so neither
  can poison relay deduplication and eat the genuine ACK (the
  own-key forgery still dies at the originator, the trust
  boundary). A replayed
  partial ACK is harmless; replaying an old empty-bitmap reset
  (below) un-confirms fragments and costs a retransmission, never
  a false delivery. The *message itself* stays signed
  end to end: a forged ACK can never forge, alter, or deliver a
  message, and a forged fragment can never pass the CRC plus the
  packet signature -- but it can poison one reassembly, which is
  why a complete ACK is only sent after verification (below). (Before v0.7, ACKs were unsigned and a forged
  "complete" ACK could suppress retransmission — the one gap this
  change closes.)

* **A spent-TTL ACK copy never writes the seen set.** The TTL is
  unsigned, so anyone who hears a genuine ACK can re-emit the
  exact signed fields at TTL 1 — and a long honest path delivers
  such a copy too. At a relay that copy forwards nothing and is
  **not** remembered: remembering it made the later healthy-TTL
  exact copy read as a duplicate of a frame the node never
  emitted, so the sender never learned of a delivery that had
  happened — or, sharper, a deflated empty-bitmap reset ate the
  healthy reset behind it and the sender kept trusting stale
  confirmations instead of retransmitting everything. The rule
  is pinned in all four implementations (one behavioral-matrix
  case; complete ACK everywhere, the reset mirror in Python and
  Rust, the same handler and key in Kotlin and JavaScript): the
  healthy exact copy still forwards exactly once, and an ACK
  actually forwarded stays seen. The originator still records an
  ACK addressed to it at any TTL — the spent rule is about relay
  deduplication, not delivery. The price is bounded: every ACK
  copy is signature-verified before the seen check already, so a
  repeated spent copy costs the verification it always cost,
  with no state, no emission and no control-frame budget charge.
  What this does not change: if no healthy-TTL copy ever reaches
  the relay, nothing forwards from it, and inflating the unsigned
  TTL still buys at most one extended flood per node (section 2). The deflated-but-not-spent mirror follows
  section 4.6: deduplication remembers the best TTL forwarded
  at, so a TTL-2 copy forwarded at TTL 1 does not block the
  healthy exact copy — a strictly healthier verified copy
  forwards again, budget-charged, at most four forwards per
  frame per node.

* **The signed total is part of the ACK deduplication key.** A
  bitmap is ceil(total/8) bytes, so one byte string names
  different frames at different totals: 0x1F is fragments 0-4 of
  8 and also the complete ACK of a 5-fragment packet. Fragments
  are unauthenticated and the id and destination travel in
  cleartext, so anyone could feed the destination forged
  fragments at total 8 under the victim packet's id and be handed
  a genuinely signed partial ACK carrying exactly the genuine
  complete ACK's bitmap bytes; keyed on the bitmap alone and
  relayed first at full TTL, it made the genuine ACK read as a
  duplicate at every TTL, and the sender never confirmed a
  delivered message. The empty reset bitmap collided the same
  way, leaving stale confirmations trusted; honest id reuse
  across origins reached it too. The key is therefore
  `packet_id` + signed `total` + bitmap + signer key, like every
  other ACK table that already keys by total or destination. The
  price is one extra bounded entry per distinct signed total,
  each still signature-verified before it is remembered and
  charged to the control-frame budget when forwarded.

### How it flows

1. **The destination ACKs what it holds; completion means
   verified.** After each fragment of a unicast packet it holds a
   partial reassembly for, the destination sends an ACK with the
   current bitmap — but only when the bitmap changed, so a
   duplicate fragment does not trigger a repeat ACK. A partial
   bitmap only claims *held bytes* (fragments are unauthenticated),
   so the sender counts delivery only on a single full ACK, never
   on the union of partials. The destination sends that full ACK
   (all bits set) only after the reassembled packet's signature
   verifies, its origin matches its key, **and the router actually
   delivered it** (a duplicate of an already-delivered packet
   confirms too); it remembers the completion only then, too.
   Verification alone is not delivery: the router can still drop a
   verified packet addressed to the destination — the origin
   crossed its rate-limit budget (section 4.5), or its key was
   revoked — and ACKing before routing told the sender "delivered"
   for a message dropped at the destination, with the remembered
   completion answering every retransmission the same way. If
   verification fails — a forged fragment poisoned the reassembly —
   or the router drops the verified packet, the destination
   answers with a signed **empty-bitmap reset ACK**: the sender's
   tracker clears every confirmation and retransmits all
   fragments, and if the drop persists it gives up honestly and
   stores the packet. Before these rules, one forged fragment —
   or one rate-limited origin — made the destination ACK a packet
   complete and then drop it: the sender reported success for a
   message that never arrived.
2. **A lost ACK is harmless.** The sender resends the fragments its
   last ACK did not confirm (or all of them, when no ACK arrived at
   all). The reset ACK needs one extra rule to keep that true: if
   the reset itself is the frame lost on air, the sender resends
   only the fragments the poisoned reassembly had not confirmed,
   the destination — now holding just those — partial-ACKs them,
   and the union of partials covers every index while nothing
   ever verified (reassembly expiry or a restart between rounds
   reaches the same state). The union never counted as delivery,
   but it must not stop retransmission either: a round that would
   start with nothing missing and no complete ACK means the
   confirmations are stale, so the sender clears them locally,
   exactly as the lost reset would have, and retransmits every
   fragment as a normal attempt inside the same budget. Before
   this rule the sender stopped transmitting with attempts unused
   and reported giving up after the full budget with zero
   fragments unconfirmed, for a message the destination did not
   hold (reproduced in simulation in all four implementations). A duplicate fragment at the destination is answered with a
   full ACK — the destination remembers completed fragmented packets
   for this — and the router's deduplication discards the reassembled
   duplicate, so the message is delivered exactly once. The
   remembered completion answers only fragments addressed to that
   node: the same id addressed elsewhere is a different packet
   passing through (an id is only unique per origin, section 4),
   and answering it from the completion table signed a complete
   ACK the relay had no right to sign and swallowed every
   fragment, so the packet was never reassembled or relayed. It
   also answers only duplicates of the packet that completed: the
   table is keyed by (`packet_id`, total) and holds the SHA-256 of
   each completed chunk, and a fragment draws the full ACK only
   when its chunk matches. The same id addressed here from another
   origin is a different packet — answering it signed a complete
   ACK for a message never delivered when the fragment count
   matched, and answered with the wrong total, which the sender
   rightly ignored, when it did not. A mismatching chunk drops
   the entry, so a later chunk that happens to match cannot draw
   a complete ACK mid-stream; a genuine duplicate after that
   reassembles and is confirmed by deduplication.
3. **ACKs route back along the fragments' return path (v0.7).** An
   ACK is not a packet and carries no route to consult — a relay
   does not know the packet's origin. Instead, every node remembers,
   for each fragmented packet it relayed, which neighbor delivered
   the completing fragment of its first verified reassembly — a
   *breadcrumb*, keyed by (`packet_id`, destination): the packet
   names its destination and the ACK's signer names it too, so the
   same id addressed elsewhere keeps its own return path instead of
   inheriting another packet's neighbor. A breadcrumb is recorded
   only from a verified reassembly, never from a fragment's
   arrival: fragments are unauthenticated and the id travels in
   cleartext, so recording the first fragment let one forged
   fragment plant the return path at the attacker, and every
   genuine ACK was unicast to that reachable wrong neighbor — the
   flood fallback never fired and the ACK died there, so the
   sender reported failure for a delivered message. The destination
   sends each ACK directly to the neighbor that delivered the
   fragment that triggered it, and each relay forwards the ACK to
   its breadcrumb neighbor. The chain ends at the origin, which
   records the ACK (reliable send) or simply stops it (best-effort
   send — the origin remembers the packet_ids it sent and the
   destinations it sent them to, so an ACK signed by that
   destination ends there even with no tracker entry). An ACK
   naming a sent or tracked id but signed by a different
   destination answers another origin's packet reusing the id:
   it is relayed onward, never eaten at a node that merely sent
   the same id elsewhere — eating it left that sender reporting
   failure for a delivered message. A
   breadcrumb is a fact about the verified packet's actual path, so
   it works for routed fragments (the chain is the route) and for
   flooded ones (the chain is the reverse flood tree — still one
   transmission per hop, not one broadcast per node in range).
   Whenever a unicast fails — the next hop is out of range, offline,
   or the frame was lost — or no breadcrumb exists, the ACK falls
   back to flooding, exactly as before. An ACK that
   arrives by flood is converted back to a unicast wherever a
   breadcrumb exists, so one failed hop does not make the rest of
   the path flood. Each distinct ACK is still forwarded once
   (deduplicated by `packet_id` + signed `total` + bitmap +
   signer key, bounded by
   TTL 5). A relay verifies the signature against the signer key
   in the frame before remembering or forwarding (it does not know
   the destination, so that is the check it can run); the sender
   verifies against the destination before recording, so a forged
   ACK dies at the sender (v0.7). Measured (`docs/ROUTING_AT_SCALE.md`): a
   routed long message now costs one transmission per ACK per hop —
   the same as its fragments (10.2, 13.8 and 16.2 ACK transmissions
   per delivered message at 10, 25 and 50 nodes, against 213–525
   when ACKs still flooded). On Android the same wiring now runs
   over peer handles: the BLE transport reports the immediate
   peer's device address with each GATT write/notification, the
   Wi-Fi Direct transport reports the immediate socket peer (for a
   frame the group owner relayed, that peer is the group owner —
   the correct next hop back), and the node binds a handle to a
   node_id only when a presence beacon arriving on that handle is
   accepted (signature verified, not a replay): a forged beacon,
   a forged fragment, or any other unverified frame binds nothing,
   so it cannot divert directed traffic to its sender. Breadcrumbs
   and routes stay in node_id terms; only the last step resolves
   the target node_id to its bound (transport, handle) and sends
   directed there — on BLE a write on that peer's client link
   and/or a notification to that subscriber, on Wi-Fi Direct that
   client's socket queue (group owner) or the uplink socket
   (client). The binding table is bounded (256) and expires on
   the neighbor silence horizon (90 s); a handle that beacons as a
   different node, or a node that beacons from a new handle on the
   same transport, drops the stale entry. With no binding yet
   (no accepted beacon from that peer on that transport), an
   expired binding, or a directed send the radio refuses, the
   ACK — like a routed packet — falls back to flooding exactly as
   before. Two residual limits, stated plainly: in a Wi-Fi Direct
   group with several clients, every relayed beacon reaches a
   client on the group owner's socket, so that one handle rebinds
   to the latest beacon's sender and directed sends to the other
   nodes flood until their next beacon (delivery is preserved —
   a client's flood also rides the uplink and the group owner
   relays it); and a beacon is a signed broadcast, so a replayed
   genuine beacon that arrives before the genuine one is accepted
   like any first beacon and binds the replaying handle until the
   node's next beacon (higher counter) rebinds it. Inference from
   the code and the transport contracts, not a phone measurement:
   no phone has run this yet.
4. **The sender gives up cleanly.** Up to 3 attempts (first try +
   2 resends), with exponential backoff between rounds (0.2 s,
   doubled each round; deployments over real LoRa hops should raise
   it — one hop takes 0.5–2 s). After the last attempt the sender
   returns a `DeliveryResult` saying which fragments are still
   missing, and stores the packet in store-and-forward so a later
   `retry_pending()` can try again. The result counts the attempts
   actually transmitted, and when the budget ends with every
   fragment confirmed held at some point but no complete ACK, it
   says exactly that — never "0 fragments unconfirmed" as if
   delivery had almost happened. Giving up is a *result*, not a
   silent failure.
5. **Scope.** Only fragmented *unicast* packets are retransmitted,
   and only when sent with `send_text_reliable` / `send_reliable`.
   Broadcasts have no single receiver to ACK them, and short packets
   that fit in one frame take the existing best-effort path unchanged
   (`send_text` behaves exactly as before).
6. **Relay fragment repair.** This section used to claim that when
   the sender resends a fragment, each relay on the path reassembles
   and re-forwards the whole packet again. That was false, and a
   fragment lost downstream of a relay was unrecoverable: the relay's
   partial is deleted the moment reassembly completes, the sender
   resends only the fragments the signed partial ACK says are
   missing, so the relay never holds a whole packet again — and a
   full resend reassembled only to die in the router's
   deduplication. Measured in simulation before the fix (500-character
   text, 10% frame loss on every link, 4 attempts, 20 seeds): 14/20
   delivered through one relay, 5/20 through two. A relay now keeps
   the verified fragmented unicast packet it relayed in a bounded
   repair cache — at most 32 packets and 512,000 encoded bytes, 120 s
   from completion, oldest evicted first, keyed by (`packet_id`,
   origin, destination, TTL version, total), created only after
   signature verification and kept only when the router actually
   relayed or stored the packet; broadcasts are never cached. The
   destination's signed partial or reset ACK passing back through is
   the evidence of what it lacks (recorded only after the signer
   verifies; a complete ACK clears it), and the sender's resend is
   the timing: a late fragment whose chunk hashes to the cached
   packet and whose index the ACK named missing draws exactly its
   downstream twin, rebuilt from the cached verified packet with one
   hop spent — never from the bytes that arrived, so a forged chunk
   draws nothing and cannot evict the entry. Neither half works
   alone: partial ACKs arrive during the downstream burst, when
   "missing" still means "not yet arrived", and no new ACK comes
   after it; duplicate same-version fragments are normal in a flood,
   so re-emitting on each would multiply traffic with no evidence
   anything was lost. At most 4 repairs per fragment per relay, every
   repair charged to the control-frame budget (section 4.5); there is
   deliberately no fixed time cooldown, because retry spacing is a
   deployment parameter (0.2 s by default in simulation, seconds on
   real LoRa hops) and a fixed one would either block honest retries
   or mean nothing. Zero wire-format change. Honest limits: recovery
   needs a signed partial/reset ACK to have reached the relay and a
   later copy of the missing fragment to arrive while the entry
   lives — if every downstream fragment was lost, no ACK exists and
   nothing fires; an expired or evicted entry (a flood of valid
   signed packets from many origins can push entries out FIFO)
   leaves the resend to die in deduplication, as before; the
   destination's own partial expires after 60 s, bounding the useful
   window further; a sender configured for more resend rounds than 4
   gets at most 4 repairs per fragment per relay; and a replayed
   genuine fragment with a replayed stale ACK can draw capped,
   budget-charged re-emissions of genuine fragments (one fragment in,
   at most one out). Per-hop selective retransmission without the
   sender's resend as the clock remains future work.
7. **A retired alias is confirmed on completion, never in part.**
   A rotated node treats its retired alias as itself for the
   completed-duplicate full ACK, the route-then-confirm complete
   ACK, and the empty-bitmap reset for a poisoned, unparseable or
   TTL-version-mismatched reassembly, always signed with the
   current key — and it never sends a partial ACK for an alias.
   Fragments are unauthenticated, and a sender that missed the
   rotation would not trust the current signer anyway, so alias
   partials would mostly buy forwarded airtime, not recovery.
   The sender instead accepts a signer at any point of the
   destination's recorded rotation chain — an intermediate key
   included, under the same 16-hop, cycle-safe rules as resolving
   the chain (section 4.6) — only when the signature verifies
   under that signer; with no recorded destination or no chain
   link it fails closed and records nothing. The sent-ids shortcut
   that ends an ACK at its origin keeps today's order for an exact
   destination match and is widened to the chain only after the
   signer's signature verifies. A breadcrumb is likewise looked up
   exactly first; only on a miss are the newest entries scanned,
   at most 256, for the same `packet_id` whose stored destination's
   chain contains the signer, and chain matches that do not agree
   on one neighbor flood rather than unicast to a reachable wrong
   one. Relay-repair evidence (item 6 above) follows the recorded
   chain the same way. No wire change, no new frame type or
   announcement emission, and no new options or budgets: an alias
   complete or reset is the same one budget-charged ACK a
   current-address packet draws. Pinned in all four
   implementations (three behavioral-matrix cases: known chain
   confirmed with no partials, unknown rotation delivered
   unconfirmed, and forgery and a broken chain refused).
   The limits are real. A sender that never learned the rotation
   gets delivery without confirmation: it spends its 3 attempts
   sending the whole packet each time, reports failure, and stores the
   packet — and if it auto-encrypted to the retired X25519 key,
   what was delivered is ciphertext the rotated node can no longer
   decrypt (section 4.6). With no partial-ACK loss recovery, a
   lossy alias packet may never complete within those 3 attempts
   where a current-address one would. A relay that never learned
   the rotation records no repair evidence for the current key's
   reset, and its repair cache consumes the retransmissions as
   known duplicates until the entry expires, so a poisoned alias
   packet may not complete through that relay within the sender's
   attempts. The alias itself ends at restart (section 4.6).
   Trusting the recorded chain means a stolen key anywhere in it
   can forge a confirmation — never message content, which stays
   signed end to end — the same class as a stolen destination key,
   now stated for the chain; and, pre-existing and unchanged here,
   an exact ACK from a revoked destination still records.

### Measured delivery (10% frame loss, 500-character text)

Direct link, sender to destination, 10 seeds — this is what the
10/10 always was, never a multi-hop number:

| | Delivered |
|---|---|
| Best-effort (v0.3, no retransmission) | 6/10 |
| Reliable (v0.4, ACK + retransmission, up to 4 attempts) | 10/10 |

Multi-hop, in simulation (a line of nodes 80 m apart on simulated
LoRa, 10% frame loss on every link including ACKs, 4 attempts,
20 seeds, delivered counted at the destination's inbox):

| Path | Before relay repair | With relay repair |
|---|---|---|
| One relay | 14/20 | 20/20 |
| Two relays | 5/20 | 13/20 |

Two relays stay well short of complete at this loss rate and attempt
budget: three lossy links and the ACKs crossing them spend the
rounds, and the limits above (no ACK, expired partials, the repair
cap) are real. More attempts help; nothing here is a guarantee, and
none of it is a radio measurement.

Without loss, a reliable send takes 1 attempt and sends exactly the
fragment count (6 for a 500-character text). With one fragment lost,
it takes 2 attempts and sends 7 fragments (6 + only the lost one) —
never a full resend while a partial ACK arrived.

### 6.7 Real radio on Android — v0.6 (written, NOT tested on hardware)

v0.6 is the first real-radio step: an Android app (Kotlin) in
`android/` that uses BLE and Wi-Fi Direct for real. It is also the
first version whose hardware claims are **unverified**: there was no
Android SDK and no phone on the machine where v0.6 was written, so
the app had never been compiled or run at the time. That changed on
2026-12-08: an Android SDK (platform 34) was installed on this
machine and `:app:assembleDebug` succeeded, producing a signed debug
APK (see `android/BUILD.md`). The app has still never run on a real
phone. Nothing in this section is a field result — it is a design
plus a test script (`docs/FIELD_TEST.md`). No hardware is available
to this project, so there is no field test to run — until hardware
exists, the hardware claims are validated from public datasheets
instead (`docs/HARDWARE_EXPECTATIONS.md`), and nothing in this
section should be repeated as fact on the basis of a field result.

* **Same protocol, second implementation.** The `:core` module is a
  pure-Kotlin port of the Python reference (`rmp/`) with
  byte-identical wire formats: a packet encoded by Python decodes on
  Kotlin and vice versa, including signature verification. Verified
  here, on the JVM, with cross-language test vectors
  (`android/scripts/gen_vectors.py` generates them from the real
  Python implementation; `VectorsTest` decodes and re-encodes every
  one): **433 Kotlin `:core` tests**, plus the Python suite
  (section 11). The debug APK builds here (`android/BUILD.md`); it
  has never been installed or run on a phone.
* **Transports.** `BleTransport` (advertising + GATT server/client,
  frames up to 512 bytes) and `WifiDirectTransport` (group owner as
  relay hub, length-prefixed frames over TCP — the same framing as
  Python's LoopbackTCP) both implement the `RmpTransport` interface
  from `:core`. A `TransportManager` owns both radios: frames over
  512 bytes go to Wi-Fi Direct only, smaller frames try BLE first.
* **UI.** One screen: neighbors discovered by beacon, inbox, text
  field with destination picker, SOS button — a field-test tool, not
  a finished messenger. A foreground `MeshService` (type
  `connectedDevice`) keeps the radios alive with the screen off.
* **What is NOT verified.** The `:app` module compiles into a debug
  APK here, but API signatures marked `VERIFY IN ANDROID STUDIO`
  remain in the transport code and the manifest, and MTU negotiation,
  GATT exchange, Wi-Fi Direct group formation, screen-off operation
  and battery life are all unmeasured on hardware. Package version
  numbers are aligned on v1.0 (Python `rmp`
  1.0.0, Android app and Kotlin `:core` 1.0.0, Rust crate
  1.0.0; JavaScript carries no package version); the protocol
  version this document
  freezes is the wire behavior in sections 2–6, not any package
  number.
* **Known approximations in the Kotlin port** (documented in
  `MeshNode.kt`): a transport is treated as LoRa-like when
  `maxPayloadBytes <= 200` (CBOR + fragmentation), larger transports
  carry JSON; "reached" for store-and-forward is approximated as the
  known direct neighbors when a transport accepts a frame (except
  after a failed unicast, where the failed next hop is not counted
  as reached — v0.7). The Kotlin `PacketStore` persists the queue
  to a JSON file in the reference format when given a path (the
  Android service passes `store.json` in the private files dir, so
  queued packets survive STOP/START and process death) and stays
  in-memory without one, like the reference. A key rotation
  re-saves the new identity over `identity.pem` before the
  announcement is broadcast (the node is told that path; a save
  failure throws unannounced, as in the JavaScript/Rust nodes), so
  a restart cannot resurrect the retired key.
* **Locking and emission** (all four ports, checked in code
  2026-12-17). A synchronous transport delivers straight into a
  neighbor's `receive` on the sender's thread, so holding a node
  lock across an emission lets two nodes emitting to each other on
  two threads deadlock on each other's lock — first seen with
  Kotlin route updates (v0.7: two beacon threads advertising to
  each other deadlocked the `:core` test run), carried as a known
  approximation for Kotlin relays until this rule closed it. In
  Kotlin one re-entrant lock guards node and router state, state is
  decided and recorded under it, and the three transport
  primitives every emission funnels into drop it for the transport
  call itself and take it back after, so no transport call ever
  runs under the lock — relays, ACKs, control floods, repair
  fragments, beacons, route updates and retries alike. The order
  that makes dropping it safe: deduplication is written, the
  control-frame budget is charged and repair counts are incremented
  before the emission they guard (a partial ACK reserves its bitmap
  the same way, a store-and-forward retry claims its packet), so a
  concurrent copy arriving mid-emission reads as a duplicate, never
  as a second flood or a second charge; what runs after an emission
  only records its outcome, and the store keeps the better-TTL copy
  whichever thread lands first. Deterministic barrier/latch tests
  force the interleaving (`RelayLockTest`); they deadlocked on the
  old code and pass now. The application callback follows the same
  rule in all four ports (closed 2026-12-17; it used to run under
  the Kotlin and Python locks, and mid-routing in JavaScript and
  Rust, so a throwing or blocking `onMessage` could abort the relay
  or the ACK of the very packet it announced, or deadlock against
  another node's thread): delivery records its state first — inbox,
  deduplication, counters — routing finishes, relays and ACKs
  included, and only then does the queued callback run, under no
  node lock, exactly once per delivery, first in first out, with a
  throw or panic in one callback isolated from the routing and from
  the callbacks behind it. Kotlin drains its queue on one serialized
  drainer thread after the delivering cascade ends (a delivery is
  never announced early or overtaken, and the callback may re-enter
  the node; the Android service assumes no particular thread — its
  listener list is synchronized, the UI polls, and the notification
  update is best-effort); Python queues per node on its counted lock
  and drains at the outermost exit, the handler captured at
  delivery; JavaScript queues by cascade depth and drains
  synchronously at the outermost exit, handler likewise captured;
  Kotlin's handler is fixed at construction, so capture and lookup
  cannot differ. Rust records the inbox first and catches the
  callback's panic (`catch_unwind`), but its signature gives the
  callback no way back into the node (no re-entrancy, by
  construction) and `panic = "abort"` builds cannot isolate a panic
  at all; a panicking transport there also restores the transport
  callback instead of stranding it, matching Python. Honest limits,
  shared deliberately: the notification queue has no cap in any port
  (dropping a recorded delivery's only announcement was judged worse
  than the memory a parked callback can accumulate, and the inbox
  caps still bound retained messages), one slow callback delays the
  notifications behind it and the thread draining them — never the
  routing, which already finished — and a callback that blocks
  forever parks its drainer, not the mesh. Deterministic tests pin
  the interleavings (`CallbackLockTest`, `tests/test_callback_lock.py`,
  and the matching JavaScript and Rust checks; one behavioral-matrix
  case). In Python the same pattern was real only in
  simulation: the simulated medium delivers synchronously while
  the sender holds its lock, so two beaconing nodes on one medium
  could deadlock (the TCP path emits to a socket and cannot); one
  medium is one simulated airspace, so its nodes now share the
  medium's one re-entrant lock and cascades serialize as they
  already did on one thread — the honest cost is that a medium
  serializes, and a slow TCP peer in hybrid mode stalls the whole
  simulated airspace for its bounded timeout. JavaScript has no
  lock and one event loop, and `receive` contains no `await`, so a
  cascade cannot interleave at all. Rust has no node lock, the node
  is thread-confined (`&mut self`, not `Send`/`Sync`) and its
  transports return or queue deliveries instead of calling into a
  neighbor; a hand-built `Rc<RefCell<...>>` cycle in user code
  panics on the borrow rather than deadlocking. No wire format
  changed for any of this; simulation only, no radio result.

---

## 7. Node

The node (`rmp/node.py`) brings together identity, router, storage, and
transports. Main API:

```python
node.send_text(destino, "oi")                 # text (optional: encrypt_to=key)
node.send_text_reliable(destino, "oi")        # text with ACK + retransmission over LoRa (v0.4)
node.send_location(destino, -16.68, -49.25)   # location
node.send_sos("socorro", -16.68, -49.25)      # SOS broadcast
node.decrypt_text(pacote)                     # decrypts encrypted TEXT
node.retry_pending()                          # retries the stored packets
node.send_beacon()                            # signed presence beacon (v0.5)
node.start_beaconing() / node.stop_beaconing()  # periodic beacons (v0.5)
node.prune_neighbors()                        # drop neighbors silent too long (v0.5)
node.known_encryption_key(node_id)            # X25519 key learned from a beacon (v0.5); expired neighbors pruned first
node.neighbor_infos()                         # live beacon neighbors, sorted snapshot (name, key, last-seen)
node.all_trusted_official_keys()              # trusted official keys, sorted raw-key snapshot (section 9)
node.store_error                              # last queue save failure, or None (queue survives only until restart)
node.start_tcp(porta) / node.add_tcp_peer(host, porta)
node.inbox                                    # delivered messages
node.neighbors                                # known neighbors
node.presence                                 # neighbor table with last-seen time (v0.5)
```

---

## 8. Offline payments — signed intent, NOT settlement

**Read carefully.** RMP offers a **signed payment intent**: "I, the payer, commit to paying X to the payee, with this unique identifier, valid until this date". The intent travels through the mesh, enters a queue (`PaymentQueue`, persisted in JSON) and, when some node regains internet, an **external system** reads the queue and tries to settle each intent.

What RMP does **NOT** do — and no honest protocol promises offline:

* **Does not prevent offline double-spending.** Without a central registry
  or consensus, nothing prevents promising the same money twice while
  offline. The protection is different: the signature proves **who**
  promised and **what**, so fraud leaves cryptographic proof and can be
  collected on later.
* **Does not verify balance.** Only the online settlement system verifies.
* **Does not move money.** Storing in the queue moves nothing.

Intent rules: value in **cents (integer)**, currency as a code
(`BRL`, `USD`...), unique `intent_id` (avoids settling twice), validity
(default 7 days). The queue rejects an intent with an invalid
signature — `add` verifies it against the payer public key the
caller supplies — or one expired, duplicated, malformed or
over-budget. That key is not stored, so load cannot reverify what
a file carries; whoever settles an intent verifies it again
(below).

Local creation bounds (every implementation, before anything is stored
or sent): a unicast destination — text, reliable text, location and
the payment payee alike — must be a node_id, exactly 64 lowercase hex
characters (`"*"` belongs to the broadcast APIs, not to unicast); the
amount is an integer of 1 to `MAX_PAYMENT_AMOUNT_CENTS`
(1,000,000,000,000,000) cents; the currency matches `[A-Z0-9]{3,8}`;
the memo is at most `MAX_PAYMENT_MEMO_BYTES` (1,000) UTF-8 bytes.
A malformed destination or an unbounded amount/currency/memo is a
local caller error and must never occupy store-and-forward or the
mesh. These are creation-side bounds: the delivery gate below is what
a receiver enforces on intents other nodes created. Any document saying RMP "validates offline
transactions" is wrong — see SECURITY.md.

The intent is signed twice. The intent's own Ed25519 signature covers
the canonical JSON (section 2.2 spelling: sorted keys, no spaces,
`ensure_ascii` escapes) of its eight fields (`intent_id`, `payer`,
`payee`, `amount`, `currency`, `memo`, `created_at`, `expires_at` —
epoch seconds); the packet signature covers the transport. Sending is
part of every node's public API — `send_payment_intent` (camelCase in
JavaScript/Kotlin), plus `/pay <node_id> <cents> <currency> [memo]` in
the Python CLI — and the packet travels like any unicast (routed,
flooded, or queued in store-and-forward).

Delivery is gated, like the official channel (section 9): a node
delivers a `PAYMENT_INTENT` to its inbox/application only when the
intent's signature verifies against the packet's origin key with
`payer` equal to the packet origin, `payee` equal to the packet
destination, a positive integer amount, and an expiry still in the
future. Delivery is also deduplicated by (`payer`, `intent_id`):
the same signed intent rewrapped in a new packet (a new
`packet_id`, evading packet deduplication) is not delivered to the
inbox/application a second time, and is counted in
`payment_duplicates` / `paymentDuplicates`. Only a genuine intent
is remembered — a forged first copy never blocks the genuine one.
The remembered set is bounded (`MAX_DELIVERED_PAYMENT_INTENTS`,
10,000, oldest forgotten first) and in-memory: after a restart, or
past the cap, a rewrap can be delivered again, so the external
settlement queue's `intent_id` deduplication remains the authority
against settling twice. Relaying is unchanged. The packet
signature alone proves who sent the packet, not
who promised to pay — anyone can wrap an intent claiming someone else
promised, or inflating a genuine amount, and showing that as a payment
is the fake-payment attack. A failed intent is counted in
`payment_dropped` / `paymentDropped` and never shown; relaying
continues, because the destination's gate is the one that decides and
a relay dropping it would censor a genuine intent downstream. Even a
delivered intent is only a signed promise: not money received, not
settled, no balance or double-spend check.

### The persisted queue: budget, load cap and quarantine (Dec/2026)

The persisted queue (`PaymentQueue`) exists only in the Python
reference (`rmp/payment.py`). The other three implementations send
and deliver intents, but hold no persisted settlement queue, so
there is no cross-implementation parity to mirror here; that is
declared, not a hidden gap. Before this change the queue had no
count or byte budget and no load cap at all: measured (Dec/2026,
simulation on the reference machine, shared CPU, so the seconds
are indicative, not a benchmark), a 40,850,000-byte file of 95,000
entries parsed whole in roughly 1.6 seconds of CPU with nothing
bounding it, ten good entries plus one malformed one loaded as a
queue of zero, an `expires_at` spelled as text crashed `len()`
with a `TypeError`, and a corrupt file was neither quarantined nor
preserved — the next save overwrote it. The budget, the load cap
and the quarantine landed together, for the reason section 4.3
records: a load cap alone could have refused a queue the software
itself legitimately grew.

The budget is `max_intents`, 10,000 by default — the same number
as `MAX_DELIVERED_PAYMENT_INTENTS` — and `max_bytes`, 8,000,000 by
default, the same number as the store and inbox budgets, charged
by each intent's JSON bytes exactly as the file writes them. Both
are configurable and must be at least 1. For scale, an honest
intent measures 421 bytes with no memo, 1,423 bytes with a maximum
ASCII memo and 3,421 bytes with a maximum non-ASCII one, escapes
included.

A full queue **refuses the new intent** — `add` returns `False`,
counted in `refused_full` — and never evicts a signed promise it
already holds. That is deliberately unlike store-and-forward,
which evicts the oldest mail: evicting here would silently destroy
the evidence of a promise someone is relying on, while refusing
hands the decision back to the caller, who still has the intent.
Expired intents are pruned before the check, since an expired
intent never settles and is never listed or exported, so it must
not be what makes the queue full. A single intent larger than the
whole byte budget is refused too: there is no "newest kept alone"
exception like the store's, because keeping it alone would mean
discarding every promise already stored. An intent landing exactly
on either ceiling fits.

The queue file has a declared load cap, checked by file size
before any of it is read: `4 * max_bytes + 65,536` bytes —
32,065,536 at the default budget. Past it, the file is refused
untouched: not read, not parsed, not quarantined, and no later
save overwrites it. The queue starts empty in memory,
`last_load_error` names the actual size and the cap, and a mutation
that would need to save raises `OSError` with that reason instead
of pretending to have persisted; the operator can raise
`max_bytes` or move the file. A file of exactly the cap loads.
Within the cap, a legacy queue over the budget — one grown before
any budget existed — loads **whole**, with no promise trimmed away:
the 4x is legacy headroom, as in the store, but where the store
then trims its oldest mail, this queue keeps every promise and
`add` simply refuses until settled and expired intents bring it
back under the budget.

Bytes alone did not bound startup work, so the file also has two
declared entry caps (Dec/2026), in the packet store's design
(section 4.3) adapted to this file's shape: top-level list items
at `4 * max_intents + 512` (40,512 at the default) and container
entries in total — every object member and array item, the top
list's included — at `40 * max_intents + 65,536` (465,536). The 40
is this file's own arithmetic: an intent this software writes is
nine object members plus its one list item, ten entries, so even a
queue filled to the top cap with honest intents carries
`40 * max_intents + 5,120` entries, and the total cap leaves
60,416 entries beyond that for extra fields a hand-edited file may
carry. The byte cap is still judged first, by size, before anything
is read. Exactly at a cap loads; one entry past either is refused
intact by the byte cap's own mechanism, never trimmed to the cap
and never salvaged in part — empty in memory, not quarantined, the
file untouched, a later save raising `OSError` with the mutation
undone. The total refusal names the cap without inventing a count
nobody finished; the top-level one names the exact count, from a
parse the total cap already bounded. Measured in simulation
(Dec/2026, shared loaded machine, CPU time, indicative), files at
the 32,065,535-byte cap: some 16.0 million zeros fell from about
2.7 s and 210 MB peak to about 0.6 s and 88 MB refused, some 10.7
million empty objects from about 15.0 s and 827 MB to about 1.1 s
and 88 MB, nested zeros from about 1.1 s and 213 MB to about 0.7 s
and 88 MB; honest full queues were unchanged within noise.
Declared break: shrinking `max_intents` past these multiples
refuses the file untouched instead of loading it whole; within the
multiples an over-budget honest queue still loads whole exactly as
above, and raising `max_intents` back loads a refused file whole.

Corruption is quarantined as in the store. A file that was read but
is corrupt — not UTF-8, invalid JSON, nesting past 64 levels, or a
top level that is not a list — is renamed to `<path>.corrupt`
(`.corrupt.1` and on, never overwriting an earlier quarantine),
with `quarantined_path` and `last_load_error` recording it, so the
evidence survives and the next save cannot destroy it. A file that
cannot be read at all (an `OSError`, a directory pointed at by
mistake) is not corrupt: the failure is recorded, the queue starts
empty, and nothing is renamed. An identity PEM file pointed at by
mistake is refused untouched, and saving raises `OSError` with a
reason of its own, never the load-cap one.

Entries are validated one by one at load, and `add` requires the
same shape, so nothing the software writes is discarded when the
file is read back: `intent_id`, `payer`, `payee` and `currency`
non-empty strings, `memo` a string, `amount` a positive integer
(a boolean is not one), `created_at` and `expires_at` finite
numbers, and the signature canonical base64 of exactly 64 bytes.
A malformed entry is dropped alone — before, one bad entry erased
the whole queue in silence, and a text `expires_at` survived load
only to crash `len()`. A repeated `intent_id` in the file keeps
the first copy, expired entries are dropped at load, and extra
fields on an entry do not survive a rewrite. The signature is
**not** reverified at load: the queue does not hold the payer's
public key, and whoever settles an intent is who must verify it.
That is an honest limit, stated rather than papered over — a
hand-edited queue file can carry a well-formed intent nobody
signed, and it will be listed until the settler checks it.

Persistence is honest about failure. With a path, `add` or
`mark_settled` returning `True` means the file was saved; a write
failure rolls the in-memory mutation back and propagates the
`OSError`, where before the mutation stayed in memory on top of the
old file, so the queue and its file disagreed until some later save
happened to succeed. Without a path the queue is memory only, and
nothing claims otherwise.

Honest limits: the file size is measured once, before reading —
one writer at a time is the queue's model, so a file growing
mid-load under a second writer is not rechecked; past the cap the
refusal is by `stat` alone, without reading the file, but within
the cap the file still parses whole once, bounded, not cheap. The
whole file is rewritten on every mutation, now bounded by the
budget (a legacy over-budget queue excepted, until it drains); a
journal or database is post-v1.0. That whole-file save was measured
(Dec/2026, simulation, shared loaded machine, CPU time): about
64–70 ms a save for a byte-full queue (5,621 intents, 8.01 MB) and
about 51–66 ms for a count-full one (10,000 intents, 4.25 MB), so
by labelled arithmetic settling a byte-full queue one intent at a
time is some 5,621 whole rewrites, roughly 22.5 GB written and on
the order of minutes of CPU. The batch question is decided
(Dec/2026, internal technical decision): **no `batch()` scope is
implemented now.** The facts: nothing in the repository calls the
queue in bulk outside tests, and a batch scope would break the
contract above — `True` means persisted, with rollback on failure —
by downgrading durability, so a crash could lose an accepted
promise or resurrect a settled one, all to save about 64–70 ms a
save on a byte-full queue (5,621 intents, 8.01 MB) for a caller that
does not exist. If a real bulk caller appears, the decided form is
`mark_settled_many` / `add_many` — one mutation, one save, the
contract intact — never a scope with weaker durability. The item is
closed as decided; its trigger is a real caller, not a schedule. There is no per-payer quota, so
one payer can fill the queue with genuine promises and later
intents are refused — the same trust model as the rest of the
protocol (section 10), with refusing rather than evicting at least
protecting what was stored first. And, as above, load does not
reverify signatures.

Implementation: `rmp/payment.py` (intent, queue, authenticity check);
sending and the delivery gate in each node (`rmp/node.py`,
`impl-js/node.mjs`, `impl-rs/src/node.rs`,
`android/core/.../MeshNode.kt`).

---

## 9. Authenticated official channel (broadcast)

Official announcements (Civil Defense, city hall) use their own Ed25519
key, separate from node keys. Each node keeps a list of official keys it
trusts (configured out of band, e.g. when installing the app). The node only
delivers/displays the announcement if:

1. it is a `BROADCAST` marked `official`;
2. the packet signature is valid;
3. the origin key is on the trust list.

A forged or tampered announcement is discarded — and the tests prove it.
"Discarded" means **not delivered locally**: it never enters the inbox
and is never shown as an official announcement (each node counts these
in `official_dropped` / `officialDropped`, so the drop is visible, never
silent). Relaying is separate and continues — a downstream node may
trust a different official key than the relay does, so a relay that
dropped the packet outright would censor a legitimate announcement for
everyone behind it. A plain `BROADCAST` that does not claim to be
official is an ordinary broadcast and needs no trust list; it must
never be displayed with the official label. This protects
**authenticity** ("it really was the Civil Defense"), not availability
(an attacker may try to drown out the announcement by flooding the
network — see SECURITY.md).

Implementation: `rmp/broadcast.py` (signing and the authenticity check);
the delivery gate itself is in each node's delivery path
(`rmp/node.py`, `impl-js/node.mjs`, `impl-rs/src/node.rs`,
`android/core/.../MeshNode.kt`). Sending is part of every node's public
API — `send_broadcast` / `send_official_announcement` (and their
camelCase/Rust spellings), plus `/broadcast` and `/official` in the
Python CLI: a node holding the official identity announces with its
own key, a plain broadcast claims nothing, and a broadcast that
reaches nobody is queued in store-and-forward like an SOS. Signing an
official claim does not make it official — the receivers' trust lists
decide, exactly as above.

---

## 10. What RMP does NOT protect against / does NOT do

Honest list — each item is a real limitation, not a detail:

1. **No anonymity against a global observer.** Origin, destination, and
   time travel in the clear. Anyone observing the network knows who talks
   to whom.
2. **No protection against a malicious node that drops packets.** An
   intermediary can silently swallow messages; flooding mitigates it
   (there are other paths), but does not solve it. Since v0.7,
   distance-vector routing (section 4.7) makes this worse in one
   specific way: a malicious *neighbor* can advertise a false route
   and attract traffic to blackhole it, exactly as in Babel. Route
   updates are authenticated only to the neighbor that sent them, not
   to the route's origin — there is no signed proof that the origin
   advertised that metric. Packets stay end-to-end signed, so a
   lying neighbor can delay or drop a message but never forge or
   read one. Flooding is still the fallback when a route is missing
   or the next hop is unreachable, which limits how much traffic one
   liar can attract. The int32 cap on beacon counters and route
   sequence numbers (sections 4.4, 4.7) is a conformance bound, not
   authentication: a malicious neighbor can still poison a
   destination at any seqno from 2 to 2,147,483,647 until expiry,
   and a future version that actually bumps seqnos must revisit
   persistence before relying on generations.
3. **Flooding (DoS) is only partly defended.** Since v0.7 (partial,
   section 4.5), each node rate-limits valid packets per origin
   (30 per minute by default, 5-minute block on crossing) and the
   store-and-forward queue, the fragment reassembler and the
   neighbor table are all bounded — but a flood of *invalid* packets
   still costs one signature verification each, and a Sybil flood
   (many fake identities, each under its own budget) is still not
   stopped. A flood of forged ACKs or forged beacons likewise costs
   one verification each — relays verify an ACK against the signer
   key in its frame before remembering or forwarding it, and a
   beacon's rate-limit clock only advances on an accepted beacon, so
   neither flood can block the genuine frame (sections 4.4, 6.6);
   both can only delay delivery or discovery, never fake either.
   Two bounded residues of the same kind: copies of one packet
   captured at several TTLs, replayed in increasing-TTL order, are
   each re-relayed once (the better-TTL rule of section 4) without a
   new rate-limit charge — at most six relays per node per packet,
   delivery to the application only on the first copy; and fragment
   chunks are unauthenticated (CRC32 only, section 6.5), so a junk
   chunk planted before the genuine one for the same slot makes that
   reassembly complete invalid — recovery is the destination's reset
   ACK / sender retransmission, and a relay that only forwarded
   fragments has no recovery of its own. Triggered route updates
   are budgeted (section 4.5), but receiving the flood still costs
   one verification per neighbor route frame, a suppressed
   retraction leaves a stale downstream route until expiry, and a
   neighbor can still lie inside its budget — volume is limited,
   truth is not.
4. **No delivery guarantee for small packets and broadcasts.** Without
   mandatory ACK, the sender does not know if they arrived.
   Fragmented unicast packets sent with `send_text_reliable` are the
   exception (section 6.6) — and even those give up after 3 attempts.
5. **No offline payment validation** (section 8).
6. **LoRa carries CBOR packets, not JSON ones** (section 6.3). JSON
   packets (~515 bytes) still do not fit a 200-byte LoRa frame, and
   long texts cross it only as fragments (section 6.5, up to ~14,900
   characters) — retransmitted when lost (section 6.6), so a long
   message over lossy LoRa usually arrives, but not always.
7. **No verified real radio.** Real BLE/Wi-Fi Direct code exists in
   the Android app and compiles, but has never run on a phone;
   LoRa exists only as a simulated profile and labeled inference
   from datasheets. The protocol is proven in software, not on air.
8. **Keys without revocation of distant nodes.** Rotation and
   revocation exist since v0.7 (section 4.6): a stolen key can be
   killed network-wide, and an official key can rotate. But a node
   that missed the revocation frame keeps accepting the revoked key
   until the frame reaches it, and a thief who holds a stolen key can
   rotate it before the owner revokes it — the race is decided by
   arrival order.
9. **Clocks not synchronized.** A packet dated more than 5 minutes
   in the future is invalid in every implementation — rejected
   before deduplication, neighbor recording, storage and relay, for
   every type including official announcements, so a future-dated
   copy cannot poison a genuine packet reusing its id. There is
   deliberately no symmetric age limit on packets: store-and-forward
   delivery days later is legitimate in a disaster mesh, so an old
   packet (including an old official announcement) still delivers,
   and replay of old packets is bounded only by deduplication
   (10,000 ids) and, for payment intents, by intent deduplication
   and expiry. The TTL hash chain (section 2) bounds replay to the
   radius the copy was captured with — a spent copy cannot be
   re-inflated — but a verbatim full-TTL capture replays at full
   radius; only neighbor learning is freshness-gated. Beacons are stricter because they prove presence
   now: counter plus a ±5-minute freshness window (section 4.4).
   A node whose clock is wrong by more than 5 minutes can still
   have its packets and beacons rejected by correctly clocked
   peers.
10. **No metadata privacy** (section 5.2).
11. **Beacons do not prove proximity or identity** (section 4.4): a
    beacon can be re-broadcast by a third node, the readable name is
    self-declared, and fake identities are free (Sybil). A beacon
    proves a key signed a message, nothing more.
12. **No key exchange with distant nodes.** Beacons travel one hop
    only: automatic E2EE works for direct neighbors; a node three
    hops away still needs its key exchanged out of band (section 5.3).
    A rotation announcement is the exception: it is flooded, so a
    distant node learns the new key from it — but only for a node it
    already knew under the old address.

See also `SECURITY.md` (full threat model).

---

## 11. How to run

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q        # full Python suite
.venv/bin/python scripts/demo_mesh.py  # demo A -> B -> C + SOS + store-and-forward + LoRa fragmentation + reliable delivery + presence beacons and automatic E2EE + key rotation and revocation
.venv/bin/python -m rmp.cli demo
```

Two real nodes over TCP (two terminals):

```bash
# terminal 1
.venv/bin/python -m rmp.cli keygen --out ana.pem --name Ana
.venv/bin/python -m rmp.cli node --identity ana.pem --port 9001 --peer 127.0.0.1:9002
# terminal 2
.venv/bin/python -m rmp.cli keygen --out bia.pem --name Bia
.venv/bin/python -m rmp.cli node --identity bia.pem --port 9002 --peer 127.0.0.1:9001
```

---

## 12. Code structure

```
rmp/
  packet.py      packet format, signing, serialization (JSON + CBOR)
  codec.py       compact CBOR encoding (v0.2) — LoRa-sized packets
  fragment.py    fragmentation with reassembly (v0.3) — long packets over LoRa
  ack.py         bitmap ACK and retransmission of lost fragments (v0.4)
  crypto.py      Ed25519, X25519 + ChaCha20-Poly1305
  identity.py    node keys, node_id, PEM persistence
  router.py      controlled flooding, dedup, TTL, best-TTL re-relay (v0.7), per-origin rate limiting (v0.7)
  routing.py     Babel-inspired distance-vector routing (v0.7) — route table, route-update frame
  store.py       store-and-forward (persistent queue)
  limits.py      per-node rate limiting with temporary block (v0.7) — DoS defense
  rotation.py    key rotation and revocation (v0.7) — signed announcements, registry
  node.py        the node: brings it all together, application API
  transports.py  profiles, simulated medium, real TCP
  payment.py     signed payment intent + queue
  broadcast.py   authenticated official channel
  presence.py    signed presence beacons + neighbor table + automatic E2EE (v0.5)
  cli.py         command line (keygen, demo, node)
impl-js/               third implementation (JavaScript, Node stdlib): wire layer passing the conformance vectors + an independent node (beacons, E2EE, flooding, distance-vector routing, fragmentation/reliable ACKs, rotation/revocation, store-and-forward, emulated medium and real loopback TCP, identity + queue persistence in the reference file formats) interoperating live with the Python reference in simulation — docs/INTEROP.md
impl-rs/               fourth implementation (Rust): wire layer + node with routing, fragmentation/reliable ACKs, rotation/revocation, emulated medium and real loopback TCP, identity + queue persistence in the reference file formats, interoperating live with the Python reference — docs/INTEROP.md
android/               Kotlin `:core` port (byte-identical wire format) + Android app with BLE/Wi-Fi Direct transports (compiles; never run on a phone)
scripts/demo_mesh.py   mesh demonstration (11 scenarios)
scripts/scale_sim.py   routing-at-scale simulation (v0.7) — flooding cost vs shortest path, routed mode
tests/                 Python test suite (including the conformance vectors and the JS/Rust live interop tests)
docs/SPEC.md           this document
```

---

## 13. Changelog

### v1.0 (Dec/2026) — spec frozen

* The wire behavior in sections 2–6 is frozen under the rules of
  section 14.3. Closing gates completed before the freeze: the final
  adversarial pass, the hidden-client personas re-run against the
  fixed tree (`docs/ACCEPTANCE.md`), and an executed adversarial
  check of the rigorous-technician candidates that could not run in
  that persona's sandbox — TTL-ladder replay, verbatim replay and
  deterministic byte mutation (`tests/test_adversarial_freeze.py`),
  confirming the section 10 bounds (delivery once, at most six
  relays per node per packet, no mutated frame delivered as a
  forgery). Package versions aligned on 1.0.0. External peer review,
  a community pilot and real-radio results remain post-v1.0 limits
  (section 14.4) — recorded, not claimed.

### v1.0 freeze candidate (Dec/2026) — internal spec review

* **Authenticated TTL (hash chain).** The last recorded adversarial
  finding — TTL unsigned and inflatable on a captured copy — is
  closed by the hash-chain proof of section 2: `packet_id` is
  redefined as the signed chain commitment (no longer a freely
  chosen UUID), a mandatory unsigned `ttl_proof` (JSON field, CBOR
  key 10) authenticates each copy's TTL, decoders reject a
  mismatched proof, and the v0.8 flood-fallback TTL restart is
  removed (fallback floods with the honest remaining TTL; the gap
  probe measures 4/5 within TTL at N=50 seed 23, section 4.7).
  Neighbor learning from a full-TTL copy now also requires a fresh
  timestamp. This is a wire change: packets and store entries from
  before it are rejected/dropped, the conformance vectors were
  regenerated deliberately (11 packets including a TTL-4 vector, 28
  negative cases), and the behavioral matrix gained its 32nd case
  (128/128 cells) in all four implementations. Packet sizes grew by
  41 bytes JSON / 18 bytes CBOR; a unicast LOCATION no longer fits
  one LoRa frame and fragments. ACK/rotation/revocation TTLs remain
  unsigned as a bounded, recorded residue (section 2).
* This document was reviewed internally against the four
  implementations (Python, Kotlin, JavaScript, Rust): stale status
  claims were corrected (the Android app compiles into a debug APK;
  routing is distance-vector with a flooding fallback, not flooding
  only; the limits in section 10 are current, not v0.1's), and
  section 14 now states the implementation matrix, what conformance
  means, the freeze rules and the post-v1.0 limits.
  External peer review, a community pilot and real-radio results
  remain post-v1.0 limits (section 14.4) — recorded, not claimed.

### v0.8 (Dec/2026) — Fragment versioning (TTL-mixing fix)

* **Fragment versioning** (`rmp/fragment.py`, `rmp/node.py`,
  sections 6.5/6.6): each fragment now carries the TTL of its
  packet version (CBOR key 8), and the reassembler keeps one partial
  reassembly per (packet_id, TTL) — fragments of different versions
  never mix, so the reassembled packet's TTL is the true hop count.
  A relay re-fragments the forwarded packet with the decremented
  TTL. Fragments without key 8 (older implementations) still
  reassemble under their own version. The fix also closes a second
  half of the bug, found while testing versioning: with versions,
  the lowest version usually completes first (it has the most copies
  in flight), so the destination often reassembles the dead TTL-0
  copy before any live one — and remembering that completion as
  "already have it" made every later live version look like a
  duplicate fragment. A TTL-0 completion is therefore not remembered
  and not ACKed. Measured (`docs/ROUTING_AT_SCALE.md`,
  `scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs): flooded
  delivery within TTL 5 is now 100% at 10, 25 and 50 nodes (19/19
  within-TTL pairs at 50 nodes, against 16/19 before). The price is
  flood traffic: a node now forwards each version it completes, so
  flooded fragments cost ~2.2× more than before (636, 2,414 and
  4,629 transmissions per delivered 500-character text at 10, 25 and
  50 nodes) and flooded ACKs ~2.4× more (90, 129 and 145 per
  message). Routed fragments are unchanged — still exactly the
  oracle. 8 new Python tests (231 total) and 7 new Kotlin `:core`
  tests (204 total); the Kotlin port mirrors the versioning
  (`Fragment.kt`, `MeshNode.kt`) and the cross-language vectors were
  regenerated carrying key 8. Demo scenario 11 shows the same
  500-character text flooded (204 fragment transmissions on a 6-node
  grid, against 108 before versioning) vs routed (18, unchanged).

### v0.7 (Dec/2026) — Routing, DoS defenses, rotation/revocation

* **Distance-vector routing (Babel-inspired)** (`rmp/routing.py`,
  `rmp/node.py`, `rmp/transports.py`, section 4.7): one route per
  destination, metric in Babel units (256 per hop, infinity
  65,535), Babel's feasibility condition (a newer sequence number
  wins; the same sequence number needs a strictly lower metric), and
  a signed route-update frame (marker `"RMP-ROUTE"`, at most 2
  entries per frame — 192 bytes, inside a LoRa frame). Updates are
  accepted only from a current neighbor and are never forwarded;
  triggered updates are damped (new routes and retractions only —
  5,600 control frames to converge at 50 nodes, against 41,508 for
  advertising every improvement). A unicast packet with a known
  route goes directly to its next hop (one transmission per hop)
  and falls back to flooding when the next hop is unreachable;
  broadcasts, SOS and packets with no known route still flood.
  Fragmented packets route too since the routed-fragments batch
  below (their ACKs route back along breadcrumbs since the
  routed-ACKs batch below). Retractions are one-shot and only ever
  concern the path through their sender; routes expire after 90 s
  and a source table blocks stale re-advertisements. Measured
  (`docs/ROUTING_AT_SCALE.md`, 3 seeds × 8 pairs per size): routed
  transmissions per delivered message equal the shortest path at 10,
  25, 50 and 200 nodes (1.67, 2.50, 2.55, 3.17) and 1.02× at 100
  nodes (3.76 vs 3.69 — one packet took a longer path before its
  route's metric had settled); delivery within TTL 5 is 100% at
  10–100 nodes and 6/7 at 200 nodes. 25 new routing tests and 5 new
  scale tests (218 Python total); the Kotlin
  port mirrors the table, the frame (byte-identical — cross-language
  vectors) and the node wiring (`Routing.kt`, `MeshNode.kt`,
  `RmpTransport.unicast`, 194 `:core` tests), and the vectors gained
  route-update entries. Demo scenario 10 shows routes converging on
  an A–B–C line, A→C in 2 transmissions, and a flood fallback to a
  node that never advertised.
* **Routed fragments over LoRa** (`rmp/node.py`, sections 4.7/6.5):
  a fragmented unicast packet with a known route sends each fragment
  directly to its next hop (a relay reassembles, then re-fragments
  and routes onward); the reliable sender routes its fragments the
  same way, and a fragment whose next hop is unreachable falls back
  to flooding. Measured (`docs/ROUTING_AT_SCALE.md`,
  `scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs): routed
  fragments cost exactly the oracle — 6 fragments × the shortest
  path — at 10, 25 and 50 nodes (10.2, 13.8 and 15.5 transmissions
  per delivered 500-character text), against 271, 1,059 and 2,042
  flooded. The measurement also found that flooded fragments mix
  TTL versions in the reassembler (the TTL is not signed, so several
  versions of one packet are on the wire at once): the reassembled
  TTL is arbitrary, branches die early, and the flood lost 2–3 of 18
  within-TTL pairs at 50 nodes — routed fragments do not suffer it
  (one path, one version). Fixed in v0.8 (see the v0.8 entry above):
  fragment versioning. The ACKs that answer fragments now route back
  along the fragments' return path (breadcrumbs — see the entry
  below): one transmission per ACK per hop, the same as the fragments. 4
  new routing tests (218 Python total, 194 Kotlin `:core` total);
  the Kotlin port mirrors the fragment routing in `MeshNode.kt`
  (`transmit`, `transmitFragments`, `RmpTransport.unicast`). Demo
  scenario 11 shows the same 500-character text flooded (108
  fragment transmissions on a 6-node grid) vs routed (18).
* **Routed ACKs over LoRa** (`rmp/node.py`, section 6.6): ACKs route
  back along the fragments' return path instead of flooding — every
  node remembers which neighbor first sent it a fragment of a packet
  (a *breadcrumb*, bounded at 256 entries, first receipt wins), the
  destination unicasts each ACK to the neighbor that delivered the
  fragment, and each relay forwards it to its breadcrumb neighbor,
  with a flood fallback when the next hop is unreachable or no
  breadcrumb exists. The origin stops ACKs for packets it sent,
  including best-effort ones with no tracker entry (it remembers the
  packet_ids it originated, bounded at 1,000) — fixing the origin
  re-flooding its own packets' ACKs, which the SPEC always claimed
  it did not do. No frame-format change was needed: the earlier plan
  assumed the ACK frame would have to carry the originator, but the
  return path is already known to every node that relayed the
  fragments. Measured (`docs/ROUTING_AT_SCALE.md`,
  `scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs): a
  routed long message now costs one transmission per ACK per hop —
  the same as its fragments (10.2, 13.8 and 16.2 ACK transmissions
  per delivered message at 10, 25 and 50 nodes, against 213–525
  before); the total cost of a routed long message is now 14.6×
  cheaper than flooded at 10 nodes, 38.5× at 25 and 67× at 50.
  Breadcrumbs help the flooded mode too (its ACKs fell from 287–790
  to 29–61 per message). 5 new Python tests (223 total) and 3 new
  Kotlin tests (197 `:core` total); the Kotlin port mirrors the
  breadcrumb table, the origin-stop set and the node wiring
  (`MeshNode.kt`, `RmpTransport.startWithSender`). Demo scenario 11
  now shows 18 ACK transmissions for the routed message (6 ACKs ×
  3 hops), against 54 before. The Android half of this — the real
  transports reporting who sent a frame — landed in the
  peer-handle batch below.
* **Directed sends on Android (peer handles)** (`Transport.kt`,
  `MeshNode.kt`, `BleTransport.kt`, `WifiDirectTransport.kt`,
  section 6.6): the real BLE / Wi-Fi Direct transports report the
  immediate peer as an opaque handle (device address / socket
  remote address) and send directed to one handle; the node binds
  handle to node_id only from an accepted presence beacon
  (bounded at 256, expiring with the neighbor, stale entries
  dropped on rebind), so routed packets, routed fragments and
  breadcrumb ACKs go directed on Android instead of flooding,
  with the same flood fallback when no binding exists or the
  radio refuses. The Python reference already reports node_ids
  and is unchanged. 6 new Kotlin `:core` tests (287 total; 314
  Python tests, demo scenarios all passing) with a fake
  peer-handle transport: binding only from a verified beacon
  (forged beacon/fragment bind nothing), routed unicast and
  breadcrumb ACK directed to the bound peer only, unbound target
  and directed failure flooding, rebind/expiry/cap. Inference
  from the code and the GATT/socket contracts, not a phone
  measurement.
* **Routing at scale: evaluation** (`scripts/scale_sim.py`,
  `docs/ROUTING_AT_SCALE.md`, section 4.1): measured controlled
  flooding on jittered grids of 10–200 nodes with the real router
  code — one message costs 9 transmissions at 10 nodes and ~79 at
  200 nodes (the 5-hop neighborhood, capped by TTL 5), 5–25× the
  shortest path; delivery within TTL 5 is 100% at every size, while
  overall delivery falls as pairs end up more than 5 hops apart. The
  evaluation recommends a Babel-inspired distance-vector as the next
  implementation — approved on 2026-12-08 and implemented
  in v0.7 (see the entry above; BATMAN and OLSR stay on the table). The simulation also found and fixed a flooding bug: a
  node that first heard a packet via a long detour remembered the dead
  (TTL 0) copy and discarded the live one as a duplicate, losing
  packets even 1 hop away. Now a TTL-0 copy is dropped without being
  remembered, the router re-relays a copy with more hops left than
  the best one seen, the application still receives each packet once,
  and invalid packets are no longer remembered either (a forged copy
  cannot poison the genuine one). The Kotlin `Router` mirrors the
  fix. 8 new tests (184 Python total, 164 Kotlin `:core` total).
* **Key rotation and revocation** (`rmp/rotation.py`, `rmp/node.py`,
  section 4.6): a node retires its key with a signed rotation
  announcement (old key signs "X is now Y", carrying the new X25519
  key — 197 bytes, still inside a LoRa frame) and peers follow the
  move, keep encrypting to the new key, and still deliver packets
  addressed to the retired address (router alias). A key is killed
  with a signed revocation (175 bytes) — self-signed or by a trusted
  official key — and its packets are dropped network-wide; an
  official key that rotates moves the trust with it. 32 new tests
  (176 total); the Kotlin port mirrors the frames, the registry and
  the node wiring (`Rotation.kt`, `MeshNode.kt`, 162 `:core` tests),
  with cross-language vectors for both frames. Demo scenario 9 shows
  B rotating (A follows, still encrypted) and a compromised key being
  revoked and its packets dropped.
* **Authenticated ACKs** (`rmp/ack.py`, `rmp/node.py`, section 6.6):
  ACK frames are now signed with Ed25519 by the packet's destination
  (signer key + signature ride in the frame, keys 6–7; ~153 bytes
  even for 128 fragments, still inside a LoRa frame) and the sender
  only trusts ACKs that verify against the destination — a forged
  "complete" ACK can no longer suppress retransmission or fake a
  delivery report. Verification happens before flood deduplication,
  so a forgery cannot block the genuine ACK. The Kotlin port mirrors
  the format (`Ack.kt`, `MeshNode.kt`) and the cross-language vectors
  were regenerated with signed ACKs. 3 new tests (144 total); demo
  scenario 8 shows an attacker forging a "complete" ACK mid-send
  while a fragment is lost — the sender ignores it, resends only the
  missing fragment, and the message arrives complete.
* **Per-node rate limiting** (`rmp/limits.py`, section 4.5): each node
  accepts at most 30 valid packets per minute from one origin
  (configurable); past the budget the origin is blocked for 5 minutes
  and its packets are dropped — not delivered, not relayed, not
  stored. Only validly signed packets count (forged ones fail
  verification first). 11 new tests (141 total); demo scenario 7
  shows a 12-message flood delivering exactly 5 through a relay with
  a budget of 5, while a legitimate message still arrives. Still
  open in v0.7: real LoRa, routing at scale, and the Civil Defense pilot.

### v0.6 (Dec/2026) — Android app, radio unverified on hardware

* **Kotlin port of the core** (`android/core/`, pure JVM, no Android
  APIs): packet, CBOR, crypto (Ed25519, X25519, HKDF, ChaCha20-Poly1305
  — JDK only, no BouncyCastle), fragmentation, ACK, presence beacons,
  `MeshNode`. Wire formats are byte-identical to Python, verified both
  ways with cross-language vectors (`android/scripts/gen_vectors.py`):
  126 Kotlin tests pass; Python suite (130 tests) untouched.
* **Real Android transports** (`android/app/`): `BleTransport`
  (advertising + GATT server/client, 512-byte frames) and
  `WifiDirectTransport` (group owner as relay hub, length-prefixed TCP
  frames), `TransportManager`, foreground `MeshService`, one-screen UI
  (neighbors, inbox, send, SOS). **Never compiled here** (no Android
  SDK on the build machine) and **never run on a phone**: 6 API
  signatures are marked `VERIFY IN ANDROID STUDIO`. See
  `android/BUILD.md` and `docs/FIELD_TEST.md`.
* Python reference implementation unchanged (still 0.5.0).

### v0.5 (Dec/2026)

* **Signed presence beacons** (`rmp/presence.py`, section 4.4): each
  node announces itself periodically (default every 30 s) with a
  signed CBOR frame (~170 bytes, fits LoRa) carrying its Ed25519
  public key, its X25519 public key, a readable name, a strictly
  increasing counter and a timestamp. Neighbors discover each other
  without manual setup; beacons are one hop only (never relayed), so
  presence means direct radio range. Forged beacons fail the
  signature, replays fail the counter, beacons from the far future
  fail the clock-skew guard, and frames arriving less than 0.5 s
  after the last accepted beacon from the same node are dropped
  before verification (rate limiting — only an accepted beacon
  advances that clock, so forged beacons naming a victim cannot
  suppress its genuine ones).
  Neighbors expire after 3 missed intervals (90 s) of silence, and
  the learned key expires with them.
* **Automatic E2EE** (section 5.3): a beacon's X25519 key is recorded
  on discovery, and `send_text` / `send_text_reliable` encrypt
  automatically when no explicit key is given — the first message to
  a newly discovered neighbor is already encrypted. The manual
  out-of-band key still works and always wins; with no key known,
  messages stay readable (v0.1 behavior). Keys for distant nodes
  still need out-of-band exchange (beacons are one hop only).
* New API: `Node.send_beacon`, `Node.start_beaconing` /
  `Node.stop_beaconing`, `Node.prune_neighbors`,
  `Node.known_encryption_key`, `Node.presence`. Demo scenario 6
  proves discovery (B finds A and C, A never finds C) and automatic
  encryption (A → B encrypted, B reads it). 130 tests (24 new).

### v0.4 (Dec/2026)

* **ACK and retransmission of lost fragments** (`rmp/ack.py`,
  section 6.6): the destination ACKs the fragments it holds with a
  bitmap ACK (a tiny unsigned link-layer frame in v0.4 — 51 bytes even
  for 128 fragments; signed since v0.7, ~153 bytes, section 6.6),
  and the sender resends only the missing ones, up
  to 3 attempts with exponential backoff, then gives up with a clear
  `DeliveryResult` and stores the packet for a later retry. A lost
  ACK is harmless (the sender resends; the destination answers
  duplicates with a full ACK). ACKs are flooded like everything
  else, so they cross multi-hop paths. New API:
  `Node.send_text_reliable` / `Node.send_reliable`. Measured at 10%
  frame loss, 500-character text, 10 seeds, direct link: best-effort
  6/10, reliable 10/10 (section 6.6 has the multi-hop numbers).
* **Fragment format change (accepted):** fragments now carry the
  destination `node_id` (key 7, 32 raw bytes) so the destination can
  ACK a partial reassembly. The header grew, so the payload per
  fragment shrank from 150 to 118 bytes: a 500-character text now
  takes 6 fragments instead of 5, a 5,000-character text 44 instead
  of 35, and the largest text that crosses is 14,928 characters
  instead of 19,024. Fragments without a destination (broadcasts,
  and fragments created by direct `fragment_bytes` calls) keep the
  v0.3 behavior: reassembled, never ACKed.

### v0.3 (Dec/2026)

* **Fragmentation with reassembly** (`rmp/fragment.py`, section
  6.5): a CBOR packet larger than a 200-byte LoRa frame is split into
  fragments of at most 200 bytes (150 bytes of payload + header with
  packet_id, index, total and CRC32) and reassembled by the receiver
  before routing. Out-of-order fragments reassemble, duplicates are
  ignored, corrupt fragments are discarded by CRC, incomplete
  reassemblies expire after 60 s, and simultaneous reassemblies and
  total bytes are capped (DoS protection). The signature is verified
  on the reassembled whole packet, never on fragments. Measured: a
  500-character text (676 bytes as CBOR) crosses simulated LoRa in 5
  fragments; the largest text that crosses is 19,024 characters
  (128 fragments). No retransmission of lost fragments yet — a long
  message over lossy LoRa may not arrive.

### v0.2 (Dec/2026)

* **CBOR encoding** (`rmp/codec.py`, section 2.2): the same packet in
  ~175 bytes instead of ~515, so short messages fit a 200-byte LoRa
  frame. Nodes send CBOR over LoRa and JSON elsewhere;
  `Packet.from_bytes` accepts both.
* **Encoding-independent signature:** the protocol version left the
  signed fields, so one signature verifies in JSON and in CBOR, and a
  relay can transcode without the sender's private key.
* **Compatibility break (accepted):** packets signed by v0.1 do NOT
  verify under v0.2, because v0.1 signed the version field and v0.2
  does not. v0.1 was a local proof of concept, never deployed, so no
  real network is affected.
* Dependency added: `cbor2>=6` (see `requirements.txt`).

### v0.1 (Dec/2026)

* First working proof of concept: signed JSON packets, controlled
  flooding, store-and-forward, E2EE, simulated transports + real TCP,
  SOS, official channel, signed payment intent. 61 tests.


---

## 14. Conformance, freeze and adoption (v1.0)

### 14.1 Implementation matrix

Four implementations live in this repository. "Full node" below means
the scope of the Python reference: identity, beacons and automatic
E2EE, flooding with a distance-vector routed path (section 4.7),
fragmentation with signed bitmap ACKs (sections 6.5/6.6), per-origin
rate limiting (section 4.5), key rotation and revocation (section
4.6), store-and-forward, and the transports of section 6.

| Implementation | Scope | Evidence |
|---|---|---|
| Python (`rmp/`) | Full node; reference implementation | Python suite in `tests/`, demo in `scripts/demo_mesh.py` |
| Kotlin (`android/core/`) | Full core node, byte-identical wire format, identity + queue persistence in the reference's PEM/JSON file formats; Android app adds BLE/Wi-Fi Direct transports that compile but have never run on a phone | 433 `:core` tests, `VectorsTest`, debug APK build |
| JavaScript (`impl-js/`) | Wire layer + node (beacons, E2EE, flooding, distance-vector routing, rate limiting, fragmentation with reliable signed bitmap ACKs routed back along breadcrumbs, store-and-forward, key rotation/revocation, emulated medium and real loopback TCP transports, identity + queue persistence in the reference's PEM/JSON file formats); no radio | 77 vector/negative checks, 133 node checks, 13 transport checks, live exchange with Python in simulation (including route convergence, routed unicast, directed ACKs and persistence files both ways) and over real loopback sockets |
| Rust (`impl-rs/`) | Wire layer + full node including routing, fragmentation/reliable ACKs, rotation/revocation, emulated medium and real loopback TCP, identity + queue persistence in the reference's PEM/JSON file formats; no radio | 211 Rust tests, live exchange with Python in simulation (including persistence files both ways) and over real loopback sockets |

All four consume the same conformance vectors
(`android/core/src/test/resources/vectors.json`); `docs/INTEROP.md`
states what passing means, and `scripts/conformance_audit.py` runs
all four suites against them in one command (recorded run:
`docs/CONFORMANCE_AUDIT.md`). Simulation and emulation results are
labeled as such wherever they appear; none of them is a radio or
field result.

### 14.2 What conformance means

An implementation conforms to this specification when it:

1. decodes every conformance vector to the stated field values,
   verifies each signature for the right party only, and re-encodes
   every vector byte-identically (canonical CBOR/JSON, section 2.2);
2. rejects the malformed frames section 2.2 lists (repeated map keys,
   coerced field types, trailing bytes, indefinite lengths, tags,
   non-canonical base64, and the rest);
3. follows the node rules of sections 4–6 for the scope it claims —
   a wire-layer-only implementation must say so, as `impl-js/` does,
   instead of implying node behavior it does not have.

### 14.3 Freeze rules

* The wire behavior in sections 2–6 is frozen for v1.0. A change to
  any frame format, marker, signing input or acceptance rule is a
  protocol change: it needs a changelog entry (section 13), a
  deliberate regeneration of the conformance vectors (the diff in
  `vectors.json` *is* the change, spelled out in bytes), and every
  implementation updated or explicitly left behind with its scope
  restated.
* Decoders keep accepting the older spellings this document names
  (for example pre-canonical CBOR map order); encoders write only
  the canonical spelling. Spellings this document retires — a packet
  without `ttl_proof`, a fragment completion without the TTL key —
  are rejected, as section 2 and 6.5 state.
* Editorial fixes that change no behavior are welcome and need no
  vector regeneration — but a correction to a claim about behavior
  is not editorial.

### 14.4 Post-v1.0 limits (recorded, not gates)

These need people, hardware or institutions outside this repository,
so they are honest limits of v1.0 rather than unfinished v1.0 work:
external peer review of this specification (cryptography and
networks), a real community pilot running without internet for days,
real BLE/Wi-Fi Direct/LoRa behavior on hardware, and adoption by
large messaging platforms or banks. Nothing in this document should
be read as claiming any of them happened.

### 14.5 Adoption notes

For a messaging platform or a bank evaluating RMP as a contingency
layer: implement against sections 2–6 and the conformance vectors,
not against any one codebase; treat the payment intent (section 8)
as signed evidence for later settlement, never as offline payment
validation; configure official-channel trust keys out of band
(section 9); and read section 10 and `SECURITY.md` before promising
users anything — in particular there is no anonymity, no delivery
guarantee for unfragmented packets, and no protection against a
neighbor that blackholes routed traffic beyond the flooding
fallback.
