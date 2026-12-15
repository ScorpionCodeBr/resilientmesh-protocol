# RMP in Rust — fourth implementation (wire layer and node)

An independent implementation of the ResilientMesh Protocol,
written from `docs/SPEC.md` and the conformance vectors
(`docs/INTEROP.md`), mirroring the scope of the JavaScript
implementation in `impl-js/` (wire layer `rmp.mjs`, node
`node.mjs`). Run the suite with:

```sh
cd impl-rs
cargo test
```

The integration suite (`tests/vectors.rs`) consumes the same
`android/core/src/test/resources/vectors.json` as the Python,
Kotlin and JavaScript suites: every packet (both encodings),
fragment, ACK, beacon, rotation, revocation and route update must
decode to the stated fields, verify its signature (and only for the
right party), and re-encode byte-identically, plus the SPEC 2.2
negative cases. Unit tests in `src/lib.rs` pin the codecs
themselves (CBOR integer/float extremes, Python-style float
spelling, canonical base64, timestamp conversion, strict JSON),
and unit tests in `src/node.rs` pin the node behavior below —
68 Rust tests in total (44 vector and negative-case checks,
7 codec unit tests, 17 node unit tests).

## Wire layer (`src/lib.rs`)

- Canonical CBOR encode (RFC 8949 deterministic encoding: shortest
  forms, map keys sorted by encoded bytes, shortest exact float)
  and strict decode: repeated map keys, trailing bytes, indefinite
  lengths, tags, `undefined` and other simple values, invalid
  UTF-8 and nesting deeper than 64 are malformed, per SPEC
  section 2.2. The pre-canonical map spelling still decodes and
  re-encodes canonical. Integers are `i128` internally, so the
  full CBOR 64-bit integer range decodes without overflow.
- Canonical JSON (sorted keys, ASCII-escaped strings including
  surrogate pairs, Python-style float spelling) in both the signing
  form and the spaced wire form, and a strict JSON parser: repeated
  keys at any level, `NaN`/`Infinity` literals, trailing
  characters, raw control characters and bad escapes are malformed;
  float spellings stay floats and integers stay integers.
- Packets in both encodings (JSON v1 and CBOR v2): exact field
  types, canonical base64, canonical-JSON signing bytes, Ed25519
  verification (strict), byte-identical re-encoding in both
  encodings.
- Link-layer frames: fragments (CRC32-checked, minimal reassembly
  keyed by packet id, total, destination and TTL), signed bitmap
  ACKs (destination-only), presence beacons, key rotation,
  revocation (self or trusted official), route updates
  (signer-only) — each decodes, verifies and re-encodes
  byte-identically against `vectors.json`.

## Node (`src/node.rs`)

`MeshNode` is a node that can join a mesh with the Python reference
in simulation, mirroring the reference node's core behavior
(`rmp/node.py`, `rmp/router.py`, `rmp/presence.py`, `rmp/limits.py`)
and the JavaScript node's scope:

- Identity: Ed25519 signing + X25519 encryption keys, generated
  from system randomness (`MeshNode::generate`) or built from fixed
  seeds (`MeshNode::from_seeds`, which the tests use); `node_id` is
  the SHA-256 of the signing public key.
- Transport is the caller's: set `node.transmit` to a callback that
  broadcasts one frame to the neighbors in range and returns how
  many it reached (0 for nobody), and feed received frames to
  `node.receive(frame)`, which returns the Python router's status
  vocabulary (`ReceiveStatus`: delivered, relayed, stored,
  duplicate, invalid, dropped, rate-limited, plus beacon/fragment).
  Unlike the JavaScript node there is no in-memory link helper —
  Rust's ownership rules make its synchronous re-entrant delivery a
  poor fit — so simulation wiring lives in the tests and harness.
- Signed presence beacons: replayed, forged or far-future beacons
  are rejected, neighbors (with their X25519 keys) expire after
  90 s of silence, the table is capped at 256, and beacons are
  never relayed. Where the JavaScript node and the Python
  reference/SPEC differ, this node follows Python/SPEC: a
  restarted node's beacon (lower counter, newer signed timestamp)
  is accepted, and a beacon arriving less than 0.5 s after the last
  *accepted* beacon from the same node is dropped before
  verification, with only accepted beacons advancing that clock
  (SPEC section 4.4).
- `send_text` encrypts end to end (ephemeral X25519 +
  HKDF-SHA256 with empty salt and info `rmp-v1-e2ee` +
  ChaCha20-Poly1305, 12-byte nonce, tag appended — the Python
  envelope in `rmp/crypto.py`) when the recipient's key is known
  from its beacon or passed explicitly, and sends readable signed
  text otherwise; `send_sos` broadcasts. Received packets are
  signature-checked, deduplicated by (origin, packet_id) with the
  better-TTL re-relay rule, rate-limited per origin (30/minute,
  then a 5-minute block), delivered to a capped inbox (readable
  text exposed, decrypted when addressed to this node), relayed
  flooded with TTL-1, and a TTL-0 copy is dropped unremembered so a
  later live copy still arrives — the Python router's semantics.
- Minimal store-and-forward: a send or relay that reaches nobody is
  queued (cap 500) and retried by `retry_pending()` and when a new
  neighbor's beacon arrives. Received fragments are reassembled
  before routing.

Live exchange with the Python reference is tested by
`tests/test_rs_interop.py`, which builds and drives this node
through `src/bin/interop-harness.rs` (JSON lines, hex frames,
mirroring `impl-js/interop-harness.mjs`): beacons exchanged and
learned both ways, an encrypted text relayed Python → Rust →
Python and decrypted at the far end, a Rust-originated encrypted
text decrypted by Python, a Python reply read by the Rust node,
and a Rust SOS delivered to both Python nodes. That is simulation
— frames handed between processes by the test — not a radio or
field test. The Python suite skips cleanly when Cargo is not
installed.

## Dependencies

The library depends on `ed25519-dalek` (signing and strict
verification), `x25519-dalek` (key exchange, `static_secrets`),
`chacha20poly1305` and `hkdf` (the E2EE envelope), `sha2`
(`node_id` derivation and HKDF-SHA256), and `getrandom` (identity
seeds, packet ids, ephemeral secrets, nonces) — no hand-rolled
cryptography. Everything else — CBOR, JSON, base64, CRC32,
civil-date conversion — is hand-written in `src/lib.rs`.
`serde_json` is a dev-dependency used only by the tests to read
the vectors file. Versions are pinned in `Cargo.lock`.

## What it does not do

Honest limits: no transports and no radio; no sending-side
fragmentation or reliable/bitmap ACKs (received fragments do
reassemble, through the wire layer's minimal reassembler without
partial caps or expiry); no routing tables (controlled flooding
only); no key rotation or revocation handling — ACK, rotation,
revocation and route-update frames are dropped, not relayed; no
persistence (identity, inbox and queue live in memory). A relay
stores a unicast packet only when its transmission reached nobody
(the transmit callback reports a count, not which neighbors were
reached, where the Python router also stores when the destination
itself was not reached). It has never run on a phone; the evidence
is the conformance-vector suite, the node unit tests, and the
simulated live exchange with Python. The full-featured
implementations remain the Python reference (`rmp/`) and the Kotlin
port (`android/core/`); this crate is the portable Rust reference
implementation's wire layer and first node, not yet the whole
v1.0 thing — transports and routing in Rust, and peer review of
the frozen spec, are still open.
