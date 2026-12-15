# RMP in Rust — fourth implementation (wire layer only)

An independent implementation of the ResilientMesh Protocol wire
layer, written from `docs/SPEC.md` and the conformance vectors
(`docs/INTEROP.md`), mirroring the scope of the JavaScript wire
layer in `impl-js/rmp.mjs`. Run the suite with:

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
spelling, canonical base64, timestamp conversion, strict JSON).

## What it does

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

## Dependencies

The library depends only on `ed25519-dalek` (signature
verification) and `sha2` (`node_id` derivation); everything else —
CBOR, JSON, base64, CRC32, civil-date conversion — is hand-written
in `src/lib.rs`. `serde_json` is a dev-dependency used only by the
tests to read the vectors file. Versions are pinned in
`Cargo.lock`.

## What it does not do

Honest limits: this is the wire layer, **not a node**. No routing,
no store-and-forward, no E2EE, no transports, no radio, no
persistence, no signing with private keys (verification only). It
has never run on a phone; the evidence is the conformance-vector
suite and unit tests, i.e. simulation/vector evidence only. The
full-featured implementations remain the Python reference (`rmp/`)
and the Kotlin port (`android/core/`), the JavaScript node
(`impl-js/node.mjs`) joins a mesh in simulation, and the portable
Rust/Go reference *node* on the v1.0 roadmap is still open — this
crate is its first slice (the wire layer), not the whole thing.
