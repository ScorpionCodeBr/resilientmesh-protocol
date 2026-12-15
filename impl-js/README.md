# RMP in JavaScript — third implementation (wire layer)

An independent implementation of the ResilientMesh Protocol wire
layer, written from `docs/SPEC.md` and the conformance vectors
(`docs/INTEROP.md`) rather than by transliterating the Python
reference or the Kotlin port. It uses **only the Node.js standard
library** — no dependencies to install — so the vector suite runs
anywhere Node 18+ runs:

```sh
node impl-js/test.mjs
```

## What it does

- Canonical CBOR encode (RFC 8949 deterministic encoding: shortest
  forms, map keys sorted by encoded bytes, shortest exact float)
  and strict decode: repeated map keys, trailing bytes, indefinite
  lengths, tags, `undefined`, invalid UTF-8 and nesting deeper
  than 64 are malformed, per SPEC section 2.2. The pre-canonical
  map spelling still decodes and re-encodes canonical.
- Packets in both encodings (JSON v1 and CBOR v2): exact field
  types, canonical base64, canonical-JSON signing bytes, Ed25519
  verification, byte-identical re-encoding in both encodings.
- Link-layer frames: fragments (CRC32-checked, minimal reassembly),
  signed bitmap ACKs (destination-only), presence beacons, key
  rotation, revocation (self or trusted official), route updates
  (signer-only) — each decodes, verifies and re-encodes
  byte-identically against `vectors.json`.

## What it does not do

This is the wire layer only, and that limit is deliberate: no node,
no routing, no store-and-forward, no E2EE, no transports, no radio.
It proves a third codebase can read, verify and reproduce every
frame the protocol defines; it does not prove a third node can join
a mesh. The full-node implementations remain the Python reference
(`rmp/`) and the Kotlin port (`android/core/`), and the portable
Rust/Go reference implementation on the v1.0 roadmap is still open.
