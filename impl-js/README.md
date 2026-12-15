# RMP in JavaScript — third implementation (wire layer, node, transports)

An independent implementation of the ResilientMesh Protocol,
written from `docs/SPEC.md` and the conformance vectors
(`docs/INTEROP.md`) rather than by transliterating the Python
reference or the Kotlin port. It uses **only the Node.js standard
library** — no dependencies to install — so the suites run anywhere
Node 18+ runs:

```sh
node impl-js/test.mjs        # conformance vectors (wire layer)
node impl-js/test-node.mjs   # node behavior, in simulation
node impl-js/test-transport.mjs  # emulated medium + real loopback TCP
```

## Wire layer (`rmp.mjs`)

- Canonical CBOR encode (RFC 8949 deterministic encoding: shortest
  forms, map keys sorted by encoded bytes, shortest exact float)
  and strict decode: repeated map keys, trailing bytes, indefinite
  lengths, tags, `undefined`, invalid UTF-8 and nesting deeper
  than 64 are malformed, per SPEC section 2.2. The pre-canonical
  map spelling still decodes and re-encodes canonical.
- Packets in both encodings (JSON v1 and CBOR v2): exact field
  types, canonical base64, canonical-JSON signing bytes, Ed25519
  verification, byte-identical re-encoding in both encodings.
- Link-layer frames: fragments (CRC32-checked reassembly with the
  reference's DoS limits: 16 concurrent partials, 1 MB held, 60 s
  expiry),
  signed bitmap ACKs (destination-only), presence beacons, key
  rotation, revocation (self or trusted official), route updates
  (signer-only) — each decodes, verifies and re-encodes
  byte-identically against `vectors.json`.

## Node (`node.mjs`)

`MeshNode` is a node that can join a mesh with the Python reference
in simulation, mirroring the reference node's core behavior
(`rmp/node.py`, `rmp/router.py`, `rmp/presence.py`, `rmp/limits.py`):

- Identity: Ed25519 signing + X25519 encryption keypairs from
  `node:crypto`; `nodeId` is the SHA-256 of the signing public key.
- Transport is the caller's: set `node.transmit = (frame) => count`
  to broadcast one frame to the neighbors in range (return how many
  it reached, or `false`/`0` for nobody) and feed received frames
  to `node.receive(frame)`, which returns the Python router's
  status vocabulary (`delivered`, `relayed`, `stored`, `duplicate`,
  `invalid`, `dropped`, `rate_limited`, plus `beacon`/`fragment`).
  `linkNodes(a, b)` wires nodes together in-memory for tests.
- Signed presence beacons with strictly increasing counters:
  replayed, forged or far-future beacons are rejected, neighbors
  (with their X25519 keys) expire after 90 s of silence, the table
  is capped at 256, and beacons are never relayed.
- `sendText` encrypts end to end (X25519 ephemeral + HKDF-SHA256 +
  ChaCha20-Poly1305, the Python envelope) when the recipient's key
  is known from its beacon or passed explicitly, and sends readable
  signed text otherwise; `sendSos` broadcasts. Received packets are
  signature-checked, deduplicated by (origin, packet_id) with the
  better-TTL re-relay rule, rate-limited per origin (30/minute),
  delivered to a capped inbox (readable text exposed, decrypted
  when addressed to this node), relayed flooded with TTL-1, and a
  TTL-0 copy is dropped unremembered so a later live copy still
  arrives — the Python router's semantics.
- Minimal store-and-forward: a send or relay that reaches nobody is
  queued (cap 500) and retried by `retryPending()` and when a new
  neighbor's beacon arrives. Received fragments are reassembled
  before routing.
- Fragmentation and reliable delivery (SPEC sections 6.5-6.6):
  with `maxFrameBytes` set (200 for a LoRa-sized frame) an oversized
  packet fragments on send and on relay; the destination answers
  fragments addressed to it with signed bitmap ACKs — partial while
  incomplete (only when the bitmap changes), complete only after
  the reassembled packet verifies and is delivered, an
  empty-bitmap reset when verification or delivery fails, and a
  full ACK for a late duplicate fragment whose chunk hashes match
  the completed packet. `sendTextReliable` (async) resends only the
  unconfirmed fragments for up to 3 attempts, then gives up with a
  result and stores the packet; completion needs a single complete
  ACK from the destination's key, never a union of partials, and a
  forged ACK cannot fake delivery or poison a relay's flood
  deduplication (per-signer dedup, signature checked first).
- Key rotation and revocation (SPEC section 4.6), mirroring the
  Python reference: `rotateIdentity()` retires the key with a
  signed announcement carrying the new X25519 key (peers follow to
  the new address and keep encrypting; the retired address stays a
  delivery alias), `revokeSelf()`/`revokeOther()` broadcast signed
  revocations (self, or official — counting only at nodes that
  trust the signer via `trustedOfficialKeys`, with trust moving on
  an official's rotation), `revokeLocal()` blocks an id on this
  node only, and packets/beacons from a revoked origin are dropped.
  Both frames flood once with TTL 5; a forged copy never poisons
  the flood deduplication. The registry is bounded (1,024
  rotations/revocations/contact keys).

## Transports (`transport.mjs`)

SPEC section 6, mirroring `rmp/transports.py` and the Rust
transport, kept honestly apart:

- `SimulatedMedium` is an **emulation**: the same profiles
  (Wi-Fi Direct / BLE / LoRa / loopback), positions, range, size
  cap, online/offline, per-pair loss and delivery records
  (`pathFor` reconstructs a packet's path). `attach(node, BLE, x, y)`
  wires a node's transmit callback to the medium — a send nobody
  can hear queues in store-and-forward and retries when a neighbor
  appears — and the registration follows the node across key
  rotation. The seeded draw reproduces a JavaScript run, not a
  Python or Rust one. No radio is touched.
- `LoopbackTcpTransport` / `TcpNodeLink` are **real** TCP on
  127.0.0.1 with the Python framing (4-byte big-endian length +
  frame, one connection per send), the same caps as Rust
  (10,000,000-byte frames, 64 connections, 5 s stall timeout),
  and non-loopback peers refused outright. A failed send marks
  the peer down so the node queues instead of believing it; a
  later successful probe retries the queued packets. Same
  computer only — not a radio.

Live exchange with the Python reference is tested by
`tests/test_js_interop.py`, which drives this node through
`interop-harness.mjs` (JSON lines, hex frames): beacons exchanged
and learned both ways, an encrypted text relayed Python → JS →
Python and decrypted at the far end, a JS-originated encrypted
text decrypted by Python, a JS SOS delivered to Python nodes, and
each side following the other's key rotation and dropping the
other's revoked origin, fragmentation/ACKs both ways (Python
fragments a long text to the JS node, whose signed partial and
complete ACKs Python verifies; the frame-capped JS node fragments
a long text back for Python to reassemble), and real loopback
TCP both ways (beacons and encrypted texts over sockets, no
frame handed between processes). The frame-handing exchange is
simulation and the TCP exchange is same-computer sockets —
neither is a radio or field test.

## What it does not do

Honest limits: no radio (the medium is emulated, TCP is
loopback only); no routing tables
(controlled flooding only) — ACKs
flood back with per-signer deduplication instead of routed
breadcrumbs, and route-update frames are dropped, not relayed;
no persistence (identity, inbox, queue and key registry live in
memory). The
full-featured implementations remain the Python reference (`rmp/`)
and the Kotlin port (`android/core/`), and the portable Rust reference implementation is `impl-rs/`
(SPEC section 14).
