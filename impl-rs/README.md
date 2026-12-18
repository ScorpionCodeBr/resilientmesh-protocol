# RMP in Rust — fourth implementation (wire layer, node, transports, persistence)

An independent implementation of the ResilientMesh Protocol,
written from `docs/SPEC.md` and the conformance vectors
(`docs/INTEROP.md`), mirroring the scope of the JavaScript
implementation in `impl-js/` (wire layer `rmp.mjs`, node
`node.mjs`). Run the suite with:

```sh
cd impl-rs
cargo test
```

## Quickstart

The crate is a library (`MeshNode` in `src/node.rs`). The smallest
working usage is the runnable example — two nodes exchange signed
beacons, then an end-to-end encrypted text over an in-memory wire
(simulation; no radio):

```sh
cd impl-rs
cargo run --example quickstart
# bob received (decrypted): hello from alice
```

The shape: `MeshNode::generate(NodeOptions::named(name))`, set
`node.transmit` to a callback that broadcasts one frame to the
neighbors in range, feed received frames to `node.receive(frame)`,
exchange beacons with `send_beacon()`, then
`send_text(destination, text, Encryption::Auto)`.

The integration suite (`tests/vectors.rs`) consumes the same
`android/core/src/test/resources/vectors.json` as the Python,
Kotlin and JavaScript suites: every packet (both encodings),
fragment, ACK, beacon, rotation, revocation and route update must
decode to the stated fields, verify its signature (and only for the
right party), and re-encode byte-identically, plus the SPEC 2.2
negative cases. Unit tests in `src/lib.rs` pin the codecs
themselves (CBOR integer/float extremes, Python-style float
spelling, canonical base64, timestamp conversion, strict JSON),
unit tests in `src/node.rs` pin the node behavior below, unit
tests in `src/identity.rs`/`src/store.rs` pin the persistence
formats and semantics, and unit tests in `src/transport.rs` pin
the transports — 206 Rust tests in total (46 vector and
negative-case checks, 12 codec unit tests, 126 node unit tests,
3 identity tests, 11 store tests, 8 transport tests).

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
  encodings. The TTL is authenticated by a hash chain: the
  signed `packet_id` is the `step^6(seed)` commitment
  (`step(x) = SHA256(x)[:16]`) and the unsigned `ttl_proof`
  (JSON field, CBOR key 10, 16 bytes) advances one step per
  relay, so no relay can inflate a packet's TTL back up;
  verification requires the signature and the proof.
- Link-layer frames: fragments (CRC32-checked, created
  byte-identically to the Python reference and reassembled with
  its caps — 16 concurrent partials, 1 MB, 60 s expiry, versioned
  by packet id, total, destination and TTL), signed bitmap
  ACKs (destination-only), presence beacons, key rotation,
  revocation (self or trusted official), route updates
  (signer-only) — each decodes, verifies and re-encodes
  byte-identically against `vectors.json`.

## Node (`src/node.rs`)

`MeshNode` is a node that can join a mesh with the Python reference
in simulation, mirroring the reference node's core behavior
(`rmp/node.py`, `rmp/router.py`, `rmp/presence.py`, `rmp/limits.py`,
`rmp/routing.py`, `rmp/rotation.py`). It started with the
JavaScript node's scope and now also routes, fragments and ACKs
reliably, rotates and revokes keys, and persists:

- Identity: Ed25519 signing + X25519 encryption keys, generated
  from system randomness (`MeshNode::generate`) or built from fixed
  seeds (`MeshNode::from_seeds`, which the tests use); `node_id` is
  the SHA-256 of the signing public key. With
  `NodeOptions::identity_path` (or an `Identity` object, the
  Python Node's shape) the identity persists in the reference's
  file format — two PKCS#8 PEM blocks, mode 0600, atomic
  temp+rename save, a corrupt file errors instead of silently
  minting a new `node_id`, and `rotate_identity()` re-saves the
  current identity over the file (see `src/identity.rs`).
- Transport can be the caller's — set `node.transmit` to a callback that
  broadcasts one frame to the neighbors in range and returns how
  many it reached (0 for nobody), optionally set `node.transmit_to`
  to a directed callback that sends one frame to a single named
  neighbor (routed unicast uses it; without it, or when it
  refuses, unicast floods), and feed received frames to
  `node.receive(frame)`, which returns the Python router's status
  vocabulary (`ReceiveStatus`: delivered, relayed, stored,
  duplicate, invalid, dropped, rate-limited, plus
  beacon/fragment/route-update/ack/rotation/revocation/revoked/
  stale-timestamp). Feed frames with
  `node.receive_from(frame, Some(sender_id))` when the immediate
  sender is known: ACK breadcrumbs and directed ACK replies use
  it, exactly as the Python node's `from_node`.
  Unlike the JavaScript node there is no in-memory link helper —
  Rust's ownership rules make its synchronous re-entrant delivery a
  poor fit — so simulation wiring lives in the tests and harness.
- Signed presence beacons: replayed, forged or far-future beacons
  are rejected, as is a beacon signed more than 300 s ago
  (`stale-timestamp`, changing no state), neighbors (with their
  X25519 keys) expire after
  90 s of silence, the table is capped at 256, and beacons are
  never relayed. A restarted node's beacon (lower counter, newer
  signed timestamp) is accepted, and a beacon arriving less than
  0.5 s after the last *accepted* beacon from the same node is
  dropped before verification, with only accepted beacons
  advancing that clock (SPEC section 4.4;
  `NodeOptions.min_beacon_gap_ms` tunes or disables the gap).
- `send_text` encrypts end to end (ephemeral X25519 +
  HKDF-SHA256 with empty salt and info `rmp-v1-e2ee` +
  ChaCha20-Poly1305, 12-byte nonce, tag appended — the Python
  envelope in `rmp/crypto.py`) when the recipient's key is known
  from its beacon or passed explicitly, and sends readable signed
  text otherwise; `send_sos` broadcasts (`send_sos_at` adds
  coordinates); `send_location` sends coordinates to one node. Received packets are
  signature-checked, rejected as invalid when dated more than
  300 s in the future (old packets are still delivered:
  store-and-forward), deduplicated by (origin, packet_id) with the
  better-TTL re-relay rule — the table holds 10,000 pairs by
  default, past which the oldest is forgotten;
  `NodeOptions.max_seen_packets` raises or shrinks it —
  rejected as invalid (unremembered) when the TTL proof does
  not authenticate the TTL, rate-limited per origin (30/minute,
  then a 5-minute block, by default;
  `NodeOptions.rate_limit_packets`/`rate_limit_window_ms`/
  `rate_limit_block_ms`/`rate_limit_max_tracked_origins` tune
  the budget, window, block and tracked-origins cap, validated
  as in `rmp/limits.py`), delivered to a capped inbox (readable
  text exposed, decrypted when addressed to this node), relayed
  flooded with TTL-1 and the proof advanced, and a genuine
  TTL-0 copy is dropped unremembered so a
  later live copy still arrives — the Python router's semantics.
  TTL counts transmissions, so a copy arriving with TTL 1 has
  spent its last one: it is delivered locally when addressed
  here or broadcast, but never relayed or stored (a unicast for
  somebody else is dropped, still remembered at TTL 1 so a later
  better-TTL copy relays), since forwarding it could only mint
  a TTL-0 copy nobody delivers.
- Store-and-forward: a send or relay that reaches nobody is
  queued (cap 500, 24 h expiry) and retried by `retry_pending()`
  and when a new neighbor's beacon arrives, attempts counted
  before each retry; a legacy stored relay copy with TTL 1 or
  less is removed on retry without a transmission and never
  reported sent. With `NodeOptions::store_path` (or a
  `PacketStore` object) the queue persists in the reference's
  JSON format — keyed by `origin:packet_id`,
  `{destination, packet, stored_at, attempts}`, oldest evicted
  when full, a higher-TTL copy replacing the stored one while
  keeping its stored-at/attempts, a corrupt file starting empty,
  legacy bare-id keys rekeyed from the packet (see
  `src/store.rs`). `pending()` is a snapshot of the store and
  `is_queued()` mirrors the reference. Seen/dedup ids, inbox,
  neighbors, routes and the key registry are not persisted —
  exactly what Python does not persist either. Received
  fragments are reassembled before routing, under the
  reassembly DoS limits (16 simultaneous incomplete
  reassemblies, 1,000,000 bytes held, 60 s incomplete lifetime
  by default; `NodeOptions.reassembly_max_concurrent`/
  `reassembly_max_total_bytes`/`reassembly_timeout_ms` shrink
  them for a small-memory deployment).
- Fragment-sending and reliable ACKs (SPEC sections 6.5/6.6,
  mirroring `rmp/ack.py`/`rmp/fragment.py`): `send_text_reliable`
  splits a long unicast into LoRa-sized fragments (at most 200
  bytes each), routes each fragment to the next hop with a
  per-fragment flood fallback, and tracks the destination's signed
  bitmap ACKs; `poll_reliable(packet_id)` resends only the missing
  fragments (3 attempts by default, ACK wait doubled per round)
  and reports delivery only on a single complete ACK signed by
  the destination — never on a union of partials, and a forged,
  wrong-destination or wrong-total ACK never completes it. An
  empty-bitmap reset clears the confirmations; giving up stores
  the packet for store-and-forward and reports what is missing; a
  packet that fits one frame is sent best-effort and says so.
  Reliable sends tracked at once are capped at 64 by default
  (past the cap the oldest tracked send is evicted and queued
  for store-and-forward); `NodeOptions.max_tracked_packets`
  raises or shrinks it.
  Reliable rounds are caller-driven rather than a blocking wait,
  because the transmit callback cannot re-enter the node, so ACKs
  cannot arrive mid-send as on Python's synchronous medium. On
  receive, the destination answers partial ACKs only when the
  bitmap changes, a complete ACK only after the reassembled
  packet verifies and is actually delivered (a poisoned
  reassembly draws a signed empty-bitmap reset, never a false
  complete ACK; a TTL-0 completion is neither remembered nor
  ACKed), and a late duplicate fragment draws a full ACK only
  when its chunk hash matches the completed packet. ACKs relay
  back along breadcrumbs recorded only from verified reassemblies
  (never from a lone unauthenticated fragment), directed with a
  flood fallback, deduplicated per signer after verifying the
  signer, and the origin stops ACKs for packets it sent,
  best-effort included. All of these tables are bounded at the
  Python caps. `NodeOptions::max_frame_bytes` (default unlimited,
  preserving whole-packet behavior) makes origination, relay and
  retry fragment oversize packets, so a relay re-fragments what
  it reassembled.
- Distance-vector routing (SPEC section 4.7, mirroring
  `rmp/routing.py`): a route table (destination → next hop,
  sequence number, metric, 90 s expiry, cap 1,024) with Babel's
  feasibility condition — a newer sequence number wins, the same
  sequence number needs a strictly lower metric, an equal metric
  from the same next hop refreshes (re-costing when only the
  measured link cost moved), and a metric increase is rejected so
  metrics never count upward around a loop — plus a source table
  (cap 1,024, oldest entry without a live route evicted first) so
  a stale advertisement cannot resurrect a retracted route.
  `advertise_routes()` broadcasts the full table (own route at
  metric 0, own sequence number starting at 1) as signed
  route-update frames of at most 2 entries, so each frame fits a
  200-byte LoRa frame; received updates are accepted only from a
  current beacon-learned neighbor whose signature verifies, are
  never relayed, and trigger an immediate advertisement only for
  a new route or a retraction (a better path rides the next
  periodic round). Link costs are ETX-like: the beacon-reception
  ratio over the last 16 expected beacons, `256 / ratio` capped
  at 4,096, so a lossy direct link can cost more than a clean
  two-hop path. A neighbor expiring drops the routes via it and
  advertises one-shot retractions (metric infinity, the route's
  own sequence number; a retraction only removes a route via its
  sender). Unicast with a known route whose next hop is a current
  neighbor goes directed through `transmit_to`; no route, no
  directed callback or a refused directed send floods instead —
  with the TTL and proof unchanged, since the hash chain makes
  a TTL restart unforgeable — and broadcasts/SOS always flood. As in Python, an
  update is authenticated to the sending neighbor, not the
  route's origin, so a lying neighbor can blackhole routed
  traffic but never forge or read end-to-end-signed packets.
- Key rotation and revocation (SPEC section 4.6, mirroring
  `rmp/rotation.py`): a bounded key registry (1,024 rotations
  and 1,024 revocations, oldest forgotten first) where the
  first valid announcement wins, a revoked key cannot rotate,
  chains resolve to the current address, and an id that rotated
  into a revoked one counts as revoked; timestamps are a
  5-minute future-skew guard, not an expiry. Rotation and
  revocation frames flood (TTL 5, at most 200 bytes) and are
  remembered for deduplication only once the registry accepts
  them, so a forged copy racing ahead of the genuine frame —
  the revoked `node_id` is public — cannot poison the seen set
  and eat it. `rotate_identity()` moves to a fresh
  Ed25519+X25519 identity, signed by the old key and carrying
  the new X25519 key, keeps the retired address as a delivery
  alias (a peer that missed the announcement still reaches the
  node), moves the route table's self set, and restarts the
  beacon counter; destinations and encryption keys follow the
  rotation chain on send, so the next message to a retired
  address is re-addressed and encrypted to the new key.
  `revoke_self()` broadcasts a self-signed revocation and stops
  the node sending; `revoke_other()` originates an official
  revocation (applied by peers only where this key is trusted
  via `trust_official_key()`); `revoke_local()` blocks an id on
  this node only, with no signature and no broadcast. Packets
  from a revoked origin are dropped before routing (not
  delivered, relayed, stored or remembered), its beacons and
  route updates are ignored, and applying a revocation forgets
  the neighbor, its learned key, the routes via it and any
  official trust in it; a rotated official key moves the trust
  to the new key. Learned X25519 contact keys (from beacons and
  rotation announcements) are capped at 1,024, least recently
  learned-or-used first, never evicting a current neighbor's
  key while a rotation-only key can go. One limit is
  inherited from the Python reference: fragments carry no
  origin, so a revoked node's fragments still cost reassembly
  slots until the reassembled packet is dropped. A reliable
  send to a retired address is delivered through the alias and
  confirmed on completion or reset only, signed with the
  current key and never with partial ACKs: a sender who knows
  the rotation chain accepts the ACK, a sender who never
  learned the rotation gets delivery without confirmation
  (and ciphertext the rotated node can no longer decrypt, if
  it auto-encrypted to the retired X25519 key), and the alias
  dies at restart.

## Transports (`src/transport.rs`)

Mirroring `rmp/transports.py` (SPEC section 6), in two honestly
separated kinds:

- `SimulatedMedium` is an **emulation** of a radio medium — the
  same profiles (`WIFI_DIRECT`, `BLE`, `LORA`, `LOOPBACK`: range,
  latency, loss, frame cap), positions, online/offline state,
  per-pair link-loss overrides and a recorded delivery/loss log
  with `path_for`. It never touches a radio. Unlike the Python
  medium it does not deliver into nodes itself (the synchronous
  re-entrant delivery is the poor fit noted above): `transmit`
  and `transmit_to` return the deliveries for the caller to feed
  to each node's `receive_from`. The loss/latency draw is a
  seeded xorshift — deterministic per seed like Python's, but
  not Python's sequence.
- `LoopbackTcpTransport` is **real**: a TCP server on
  `127.0.0.1` with the Python framing (4-byte big-endian length
  + frame, one connection per send), received frames queued for
  the caller to drain. `TcpNodeLink` wires it to a `MeshNode`:
  `attach` installs transmit callbacks sending to every
  configured peer (directed sends to peers registered with a
  node_id), and `poll` feeds received frames into the node.
  Loopback only — no external interface, no radio. Where Python
  is silent this hardens: received frames are capped at
  1,000,000 bytes (the packet cap — no legitimate frame is
  larger), at most 64 connections are handled at once, a
  connection stalling mid-frame is dropped after a 5 s read
  timeout, and an absolute 30 s frame deadline drops a
  drip-feeding connection that never quite stalls. An incoming connection still
  cannot name its node (SPEC section 6.4), so received frames
  carry no sender; each frame verifies on its own signature.

Building this exposed a real asymmetry, now fixed on the Python
side: the Python node dropped non-packet frames arriving over
TCP and never sent beacons, ACKs, route updates or rotation/
revocation frames there, so two TCP-only nodes could exchange
packets but never discover each other's keys or ACK a fragmented
send. Both implementations now carry every frame type over
loopback TCP.

Live exchange with the Python reference is tested by
`tests/test_rs_interop.py`, which builds and drives this node
through `src/bin/interop-harness.rs` (JSON lines, hex frames,
mirroring `impl-js/interop-harness.mjs`, extended with an
`advertise_routes` command, a route-table snapshot, a
directed-outbox, `send_text_reliable`/`poll_reliable` and
rotation/revocation commands, an optional frame sender,
`set_transmit`/`retry_pending` commands and optional
identity/store path arguments that wire persistence, and
`tcp_listen`/`tcp_add_peer`/`tcp_poll` commands that switch the
node onto the real loopback-TCP transport):
beacons exchanged and learned both ways, an
encrypted text relayed Python → Rust → Python and decrypted at
the far end, a Rust-originated encrypted text decrypted by
Python, a Python reply read by the Rust node, a Rust SOS
delivered to both Python nodes, route tables converging both
ways (Python advertisements teach the Rust node; its
advertisements and triggered updates teach the Python nodes
their routes to each other via it), routed unicast going
directed to the next hop instead of flooding, and a long
encrypted text sent reliably in both directions — Rust fragments
answered by Python's signed ACKs until the Rust node reports
delivery, and Python's reliable sender completed by the Rust
node's ACKs, and key rotation and revocation in both
directions — the Rust node rotates and Python follows it to the
new address and encryption key (a stale packet to the retired
address still delivered through the alias), a Python node
rotates and revokes and the Rust node follows, forwards the
flooded frames and drops the revoked origin, and official
revocations signed by each implementation are applied by the
other under its trust list, and persistence files cross both
ways — a Python-written identity PEM and store JSON load in the
Rust node and its retry delivers the queued packet; a
Rust-written identity and store, attempt count included, load in
Python, the signature verifies, and the packet delivers. That
part is simulation
— frames handed between processes by the test — not a radio or
field test; one further test exchanges beacons and encrypted
texts with a Python node over real loopback TCP sockets, no
frame handed over by the test (still not a radio). The Python suite skips cleanly when Cargo is not
installed.

## Dependencies

The library depends on `ed25519-dalek` (signing and strict
verification), `x25519-dalek` (key exchange, `static_secrets`),
`chacha20poly1305` and `hkdf` (the E2EE envelope), `sha2`
(`node_id` derivation, the TTL hash chain and HKDF-SHA256), and `getrandom` (identity
seeds, TTL-chain seeds, ephemeral secrets, nonces) — no hand-rolled
cryptography. Everything else — CBOR, JSON, base64, CRC32,
civil-date conversion, and the fixed-shape PKCS#8 PEM wrapping
and store JSON of the persistence files — is hand-written
(`src/lib.rs`, `src/identity.rs`, `src/store.rs`), so persistence
added no dependency.
`serde_json` is a dev-dependency used only by the tests to read
the vectors file. Versions are pinned in `Cargo.lock`.

## What it does not do

Honest limits: no radio (the simulated medium is emulation and
loopback TCP is same-computer only); one writer per persistence
file (no locking, as in the reference); inbox, neighbors, routes
and the key registry live in memory, and the own route sequence
number restarts at 1 with the node, as in Python — a restarted
node that missed a revocation accepts the revoked key until the
frame reaches it again. A store-file save failure keeps the
in-memory queue and is surfaced by `MeshNode::store_error()`,
where the Python reference raises from the mutating call (the
Rust send/receive paths return packets and statuses, not
errors). A relay stores a unicast packet only when its
transmission reached nobody (the transmit callback reports a
count, not which neighbors were reached, where the Python router
also stores when the destination itself was not reached). It has
never run on a phone; the evidence is the conformance-vector
suite, the node unit tests, and the simulated live exchange with
Python. The full-featured implementations remain the Python
reference (`rmp/`) and the Kotlin port (`android/core/`); this
crate is the portable Rust reference implementation (wire layer,
node, transports and persistence) for the frozen v1.0 spec — external peer review
of the spec is a post-v1.0 limit (SPEC section 14.4).
