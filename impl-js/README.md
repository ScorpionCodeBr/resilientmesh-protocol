# RMP in JavaScript — third implementation (wire layer, node, routing, transports, persistence)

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

## Quickstart (two nodes, in memory)

Save this as `quickstart.mjs` in the repository root (the import path
is relative to the root) and run `node quickstart.mjs`:

```js
import { MeshNode, linkNodes } from "./impl-js/node.mjs";

const ana = new MeshNode({ name: "Ana" });
const bia = new MeshNode({ name: "Bia" });
linkNodes(ana, bia);
ana.sendBeacon(); bia.sendBeacon();   // discover + learn E2EE keys
ana.sendText(bia.nodeId, "hello");    // encrypted automatically
console.log(bia.inbox.at(-1).text); // "hello"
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
  The TTL is authenticated by a hash chain: the signed
  `packet_id` is the sixth truncated-SHA-256 step of a random
  originator seed, each copy carries the unsigned `ttl_proof`
  for its TTL (JSON field, CBOR key 10, 16 bytes), and
  `verify()` requires the signature and the proof — a relay
  spends a hop by advancing the proof (`packet.forwarded()`),
  and no copy can claim more hops than its proof authenticates.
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
  With `identityPath` (or an `Identity` object from
  `identity.mjs`, the Python Node's shape) the identity persists
  in the reference's file format — two PKCS#8 PEM blocks, mode
  0600, atomic temp+rename save — generated and saved on first
  run, loaded on restart, and re-saved by `rotateIdentity()` so
  the file always names the current address. A corrupt identity
  file throws instead of silently minting a new `nodeId`. A file
  written by Python loads here and vice versa.
- Transport is the caller's: set `node.transmit = (frame) => count`
  to broadcast one frame to the neighbors in range (return how many
  it reached, or `false`/`0` for nobody), set
  `node.transmitTo = (frame, nodeId) => count` when the transport
  can address one named neighbor (routed unicast and routed ACKs
  send through it; without it, both flood), and feed received
  frames to `node.receive(frame, fromNode)` — `fromNode` naming
  the neighbor that delivered the frame when the transport knows
  it (the emulated medium and `linkNodes()` do), which is what
  ACK breadcrumbs record; without it, ACKs flood. `receive`
  returns the Python router's status
  vocabulary (`delivered`, `relayed`, `stored`, `duplicate`,
  `invalid`, `dropped`, `rate_limited`, plus
  `beacon`/`stale-timestamp`/`fragment`/`route-update`).
  `linkNodes(a, b)` wires
  nodes together in-memory for tests.
- Signed presence beacons with strictly increasing counters:
  replayed, forged, far-future (over 300 s ahead) or stale
  (over 300 s old, `stale-timestamp`) beacons are rejected,
  changing nothing — no neighbor entry, no rate-limiter clock
  advance — and neighbors (with their X25519 keys) expire after
  90 s of silence, the table
  is capped at 256, and beacons are never relayed. A restarted
  node's beacon (lower counter, newer signed timestamp) is
  accepted with a fresh reception window, and a beacon arriving
  less than 500 ms after the last *accepted* beacon from the same
  node is dropped before verification, with only accepted beacons
  advancing that clock (SPEC section 4.4; the `minBeaconGapMs`
  constructor option tunes or disables the gap).
- `sendText` encrypts end to end (X25519 ephemeral + HKDF-SHA256 +
  ChaCha20-Poly1305, the Python envelope) when the recipient's key
  is known from its beacon or passed explicitly, and sends readable
  signed text otherwise; `sendSos` broadcasts (optional
  latitude/longitude ride along); `sendLocation` sends coordinates
  to one node. Received packets signed more than 300 s in the
  future are `invalid` before deduplication, neighbor noting,
  store, relay or inbox (exactly +300 s is accepted; old packets
  still deliver — store-and-forward); a copy whose `ttl_proof`
  does not authenticate its TTL is likewise `invalid` before
  deduplication, neighbor noting, store, relay, inbox or the
  rate budget, and is not remembered. Packets are otherwise
  signature-checked, deduplicated by (origin, packet_id) with the
  better-TTL re-relay rule — the table holds 10,000 pairs by
  default, past which the oldest is forgotten; the
  `maxSeenPackets` constructor option raises or shrinks it —
  rate-limited per origin (30/minute
  by default; `rateLimitPackets`/`rateLimitWindowMs`/
  `rateLimitBlockMs`/`rateLimitMaxTrackedOrigins` constructor
  options tune the budget, window, block and tracked-origins
  cap, validated as in `rmp/limits.py`),
  delivered to a capped inbox (readable text exposed, decrypted
  when addressed to this node), and relayed flooded with the TTL
  decremented by one and the proof advanced. TTL is the maximum
  number of transmissions: a TTL-1 copy still delivers locally
  when it is addressed to this node or broadcast, but it is never
  relayed or stored — an onward hop would leave TTL 0, which
  nobody delivers — so a TTL-1 unicast for someone else returns
  `dropped` and a TTL-1 broadcast returns `delivered`, both
  remembered at their best TTL so a later better-TTL copy still
  relays. A TTL-0 copy is dropped unremembered so a later live
  copy still arrives — the Python router's semantics.
- A global control-frame emission budget caps the
  attacker-triggerable control frames — generated ACKs (partial,
  complete, reset), forwarded ACKs, forwarded
  rotation/revocation announcements, and relay repair fragments
  — at 256 per 60 s sliding
  window by default (one max-size fragmented packet legitimately
  draws up to 128 partial ACKs, so 256 is two max packets per
  minute, ~4.3/s); the `controlFrameBudget`/
  `controlFrameWindowMs` constructor options tune it. Own
  originated rotation/revocation, beacons, route updates and
  other packets/fragments are not covered, and one logical frame
  counts once even when a unicast falls back to flooding. A
  budget-suppressed emission leaves no state blocking a retry:
  the partial-ACK tracking is not updated, a forwarded ACK is
  not remembered as seen, and a rotation/revocation is still
  applied locally but not marked seen, so a duplicate copy
  after the window advances forwards it then.
- Store-and-forward (`store.mjs`, mirroring `rmp/store.py`): a
  send or relay that reaches nobody is queued and retried by
  `retryPending()`, when a new neighbor's beacon arrives, and on
  the beacon round for known neighbors; each attempt is counted
  before transmitting, a higher-TTL copy replaces the stored one
  keeping its stored-at time and attempt count, a stored relay
  copy with at most one hop left (only a legacy or hand-edited
  store can hold one) is removed on retry without transmitting
  and never reported as sent — an own TTL-1 packet still sends
  at TTL 1 — entries expire
  after 24 h, and the queue holds 500 packets, oldest evicted
  first (counted in `pendingDropped`). With `storePath` (or a
  `PacketStore` object) the queue persists in the reference's
  JSON format — keyed by `origin:packet_id`, each entry
  `{destination, packet, stored_at, attempts}`, atomic
  temp+rename saves, corrupt file starts empty, legacy bare-id
  keys rekeyed from the stored packet — so a store file written
  by Python loads here, retries and delivers, and one written
  here loads in Python. Without paths, identity and queue live
  in memory. Received fragments are reassembled before routing,
  under the reassembly DoS limits (16 simultaneous incomplete
  reassemblies, 1,000,000 bytes held, 60 s incomplete lifetime
  by default; `reassemblyMaxConcurrent`/
  `reassemblyMaxTotalBytes`/`reassemblyTimeoutMs` constructor
  options shrink them for a small-memory deployment).
- Fragmentation and reliable delivery (SPEC sections 6.5-6.6):
  with `maxFrameBytes` set (200 for a LoRa-sized frame) an oversized
  packet fragments on send and on relay; the destination answers
  fragments addressed to it with signed bitmap ACKs — partial while
  incomplete (only when the bitmap changes), complete only after
  the reassembled packet verifies and is delivered, an
  empty-bitmap reset when verification or delivery fails, and a
  full ACK for a late duplicate fragment whose chunk hashes match
  the completed packet. `sendTextReliable` (async) resends only the
  unconfirmed fragments for up to 3 attempts — unless partials
  union to cover every index with no complete ACK (a lost reset),
  when the stale confirmations are cleared and every fragment is
  retransmitted inside the same budget — then gives up with a
  result and stores the packet; completion needs a single complete
  ACK from the destination's key, never a union of partials, and a
  forged ACK cannot fake delivery or poison a relay's flood
  Reliable sends tracked at once are capped at 64 by default
  (past the cap the oldest tracked send is evicted); the
  `maxTrackedPackets` constructor option raises or shrinks it.
  deduplication (per-signer and signed-total dedup, signature checked first).
  ACKs route back along the fragments' return path (breadcrumbs,
  mirroring `rmp/node.py`): the destination sends each ACK
  (partial, complete, reset, late-duplicate full) directly to the
  neighbor that delivered the triggering fragment, and each relay
  forwards it to the neighbor that delivered the completing
  fragment of its first verified reassembly of that packet —
  recorded only then, never from a lone unauthenticated fragment,
  so a forged fragment cannot plant the return path at an
  attacker. The table is bounded (256 entries, first verified
  completion wins, keyed by packet_id + destination); no
  breadcrumb, an unknown delivering neighbor, a broadcast-only
  transport or a directed send that reaches nobody falls back to
  flooding, and the origin stops ACKs for packets it sent. All of
  it is exercised in simulation — a flooded A–B–C long message
  draws one directed ACK transmission per hop and no flood —
  never on a radio. A fragment lost downstream of a relay is
  repaired by that relay, with no wire-format change: it keeps a
  bounded cache of the verified unicast packets it relayed (32
  entries, 512,000 encoded bytes, 120 s, oldest evicted first,
  no constructor options), records what the destination's signed
  ACKs say is missing — a complete ACK clears the evidence, an
  empty-bitmap reset marks every index missing — and when a
  genuine copy of a missing fragment arrives again, the sender's
  resend that alone could never reassemble there, re-emits that
  fragment's downstream twin built from the cached verified
  packet (routed to the next hop when a route is known, flood
  fallback otherwise), at most four repairs per fragment, each
  charged to the control-frame budget. No signed evidence, no
  repair, so duplicate flood copies are never amplified, and a
  forged chunk draws nothing and evicts nothing. Honest limits:
  recovery needs a signed partial or reset ACK to have reached
  the relay and the resend to arrive while the entry lives; if
  every downstream fragment was lost no ACK exists and nothing
  fires, destination partials expire after 60 s, a replayed
  genuine fragment plus a stale partial ACK can draw capped,
  budget-charged re-emissions of genuine fragments, and
  broadcasts get no cache. Exercised in simulation on a
  sender–relay–destination line with one fragment dropped only
  on the relay's downstream transmission.
- Distance-vector routing (SPEC section 4.7, `routing.mjs`),
  mirroring `rmp/routing.py` and the Python node's wiring: a route
  table (one route per destination: next hop, sequence number,
  metric; one perfect hop costs 256, infinity is 65,535) with
  Babel's feasibility condition, the same-neighbor refresh
  re-costing exception, a capped source table (1,024 destinations,
  oldest retraction-only entry evicted), and 90 s route expiry.
  The full table is advertised signed to direct neighbors in
  frames of at most 2 entries (192 bytes, LoRa-sized) on the
  beacon schedule (`startBeaconing()` beacons, advertises and
  retries queued packets each round; `advertiseRoutes()` sends one
  round on demand); an update counts only from a presence-table
  neighbor with a valid signature — a stranger's, a forged one, or
  a revoked advertiser's is ignored — and triggered updates carry
  only NEW routes and retractions (damped, as in the reference).
  A lost neighbor drops its routes and retracts them once; a
  retraction only removes a route whose next hop is its sender.
  Link cost is ETX-like from the beacon-reception ratio over the
  last 16 expected beacons (`linkQuality()`), capped at 4,096, so
  a lossy direct link can cost more than a clean two-hop path. A
  unicast packet — or each fragment of one — with a known route
  goes directed to the next hop; a failed directed send falls
  back to flooding with the packet's remaining TTL and proof
  unchanged (the chain cannot be rewound, so hops spent toward
  a dead next hop stay spent). The destination follows the rotation
  chain, rotation moves the table to the new address, and
  revocation (announced or local) drops routes via the dead node
  silently. All of it is exercised in simulation — the emulated
  medium's delivery records prove a routed send takes the
  next-hop path and a bystander hears nothing — never on a radio.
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
  rotations/revocations/contact keys). A packet built for a
  retired alias is confirmed on completion or reset only, signed
  with the current key and never with partial ACKs, and a sender
  who knows the recorded rotation chain accepts an ACK from any
  key in it; a sender who never learned the rotation gets
  delivery without confirmation — there is no re-announcement
  mechanism, by decision, and the alias dies at restart.

## Transports (`transport.mjs`)

SPEC section 6, mirroring `rmp/transports.py` and the Rust
transport, kept honestly apart:

- `SimulatedMedium` is an **emulation**: the same profiles
  (Wi-Fi Direct / BLE / LoRa / loopback), positions, range, size
  cap, online/offline, per-pair loss and delivery records
  (`pathFor` reconstructs a packet's path). `attach(node, BLE, x, y)`
  wires a node's transmit callbacks to the medium — broadcast,
  plus directed `transmitTo` for routed unicast and ACKs, with
  deliveries naming the sending neighbor to the receiver and the
  frame's packet id riding into the delivery records — a send
  nobody can hear queues in store-and-forward and retries when a
  neighbor
  appears, and the registration follows the node across key
  rotation. The seeded draw reproduces a JavaScript run, not a
  Python or Rust one. No radio is touched.
- `LoopbackTcpTransport` / `TcpNodeLink` are **real** TCP on
  127.0.0.1 with the Python framing (4-byte big-endian length +
  frame, one connection per send), the same caps as Rust
  (1,000,000-byte frames, 64 connections, 5 s stall timeout,
  30 s absolute frame deadline against drip-feeding),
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
complete ACKs Python verifies and which come back directed to
the delivering neighbor, not flooded; the frame-capped JS node
fragments a long text back for Python to reassemble), route
tables converging both ways (Python advertisements teach the JS
node,
its advertisements and triggered updates teach the Python nodes
their routes to each other via it, and routed unicast goes
directed to the next hop — a bystander on the sender's medium
hears nothing, where a flood would reach it), and real loopback
TCP both ways (beacons and encrypted texts over sockets, no
frame handed between processes), and persistence files both ways
(a Python-written identity PEM and store JSON load in the JS
node, whose retry delivers the queued packet to Python; a
JS-written identity and store — attempt count included — load in
Python and deliver). The frame-handing exchange is
simulation and the TCP exchange is same-computer sockets —
neither is a radio or field test.

## What it does not do

Honest limits: no radio (the medium is emulated, TCP is
loopback only); a broadcast-only transport
(no `transmitTo` — the loopback-TCP link included, as in the
Python reference) floods unicast and ACKs even with a route or
breadcrumb known, and a frame whose delivering neighbor is
unknown (loopback TCP cannot name it) floods its ACK, though
advertisements still cross and the table is learned. Persistence
covers identity and the store-and-forward queue only, and only
when paths are given: inbox, neighbors, route table,
seen/dedup ids and the rotation/revocation registry live in
memory (as in the Python reference), so a restarted node
relearns them and a revocation must be heard again; the files
assume one writer at a time, no locking. The
full-featured implementations remain the Python reference (`rmp/`)
and the Kotlin port (`android/core/`), and the portable Rust reference implementation is `impl-rs/`
(SPEC section 14).
