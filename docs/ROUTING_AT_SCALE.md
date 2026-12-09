# Routing at scale — evaluation (v0.7)

## The question

Controlled flooding works for a neighborhood, but how much does it cost
as the mesh grows — and at what size does a routing protocol (BATMAN,
OLSR, Babel) become worth its complexity? This document answers with
measured numbers from the real protocol code, not with a model of it.
See `scripts/scale_sim.py` (`python scripts/scale_sim.py` reproduces
the table below) and `tests/test_scale.py`.

## Method

* **Topology:** nodes on a jittered grid (60 m spacing, ±15 m jitter)
  with a 100 m Wi-Fi Direct range, so each node has ~8 neighbors and
  the graph is always connected. The area grows with N, so the density
  stays constant — the honest way to scale a mesh.
* **Traffic:** 8 random source/destination pairs per run, 3 seeds per
  size, one short text each, through the real `Node` / `Router` /
  `SimulatedMedium` stack (signatures verified, deduplication, TTL 5).
* **Lossless Wi-Fi on purpose:** this measures routing overhead, not
  loss (loss is covered by the v0.4 tests).
* **The "oracle" column** is the shortest path (BFS) on the same
  topology: the lower bound any routing protocol could achieve. A real
  protocol also pays control traffic (hellos, route updates), which
  the oracle omits — so the oracle *understates* a real protocol's
  cost, and the gap below is the *maximum* saving routing could offer.

## Measured results

| nodes | degree | delivered | delivered ≤ TTL | tx / msg | tx / delivered | oracle hops | flood / oracle | bytes / delivered |
|------:|-------:|----------:|----------------:|---------:|---------------:|------------:|---------------:|------------------:|
| 10 | 4.5 | 24/24 | 100% | 9.0 | 9.0 | 1.6 | 5.5× | 4,716 B |
| 25 | 5.5 | 24/24 | 100% | 24.0 | 24.0 | 2.2 | 10.7× | 12,576 B |
| 50 | 6.1 | 19/24 | 100% | 44.1 | 46.0 | 2.7 | 17.3× | 24,081 B |
| 100 | 6.6 | 19/24 | 100% | 64.9 | 67.3 | 4.1 | 16.5× | 35,279 B |
| 200 | 6.9 | 7/24 | 100% | 78.7 | 84.7 | 3.4 | 24.6× | 44,365 B |

"tx" = radio transmissions of the packet (one per relay). "bytes" =
transmissions × packet size (~524 B as JSON over Wi-Fi). At N=200 only
7 of 24 random pairs were within 5 hops, so that row's oracle and ratio
averages cover those 7 short pairs only — the tx/msg column (78.7) is
the robust number there.

## Measured results: routed mode (v0.7 distance-vector)

Same method, same seeds — but nodes first beacon and exchange signed
route updates until every node routes to every other (`converge_routes`:
3 full advertisement rounds), and messages then travel by next hop
instead of flooding. "control" is the route-update frames sent while
converging (each frame is one transmission). Per-delivered averages
cover only runs that delivered at least one message; the within-TTL
rate is the aggregate (delivered within TTL / pairs within TTL) —
a seed whose pairs all lie beyond TTL 5 contributes nothing to either.

| nodes | degree | delivered | delivered ≤ TTL | tx / msg | tx / delivered | oracle hops | routed / oracle | bytes / delivered | control |
|------:|-------:|----------:|----------------:|---------:|---------------:|------------:|----------------:|------------------:|--------:|
| 10 | 4.4 | 24/24 | 100% | 1.7 | 1.67 | 1.67 | 1.00× | 932 B | 220 |
| 25 | 5.5 | 24/24 | 100% | 2.5 | 2.50 | 2.50 | 1.00× | 1,347 B | 1,419 |
| 50 | 6.1 | 19/24 | 100% | 3.2 | 2.55 | 2.55 | 1.00× | 1,383 B | 5,600 |
| 100 | 6.5 | 15/24 | 100% | 4.6 | 3.76 | 3.69 | 1.02× | 1,968 B | 22,450 |
| 200 | 6.9 | 6/24 | 86% (6/7) | 5.3 | 3.17 | 3.17 | 1.00× | 1,659 B | 92,987 |

## What the routed numbers mean

1. **Routed cost is the shortest path.** At 10, 25, 50 and 200 nodes
   the routed transmissions per delivered message equal the BFS
   oracle exactly (1.00×). Against flooding, airtime per delivered
   message falls 5–27× (932 B vs 4,716 B at 10 nodes; 1,659 B vs
   44,365 B at 200). Delivery within TTL is 100% at 10–100 nodes.
2. **Metrics settle over rounds, not at once.** At 100 nodes, seed 13
   delivered a message in 3.6 transmissions against a 3.4-hop oracle:
   one packet took a longer path because its route's metric had not
   settled to the shortest path after the 3 convergence rounds
   (a better path rides the periodic advertisement, not a triggered
   update — the damping tradeoff in SPEC section 4.7). At 200 nodes
   the same cause lost a message: seed 11 had one pair 4 hops apart
   whose route advertised 6 hops, so TTL 5 killed the packet before
   arrival (6/7 within TTL). A diagnostic on that seed showed how
   far metrics can sit from shortest after 3 rounds: routes of 12
   hops for an 8-hop destination, and 43 hops for a 9-hop one. An
   improvement propagates about one hop per periodic round, so 3
   rounds do not cover a ~20-hop diameter — convergence rounds
   should scale with the diameter, or metric improvements should
   trigger updates too (at the control-traffic cost measured in SPEC
   section 4.7). That is the next routing step, not a new bug: the
   protocol converges reachability in one triggered round, and only
   the metric refinement is slow.
3. **Convergence control traffic grows ~4× per doubling** (220 →
   1,419 → 5,600 → 22,450 → ~93,000 frames): each node advertises
   its whole table, so the cost is roughly quadratic in N. It is
   paid when the network forms (and refreshed periodically), not per
   message — but at 200 nodes it is ~93k frames before the first
   message, which is the next thing to reduce (e.g. advertising only
   changed entries, or a smaller table). The full `scripts/scale_sim.py`
   run was OOM-killed on a 6 GB VM at N=200 routed; the routed rows
   above were measured by running each (size, seed) as its own
   process instead, with the same code.

## Measured results: routed fragments over LoRa (v0.7)

Same method, same seeds — but the traffic is a 500-character text
over LoRa (676 bytes as CBOR in clear, 6 fragments; 7 when the pair
are direct neighbors and automatic E2EE applies), and the two modes
are flooded fragments vs routed fragments
(`scripts/measure_routed_fragments.py`). "frag/msg" is fragment
transmissions per delivered message; "oracle" is fragments × the
shortest path (one unicast per fragment per hop); "ack/msg" is ACK
transmissions per delivered message — ACKs now route back along the
fragments' return path in both modes (breadcrumbs, v0.7 — see
below).

| nodes | mode | delivered | frag / msg | oracle frag | frag / oracle | ack / msg |
|------:|------|----------:|-----------:|------------:|--------------:|----------:|
| 10 | flooded | 24/24 | 636.0 | 10.2 | 62.3× | 90.2 |
| 10 | routed | 24/24 | 10.2 | 10.2 | 1.00× | 10.2 |
| 25 | flooded | 24/24 | 2,414.3 | 13.8 | 174.5× | 128.9 |
| 25 | routed | 24/24 | 13.8 | 13.8 | 1.00× | 13.8 |
| 50 | flooded | 19/24 | 4,629.2 | 16.2 | 285.6× | 144.6 |
| 50 | routed | 19/24 | 16.2 | 16.2 | 1.00× | 16.2 |

Reading:

1. **Routed fragments cost the oracle exactly** (1.00× at every
   size): 6 fragments × the shortest path, no more. Against
   flooded fragments the saving is 62× at 10 nodes, 175× at 25 and
   286× at 50 — far larger than the 5–25× for short packets, because
   a flooded long text pays the neighborhood flood *per fragment*,
   and every node that reassembles it re-broadcasts all of them.
   (The table is one measured run. The flooded rows vary from run to
   run in cost — the flood's dynamics are probabilistic — while the
   routed rows are stable: 1.00× at every size in both runs measured.
   Delivery is now stable too: see point 3.)
2. **Routed ACKs cost the oracle too.** A routed long message now
   costs one transmission per ACK per hop — exactly the same as its
   fragments (10.2, 13.8 and 16.2 ACK transmissions per delivered
   message, equal to frag/msg at every size). The destination sends
   one ACK per fragment (5 partial + 1 complete), each travelling
   the return path by unicast, and the origin stops it instead of
   re-flooding it. The total cost of a routed long message
   (fragments + ACKs) is now 35.6× cheaper than flooded at 10 nodes,
   92.1× at 25 and 147.3× at 50 — against 2.5× and 5.2× when ACKs still
   flooded (213–525 ACK transmissions per routed message then).
   Breadcrumbs help the flooded mode too: its ACKs fell from
   287–790 per message to 90–145, because the ACK rides the reverse
   flood-tree path instead of flooding — the flood is still paid on
   the fragments, not on the ACKs.
3. **Delivery within TTL is now 100% in both modes.** At 50
   nodes both modes delivered 19/24 (the 5 misses are pairs 6–7
   hops apart, beyond TTL 5). The flooded mode no longer loses
   within-TTL pairs: 19/19 within TTL, in all 3 seeds — the
   TTL-mixing loss below is fixed (v0.8). Before the fix the flooded
   mode delivered 12/24 in one run and 15/24 in another: the same
   beyond-TTL pairs *plus* the within-TTL pairs that the flood lost.

## The finding the fragment measurement made: TTL mixing (fixed in v0.8)

While measuring routed fragments, the flooded mode lost within-TTL
messages it should have delivered — 2–3 of the 18 within-TTL pairs at
50 nodes, in two separate runs, with *different* pairs failing each
time. The cause is in how fragments and TTL interact:

* A packet's TTL is **not signed** (by design — a relay must be able
  to decrement it without the sender's private key; see SPEC section
  6.1). So a packet exists in several versions on the wire at once:
  the originator's TTL-5 version, a relay's TTL-4 version, and so on.
  The versions differ in exactly one byte (the TTL), so they
  fragment into nearly identical fragment sets — except the chunk
  that holds the TTL byte.
* A relay's reassembler collected fragments **by packet_id only**: it
  could not tell which version a fragment came from. In a flood, a node
  receives fragments of the same packet from several relays at once,
  and its reassembly mixed versions — the TTL chunk from one version,
  the rest from another.
* The reassembled packet was still *valid* (the signature does not
  cover the TTL), but its TTL was **whichever version supplied the
  TTL chunk** — arbitrary, not the hop count actually traveled. A
  diagnostic on the failing seed logged the same packet reassembled
  with TTLs from 0 to 5 at different nodes, and the same node
  reassembling it up to 6 times with different TTLs. A branch that
  reassembles a TTL-0 or TTL-1 mix dies early, and when every branch
  does, a message 4 hops away is lost.
* Which pairs failed was probabilistic: the TTL byte lands in a
  different fragment index depending on the packet bytes (encryption
  changes the ciphertext, which changes the split points), so the
  loss changed from run to run with identical seeds — 2–3 within-TTL
  pairs lost at N=50 in both runs measured, different pairs each
  time. Short (unfragmented) packets never hit this: their TTL is
  carried in the packet itself, one version per hop, and the router's
  best-TTL rule handles the copies (see the fixed bug above).

Routed fragments did not suffer it: each fragment travels one path,
so a relay only ever sees one version and the reassembled TTL is the
true hop count. The flood fallback (no route, or a dead next hop)
still could — it is the same flooded path.

**The fix (v0.8, fragment versioning):** each fragment now carries
the TTL of its packet version (CBOR key 8), and the reassembler
keeps one partial reassembly per (packet_id, TTL) — fragments of
different versions never mix, and the reassembled packet's TTL is
the true hop count. A relay that reassembles a version re-fragments
the forwarded packet with the decremented TTL, so the next hop's
fragments carry the next version; fragments without key 8 (older
implementations) still reassemble under their own version. Testing
the fix found a second half of the bug: with versions, the *lowest*
version usually completes first (it has the most copies in flight),
so the destination often reassembles the dead TTL-0 copy before any
live one — and remembering that completion as "already have it" made
every later live version look like a duplicate fragment, so the
message was never delivered. A TTL-0 completion is therefore not
remembered and not ACKed: the router drops it without remembering it
(like the v0.7 TTL-0 rule), so a later live version is still
accepted. Measured after the fix: flooded delivery within TTL 5 is
100% at 10, 25 and 50 nodes (19/19 within-TTL pairs at 50 nodes, in
all 3 seeds and across repeated runs). The price is flood traffic:
a node now forwards each version it completes, so flooded fragments
cost ~2.2× more than before the fix (636, 2,414 and 4,629
transmissions per delivered message at 10, 25 and 50 nodes, against
270, 1,013 and 2,118) and flooded ACKs ~2.4× more (90, 129 and 145,
against 29, 50 and 61). Routed fragments are unchanged — still
exactly the oracle — because a routed fragment travels one path, so
each relay sees one version. New tests: `tests/test_fragment.py`
(versioning, snapshot, dead-version poisoning) and
`tests/test_scale.py` (flooded fragments within TTL, N=50, all
seeds); Kotlin mirror in `FragmentTest.kt`, `MeshNodeTest.kt` and
`VectorsTest.kt`, with the vectors regenerated carrying key 8.
Python suite 223 → 231 tests, Kotlin `:core` 197 → 204, all passing.

## What the numbers mean

1. **Flooding costs the 5-hop neighborhood, not the whole network.**
   TTL 5 caps the flood: at N=200 a message costs ~79 transmissions,
   not ~200. The cost saturates with the size of the 5-hop ball, which
   is why tx/msg grows 9 → 79 while N grows 10 → 200. That is also why
   flooding "works" at this scale at all.
2. **TTL 5 caps reach, not just cost.** Overall delivery falls from
   24/24 to 7/24 as the mesh grows, because random pairs end up more
   than 5 hops apart. A neighborhood mesh that should span a kilometer
   needs either a larger TTL (which grows the flood) or real routing
   (which does not). Within TTL 5, delivery is 100% at every size.
3. **Flooding costs 5–25× the shortest path.** A routed message would
   need 2–4 transmissions; flooding needs 9–85, i.e. 4.7–44 kB of
   airtime per delivered short message over Wi-Fi. Over LoRa the same
   packet is ~175 B as CBOR, but the frame budget is far tighter
   (200 B frames, slow data rate) — so routing matters *more* on LoRa,
   not less.

## The bug the simulation found (fixed in this batch)

Before the fix, delivery within TTL was **not** 100% — it was 75% at
N=10 and 11–42% at larger sizes, and it changed from run to run with
identical seeds. The cause was first-copy-wins deduplication:

* In a flooding mesh a node can hear a packet **first via a long
  detour** (TTL already spent) and only later via the short path. The
  router remembered the dead copy (TTL 0) as "seen", so the live copy
  looked like a duplicate and was discarded — the packet was lost even
  1 hop from its source. Worse, a relay that first heard a low-TTL
  copy relayed a dead copy and then ignored the better one, so whole
  branches of the flood died early.

The fix (`rmp/router.py`, mirrored in the Kotlin `Router`):

* A copy that arrives with TTL 0 is dropped **without being
  remembered**, so a later live copy is still processed.
* The router remembers the **best (highest) TTL** seen per packet. A
  copy with more hops left than the best copy already processed is
  processed again (relayed further); a copy with as many or fewer is
  a duplicate. The application still receives each packet exactly
  once, and a better-TTL copy is not charged again against the
  origin's rate-limit budget (the origin already paid for the packet
  once).
* As a side effect of the same reorder, **invalid packets are no
  longer remembered either**: a forged or corrupted copy arriving
  first can no longer make the genuine copy look like a duplicate.

After the fix, delivery within TTL is 100% at every size, and the
simulation is deterministic (same seed, same numbers). New tests:
`tests/test_router.py` (TTL-0 poisoning, better-TTL re-relay,
invalid-copy poisoning) and `tests/test_scale.py` (determinism,
complete delivery within TTL, cost growing with N); the Kotlin port
has the same two router tests in `MeshNodeTest.kt`. Python suite
176 → 184 tests, Kotlin `:core` 162 → 164, all passing.

## The candidates

| | BATMAN | OLSR | Babel |
|---|---|---|---|
| Idea | Proactive, originator messages (OGMs); each node learns the best next hop from OGM counts / throughput (BATMAN V) | Proactive link-state; TC messages flooded via Multi-Point Relays; every node knows the full topology and runs Dijkstra | Proactive distance-vector; sequence numbers + feasibility condition keep it loop-free; ETX-like metric reflects link quality |
| Control traffic | OGMs flooded network-wide, periodically | TC messages flooded (via MPRs only), plus hellos | Hellos + route updates to direct neighbors only — no topology flood |
| Fit for RMP | Proven in community meshes; but batman-adv is layer 2 / kernel, a poor match for RMP's layer-3-ish packets and the Android app | Optimal paths, mature spec (RFC 7181); but MPR election + link-state database is the heaviest to implement and verify correctly | Designed for lossy wireless mesh; simplest loop-free distance-vector; metric fits LoRa/BLE links; small implementations exist (babeld, C) |
| Cost to build here | Medium-high (porting a layer-2 design into RMP's packet model) | High (link-state + MPR) | Low-medium (route table + signed neighbor updates) |

## Recommendation: a Babel-inspired distance-vector — decided and implemented

The Babel-inspired distance-vector was chosen on 2026-12-08
(BATMAN and OLSR set aside), and it is implemented in v0.7
(`rmp/routing.py`, `rmp/node.py`, `rmp/transports.py`; SPEC
section 4.7; Kotlin port in `Routing.kt` / `MeshNode.kt`).

Why Babel fits RMP best:

* **No topology flood.** Control traffic stays local (hellos and route
  updates to direct neighbors), which is exactly the traffic flooding
  wastes today. OLSR and BATMAN both flood control messages
  network-wide, repeating the problem routing is meant to solve.
* **Loop freedom from sequence numbers**, the same mechanism RMP
  already uses for beacons (strictly increasing counter) and
  rotations — no new trust primitive to design.
* **A metric that fits lossy links.** An ETX-like cost (based on
  observed delivery) suits LoRa/BLE far better than hop count, and
  RMP already measures per-link loss in its transports.
* **Smallest implementation to verify.** A route table plus signed
  neighbor updates reuses the v0.5 neighbor table and the signed-frame
  machinery; it ports to the Kotlin core the same way ACKs and
  rotations did.

What stays flooded by design: **SOS and broadcasts** (everyone must
hear them), and any unicast with **no known route** (flood as the
fallback, so a message still gets through while routes converge).
Fragmented packets over LoRa now route too (see the routed-fragments
section above), and the ACKs that answer them route back along the
fragments' return path (breadcrumbs — see the routed-ACKs section
below), with a flood fallback when the next hop is unreachable or no
breadcrumb exists.

What was implemented (SPEC section 4.7): a route table
(destination → next hop, sequence number, metric in Babel units:
256 per hop, infinity 65,535); signed route-update frames to
neighbors only (at most 2 entries per frame, 192 bytes, inside a
LoRa frame); forwarding by next hop instead of flooding, with a
flood fallback when no route exists or the next hop is unreachable;
damped triggered updates (new routes and retractions only — 5,600
control frames to converge at 50 nodes, seed 11, against 41,508
for advertising every improvement); retractions that only ever
concern the path through their sender; TTL still caps the hop count
at 5. The scale simulation measures the routed cost against the
same oracle — see the routed table below.

## Open items and limits

* **TTL still caps reach.** Routing fixes cost, not reach: pairs
  more than 5 hops apart are still undeliverable. A larger TTL (or
  no TTL for routed packets) is a separate decision — it trades
  reach against flood cost when a route is missing.
* **Metrics settle slowly at large N.** An improvement propagates
  about one hop per periodic round, so 3 convergence rounds leave
  routes far from shortest at 200 nodes (up to 43 hops for a 9-hop
  destination) and can cost a delivery within TTL. Convergence
  rounds should scale with the network diameter, or metric
  improvements should trigger updates too (trading control traffic
  for faster settling — see SPEC section 4.7).
* **Link quality is not measured yet.** Every link costs 256 today;
  an ETX-like metric (based on observed delivery) would suit
  LoRa/BLE far better than hop count, and RMP already measures
  per-link loss in its transports. That is the next routing step.
* **Routed ACKs: done (v0.7).** ACKs route back along the fragments'
  return path (breadcrumbs — see SPEC section 6.6): the destination
  unicasts each ACK to the neighbor that delivered the fragment, and
  each relay forwards it to the neighbor it first heard the packet
  from, with a flood fallback when the next hop is unreachable or no
  breadcrumb exists. A routed long message now costs one
  transmission per ACK per hop — the same as its fragments (10.2,
  13.8 and 16.2 ACK transmissions per delivered message at 10, 25
  and 50 nodes, equal to frag/msg at every size; see the
  routed-fragments table above). No frame-format change was needed
  after all: the earlier plan assumed the ACK frame would have to
  carry the originator, but the return path is already known to
  every node that relayed the fragments, so the breadcrumb carries
  it instead. The batch also fixed the origin re-flooding ACKs for
  its own best-effort packets — the origin now stops them, as SPEC
  section 6.6 always claimed.
* **Flooded fragments mix TTL versions (open bug).** Fragments of
  different TTL versions of the same packet mix in the reassembler,
  so the reassembled TTL is arbitrary and within-TTL messages are
  sometimes lost in a flood (2–3 of 18 within-TTL pairs at 50 nodes).
  Routed fragments avoid it (one path, one version). The fix is
  fragment versioning — carry the TTL in the fragment — see the
  finding above.
* Mobility and churn are not modeled (static grid, all nodes online).
  Babel's convergence under churn needs its own test.
* **Store staleness (corner case, known):** when a packet is stored
  for later delivery, the store keeps the first copy; a better-TTL
  copy arriving later does not replace it, so a retry may send the
  stale copy. Rare (needs store + better copy + destination
  reappearing) and harmless for delivery — the flood already
  delivered — but the stored copy should eventually be replaced by
  the best one.
