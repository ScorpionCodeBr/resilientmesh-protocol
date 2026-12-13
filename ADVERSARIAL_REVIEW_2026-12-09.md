# Adversarial Review — ResilientMesh Protocol (RMP) v0.8

- **Date:** 2026-12-09
- **Reviewer:** independent adversarial review (not the project authors)
- **Scope:** `~/workspace/mensageiro-mesh/` — Python reference core (`rmp/`, 6,791 lines),
  Kotlin `:core` port + Android app (`android/`), `docs/SPEC.md` (1,524 lines),
  `docs/ROUTING_AT_SCALE.md`, `docs/FIELD_TEST.md`, `SECURITY.md`, `ROADMAP.md`,
  `README.md`, `scripts/scale_sim.py`, `scripts/measure_routed_fragments.py`
- **Method:** read the code and the docs, traced the attack paths by hand,
  ran the Python test suite. No code was changed except this file. Nothing
  was pushed anywhere.
- **Tests run:** `.venv/bin/python -m pytest -q` → **244 passed in 22.50 s**
  (2026-12-09). The Kotlin suite was **not** re-run here; see Minor finding m2
  for why its claimed count cannot be trusted from the docs alone.
- **Author:** ScorpionCodeBr

## Verdict

RMP is a careful, unusually honest proof of concept whose documentation
admits most of its weaknesses — and that honesty is exactly what makes the
remaining gaps dangerous: the places where the docs claim a vulnerability is
*fixed* are where the fixes are incomplete, and the places where the docs
claim a measurement *proves* something are where the measurement does not
cover the real operating conditions. Two of the flagship v0.7 security fixes
(authenticated ACKs, per-origin rate limiting) fail against the attacker they
were built for once you look one hop away from the node that verifies. The
fragment layer — the only way a long message crosses LoRa at all — has no
authentication, and the code ACKs a reassembled packet as "complete" *before*
checking its signature, so one forged fragment silently kills a message while
telling the sender it arrived. The routing layer's steady-state control
traffic is O(N²) per 30-second round forever, which is physically impossible
on LoRa at any non-trivial scale: the protocol proves each frame fits a
200-byte LoRa frame but never budgets airtime, and the arithmetic shows the
design exceeds the 1% duty cycle by an order of magnitude or more. The
official channel — the feature a Civil Defense pilot would actually depend
on — is never enforced by the node itself. And nothing in the system has ever
run on a real phone: the Android app compiles, carries six unresolved
`VERIFY IN ANDROID STUDIO` markers, and its field test has never been run.
None of this means the project is worthless — the signature, routing-table
and retraction code is genuinely well written, and several attacks genuinely
fail — but as it stands RMP is a lab prototype whose security claims outrun
its code in at least five places, and it must not be presented as
emergency-ready, censorship-resistant, or field-tested until the Critical
findings below are fixed and measured on real radios.

---

## Critical findings

### C1. A forged fragment silently kills a message — and the sender is told it arrived

**Files:** `rmp/fragment.py` (`FragmentReassembler.add`), `rmp/node.py`
(`_handle_fragment`), `docs/SPEC.md` §6.5.

**Evidence.** Fragments carry no origin and no signature — only a CRC32
(`rmp/fragment.py`, module docstring: "Fragments carry no signature of
their own — each one carries only a CRC32, which catches accidental
corruption"). CRC32 is not a MAC: anyone who has seen one fragment of a
packet (packet_id, total, destination and TTL are all on the wire in the
clear) can craft a fragment with a valid CRC containing arbitrary bytes.

The reassembler is first-writer-wins, twice over:

- The first fragment seen for a `(packet_id, TTL)` version sets
  `partial.total`; a later fragment with a different total is ignored
  (`fragment.py`: `if fragment.total != partial.total: return None  #
  conflicting fragment count: ignore`). A forged first fragment with
  `total=128` makes that version uncompletable — the genuine 6 fragments
  can never finish it.
- A fragment whose index is already present is ignored (`if fragment.index
  in partial.chunks: return None  # duplicate fragment: harmless, ignore`).
  A forged fragment for index *i* that arrives before the genuine one wins
  the slot; the genuine fragment is then dropped as a "duplicate".

Either way the version completes (or stalls) with wrong bytes. And here is
the part the docs miss: the destination ACKs *before* it verifies. In
`Node._handle_fragment`, when a reassembly completes for a packet addressed
to this node with TTL > 0, the code calls `_remember_completed(...)` and
`_send_ack(...)` with a **full** bitmap, and only afterwards calls
`_handle_packet(packet, from_node)` — which is where the router verifies the
Ed25519 signature and drops the poisoned packet. So the attack sequence is:

1. Attacker injects one forged fragment (valid CRC, wrong bytes) for a
   packet in flight.
2. Destination reassembles wrong bytes, sends a complete ACK.
3. Sender stops retransmitting, believing delivery succeeded.
4. Destination's router rejects the signature and drops the message.

The sender reports success; the message never arrives; nobody is told.
The reliable-delivery path — the one feature that is supposed to give a
delivery guarantee — is the one this breaks, and it breaks it *silently*,
which is worse than a lost fragment (a lost fragment at least triggers a
retransmission).

**What the docs get wrong.** `fragment.py`'s docstring and SPEC §6.5 say a
tampered fragment "still cannot forge a message". That is true and beside
the point: the attacker does not need to forge a message. Denying a message
while faking its ACK is the whole job of the reliable path, and this attack
does exactly that, with one 200-byte frame. The docstring's other claim —
"a tampered TTL only moves a fragment to another version's partial, where it
can never complete a packet whose signature verifies — the worst case is a
wasted partial" — is also wrong in the same way: a forged fragment with the
*same* TTL as the genuine version does not get quarantined into another
partial; it wins a slot in the real one.

**Scope note.** The same first-writer-wins structure means 16 junk
first-fragments (the `DEFAULT_MAX_CONCURRENT = 16` cap, `fragment.py:137`)
fill the reassembler for 60 s (`DEFAULT_TIMEOUT_SECONDS = 60.0`), during
which every new long message is refused. The cap bounds memory, not
availability: 16 frames is all it costs to shut down long-message reception
on a node for a minute.

**Fix.** Never ACK, and never remember a completion, before the reassembled
packet's signature verifies. On verification failure, drop the poisoned
partial (not just the packet) so the sender's retransmission is not
swallowed as "duplicate", and let the bitmap re-request the missing indices.
Longer term, fragments need authentication that survives a relay — e.g. a
signed Merkle root over fragment hashes, or per-fragment signatures with a
smaller payload — because as long as any fragment is unauthenticated, any
single radio in range can deny any long message at will.

### C2. The v0.7 authenticated-ACK fix only works at the originator — relays still poison ACK dedup

**Files:** `rmp/node.py` (`_handle_ack`, `_remember_ack`), `rmp/ack.py`,
`docs/SPEC.md` §6.6 and §10 item 3.

**Evidence.** `_handle_ack` verifies an ACK only when the packet is one
this node itself originated (`if ack.packet_id in self._ack_tracker:
self._ack_tracker.record(ack)` — `AckTracker.record` checks the signature
against the destination's key). For every other ACK the code does:

```python
key = (ack.packet_id, ack.bitmap())
if key in self._seen_acks:
    return  # already forwarded this exact ACK
self._remember_ack(key)
```

with **no verification at all**, and then forwards it. The docstring admits
it: "ACKs for packets this node did not send cannot be verified here (the
destination is unknown to a relay), so they are forwarded as before — the
originator is the trust boundary."

The attack: `packet_id` is visible on the wire, and the "complete" bitmap
(all bits set for a known fragment count) is guessable. An attacker who sees
fragments in flight injects a forged "complete" ACK. Every relay it reaches
first remembers `(packet_id, complete-bitmap)` and forwards the forgery.
When the genuine complete ACK arrives later from the real destination, every
relay that saw the forgery drops it as a duplicate. The originator correctly
rejects the forgery — and then never receives the genuine ACK, because the
relays already ate it. After 3 attempts the sender gives up and reports
*failure* for a message that was actually delivered. The forgery wins the
race essentially always: the attacker can inject it the moment it sees the
first fragment, long before the destination has all fragments to ACK.

**What the docs get wrong.** SPEC §6.6 (and the v0.7 changelog) states:
"Verification happens before flood deduplication, so a forgery cannot block
the genuine ACK." That sentence is true only at the originator and false at
every relay on the path — and the path is where the ACK has to travel. The
demo scenario 8 that "proves" the fix forges an ACK *at the sender*; it
never tests a forgery injected mid-path. SPEC §10 item 3 compounds it: "a
flood of forged ACKs … can only delay delivery, never fake it". Delay that
ends in a false failure report after 3 attempts is not "only delay" — it is
a false negative on the one delivery signal the protocol offers, and in an
emergency a false "not delivered" is itself harmful (it triggers duplicate
SOS sends, wasted airtime, and distrust in the tool).

**Fix.** A relay cannot verify "is this ACK from the destination" without
knowing the destination — but it can know it: the ACK frame already carries
the signer's public key (`ack.py`, keys 6–7), and a relay that forwarded the
packet's fragments knows the packet's destination. Remember
`(packet_id → destination)` for relayed fragmented packets (bounded, like
the breadcrumb table) and, before remembering or forwarding an ACK, check
that the signer's key hashes to that destination. An ACK whose signer does
not match the remembered destination is dropped *without* touching
`_seen_acks`. That closes the relay hole with no frame-format change.

### C3. TTL is unsigned, and since v0.7 the "TTL inflation is harmless" justification is false

**Files:** `rmp/packet.py` (TTL outside the signature), `rmp/router.py`
(best-TTL re-relay), `docs/SPEC.md` §2, §4.1.

**Evidence.** The signature covers all content *except* TTL (SPEC §2 and
`SECURITY.md` both say so). SPEC §2 justifies this: inflating TTL "gives the
attacker no advantage" because each node retransmits a packet_id only once.
That was written for v0.1's first-copy-wins dedup. Since v0.7 the router
**re-processes a copy with more hops left** (the best-TTL rule — the fix for
the dead-copy bug documented in `docs/ROUTING_AT_SCALE.md`). Now a malicious
relay that resets TTL to 5 at every hop can carry a packet arbitrarily far
in 5-hop leaps, revive branches that already died, and turn a local
broadcast into a mesh-wide flood. One compromised or malicious node defeats
the entire TTL scoping mechanism — the only thing that bounds flood reach.

The same unsigned-TTL pattern exists in ACKs, rotation frames and
revocation frames: dedup limits each node to forwarding each once, but
reach is unbounded because every relay resets the hop budget.

**Fix.** Either sign the TTL (and give relays a way to prove the decrement
— e.g. each relay appends its own signature over `(packet_id, new TTL)`,
forming a verifiable chain), or drop the best-TTL re-relay and fix the
dead-copy bug differently (a TTL-0 copy is already not remembered, which is
most of the fix; the re-relay is an optimisation, not a necessity). What
cannot stand is the current combination: an unsigned hop budget plus a rule
that rewards a copy carrying a larger budget.

### C4. The routing control traffic cannot run on LoRa — the duty cycle makes it physically impossible

**Files:** `rmp/node.py` (`start_beaconing`, `_loop`, `advertise_routes`),
`docs/ROUTING_AT_SCALE.md`, `docs/SPEC.md` §4.7. No duty-cycle analysis
exists anywhere in the repo (grep for "duty" finds only BLE scanning).

**Evidence.** `Node.start_beaconing` runs a loop every 30 s
(`DEFAULT_BEACON_INTERVAL_S = 30.0`, `rmp/presence.py:92`) that sends a
beacon *and* calls `advertise_routes()` — which sends the **full route
table** (own route plus every known route, 2 entries per signed frame),
every round, forever, not just at network formation. The repo's own
measurements (`docs/ROUTING_AT_SCALE.md`) put convergence control traffic
at 220 / 1,419 / 5,600 / 22,450 / ~93,000 frames for 10 / 25 / 50 / 100 /
200 nodes, and the doc admits this is "paid when the network forms (and
refreshed periodically)". The periodic refresh is a full round every 30 s.

Now put that on LoRa. Standard time-on-air for a ~170–200 byte frame at
125 kHz bandwidth, coding rate 4/5, explicit header:

| Spreading factor | Airtime per frame | Beacons alone (120/hour) | vs 1% duty cycle (EU 868 MHz) |
|---|---|---|---|
| SF7 | ~0.27 s | ~32 s/hour ≈ 0.9% | just under — with zero room for anything else |
| SF12 | ~6 s | ~720 s/hour = 20% | **20× over the legal limit** |

Beacons alone already consume the whole budget at SF7 and exceed it 20-fold
at SF12 — and beacons are the *small* part. Route advertisements per node
per round are roughly the network total divided by N: ~22 frames at N=10,
~57 at N=25, ~112 at N=50, ~225 at N=100, ~465 at N=200. At SF7 that is
~6 / 15 / 30 / 60 / 125 seconds of airtime per node per 30-second round —
i.e. **100% duty cycle at N=50 and 4× more airtime than wall-clock time at
N=200**, before a single message is sent. At SF12 a single round's control
traffic would take minutes. Each route-update frame is also signed, so at
N=200 a node receives on the order of 800 signed frames per round from its
~8 neighbours — ~27 Ed25519 verifications per second, forever, on a phone
that is also supposed to be saving battery.

The design proves each frame *fits* a 200-byte LoRa frame. It never budgets
airtime per period. Fitting in a frame and being transmittable under the
duty cycle are different claims, and the second one fails at any scale the
project talks about. In practice this means: the routing layer as designed
only works on BLE/Wi-Fi, and "LoRa" in the project is really "short messages
between neighbours", not a routed LoRa mesh.

**Fix.** Make advertisements incremental (changed entries only, which the
triggered-update path already does — extend that discipline to the periodic
round), stretch the periodic interval by orders of magnitude on LoRa
(minutes, not 30 s), add a per-transport airtime/duty-cycle budget that the
node enforces, and publish the airtime arithmetic. Do not claim routed LoRa
operation until a LoRa-scale measurement exists.

### C5. The authenticated official channel is not enforced by the node

**Files:** `rmp/broadcast.py` (`is_authentic_official_broadcast`),
`rmp/node.py` (`_deliver`), `docs/SPEC.md` §9.

**Evidence.** `is_authentic_official_broadcast` is defined in
`rmp/broadcast.py:68` and is **never called anywhere in `rmp/` or in the
Kotlin `:core`** — only by tests. `Node._deliver` appends *every* BROADCAST
packet to the inbox, with no check of the `official` flag, the signature,
or the trust list. So in the Python reference implementation — the thing a
pilot would actually run — a forged "official" announcement from any key is
delivered exactly like a real one. SPEC §9's claim "a forged or tampered
announcement is discarded — and the tests prove it" is true of the helper
and false of the node: the tests prove the helper, not the system.

Two further gaps: trusted official keys are "configured out of band, e.g.
when installing the app" with no distribution, rotation-of-trust, or
revocation-distribution mechanism specified anywhere; and `_handle_rotation`
transfers official trust automatically to a rotated key — so a thief holding
a compromised official key can rotate it and *keep* official status, and the
network will follow.

**Fix.** Enforce the check in `Node._deliver` (or at the router, before
delivery): a BROADCAST marked `official` whose origin is not on the trust
list is dropped, by default, in the reference implementation — not left to
the app layer to remember. Specify how official keys are distributed and
revoked, and do not auto-transfer trust on rotation without an independent
confirmation path.

---

## Major findings

### M1. Restart = up to 90 seconds invisible and unroutable — at the worst possible moment

**Files:** `rmp/presence.py` (beacon counter restarts at 1),
`rmp/routing.py` (`own_seqno` restarts at 1; entries expire after 90 s),
`docs/SPEC.md` §4.4/§4.7.

Neighbours reject a restarted node's beacons until its old entry expires
(counter must strictly increase), and reject its route advertisements until
its old source-table entry expires (sequence number must increase). Both
expiries are 90 s. So every reboot, crash, battery death, or app restart
makes the node invisible and unroutable for up to a minute and a half.
Phones reboot, crash, and run out of battery in disasters — the exact
moment the protocol matters most. `SECURITY.md` documents the beacon half
as a "known limit" but the README's limitations do not mention the
consequence (a 90 s blackout after every restart), and nothing in the code
persists the counters: the fix is trivial (persist counter and `own_seqno`
to disk, resume above the last value) and its absence is a design miss, not
a hard problem.

### M2. Routing converges slowly and wrongly: metric refinement is one hop per 30 s round

**Files:** `docs/ROUTING_AT_SCALE.md`, `rmp/routing.py`, `docs/SPEC.md` §4.7.

The project's own measurements: after 3 rounds, routes of **12 hops for an
8-hop destination and 43 hops for a 9-hop one**; one 4-hop pair lost because
its route advertised 6 hops and TTL 5 killed it (N=200 routed delivery 6/7
within TTL). The doc is candid that "an improvement propagates about one hop
per periodic round, so 3 rounds do not cover a ~20-hop diameter" — which
means convergence takes diameter-many rounds, up to ~10 minutes for a
20-hop network, during which routes are wrong by factors, not percentages.
Reachability converges fast (one triggered round); *metric* convergence is
what is slow, and metric is what decides whether a packet lives or dies
under TTL 5. The README/ROADMAP claim "measured cost equals the shortest
path" is only true *after* convergence, and the convergence time is never
stated next to the claim. Convergence rounds should scale with the
diameter, or metric improvements should trigger updates too (the doc's own
suggestion, at the control-traffic cost measured in C4).

### M3. E2EE has no sender binding and no real forward secrecy for the recipient key

**Files:** `rmp/crypto.py` (`encrypt_for`, `decrypt`), `rmp/identity.py`
(`Identity.save`).

- `encrypt_for` uses HKDF with `salt=None` and **no AAD binding the
  ciphertext to sender, recipient, or packet_id** (`crypto.py:146-149`,
  `170-173`). The envelope is portable: an attacker can take someone
  else's ciphertext, wrap it in their own signed packet to the same
  recipient, and replay it indefinitely as a "new" message. ChaCha20-
  Poly1305 authenticates the ciphertext, but nothing binds it to *who
  sent it* or *which message it is*.
- The `crypto.py` docstring claims "even if a key leaks, earlier messages
  stay protected" (partial forward secrecy). That is false for the
  recipient's long-term X25519 key: its compromise decrypts **all** past
  messages ever sent to that recipient. Forward secrecy holds only for the
  sender's ephemeral side, if that, and the claim as written is wrong.
- `Identity.save` stores both private keys as **unencrypted PEM** (mode
  0600). A stolen phone is a stolen identity — and, by M3's second point, a
  stolen *recipient* key is a retroactive decryption of everything. The
  Android app does the same thing (`MeshService.loadOrCreateIdentity`:
  `identity.pem` in the app's private files dir, unencrypted; a corrupt file
  is silently replaced with a fresh identity, which is itself a data-loss
  and impersonation hazard — a user who loses their key file silently
  becomes a different person to the mesh).

**Fix.** Bind the envelope with AAD (sender node_id, recipient node_id,
packet_id, and a per-message salt), move to ephemeral X25519 keys per
message (or a ratchet) for real forward secrecy, and encrypt key material
at rest (OS keystore/keyring, or a passphrase-derived key — not a bare PEM).

### M4. The rate limiter's bounded table defeats its own block

**Files:** `rmp/limits.py`, `rmp/node.py` (`receive`).

When the 1,024-origin table fills, the oldest origin is evicted
**including its block** (`limits.py:159`: `self._blocked_until.pop(oldest,
None)`). So a Sybil flood can unblock a blocked identity simply by
churning new identities — the defence un-does itself under exactly the
attack it exists for. Sybil flooding is admitted as unstopped (README
limitation 4, SPEC §10 item 3), but the eviction-unblocks mechanism is a
concrete bug on top of the admitted gap: keep the block table separate from
the eviction-prone accounting table, or evict only unblocked origins.

Separately, only *validly signed* packets count toward the budget, so a
flood of invalid packets still costs one Ed25519 verification each — the
expensive operation is the un-metered one. And `Node.receive` runs a garbage
frame through up to ~6 decodes (`is_ack`, `is_beacon`, `is_route_update`,
`is_rotation`, `is_revocation`, `is_fragment`, then JSON parse) before
rejecting it, which is a cheap CPU-exhaustion path for any radio in range.

### M5. Store-and-forward gaps: no age check, first copy wins, unvalidated load

**Files:** `rmp/store.py`, `rmp/router.py`, `rmp/payment.py`.

- Stored packets carry **no age check at delivery**: a 23-hour-old SOS is
  delivered as if fresh, with no indication of staleness. In an emergency
  this is actively dangerous — an old "bridge is open" or "shelter at X"
  message delivered a day late can send people into danger.
- The store keeps the **first copy**, so a better-TTL copy never replaces
  it (documented as a corner case in the code, but the consequence —
  store-and-forward can only ever forward the worst copy it saw — is not
  in the docs).
- `store._load` loads JSON entries without validation, so a corrupted store
  file can crash `pending_for` via `Packet.from_dict`. `PaymentQueue._load`
  likewise loads intents **without verifying signatures** — a tampered queue
  file is trusted on load.

**Fix.** Attach an age/TTL-at-delivery check (deliver with an explicit
"stale" flag, or refuse delivery past a staleness bound for SOS/official
messages), replace stored copies with better-TTL ones, and validate +
verify on load.

### M6. Android: compiles, never run; six unverified API markers; a documented deadlock

**Files:** `android/app/src/main/java/br/dev/scorpioncode/rmp/...`,
`android/BUILD.md`, `docs/FIELD_TEST.md`, `android/core/src/main/kotlin/.../MeshNode.kt`,
`docs/SPEC.md` §6.7.

- The app has **never run on a real phone**. `:app:assembleDebug`
  succeeded 2026-12-08 (signed debug APK, 3,241,309 bytes), but
  `docs/FIELD_TEST.md` — the 8-test script covering discovery, multi-hop,
  screen-off operation, Wi-Fi Direct at 80 m and overnight battery — has
  an empty results table. Every radio, permission, background-execution
  and battery claim is therefore unverified.
- Six `VERIFY IN ANDROID STUDIO` markers remain in the code (BLE
  `sendResponse` / `notifyCharacteristicChanged` / `writeCharacteristic`
  signatures, Wi-Fi Direct `EXTRA_WIFI_P2P_INFO` and `WifiP2pConfig` on
  API 34, and whether the foreground service also needs `dataSync`).
  `FIELD_TEST.md` lists "all 6 items resolved" as a precondition — they
  are not resolved.
- SPEC §6.7 documents a **deadlock** in the Kotlin port: `receive` holds
  the node's lock while processing a frame, including relaying — "two nodes
  relaying to each other on two threads could deadlock on each other's
  lock". A known deadlock in the message path of an emergency messenger is
  not a footnote; it is a ship-blocker.
- On Android the transports do not report who sent a frame
  (`RmpTransport.startWithSender` not implemented), so **ACKs still flood
  there** — the v0.7 routed-ACKs win does not exist on the only platform
  that matters.
- The Kotlin `PacketStore` is **in-memory only** (BUILD.md): on Android a
  restart loses the entire store-and-forward queue — the feature that is
  supposed to bridge connectivity gaps dies exactly when the phone
  restarts (see also M1).
- `Battery.md`'s 8-scenario table is entirely unmeasured; the foreground
  service type, BLE scan throttling in background, Wi-Fi Direct group-owner
  behaviour with the screen off, and Doze/App Standby interactions are all
  unknown. The service is `START_STICKY`, which restarts it after a kill —
  but a restart re-runs M1's 90 s blackout, and on Android 14+ a killed
  foreground service is not guaranteed a prompt restart.

### M7. The scale simulation measures the wrong world

**Files:** `scripts/scale_sim.py`, `docs/ROUTING_AT_SCALE.md`.

The sim is lossless Wi-Fi Direct on a static jittered grid (60 m spacing,
±15 m jitter, ~8 neighbours per node, constant density), `loss_rate=0.0`,
no collisions, no hidden-terminal, no interference, no airtime model, no
mobility, no churn. That is a reasonable way to measure *routing overhead in
isolation* — and the doc says so — but the headline numbers are then quoted
without the qualifier. Two consequences:

- "Delivery within TTL 5 is 100%" conditions on pairs that are within TTL
  reach. **Overall delivery at N=200 is 7/24 (29%)** — most random pairs are
  more than 5 hops apart. TTL 5 caps reach at ~5 hops (~300–500 m on
  Wi-Fi/BLE), which the README does not state plainly.
- The full N=200 routed run was **OOM-killed on a 6 GB VM** and the rows
  were measured by running each (size, seed) as a separate process. A
  measurement harness that cannot hold the network it claims to evaluate is
  itself a scale finding.

**Fix.** Add loss, collisions, mobility/churn, and an airtime model; report
overall delivery next to within-TTL delivery; state the TTL-5 reach cap in
the README.

### M8. A malicious neighbour can blackhole traffic — and nothing detects it

**Files:** `rmp/routing.py`, `rmp/node.py`, `docs/SPEC.md` §10 item 2.

Route updates are authenticated only to the *neighbour that sent them*, not
to the route's origin: there is no signed proof that the origin advertised
that metric (SPEC §10 admits this). A malicious neighbour advertises a
false low-cost route, attracts traffic, and silently drops it. Flooding is
the fallback when a route is missing or the next hop is unreachable — but
the route is *not* missing, it is a lie, so the fallback never triggers.
There is no detection of, or punishment for, nodes that drop packets (SPEC
§10 item 2 admits this too). Since v0.7, distance-vector routing makes this
strictly worse than v0.1 flooding: in v0.1 a blackhole had to be on every
path; in v0.7 one liar next to the sender captures the traffic. Packets stay
end-to-end signed, so the liar can delay or drop a message but never forge
or read one — which is the right consolation, but "cannot forge" is cold
comfort when the message never arrives.

### M9. Key management: the rotation race, revocation with no completeness, and no distribution story

**Files:** `rmp/rotation.py`, `rmp/node.py` (`_handle_rotation`),
`docs/SPEC.md` §4.6, §10 item 8.

- A thief holding a stolen key can **rotate it before the owner revokes
  it** — the race is decided by arrival order (admitted in SPEC §10 item
  8 and ROADMAP). There is no "revoke first, ask later" mechanism and no
  way for a node to know a rotation is contested.
- A node that **missed the revocation frame keeps accepting the revoked
  key** until the frame reaches it — and revocation frames are flooded with
  TTL 5, so "until it reaches it" can be "never" for a distant or
  partitioned node. There is no revocation completeness, no re-broadcast,
  no expiry on trust in a key.
- Official keys rotate with automatic trust transfer (see C5).
- There is **no key distribution mechanism** for distant nodes (beacons are
  one hop; E2EE to a node three hops away still needs out-of-band exchange)
  and no recovery story for device loss other than revocation — which
  requires the key itself or an official key.
- The honest summary: rotation and revocation exist as *frames*, not as a
  *system*. The lifecycle (issue → distribute → rotate → revoke →
  recover) has a gap at every step except "rotate".

### M10. The censorship/emergency claim overreaches: this resists infrastructure loss, not an active adversary

**Files:** `docs/SPEC.md` §10, `docs/CRISIS_MESH_INTEROPERABILITY.md`,
`SECURITY.md`.

The docs are admirably honest that there is no anonymity (origin,
destination, time and size travel in the clear) and no metadata privacy.
What they do not say plainly is what an active adversary can therefore do
with a handful of radios:

- **Identify** every participant from beacons (signed, with a readable
  name) and traffic metadata — who talks to whom, when, how much.
- **Deny** any long message with one forged fragment (C1), suppress any
  reliable delivery with one forged ACK (C2), and flood any neighbourhood
  into uselessness with Sybil identities (M4) or invalid packets (one
  Ed25519 verification each, un-metered).
- **Capture** traffic with a false route (M8) and **kill** a region's
  official announcements by drowning them (admitted in SPEC §10 item 7)
  or by forging them in the reference node (C5).
- **Persist** through restarts: the 90 s blackout (M1) is per restart, and
  an adversary that can crash or reboot phones (or just wait for batteries
  to die) gets a rolling blackout for free.

A system that survives a cut cable is not the same as a system that resists
a state actor. The correct claim is narrower and still valuable: RMP keeps
working without infrastructure *against a passive observer and accidents*.
Against an active, resourced adversary it currently delays delivery by
minutes and degrades gracefully into silence. The crisis-interoperability
pitch should be reworded to match that, and any claim about resisting a
shutdown or a censor should be removed until C1, C2, C3, M4 and M8 are
fixed — because a censor with a radio can do all five of those things at
once.

---

## Minor findings

### m1. `SECURITY.md` is stale and contradicts the code

Header says v0.5. Item 2 says ACKs are "unsigned by design (a signed ACK
would not fit a 200-byte LoRa frame)" and item 3 says there is "no rate
limiting, proof of work, or reputation" — both were fixed in v0.7 (signed
ACKs, ~153 bytes; per-origin rate limiting). A security policy that
describes two versions ago is worse than no policy: a reader who trusts it
will design around threats that no longer exist and miss the ones that do
(C1, C2). Update it to v0.8 and make the changelog the trigger for
re-reviewing it.

### m2. Test-count drift across the docs

Python: SPEC §11 says "184 tests"; the suite now has **244** (verified by
running it). Kotlin `:core`: the docs say 126 (SPEC §6.7), 128 (BUILD.md
header), 164, 190, 194, 197 (BUILD.md, "verified 2026-12-09"), 204 (SPEC
v0.8 changelog) and 216 (README) — six different numbers for the same suite.
None of these is necessarily wrong (they are snapshots from different
versions), but a project whose own test counts disagree across its docs by
70% is not tracking its verification state, and a reviewer cannot tell from
the docs what is actually tested. Pin the counts to a single source of truth
and regenerate them on release.

### m3. README overclaims, twice

- "Measured cost equals the shortest path" — only after convergence (M2);
  during convergence routes are wrong by up to ~5×.
- TTL 5's reach cap (~5 hops, ~300–500 m on Wi-Fi/BLE) is never stated
  plainly; a reader has to derive it from the 7/24 overall-delivery row.

### m4. TCP conflation: a distant origin is recorded as a direct neighbour

`Node._on_tcp_receive` passes `from_node=packet.origin`, so a packet that
arrived over TCP from a distant origin is recorded as a direct neighbour and
triggers `retry_pending`. The code/SPEC call it an acknowledged heuristic
(§6.4); it is still a correctness bug in the neighbour table, and on a real
deployment (TCP over Wi-Fi Direct is the Android transport's framing) it
will corrupt presence, routing and the breadcrumb table.

### m5. Payment intent expiry is wall-clock and payer-chosen

`rmp/payment.py` `verify` uses `time.time()` for expiry and the payer
chooses `expires_at` — they can set it decades out. That is their own
choice, not a bug, but combined with no balance check and no double-spend
prevention (both admitted) it means an intent is a signed IOU with no
enforcement at any layer. The docs say this; keep it that way and do not let
the README's "offline payments" phrasing drift toward "offline payments
work".

### m6. Kotlin port approximations that the docs underplay

A transport is treated as "LoRa-like" when `maxPayloadBytes <= 200`
(a heuristic, not a measurement); "reached" for store-and-forward is
approximated as the known direct neighbours when a transport accepts a
frame; route-update broadcasts deliberately do not broadcast under the lock
(a workaround for the M6 deadlock, not a fix). Each is documented in
`MeshNode.kt`; none is in the README's limitations.

### m7. The v0.8 fragment-versioning fix made flooding ~2.2× more expensive

Flooded fragments now cost 636 / 2,414 / 4,629 transmissions per delivered
500-character text at 10 / 25 / 50 nodes (against 271 / 1,059 / 2,042
before), and flooded ACKs ~2.4× more (SPEC §13 v0.8). The fix was correct
and necessary — but the cost is a real regression in the mode that every
node without a route uses, and the mitigation the docs suggest (a
hold-before-forwarding timer that forwards only the best version) is still
open. Also still open from v0.8: a relay that already completed a packet
cannot forward a lone retransmitted fragment.

### m8. Beacons prove a signature, not a person or a place

Documented in SPEC §10 item 11, but the UI shows the self-declared beacon
name as if it were an identity — anyone can call themselves "Civil Defense"
in a beacon, and a beacon can be re-broadcast by a third node to fake
proximity. Presence must never be rendered as location or identity in the
app, and the field test should include a spoofed-name case.

### m9. `docs/ROUTING_AT_SCALE.md` still lists a fixed bug as open

"Open items" still contains "Flooded fragments mix TTL versions (open
bug)" although v0.8 claims the fix. Small, but it is the third stale-doc
instance in this review (with m1 and m2) — the docs are drifting from the
code faster than the changelog is keeping up.

---

## False or overstated claims (summary)

| Claim (where) | Why it fails |
|---|---|
| "A forged ACK is dropped before it is even remembered, so it cannot poison the flood deduplication" (`rmp/ack.py`, SPEC §6.6) | True only at the originator; at every relay the forgery *is* remembered first and the genuine ACK is dropped (C2). |
| "A tampered fragment still cannot forge a message" (`rmp/fragment.py`, SPEC §6.5) | True; irrelevant. It can deny the message and fake its ACK (C1). |
| "Measured cost equals the shortest path" (README, ROADMAP) | Only after convergence; during convergence routes are wrong by up to ~5× (M2). |
| "Even if a key leaks, earlier messages stay protected" (`rmp/crypto.py` docstring) | False for the recipient's long-term X25519 key — its compromise decrypts all past messages (M3). |
| "A forged announcement is discarded" (SPEC §9, README) | Only if the app calls the helper; the reference node never does (C5). |
| "Delivery within TTL 5 is 100%" (ROADMAP, ROUTING_AT_SCALE) | Conditions on reachable pairs; overall delivery is 29% at N=200 (M7). |
| "Inflating TTL gives the attacker no advantage" (SPEC §2) | Stale since v0.7: the best-TTL re-relay rewards inflated TTL (C3). |
| "ACKs are unsigned by design … no rate limiting" (`SECURITY.md`) | Fixed in v0.7; the policy describes v0.5 (m1). |
| "A flood of forged ACKs can only delay delivery, never fake it" (SPEC §10 item 3) | It produces a false failure report for a delivered message (C2). |
| "Resists censorship / emergency-ready" (project framing) | Resists infrastructure loss; an active adversary with a radio can deny, capture and spoof at will (M10). |

---

## Attacks that succeed

1. **Fragment poisoning (C1).** One forged fragment (valid CRC, arbitrary
   bytes) per message: wins a reassembly slot or sets `total=128`, the
   destination ACKs "complete" before signature verification, the sender
   stops, the message is dropped. Cost: one 200-byte frame. Works against
   flooded and routed fragments alike.
2. **ACK forgery at relays (C2).** One forged "complete" ACK injected
   mid-path: remembered and forwarded by every relay, genuine ACK dropped
   as duplicate, sender reports failure for a delivered message.
3. **TTL reset (C3).** A malicious relay resets TTL to 5 at every hop:
   unbounded flood reach from a single node.
4. **Sybil flood (M4).** Fake identities are free; each gets its own
   30/minute budget, and churning identities evicts blocks. The mesh
   drowns in valid traffic.
5. **Invalid-packet CPU flood (M4).** Each invalid packet costs one
   Ed25519 verification, un-metered, plus up to ~6 decode attempts.
6. **Blackhole by false route (M8).** A malicious neighbour advertises a
   low-cost route, attracts traffic, drops it. No detection, no fallback
   (the route is not "missing").
7. **Official-announcement forgery in the reference node (C5).** Any key,
   any announcement — delivered to the inbox, because the node never
   checks.
8. **Identity theft by file theft (M3).** Unencrypted PEM on disk (Python
   and Android). Steal the file, be the node — including retroactive
   decryption of everything sent to it.
9. **Reassembly exhaustion (C1, scope note).** 16 junk first-fragments shut
   down long-message reception on a node for 60 s.
10. **Restart blackout (M1).** Not an attack, but an adversary that can
    crash/reboot phones — or just wait for batteries — gets a rolling
    90 s blackout per node for free.
11. **Stale-message delivery (M5).** A day-old SOS is delivered as if
    fresh; there is no age check anywhere in the delivery path.

## Attacks that fail (and why)

- **Forging a packet signature.** Ed25519 is verified in `Router.handle`
  before delivery or relay, and `node_id` is the SHA-256 of the public key,
  so the origin cannot be spoofed without the private key. This is the one
  load-bearing check in the system, and it is correctly placed.
- **Impersonating a neighbour in route updates.** `RouteUpdate.verify`
  requires the signer pubkey to hash to the sender node_id, and updates are
  accepted only from current presence-table neighbours. A liar can lie
  about *metrics* (M8) but cannot pretend to be a different neighbour.
- **Replaying a beacon.** The strictly increasing counter rejects replays —
  except after a restart, when the counter resets (M1), which is the hole.
- **Forging an ACK *at the originator*.** `AckTracker.record` verifies the
  signature against the destination's key. The fix works where it is
  applied; it is the relays that are unprotected (C2).
- **A retraction killing an unrelated route.** Guarded correctly:
  `RouteTable.update` applies a retraction only when the route's next hop
  is the sender. The routing code's feasibility condition, source table and
  retraction scoping are all implemented as documented — the routing
  *table* is sound; it is the *inputs* (unsigned TTL, unauthenticated
  metrics) that are not.
- **Forging an official announcement, if the app checks.** The helper
  `is_authentic_official_broadcast` is correct; it is the wiring that is
  missing (C5).
- **Double-spending an offline payment intent undetected.** Fails in the
  sense the docs intend: the signature proves who promised what, so fraud
  leaves cryptographic proof. It "succeeds" as fraud in the moment (the
  money is promised twice) and is only caught at settlement — which the
  docs state honestly.

---

## What must change before the thesis is credible

In priority order. Items 1–4 are ship-blockers for any security or
emergency claim; items 5–8 are ship-blockers for any field claim; the rest
are required before the project calls itself a standard.

1. **Authenticate the fragment layer, or at minimum verify-then-ACK.**
   Never ACK or remember a completion before the reassembled signature
   verifies; on failure drop the poisoned partial so retransmission is not
   swallowed. Longer term, fragments need authentication (signed Merkle
   root over fragment hashes, or per-fragment signatures).
2. **Close the relay ACK hole.** Remember `(packet_id → destination)` for
   relayed fragmented packets and verify an ACK's signer against that
   destination before remembering or forwarding it. Re-run demo scenario 8
   with the forgery injected *mid-path*, not at the sender.
3. **Fix the TTL.** Sign it, chain it per hop, or drop the best-TTL
   re-relay. The current combination (unsigned budget + a rule that rewards
   a larger budget) is unbounded.
4. **Budget LoRa airtime.** Incremental advertisements, a much longer
   periodic interval on LoRa, a per-transport duty-cycle budget enforced by
   the node, and a published airtime analysis. No routed-LoRa claim until a
   LoRa-scale measurement exists.
5. **Enforce the official channel in the node.** Check in `_deliver` by
   default; specify official-key distribution and revocation; do not
   auto-transfer trust on rotation.
6. **Fix E2EE binding and forward secrecy.** AAD binding sender/recipient/
   packet, ephemeral keys or a ratchet, encrypted key material at rest.
7. **Persist restart state.** Beacon counter and `own_seqno` on disk;
   resume above the last value. The 90 s blackout should not exist.
8. **Run the field test on real phones.** Resolve the six `VERIFY IN
   ANDROID STUDIO` items, fix the Kotlin lock deadlock, implement
   sender reporting so ACKs route on Android, persist the Kotlin store.
   Nothing about the app is a fact until `docs/FIELD_TEST.md` has results.
9. **Fix the rate limiter.** Separate the block table from the evictable
   accounting table; meter invalid packets (per-neighbour budgets, cheap
   pre-filter before the Ed25519 verification, bounded decode attempts).
10. **Close the key-lifecycle gaps.** A contested-rotation mechanism, a
    revocation re-broadcast/completeness story, and a key-distribution story
    for distant nodes. Rotation and revocation as frames are not a system.
11. **Add staleness to delivery.** Age-check stored packets at delivery,
    flag or refuse stale SOS/official messages, validate and verify on load.
12. **Fix the measurement story.** Loss, collisions, mobility, churn and an
    airtime model in the simulator; report overall delivery next to
    within-TTL delivery; state the TTL-5 reach cap in the README.
13. **Fix the docs.** Bring `SECURITY.md` to v0.8, pin test counts to a
    single source of truth, remove the stale "open bug" entry, and downgrade
    the censorship framing to what the system actually does: survive
    infrastructure loss against a passive observer.
14. **Get an outside review of the cryptography and the routing.** The
    v1.0 roadmap already promises peer review; the Critical findings above
    are exactly the kind of thing that review is for, and it should happen
    before a Civil Defense pilot, not after.

---

## Resumo em português

O protocolo é um protótipo cuidadoso e honesto — e é justamente essa
honestidade que torna os problemas restantes perigosos: onde a documentação
diz que uma vulnerabilidade foi *corrigida*, a correção está incompleta; onde
diz que uma medição *prova* algo, a medição não cobre as condições reais.

Os cinco problemas críticos: (1) fragmentos não têm autenticação — um único
fragmento forjado mata a mensagem e o remetente recebe um ACK de "entregue",
porque o destino confirma antes de verificar a assinatura; (2) a correção
dos ACKs autenticados só funciona no remetente — nos repetidores, um ACK
forjado é lembrado primeiro e o ACK verdadeiro é descartado como duplicata;
(3) o TTL não é assinado e, desde a v0.7, a regra de reenvio premia TTL
inflado — um nó malicioso pode inundar a rede inteira; (4) o tráfego de
controle do roteamento é O(N²) a cada 30 segundos para sempre, o que é
fisicamente impossível no LoRa — só os beacons já estouram o ciclo de
trabalho de 1% em SF12 por 20 vezes; (5) o canal oficial autenticado nunca
é verificado pelo nó — qualquer anúncio forjado chega à caixa de entrada.

Também são graves: 90 segundos de invisibilidade após cada reinício,
convergência de rotas lenta e errada por minutos, criptografia sem vínculo
com remetente/destinatário e sem sigilo futuro real para a chave do
destinatário, chaves privadas em PEM sem criptografia, e um aplicativo
Android que compila mas nunca rodou num telefone real — com seis itens
`VERIFY IN ANDROID STUDIO` pendentes e um deadlock documentado.

O que funciona de verdade: a verificação da assinatura Ed25519, a tabela de
rotas e as retratações, e a rejeição de ACK forjado no remetente. Mas, como
está, o projeto é um protótipo de laboratório — não está pronto para ser
apresentado como resistente à censura, pronto para emergências ou testado em
campo. Antes disso, é preciso corrigir os cinco itens críticos, medir o
consumo de rádio de verdade e rodar o teste de campo em telefones reais.
