# Crisis Mesh Interoperability Proposal — OmniMesh

**Status:** Draft. Based on a draft shared by the
idealizer on 2026-12-09. No provider or product is named in this document
on purpose: crisis communication must be judged as a neutral capability,
not as an accusation against, or an endorsement of, any single operator.

**One-line idea:** Use the installed base of the largest messaging
platforms — billions of phones that people already carry, trust, and know
how to use — to create the largest decentralized emergency communication
network in the world.

## Executive objective

Guarantee basic communication in two situations where ordinary networks
fail:

1. **Infrastructure collapse** — natural disasters that take down cell
   towers, fiber, and power.
2. **Network shutdowns and selective blocking** — when connectivity is
   cut or filtered on purpose.

The network must work when the internet does not, and it must not depend
on any single operator, server, or government.

## 1. The four pillars

### 1.1 Integrated mesh (short-range radios)

Messaging apps operate offline-first in an emergency. Short text messages
and geolocation hop from device to device over Bluetooth Low Energy (BLE)
and Wi-Fi Direct until they reach the recipient or a node with internet
access.

- Only short, essential payloads at first: text, location, SOS.
- Every phone acts as a relay, not only as an endpoint.
- Store-and-forward: a node that cannot deliver now holds the packet and
  delivers it when the destination returns or a route appears.

### 1.2 Cross-app bridging inside one provider ecosystem

Break the silos between apps from the same provider. If a user tries to
send an emergency message in one app and the network is down, the packet
may use another app from the same provider, installed on a nearby user's
phone, as a bridge to retransmit it.

This is a density argument, not a feature argument: mesh only works when
enough nearby devices participate. Reusing every app a provider already
has installed multiplies the effective density without asking anyone to
install something new.

One constraint that has to be stated, not assumed: apps on the same phone
are sandboxed from each other and cannot relay for each other on their
own. Bridging only works if the provider builds a shared mesh layer or
service that its apps can all use, or if the operating system provides
one. Without that shared layer, pillar 1.2 is a wish, not a design.

### 1.3 Open protocol (Open API)

A published, open protocol that lets third-party messaging apps and
decentralized protocols connect to the same mesh.

Crisis communication cannot be a monopoly. Interoperability maximizes the
chance that a distress message reaches its destination, whichever app the
sender and the receiver happen to use.

Pillars 1.2 and 1.3 fit together only on one condition: the cross-app
bridge must speak the open protocol underneath. If the bridge is a closed,
provider-only channel, it boosts density inside one ecosystem and blocks
interoperability outside it. The bridge is a density booster; the open
protocol is the rule that keeps it from becoming a new silo.

### 1.4 Built-in, dynamic censorship circumvention

Native obfuscated routing that resists deep packet inspection (DPI) and
selective blocking of addresses and traffic patterns.

**Deliberate reframing — read this before adopting pillar 1.4 as written
in the original draft.** The original draft proposed this capability in
partnership with the infrastructure and intelligence resources of one
specific democratic government. This document does **not** adopt that
framing, for three reasons:

1. **Trust.** A crisis network that is publicly tied to one government's
   intelligence resources will be treated by other governments — and by
   many users — as a foreign tool, not as neutral infrastructure. That
   invites blocking, not adoption.
2. **Safety of users.** If a regime believes the mesh is a channel of a
   foreign intelligence service, people caught relaying messages face a
   worse threat model, not a better one.
3. **Verifiability.** A privileged, closed partner cannot be audited the
   way an open transport can. Users cannot verify that there is no
   backdoor, no selective logging, and no kill switch.

The requirement, restated neutrally:

- Obfuscation and censorship circumvention must be a **pluggable,
  open, independently auditable transport**, with no privileged
  government partner, no backdoor, and no central list of exit nodes
  controlled by one party.
- Any public circumvention infrastructure that supports it must be
  operated transparently, with published funding, published node
  policy, and independent security review.
- The mesh must still work locally with **no** exit at all: local
  delivery is the core guarantee; an exit to the outside internet is a
  bonus, not a dependency.
- Obfuscation has a size budget. RMP short packets fit a 200-byte frame
  at ~175 bytes; any obfuscation layer that pushes them over that budget
  breaks the long-range path. The transport must be measured against
  that budget, not assumed to be free.

## 2. Why it matters for people

### 2.1 Resilience in natural disasters

Physical infrastructure — fiber and cell antennas — is vulnerable. In
severe earthquakes, the draft cites failures affecting a large share of
telecommunications; treat that figure as an illustrative claim from the
draft, not as a verified measurement in this document.

A mesh turns the population itself into rescue infrastructure:

- Rescue teams can locate victims, including people under rubble, from
  last-known location and SOS broadcasts.
- One node with a backhaul — for example, a satellite internet link —
  gives the whole connected mesh a route out to the outside world.
  Only one gateway is needed for the mesh to reach the internet.

### 2.2 A tool against shutdowns

In a network shutdown, the first weapon is silence: people cannot
organize, share information, or show the outside world what is
happening.

- **Local-network effect:** a large mesh lets people keep organizing
  and sharing information locally, even with no internet at all.
- **Breaking selective filtering:** with obfuscated routing, blocking
  specific addresses stops working as a censorship method, because
  there is no single address or server to block.

## 3. How this maps to the ResilientMesh Protocol (RMP)

This proposal does not replace RMP. It is a deployment argument for it:
RMP is the neutral, open protocol a large platform could adopt, instead
of each platform inventing its own closed mesh.

| Pillar | RMP status (v0.7, local) | Gap / what changes |
|---|---|---|
| 1.1 Integrated mesh (BLE / Wi-Fi Direct) | **Already covered in design and in part in code.** Android app (Kotlin) has real BLE and Wi-Fi Direct transports; Python reference simulates them. Compact CBOR packets (~175 bytes) fit a 200-byte frame; long texts travel as fragments with bitmap-ACK retransmission; Babel-inspired distance-vector routing sends unicast to the next hop instead of flooding. Signed packets, end-to-end encryption, store-and-forward. Python suite: 223 tests passing (verified 2026-12-09). | Phones in the field have no long-range radio in this design; range is short-hop only. The Android app builds but was never installed or run on a phone — field testing is still the next step (see `FIELD_TEST.md`). **Missing, and not to be assumed:** gateway discovery. RMP has no way for a node to advertise "I have internet backhaul" and no route-to-internet, so the "one gateway serves the whole mesh" claim in §2.1 is a goal, not a capability in the code today. |
| 1.2 Cross-app bridging | **New.** RMP has no cross-app bridge: it is one protocol, one app. | This is the main addition from this proposal. It is a design goal, not code yet. It needs operating-system background relay, battery budget, and permission handling that RMP has not solved. Do not promise it until those are measured. |
| 1.3 Open protocol | **Already core.** MIT license, published spec (`SPEC.md`), open packet format, no central server. | The direction is reversed on purpose: the proposal should ask large platforms to adopt a neutral open protocol (RMP), not ask everyone else to join a protocol owned by one provider. |
| 1.4 Censorship circumvention | **Partial, reframed.** RMP has end-to-end encryption, signed packets, and an authenticated official broadcast channel. It has no obfuscation transport yet. | Research item only, under the neutral requirements in §1.4. No closed partner, no backdoor, independently auditable. |

## 4. What RMP already proves — and what it does not

**Proved in this repo (local, tested):**

- Multi-hop delivery A → B → C, SOS broadcast, store-and-forward.
- Fragmentation and reliable reassembly over a lossy 200-byte frame.
- Signed presence beacons, automatic encryption to a discovered
  neighbor, key rotation and revocation.
- Routed unicast at the shortest-path cost in simulation (10–200 nodes),
  within TTL 5: delivery 100% up to 100 nodes, 6 of 7 pairs at 200 nodes
  (a 6-hop route was killed by TTL 5). Routing fixes cost, not reach.

**Not proved — do not claim it in any proposal:**

- No delivery guarantee for small packets and broadcasts (no ACK).
- No protection against a malicious node that drops packets; routing
  can be lied about by a malicious neighbor (see `SPEC.md` §10).
- No offline payment settlement — only a signed intent, for later
  online settlement.
- No real-world radio measurement: the Python transports are simulated;
  the Android radios are real code that has never run on hardware here.
- No censorship-circumvention transport exists in RMP yet.

An emergency protocol that exaggerates is dangerous. Keep the honest
limitations in any version of this proposal that leaves this repo.

## 5. Risks to handle before this is sent anywhere

1. **Battery and background limits.** Relaying in the background drains
   battery, and mobile operating systems restrict background radio use.
   A mesh that kills the phone in hours is worse than no mesh.
2. **Spam, flooding, and Sybil nodes.** An open relay invites abuse.
   RMP v0.7 has per-origin rate limiting and signed ACKs; a flood of
   invalid packets and a Sybil flood are still not stopped.
3. **Trust and neutrality.** Naming providers as targets, or tying the
   network to one government, turns a humanitarian proposal into a
   geopolitical one. Keep it provider-neutral and government-neutral.
4. **False expectations.** "One gateway serves the whole mesh" is true
   for short text; it is not true for voice, video, or bulk data over
   short-range radios.
5. **Official broadcast abuse.** An authenticated official channel is
   powerful in a disaster and dangerous if its keys are misused. Key
   custody for that channel is a governance decision, not a code
   decision.

## 6. Suggested next steps

1. Keep this document in the repo as the neutral version of the
   proposal; keep the original draft, with provider names, out of the
   repo.
2. Add cross-app bridging as a roadmap design item (not a code promise)
   in `ROADMAP.md`, once the idealizer approves.
3. Decide the channel separately: a public feature-request tracker, an
   in-app feedback form, or a standards discussion are different
   routes with different odds, and a large consumer platform has no
   public tracker equivalent to a developer issue tracker.
4. Do not upload or send anything from this document until the
   idealizer approves the exact text and channel.
5. The no-provider-names rule was extended to the whole repo on
   2026-12-09 (idealizer's decision): the main readme, the Portuguese
   readme, and the roadmap were rewritten in neutral terms in the same
   local batch as this document — 9 named mentions removed in total,
   verified clean by search. Nothing in this batch has been uploaded.

---

*When the networks go down, solidarity and technology must stay standing.*
