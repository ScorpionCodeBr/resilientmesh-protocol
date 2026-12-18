# ResilientMesh Protocol (RMP)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Stars](https://img.shields.io/github/stars/ScorpionCodeBr/resilientmesh-protocol?style=social)](https://github.com/ScorpionCodeBr/resilientmesh-protocol/stargazers)

**When the cell towers go down, your phone should still be able to call for help.** RMP is an open, decentralized hybrid mesh protocol (Wi-Fi/Bluetooth/LoRa) that turns everyday devices into an emergency messaging network — no carriers, no servers, no internet required.

> **Status — v1.0, frozen spec (Dec/2026).** The protocol core
> exists and works: signed packets, multi-hop routing,
> store-and-forward, end-to-end encryption, authenticated official
> channel, and signed payment intent — plus the compact CBOR encoding:
> a short message is now ~175 bytes instead of ~515, so it fits a
> 200-byte LoRa frame, and long messages cross it as fragments (a
> 500-character text travels in 6 fragments; see below) — and since
> v0.4, lost fragments are retransmitted: the receiver ACKs the
> fragments it holds (bitmap ACK) and the sender resends only the
> missing ones, so a 500-character text over lossy LoRa (10% frame
> loss) arrives 10 times out of 10, against 6 out of 10 without
> retransmission — and since v0.5, nodes discover each other with
> signed presence beacons and the first message to a discovered
> neighbor is encrypted automatically, with no manual key exchange —
> and since v0.7, keys can rotate and be revoked with signed
> announcements (197/175 bytes, still inside a LoRa frame), and
> unicast packets route directly to their next hop instead of
> flooding (Babel-inspired distance-vector — measured cost equals
> the shortest path).
> Since v0.6 there is also an **Android app** (Kotlin) with real BLE
> and Wi-Fi Direct transports and a one-screen UI — the APK now
> **builds here**, but it has **never been installed or run on a
> phone**: the Kotlin core is verified (416 tests, byte-identical
> wire format with Python). See
> [`android/BUILD.md`](android/BUILD.md) and
> [`docs/FIELD_TEST.md`](docs/FIELD_TEST.md). The radio transports in
> the Python reference (BLE and LoRa) are **simulated**; the only real
> transport there is TCP over localhost. Read the
> [honest limitations](#-honest-limitations) before using it — an
> emergency protocol that exaggerates is dangerous.

🇧🇷 Versão em português: [README.pt-BR.md](README.pt-BR.md)

## What RMP is — and what it is not

| ✅ It is | ❌ It is not |
|---|---|
| An open protocol spec + a working Python reference implementation, plus an Android app (Kotlin) with real BLE and Wi-Fi Direct — **the APK builds here, but it was never installed or run on a phone** | A finished app you can install and trust in an emergency (the Android app is v0.6, unverified on hardware) |
| Signed, multi-hop emergency messaging that works without internet | A replacement for the internet, or a guarantee every message arrives (only fragmented unicast over LoRa is retransmitted — see below) |
| A signed, queued *intent* to pay, for later online settlement | A payment system — no offline double-spend prevention, no settlement |
| A starting point for co-founders, researchers, and field testers | Production-ready infrastructure for life-or-death use — see [SECURITY.md](SECURITY.md) |

---

## 📌 Overview

In natural disaster scenarios, traditional telecommunications infrastructure (cellular networks and the internet) is often the first to collapse, isolating communities and making immediate rescue and vital economic operations impossible.

The **ResilientMesh Protocol (RMP)** is born with the mission of turning everyday devices — such as smartphones, wearables, notebooks, and smart TVs — into dynamic nodes of an autonomous, decentralized, and sovereign communication network. The main goal is to ensure information keeps flowing and saving lives, even under a total connectivity blackout.

This is an **open-source** project focused on the specification, architecture, and implementation of an open-source network- and application-layer protocol.

---

## 🚀 How to run

You need a terminal, git, Python 3.11+ and internet for the first
`pip install` (on Windows, replace `.venv/bin/` with
`.venv\Scripts\`, and `python3` is usually `python` or `py`).
There is no installable phone app yet — what runs today is this
developer quickstart on a computer (see the status block above):

```bash
git clone https://github.com/ScorpionCodeBr/resilientmesh-protocol.git
cd resilientmesh-protocol
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/demo_mesh.py   # demo first: ~3 s, 11 scenarios
.venv/bin/python -m pytest -q -rs       # optional, for developers:
                                        # full suite, expect several
                                        # minutes (longer on the first
                                        # run, while Rust/Kotlin interop
                                        # harnesses build)
```

Skips in the pytest summary are expected when optional toolchains
are missing (Node.js, Cargo, or a JDK 17 / Gradle route for the
Kotlin interop tests); `-rs` prints the reason for each skip. A
skipped interop suite means that language pair was **not** verified
on your machine — it is not a pass.

The demo shows 3 nodes in a line (A — B — C), where **A cannot reach C
directly**: the message reaches C by passing through B (multi-hop), the SOS
reaches everyone, and an offline node receives the stored message when it comes back.

<details>
<summary>Example output (excerpt — the real demo runs 11 scenarios)</summary>

```
Topology: A (0 m) --- B (60 m) --- C (120 m) | Wi-Fi range: 100 m
A does NOT reach C directly. The message must go through B.

[1] A sends text to C (multi-hop)
    path taken: A -> B -> A -> C
    Did C receive it? YES — text: Hi C, this is A — I got here via B!
    Did B relay to C? YES | Did A deliver directly to C? NO (correct — out of range)

[2] A sends SOS as broadcast
    Did B receive it? YES | Did C receive it? YES

[3] C goes offline; A sends text to C; B stores it; C comes back
    C offline — did B store the packet? YES
    Did C receive it while offline? NO (correct)
    C is back — B resent 1 stored packet(s)
    Did C receive it after returning? YES

RESULT: ALL SCENARIOS PASSED
```

(The `A -> B -> A -> C` path is controlled flooding: A hears its own packet
relayed back by B and discards the duplicate. What matters is that C
received it and A never delivered to C directly.)
</details>

Two nodes talking over TCP on this same computer (two terminals,
both opened in the cloned folder — terminal 2 must `cd` there too):

```bash
# terminal 1
.venv/bin/python -m rmp.cli keygen --out ana.pem --name Ana
.venv/bin/python -m rmp.cli node --identity ana.pem --name Ana --port 9001 --peer 127.0.0.1:9002
# terminal 2
.venv/bin/python -m rmp.cli keygen --out bia.pem --name Bia
.venv/bin/python -m rmp.cli node --identity bia.pem --name Bia --port 9002 --peer 127.0.0.1:9001
```

Discovery is asymmetric at first: each node beacons immediately at
start, then every 30 s. Ana started first, so her first beacon went
nowhere (Bia was not listening yet); Bia's first beacon reaches Ana
at once, so Ana sees Bia within seconds — but Bia may not see Ana
in `/peers` for up to 30 s, until Ana's next beacon. That is the
timer, not a failure.

In Ana's terminal:

```
rmp> /peers
  <bia's full node_id> Bia link 100%
rmp> /msg Bia hello from Ana
(message to <bia's first 8 id chars>... sent to 1 known neighbor(s) — delivery not confirmed yet; also queued for retry)
rmp> /sos need help at the shelter
(SOS sent to 1 known neighbor(s) — delivery not confirmed yet; also queued for retry)
rmp> /help
rmp> /quit
```

In Bia's terminal the messages arrive on their own (the text is
decrypted for display — it traveled end-to-end encrypted, because
Ana learned Bia's key from her beacon):

```
[TEXT from <ana's first 8 id chars>] hello from Ana
rmp>
[SOS from <ana's first 8 id chars>] need help at the shelter
rmp> /inbox
  [TEXT] from <ana's first 8 id chars>: hello from Ana
  [SOS] from <ana's first 8 id chars>: need help at the shelter
rmp> /quit
```

"Sent to N known neighbor(s) — delivery not confirmed yet" means
the packet went out to the neighbors this node knows; these sends
have no ACK, so delivery is not proven. "Also queued for retry"
on the first message is normal over TCP: a beacon alone does not
prove the destination is reachable (SPEC section 6.4), so the
packet is transmitted **and** kept in store-and-forward until the
destination is proven reachable. "Queued for retry" with no
"sent to" means nobody known was reached and the packet is only
stored, retried when a neighbor appears. `/msg` also accepts a
unique `node_id` prefix. The queue is bounded by count and by
bytes (500 packets and 8,000,000 encoded JSON packet bytes, oldest
discarded first, no per-origin quota — SPEC section 4.3), and a
queue file that cannot be written (a full disk, say) never crashes
a send or a receive: the packet stays queued in memory, the CLI
warns "queued in memory only" at once, and a restart before the
next successful save would lose it. `keygen` refuses to overwrite an existing
identity file (use `--force` only to really replace it).

Other implementations have their own quickstarts:
[JavaScript](impl-js/README.md#quickstart-two-nodes-in-memory),
[Rust](impl-rs/README.md#quickstart), and
[Kotlin (`:core`)](android/core/README.md#quickstart).

---

## 🏛️ Architecture

```
rmp/            Python reference implementation
  packet.py      packet format, signing, serialization (JSON + CBOR)
  codec.py       compact CBOR encoding — the packet in ~175 bytes, fits LoRa
  fragment.py    fragmentation with reassembly — long packets over LoRa
  ack.py         bitmap ACK + retransmission of lost fragments (v0.4)
  presence.py    signed presence beacons + neighbor table + automatic E2EE (v0.5)
  crypto.py      Ed25519 (signing) + X25519/ChaCha20-Poly1305 (E2EE)
  identity.py    node keys; node_id = SHA-256 of the public key
  router.py      controlled flooding (dedup by id + TTL + store-and-forward + per-origin rate limiting + rotation aliases, v0.7)
  routing.py     Babel-inspired distance-vector routing (v0.7) — route table, signed route-update frames
  limits.py      per-node rate limiting with temporary block (v0.7) — DoS defense
  rotation.py    key rotation and revocation (v0.7) — signed announcements, registry
  store.py       queue of stored packets for later delivery
  node.py        the node: brings it all together (application API)
  transports.py  profiles, simulated medium (Wi-Fi/BLE/LoRa) and real TCP
  payment.py     SIGNED payment intent (queue for future settlement)
  broadcast.py   authenticated official channel (e.g. Civil Defense)
  cli.py         command line (keygen, demo, node)

android/        Android app (1.0.0) — Kotlin, real radios; the APK
                builds here (see android/BUILD.md), but it was never
                installed or run on a phone
  core/          pure-Kotlin port of rmp/ (byte-identical wire format,
                 416 tests) — MeshNode, Packet, Cbor, Crypto, Fragment,
                 Ack, Presence, Rotation, Routing, Transport (interface)
  app/           BLE + Wi-Fi Direct transports, foreground MeshService,
                 one-screen UI (neighbors, inbox, send, SOS)
impl-js/         JavaScript wire layer + node (vectors + live interop in simulation)
                 quickstart: impl-js/README.md
impl-rs/         Rust wire layer + full node (routing, ACKs, rotation, emulated medium, real loopback TCP, identity + queue persistence)
                 quickstart: impl-rs/README.md
android/core/    Kotlin quickstart: android/core/README.md
```

**Full specification:** [`docs/SPEC.md`](docs/SPEC.md) — packet
format, message types, routing, cryptography, transports,
payments, and what the current version **does not** do yet.

**How it works, in 30 seconds:** each node has an identity (a public
key); every message is signed and travels in packets with a TTL; whoever
receives it verifies the signature, delivers it if they are the destination,
and retransmits it if they are not — so the message crosses the mesh hop by
hop until it arrives. Since v0.7 a node that knows a route to the
destination sends the packet directly to its next hop instead of flooding
it (Babel-inspired distance-vector routing — measured cost equals the
shortest path), including long texts over LoRa, whose fragments are
unicast hop by hop (measured: a 500-character text costs 6 fragments ×
the shortest path, against hundreds flooded). Broadcasts, SOS, and packets
with no known route
still flood. If the destination is offline, the packet is stored
and delivered when it comes back.

---

## 🎯 Strategic Pillars and Use Cases

### 1. Rescue Messaging and Human Coordination
* **Off-Grid Communication:** Exchange of text messages, geolocation, and emergency alerts via peer-to-peer (P2P) connections, with no need for carriers or central servers.
* **Opportunistic Multi-Hop Network:** Every device acts as a router. If device A cannot reach device C, the message is securely propagated through device B, organically expanding the network's reach.

### 2. Financial Resilience and Offline Transactions
* **Banking Contingency:** In network isolation situations, local economic activity stalls. RMP provides a cryptographic layer to allow queueing and peer-to-peer validation of critical financial transactions (such as payment flows and essential transfers).
* **Asynchronous Synchronization:** Transactions are digitally signed offline, propagated through the mesh, and settled as soon as any node on the network regains a connection to the internet backhaul.

> ⚠️ **Honesty:** the current version implements the **signed and queued payment
> intent** — not settlement, nor offline double-spend prevention
> (impossible without a central registry or consensus). The signature
> proves who promised what, for later collection. See
> [`docs/SPEC.md`](docs/SPEC.md) (section 8) and [`SECURITY.md`](SECURITY.md).

### 3. Universal Interoperability (The Appeal to the Giants)
* **Open Ecosystem:** The protocol was designed to be agnostic. The long-term goal is for large messaging platforms and banking apps to adopt and integrate RMP natively.
* **Immediate Network Effect:** If a large messaging platform implements this protocol as a contingency layer in its most widely used app, billions of smartphones around the world would instantly become the largest safety and rescue network on the planet.

---

## 🛠️ Proposed Technology Architecture (Conceptual)

The protocol operates in a hybrid and adaptive way, optimizing the use of the available hardware:

1. **Current Physical Link Layer (Ubiquitous):**
   * **Wi-Fi Direct / Ad-Hoc:** For high-bandwidth transmission over medium distances.
   * **Bluetooth Low Energy (BLE) / Bluetooth Mesh:** For continuous low-energy discovery, background pairing, and transmission of lightweight packets (text messages).
2. **Future Link Layer (Native):**
   * **LoRa Mesh:** We advocate for and seek to influence the hardware industry so that future smartphone chipsets bring native integration with LoRa frequencies, enabling long-range communications (kilometers) with minimal battery consumption.
3. **Devices Covered:**
   * Smartphones (iOS/Android), smartwatches, IoT devices, notebooks (Windows/Linux/macOS), and Smart TVs (acting as static high-range repeaters inside homes).

> In v0.2, Wi-Fi Direct, BLE, and LoRa exist as **simulated profiles**
> (configurable range, latency, and loss) to test the protocol.
> Short messages now travel over simulated LoRa as CBOR (~175 bytes
> instead of ~515 as JSON), and long ones travel as fragments: a
> 500-character text crosses LoRa in 6 fragments of at most 200 bytes,
> reassembled by the receiver before routing (largest text that
> crosses: ~14,900 characters). Since v0.4, lost fragments are
> retransmitted: the receiver ACKs the fragments it holds and the
> sender resends only the missing ones (up to 3 attempts), so the
> same 500-character text over lossy LoRa arrives 10/10 times
> instead of 6/10 on a direct link (multi-hop is lower; a bounded
> relay repair cache recovers fragments lost downstream of a relay
> when the destination's signed ACK reached it — SPEC section 6.6). Real BLE and Wi-Fi Direct exist in the Android
> app (v0.6, compiles, never run on a phone) — see
> [`ROADMAP.md`](ROADMAP.md).

---

## ⚠️ Honest Limitations

1. **No verified real radio** — BLE/Wi-Fi Direct code compiles in the Android app but has never run on a phone; LoRa is simulated (plus real TCP on localhost). External peer review and a community pilot are post-v1.0 limits (SPEC section 14.4).
2. **The JSON packet (~515 bytes) does not fit in a 200-byte LoRa frame** — but since v0.2 the same packet as CBOR (~175 bytes) does, so short messages travel over LoRa, and long texts travel as fragments (a 500-character text crosses in 6 fragments; the largest text that crosses is ~14,900 characters). Since v0.4, lost fragments are retransmitted (ACK + resend of missing fragments only, up to 3 attempts), so a long message over lossy LoRa usually arrives — 10/10 in the measured direct-link test at 10% loss, less over multiple hops (SPEC section 6.6) — but not always.
3. **No anonymity against a global observer** — origin, destination, and time travel in the clear.
4. **No protection against a malicious node that drops packets.** Flooding (DoS) is partly defended since v0.7: each node rate-limits valid packets per origin (30/minute by default, 5-minute block on crossing) — but a flood of *invalid* packets still costs one signature verification each, and a Sybil flood is still not stopped. ACKs are signed with Ed25519 since v0.7 (the signer's key rides in the frame and still fits a LoRa frame), so a forged ACK is rejected by the sender and can only delay delivery, never fake it. Since v0.7, routing adds one more hole: a malicious *neighbor* can advertise a false route and attract traffic to blackhole it (route updates are authenticated to the neighbor, not to the route's origin, like in Babel) — packets stay end-to-end signed, so it can delay or drop a message but never forge or read one.
5. **No delivery guarantee for small packets and broadcasts** — there is no ACK for them; the sender does not know if they arrived. Only fragmented unicast packets sent with `send_text_reliable` are retransmitted, and they give up after 3 attempts.
6. **Offline payment is not validated or settled** — only the signed intent is recorded (see above).
7. **E2EE key exchange is automatic for direct neighbors** (since v0.5: signed presence beacons) — but a node three hops away still needs its key exchanged out of band, and beacons prove a key signed a message, not that the node is physically near or that its self-declared name is true.
8. **Keys can be rotated and revoked since v0.7** (signed announcements, 197/175 bytes, still inside a LoRa frame) — but a node that missed a revocation keeps accepting the key until the frame reaches it, and a thief holding a stolen key can rotate it before the owner revokes it.

Details in [`docs/SPEC.md`](docs/SPEC.md) (section 10) and [`SECURITY.md`](SECURITY.md).

---

## 🤝 How to Contribute

**Contribute in 3 steps:**

1. **Pick a starter task** in [`GOOD_FIRST_ISSUES.md`](GOOD_FIRST_ISSUES.md) — small, scoped, with acceptance criteria and exact file pointers.
2. **Read the rules** in [`CONTRIBUTING.md`](CONTRIBUTING.md) (tests first, comments in simple English, never present a simulated transport as real) and the honest limits in [`docs/SPEC.md`](docs/SPEC.md) (section 10).
3. **Open a PR** — fork, branch (`feature/...` or `fix/...`), describe what changed, why, how to test it, and what its limitations are.

**A note from the idealizer:** I am the idealizer of this project, responsible for strategic direction, product vision, and business/impact modeling. However, **I have no technical background in software development**. To take this protocol off paper and turn it into a global standard capable of saving lives, **we need you** — especially:

* **Network and protocol engineers:** dynamic routing, ad-hoc networks, mesh protocols (BATMAN, OLSR, Babel), radio engineering.
* **Cryptography and security specialists:** E2EE architecture, DoS prevention on the mesh, secure validation of offline transactions.
* **Core developers (Rust, C++, Go):** a portable low-level engine for multiple operating systems.
* **Open-source leaders and government/corporate relations:** standardization committees, the largest technology platforms, central banks.

New to the codebase? Start with [`GOOD_FIRST_ISSUES.md`](GOOD_FIRST_ISSUES.md) — no mesh experience required.

---

## 🚀 How to Support and Boost the Project

If you are not a developer but believe in the cause:
1. Leave a ⭐ **Star** on this repository to increase our relevance on GitHub.
2. Share the project on professional networks, tagging engineers and technology decision-makers at large messaging platforms and large financial institutions.
3. Open an **Issue** with architecture ideas, related academic papers, or partnership suggestions.

---

## 📄 License

This project is distributed under the **MIT** license, ensuring it is a global public good, royalty-free, and highly adoptable by public and private entities. See [`LICENSE`](LICENSE).

---

*"When the networks go down, solidarity and technology must stay standing. Help us build the infrastructure that will save the next generations in moments of crisis."*
