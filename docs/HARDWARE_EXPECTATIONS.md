# What the mesh would do on real hardware — expectations from datasheets

> **Status:** inference, not measurement. No hardware is available
> to this project — no phones, no radios — so nothing in this
> document is a field result. What it is: the numbers the public
> datasheets and standards give, combined with the simulation
> measurements in `docs/ROUTING_AT_SCALE.md`, to say what the
> protocol should do in the field, and where the simulation is
> silent. Every claim is tagged:
>
> * **[DATASHEET]** — a number taken from a public datasheet or
>   standard (source in §1).
> * **[MEASURED]** — a number from the project's own simulation
>   (`scripts/`, `docs/ROUTING_AT_SCALE.md`).
> * **[INFERENCE — high/medium/low]** — a conclusion drawn from the
>   two above. High means the arithmetic forces it; medium means
>   the direction is forced but the size is not; low means it is a
>   reasoned guess that field data could overturn. Nothing tagged
>   INFERENCE is presented as a measurement.

## 1. Sources

Document titles, revisions and sections — no links, so this file
stays free of vendor names (see the repo's no-company-names rule).
The full URLs are kept outside the repo, in the project's working
notes.

| # | Document | What was taken from it |
|---|----------|------------------------|
| S1 | SX1276/77/78/79 datasheet, Rev. 6 (Jan 2019), §2.5, §4.1.1 | Sensitivity, TX power, RX/TX current, time-on-air formula |
| S2 | SX1261/62/68 datasheet (product brief + datasheet) | Sensitivity, TX power, RX/TX current, link budget |
| S3 | ETSI EN 300 220-2 V3.2.1 (2018-06), §4.3.3 + Annex B (V3.3.1, 2025, §4.4.3.2) | Duty-cycle limits per sub-band, 863–870 MHz |
| S4 | ANATEL Resolution 680/2017 + Act 14448/2017, item 10.3 | Brazil 902–907.5 / 915–928 MHz: 1 W max, no duty-cycle cap found |
| S5 | LoRa Alliance Regional Parameters RP002 (EU863-870, AU915-928) | Default channels, DR table, max payload per SF |
| S6 | Wi-Fi Direct specification (certification program FAQ) | 250 Mbps max, 200 m max range, 2.4/5 GHz |
| S7 | Bluetooth Core Specification 5.0, Vol 6 Part B §2.2; LE PHY comparison | 1M/2M/Coded PHY rates and range multipliers |
| S8 | Android developer documentation: Doze/App Standby, foreground services, BLE scan limits | Background restrictions, scan throttle, FGS requirements |
| S9 | LoRa time-on-air reference tables (independent calculators, cross-checked against S1's formula) | ToA for 20/51/237-byte payloads at SF7–SF12 |

Cross-checks: the -148 dBm headline sensitivity needs care. On
the SX1276 it is measured at a narrow bandwidth, not at SF12 /
125 kHz, where the same chip lands around -137 dBm; the SX1262
reaches -148 dBm at SF12 / 125 kHz. The two chips are therefore
~11 dB apart at the setting the protocol would use — roughly 3×
the range for the same TX power (S2, S9). The table below uses
the like-for-like numbers.

## 2. The radios, from their datasheets

### 2.1 LoRa transceivers (sub-GHz module, external to the phone)

| | SX1276 (gen 1) | SX1262 (gen 2) | Tag |
|---|---|---|---|
| Sensitivity, SF12 / 125 kHz | ~-137 dBm | -148 dBm | [DATASHEET] |
| Max TX power | +20 dBm (100 mW) | +22 dBm (158 mW) | [DATASHEET] |
| Max link budget | 168 dB | 170 dB | [DATASHEET] |
| RX current | 9.9 mA | 4.2–4.6 mA | [DATASHEET] |
| TX current, +14 dBm | ~28 mA | ~46 mA | [DATASHEET] |
| TX current, max power | ~120 mA | ~118 mA | [DATASHEET] |
| Sleep current | 200 nA | 0.6 µA | [DATASHEET] |
| LoRa data rate, 125 kHz | 0.018–37.5 kbps | 0.018–62.5 kbps | [DATASHEET] |

Bit rates at 125 kHz, coding rate 4/5 (S1 formula
`Rb = SF × (BW / 2^SF) × CR`): SF7 5,469 bps, SF9 1,758 bps,
SF12 293 bps. One spreading-factor step roughly doubles airtime
and adds ~6 dB of sensitivity.

### 2.2 Time on air of RMP's own frames

Computed with the S1 formula (preamble 8 symbols, explicit
header, CRC on, coding rate 4/5, low-data-rate optimisation on
when the symbol time exceeds 16 ms), at 125 kHz. The cross-check
against S9: 20 bytes at SF12 computes to 1.32 s, 237 bytes at
SF12 to ~8.5 s — both match the published tables.

| RMP frame | Size | SF7 | SF9 | SF12 | Tag |
|---|---:|---:|---:|---:|---|
| Beacon (~170 B) | 170 B | 0.28 s | 0.86 s | 6.23 s | [DATASHEET formula] |
| Route update (2 entries) | 192 B | 0.31 s | 0.96 s | 7.05 s | [DATASHEET formula] |
| Fragment (max) | 200 B | 0.32 s | 1.00 s | 7.22 s | [DATASHEET formula] |
| ACK (~128 fragments) | 153 B | 0.25 s | 0.80 s | 5.74 s | [DATASHEET formula] |
| Short text packet | 176 B | 0.28 s | 0.90 s | 6.56 s | [DATASHEET formula] |

Energy per 200-byte frame at 3.3 V (current × airtime ×
voltage): at SF9, ~153 mJ (SX1262, +14 dBm) or ~93 mJ (SX1276,
+14 dBm); at SF12 and maximum power, ~2.8 J either way. A
200-byte frame at SF9 costs about 0.011 mAh from a 3.7 V
battery — the radio's TX energy is small; the phone around it
is not (§5.4).

### 2.3 Duty cycle and power: Europe vs Brazil

| | EU 863–870 MHz (S3) | Brazil 902–928 MHz (S4) |
|---|---|---|
| Duty cycle | 1% on most sub-bands (36 s/hour), 0.1% on some, 10% on 869.4–869.65 MHz | No duty-cycle cap found in Act 14448/2017 for 902–928 MHz |
| Max power | 25 mW ERP (+14 dBm) most sub-bands | 1 W (30 dBm) peak conducted |
| Other | Polite spectrum access (listen-before-talk + frequency agility) may replace the cap where allowed | Minimum 35 hopping channels for frequency-hopping equipment; 6 dB bandwidth ≥ 500 kHz for the equipment class the act describes |

At the EU 1% cap, one device may send at most 113 × 200-byte
frames/hour at SF7, 36 at SF9, and 5 at SF12. The Brazil column
matters because this project is Brazilian: the EU arithmetic
below does **not** bind in Brazil. What binds there instead is
the shared channel itself (§5.3) — and the 500 kHz bandwidth
point needs a regulatory reading before any claim is made about
125 kHz channels under it (open question, §6).

### 2.4 Phone radios

| | Wi-Fi Direct (S6) | Bluetooth LE 5 (S7) |
|---|---|---|
| Max data rate | 250 Mbps | 2 Mbps (2M PHY), 1 Mbps (1M), 500 kbps (Coded S=2), 125 kbps (Coded S=8) |
| Max range (headline) | 200 m | 1M: baseline; 2M: ~0.8×; Coded S=2: ~2×; Coded S=8: ~4× (200–400 m outdoors) |
| Mesh-relevant limits | No client-to-client traffic inside a group — clients talk via the Group Owner; no native multi-hop | Connection-oriented; discovery is by advertising/scanning |
| Measured throughput (published evaluations) | Group Owner → client 17–62 Mbps; client → Group Owner up to 72 Mbps; client-to-client via Owner ~24 Mbps | Application throughput well below the PHY rate (overheads + connection interval) |

The simulation uses 100 m Wi-Fi range and 30 m BLE range
(`rmp/transports.py`). Against the S6 headline of 200 m, 100 m
is a conservative in-building/urban figure, not a pessimistic
one: the headline is line-of-sight with no interference
[INFERENCE — medium].

### 2.5 The operating system fights back (Android)

From S8, the constraints a mesh service runs under on a phone:

* **Doze (API 23+):** while the device is stationary and
  unplugged, the system defers network access and blocks Wi-Fi
  and BLE scans. A foreground service is exempt while it runs.
* **Background services (API 26+):** a background service is
  stopped minutes after the app leaves the foreground — a mesh
  that must listen while the phone is in a pocket needs a
  foreground service with a persistent notification.
* **BLE scan throttle (API 26+):** background scans are throttled
  to ~30 s of scanning per 30-minute window in low-power mode
  (low-latency mode avoids the throttle, at the battery cost).
  From API 33 the 30-minute scan timeout applies to filtered
  scans too.
* **Foreground-service rules (API 31–34):** starting a
  foreground service from the background is restricted; from API
  34 the service type is mandatory (`connectedDevice` for a
  radio service) with a matching permission.
* **Battery-optimisation exemption:** the user must grant it by
  hand; store policy restricts *asking* for it to apps whose
  core function is affected. Emergency messaging plausibly
  qualifies — that is a product judgement, not a technical one
  (§6).

[INFERENCE — high] A phone in a pocket is therefore not a
router that is always on: it is a router that sleeps, is
throttled, and is woken by the user. The protocol's 90-second
neighbor expiry (§4) is the right order of magnitude for that
world — but it also means churn is the normal state of a
phone mesh, not an exception (§5.2).

## 3. What the churn measurement implies in the field

[MEASURED] (`scripts/measure_churn.py`, `docs/ROUTING_AT_SCALE.md`):
from scratch, reachability converges in 1 advertisement round
and metrics take about one round per hop of diameter (5 rounds
at 25 nodes, 6 at 50); killing the busiest relay is detected in
4 rounds (120 s: 90 s of silence + one round), reconvergence
takes ~10 rounds at 25 nodes, a newcomer joins in ~3 rounds;
messages sent the moment the relay dies still arrive (8/8
within TTL) through the flood fallback, at flood cost.

* **Detection time in the field is 90–120 s at best, and longer
  when links are lossy** [INFERENCE — high]. The 90 s is three
  missed beacons at the 30 s interval; on a lossy link a live
  neighbor can miss three beacons and be pruned while alive
  (false prune), then rejoin — its routes flap. The measurement
  is lossless, so it gives the floor, not the typical value.
* **During the gap, delivery survives because of the flood, not
  because of routing** [INFERENCE — high]. The gap probe
  delivers 8/8 only because a failed unicast falls back to
  flooding. Any deployment that disables the flood fallback to
  save airtime loses exactly the messages sent during churn.
* **A newcomer joining in ~3 rounds (~90 s) assumes it is
  beaconing and the neighbors are awake** [INFERENCE — medium].
  A phone that joins while its neighbors are in Doze will not be
  heard until they wake; the join time is then set by the
  operating system, not the protocol.
* **Churn cost is control traffic, and it is paid on the same
  channel as messages** [MEASURED + INFERENCE — high].
  Reconvergence after one death costs hundreds of route-update
  frames at 25 nodes and thousands at 50 (measured); at N=200
  the initial convergence alone is ~93,000 frames (measured).
  On LoRa at SF9 that is ~25 hours of total channel time (§4.3)
  — in a real mesh those frames also collide, so the lossless
  simulation understates the time (§5.3).

## 4. What TTL-5 reach implies in the field

[MEASURED]: with TTL-relevant routes settled, delivery within
TTL 5 is complete (100%) at 25, 50, 100 and 200 nodes, at the
oracle cost; overall delivery falls with size only because
random pairs end up more than 5 hops apart — the topological
ceiling (at N=200 only ~29% of random pairs are within 5 hops
on the simulated grid).

* **On Wi-Fi, 5 hops is a neighborhood** [INFERENCE — medium].
  At ~100 m per hop, TTL 5 spans ~500 m. That covers a square,
  a street, a shelter — not a district. The simulation's grid
  (60 m spacing) is honest about this: the ceiling is geometric.
* **On LoRa, 5 hops is a town — but each hop costs seconds**
  [INFERENCE — medium]. A LoRa hop reaches kilometers, so reach
  stops being the constraint; airtime becomes it instead: one
  routed 500-character text costs 3.4 s of airtime per hop at
  SF7, 10.8 s at SF9 and 77.8 s at SF12 (6 fragments + 6 ACKs,
  §2.2) — 17 s / 54 s / 389 s of total mesh airtime over 5 hops.
  A short text is one frame: 0.3 s / 1.0 s / 7.2 s per hop.
* **The earlier 6/7 at N=200 was unsettled metrics, not TTL**
  [MEASURED]. Settling the TTL-relevant routes (about 5 rounds)
  fixes it. The fix is cheap in rounds and expensive in frames:
  every extra convergence round at N=200 is ~20,000 more
  route-update frames (§4.3).

## 5. The three hard limits, quantified

### 5.1 Beacons alone exceed the EU duty cycle (and eat the channel everywhere)

A beacon is ~170 bytes every 30 s, forever, per node (§2.2):

| Spreading factor | Airtime per node per hour | Share of the EU 1% budget (36 s/h) |
|---|---:|---:|
| SF7 | 33 s | 92% |
| SF9 | 103 s | 287% |
| SF12 | 748 s | 2,078% |

[INFERENCE — high] At SF12 the beacon schedule is ~20× over
the EU cap — this independently reproduces the earlier review's
figure. At SF7 beacons alone consume 92% of the budget, leaving
almost nothing for route updates, messages or ACKs. In Brazil
the cap does not apply (S4), but the channel cost is the same:
at SF9 every node occupies the shared channel for 103 s per
hour just announcing it exists; in a 50-node mesh that is
~5,150 s of transmissions per hour on shared channels, before
any message is sent — collisions, not regulation, become the
limit [INFERENCE — medium: the total is arithmetic; the
collision rate is not modelled].

**Consequence:** the 30 s beacon interval — and advertising the
full route table every 30 s forever — cannot run on LoRa as
specified. The honest options are: run routing on Wi-Fi only
and use LoRa for flooded short messages; or make LoRa
advertisements event-driven and delta-only (advertise only
changed entries, only when something changed). Both are design
decisions, not measurements (§6).

### 5.2 Convergence at scale does not fit LoRa

[MEASURED] 93,000 route-update frames to converge a 200-node
mesh (3 rounds). Per node that is ~465 frames.

| Spreading factor | Airtime per node to converge | Minimum time under the EU 1% cap |
|---|---:|---:|
| SF7 | 143 s | 4.0 h |
| SF9 | 448 s | 12.4 h |
| SF12 | 3,280 s | 91 h |

[INFERENCE — high] A 200-node LoRa mesh cannot converge in an
emergency timescale. A 25-node mesh converges in ~2,000 frames
(measured) — ~10 minutes at SF9 under the EU cap, minutes
without it. The practical ceiling for LoRa routing is tens of
nodes, not hundreds, unless advertisements become delta-only.

### 5.3 The simulation's losslessness is the biggest gap

Everything measured so far is lossless: 0% frame loss, no
collisions, no interference, all nodes stationary
(`docs/ROUTING_AT_SCALE.md`). In the field:

* A LoRa channel shared by dozens of nodes that beacon every
  30 s and flood on every loss will collide; the collision rate
  grows with the square of the offered load, and nothing in the
  protocol senses the channel before transmitting
  [INFERENCE — high on direction, low on magnitude].
* The ETX link-quality measurement (§2.1 of the routing doc)
  only helps where the bad link is known; a link too lossy to
  advertise over is invisible to routing until it is needed
  [MEASURED in the ETX experiment: seed 37].
* Wi-Fi Direct's 200 m headline is line-of-sight; indoors,
  through walls and bodies, the usable hop is far shorter, and
  the mesh's effective diameter grows — pushing more pairs
  beyond TTL 5 [INFERENCE — medium].

### 5.4 Battery: the radio is cheap, the phone is not

[DATASHEET + INFERENCE — medium] One 200-byte LoRa frame at
SF9/+14 dBm costs ~0.011 mAh from a 3.7 V battery; converging
a 200-node mesh costs one node ~5 mAh of LoRa TX energy. A
typical phone battery is 4,000–5,500 mAh (secondary
benchmarks), and a phone actively messaging draws roughly
200–400 mA (screen off, radio on) — 10–25 hours of active
mesh use, less with the screen on. The LoRa module's energy is
therefore negligible next to keeping the phone awake with its
Wi-Fi radio on: the battery question for RMP is a phone
question (foreground service + Wi-Fi scan/advertising duty),
not a LoRa question. The external LoRa module's own battery
(e.g. a dedicated relay box) is a different design with
different numbers — it is not estimated here.

## 6. What is still unknown (decisions, not measurements)

These are the questions the datasheets cannot answer. They are
recorded here so they are decided deliberately, not by default:

1. **Spreading factor:** SF7 (fast, short range, fits the duty
   budget), SF9 (middle) or SF12 (long range, ~7 s per frame)?
   The choice sets airtime, range and legality together — it is
   the single most consequential radio parameter, and the
   simulation has no opinion on it (it uses lossless Wi-Fi).
2. **Beacon interval on LoRa:** 30 s is the Wi-Fi interval. On
   LoRa it costs 92–2,078% of the EU budget (§5.1). What
   interval, and does LoRa beacon at all, or only on demand?
3. **Does routing run on LoRa at all?** The measured control
   traffic (§5.2) says a LoRa-routed mesh caps at tens of nodes.
   The alternative — LoRa for flooded short messages only,
   routing on Wi-Fi — is a scope decision for v0.7/v0.8.
4. **Brazilian regulation, 125 kHz channels:** Act 14448/2017
   caps power at 1 W with no duty cycle for 902–928 MHz, but
   its 500 kHz bandwidth point needs a regulatory reading for
   125 kHz LoRa channels before the design claims compliance.
5. **Store policy for the battery exemption:** whether an
   emergency-messaging app may ask users to disable battery
   optimisation, and what happens if the user refuses (Doze
   then prunes the node every 90 s — §2.5).
6. **Realistic density and mobility:** the simulation's grid
   (60 m spacing, ~8 neighbors, nobody moves) is a suburb at
   noon. A shelter, a street protest, a rural district and a
   moving crowd have different densities, and density sets both
   the flood cost and the TTL-5 ceiling. No density was measured
   in the field because no field exists yet.
7. **What a "message" is in an emergency:** the simulation
   sends one short text or one 500-character text per pair. Real
   emergency traffic — locations, photos, voice notes, repeated
   SOS — has a different size mix, and size sets the fragment
   count, which sets the airtime (§2.2). The traffic mix is a
   product decision.

## 7. What would falsify this document

* A measured LoRa link budget in a real street (range at SF7/
  SF9/SF12 with phone-class antennas) — the range inferences
  (§4) are the least certain numbers here.
* A measured collision rate for 30 s beacons on a shared LoRa
  channel with 25+ nodes — §5.1's collision claim is
  directional only.
* A measured phone battery drain for the foreground service
  with Wi-Fi Direct advertising on — §5.4's 10–25 h is a
  benchmark-based estimate, not a measurement.
* Any change to the beacon interval, the advertisement scope,
  or the spreading factor — §§5.1–5.2 must be recomputed from
  the new parameters (the formulas are in §2.2).
