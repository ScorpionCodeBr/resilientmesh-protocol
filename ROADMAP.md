# Roadmap — ResilientMesh Protocol (RMP)

> This is the plan, not a promise. Each version is only considered ready
> when the tests pass and the SPEC tells the truth about what works.

## v0.1 — Proof of concept (✅ ready, Dec/2026)

* Signed JSON packet (Ed25519), `node_id` = hash of the public key.
* Controlled flooding routing (dedup + TTL + store-and-forward).
* E2EE (X25519 + ChaCha20-Poly1305) with manual key exchange.
* Transports: real TCP (localhost) + **simulated** Wi-Fi/BLE/LoRa.
* SOS broadcast, location, authenticated official channel.
* Signed payment intent + queue for future settlement.
* Demo A → B → C (multi-hop), SOS and store-and-forward.
* 61 pytest tests, honest SPEC, MIT LICENSE.

**Known limitations of v0.1:** JSON packet does not fit LoRa
(200 bytes) — fixed for short messages in v0.2 (CBOR, ~175 bytes);
no real radio; no presence beacons; no rate
limiting against DoS; no PKI/automatic key exchange.

## v0.2 — Compact packets (✅ ready, Dec/2026)

* **Compact binary encoding** (CBOR) — the packet is now
  ~175 bytes instead of ~515, so short messages fit LoRa (200 bytes);
  nodes send CBOR over LoRa and JSON elsewhere; the same signature
  verifies in both encodings.

## v0.3 — Fragmentation (✅ ready, Dec/2026)

* **Fragmentation with reassembly** — a CBOR packet larger
  than a LoRa frame is split into fragments of at most 200 bytes
  (150 bytes of payload + header with packet_id, index, total and
  CRC32) and reassembled before routing. Out-of-order fragments
  reassemble, duplicates are ignored, corrupt fragments are discarded
  by CRC, incomplete reassemblies expire after 60 s, and simultaneous
  reassemblies and total bytes are capped (DoS protection). The
  signature is verified on the reassembled whole packet. Measured: a
  500-character text (676 bytes as CBOR) crosses simulated LoRa in 5
  fragments; the largest text that crosses is 19,024 characters. Still
  missing: retransmission of lost fragments (no ACK yet) — fixed in
  v0.4.

## v0.4 — ACK and retransmission (✅ ready, Dec/2026)

* **Bitmap ACK and selective retransmission of lost fragments** —
  the receiver ACKs the fragments it holds (a tiny unsigned
  link-layer frame in v0.4, 51 bytes even for 128 fragments; signed
  since v0.7, ~153 bytes — see the v0.7 section below) and the sender
  resends only the missing ones, up to 3 attempts with exponential
  backoff, then gives up with a clear result and stores the packet
  for a later retry. A lost ACK is harmless; a duplicate fragment is
  answered with a full ACK and delivered exactly once. Measured at
  10% frame loss, 500-character text, 10 seeds: best-effort 6/10,
  reliable 10/10. New API: `Node.send_text_reliable` /
  `Node.send_reliable`.
* **Fragment format change:** fragments now carry the destination
  `node_id`, so the destination can ACK a partial reassembly. The
  payload per fragment shrank from 150 to 118 bytes: a 500-character
  text now takes 6 fragments instead of 5, and the largest text that
  crosses is 14,928 characters instead of 19,024.
* 106 pytest tests, honest SPEC, demo with a lossy-LoRa scenario.

## v0.5 — Presence beacons (✅ ready, Dec/2026)

* **Signed presence beacons** (periodic "I'm here" announcement +
  X25519 public key) — the basis for automatic E2EE key exchange
  and neighbor discovery.
* Neighbor table with last-seen time and expiry (90 s of silence).
* Automatic E2EE: a node learns the recipient's X25519 key from its
  beacon instead of needing it out of band (direct neighbors only —
  beacons are one hop).
* Beacon rate limiting and replay protection (signed, with a
  strictly increasing counter and a future-timestamp guard).
* 130 pytest tests, honest SPEC, demo with a discovery scenario.

## v0.6 — Real radio (Android) (in progress, Dec/2026)

* **Kotlin port of the core** (pure JVM, `:core`): byte-identical wire
  formats, verified both ways with cross-language vectors —
  221 Kotlin tests pass; Python suite at 265 tests.
* **Real BLE and Wi-Fi Direct transports + one-screen UI + foreground
  MeshService**: written and **compiled here** (Android SDK installed
  on the build machine; debug APK builds — see `android/BUILD.md`),
  but **never run on a phone**. 6 API signatures marked
  `VERIFY IN ANDROID STUDIO`. Field test script (now with an APK
  install guide, a 2-phone minimum path, and a recording checklist):
  `docs/FIELD_TEST.md`; build guide: `android/BUILD.md`.
* Python reference implementation unchanged (still 0.5.0); 0.6.0 is
  the Android app version only.
* **Encrypted unicast over BLE (Dec/2026):** an encrypted unicast is
  ~648 bytes as JSON — over BLE's 512-byte cap — and ~245 as CBOR, so
  with JSON-or-nothing on non-LoRa transports it could never ride BLE
  and the field test's unicast depended entirely on Wi-Fi Direct
  group formation. Both implementations now send CBOR on any
  transport whose cap the JSON form exceeds (receiver auto-detects;
  signature verifies in both). Long texts whose CBOR form also
  exceeds 512 bytes still need Wi-Fi Direct (no BLE fragmentation).
  Still never run on a phone — simulation/test evidence only.
* **Immediate first beacon (Dec/2026):** the beacon thread slept a
  full 30 s interval before its first announcement, so a freshly
  started node was undiscoverable for that window and a radio link
  forming just after a scheduled beacon waited another interval.
  The first beacon and route advertisement now go out at once when
  beaconing starts, in both implementations (287 Python / 247
  Kotlin `:core` tests). Inference from the code, not a phone
  measurement.
* **Queued-send honesty (Dec/2026):** a text or SOS sent before any
  neighbor was discovered is queued in store-and-forward and reaches
  nobody, yet the field-test screen cleared the input silently and
  claimed "SOS broadcast sent" — a queued packet could be recorded
  as a successful transmission. Both cores now expose
  `isQueued`/`is_queued`, the screen says the message/SOS is queued
  and shows the queued count. Still never run on a phone.
* **Queued-packet retry (Dec/2026):** the queued packet above was
  only retried when a *new* neighbor appeared, so a send queued
  while the destination was already discovered — BLE beacons first,
  Wi-Fi Direct group not yet converged, or a frame too large for
  the BLE link — was never retransmitted when that radio came
  back: the destination never becomes "new" again, and the packet
  sat queued until expiry (or STOP/START erased the in-memory
  queue). Each beacon round now also retries queued packets whose
  destination is a current neighbor, broadcasts with any neighbor
  present, and packets routed via a current neighbor — filtered,
  so an absent destination is not re-flooded every round. Still
  never run on a phone — simulation/test evidence only.
* **Wi-Fi Direct socket give-up recovery (Dec/2026):** the client
  uplink and the group owner's relay server each retried 12 times
  and then gave up for the rest of the group — a relay server that
  came back after the uplink chain exhausted itself (the owner
  phone restarted the mesh, a held port freed itself) was never
  reconnected to, because nothing re-ran the connect while the
  group stayed formed and a broadcast with no uplink simply
  returned false, so queued packets retried into the same dead end
  every beacon round until STOP/START erased them. Giving up is
  now a pause: the next broadcast (the beacon round guarantees one
  every ~30 s) restarts the uplink with a fresh attempt budget, or
  the relay server, and a recovered socket clears the stale warning.
  Broadcasts during the normal backoff do not bypass it. Android
  transport only; still never run on a phone — inference from the
  code, not a phone measurement.
* **Degraded start on a denied radio permission (Dec/2026):** the
  permission gate was all-or-nothing — denying one radio's
  permission (location on Android 12, nearby Wi-Fi on Android 13+)
  refused the whole mesh even though the other radio held every
  permission it needs, while a radio failing to start for any other
  reason already degraded to the survivor. The mesh now starts
  degraded when at least one radio is fully permitted, with the
  status line naming the radio that is down; it refuses only when
  neither radio can run. Still never run on a phone — inference
  from the code, not a phone measurement.
* **BLE MTU wedge (Dec/2026):** a refused or failed MTU exchange
  left the GATT link connected at the default 23-byte MTU (20 usable
  bytes; a presence beacon alone is ~164), so every frame was
  refused for that peer while the subscription succeeded and the
  status line claimed frames could flow both ways — discovery
  failing with no warning naming the cause, and the scan never
  reconnecting because the address stayed registered. Such links
  are now dropped so the next scan window retries the exchange,
  a granted MTU that cannot carry full-size frames is named on the
  status line instead of reported healthy, and the requested MTU
  is 517 (the ATT maximum): requesting 512 left the usable payload
  at 509, so 510–512-byte frames were refused on every BLE link.
  Still never run on a phone — inference from the GATT contract,
  not a phone measurement.
* **GATT server open failure (Dec/2026):** opening the BLE GATT
  server was the one start step with no retry and no lasting
  report — `openGattServer` returning null was reported once
  during node construction, where the service then overwrote the
  status with its (empty) degraded-start warning, a null
  BluetoothManager returned silently, `addService`'s result and
  its asynchronous `onServiceAdded` failure were ignored, and
  nothing ever tried again, so peers could never write or
  subscribe to that phone while the status line stayed healthy.
  Every failure path now records and reports the reason, the
  beacon-round broadcast retries the open (spaced 30 s), a server
  that comes back clears the stale error, and the service keeps
  construction-time radio errors beside the degraded warning
  instead of overwriting them. Still never run on a phone —
  inference from the GATT server contract, not a phone
  measurement.
* **Wi-Fi Direct reconnect give-up (Dec/2026):** the group
  reconnect chain exhausted its 5 attempts and stopped for good —
  `broadcast()` returned false at once while ungrouped and nothing
  re-ran discovery, so a peer that appeared (or finally accepted
  the invitation) after the cap was never joined and Wi-Fi Direct
  stayed dead until STOP/START, which erases the queued messages.
  Giving up is now a pause, like the uplink and relay-server
  chains already were: the next broadcast (the beacon round,
  ~30 s) restarts reconnect with a fresh attempt budget, broadcasts
  during the normal backoff do not bypass it, and a late failure
  report while paused neither burns an attempt nor repeats the
  give-up message. Still never run on a phone — inference from
  the code, not a phone measurement.
* **Wi-Fi Direct group-owner address re-query (Dec/2026):** a
  client could be told a group had formed while the group owner's
  address in that same report was still null — and that state was
  a dead end: no uplink could connect without an address, peer
  handling and the reconnect chain return early while grouped,
  and the broadcast restart needed the very address that was
  missing, so if that report was the last one Wi-Fi Direct stayed
  dead until STOP/START erased the queued messages, while the
  status line had already announced a formed group. The address
  is now re-asked (`requestConnectionInfo`) with backoff, one
  chain at a time; exhausting the attempts pauses loudly until
  the next broadcast re-asks with a fresh budget, and a client
  report without an address no longer clears the warning as a
  healthy group. Still never run on a phone — inference from the
  code, not a phone measurement.
* **BLE advertising give-up (Dec/2026):** the bounded advertising
  retry chain (5 attempts, 30 s apart) was the last chain that
  still gave up for good — a transient cause lasting longer than
  the ~2.5 minutes of retries (another app owning the advertiser,
  too many advertisers) left the phone invisible to BLE discovery
  until STOP/START erased the queued messages, because nothing
  else ever calls `startAdvertising` again: real beacon frames are
  far larger than the scan-response path that re-issues it.
  Giving up is now a pause, like every Wi-Fi Direct chain: the
  next broadcast (the beacon round, ~30 s, whatever the frame
  size) restarts advertising with a fresh attempt budget,
  broadcasts during the normal retry spacing do not bypass it,
  and a late failure report while paused neither burns an attempt
  nor repeats the pause message. Permanent causes (data too
  large, feature unsupported) are still reported without retry.
  Still never run on a phone — inference from the advertiser
  contract, not a phone measurement.
* **BLE GATT timeouts (Dec/2026):** every exit from a GATT client
  link waited for a callback — connected, disconnected, services
  discovered, MTU changed, write/descriptor finished — and a
  callback that never arrives wedged the link for the rest of the
  test: a peer that advertised and then walked out of range left
  its address registered, so the scan never reconnected, frame
  writes queued behind a subscription that never happened while
  `broadcast()` reported them handed off until the queue filled,
  and a few such peers filled the connection cap outright; a lost
  write callback held a subscribed link the same way, and a lost
  `onNotificationSent` held every later server notification to
  every subscriber. The Wi-Fi Direct side already timed its
  formation and its socket connect; BLE now has the same rule: a
  per-link watchdog drops a link still unsubscribed after 30 s or
  with one operation unconfirmed after 30 s (the ATT transaction
  timeout), so the next scan window reconnects, and an
  unconfirmed notification releases the notification queue after
  30 s instead of holding it forever. Still never run on a
  phone — inference from the GATT contract, not a phone
  measurement.
* **Wi-Fi Direct half-open sockets (Dec/2026):** a peer that walks
  out of range or loses power sends no FIN, so the TCP uplink and
  relay-client sockets were half-open — reads blocked forever,
  writes kept succeeding into the send buffer, broadcasts reported
  frames handed off to a phone that was gone, and no retry chain
  ever ran because nothing ever failed. Both sockets now carry a
  90 s read timeout (three missed 30 s beacon rounds, the neighbor
  expiry horizon) plus TCP keepalive; silence past that closes the
  dead socket, names it on the status line, and the existing retry
  chains reconnect. Still never run on a phone — inference from
  the socket contract and the beacon cadence, not a phone
  measurement.
* **Wi-Fi Direct socket write queue (Dec/2026):** socket writes
  were synchronous on the caller's thread and a TCP write has no
  timeout, so a peer that walked out of range — send buffer full
  of unacknowledged frames — blocked the beacon thread (stalling
  BLE beacons too, same thread), the group owner's broadcast loop
  (starving later clients), and a relay reader (starving the
  healthy client behind it) until the 90 s read timeout closed
  the socket, exactly the neighbor-expiry horizon. Each socket
  now has a bounded writer queue (32 frames) drained by its own
  thread; enqueueing never blocks, a peer whose queue fills is
  refused and closed like a failed write, and a write failure
  closes the socket so the existing reader cleanup/retry chains
  run. Still never run on a phone — inference from the socket
  contract, not a phone measurement.
* **Clock-skew beacon warning (Dec/2026):** a phone whose clock is
  more than the 300 s skew guard ahead of the other has every
  beacon rejected as future-dated — it never appears as a neighbor
  there, while the other phone appears normally on it, so discovery
  looks one-way with no radio cause and nothing on either screen
  said why. Both cores now record the rejection
  (`last_beacon_warning` / `lastBeaconWarning`, naming the skew in
  minutes and the fix — automatic date and time on both phones),
  the field-test screen shows it on the status line, and it clears
  when that neighbor's beacon is accepted again. Still never run
  on a phone — inference from the code, not a phone measurement.
* **minSdk raised to 33 (Dec/2026):** Ed25519/X25519 only exist in
  `java.security` from Android 13 (API 33), so the old minSdk 26
  let the app install on phones that could never start the mesh.
  Android 13 is now the install floor and no pure-Kotlin crypto
  fallback is carried for older phones; the legacy Bluetooth and
  location permissions capped below API 33 were dropped, and the
  platform-crypto probe stays as a broken-provider guard. Still
  never run on a phone — inference from the platform API levels,
  not a phone measurement.
* **Beacon-thread resurrection (Dec/2026):** the Kotlin core kept
  one shared stop boolean for the beacon thread, while
  `stopBeaconing()` joins for only 2 s — a thread stuck longer
  than that inside a radio call that ignores the interrupt (a
  binder call into a wedged Bluetooth stack) outlived the stop,
  and the next `startBeaconing()` reset the shared flag and
  revived the old thread beside the new one: two beacon streams,
  the counter advancing twice as fast, duplicate route
  advertisements and queued retries every round. The stop flag
  is per generation now, captured by its thread like the Python
  reference's fresh Event per start, so a stopped generation
  exits after its current round whatever a later start does
  (regression test: a transport whose first broadcast blocks
  ignoring interrupts; the test fails on the old code). Still
  never run on a phone — inference from the code, not a phone
  measurement.
* **Single-advertiser BLE phones (Dec/2026):** the BLE start
  gated on `isMultipleAdvertisementSupported`, reading false as
  "cannot advertise" — it actually means a single advertising
  instance, which is all this transport ever runs, so the gate
  killed the whole BLE transport (no scan, no GATT server) on
  such phones and discovery failed in both directions with the
  status line blaming the hardware. The gate is gone; a truly
  unsupported advertiser surfaces through the advertise callback,
  and a null advertiser or scanner now degrades to the surviving
  half (scan + GATT client, or advertise + GATT server) with the
  missing half named, instead of throwing. Still never run on a
  phone — inference from the BluetoothAdapter contract, not a
  phone measurement.
* **Per-radio status warnings (Dec/2026):** the service kept one
  warning string that every radio callback overwrote, so a
  recovery on one radio erased the other radio's still-standing
  warning — the Wi-Fi Direct group forming (a status report
  seconds into every start) wiped a BLE warning reported moments
  earlier, such as a granted MTU too small for full-size frames
  or a failed subscription, and whether the field test recorded
  that limit depended on which radio reported last. The wake-lock
  warning had the same hole: written once at start, overwritten
  by the first radio callback after it. Warnings are now kept per
  radio (the transport manager tags each report with its radio),
  a recovery clears only its own radio's warning, and the
  degraded-start and wake-lock warnings stand beside them. Still
  never run on a phone — inference from the code, not a phone
  measurement.
* **Stale radio reports and the delivered-message notice
  (Dec/2026):** radio callbacks are asynchronous, but the service
  accepted every report at face value — a retry replaces the
  radios, yet a late report from the previous attempt could write
  its warning into the new attempt or clear a warning the new
  radio had just reported, a report fired while a failed start was
  stopping overwrote the FAILED record, and one arriving after
  STOP re-posted the notification of a stopped mesh. Reports now
  carry their start attempt's generation and a dead attempt's are
  dropped. The same batch closes the last notice path that bypassed
  the warning composition: a delivered message posted the plain
  "running" line unconditionally, erasing DEGRADED from the
  foreground notice (what a tester with the screen locked sees)
  while the radio was still down. Still never run on a phone —
  inference from the code, not a phone measurement.
* **Pre-existing Wi-Fi Direct group adoption (Dec/2026):** start
  never asked the framework whether this phone was already in a
  P2P group (paired from Settings, left over from an earlier run,
  or formed by a pending invitation after STOP — stop also never
  cancelled the invitation or discovery). The connection
  broadcast is not sticky, so `grouped` stayed false,
  `createGroup` kept failing BUSY (we are the busy ones), and
  every broadcast returned false. Start and a BUSY group-creation
  failure now query the connection info and adopt a formed group
  through the ordinary path; stop cancels the pending invitation
  and discovery before removing the group. Still never run on a
  phone — inference from the WifiP2pManager contract, not a phone
  measurement.
* **Per-subsystem status warnings (Dec/2026):** warnings were kept
  per radio, but the subsystems inside a radio also fail and
  recover independently — the BLE scan restarting erased a
  standing advertising failure (phone invisible to discovery,
  status line healthy), and the Wi-Fi Direct group forming erased
  a standing relay-server failure (no client could connect,
  status line healthy). Reports now carry their subsystem
  (advertising / scan / GATT server / link / frame on BLE; group /
  relay / relay-client / uplink / frame on Wi-Fi Direct) and a
  recovery clears only its own subsystem's warning. The same
  batch closes the scan warning that never cleared: an
  asynchronous `onScanFailed` reported the error without marking
  the failure, so the next scan window started cleanly and said
  nothing, leaving a transient scanner exhaustion on the status
  screen for the rest of the test; dropped-frame and
  dead-relay-client warnings likewise clear on the next handled
  frame / accepted client instead of standing forever. Still
  never run on a phone — inference from the code, not a phone
  measurement.
* **Whole-radio warning supersedes subsystem warnings
  (Dec/2026):** switching Bluetooth or Wi-Fi off and back on
  restarted the transport, but the restart resets its failure
  flags, so a subsystem that came back healthy (advertising,
  scan, GATT server) reported no recovery and its pre-toggle
  warning stood on the status line for the rest of the test —
  a recovered radio recorded as broken; a Wi-Fi Direct relay
  warning likewise outlived a restart that made the phone a
  client, where no relay ever runs to clear it. A whole-radio
  report (radio off, or restart failed) now supersedes that
  radio's subsystem warnings, a subsystem still broken after
  the restart re-reports itself during the restart, and the
  other radio's warnings are untouched. Still never run on a
  phone — inference from the code, not a phone measurement.
* **Transient BLE link warnings clear on recovery (Dec/2026):**
  the only BLE link recovery was a fresh successful
  subscription, which a healthy link that simply stays up never
  repeats — one queued frame dropped after refused operations
  or one unconfirmed notification warned on the status line for
  the rest of the test while later frames flowed fine, and a
  write or notification that completed with a failure status
  was silent or log-only, so a lost frame left no record at
  all. Transient link failures now report and clear on the
  next confirmed write or notification; persistent limits (a
  granted MTU too small for full-size frames, a failed or
  impossible subscription, a dropped link) still clear only on
  a full subscription, so a successful small write cannot hide
  them. Still never run on a phone — inference from the code,
  not a phone measurement.
* **Group-owner-address warning clears when the address arrives
  (Dec/2026):** a Wi-Fi Direct client told a group had formed
  while the group owner's address was still null re-asks for
  the address with backoff, but that warning shared the
  "group" subsystem, whose only recovery fires on the
  ungrouped -> grouped edge — and grouped was already true
  when the address finally arrived, so "address is not known
  yet" stood on the status line for the rest of the test
  beside a working uplink. The warning now has its own
  subsystem and clears on any usable group report (address
  known, or this phone now the owner) and when the group
  drops. Still never run on a phone — inference from the
  code, not a phone measurement.
* **Group warning clears on any usable group report
  (Dec/2026):** the "group" subsystem's own recovery still
  fired only on the ungrouped -> grouped edge, but several
  group warnings are reported while already grouped — the
  framework channel dying under a formed group, a peer
  discovery/request failure arriving after the group formed,
  a create/connect throw racing an adopted group — and none
  is followed by a formation edge, so the warning stood for
  the rest of the test beside a working group. Group warnings
  are now tracked and clear on any usable group report (owner,
  or owner's address known; an address-less client report
  still clears nothing), moot discovery/request/create/connect
  failures while grouped are not reported at all, and a dead
  channel is re-initialized and then asked for the connection
  info, so a group that survived the channel death clears its
  own warning instead of waiting for a broadcast that may
  never come. A channel disconnect reported after stop or
  Wi-Fi off no longer writes a fresh warning beside the
  whole-radio one. Still never run on a phone — inference
  from the code, not a phone measurement.

* **Socket warnings clear when the role makes them moot
  (Dec/2026):** the relay, relay-client and uplink warnings could
  only be cleared from inside their own role — the relay warning
  only when the same server thread recovered or a give-up was
  restarted, the uplink warning only when an uplink connected —
  but a group drop or role flip resets the give-up flags and
  kills the threads, so a relay that failed, lost its group and
  then listened cleanly in the next group never cleared its
  warning, and an uplink warning stood beside a working relay
  once this phone became the owner (and the relay warnings
  beside a working uplink once it became a client). The three
  warnings are now tracked, cleared by their own recovery
  wherever it happens, and cleared as moot on a group drop and
  on any grouped report in the other role; a socket failure
  surfacing after a drop or flip is no longer reported at all.
  Still never run on a phone — inference from the code, not a
  phone measurement.
* **Late BLE callbacks after Bluetooth off (Dec/2026):** the
  whole-radio warning supersedes a radio's subsystem warnings
  when Bluetooth is switched off, but the BLE callbacks are
  asynchronous and most had no running guard — an advertising
  failure from before the toggle arriving after it wrote a
  fresh advertising warning beside the whole-radio one, and
  nothing ever cleared it: the restart resets the failure
  flag, so the successful re-advertise reported no recovery,
  and a recovered radio read as broken for the rest of the
  test. Late scan failures, notification failures, link
  reports and stale frames had the same hole, a duplicate or
  stale link drop reported over a healthy replacement link
  that had already cleared the warning, and late GATT server
  reports repopulated the subscriber/MTU maps the stop had
  cleared. Callbacks and reports from a transport that is not
  running are now dropped (the whole-radio warning is the
  record; a subsystem still broken after the restart
  re-reports itself), a link drop reports only when it
  actually dropped the registered link, and the frame-warning
  flag resets on stop in both transports. Still never run on
  a phone — inference from the code, not a phone measurement.
* **Late Wi-Fi Direct action failures (Dec/2026):** the same
  hole on the other radio — the WifiP2pManager action callbacks
  (discoverPeers, createGroup, connect) had no running or
  generation guard, so a failure from before Wi-Fi was switched
  off arriving after it wrote a fresh group warning beside the
  whole-radio one that nothing cleared until a group formed
  after the restart, and a failure from a superseded formation
  attempt (stop, Wi-Fi toggle, forming timeout) released the
  new attempt's forming flag — the create timer could then
  claim it and race a connect invitation with a rival group,
  the race the reconnect timer's generation guard exists to
  prevent — reported its stale reason over the new attempt,
  and burned the new generation's reconnect budget. Group
  reports from a transport that is not running are now
  dropped, a discovery failure from a dead channel is dropped,
  and create/connect failures act only for the forming
  generation that issued them. Still never run on a phone —
  inference from the code, not a phone measurement.
* **Late Wi-Fi Direct query answers (Dec/2026):** the query
  callbacks had the same hole the action callbacks just closed —
  `requestConnectionInfo` (both the address re-query and the
  existing-group adoption) and `requestPeers` accepted answers
  from any channel, but every restart (Wi-Fi toggle, STOP/START,
  channel re-initialization) replaces the channel, so an answer
  issued on the dead channel could arrive after the restart
  when the running check passes again: a stale
  `groupFormed=false` tore down the healthy new group, a stale
  formed answer adopted a removed group or connected the uplink
  to the old owner, a stale null burned the new group's address
  re-query budget, and a stale peer list claimed the forming
  flag for an invitation to a group owner that may no longer
  exist. Query answers now act only for the channel that asked
  (the peer listener captures it per request instead of being
  shared), like the discovery-failure callback already did.
  Still never run on a phone — inference from the
  WifiP2pManager contract, not a phone measurement.
* **Early-MTU BLE subscription (Dec/2026):** the CCCD
  subscription was enqueued from `onMtuChanged` alone, assuming
  service discovery always finished first — but on the symmetric
  two-phone setup both phones connect as clients over one ACL,
  so the second link (or a reconnect while the reverse link
  holds the ACL) can be told the already-negotiated MTU before
  its own discovery finishes. The subscription then ran against
  an undiscovered service table (no characteristic yet, or a
  descriptor write refused as a second outstanding operation
  during discovery), `subscriptionEnqueued` was never reset, no
  second `onMtuChanged` comes for an already-negotiated MTU,
  and `subscriptionDone` disarmed the link watchdog — peer -> us
  notifications dead for the life of the link, one-way BLE with
  a permanent warning; any transient CCCD failure was terminal
  the same way. The subscription is now enqueued only when both
  discovery and MTU are done, in either callback order (an
  already-negotiated MTU skips the redundant request), and a
  failed subscription retries boundedly (5 x 30 s) while writes
  continue. Still never run on a phone — inference from the
  GATT contract, not a phone measurement.
* **Field-test entry points (Dec/2026):** the foreground-service
  notice — what a tester with the screen locked sees (running /
  DEGRADED / FAILED) — had no content intent, so tapping it did
  nothing, its long warnings were truncated to one line, and its
  small icon was the generic system info icon; the app itself
  still carried the Android default launcher icon, indistinguishable
  from any other sideloaded debug build on the two or three test
  phones. The notice now opens the field-test screen on tap
  (reusing the existing screen), expands to the full warning
  text, and carries a mesh-nodes small icon; the app has an
  adaptive launcher icon (mesh nodes on dark green, verified in
  the built APK). Still never run on a phone — inference from
  the notification contract, not a phone measurement.
* **Declined-invitation Wi-Fi Direct wedge (Dec/2026):** the
  formation timeout was the only exit when an invitation was
  declined or expired, but a `groupFormed=false` report arriving
  while already ungrouped cleared the forming flag
  unconditionally — disarming that timeout (its compare-and-set
  then failed and it exited silently) while scheduling no
  reconnect, because the reconnect chain only starts on a group
  drop and the broadcast restart only fires after that chain
  gave up. A late `removeGroup` broadcast from a dissolved lone
  group landing on a newer attempt wedged it the same way.
  Wi-Fi Direct stayed dead with a healthy status line until
  STOP/START erased the queued messages. A not-formed report
  now clears the flag only when a group actually dropped;
  while ungrouped it leaves the attempt to its timeout, which
  reports, cancels the pending invitation and re-enters
  discovery — and an invitation that was in fact still pending
  clears the flag when it forms. Still never run on a phone —
  inference from the WifiP2pManager contract, not a phone
  measurement.
* **Persistent BLE link warning erased by a transient one
  (Dec/2026):** link warnings come in two kinds — persistent
  limits (a granted MTU too small for full-size frames, a
  failed subscription) that a successful small write must not
  clear, and transient failures (one write or notification
  failing) that the next confirmed operation clears. The
  guard covered only persistent-after-transient. In the
  ordinary order — subscription succeeds at a small MTU and
  names the limit, then one write at range fails — the
  transient warning overwrote the persistent one in the
  service's one slot per subsystem, and the next confirmed
  write emptied the slot: the status line read healthy for
  the rest of the test while larger frames still never
  crossed BLE, and nothing re-reported the limit because its
  only reporter is the subscription callback a healthy
  already-subscribed link never repeats. The persistent
  message is now kept and restored when a transient warning
  clears, dropped only on a full-size subscription or stop.
  Still never run on a phone — inference from the code, not
  a phone measurement.
* **Late subsystem warnings beside the whole-radio one
  (Dec/2026):** most radio reports already dropped themselves
  when the transport was not running, because a failure from
  before Bluetooth/Wi-Fi was switched off can arrive after the
  whole-radio warning superseded that radio's subsystem
  warnings — and the restart resets the failure flags, so a
  subsystem that comes back healthy reports no recovery and
  the late warning stands beside a working radio for the rest
  of the test. Four reporters had no such guard: the BLE GATT
  server failure (reported after its lock, exactly where a
  toggle can land; the reopened server's service-added success
  saw the reset flag and cleared nothing), the unsupported-BLE-
  scanner report, and the Wi-Fi Direct relay-server and uplink
  failure helpers (their callers check the group first, but a
  toggle or STOP can land between that check and the report).
  All four now drop reports while not running; a subsystem
  still broken after the restart re-reports itself then.
  Still never run on a phone — inference from the code, not
  a phone measurement.
* **Wi-Fi Direct channel re-initialization retry (Dec/2026):**
  when the framework killed the WifiP2pManager channel, the
  listener assigned `initialize()`'s result unchecked — a null
  return (which start treats as Wi-Fi Direct unavailable) or a
  throw left the channel null for good: discovery and peer
  requests returned silently, create/connect reported "no
  channel" and burned the reconnect budget, the address
  re-query stood down while grouped, and nothing ever called
  `initialize()` again. A formed group's sockets hid it; once
  the group dropped, formation looped on the missing channel
  until STOP/START erased the queued messages. Every manager
  call now goes through `ensureChannel()`, which retries
  initialization (guarded against rival channels and a stop
  landing mid-retry), and the beacon-round broadcast retries
  too, asking the recovered channel for the connection info
  so the channel-death warning clears on a usable answer.
  Still never run on a phone — inference from the
  WifiP2pManager contract, not a phone measurement.
* **Ghost relay client after a group drop (Dec/2026):** the
  relay server handed each accepted socket to a new reader
  thread without the server generation, and the reader
  registered it checking only that the transport was running —
  but a group drop or role flip does not clear that flag, and
  the cleanup closes only the sockets registered at that
  instant (closing the ServerSocket does not close connections
  already accepted). A client accepted just before the drop,
  whose reader thread ran after the cleanup, registered as a
  ghost from the dead group: its frames were delivered and
  relayed, the lone-owner watchdog counted it as a client and
  never dissolved a rival group, and broadcast reported frames
  handed off into its writer queue, so a message too large for
  BLE was neither delivered nor queued for store-and-forward,
  with a success record. The reader now carries its server
  generation, registers only while that server is still live
  (check and registration atomic with the cleanup's generation
  bump and map clear), stops relaying when the generation
  dies, and its read-timeout warning is generation-checked
  too. Still never run on a phone — inference from the socket
  contract, not a phone measurement.
* **Stale GATT service-added answer (Dec/2026):** the
  `onServiceAdded` callback is asynchronous and shared across
  server generations, but it acted on whichever server was
  current when it arrived — a failure answer for a server a
  Bluetooth toggle or STOP had already closed could land after
  the restart opened a new server (the running check passes
  again by then) and close the healthy new server, clear its
  subscribers and write a gatt-server warning beside a recovered
  radio; a stale success likewise cleared the new server's
  failure flag before its own answer arrived. Only the current
  server's service object may now answer, checked under the
  same lock that registers it. Still never run on a phone —
  inference from the GATT server contract, not a phone
  measurement.
* **Failed radio restart retries (Dec/2026):** switching
  Bluetooth or Wi-Fi off and back on restarted that transport
  from the state broadcast — an edge, not a level — so a
  restart that failed once (permission revoked while the radio
  was off, Wi-Fi Direct `initialize()` returning a null channel)
  was never attempted again while the radio stayed on: the
  tester could fix the cause and wait, and the radio stayed
  dead for the rest of the test, with STOP/START (which erases
  queued messages) the only way back. A failed restart is now
  retried from `broadcast()` — the beacon round guarantees one
  every ~30 s on every transport, down radio included — spaced
  30 s, in both transports; the retry is armed only by a failed
  restart attempt (a radio that is simply off is never
  hammered, and switching it off again pauses the retry until
  the next on-edge), a repeated failure with the same message
  is not re-reported over subsystem warnings, and start/stop
  take the same lock so a retry cannot race them into rival
  workers or resurrect a stopped mesh. Still never run on a
  phone — inference from the code, not a phone measurement.
* **Failed first radio start retries (Dec/2026):** the restart
  retry above covered a radio toggled off after a successful
  start, but a radio that failed its FIRST start — Bluetooth off,
  a permission denied, `initialize()` returning a null channel —
  was disarmed twice over: its own `start()` unregistered the
  state receiver and dropped the callback, and the node stopped
  every transport whose start threw. Fixing the cause mid-test
  changed nothing; the mesh ran degraded on the surviving radio
  until STOP/START erased the queued messages, and the warning
  said so. A failed first start now stays armed like a failed
  restart (the transport declares `retriesFailedStart`, so the
  node leaves it armed beside the survivor; turning the radio on
  or the beacon-round broadcast retries it within ~30 s, an
  unchanged cause is not re-reported over the degraded-start
  warning, and no radio at all still fails the start and stops
  both for good). The degraded-start warning clears when the
  radio reports its restart, instead of claiming DEGRADED beside
  a recovered radio. Still never run on a phone — inference from
  the code, not a phone measurement.
* **BLE subscription retry pause (Dec/2026):** the CCCD
  subscription retry was the last bounded retry chain in either
  transport that still gave up for good — 5 retries 30 s apart,
  then nothing: the watchdog leaves a link alone once
  `subscriptionDone` opens the write gate, and the scan never
  reconnects an address already in `clientLinks`, so a transient
  cause lasting longer than ~2.5 minutes (a permission revoked
  and granted back, a stack answering GATT errors for a few
  minutes) left peer -> us notifications dead for the life of a
  link whose writes kept flowing, until STOP/START erased the
  queued messages — while the warning kept saying the
  subscription was being retried. Exhausting the chain is now a
  pause, like BLE advertising and every Wi-Fi Direct chain: the
  next broadcast (the beacon round, ~30 s) restarts it with a
  fresh attempt budget, claimed under the link lock so a burst
  cannot issue rival restarts; a refused retry-timer post pauses
  the same way instead of losing the retry. Still never run on a
  phone — inference from the code, not a phone measurement.
* **Stale GATT server callbacks (Dec/2026):** the service-added
  answer was identity-guarded, but every other GATT server
  callback — disconnect, MTU, notification-sent,
  characteristic/descriptor writes — names only the peer device,
  and one shared callback object served every server generation,
  so a report from a server a Bluetooth toggle or STOP already
  closed was indistinguishable from the new server's own once the
  restart made `running` true again: a stale disconnect removed
  the peer that had just re-subscribed to the new server (with its
  MTU and queued notifications), so notifications to it stopped
  while it believed itself subscribed and never re-subscribed; a
  stale MTU or descriptor write repopulated the maps the stop had
  cleared with a dead link's values; a stale notification-sent
  released the new server's in-flight notification to the same
  peer; a stale write's response would have gone out through the
  new server under the old request id. Each opened server now
  gets its own callback carrying its generation, current only
  once its service addition is issued and invalidated on stop
  and on a failed service addition; only the current generation
  acts. Still never run on a phone — inference from the GATT
  server contract, not a phone measurement.
* **Stale Wi-Fi Direct channel disconnect (Dec/2026):**
  `onChannelDisconnected` names no channel, and one shared
  listener served every channel generation, so a disconnect for
  a channel a Wi-Fi toggle or STOP already replaced was
  indistinguishable from the new channel's own once the restart
  made `running` true again: the stale report
  force-reinitialized the healthy replacement (discarding it, so
  every query and action already issued on it was dropped as
  stale), wrote a group warning beside the recovered radio, and
  scheduled a reconnect the formed group did not need; a
  duplicate disconnect for the same dead channel, delivered
  after its replacement was up, did the same. Each initialized
  channel now gets its own listener carrying its generation,
  current only once initialization returns a channel and
  invalidated on stop, on forced re-initialization and on a
  failed initialization; the death claim and re-initialization
  are atomic under the channel lock, and only the current
  generation acts. Still never run on a phone — inference from
  the WifiP2pManager contract, not a phone measurement.
* **Stale BLE advertising/scan callbacks (Dec/2026):** the
  advertise and scan callbacks name nothing that identifies the
  start they answer, and one shared callback object served
  every generation, so a report from an advertisement or scan
  window a Bluetooth toggle, STOP or beacon-change restart
  already replaced was indistinguishable from the replacement's
  own once the restart made `running` true again — the running
  guard alone could not tell them apart: a stale advertising
  failure marked the healthy new advertisement failed, cleared
  its beacon and burned a retry attempt (a stale
  permanent-cause failure reported advertising dead with no
  retry at all, this phone invisible to BLE discovery for the
  rest of the test); a stale success cleared the new
  advertisement's failure flag and attempt budget before its
  own answer arrived; a stale scan failure wrote a scan
  warning beside a working window; a stale scan result
  delivered a dead window's beacon and connected to a peer it
  had seen. Each issued advertising start and scan window now
  gets its own callback carrying its generation, current only
  once the start is issued under its lock and invalidated on
  stop, on failure (claimed, so a duplicate failure reports
  once) and, for scan, when the duty cycle closes the window;
  only the current generation acts. Still never run on a
  phone — inference from the advertiser/scanner contracts,
  not a phone measurement.
* **Stale GATT client connect/notification (Dec/2026):** every
  GATT client callback identity-guarded against a dropped and
  replaced link except two — a connection completing after its
  link was already dropped (watchdog, failed setup) ran service
  discovery anyway and, when that succeeded, left the old GATT
  connection open and unregistered for good (no watchdog watches
  an unregistered link, and the peer counts a connection this
  phone has forgotten), and a notification queued on the dead
  connection delivered its frame after the replacement
  subscribed, resurrecting a neighbor entry for a peer that had
  left. Both now act only for the registered link; the connect
  check runs under the registration lock so a connection
  completing before its link is inserted waits instead of
  being mistaken for stale. Still never run on a phone —
  inference from the GATT client contract, not a phone
  measurement.
* **Field-test screen cannot be pushed off itself (Dec/2026):**
  the neighbor listing was uncapped `wrap_content` above the
  weighted inbox, but the neighbor table legitimately holds up
  to 256 entries — a crowded room, or forged beacons filling
  the table, grew the listing past the screen and pushed the
  destination spinner, message input and SEND/SOS buttons off
  the bottom, so the tester could not send at all; several
  standing radio warnings did the same through the status
  view. The listing now shows 8 neighbors plus an "… and N
  more" line (full count on the status line, every neighbor
  still selectable in the spinner), and the status view is
  height-capped and scrollable instead of clipped. Still
  never run on a phone — inference from the layout, not a
  phone measurement.
* **Inbox cap (Dec/2026):** every other table in the node is
  capped — neighbors, routes, seen ids, sent ids — but the inbox
  was not: a long field test, or many fake identities each
  staying under the per-origin rate limit (30/min), grew it
  without bound, and the field-test screen copies it every 2 s,
  so memory and the copy both grew for the whole run. Both
  implementations now keep the newest 1,000 delivered messages,
  drop the oldest past the cap and count the drops
  (`inbox_dropped` / `inboxDropped`); the status line names the
  dropped count so a shortened history is never read as the
  whole record, and `on_message` still fires for every delivery.
  Still never run on a phone — inference from the code, not a
  phone measurement.
* **Partial-ACK bitmap cap (Dec/2026):** the last-ACKed bitmap
  table was the next unbounded one — an entry was dropped only
  on a reset ACK, so every fragmented packet addressed to this
  node left one entry behind for the whole run, completed or
  not (an incomplete packet's reassembly expires after 60 s;
  its bitmap entry did not). Both implementations now drop the
  entry when the packet completes and cap the table at 256
  entries, oldest evicted first (re-ACKing refreshes a packet's
  place); the only cost of an eviction is one repeat partial
  ACK. Still never run on a phone — inference from the code,
  not a phone measurement.
* **Route source-table cap (Dec/2026):** the route table was
  capped at 1,024, but Babel's source table beside it — the
  highest sequence number remembered per destination after its
  route is gone — was not: a retraction for a destination with
  no route still stored an entry, so one neighbor advertising
  retractions for ever-new destinations (route updates carry no
  rate limit) grew it without bound inside the 90 s expiry
  window. Both implementations now cap it at 1,024 destinations,
  evicting the oldest entry with no live route (re-remembering
  refreshes an entry's place, and a locally removed route's entry
  is moved to the newest place); an entry backing a live route is
  never evicted, a retraction that cannot be remembered is simply
  ignored, and a new route is rejected rather than stored
  unremembered. The only cost of an eviction is that a stale
  advertisement for that destination can be learned again, as
  after expiry. Still never run on a phone — inference from the
  code, not a phone measurement.
* **Packet-heard neighbor expiry and cap (Dec/2026):** a beacon
  neighbor is bounded by the presence table (256) and expires
  after 90 s of silence, but a neighbor learned only because it
  handed this node a packet was in neither table — it never
  expired and nothing capped it (reproduced: 300 distinct
  packet-only senders, presence table empty, a far-future prune
  removed none, and the node itself could be recorded as its own
  neighbor). Every sender that ever spoke stayed a "current
  neighbor" for the whole run, and that stale set is what the
  queued-send retry and the Android reached-neighbors
  approximation read, so a packet for a long-gone peer could
  count as handed to a neighbor and leave the store-and-forward
  queue without reaching anyone. Both implementations now expire
  packet-heard neighbors on the same silence horizon as beacon
  neighbors, cap them at 256 with the longest-silent forgotten
  first (speaking again refreshes a sender's place, an accepted
  beacon moves it under the presence table's expiry), and never
  record this node — current id or retired alias — as its own
  neighbor from a relayed packet or an echoed beacon. Still
  never run on a phone — inference from the code, not a phone
  measurement.
* **Contact-key cap (Dec/2026):** a beacon neighbor's learned
  X25519 key expires with the neighbor, but a rotation announcement
  is flooded and carries the new key for a node that may never have
  been a neighbor here — and that key was in no expiry and nothing
  capped it (reproduced: 300 distinct rotations, 300 keys, no
  neighbors, a far-future prune removed none), so every identity
  that ever rotated left one entry for the whole run, even after
  the rotation registry evicted the rotation itself. Both
  implementations now cap learned keys at 1,024 (the registry's own
  size), least recently learned-or-used forgotten first, and never
  forget a current beacon neighbor's key while a rotation-only key
  can go — evicting a neighbor in range would silently downgrade
  its next message to plaintext, and a rotation flood must not be
  able to do that. Still never run on a phone — inference from the
  code, not a phone measurement.
* **Wi-Fi Direct relay-client cap (Dec/2026):** the BLE side caps
  its GATT client links, but the group owner's relay server
  accepted clients without bound — and its socket listens on
  every interface, so anything that can reach the phone (a group
  member, or a device on the same LAN while the phone is also on
  home Wi-Fi) could open connections indefinitely, each holding
  a reader thread, a writer thread and a slot in every broadcast
  and relay fan-out. The relay now serves at most 32 clients
  (far above a group's realistic client count and the two-phone
  field test, with headroom for stale reconnect entries waiting
  out the read timeout); a reconnect under an already registered
  key replaces its entry and is never refused, the cap is
  checked before spawning the reader thread and again under the
  registration lock, and refusals are reported once per full
  episode. The relay-client warning now also clears only when a
  client actually registers, not when a connection the relay
  then refuses is accepted. Still never run on a phone —
  inference from the socket contract, not a phone measurement.
* **Forged TCP origin (Dec/2026):** the Python TCP entry recorded
  a packet's claimed origin — as heard via TCP (the
  store-and-forward heuristic, SPEC section 6.4) and as the direct
  sender noted as a neighbor — before any verification, the same
  hole the Kotlin core already closed for radios that cannot name
  their sender. A forged packet naming any victim taught both
  tables (reproduced: 301 forged origins, 301 heard entries, the
  neighbor table filled with forgeries): a later send to that
  victim counted as reached via TCP the moment one peer accepted
  the frame and left store-and-forward without reaching anyone,
  and the heard set grew without bound. Only a genuine, unrelayed
  packet (signature valid, origin consistent with its key, not
  revoked, full TTL) now teaches either table, and the heard set
  is capped at 1,024 ids, least recently heard forgotten first —
  forgetting only queues a send for retry instead of counting it
  reached. Python reference only (TCP is its transport; the
  Android radios already had the rule). Still never run on a
  phone — inference from the code, not a phone measurement.
* **Field-test guide synced to the current build (Dec/2026):**
  `docs/FIELD_TEST.md` still described the 2026-12-14 23:43
  build (old size, md5/sha256, 290 Python / 253 Kotlin tests)
  although seven later rounds changed the APK (screen push-off,
  inbox cap, partial-ACK bitmap cap, route source-table cap,
  packet-heard neighbor expiry/cap, contact-key cap, relay-client
  cap) — a tester verifying the hash would have concluded they
  held the wrong APK, or installed the stale copy the script
  warns against. The guide now names the current build
  (7,702,564 bytes, sha256
  `1328ef1794cf26cb89116ddf38158c6b7e91e38505088bd5d14a2d4b020b5f17`,
  299 Python / 261 Kotlin tests, apksigner verified), records
  what each of those fixes looks like failing in the test, and
  `android/BUILD.md`'s verified counts/APK facts match. Docs
  only; still never run on a phone.
* **Per-origin packet rate limiter in the Kotlin core
  (Dec/2026):** the Python reference limited valid packets to
  30/minute per origin since v0.7 (SPEC section 4.5), but the
  Android core — the code the field-test phones run — had no
  limiter at all, so one flooding or stuck-retry peer could fill
  the inbox, the store-and-forward queue and every relay path
  without bound (each table is capped, the intake was not).
  `Limits.kt` ports the limiter and the router enforces it after
  signature verification (forged packets never consume a budget;
  a better-TTL copy is not charged twice), with the 5-minute
  block on crossing. The same batch fixes the eviction both
  implementations share: the tracked-sender table evicted the
  earliest-tracked origin whatever it was doing, so a few
  one-packet Sybil identities evicted a flooder inside its block
  and erased the block (reproduced), and an active sender's spent
  budget reset the same way; eviction now forgets the least
  recently active origin that is not currently blocked, and
  querying an untracked origin's count no longer creates an
  entry that evicts somebody. Still never run on a phone —
  inference from the code, not a phone measurement.
* **Forged rotation/revocation cannot block the genuine frame
  (Dec/2026):** both handlers wrote the flood seen-set before
  verification, so a forged revocation naming the victim (the
  revoked `node_id` is public) pre-poisoned it and the genuine
  revocation of a compromised key read as a duplicate — never
  applied or flooded, the compromised key kept working
  (reproduced in both implementations); a forged rotation copy
  racing ahead of the genuine announcement did the same. Frames
  are now remembered only once the registry accepts them
  (applied, or a duplicate already recorded); a rejected frame
  is forgotten at once, at the price of one verification per
  forged copy. Still never run on a phone — inference from the
  code, not a phone measurement.
* **Forged ACK cannot block the genuine ACK at a relay
  (Dec/2026):** the originator verified before remembering, but a
  relay — which does not know the destination — remembered and
  forwarded under (packet_id, bitmap) alone, so a forged ACK
  injected mid-path with the genuine bitmap (signed with the
  attacker's own key, or carrying the destination's public key
  with a garbage signature) poisoned the relay's seen set and the
  genuine ACK read as a duplicate and was eaten there: the sender
  reported failure for a delivered message (reproduced; the SPEC
  carried this as a known open gap). Relays now verify the
  signature against the signer key in the frame and deduplicate
  per signer, in both implementations: the garbage-signature copy
  is dropped unremembered, the own-key forgery is a different
  entry from the genuine ACK and still dies at the origin, and
  genuine copies still deduplicate. Still never run on a phone —
  inference from the code, not a phone measurement.
* **Forged beacons cannot rate-limit the genuine neighbor
  (Dec/2026):** the beacon rate limiter timestamped every frame
  before verification, keyed by the unauthenticated `node_id` in
  the frame, so a flood of forged beacons naming a victim (its
  public key is public) kept renewing the victim's 0.5 s window and
  every genuine beacon landed inside it — discovery of that
  neighbor suppressed for as long as the flood lasted, its entry
  expiring after 90 s (reproduced in both implementations). The
  clock now only advances on an accepted beacon, like the packet
  rate limiter counting only valid packets: forged, replayed,
  future-dated and table-full frames change nothing, at the price
  of one verification per forged frame. Still never run on a
  phone — inference from the code, not a phone measurement.

* **Complete ACK means delivered, not just verified
  (Dec/2026):** the destination sent the complete ACK and
  remembered the completion as soon as a fragmented packet
  reassembled and verified — before routing it. The router can
  still drop a verified packet addressed to the destination: the
  origin crossed its per-origin rate-limit budget (SPEC 4.5), or
  its key was revoked. The sender then reported delivery for a
  message that never reached the inbox, and the remembered
  completion answered every retransmission with the same complete
  ACK, so the loss was permanent and invisible (reproduced: the
  second reliable message over a 1-packet budget reported
  delivered, inbox unchanged). Both implementations now route
  first and confirm only a delivered (or duplicate) packet;
  anything else draws the empty-bitmap reset, so the sender
  retransmits, gives up honestly and stores the packet. Still
  never run on a phone — inference from the code, not a phone
  measurement.
* **Packet id reused by another origin is not a duplicate
  (Dec/2026):** flood deduplication and store-and-forward keyed on
  `packet_id` alone, but an id is only unique per origin — the
  origin chooses it and it travels in cleartext. Any node that
  learned a packet's id could race a validly signed packet of its
  own reusing that id ahead of the genuine one, and the genuine
  packet then read as a duplicate at that node: neither delivered
  nor relayed (reproduced: a fake SOS ahead of the real one, same
  id, real one dropped). In the store the reused id replaced the
  stored genuine packet when its TTL was higher, or blocked it
  from being stored when lower, so the retry sent the wrong
  packet or never sent the genuine one. Both implementations now
  key deduplication and store entries on (`packet_id`, `origin`);
  a forged copy claiming the genuine origin still cannot poison
  the entry, because only verified packets are remembered. Still
  never run on a phone — inference from the code, not a phone
  measurement.
* **ACK and fragment tables are destination-aware (Dec/2026):**
  deduplication learned that an id is only unique per origin, but
  the ACK/fragment tables still keyed on `packet_id` alone. A node
  that had sent (best-effort) or was tracking a packet with id X
  ate every ACK naming X — including the genuine ACK, signed by a
  different destination, for another origin's packet reusing X —
  so that sender reported failure for a delivered message
  (reproduced). A relay that had completed a packet X addressed
  to itself likewise answered fragments of a different packet X
  addressed elsewhere from its completion table, signing a
  complete ACK it had no right to sign and swallowing every
  fragment instead of reassembling and relaying it (reproduced).
  Both implementations now relay an ACK the tracker rejects or
  whose signer is not a destination this node sent that id to,
  answer completed ids only for fragments addressed here, key
  breadcrumbs by (`packet_id`, destination) — the fragment names
  its destination and the ACK's signer names it too — and key the
  last-partial-ACK bitmap by (`packet_id`, total). Still never
  run on a phone — inference from the code, not a phone
  measurement.
* **Forged fragment cannot poison the ACK breadcrumb (Dec/2026):**
  a relay recorded its ACK return path from the first fragment it
  heard for a packet — first receipt wins — but fragments are
  unauthenticated (CRC32 only) and the `packet_id` travels in
  cleartext, so one forged fragment naming a learned id, raced to
  the relay before the genuine fragments, planted that path at
  the attacker. Every genuine ACK was then unicast to that
  reachable wrong neighbor, the flood fallback never fired, and
  the sender reported failure for a message the destination had
  delivered (reproduced). Both implementations now record the
  breadcrumb only when a reassembly completes and verifies, from
  the neighbor that delivered the completing fragment, keyed by
  the packet's own destination. Still never run on a phone —
  inference from the code, not a phone measurement.

* **Reassembly is destination-aware (Dec/2026):** the ACK and
  fragment tables learned that an id is only unique per origin,
  but the reassembler itself still keyed its partials by
  (`packet_id`, TTL, total) alone. Two packets reusing one id for
  different destinations -- the id travels in cleartext, and the
  destination travels in the fragment header -- interleaving at
  a relay swallowed each other's fragments as duplicates (first
  writer per index): only one packet ever completed, the other
  was lost at the relay, and a destination could snapshot, and
  partial-ACK, a bitmap lent by a same-id packet addressed
  elsewhere that it was relaying (reproduced). Both
  implementations now key partials by (`packet_id`, TTL, total,
  destination) -- a broadcast's absent destination is its own
  key -- and the snapshot a destination ACKs from names its own
  destination. Still never run on a phone — inference from the
  code, not a phone measurement.
* **Completed id answers only its own packet (Dec/2026):** the
  destination's completed-fragment table keyed on `packet_id`
  alone, but an id is only unique per origin. A different packet
  reusing a completed id, addressed to the same destination, had
  every fragment answered from that table and swallowed: with the
  same fragment count the sender reported delivery of a message
  the destination never received, and with a different count the
  destination answered with the completed packet's total, which
  the sender's tracker ignored, so it reported failure for a
  reachable destination (both reproduced). Both implementations
  now key the table by (`packet_id`, total) and store the SHA-256
  of each completed chunk: a late fragment draws the complete ACK
  only when its chunk is really a chunk of the completed packet,
  and a mismatching chunk drops the entry and reassembles like
  any other packet. Still never run on a phone — inference from
  the code, not a phone measurement.

* **Store-and-forward queue persistence on Android (Dec/2026):**
  the Kotlin `PacketStore` was in-memory only and `MeshService`
  built the node without one, so every queued packet — the ones
  the screen had honestly promised were queued for retry — was
  erased by STOP/START or process death, while the identity
  already persisted; the Python, JavaScript and Rust stores all
  persist the queue. The Kotlin store now takes an optional path
  and mirrors `rmp/store.py` exactly: the same JSON file keyed
  `origin:packet_id` with `stored_at` in epoch seconds (a file
  written by either implementation loads in the other), rekeying
  legacy bare-id keys from the stored packet, dropping malformed
  entries, starting empty on a corrupt file instead of crashing,
  atomic temp-file-plus-rename saves on every change, and a save
  failure recorded in `lastSaveError` instead of thrown into the
  radio callbacks (the Rust store's approach). `MeshService`
  passes `store.json` in the private files dir beside
  `identity.pem`, so queued packets now survive STOP/START and
  process death; the inbox, seen ids and neighbor state remain
  in-memory. 11 new Kotlin `:core` tests (298 total) cover the
  round trip, replacement, corruption, legacy keys, expiry, cap
  eviction, a hand-written Python-format file and save failure.
  Still never run on a phone — inference from the code, not a
  phone measurement.

* **Key rotation persists on Android (Dec/2026):** `MeshService`
  loaded `identity.pem` at start, but the Kotlin node never knew
  that path, so `rotateIdentity` swapped the identity only in
  memory — STOP/START or process death resurrected the retired key
  the rotation announcement had just told peers to stop using,
  while the JavaScript and Rust nodes re-save on rotation. The
  Kotlin node now takes an optional `identityPath` (the service
  passes `identity.pem` in the private files dir) and re-saves the
  new identity over it before the announcement is broadcast, so a
  crash mid-rotation restarts as the new address; a save failure
  throws with the rotation applied locally but not announced,
  mirroring the JavaScript/Rust nodes. The retired-address alias
  itself is still not persisted, as in the other implementations.
  2 new Kotlin `:core` tests (300 total). Still never run on a
  phone — inference from the code, not a phone measurement.

## v0.7 — LoRa and scale

* **Routing at scale:** ✅ evaluated in the Python reference
  (Dec/2026, 184 tests) — `scripts/scale_sim.py` +
  `docs/ROUTING_AT_SCALE.md`: on a grid with ~8 neighbors per node,
  one message costs 9 transmissions at 10 nodes and ~79 at 200 nodes
  (the 5-hop neighborhood, capped by TTL 5), 5–25× the shortest path;
  delivery within TTL 5 is 100% at every size, while overall delivery
  falls as pairs end up more than 5 hops apart. The evaluation also
  found and fixed a flooding bug (see `docs/ROUTING_AT_SCALE.md`): a
  node that first heard a packet via a long detour remembered the
  dead copy and lost the live one — now TTL-0 copies are dropped
  without being remembered and a copy with more hops left is
  re-relayed (mirrored in the Kotlin `Router`, 164 `:core` tests).
* **Distance-vector routing (Babel-inspired):** ✅ implemented in
  the Python reference and the Kotlin port (Dec/2026, 214 Python
  tests, 190 Kotlin `:core` tests) — Babel was chosen on
  2026-12-08 (BATMAN and OLSR set aside). One route per destination
  (metric in Babel units: 256 per hop, infinity 65,535), Babel's
  feasibility condition, signed route-update frames to neighbors
  only (at most 2 entries per frame, 192 bytes — inside a LoRa
  frame), damped triggered updates (new routes and retractions
  only), unicast to the next hop with a flood fallback, TTL still 5.
  Measured (`docs/ROUTING_AT_SCALE.md`, 3 seeds × 8 pairs per size):
  routed transmissions per delivered message equal the shortest path
  at 10, 25, 50 and 200 nodes (1.67, 2.50, 2.55, 3.17) and 1.02× at
  100 nodes (3.76 vs 3.69 — one packet took a longer path before its
  route's metric had settled); delivery within TTL 5 is 100% at
  10–100 nodes and 6/7 at 200 nodes (a 6-hop route for a 4-hop pair
  was killed by TTL 5 — metrics settle about one hop per periodic
  round, so 3 rounds do not cover a ~20-hop diameter). Measured
  since (`scripts/measure_churn.py`, Dec/2026, 264 Python tests,
  220 Kotlin `:core` tests): TTL-relevant routes settle in ~5
  rounds at 25–200 nodes, and with them settled delivery within
  TTL 5 is 100% at every size — the 6/7 at 200 nodes was unsettled
  metrics, not TTL; overall delivery there is 7/24 only because
  41% of random pairs are within 5 hops at all (the topological
  ceiling: 100% at 25 nodes, 92% at 50, 66% at 100). See SPEC
  section 4.7 and `docs/ROUTING_AT_SCALE.md`.
* **ETX-like link quality:** ✅ done in the Python reference and the Kotlin port
  (Dec/2026, 244 Python tests, 216 Kotlin `:core` tests) — a node measures the
  beacon-reception ratio of each neighbor (a gap in the strictly increasing
  beacon counter means beacons were lost — no extra traffic, no frame change)
  and the link costs 256 / ratio, capped at 4,096 (a link that delivers 1
  beacon in 16, the worst the 16-beacon window can measure); a new neighbor
  is assumed good until its beacons prove otherwise. A refresh re-costs a
  route in place when only the local link cost moved — the next hop never
  changes on a refresh, and a higher metric advertised by the neighbor is
  still rejected, so counting to infinity stays impossible. Measured
  (`scripts/measure_link_quality.py`, 3 seeds × 10 messages): a triangle
  with a 75%-loss direct link and a clean two-hop path — the direct route
  costs ~1024 against 512 via the relay, so the router takes the clean
  path; 2.0 transmissions per message against 4.8 with a flat cost (2.4×
  cheaper); delivery 100% in both modes (the flood fallback rescues a lost
  direct send). Still open: the window starts at the first beacon received,
  so a bad link can look good for the first minutes, and a metric increase
  propagates slowly downstream (a neighbor keeps the old lower metric until
  the route expires). See SPEC section 4.7 and `docs/ROUTING_AT_SCALE.md`.
* **Convergence under churn and TTL-5 reach:** ✅ measured in the Python
  reference and the Kotlin port (Dec/2026, 265 Python tests, 221 Kotlin
  `:core` tests) — `scripts/measure_churn.py` + `docs/ROUTING_AT_SCALE.md`,
  3 seeds × 8 pairs per size: converge a mesh from scratch, kill the
  busiest relay, send messages the moment it dies, then add a newcomer.
  Reachability converges in 1 round and metrics in ~4–6 rounds from
  scratch (about one round per hop of diameter); the dead relay is
  detected in 4 rounds (120 s: 90 s neighbor expiry plus one
  advertisement round); metrics re-settle in 9.3 rounds at 25 nodes and
  12.3 at 50; a newcomer joins in 3.7–5.7 rounds; delivery after
  reconvergence is complete (24/24, 19/19 within TTL). Messages sent
  the moment the relay dies deliver 24/24 within TTL at 25 nodes and
  19/19 at 50 (flood fallback, 4.3–8.2 transmissions per delivered
  message) — the one loss that used to be there is diagnosed and fixed
  in v0.8 (Dec/2026, `scripts/diagnose_gap.py` +
  `tests/test_gap_diagnosis.py`): TTL exhaustion at the flood
  fallback — 3 hops spent walking to the dead relay's neighbor, flood
  restarted with TTL 2, live detour 3 hops, copy arrived at the
  destination with TTL 0 and was dropped; the loss was intermittent
  (~half the runs with the same seed) because the via-victim route and
  the detour tie exactly and the route table keeps the first-arrived.
  The fix: the flood fallback restarts the TTL to 5 (SPEC section 4.7)
  — only a failed directed send restarts it, so TTL 5 still caps flood
  reach from the origin; the price is flood cost at 50 nodes (8.2 vs
  4.5 transmissions per delivered message), and the restart also
  extends reach past the origin's TTL (22 of 24 gap pairs delivered
  at 50 nodes, including 3 more than 5 hops away). The other two
  candidates (TTL only for floods, keeping alternate routes) were set
  aside with reasons, not rejected — see SPEC section 4.7. TTL-5 reach
  with settled routes:
  delivery within TTL is 100% at 25, 50, 100 and 200 nodes at exactly
  the oracle cost (2.2, 2.7, 4.1, 3.4 transmissions per delivered
  message). No hardware testing is available for this project, so
  field behaviour is inferred from datasheets instead of measured on
  phones: `docs/HARDWARE_EXPECTATIONS.md` (LoRa time-on-air, duty
  cycle, battery, Android background limits) is the validation path
  until hardware exists — the field-test script
  (`docs/FIELD_TEST.md`) is fully prepped (install guide, 2-phone
  minimum path, recording checklist, Dec/2026) and waits on the project owner
  with two real phones. See SPEC
  section 4.7 and `docs/ROUTING_AT_SCALE.md`.
* **Routed fragments over LoRa:** ✅ implemented in the Python
  reference and the Kotlin port (Dec/2026, 218 Python tests, 194
  Kotlin `:core` tests) — a fragmented unicast packet with a known
  route sends each fragment to its next hop (a relay reassembles,
  then re-fragments and routes onward; the reliable sender routes
  its fragments the same way), with a per-fragment flood fallback
  when the next hop is unreachable. Measured
  (`scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs):
  routed fragments cost exactly the oracle — 6 fragments × the
  shortest path — at 10, 25 and 50 nodes (10.2, 13.8 and 16.2
  transmissions per delivered 500-character text in the latest run,
  against 636, 2,414 and 4,629 flooded — the flood got more expensive
  when fragments were versioned in v0.8, see below). The measurement
  found a real bug in *flooded* fragmentation: fragments of
  different TTL versions of one packet mix in the reassembler (the
  TTL is not signed), so the reassembled TTL is arbitrary and the
  flood lost 2–3 of 18 within-TTL pairs at 50 nodes — routed
  fragments do not suffer it. Fixed in v0.8 by fragment versioning
  (carry the TTL in the fragment). See SPEC sections 4.7/6.5 and
  `docs/ROUTING_AT_SCALE.md`.
* **Routed ACKs over LoRa:** ✅ implemented in the Python reference
  and the Kotlin port (Dec/2026, 223 Python tests, 197 Kotlin
  `:core` tests) — ACKs route back along the fragments' return path
  instead of flooding: every node remembers which neighbor first
  sent it a fragment of a packet (a breadcrumb, 256 entries), the
  destination unicasts each ACK to the neighbor that delivered the
  fragment, and each relay forwards it to its breadcrumb neighbor,
  with a flood fallback when the next hop is unreachable or no
  breadcrumb exists. The origin stops ACKs for packets it sent,
  including best-effort ones (it remembers the packet_ids it
  originated) — fixing the origin re-flooding its own packets'
  ACKs. No frame-format change was needed. Measured
  (`scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs): a
  routed long message now costs one transmission per ACK per hop —
  the same as its fragments (10.2, 13.8 and 16.2 ACK transmissions
  per delivered message at 10, 25 and 50 nodes, against 213–525 when
  ACKs still flooded); the total cost of a routed long message is
  now 35.6× cheaper than flooded at 10 nodes, 92.1× at 25 and 147.3×
  at 50 (v0.8 measurement; it was 14.6×, 38.5× and 67× before
  fragment versioning made the flood more expensive). Breadcrumbs
  help the flooded mode too (its ACKs fell from 287–790 to 90–145
  per message). The Android half landed in Dec/2026: the real BLE
  and Wi-Fi Direct transports now report the immediate peer as an
  opaque handle (device address / socket remote address) and send
  directed to one handle, and the node binds handle to node_id
  only from an accepted presence beacon (256-entry cap, expiring
  with the neighbor, stale entries dropped on rebind), so routed
  packets, routed fragments and breadcrumb ACKs go directed on
  Android instead of flooding — with the same flood fallback when
  no binding exists yet or the radio refuses. 6 new Kotlin `:core`
  tests (287 total, 314 Python tests) cover it with a fake
  peer-handle transport. Residual limits: a multi-client Wi-Fi
  Direct group's relayed beacons all arrive on the group owner's
  socket, so that handle rebinds to the latest sender and other
  directed sends flood until their next beacon (delivery
  preserved); a replayed genuine beacon arriving first binds the
  replaying handle until the node's next beacon. Inference from
  the code and the GATT/socket contracts, not a phone
  measurement. See SPEC section 6.6 and
  `docs/ROUTING_AT_SCALE.md`.
* **Real LoRa** (external module via USB/Bluetooth or dedicated radio):
  text messages over kilometers, using the compact encoding from v0.2.
* **Basic DoS defenses:** ✅ done in the Python reference and the
  Kotlin port (Dec/2026; the Kotlin limiter arrived with the
  field-test hardening above) — per-node rate limiting (30 valid packets/minute per
  origin by default, 5-minute block on crossing; forged packets fail
  verification first and never consume a budget), dropping packets
  from abusive senders, and the store-and-forward queue was already
  bounded (500 packets, FIFO). Measured: a 12-message flood through
  a relay with a budget of 5 delivers exactly 5, then the flooder is
  blocked, while a legitimate message still arrives. Still open:
  Sybil floods and floods of invalid packets (each still costs one
  signature verification). See SPEC section 4.5.
* **Authenticated ACKs:** ✅ done in the Python reference and the
  Kotlin port (Dec/2026, 144 tests) — ACK frames are signed with
  Ed25519 by the packet's destination (signer key + signature ride
  in the frame, keys 6–7; ~153 bytes even for 128 fragments, still
  inside a LoRa frame) and the sender only trusts ACKs that verify
  against the destination, so a forged ACK can no longer suppress
  retransmission or fake a delivery report. Measured: demo scenario
  8 — an attacker forges a "complete" ACK mid-send while a fragment
  is lost; the sender ignores it, resends only the missing fragment,
  and the message arrives complete. See SPEC section 6.6.
* **Key rotation and revocation** (official and node keys): ✅ done
  in the Python reference and the Kotlin port (Dec/2026, 176 Python
  tests, 162 Kotlin `:core` tests) — a node retires its key with a
  signed rotation announcement (old key signs "X is now Y", carrying
  the new X25519 key — 197 bytes, still inside a LoRa frame) and
  peers follow the move, keep encrypting to the new key, and still
  deliver packets addressed to the retired address (router alias).
  A key is killed with a signed revocation (175 bytes) — self-signed
  or by a trusted official key — and its packets are dropped
  network-wide; an official key that rotates moves the trust with
  it. First valid announcement wins; a revoked key cannot rotate.
  Measured: demo scenario 9 — B rotates, A follows and the next
  message is still encrypted; a packet to B's retired address still
  arrives; a compromised key is revoked and its packets dropped.
  Still open: a thief holding a stolen key can rotate it before the
  owner revokes it (race decided by arrival order), and a node that
  missed a revocation keeps accepting the key until the frame
  reaches it. See SPEC section 4.6.
* Pilot with the municipal Civil Defense: official channel with a real
  key, tested in a disaster drill.

## v0.8 — Fragment versioning

* **Fragment versioning (TTL-mixing fix):** ✅ done in the Python
  reference and the Kotlin port (Dec/2026, 231 Python tests, 204
  Kotlin `:core` tests) — each fragment carries the TTL of its packet
  version (CBOR key 8) and the reassembler keeps one partial per
  (packet_id, TTL), so fragments of different versions never mix and
  the reassembled TTL is the true hop count; a relay re-fragments the
  forwarded packet with the decremented TTL, and fragments without
  key 8 (older implementations) still reassemble under their own
  version. Testing the fix found a second half of the bug: with
  versions, the lowest version usually completes first, so the
  destination often reassembles the dead TTL-0 copy before any live
  one — a TTL-0 completion is therefore not remembered and not ACKed,
  so a later live version is still accepted. Measured
  (`docs/ROUTING_AT_SCALE.md`,
  `scripts/measure_routed_fragments.py`, 3 seeds × 8 pairs): flooded
  delivery within TTL 5 is now 100% at 10, 25 and 50 nodes (19/19
  within-TTL pairs at 50 nodes, against 16/19 before). The price is
  flood traffic: a node now forwards each version it completes, so
  flooded fragments cost ~2.2× more than before (636, 2,414 and
  4,629 transmissions per delivered 500-character text at 10, 25 and
  50 nodes, against 270, 1,013 and 2,118) and flooded ACKs ~2.4×
  more (90, 129 and 145 per message, against 29, 50 and 61). Routed
  fragments are unchanged — still exactly the oracle (10.2, 13.8 and
  16.2) — so the total cost of a routed long message is now 35.6×
  cheaper than flooded at 10 nodes, 92.1× at 25 and 147.3× at 50.
  Still open: the flood's cost (a hold-before-forwarding timer could
  forward only the best version, at the cost of latency), and
  multi-hop retransmission of a single fragment (a relay that already
  completed the packet cannot forward a lone retransmitted
  fragment). See SPEC sections 6.5/6.6 and `docs/ROUTING_AT_SCALE.md`.

* **Forged-fragment false delivery (adversarial review C1):** fixed
  locally in the Python reference, mirrored in the Kotlin port
  (Dec/2026, 268 Python tests; 222 Kotlin `:core` tests -- the
  Kotlin mirror was compiled and tested on 2026-12-12 and the
  debug APK was rebuilt from it for the field test, see
  `docs/FIELD_TEST.md`). Fragments are unauthenticated (CRC32 only), so
  one forged fragment with the genuine TTL/total won a reassembly
  slot; the destination ACKed the poisoned packet complete before
  verifying its signature, then dropped it -- the sender reported
  success for a message that never arrived (reproduced end-to-end:
  delivered=True, empty inbox). Now a complete ACK is sent and the
  completion remembered only after verification; on failure the
  destination discards the partial and answers with a signed
  empty-bitmap reset ACK, the sender's tracker clears its
  confirmations and retransmits everything, and delivery counts
  only on a single complete ACK (never the union of partial
  bitmaps). Partials are also keyed by fragment count, so a forged
  total cannot block the genuine version. Measured by the new
  adversarial tests: the forged-slot attack now delivers for real
  in 2 attempts (12 fragments); the forged-total attack delivers
  in 1. Residual, stated plainly: a forged fragment can still deny
  or delay a long message (re-poisoning every retransmission, or
  filling the 16 reassembly slots) -- it can no longer fake its
  delivery. Per-fragment authentication (signed fragment hashes)
  remains the longer-term fix. See SPEC sections 6.5/6.6.

## v1.0 — Usable standard

* Specification frozen and peer-reviewed (cryptography and networks).
* Reference implementation in a portable language (Rust or Go) in
  addition to Python.
* Interoperability tested between independent implementations.
  **Conformance vectors pinned in both implementations (Dec/2026):**
  `docs/INTEROP.md` — the fixed-key vectors
  (`android/core/src/test/resources/vectors.json`: 10 packets, 6
  fragments, signed ACKs/beacons/rotation/revocations/route
  updates) are now consumed by the Python suite
  (`tests/test_vectors.py`, 12 tests) as well as the Kotlin
  `VectorsTest`, so a wire-format change plus regeneration can no
  longer drift silently: it shows up as a deliberate diff both
  suites judge. Pinning them in Python immediately caught a real
  divergence — dict-as-is payloads (PAYMENT_INTENT, ACK) carried
  construction key order into the CBOR bytes, so the same packet
  re-encoded differently depending on the encoding it arrived in.
  All wire frames are now canonical CBOR in both implementations
  (decoders still accept the older spelling); only the
  payment-intent vector's bytes changed, same length.
  **Third implementation passing the vectors (Dec/2026):** `impl-js/`
  — a JavaScript wire layer written from the SPEC and the vectors
  (Node.js standard library only, no dependencies), decoding,
  verifying and re-encoding every vector byte-identically (44
  checks, including the SPEC 2.2 negative cases).
  **Third node joining a mesh (Dec/2026):** `impl-js/node.mjs` grows
  the wire layer into an independent node — identity, signed beacons
  with neighbor/key learning, automatic E2EE, controlled flooding
  (dedup, TTL, best-TTL re-relay, TTL-0 unremembered), per-origin
  rate limiting, store-and-forward, fragment reassembly on receive —
  and `tests/test_js_interop.py` runs it live between two Python
  nodes in simulation: beacons learned both ways, an encrypted text
  relayed by the JavaScript node and decrypted by the Python
  destination, a JavaScript-originated encrypted text and SOS
  delivered to Python nodes (14 JavaScript node checks, 328 Python
  tests). Honest limits: no transports/radio, flooding only (no
  distance-vector routing), no sending fragmentation or reliable
  ACKs, no rotation/revocation handling, no persistence — and the
  exchange is simulation, never a radio.
  **Fourth implementation passing the vectors (Dec/2026):**
  `impl-rs/` — a Rust wire layer with the same scope as
  `impl-js/rmp.mjs` (canonical CBOR/JSON, packets, fragments,
  signed ACKs/beacons/rotation/revocation/route updates, strict
  Ed25519 verification; library dependencies only `ed25519-dalek`
  and `sha2`), decoding, verifying and re-encoding every vector
  byte-identically (51 tests, including the SPEC 2.2 negative
  cases). It is the first slice of the portable reference
  implementation above, not the whole thing. Still open then:
  the Rust/Go reference node (routing, E2EE and transports in
  Rust) and peer review of the frozen spec.
  **Fourth node joining a mesh (Dec/2026):** `impl-rs/src/node.rs`
  grows the Rust wire layer into an independent node with the
  JavaScript node's scope — Ed25519 identity with signing, X25519
  encryption key, signed beacons with neighbor/key learning,
  automatic E2EE (the Python envelope), controlled flooding
  (dedup, TTL, best-TTL re-relay, TTL-0 unremembered), per-origin
  rate limiting, store-and-forward, fragment reassembly on
  receive — and `tests/test_rs_interop.py` runs it live between
  two Python nodes in simulation through a JSON-lines harness
  mirroring the JavaScript one: beacons learned both ways, an
  encrypted text relayed by the Rust node and decrypted by the
  Python destination, a Rust-originated encrypted text and SOS
  delivered to Python nodes. Where the JavaScript node and the
  Python reference/SPEC differ, the Rust node follows Python/SPEC
  (restarted-node beacon accepted; 0.5 s accepted-beacon gap,
  SPEC 4.4).
  **Distance-vector routing in the Rust node (Dec/2026):** the
  Rust node now also routes (SPEC section 4.7, mirroring
  `rmp/routing.py`) — route table with Babel's feasibility
  condition and source table (caps 1,024/1,024, 90 s expiry),
  ETX-like link costs from the beacon-reception window, signed
  route-update frames of at most 2 entries accepted only from
  current neighbors, damped triggered updates (new route or
  retraction only), one-shot retractions on neighbor expiry, and
  routed unicast through an optional directed-send callback with
  flood fallback (TTL restart on a failed directed send, as in
  Python). The interop suite proves it live in simulation: route
  tables converge both ways between Python and Rust (triggered
  updates included) and routed unicast goes directed to the next
  hop instead of flooding (28 Rust node tests, 79 Rust tests in
  total, 331 Python tests). Honest limits: no transports/radio,
  no sending fragmentation (so no routed fragments) or reliable
  ACKs, no rotation/revocation handling, no persistence — and
  the exchange is simulation, never a radio. Still open for the
  portable reference implementation: transports, rotation/
  revocation, fragment-sending and reliable ACKs in Rust, and
  peer review of the frozen spec.
  **Fragment-sending and reliable ACKs in the Rust node
  (Dec/2026):** the Rust node now also fragments and ACKs (SPEC
  sections 6.5/6.6, mirroring `rmp/fragment.py`/`rmp/ack.py`) —
  byte-identical LoRa fragments (at most 200 bytes, TTL-versioned)
  routed to the next hop with a per-fragment flood fallback,
  selective retransmission of only the missing fragments,
  delivery counted only on a single complete ACK signed by the
  destination (forged ACKs never complete it; an empty-bitmap
  reset clears confirmations; giving up stores the packet and
  reports what is missing), destination partial ACKs on bitmap
  change, a complete ACK only after verification and actual
  delivery (a poisoned reassembly draws a signed reset, never a
  false delivery; a TTL-0 completion is neither remembered nor
  ACKed), late duplicates answered from chunk hashes, and ACKs
  relayed back along breadcrumbs recorded only from verified
  reassemblies, directed with a flood fallback. Reliable rounds
  are caller-driven (`poll_reliable`) because the transmit
  callback cannot re-enter the node. The interop suite proves it
  live in simulation in both directions: a long encrypted text
  from Rust is answered by Python's signed ACKs until Rust
  reports delivery, and Python's reliable sender is completed by
  Rust ACKs (97 Rust tests, 332 Python tests). Honest limits: no
  transports/radio, no rotation/revocation handling, no
  persistence — and the exchange is simulation, never a radio.
  Still open for the portable reference implementation:
  transports and rotation/revocation in Rust, and peer review of
  the frozen spec.
  **Key rotation and revocation in the Rust node (Dec/2026):**
  the Rust node now also rotates and revokes (SPEC section 4.6,
  mirroring `rmp/rotation.py`) — a bounded key registry (1,024
  rotations and 1,024 revocations, oldest forgotten first;
  first valid announcement wins; a revoked key cannot rotate;
  chains resolve to the current address, and an id that rotated
  into a revoked one counts as revoked), flooded
  rotation/revocation frames (TTL 5) deduplicated only once the
  registry accepts them, so a forged copy racing ahead of the
  genuine frame cannot poison the seen set, own rotation to a
  fresh Ed25519+X25519 identity signed by the old key (the
  retired address kept as a delivery alias, the route table's
  self set and the beacon counter restarted), self-revocation
  and official revocation of another key, local blocks, packets,
  beacons and route updates from revoked keys dropped before
  routing, official-key trust moving on rotation, and the
  learned X25519 contact-key table (cap 1,024, a current
  neighbor's key never evicted by a rotation flood) so peers
  encrypt to the new key immediately. The interop suite proves
  it live in simulation in both directions: the Rust node
  rotates and Python follows it to the new address and key (a
  stale packet to the retired address still delivered through
  the alias), a Python node rotates and revokes and the Rust
  node follows, forwards the flooded frames and drops the
  revoked origin, and official revocations signed by each
  implementation are applied by the other under its trust list
  (109 Rust tests, 335 Python tests). Honest limits: no
  transports/radio, no persistence (the registry restarts
  empty, as in Python) — and the exchange is simulation, never
  a radio. Still open for the portable reference
  implementation: transports in Rust, and peer review of the
  frozen spec.
  **Transports in the Rust node (Dec/2026):** `impl-rs/src/
  transport.rs` mirrors `rmp/transports.py` (SPEC section 6) —
  the emulated `SimulatedMedium` (same profiles, positions,
  online/offline, per-pair link loss, delivery/loss records and
  `path_for`; deliveries returned for the caller to feed in,
  seeded xorshift deterministic per seed but not Python's
  sequence — emulation, never a radio) and a **real**
  loopback-TCP transport (127.0.0.1 only, Python framing:
  4-byte big-endian length + frame, one connection per send;
  received-frame cap 10,000,000 bytes, at most 64 concurrent
  connections, 5 s stall timeout) with `TcpNodeLink` wiring it
  to a `MeshNode` (broadcast to configured peers, directed to
  peers registered by node_id, `poll` feeding received frames
  in; an incoming connection still cannot name its node, SPEC
  section 6.4). The interop suite proves it over real sockets:
  Rust and Python beacons cross both ways, each side learns the
  other's X25519 key, and an encrypted text crosses each way
  with no frame handed between processes by the test. That
  exposed a real gap, fixed on the Python side: the Python node
  dropped non-packet frames arriving over TCP and never sent
  beacons/ACKs/route updates/rotation/revocation frames there,
  so TCP-only nodes could not discover keys or ACK a fragmented
  send; both implementations now carry every frame type over
  loopback TCP (115 Rust tests, 336 Python tests). Honest
  limits: no radio (emulated medium, same-computer TCP), no
  persistence. Still open for the portable reference
  implementation: peer review of the frozen spec.
* **Internal spec review and freeze candidate (Dec/2026):** the SPEC
  was reviewed against all four implementations — stale status claims
  corrected (Android compiles, never run on a phone; distance-vector
  routing with flooding fallback; current limits), and SPEC section
  14 now carries the implementation matrix, the conformance
  definition, the freeze rules (a wire change needs a changelog
  entry, a deliberate vectors diff, and every implementation updated
  or explicitly left behind) and adoption notes for messaging
  platforms and banks. No wire format changed; vectors untouched.
  A spec-consistency test pins the freeze claims so they cannot rot
  silently.
* **Adoption docs closed (Dec/2026):** the last documentation item
  from the hidden-clients gate (`docs/ACCEPTANCE.md`) is done — Rust
  gained a runnable example (`cargo run --example quickstart`: two
  nodes, signed beacons, end-to-end encrypted text over an in-memory
  wire, simulation labeled), the Kotlin `:core` README gained a
  quickstart whose exact code is kept compiling and passing as
  `QuickstartTest`, `docs/CONFORMANCE_AUDIT.md` is labeled a dated
  snapshot with the re-run command up top, and package versions are
  aligned on the freeze candidate (Python 1.0.0rc1, Rust, Android
  and Kotlin `:core` 1.0.0-rc.1). Remaining closing gates: final
  adversarial pass, re-running the hidden-client personas against
  the fixed tree, and the formal spec freeze.
* **Final conformance audit (Dec/2026):** `scripts/
  conformance_audit.py` runs all four implementations against the
  vectors in one command — Python vectors/spec/live JS+Rust interop
  (32 tests), JavaScript wire and node checks (44 + 14), the Rust
  suite (115 tests) and the Kotlin `:core` suite (287 tests) — plus
  a vectors-regeneration no-op check and document/tree consistency
  checks; a missing toolchain is an incomplete audit, never a pass.
  The 2026-12-15 run passed every check (`docs/
  CONFORMANCE_AUDIT.md`); it also caught and fixed a duplicated
  phrase in `docs/INTEROP.md` and stale toolchain paths in
  `android/BUILD.md`. Software evidence only — simulation, emulation
  and loopback TCP; no radio or field result is claimed.
* **Key rotation and revocation in the JavaScript node
  (Dec/2026):** the JS node now also rotates and revokes (SPEC
  section 4.6, mirroring `rmp/rotation.py`) — bounded key registry
  (1,024 rotations/revocations/contact keys, first valid
  announcement wins, a revoked key cannot rotate, chains resolve
  to the current address), flooded rotation/revocation frames
  (TTL 5) deduplicated only once the registry accepts them, own
  rotation to a fresh Ed25519+X25519 identity signed by the old
  key (retired address kept as a delivery alias, beacon counter
  restarted), self- and official-signed revocation (trust moves
  on an official's rotation), local blocks, and packets/beacons
  from revoked keys dropped before routing. The interop suite
  proves it live in simulation in both directions: each side
  follows the other's rotation (writing to the retired address
  arrives encrypted at the new one) and drops the other's revoked
  origin (18 JS node checks). Honest limits: no routing tables,
  no sending fragmentation/reliable ACKs, no transports/radio,
  no persistence — and the exchange is simulation, never a radio.
* **Fragmentation and reliable ACKs in the JavaScript node
  (Dec/2026):** the JS node now fragments and ACKs like the Python
  reference (SPEC sections 6.5-6.6) — with `maxFrameBytes` set
  (200 for LoRa) an oversized packet fragments on send and relay,
  the destination answers signed bitmap ACKs (partial only when
  the bitmap changes, complete only after verification *and*
  delivery, empty-bitmap reset on a poisoned or dropped
  reassembly, full ACK for a late duplicate whose chunk hashes
  match), and `sendTextReliable` resends only unconfirmed
  fragments for up to 3 attempts before giving up stored.
  Completion needs one complete ACK from the destination's key —
  never a union of partials — and forged ACKs neither fake
  delivery nor poison a relay's per-signer flood deduplication.
  Live interop in simulation both ways with Python (25 JS node
  checks). Honest limits: ACKs flood back (no routed breadcrumbs;
  the JS transport is broadcast-only), no routing tables, no
  transports/radio, no persistence.
* **Reassembly DoS limits in the JavaScript node (Dec/2026):** the
  JS reassembler was the wire layer's minimal one — no caps, no
  expiry — so one neighbor flooding first-fragments of ever-new
  packet ids grew the partial table without bound for the whole
  run, the exact hole the Python reference's limits close. It now
  mirrors them: at most 16 concurrent partials (a stranger's
  fragment is ignored when full; held partials are never dropped
  to make room), at most 1 MB held across partials, and a 60 s
  expiry from the first fragment on the node's clock, purged
  lazily on the next fragment (45 wire + 26 node checks). Still
  simulation only — no radio claim.
* **Transports in the JavaScript node (Dec/2026):**
  `impl-js/transport.mjs` mirrors `rmp/transports.py` (SPEC
  section 6) — the emulated `SimulatedMedium` (same profiles,
  positions, range/size/offline checks, per-pair link loss,
  delivery records and `pathFor`; `attach` wires a node's transmit
  callback to the medium and follows it across key rotation;
  seeded mulberry32 deterministic per seed but not Python's or
  Rust's sequence — emulation, never a radio) and a **real**
  loopback-TCP transport (127.0.0.1 only, Python framing: 4-byte
  big-endian length + frame, one connection per send;
  received-frame cap 10,000,000 bytes, at most 64 concurrent
  connections, 5 s stall timeout, non-loopback peers refused)
  with `TcpNodeLink` wiring it to a `MeshNode` (broadcast to
  configured peers, directed to peers labelled by node_id; a
  failed send marks the peer down so the node queues instead of
  believing it, and a successful probe retries the queue — the
  transmit contract is synchronous while a TCP send is not). The
  interop suite proves it over real sockets: JavaScript and
  Python beacons cross both ways, each side learns the other's
  X25519 key, and an encrypted text crosses each way with no
  frame handed between processes by the test (8 transport checks,
  349 Python tests). Honest limits: no radio (emulated medium,
  same-computer TCP), no routing tables, no persistence. Still
  open for JavaScript parity: routing tables and persistence.
* **Distance-vector routing in the JavaScript node (Dec/2026):**
  `impl-js/routing.mjs` mirrors `rmp/routing.py` (SPEC section
  4.7) and `impl-js/node.mjs` mirrors the Python wiring: route
  table with Babel's feasibility condition and the same-neighbor
  refresh re-costing exception, capped source table, 90 s expiry,
  signed neighbor-only route updates (at most 2 entries per
  LoRa-sized frame, byte-identical with the reference for fixed
  inputs), full-table advertisement on the beacon schedule
  (`startBeaconing`/`advertiseRoutes`), damped triggered updates
  (NEW routes and retractions only), neighbor-loss retractions
  that only remove routes via their sender, ETX-like link costs
  from the beacon-reception ratio, routed unicast and routed
  fragments through a directed `transmitTo` callback (the emulated
  medium and the in-memory link provide one), and the flood
  fallback with TTL restarted to 5 only on a failed directed send.
  Destination follows the rotation chain, rotation moves the
  table, revocation drops routes via the dead node silently. The
  node suite proves convergence and the next-hop path on the
  emulated medium (a bystander hears nothing of a routed send),
  and the interop suite converges route tables both ways against
  Python and routes unicast directed across implementations
  (45 wire + 40 node + 8 transport checks). Simulation and
  emulation only — no radio claim. Honest limits: ACKs flood back
  (no routed breadcrumbs), a broadcast-only transport floods
  unicast even with a route known, no persistence. Still open for
  JavaScript parity: persistence.
* **Persistence in the JavaScript node (Dec/2026):**
  `impl-js/identity.mjs` and `impl-js/store.mjs` mirror
  `rmp/identity.py` and `rmp/store.py`, file formats included: the
  identity is two PKCS#8 PEM blocks (mode 0600, atomic
  temp+rename, corrupt file throws instead of silently minting a
  new `node_id`, rotation re-saves the current identity), and the
  store-and-forward queue is the reference's JSON object keyed by
  `origin:packet_id` (`{destination, packet, stored_at, attempts}`,
  24 h expiry, 500-packet cap with oldest evicted, higher-TTL
  copy replaces keeping stored-at/attempts, attempts counted
  before each retry, corrupt file starts empty, legacy bare-id
  keys rekeyed). The node takes `identityPath`/`storePath` or
  `Identity`/`PacketStore` objects (the Python Node's shape) and
  stays in-memory without them; `pending` is now a snapshot of
  the store and `isQueued()` mirrors the reference. Seen/dedup
  ids, inbox, neighbors, routes and the key registry are not
  persisted — exactly what Python does not persist either. The
  interop suite proves the files both ways (Python-written
  identity + store load in JS and the queued packet delivers;
  JS-written identity + store, attempt count included, load in
  Python and deliver) — simulation, never a radio (45 wire + 44
  node + 8 transport checks, 352 Python tests). Honest limits: no
  radio, ACKs flood back (no routed breadcrumbs), a
  broadcast-only transport floods unicast even with a route
  known, one writer per file (no locking). Still open for
  JavaScript parity: routed ACK breadcrumbs.
* **Routed ACK breadcrumbs in the JavaScript node (Dec/2026):**
  the JS node now routes ACKs back along the fragments' return
  path like the Python reference (SPEC section 6.6, mirroring
  `rmp/node.py`): `receive(frame, fromNode)` names the delivering
  neighbor when the transport knows it (the emulated medium and
  `linkNodes()` do; the interop harness takes it as `from_node`),
  the destination sends each ACK — partial, complete, reset,
  late-duplicate full — directly to the neighbor that delivered
  the triggering fragment, and each relay forwards it to its
  breadcrumb neighbor, recorded only when a reassembly completes
  and verifies (never from a lone unauthenticated fragment, so a
  forged fragment cannot poison the return path), bounded at 256
  entries with first verified completion winning, keyed by
  (packet_id, destination). No breadcrumb, an unknown delivering
  neighbor, a broadcast-only transport or a directed send that
  reaches nobody falls back to flooding with per-signer
  deduplication unchanged, and the origin still stops ACKs for
  packets it sent. The node suite mirrors the Python routed-ACK
  tests in simulation: a flooded A–B–C long message draws one
  directed ACK transmission per fragment per hop and no flood,
  the no-breadcrumb and unreachable-next-hop fallbacks flood, the
  table bound/first-receipt rule holds, and a forged fragment
  plants nothing; the interop suite proves the JS destination's
  ACKs come back directed to the Python neighbor that delivered
  the fragments (45 wire + 49 node + 8 transport checks, 352
  Python tests). Simulation and emulation only — no phone or
  radio test is claimed. Honest limits: no radio; loopback TCP
  cannot name the delivering neighbor, so its ACKs flood, as in
  the reference. That closes the last recorded JavaScript
  parity gap.
* **Persistence in the Rust node (Dec/2026):**
  `impl-rs/src/identity.rs` and `impl-rs/src/store.rs` mirror
  `rmp/identity.py` and `rmp/store.py`, file formats included: the
  identity is two PKCS#8 PEM blocks (mode 0600, atomic
  temp+rename, corrupt file errors instead of silently minting a
  new `node_id`, rotation re-saves the current identity), and the
  store-and-forward queue is the reference's JSON object keyed by
  `origin:packet_id` (`{destination, packet, stored_at, attempts}`,
  24 h expiry, 500-packet cap with oldest evicted, higher-TTL
  copy replaces keeping stored-at/attempts, attempts counted
  before each retry, corrupt file starts empty, legacy bare-id
  keys rekeyed). The node takes `identity_path`/`store_path` or
  `Identity`/`PacketStore` objects in `NodeOptions` (the Python
  Node's shape) and stays in-memory without them; `pending()` is
  now a snapshot of the store and `is_queued()` mirrors the
  reference. Seen/dedup ids, inbox, neighbors, routes and the
  key registry are not persisted — exactly what Python does not
  persist either. The PKCS#8 PEM wrapping and the store JSON are
  hand-written over the wire layer's base64/JSON, so persistence
  added no dependency. The interop suite proves the files both
  ways (Python-written identity + store load in Rust and the
  queued packet delivers; Rust-written identity + store, attempt
  count included, load in Python, the signature verifies, and
  the packet delivers) — simulation, never a radio (123 Rust
  tests, 354 Python tests). Honest limits: no radio, one writer
  per file (no locking), and a store-file save failure keeps the
  in-memory queue and surfaces through `store_error()` where the
  reference raises. That closes the last recorded Rust parity
  gap.
* **Location sends in the JavaScript and Rust nodes (Dec/2026):**
  the LOCATION packet type was on the wire in every implementation
  and Python/Kotlin could send one, but the JS and Rust nodes had
  no `sendLocation`/`send_location`, and their SOS could not carry
  coordinates — a JS/Rust node could receive a location it could
  never originate. Both now mirror `rmp/node.py`: `sendLocation`
  (note defaulting to `""`, same payload shape) and SOS with
  optional latitude/longitude, both or neither (`sendSos(text,
  lat, lon)` / `send_sos_at(text, Option<(lat, lon)>)`, plain
  `send_sos` unchanged). Coordinates cross as CBOR floats and
  arrive intact in simulation (50 JS node checks, 124 Rust tests,
  354 Python tests). Simulation only — no radio claim.
* **Official announcements gated at delivery (Dec/2026):** SPEC
  section 9 always said a forged official announcement is discarded,
  but no node's delivery path actually checked the trust list — any
  key could sign a `BROADCAST` marked `official` and it landed in
  every inbox, with the CLI printing it as `[OFFICIAL ANNOUNCEMENT]`.
  All four implementations now gate local delivery: an official
  claim is delivered only when the signing key is on the node's
  trusted-official list (and the signature verifies), otherwise it
  is counted (`official_dropped` / `officialDropped`) and never
  shown. Relaying continues either way, because a downstream node
  may trust a different official key than the relay — dropping the
  packet at the relay would censor a legitimate announcement for
  everyone behind it. A plain broadcast claiming nothing official
  still delivers without a trust list and never borrows the official
  label (CLI and Android screen label only the gated claim); the CLI
  gained `--official-key` to configure trust out of band. Simulation
  only — no radio claim.
* **Broadcasts sendable through the public API (Dec/2026):** the
  official channel could sign an announcement and every node gated
  its delivery, but no node could *originate* a BROADCAST through
  its public API — tests injected packets through private transmit
  helpers, and an authority running a node (or the CLI) had no way
  to announce at all. All four implementations now expose
  `send_broadcast`/`send_official_announcement` (camelCase in
  JS/Kotlin), the CLI gained `/broadcast` and `/official`, a plain
  broadcast needs no trust, the official claim is delivered only
  where the sender's key is trusted (relayed undelivered in
  between), and a broadcast reaching nobody queues in
  store-and-forward like an SOS. Simulation only — no radio claim.
* **Payment intents sendable and gated at delivery (Dec/2026):** the
  signed payment intent (SPEC section 8) existed only as a Python
  helper module — no node could originate one through its public
  API, and delivery never checked the intent's own signature, so
  anyone could wrap an intent claiming someone else promised to pay
  (or inflating a genuine amount) and it landed in the payee's inbox
  as a "[PAYMENT]". All four implementations now expose
  `send_payment_intent`/`sendPaymentIntent` (CLI: `/pay <node_id>
  <cents> <currency> [memo]`), the intent is double-signed (its own
  signature over the canonical JSON of its eight fields, plus the
  packet signature), and delivery is gated like the official
  channel: payer must equal the packet origin, payee the packet
  destination, amount a positive integer, expiry in the future, and
  the intent signature must verify against the origin key —
  otherwise it is counted (`payment_dropped`/`paymentDropped`),
  never shown, and still relayed for the destination's own gate.
  Live interop in simulation both ways with Python for the
  JavaScript and Rust nodes, forged intents included. Even a
  delivered intent is only a signed promise — not money, settlement,
  balance, or double-spend protection. Simulation only — no radio
  claim.
* **Official revocation originatable in all four nodes
  (Dec/2026):** SPEC section 4.6 always let a trusted official key
  revoke another key, and every node applied such a frame — but
  only the JavaScript and Rust nodes could *originate* one through
  their public API; in the Python reference and the Kotlin port an
  authority had to build the frame by hand (`Revocation.create`)
  and flood it manually. All four now expose
  `revoke_other`/`revokeOther` (CLI: `/revoke-other <pubkey_hex>
  [reason]`): applied locally at once (neighbor, presence, learned
  key, routes and official trust in the revoked key dropped), and
  elsewhere it counts only where the revoker's key is trusted as
  official — an untrusted revoker's frame is ignored by receivers
  and not relayed by nodes that do not trust it, so it does not
  flood through them. Revoking one's own key delegates to
  `revoke_self`; a revoked node cannot revoke anyone. Simulation
  only — no radio claim (366 Python tests, 307 Kotlin `:core`
  tests).
* **Key lifecycle in the Python CLI, rotation persisted
  (Dec/2026):** every implementation could rotate/revoke through
  its library API, and the Kotlin/JS/Rust nodes re-saved the new
  identity over the file they were loaded from — but the Python
  reference had no `identity_path` at all and its CLI (how a person
  actually runs a node) exposed none of it: no `/rotate`, no
  `/revoke-self` for a compromised key, no `/block`, no
  `/location`, and the store-and-forward queue died with the
  process. The Python `Node` now takes `identity_path` and
  re-saves the new identity before broadcasting the announcement
  (a save failure raises unannounced, as in the other nodes), the
  CLI gained `/rotate`, `/revoke-self [reason]`,
  `/block <node_id> [reason]`, `/location <node_id> <lat> <lon>
  [note]` and `--store <file>` for a persistent queue, and sends
  from a revoked identity are refused in the prompt instead of
  crashing it (queued sends say so, like broadcasts already did).
  Simulation/loopback only — no radio claim (370 Python tests).
* **Official-trust API parity across the four nodes (Dec/2026):**
  the Rust node exposed `trust_official_key` /
  `remove_trusted_official_key` / `is_trusted_official`, but
  Python, JavaScript and Kotlin only exposed the raw mutable set,
  which callers had to poke with the right encoding (raw bytes,
  hex) — error-prone and inconsistent. All three now mirror the
  Rust semantics (idempotent trust, harmless removal, the raw
  32-byte Ed25519 key validated on entry; JS also accepts the
  64-char hex form its constructor accepts), the raw set keeps
  working, and the Python and Kotlin nodes gained the public
  `is_revoked`/`isRevoked` and `link_quality`/`linkQuality`
  queries JavaScript and Rust already had (unknown neighbor:
  `None`/`null`). Simulation only — no radio claim (373 Python
  tests, 55 JS node checks, 308 Kotlin `:core` tests).
* **Public route query parity (Dec/2026):** the Rust node exposed
  `route_to` (live route to a destination, rotation chain followed,
  `None` for self/broadcast/unknown), but Python, JavaScript and
  Kotlin only had the raw route table and a private helper, so an
  operator could not ask "how would a packet to X travel?" without
  poking internals. All three now expose `route_to`/`routeTo` with
  the Rust semantics, and the Python CLI gained `/routes` (known
  destinations, next hop and metric; empty means unicast floods).
  Simulation only — no radio claim (374 Python tests, 56 JS node
  checks, 309 Kotlin `:core` tests).
* **Identity-state query parity (Dec/2026):** the Rust node exposed
  its identity state — `rotation_for`, `revocation_for`,
  `is_revoked_self`, `old_node_ids`, `rotation_history` — but the
  Python, JavaScript and Kotlin nodes kept theirs private, so an
  operator could not ask "which addresses did I retire?", "am I
  revoked?" or "what killed that key?" without poking internals
  (the JavaScript node did not even keep the revocation objects or
  its own rotation history). All three now mirror the Rust
  semantics: one-hop rotation lookup, the signed revocation behind
  a dead id (a local block has none), own-revocation flag, and
  retirement-ordered snapshots of retired addresses and announced
  rotations. Simulation only — no radio claim (375 Python tests,
  57 JS node checks, 310 Kotlin `:core` tests).
* **Pending-queue query parity (Dec/2026):** the JavaScript and
  Rust nodes exposed their store-and-forward queue — `pending`
  (snapshot, oldest first, own vs relay copy named) and
  `pendingDropped`/`pending_dropped` (packets evicted to make
  room) — but the Python reference and the Kotlin port kept
  theirs behind the raw store, and neither store even counted
  evictions, so an operator could not ask "what is still queued,
  and was anything thrown away to make room?" without poking
  internals. Both now mirror the same semantics (`PendingEntry`
  with the derived relay flag — a retired alias still counts as
  own; reading prunes expired entries; expiry never counts as
  dropped), and the Python CLI gained `/pending`. Simulation
  only — no radio claim (377 Python tests, 311 Kotlin `:core`
  tests).
* **Clock-skew warning parity (Dec/2026):** the Python reference
  and the Kotlin port recorded a future-dated beacon's rejection in
  `last_beacon_warning` / `lastBeaconWarning` — a neighbor whose
  clock is far ahead never appears, discovery looks one-way with no
  radio cause, and the operator can fix a clock — but the
  JavaScript and Rust nodes rejected it silently. Both now mirror
  the same contract: the warning is set only after the signature
  verifies (a forgery cannot raise it), names the skew in minutes
  and the fix, clears when that neighbor's beacon is accepted
  again, and another neighbor's acceptance does not clear it.
  Simulation only — no radio claim (58 JS node checks, 86 Rust
  library tests).
* **Whole route-table query parity (Dec/2026):** the Rust node
  exposed `routes()` (every live route, sorted by destination),
  but Python, JavaScript and Kotlin only had the single-destination
  `route_to`/`routeTo` query plus the raw table, so an operator
  could not list the whole table without poking internals. All
  three now expose `all_routes`/`allRoutes` with the Rust
  semantics (expired routes pruned first, silently; snapshot list;
  empty means unicast floods), and the Python CLI's `/routes` now
  reads through the public query. Simulation only — no radio claim.
* **Neighbor-detail query parity (Dec/2026):** the Rust node exposed
  its beacon neighbors (`neighbors()` — name, keys, counter,
  last-seen, reception), but Python, JavaScript and Kotlin only had
  the raw presence table / neighbor map / heard-from set, so an
  operator could not list who is in range, under what name and how
  clean the link is without poking internals — the Python CLI's
  `/peers` printed bare ids. All three now expose
  `neighbor_infos`/`neighborInfos` with the same contract (live
  beacon neighbors sorted by node_id, snapshot copies, expired
  pruned by the query itself with the usual key/route cleanup and
  retractions; packet-heard neighbors without a beacon stay in the
  heard-from set only), and `/peers` shows name and link quality,
  marking heard-only neighbors as such. The same batch closes a
  known-key divergence: Python's and Kotlin's
  `known_encryption_key`/`knownEncryptionKey` returned an expired
  neighbor's key until a beacon round happened to prune it,
  despite documenting "(or has expired)" — both now prune first,
  like the JavaScript and Rust nodes (a rotation-learned contact
  key still survives; the id is still not resolved through the
  rotation chain, as in Rust), and Kotlin hands out a copy instead
  of the live array. Simulation only — no radio claim.
* **Packet-heard neighbor parity (Dec/2026):** SPEC section 4.2
  says a node learns a neighbor two ways — a signed beacon, or a
  packet handed over directly — with the packet-heard neighbor
  expiring on the beacon silence horizon, capped at 256
  longest-silent first, and its first arrival retrying what was
  stored for it. The Python reference and the Kotlin port did
  this; the JavaScript and Rust nodes ignored the
  transport-reported sender for packets entirely, so a peer that
  spoke before beaconing (or whose beacons never arrive) never
  triggered the store-and-forward retry there and a queued packet
  for it waited for a beacon that might not come. Both now mirror
  the reference: `heardNeighbors`/`heard_neighbors()` query
  (packet-heard only, sorted, pruned by the query), expiry and
  cap with key/route cleanup, retry of exactly the new neighbor's
  packets plus broadcasts, an accepted beacon taking over expiry
  without counting as new again, and revocation/local-block/
  rotation forgetting the heard entry. Only the
  transport-reported sender teaches — never a relayed or forged
  origin. Simulation only — no radio claim (60 JS node checks,
  87 Rust library tests).
* **Heard-neighbor query parity (Dec/2026):** the query above
  existed only in JavaScript and Rust — in Python and Kotlin the
  packet-heard set was private, so "who spoke to me directly
  without beaconing yet?" could only be approximated by
  subtracting `neighbor_infos` from the plain `neighbors` set,
  which mixes both kinds and prunes nothing, so a long-gone sender
  read as current until a beacon round happened to prune it (the
  CLI's `/peers` did exactly that subtraction). Both now expose
  `heard_neighbors()`/`heardNeighbors()` with the same contract
  (packet-heard only, sorted, snapshot, expired pruned by the
  query itself, an accepted beacon moving the sender to
  `neighbor_infos`), and `/peers` reads through it. Simulation
  only — no radio claim (379 Python tests, 313 Kotlin `:core`
  tests).
* **Own-seqno query parity (Dec/2026):** only the Rust node
  exposed its router sequence number at node level
  (`own_seqno()`); in Python, JavaScript and Kotlin it was
  reachable only by reaching into the route table, so an
  application could not state the generation it advertises its
  own route under (SPEC section 4.7) or check that a peer's route
  to it carries that generation. All three now expose
  `own_seqno`/`ownSeqno` with the same contract (starts at 1,
  changes only when the origin overrides stale information about
  itself, never periodically; a peer's learned route carries
  exactly this value, and a bumped generation wins on
  re-advertisement), and the CLI's `/routes` prints the own seqno
  and each route's seqno. Simulation only — no radio claim.
* **Own-pubkey query parity (Dec/2026):** only the Rust and
  JavaScript nodes exposed the node's own raw public keys at node
  level (`signing_pubkey`/`signingPubkey`,
  `encryption_pubkey`/`encryptionPubkey`); in Python and Kotlin an
  operator who had to share the signing key for official trust or
  revocation, or the encryption key for manual E2EE before any
  beacon carried it, had to reach into the identity object. Both
  now expose them with the same contract (raw 32 bytes, `node_id`
  derived from the signing key, the encryption key exactly what a
  peer learns from the beacon, both change on rotation; Kotlin
  hands out a copy), and the Python CLI gained `/whoami` printing
  node_id and both keys in hex. Simulation only — no radio claim.
* **Trusted-official-keys listing parity (Dec/2026):** only the
  Rust node could list the trusted official keys
  (`trusted_official_keys`); in Python, JavaScript and Kotlin the
  trust set was a public mutable attribute — hex strings in
  JavaScript/Kotlin — so an operator auditing who this node
  trusts as official had to convert encodings by hand, and
  mutating the handed-out set silently rewrote trust. All three
  now expose `all_trusted_official_keys` /
  `allTrustedOfficialKeys`: every trusted key, sorted, as raw
  32-byte keys in a snapshot (mutating it changes nothing;
  rotation moves the listing to the new key, revocation removes
  it), and the Python CLI gained `/trust` printing them in hex.
  Simulation only — no radio claim.
* **Store-error query parity (Dec/2026):** only the Rust node
  could say whether the store-and-forward queue was actually
  surviving a restart (`store_error`, backed by the store's
  `last_save_error`); the Kotlin store recorded `lastSaveError`
  but the node exposed no accessor, and in Python and JavaScript
  a save failure was raised and then forgotten — an operator
  reporting a queued send could not tell whether the queue was
  persisted or would vanish on restart. All three now expose
  `store_error`/`storeError` with the same contract (the last
  save failure, or None/null when the last save landed; the
  in-memory queue still holds the packets; cleared by the next
  successful save), the Python/JavaScript stores record
  `last_save_error`/`lastSaveError` while still raising/throwing
  from the mutating call as before, and the Python CLI's
  `/pending` prints the warning. Simulation only — no radio
  claim.
* **JavaScript table-cap options (Dec/2026):** the JavaScript node
  hardcoded six table caps the other nodes take as constructor
  options — `maxLastAckSent` and `maxContactKeys` (Python/Kotlin/
  Rust), `maxRotations`/`maxRevocations` (the key registry's caps)
  and `maxRoutes`/`maxSeenDestinations` (the route table's, which
  the JavaScript `RouteTable` already accepted but the node never
  passed through) — so a small-memory deployment could not shrink
  them and a test could not reach eviction without flooding a
  thousand entries. All six are now validated positive-integer
  options with the same defaults, wired to the tables they bound
  (eviction behavior unchanged). Simulation only — no radio claim
  (62 JavaScript node checks).
* **Kotlin key-registry cap options (Dec/2026):** the Kotlin
  `MeshNode` was the only node where the key-registry table caps
  could not be set at all — it created its `KeyRegistry` internally
  with the defaults, with no constructor option and no injection
  point, unlike the JavaScript and Rust nodes (and Python, via its
  injected registry) — so a small-memory deployment could not
  shrink them and a test could not reach eviction without flooding
  a thousand entries. `maxRotations`/`maxRevocations` are now
  validated constructor options with the same defaults, wired into
  the registry the node creates (eviction behavior unchanged).
  Simulation only — no radio claim (315 Kotlin `:core` tests).
* **Neighbor-cap node options in Python and Kotlin (Dec/2026):**
  the JavaScript node (`maxNeighbors`) and the Rust node
  (`NodeOptions.max_neighbors`) take the beacon-neighbor table
  cap as a node constructor option, but the Python `Node` and
  the Kotlin `MeshNode` did not — there the cap was only
  reachable by constructing and injecting a whole
  `NeighborTable`, unlike the other table caps — so a
  small-memory deployment could not shrink it via the node
  options. `max_neighbors`/`maxNeighbors` are now validated
  constructor options with the same default (256), wired into
  the table the node creates; with an injected table the cap
  belongs on that table, so passing both is refused instead of
  one silently winning (the JavaScript store/`maxPending`
  rule), and the readable `max_neighbors`/`maxNeighbors`
  reports the effective cap either way (table-full behavior
  unchanged). Simulation only — no radio claim (383 Python
  tests, 316 Kotlin `:core` tests).
* **Route-table cap node options in Python and Kotlin
  (Dec/2026):** the JavaScript node
  (`maxRoutes`/`maxSeenDestinations`) and the Rust node
  (`NodeOptions.max_routes`/`max_seen_destinations`) take the
  route-table and source-table caps as node constructor
  options, but the Python `Node` and the Kotlin `MeshNode`
  did not — there the caps were only reachable by
  constructing and injecting a whole `RouteTable`, unlike the
  other table caps — so a small-memory deployment could not
  shrink them via the node options.
  `max_routes`/`maxRoutes` and
  `max_seen_destinations`/`maxSeenDestinations` are now
  validated constructor options with the same defaults
  (1,024 each), wired into the table the node creates; with
  an injected table the caps belong on that table, so passing
  both is refused instead of one silently winning (the
  `max_neighbors`/`maxNeighbors` rule), and the readable
  `max_routes`/`maxRoutes` and
  `max_seen_destinations`/`maxSeenDestinations` report the
  effective caps either way (table-full and source-table
  eviction behavior unchanged). Simulation only — no radio
  claim (384 Python tests, 317 Kotlin `:core` tests).
* **Key-registry cap node options in Python (Dec/2026):** the
  JavaScript node (`maxRotations`/`maxRevocations`), the Rust
  node (`NodeOptions.max_rotations`/`max_revocations`) and the
  Kotlin `MeshNode` (`maxRotations`/`maxRevocations`) take the
  key-registry table caps as node constructor options, but the
  Python `Node` did not — there the caps were only reachable by
  constructing and injecting a whole `KeyRegistry`, unlike the
  other table caps — so a small-memory deployment could not
  shrink them via the node options.
  `max_rotations`/`max_revocations` are now validated
  constructor options with the same defaults (1,024 each),
  wired into the registry the node creates; with an injected
  registry the caps belong on that registry, so passing both
  is refused instead of one silently winning (the
  `max_neighbors` rule), and the readable
  `max_rotations`/`max_revocations` report the effective caps
  either way (oldest-first eviction behavior unchanged).
  Simulation only — no radio claim (385 Python tests).
* **Store queue cap/expiry node options in Python and Kotlin
  (Dec/2026):** the JavaScript node
  (`maxPending`/`storeMaxAgeSeconds`) and the Rust node
  (`NodeOptions.max_pending`/`store_max_age_seconds`) take the
  store-and-forward queue cap and expiry as node constructor
  options, but the Python `Node` and the Kotlin `MeshNode`
  did not — there they were only reachable by constructing
  and injecting a whole `PacketStore`, unlike the other table
  caps — so a small-memory deployment could not shrink them
  via the node options. `max_pending`/`maxPending` and
  `store_max_age_seconds`/`storeMaxAgeSeconds` are now
  validated constructor options with the same defaults (500
  packets, 24 h), wired into the store the node creates;
  with an injected store the cap and expiry belong on that
  store, so passing both is refused instead of one silently
  winning (the `max_neighbors`/`maxNeighbors` rule), and the
  readable `max_pending`/`maxPending` and
  `store_max_age_seconds`/`storeMaxAgeSeconds` report the
  effective values either way (oldest-first eviction and
  expiry behavior unchanged). Simulation only — no radio
  claim (386 Python tests, 318 Kotlin `:core` tests).
* **Trusted-official-keys constructor option in Python, Kotlin
  and Rust (Dec/2026):** the JavaScript node takes
  `trustedOfficialKeys` as a constructor option, but the Python
  `Node`, the Kotlin `MeshNode` and the Rust `MeshNode` did
  not — there the official keys a deployment trusts were only
  settable after construction, one
  `trust_official_key`/`trustOfficialKey` call per key, unlike
  the other node options — so a node that knows its official
  channel up front could not declare it in the options, and an
  announcement arriving before the trust calls would be counted
  dropped. `trusted_official_keys`/`trustedOfficialKeys`/
  `NodeOptions.trusted_official_keys` are now constructor
  options with the same default (trust nobody), validated
  exactly as the trust call validates each key (raw 32-byte
  Ed25519 public key; the Rust `[u8; 32]` type is the
  validation), duplicates collapsing as repeated trust calls
  do. Simulation only — no radio claim (387 Python tests, 319
  Kotlin `:core` tests, 132 Rust tests).
* **Rate-limiter parameter node options in JavaScript and Rust
  (Dec/2026):** the Python `Node` and the Kotlin `MeshNode`
  take a configured `RateLimiter` (packet budget, window,
  block, tracked-senders cap), but the JavaScript and Rust
  nodes hardcoded the defaults (30 packets per minute, a
  5-minute block, 1,024 tracked origins), unlike the other
  node options — so a deployment could not tune the DoS
  budget there. `rateLimitPackets`/`rateLimitWindowMs`/
  `rateLimitBlockMs`/`rateLimitMaxTrackedOrigins` and
  `NodeOptions.rate_limit_packets`/`rate_limit_window_ms`/
  `rate_limit_block_ms`/`rate_limit_max_tracked_origins` are
  now validated constructor options with the same defaults,
  mirroring `rmp/limits.py` validation (packets >= 1, window
  > 0, block >= 0, tracked origins >= 1), and the effective
  values are readable on the node either way (eviction and
  block behavior unchanged). Simulation only — no radio claim
  (63 JS node checks, 133 Rust tests).
* **Dedup/remember table cap node options in all four nodes
  (Dec/2026):** the completed-fragments, seen-rotations,
  seen-revocations and ack-breadcrumbs tables (256 each) and
  the sent-packets and seen-acks tables (1,000 each) were
  hardcoded in the Python, JavaScript, Kotlin and Rust nodes,
  unlike the other table caps — so a small-memory deployment
  could not shrink them, and a test could not reach eviction
  without flooding hundreds of entries.
  `max_completed_fragments`/`max_seen_rotations`/
  `max_seen_revocations`/`max_ack_breadcrumbs`/
  `max_sent_packets`/`max_seen_acks` (Python and Rust
  `NodeOptions`) and the camelCase equivalents
  `maxCompletedFragments`/`maxSeenRotations`/
  `maxSeenRevocations`/`maxAckBreadcrumbs`/`maxSentPackets`/
  `maxSeenAcks` (JavaScript and Kotlin) are now validated
  constructor options (>= 1) with the same defaults, and the
  effective values are readable on the node (oldest-first
  eviction behavior unchanged). Simulation only — no radio
  claim (388 Python tests, 64 JS node checks, 320 Kotlin
  `:core` tests, 134 Rust tests).
* **Route-expiry node option in all four nodes (Dec/2026):**
  route expiry — how long a route lives without a refresh —
  was hardcoded at 90 s in the Python, JavaScript, Kotlin
  and Rust nodes, unlike the route-table caps, so a
  deployment could not tune it (a denser mesh may want
  routes to die sooner, a sparser one to keep them longer)
  and a test could not reach expiry without waiting out the
  horizon. `route_expiry_s` (Python, seconds) and
  `routeExpiryMs`/`route_expiry_ms` (JavaScript/Kotlin/Rust,
  milliseconds) are now validated constructor options
  (> 0) with the same default (90 s), wired into the route
  table the node creates; in Python and Kotlin, where the
  table can be injected, the expiry belongs on that table,
  so passing both is refused instead of one silently
  winning (the `max_routes`/`maxRoutes` rule), and the
  readable `route_expiry_s`/`routeExpiryMs`/
  `route_expiry_ms` reports the effective value either way
  (expiry behavior unchanged). Simulation only — no radio
  claim (389 Python tests, 65 JS node checks, 321 Kotlin
  `:core` tests, 135 Rust tests).
* **Neighbor-expiry node option in all four nodes (Dec/2026):**
  neighbor expiry — how long a neighbor survives silence — was
  hardcoded at 90 s in the JavaScript and Rust nodes and only
  reachable by injecting a whole neighbor table in Python and
  Kotlin, unlike the neighbor cap, so a deployment could not
  tune it (a denser mesh may want silent neighbors forgotten
  sooner, a sparser one kept longer) and a test could not reach
  expiry without waiting out the horizon.
  `neighbor_expiry_s` (Python, seconds) and
  `neighborExpiryMs`/`neighbor_expiry_ms` (JavaScript/Kotlin/
  Rust, milliseconds) are now validated constructor options
  (> 0) with the same default (90 s), wired into the neighbor
  table the node creates (an explicit expiry override on the
  Python/Kotlin table, winning over its beacon-interval x
  missed-intervals product); in Python and Kotlin, where the
  table can be injected, the expiry belongs on that table, so
  passing both is refused instead of one silently winning (the
  `max_neighbors`/`maxNeighbors` rule), and the readable
  `neighbor_expiry_s`/`neighborExpiryMs`/`neighbor_expiry_ms`
  reports the effective value either way (expiry behavior
  unchanged, packet-heard neighbors included). Simulation only
  — no radio claim (390 Python tests, 66 JS node checks, 322
  Kotlin `:core` tests, 136 Rust tests).
* **Rate-limiter parameters as node options in Python and
  Kotlin (Dec/2026):** the per-origin rate limiter's budget,
  window, block and tracked-origin cap were constructor
  options in the JavaScript and Rust nodes
  (`rateLimitPackets`/`rateLimitWindowMs`/`rateLimitBlockMs`/
  `rateLimitMaxTrackedOrigins`, `NodeOptions.rate_limit_*`)
  but only reachable by injecting a whole `RateLimiter` in
  Python and Kotlin, so a deployment could not tune the DoS
  budget (a denser mesh may want a tighter budget, a test a
  two-packet one) via the node options.
  `rate_limit_packets`/`rate_limit_window_s`/
  `rate_limit_block_s`/`rate_limit_max_tracked_origins`
  (Python, seconds) and the camelCase millisecond forms
  (Kotlin) are now validated constructor options with the
  same defaults (30 packets / 60 s window / 300 s block /
  1,024 tracked origins; a zero block stays allowed, as in
  the limiter itself), wired into the limiter the node
  creates; where the limiter can be injected, the parameters
  belong on that limiter, so passing both is refused instead
  of one silently winning (the `max_neighbors` rule), and
  the readable `rate_limit_*`/`rateLimit*` properties report
  the effective values either way (limiter behavior
  unchanged). Simulation only — no radio claim (391 Python
  tests, 66 JS node checks, 323 Kotlin `:core` tests, 136
  Rust tests).
* **Fragment-reassembly DoS limits as node options (Dec/2026):**
  the reassembler's caps (simultaneous incomplete
  reassemblies, total bytes held, incomplete lifetime)
  accepted limits in every implementation's reassembler
  component, but every node hardcoded the defaults, so a
  small-memory deployment could not shrink them and a
  node-level test could not reach the cap without flooding.
  `reassembly_max_concurrent`/`reassembly_max_total_bytes`/
  `reassembly_timeout_s` (Python, seconds),
  `reassemblyMaxConcurrent`/`reassemblyMaxTotalBytes`/
  `reassemblyTimeoutMs` (JavaScript/Kotlin, milliseconds) and
  the `NodeOptions.reassembly_*` fields (Rust) are now
  validated constructor options with the same defaults (16
  simultaneous / 1,000,000 bytes held / 60 s), wired into the
  reassembler each node creates — no node takes an injected
  reassembler, so there is no both-passed case to refuse —
  and the readable `reassembly_*`/`reassembly*` values report
  the effective limits (reassembly behavior unchanged).
  Simulation only — no radio claim (392 Python tests, 67 JS
  node checks, 324 Kotlin `:core` tests, 137 Rust tests).
* **Reliable-send tracker cap as a node option (Dec/2026):** how
  many reliable sends a node tracks at once was hardcoded at the
  ACK tracker's default (64) in every node, so a deployment
  sending many long messages at once could not raise it and a
  small-memory one could not shrink it. `max_tracked_packets`
  (Python), `maxTrackedPackets` (JavaScript/Kotlin) and the
  `NodeOptions.max_tracked_packets` field (Rust) are now
  validated constructor options with the same default (64),
  wired into the tracker each node creates — no node takes an
  injected tracker, so there is no both-passed case to refuse —
  and the readable `max_tracked_packets`/`maxTrackedPackets`
  values report the effective cap (eviction behavior
  unchanged: past the cap the oldest tracked send is evicted,
  queued for store-and-forward where the node queues it).
  Simulation only — no radio claim (393 Python tests, 68 JS
  node checks, 325 Kotlin `:core` tests, 138 Rust tests).
* **Beacon min-gap node option + JavaScript beacon acceptance
  parity (Dec/2026):** the minimum gap between accepted beacons
  from one sender (SPEC 4.4) was hardcoded at 500 ms in the
  Rust node, only reachable by injecting a whole neighbor table
  in Python and Kotlin, and missing in JavaScript — which also
  lacked the rate limit itself and kept the stricter
  no-restart beacon rule, so a restarted neighbor was
  rediscovered only after its entry expired there.
  `min_beacon_gap_s` (Python, seconds),
  `minBeaconGapMs` (JavaScript/Kotlin, milliseconds) and the
  `NodeOptions.min_beacon_gap_ms` field (Rust) are now
  validated constructor options with the same default (0.5 s;
  0 disables the limit), wired into the neighbor table each
  node creates; where the table can be injected, the gap
  belongs on that table, so passing both is refused instead
  of one silently winning (the `max_neighbors` rule), and the
  readable `min_beacon_gap_s`/`minBeaconGapMs` values report
  the effective gap. The JavaScript node now enforces the
  SPEC 4.4 acceptance rules like the other three: the rate
  limit runs before signature verification, measured from the
  last accepted beacon per sender (only an accepted beacon
  advances it, tracked senders capped at 1,024, rate-limited
  frames return `invalid`), and a restarted node's lower
  counter with a newer signed timestamp is accepted with a
  fresh reception window, not treated as a new neighbor for
  the store-and-forward retry; an equal counter is still a
  replay. Simulation only — no radio claim (394 Python tests,
  70 JS node checks, 326 Kotlin `:core` tests, 139 Rust
  tests).
* **Deduplication table cap as a node option (Dec/2026):** how
  many (packet_id, origin) pairs a node remembers for flood
  deduplication was hardcoded at 10,000 in every node, so a
  busy deployment could not raise it and a small-memory one
  could not shrink it. `max_seen_packets` (Python),
  `maxSeenPackets` (JavaScript/Kotlin) and the
  `NodeOptions.max_seen_packets` field (Rust) are now
  validated constructor options with the same default
  (10,000), wired into the deduplication table each node
  creates — no node takes an injected router, so there is no
  both-passed case to refuse — and the readable
  `max_seen_packets`/`maxSeenPackets` values report the
  effective cap (eviction behavior unchanged: past the cap
  the oldest pair is forgotten, and a very old copy would be
  processed again). Simulation only — no radio claim (395
  Python tests, 71 JS node checks, 327 Kotlin `:core` tests,
  140 Rust tests).
* **Behavioral conformance matrix + last live pairs (Dec/2026):**
  node parity is now one list instead of four scattered claims:
  `scripts/behavioral_matrix.py` names 20 behavioral cases and
  pins each to its proving test in Python, Kotlin, JavaScript
  and Rust (80/80 cells, guarded by
  `tests/test_behavioral_matrix.py`). Live exchange gained the
  two pairs never exchanged before: JavaScript<->Rust
  (`tests/test_js_rs_interop.py` — beacons/keys, encrypted relay
  unread by the relay, SOS, duplicates, route convergence,
  directed unicast) and Python<->Kotlin
  (`tests/test_kt_interop.py` — a Kotlin harness in a separate
  `android/core/src/interop/` source set that does not ship in
  the `:core` jar or the app; beacons, encrypted relay,
  rotation/revocation, routes, payment, Python-written
  identity/store files loading in Kotlin). Kotlin<->JavaScript
  and Kotlin<->Rust then remained covered by vectors + matrix +
  their Python live exchange, not yet live against each other
  (closed by the next bullet); the
  rejected-beacon status string diverges (`"beacon"` in
  Python/Kotlin, `"invalid"`/`"dropped"` in JavaScript/Rust)
  with identical learning behavior, recorded in
  `docs/INTEROP.md`. Simulation only — no radio claim (406
  Python tests, 71 JS node checks, 327 Kotlin `:core` tests,
  140 Rust tests).
* **All six live interop pairs (Dec/2026):** the last two pairs
  now exchange real frames live, closing the 4x4 matrix:
  Kotlin<->JavaScript and Kotlin<->Rust
  (`tests/test_kt_js_rs_interop.py`, reusing the Kotlin, JS and
  Rust harness drivers — for each pair: beacons learned both
  ways with encryption keys proven by auto-encrypted sends
  carrying no explicit key, encrypted text each way decrypted
  only at the destination with the plaintext absent from the
  frame, SOS delivered each way, duplicate copies dropped, and
  distance-vector route advertisements converging through the
  Kotlin relay so unicast goes directed to the next hop instead
  of flooding, unread by the relay). All six pairs of the four
  implementations are now proven live in simulation, on top of
  the shared vectors and the behavioral matrix. Simulation only
  — no radio claim (410 Python tests, 71 JS node checks, 327
  Kotlin `:core` tests, 140 Rust tests).
* **Shared negative conformance vectors (Dec/2026):** the SPEC 2.2
  malformed-frame rules are no longer only local mutations in each
  suite: `vectors.json` now carries `negative_cases`, 21 exact
  malformed packet frames (repeated CBOR/JSON keys, trailing bytes,
  indefinite lengths, tags, `undefined`, invalid UTF-8, deep nesting,
  coerced/out-of-range TTL, missing signature, unknown fields,
  non-canonical base64 and the rest) generated deterministically
  from the first positive packet and rejected by all four
  implementations. The shared cases exposed a real divergence:
  Python and Kotlin accepted an unknown packet key/field (and a
  missing JSON signature) that JavaScript and Rust rejected; the
  packet field set is now exact in both encodings everywhere
  (CBOR keys 1–9, the ten JSON v1 fields), stated in SPEC 2.2.
  Simulation only — no radio claim (411 Python tests, 66 JS wire
  checks + 71 node checks + 8 transport checks, 328 Kotlin `:core`
  tests, 141 Rust tests).
* **Hidden rigorous clients gate (Dec/2026):** three personas
  (common user installing from zero by the README only, rigorous
  technician, hurried user) exercised a clean copy; grades 5/10 and
  6/10 before fixes. Real flaws found and fixed the same round: the
  CLI never beaconed (neighbors undiscoverable in the documented
  example), `keygen` silently overwrote identities, delivery
  feedback claimed "no neighbor reached" for delivered messages,
  the Kotlin interop tests failed 10x in a fresh clone, identity
  files accepted swapped key types, peer text could forge terminal
  labels. Recorded open: receiver packet-size/byte budget (needs a
  four-implementation parity change), TCP slowloris caps, corrupt
  store quarantine. Full record: `docs/ACCEPTANCE.md`. Simulation
  only — no radio claim.
* **Receiver packet-size cap (Dec/2026):** the hidden-clients gate's
  top recorded finding closed as a four-implementation parity
  change: `MAX_PACKET_BYTES = 1,000,000` (SPEC 2.2) in Python,
  Kotlin, JavaScript and Rust — any frame over the cap is rejected
  before parsing, so the fragment-reassembly cap can no longer be
  bypassed by an unfragmented multi-megabyte packet and the
  packet-count rate limit has a byte bound. Pinned by the 21st
  behavioral-matrix case (84/84 cells): a valid signed oversized
  packet is rejected and a large under-cap packet still delivers,
  in all four. Simulation only — no radio claim (417 Python tests,
  66 JS wire checks + 72 node checks + 8 transport checks, 329
  Kotlin `:core` tests, 142 Rust tests).
* **Slowloris caps + corrupt-store quarantine (Dec/2026):** the
  hidden-clients gate's two remaining recorded edge findings closed.
  The Python loopback TCP listener now mirrors the JavaScript/Rust
  caps (64 connections at once, over-cap closed immediately, 5 s
  stall timeout dropping partial frames). A store file that does
  not parse as a JSON object is quarantined to `<path>.corrupt`
  (`.corrupt.1`, … first free) in all four implementations instead
  of being silently overwritten by the next save, with
  `quarantined_path`/`last_load_error` (per-language casing)
  recording it — pinned by the 22nd behavioral-matrix case
  (88/88 cells). Simulation only — no radio claim (426 Python
  tests, 66 JS wire checks + 73 node checks + 8 transport checks,
  332 Kotlin `:core` tests, 143 Rust tests).
* **Local destination/payment validation (Dec/2026):** the
  hidden-clients gate's local-validation finding closed in all four
  implementations: unicast destinations (text, reliable text,
  location, payment payee) must be exactly 64 lowercase hex
  characters, and payment creation is bounded before anything is
  stored or sent — amount 1..1,000,000,000,000,000 cents, currency
  `[A-Z0-9]{3,8}`, memo at most 1,000 UTF-8 bytes (SPEC section 8).
  Pinned by the 23rd behavioral-matrix case (92/92 cells).
  Simulation only — no radio claim (427 Python tests, 66 JS wire
  checks + 74 node checks + 8 transport checks, 333 Kotlin `:core`
  tests, 144 Rust tests).
* **Payload-schema parity (Dec/2026):** the adversarial gate's
  schema finding closed in all four implementations: canonical
  packet fields, type/destination consistency, UTC timestamp
  spelling/calendar validity and per-type payload schema are
  validated before dedup/delivery/relay/store, so a signed but
  malformed packet is invalid and unremembered (it cannot poison
  dedup against a later genuine packet reusing its id). Pinned by
  the 24th behavioral-matrix case (96/96 cells). Simulation only
  — no radio claim (499 Python tests without interop suites,
  66 JS wire checks + 81 node checks + 8 transport checks,
  355 Kotlin `:core` tests, 150 Rust tests, demo ALL PASSED).
* **Store-entry hardening (Dec/2026):** malformed entries inside a
  valid-JSON store file are dropped at load in all four
  implementations (the Python reference previously crashed on a
  string `stored_at`/missing `destination` and trusted the entry's
  destination, now derived from the packet); expiry and the entry
  cap apply on load (newest kept, cap evictions counted), a future
  `stored_at` is clamped to now, and saved store files are
  owner-only (0600) where modes exist. Pinned by the 25th
  behavioral-matrix case (100/100 cells). Simulation only — no
  radio claim (500 Python tests without interop suites, 66 JS wire
  checks + 82 node checks + 8 transport checks, 356 Kotlin `:core`
  tests, 151 Rust tests, demo ALL SCENARIOS PASSED).
* **Payment-intent replay by rewrap (Dec/2026):** the same signed
  intent rewrapped in a new packet (new `packet_id`, evading packet
  deduplication) is no longer delivered to the inbox/application a
  second time in any of the four implementations — delivery is
  deduplicated by (`payer`, `intent_id`), 10,000 remembered
  (`MAX_DELIVERED_PAYMENT_INTENTS`, oldest forgotten first, counted
  in `payment_duplicates`/`paymentDuplicates`), only a genuine
  intent is remembered so a forged first copy cannot block the
  genuine one, and relaying is unchanged. Honest limit: in-memory
  and bounded, so a restart or the cap can let a rewrap deliver
  again; the external settlement queue's `intent_id` deduplication
  remains the authority against settling twice. Pinned by the 29th
  behavioral-matrix case (116/116 cells). Simulation only — no
  radio claim (505 Python tests without interop suites, 67 JS wire
  checks + 85 node checks + 8 transport checks, 360 Kotlin `:core`
  tests, 155 Rust tests incl. conformance vectors, demo ALL
  SCENARIOS PASSED).
* **TCP drip slowloris (Dec/2026):** the loopback TCP transports
  (Python/JavaScript/Rust; Kotlin has no TCP transport and its
  Android Wi-Fi Direct socket already caps frames at 1,000,000
  bytes and relay clients at 32 with a 90 s read timeout) no
  longer let a drip-feed hold a connection: the received-frame cap
  drops from 10,000,000 to 1,000,000 bytes (the packet cap — no
  legitimate frame is larger) and an absolute 30 s deadline to
  complete a frame applies however steadily bytes arrive inside
  the 5 s stall timeout. Simulation/loopback only — no radio
  claim (541 Python tests, 67 JS wire checks + 85 node checks +
  13 transport checks, 360 Kotlin `:core` tests unchanged, 157
  Rust tests incl. conformance vectors, demo ALL SCENARIOS
  PASSED).
* **Timestamp freshness (Dec/2026):** a packet dated more than
  300 s in the future is invalid in all four implementations
  (before deduplication/neighbor/storage/relay, official
  announcements included) and a beacon more than 300 s old is
  `stale-timestamp` (a replayed captured beacon no longer invents
  a neighbor on a fresh node); old packets still deliver —
  store-and-forward is legitimate, and old-packet replay remains
  bounded by deduplication (honest limit, SPEC section 10).
  30th behavioral-matrix case, 120/120 cells (548 Python tests,
  67 JS wire checks + 88 node checks + 13 transport checks, 367
  Kotlin `:core` tests, 160 Rust tests incl. conformance vectors,
  demo ALL SCENARIOS PASSED).
* **Inbox byte budget + authenticated TTL (Dec/2026):** the delivered
  inbox is capped at 8,000,000 encoded bytes (oldest evicted, counted)
  in all four implementations (31st behavioral-matrix case), and TTL
  is authenticated by a hash chain (signed `packet_id` commitment,
  16-byte proof) so a captured copy cannot be re-inflated; the
  flood-fallback TTL restart was removed (32nd case, 128/128 cells).
  Simulation only — no radio claim.
* **Hidden-clients persona re-run (Dec/2026):** common user 6/10,
  hurried user 8/10, rigorous-technician grade withheld (its attack
  script could not execute in its sandbox; candidates checked
  against the SPEC and now stated as bounded residues in SPEC
  section 10). Persona findings fixed: README prerequisites and
  two-terminal guidance, JS quickstart save/run instructions, CLI
  port-in-use hint and `/peers` beacon-timing hint, stale test
  counts and version banners corrected. Full record:
  `docs/ACCEPTANCE.md`. Simulation/loopback only.
* **v1.0 spec frozen (Dec/2026):** closing gates complete — final
  adversarial pass, hidden-client personas re-run against the fixed
  tree (common user 6/10, hurried user 8/10, rigorous-technician
  candidates executed in `tests/test_adversarial_freeze.py` after
  that persona's sandbox could not run its script: TTL-ladder and
  verbatim replay bounded as SPEC section 10 states, 2,000 mutated
  frames neither crash nor forge delivery), package versions aligned
  on 1.0.0, wire behavior of SPEC sections 2–6 frozen under
  section 14.3. Full record: `docs/ACCEPTANCE.md`.
* **Triggered route updates budgeted (Dec/2026):** a triggered
  update only looked self-originated — a current neighbor
  alternating one destination between a finite metric and a
  retraction qualified on every frame (1,000 frames drew 1,000
  victim emissions and 1,000 downstream, none charged). All four
  implementations now carry a separate triggered-route budget
  (256 frames per control window by default, neighbor-expiry
  retractions included) plus a fixed 4 emissions per destination
  per window: filter capped destinations, chunk, reserve, then
  record; a suppressed frame counts for nobody, the local table
  is always applied, and the periodic round stays exempt as the
  safety net for live routes (SPEC sections 4.5, 4.7, 10, with
  the residuals: inbound verification uncapped, a suppressed
  retraction stale until expiry, volume limited and not truth).
  Three new behavioral-matrix cases, 228/228 cells. Simulation
  only — no radio claim (610 Python tests outside the interop
  suites plus 23 Python/JavaScript/Rust interop tests, 77 JS wire
  checks + 133 node checks + 13 transport checks, 433 Kotlin
  `:core` tests, 211 Rust tests, demo ALL SCENARIOS PASSED;
  Kotlin live interop not re-run this round).
* **A free copy no longer buys a whole-file save (Dec/2026):** a
  truly TTL-only better copy (equal except `ttl`/`ttl_proof`, same
  encoded size) requests no store save in all four implementations --
  it is not rate-charged, so it must not price a whole-queue rewrite
  either; it lands in memory, piggybacks on the next real save, and a
  crash before that loses only the improvement, never the mail.
  Id-reuse, size changes, evictions and an expiry pruned by the same
  add still save; the rate limiter is untouched. One received frame
  now runs inside one store batch, so it rewrites the file at most
  once (Kotlin: a synchronous reply is a second frame, one save
  each). Measured in simulation at a full queue: a better-TTL copy
  fell from roughly 21.7 to 0.5 ms of CPU in Python and 188 to 2.1 ms
  in JavaScript, saves counted in tests (0 per copy, 1 per frame).
  The isolated add at the 8 MB byte cap (roughly 24.1/30.1/15.4/8.8 ms
  of CPU, Python/JavaScript/Kotlin/Rust; ordinary text caps by count
  near 0.4 MB) is recorded in SPEC section 4.3 as an honest limit: an
  append-only journal was re-examined and stays post-v1.0, with named
  revisit triggers. Two new behavioral-matrix cases, 248/248 cells
  (62 cases). Simulation only -- no radio claim (697 Python tests
  outside the interop suites plus 23 Python/JavaScript/Rust interop
  tests, 83 JS wire checks + 146 node checks + 13 transport checks,
  463 Kotlin `:core` tests, 230 Rust tests, demo ALL SCENARIOS
  PASSED; Kotlin live interop not re-run this round).
* **A save stops copying the whole queue through one string
  (Dec/2026):** Python caches each store entry's fragment as bytes
  and writes bounded ~256 KiB chunks; JavaScript caches each packet's
  measured bytes and concatenates buffers into the same one write.
  Measured in simulation at the 8 MB byte cap (shared machine, CPU
  medians, indicative): a Python save fell from roughly 15.8 to
  4.0 ms, a JavaScript save by roughly two-thirds to three-quarters
  (roughly 22-28 to 6-10 ms, load dependent); files byte-identical
  against the uncached serializer, no format change. The same idea
  was measured against a 20%-of-save-CPU gate fixed in advance and
  rejected in Rust (the copy is roughly 6-12% of a write-bound save)
  and Kotlin (operation-level JVM simulation, labeled; best shape
  roughly 5-16%, fsync dominates). Optional future candidate,
  borderline and not implemented: an allocation-free code-point
  comparator in Kotlin, needing its own 20% measurement on the
  compiled core. The whole file is still rewritten per real change --
  flash wear unchanged, journal still post-v1.0 with the same triggers
  (SPEC section 4.3). Simulation only -- no radio claim (698 Python
  tests outside the interop suites plus 23 Python/JavaScript/Rust
  interop tests, 83 JS wire checks + 146 node checks + 13 transport
  checks, 230 Rust tests, demo ALL SCENARIOS PASSED; the Kotlin
  `:core` was untouched this round and not re-run, nor was Kotlin live
  interop).
* **An unterminated string no longer holds a node for an hour
  (Dec/2026):** response-speed round over the main paths and the
  hostile inputs, two real defects found and fixed. (1) Python,
  high: the JSON depth/entry pre-scans tokenized with a regex that
  retried at every escaped quote of an unterminated string --
  quadratic, unauthenticated, node lock held (measured in
  simulation, shared loaded machine, indicative: 17 KB frame
  1,313 ms of CPU, 33 KB 4,859 ms, roughly 75 minutes extrapolated
  at the 1,000,000-byte cap). A hand scanner visits every character
  once: 17 KB 3.3 ms, 33 KB 6.1 ms, 999 KB 172 ms under load, a
  998 KB depth-hostile frame 2.9 ms; the honest packet fast path is
  unchanged (0.028 against 0.038 ms/op). Honest caveat: the
  store/queue depth walk is roughly 2.2x the old C regex in
  isolation (about 9 ms for 500 packets, once at load) -- linear
  and safe beats fast and quadratic. Equivalence proved against an
  independent oracle (the standard JSON parser), a roughly 260-text
  corpus plus the exact 64/65 depth and 1,024/1,025 entry
  boundaries. (2) JavaScript: a ~1,000,000-digit JSON integer cost
  roughly 619 ms median to convert before any signature check; an
  integer past 4,300 digits is now refused on its digit count
  first (the Python reference's own bound, verified: 4,300 parses,
  sign included, 4,301 refused; the hostile frame fell to
  12.4/5.2 ms median/min under load; floats stay uncapped and fast;
  a hundreds-of-digits store entry is still dropped, not
  quarantined). Residual, recorded in SPEC section 2: a 1 MB frame
  packed with at-cap integers costs roughly 88-135 ms min under
  load, linear, same acceptance as the reference. Kotlin and Rust
  were checked, not vulnerable: hand parsers, linear (Kotlin
  measured through a labeled Java transcription on a JVM -- 1 MB
  unterminated 12 ms, 1,000,000-digit number about 6 ms; Rust by
  inspection, unmeasured, i128, its character vector roughly 4 MB
  for a 1 MB packet). Pre-existing divergence now written in SPEC
  section 2: Kotlin integers past a signed 64-bit long fall to a
  lossy double, Rust rejects past i128. Minor candidate, not done:
  Kotlin parse-exception messages embed the raw token (log
  amplification). Main paths measured healthy in simulation:
  Python send over 2 hops about 1.1 ms of CPU, verify 0.17 ms,
  receive flat with 10,000 seen ids (0.27 ms), routes/neighbors/
  dedup flat; JavaScript end-to-end encrypted send across 2 nodes
  about 0.94 ms min, verify 0.15 ms, routes linear/constant. Rust
  times unmeasured (build space), compiled Kotlin/ART unmeasured --
  labeled, not claimed. The Kotlin allocation-free comparator
  candidate from the previous entry now has stronger numbers (JVM
  simulation: an ordinary full-queue save -53 to -56% of CPU, the
  8 MB plus 500-entry corner 12-21%) and stays a named candidate:
  not implemented this round, because measuring it on the compiled
  core was not feasible cheaply. Simulation only -- no radio claim
  (973 Python tests outside the interop suites, the new pre-scan
  corpus included, plus 23 Python/JavaScript/Rust interop tests,
  85 JS wire checks + 146 node checks + 13 transport checks, demo
  ALL SCENARIOS PASSED; the Rust and Kotlin unit suites were
  untouched and not re-run, nor was Kotlin live interop).
* **A full store file no longer costs minutes at startup
  (Dec/2026):** response-speed round, two real quadratic defects
  fixed and one suspicion measured away; numbers from a shared,
  loaded machine, indicative, simulation only. (1) Rust store
  load was quadratic three times over -- each rekeyed entry found
  by scanning the queue, cap enforcement rescanning, re-summing
  and memmoving per evicted victim, and the clamped-key check
  testing every key against every survivor. The file cap admits
  some 97,000 minimal packets against a 500-packet queue:
  measured release, 20,000 entries took 10,517 ms to load against
  about 0.6 s to parse, some four minutes extrapolated at the
  cap, before the node answers anything. Indexed/sorted once:
  20,000 entries 692 ms, 96,000 entries (32.5 MB) 5,499 ms
  against 2,302 ms parse-only, linear. Equivalence: survivors,
  order and eviction count held against the naive one-at-a-time
  loop as oracle over 400 deterministic rounds (ties, protected
  oldest, absent protected key, one packet past the byte cap),
  plus rekey/trim behavior. (2) Python triggered route updates
  rebuilt the whole per-destination emission map on every entry
  check: one advertisement at both declared caps at once (a full
  1,024-route table retracting, 512 recorded destinations)
  measured roughly 415 ms of CPU even when the spent budget then
  suppressed it whole, now 54 ms -- the map is pruned once per
  advertisement and each check prunes only the destination it
  judges, so every verdict is the old one (600 steps against the
  old rule as an independent oracle, a structural one-walk check,
  emissions unchanged). The remaining cost is declared, not
  hidden: chunks are still signed linearly before a spent budget
  suppresses them. Parity was checked, not assumed: JavaScript
  and Kotlin already prune once per advertisement into a hash
  map, and Rust prunes once with a bounded vector scan (1,024
  entries against 512 recorded destinations measured about
  4.3-4.5 ms under load) -- Python was the only outlier, so no
  untested Kotlin change was shipped. (3) JavaScript's number
  scanner, suspected of copying the text remainder per number,
  was proved linear on both engines it can run on (wire packet at
  both caps about 1.4-2.3 ms; an uncapped store-shaped array
  growing roughly linearly, not fourfold per doubling); a sticky
  pattern showed no reliable gain and was not applied. What is
  pinned instead: the number grammar against the platform parser
  as oracle, and a linear-cost regression bound only a copying
  slice could cross. Honest residuals and the named next queue:
  the store file is byte-capped, not entry-capped, in every
  implementation -- a cap-sized file of tiny tokens is still
  seconds of synchronous CPU at startup (the JavaScript parser is
  linear with a constant roughly 10-15x the platform parser; Rust
  memory amplification at the cap unmeasured), and an entry cap
  is a four-implementation design decision, recommended, not
  silently taken here; Kotlin's load-time cap eviction still has
  the one-at-a-time quadratic shape Rust just lost, and its CBOR
  comparator re-encodes keys per comparison -- both read-only
  findings this round, to fix with the compiled core tested, not
  on inspection; the Python payment queue still saves its whole
  file per mutation (no internal sweep caller; declared in SPEC
  section 8; a batch API is a scope decision); smaller linear
  items recorded in code comments (Rust string escaping per
  non-ASCII character, destinations bounded by the 500-packet
  queue, raw-token exception messages). Simulation only -- no
  radio claim (976 Python tests outside the interop suites, in
  chunks, plus 23 Python/JavaScript/Rust interop tests, 87 JS
  wire checks + 146 node checks + 13 transport checks, 184 Rust
  library tests + 48 vector tests, demo ALL SCENARIOS PASSED;
  Kotlin was untouched and its unit suite and live interop were
  not re-run, declared).
* **No implementation evicts quadratically at startup any more, and
  the entry cap is designed with numbers (Dec/2026):** response-speed
  round, simulation only, shared loaded machine, CPU time quoted.
  (1) Kotlin's two read-only findings from the previous round are
  fixed with the compiled core tested, plus the allocation-free
  comparator candidate: load-time cap eviction refiltered and
  rescanned the whole queue per victim (20,000 valid minimal packets
  took about 9.8 s of CPU to load against 0.08 s to parse; sorted
  once, about 0.41 s, linear -- its rekey and clamped-key check were
  already hash lookups, so Kotlin had one quadratic, not Rust's
  three), the canonical-CBOR comparator re-encoded both keys on
  every comparison (a 1,024-entry text-key map now encodes in roughly
  a third of the CPU, an ordinary packet some 15-20% less), and the
  code-point comparator behind every canonical-JSON and store key
  sort materialized both strings' code-point arrays per comparison
  (a full queue's 500 keys sort in roughly a quarter of the CPU).
  Equivalence: victims, survivors and eviction count held against the
  naive one-at-a-time loop over 600 deterministic rounds (ties,
  protected oldest, absent protected key, zero caps, one packet past
  the byte cap), canonical CBOR bytes against the re-encoding
  comparator over a 435-key corpus, code-point order against the
  materialized arrays including unpaired surrogates. (2) Measuring
  the entry cap found a defect the previous round had not named:
  JavaScript eviction also rescanned the whole map per victim
  (20,000 minimal valid entries about 7.0 s of CPU, a file at the
  byte cap extrapolated past two minutes). Victims are now chosen in
  one stable sort, as in Python and Rust -- same survivors, order,
  eviction count and byte accounting against the naive loop as
  oracle, including the old scan's quirk that a non-finite stamp is
  never a victim; the same load took about 1.2 s of CPU, linear
  parse and validation only, an honest 500-packet queue unchanged
  within noise (about 85 ms). Its rekey, clamped-key check and byte
  accounting were checked already linear. (3) The store-file entry
  cap was measured in Python, JavaScript and Rust at the declared
  byte cap (103,378 minimal valid entries, 2.85 million tiny members,
  one 16.5-million-item array, honest 500-packet queues including a
  max-container one): the linear remainder is still seconds of CPU
  and up to roughly 20x the file in memory at startup, and a cap
  enforced only after parsing would not save the hand parsers'
  parse. Designed, not yet implemented: two caps refused intact
  (never trimmed to cap), top-level entries at four times the packet
  cap plus 512 and total containers at 1,040 times the packet cap
  plus 65,536, inside the hand parsers and after the platform parse
  in Python, with the declared break that shrinking a configuration
  past those multiples refuses the file untouched instead of trimming
  it. That implementation, in all four languages with the compiled
  Kotlin core, is the named next slice; the payment queue's same
  shape and Python's depth pre-scan cost (about 2.3 s of CPU at the
  cap) are separate named residuals. Simulation only -- no radio
  claim (469 Kotlin :core tests on the JVM, 0 failures; 87 JS wire
  checks + 148 node checks + 13 transport checks; Python and Rust
  code untouched and their suites not re-run, nor the :app module or
  Kotlin live interop, declared).
* **A cap-sized store file of tiny tokens is refused intact, not
  parsed (Dec/2026):** the entry cap designed in the previous entry,
  implemented in all four implementations. Two caps beside the byte
  cap, which is still judged first by size: top-level members at
  `4 * max_packets + 512` and container entries in total (object
  members plus array items, top level included) at
  `1,040 * max_packets + 65,536` -- 2,512 and 585,536 at the
  default queue, well above any file this software writes.
  Exactly at a cap loads; one entry past either is refused intact
  by the byte cap's own mechanism, never trimmed to the cap: empty
  in memory, not quarantined, no later save overwrites it, the
  error names the cap without claiming a total nobody counted.
  The hand parsers (Kotlin, JavaScript, Rust) charge each entry
  inside the parse and stop at the crossing one; Python proved
  with numbers that a pure after-parse count saves nothing (the
  hostile parse is already paid: roughly 3.6 s of CPU and 465 MB
  for 2.8 million members) and an always-on hand scan would double
  an honest load, so it proves the total cap from a fast upper
  bound and hand-scans only a file that could be past it.
  Measured in simulation, shared loaded machine, CPU time,
  indicative, files at the 33,065,536-byte cap: roughly 2.8
  million tiny top-level members fell from about 3.8/4.3/1.1/3.3 s
  (Python/JavaScript/Kotlin JVM/Rust release) to about
  0.12/0.06/0.03-0.05 warm/0.15-0.20 s, and one array of roughly
  16.5 million zeros from about 1.2/3.6/1.5/1.5-1.7 s to about
  0.78/0.32/0.07-0.11 warm/0.21-0.30 s, memory down from several
  hundred megabytes to roughly the file plus the runtime; honest
  500-packet queues unchanged within noise everywhere. Parity by
  one new behavioral-matrix case, 252/252 cells (63 cases): the
  same exact-cap, one-past, bytes-untouched-after-load-and-save
  and honest-trim cases in all four, expected survivors computed
  by hand. Declared break, demonstrated on valid queues: shrinking
  a configuration past the multiples, or a legacy queue grown far
  past them, is refused untouched instead of loading and trimming
  once -- raising the cap back loads it whole. Honest residuals:
  the file is still read whole up to the byte cap (the caps bound
  the parse, not the read; Rust still collects a character vector
  first, its dominant remaining cost), Python's exact scan is
  Python (the hostile array's 0.78 s), repeated top-level keys
  inside the bound still collapse in Python (the pre-existing
  divergence, now bounded), and the payment queue's file keeps its
  byte cap without entry caps -- that, the payment queue's
  whole-file save per mutation (a batch API is a scope decision)
  and the smaller linear items are the named next queue.
  Simulation only -- no radio claim (984 Python tests outside the
  interop suites plus 23 Python/JavaScript/Rust interop tests, 87
  JS wire checks + 149 node checks + 13 transport checks, 472
  Kotlin `:core` tests on the JVM, 186 Rust library tests + 48
  vector tests, demo ALL SCENARIOS PASSED; Kotlin live interop and
  the `:app` module not re-run, declared).
* **The payment queue file gets entry caps, and Rust's JSON parser
  stops collecting characters (Dec/2026):** response-speed round,
  simulation only, shared loaded machine, CPU time quoted.
  (1) The persisted payment queue (Python only; the other three hold
  no queue file, grep-confirmed) keeps its byte cap, judged first by
  size, and gains the store's two entry caps in its own arithmetic:
  top-level list items at `4 * max_intents + 512` (40,512 default)
  and container entries in total at `40 * max_intents + 65,536`
  (465,536 -- an honest intent is nine members plus its list item,
  so a queue at the top cap carries `40 * max_intents + 5,120`, with
  60,416 entries of slack for extra fields). Exactly at a cap loads;
  one past is refused intact by the byte cap's mechanism, never
  trimmed or salvaged, a later save raising `OSError` with the
  mutation undone; the total error names the cap without inventing
  a count, the top error names the exact count from the bounded
  parse. At the 32,065,535-byte cap: some 16.0 million zeros fell
  from about 2.7 s and 210 MB peak to about 0.6 s and 88 MB refused,
  some 10.7 million empty objects from about 15.0 s and 827 MB to
  about 1.1 s and 88 MB, nested zeros about 1.1 s and 213 MB to
  about 0.7 s and 88 MB; honest full queues unchanged within noise
  (10,000 intents about 0.33-0.35 s either way). Declared break:
  shrinking `max_intents` past the multiples refuses the file
  untouched; raising it back loads the file whole. The whole-file
  save per mutation was only measured, not changed: about 64-70 ms
  a save byte-full (5,621 intents, 8.01 MB), about 51-66 ms
  count-full (10,000, 4.25 MB) -- settling a byte-full queue one by
  one is, by labelled arithmetic, some 5,621 whole rewrites,
  roughly 22.5 GB written. A batch API stays an open scope decision,
  decided neither way here. (2) Rust's hand JSON parser no longer
  collects a `Vec<char>` first -- the previous entry's dominant
  remaining cost. It runs byte-indexed over the caller's text,
  character-boundary safe, entry and depth caps, grammar, surrogates
  and duplicate keys untouched, and error messages keep the exact
  character index (converted on the error path only), so nothing
  visible changed; string escaping also stopped allocating per
  escaped character. Release, interleaved old/new medians: hostile
  tiny members at the 33,065,527-byte cap about 163 to 10 ms a load,
  peak memory about 196 to 35 MB; a huge array at the cap about 229
  to 46 ms, about 247 to 85 MB; an honest 500-packet load about 14
  to 10.5 ms; escaping 150,000 characters about 10.2 to 0.8 ms.
  Equivalence: a differential run against the old parser, 320,029
  comparisons of values and exact error messages, zero differences;
  escaping identical over all 1,112,064 scalars; three permanent
  hand-oracle tests. Residuals: a single string or scalar is still
  read whole (the caller's byte cap bounds it), entries up to the
  crossing are still built, and an error position costs one extra
  linear scan on the error path only. (3) A read-only hostile-cost
  audit found the wire capped and linear everywhere checked (frame,
  CBOR, JSON, fragment, table and transport caps, with numbers;
  fresh main paths in Python: node open on an honest full store
  about 46.5 ms, send-relay-deliver about 1.02 ms a message, verify
  about 0.18 ms) and named the next queue, in suggested order: D1,
  the Python CLI's named-destination split is quadratic in words
  times neighbors on the message path (64 neighbors, 401 words,
  about 2.0 s; beacon names are at most 32 characters, so the fix
  is small, Python only); then D2, the identity/key file has no size
  cap in any of the four languages (honest 238 bytes; 5,000 copies,
  1.19 MB, about 482 ms in Python and unbounded -- a 64 KiB size cap
  plus counting blocks before parsing is proposed), and D4, raw
  untrusted tokens reach exception messages (a 400,000-character
  duplicate-key exception measured in Python; Kotlin's store error
  can retain a token of some 16 MB, read-only inference -- truncate
  to about 64 characters plus length); then D3, the send APIs have
  no size cap (an undeliverable packet past 1,000,000 bytes sits in
  the store; fragmenting copies the whole data before the
  128-fragment check, 100 MB about 277 ms) -- refusing at the API
  is a visible behavior change needing a recorded decision, not
  implemented here. Simulation only -- no radio claim (993 Python
  tests outside the interop suites plus 23 Python/JavaScript/Rust
  interop tests, 87 JS wire checks + 149 node checks + 13 transport
  checks, 189 Rust library tests + 48 vector tests, demo ALL
  SCENARIOS PASSED; JavaScript and Kotlin code untouched, and the
  Kotlin `:core` and `:app` suites and Kotlin live interop were not
  re-run, declared).
* **The named destination stops being quadratic, the identity file
  gets a cap, and no error retains a stranger's token whole
  (Dec/2026):** the previous entry's D1, D2 and D4, simulation only,
  shared loaded machine, CPU time quoted, indicative. (1) D1,
  Python only: the CLI's named-destination split indexed no one and
  re-folded every neighbor against every word prefix. It now indexes
  neighbors once (exact, casefolded, accent-folded) and tries only
  prefix counts a name actually present could match -- bounded by
  the spaces in those names, deliberately not by word count or
  length, because accent folding can create a space and can delete
  arbitrarily many combining marks, both pinned by tests; beacon
  names are at most 32 characters on the wire, but a directly
  assembled beacon is not re-checked, so the bound comes from the
  names present. 64 neighbors and a 401-word message fell from
  about 3.2 s to about 0.3-0.4 ms, matching or not; the honest small
  case was unchanged within noise. Equivalence: a differential run
  against the old algorithm, 9,784 cases of returns and printed
  output, zero differences, plus hand-oracle tests. Residual: a huge
  first token of combining marks is still folded once per tried
  count -- it can legitimately match, and it is the owner's own
  typed line, not a network path. (2) D2, all four implementations:
  the identity file (two PKCS#8 PEM blocks, an honest 238 bytes, no
  rotation history) is refused past 65,536 bytes by size, before
  reading or parsing, and again by length after the read; exactly
  65,536 loads, one byte past is refused intact -- never trimmed or
  overwritten, including by a load-or-create door -- with the error
  naming the size and the cap, and within the cap the blocks are
  counted before any key is parsed (SPEC section 3). 5,000 honest
  copies (1,190,000 bytes) fell from about 519/810/9/9 ms
  (Python/JavaScript/Rust release/Kotlin JVM) to a stat, and some
  10 MB from about 4.7/7.2 s and 79/23 ms likewise; honest loads
  unchanged within noise. The Android service was the one door that
  broke the contract: it answered any unreadable identity by
  silently generating a fresh one over the file. Only a missing
  file is created now; an existing unreadable or over-cap file is a
  reported start failure and stays intact -- that module was not
  compiled this round, declared below. Honest limits: a file that
  grows between size and read can be read once before the length
  refusal (never parsed), and a FIFO stats as zero. (3) D4, all
  four: every audited point where an untrusted token reached an
  exception or a retained error now keeps a token of at most 64
  characters byte-identical and truncates a longer one to its first
  64 characters plus the exact total. Measured: Python's
  400,000-character duplicate JSON key, message 400,048 to 141
  characters; Kotlin's retained store load error, 2,000,020 to 114;
  JavaScript and Rust 100,000-character tokens, some 100,000 to
  113-135. The hand JSON parsers in JavaScript and Rust never named
  the token and still do not. Residuals: a non-text value's spelling
  is still built transiently before truncation in Rust and Kotlin
  (the retained string is what is bounded), counting the exact
  total is linear in a token already in memory, and the owner's own
  typed CLI input and local paths are not truncated. Parity by two
  new behavioral-matrix cases, 260/260 cells (65 cases). The named
  queue that remains: D3, a size cap on the send APIs (a visible
  behavior change needing a recorded decision), and the payment
  queue's batch API (an open scope decision) -- neither implemented
  nor rejected here; smaller named residuals are a pre-existing
  Rust store test that flakes when load lands in the same
  millisecond it sampled, and `NeighborTable.update` not re-checking
  beacon name length for a directly assembled beacon (the wire path
  refuses it). Simulation only -- no radio claim (1,018 Python tests
  outside the interop suites plus 23 Python/JavaScript/Rust interop
  tests, 88 JS wire checks + 153 node checks + 14 transport checks,
  488 Kotlin `:core` tests on the JVM, 196 Rust library tests + 48
  vector tests, demo ALL SCENARIOS PASSED; the `:app` module was
  edited but not compiled -- no Android SDK on this machine -- and
  Kotlin live interop was not re-run, declared).
* **A message nobody can receive is refused at the send API, in all
  four languages (Dec/2026):** the previous entries' D3, with its
  decision recorded rather than slipped in (SPEC sections 2.2 and
  6.5), simulation only, shared loaded machine, indicative. The
  decision: refuse with a clear error naming the size and the cap,
  never truncate (silent corruption), never accept and then drop or
  store (silent loss, and an undeliverable packet polluting
  store-and-forward). (1) Every general originated API caps the
  encoded CBOR packet at exactly 1,000,000 bytes -- the receiver
  cap, profile-independent -- and a reliable send that will actually
  take the fragmented LoRa path, and the fragment function itself,
  answer to 15,104 (128 x 118). Exactly a cap is sent, one byte past
  refused, nothing stored or marked seen or sent; a hand-built
  reliable packet meets the same exact gate (encoded once to measure
  it, no cheap stage), and the Python CLI prints the refusal and
  keeps running. Two stages: a string-length lower bound before
  encrypting, copying or signing, worded as a bound, then the real
  CBOR length with a placeholder 64-byte signature before signing.
  Measured: fragmenting 100 MB fell from about 209 ms to 0.009 ms in
  Python, about 327-502 ms of CPU to about 0.03-0.09 ms in
  JavaScript, 1.35 ms to under 0.5 us in Rust (release), and 20 MB
  from about 142 ms to 0.026 ms in Kotlin; a 20,000,000-character
  send, once accepted and stored in about 318 ms in Python, emitted
  as a 20,000,196-byte frame in about 243-304 ms of CPU in
  JavaScript, 888 ms minimum plain and 3.4 s encrypted in Rust, and
  signed and stored in about 1,180 ms in Kotlin, is now refused by
  length in about 0.04-0.9 ms. The honest price is one extra CBOR
  encode per originated packet (a small Python message about 0.87 to
  1.01 ms, noisy, the extra encode about 49 us; a near-cap Rust
  packet about 5.8 to 9.1 ms minimum, declared). A deliverable
  general send too big for one fragmenting profile never throws:
  Python, JavaScript and Kotlin skip that profile and queue it
  honestly (the last two once threw out of a general send), while
  Rust was already error-tolerant and hands the whole frame to the
  caller's transport to judge -- same no-throw outcome, not identical
  code. (2) The boundary exposed a real transport loss: Python's
  real loopback TCP sent JSON-or-nothing, so a packet within the cap
  as CBOR but past it as JSON was dropped by the receiver while the
  socket write could still count the peer reached. It now falls back
  to CBOR like the simulated profiles, and sends nothing, reaching
  nobody, when neither encoding fits. JavaScript and Rust needed no
  fix -- both nodes are CBOR-first before their TCP links see a frame
  -- and that is now proved, not assumed, by a cap-sized packet
  crossing real loopback TCP in each; the Kotlin core has no TCP.
  (3) The two smaller named residuals close too: a directly
  assembled beacon name past 32 code points is refused before the
  rate limit and signature, changing nothing -- Python and Kotlin's
  table answers `name-too-long`, JavaScript and Rust already refused
  it at the node gate as invalid (their decoders cap only the
  200-byte frame), tests added, status words deliberately not
  claimed identical -- and the flaky Rust store test
  (`malformed_store_entries_dropped_load_capped_and_clamped`) now
  samples at the store's millisecond resolution, 100/100 runs green,
  the window assertion unweakened. Parity by three new
  behavioral-matrix cases, 272/272 cells (68 cases). Honest limits,
  in the SPEC in full: a custom frame smaller than 200 bytes can
  still refuse inside 15,104 on fragment count; Python caps by a
  LoRa-named profile's presence, so a custom LoRa-named frame larger
  than 15,104 still answers to 15,104, where Kotlin has no such case
  (LoRa-like is at most 200 bytes), JavaScript judges by size, and
  Rust's reliable text API is defined over fragments whatever is
  wired; a queue file written before the caps may hold an oversized
  packet on its old retry path; and Kotlin's relay re-encode
  (`encodeForTransport`) can still throw uncaught -- the named next
  queue item. The payment queue's batch API stays an open scope
  decision, neither implemented nor rejected here. Simulation only
  -- no radio claim (1,032 Python tests outside the interop suites plus 23
  Python/JavaScript/Rust interop tests, 88 JS wire checks + 159 node
  checks + 15 transport checks, 498 Kotlin `:core` tests on the JVM,
  202 Rust library tests + 48 vector tests, demo ALL SCENARIOS
  PASSED, all re-run on the merged tree; the `:app` module was not
  compiled -- no Android SDK on this machine -- and Kotlin live
  interop was not re-run, declared).
* **A relay never emits a dead frame and calls it progress, in all
  four languages (Dec/2026):** the previous entry's named queue,
  closed wider than it was written -- Kotlin's uncaught relay
  re-encode was the loud case of a quiet defect in all four.
  Encoding can succeed and still lose signed content: the per-type
  CBOR form drops a payload extra field from a newer sender, a bare
  payload or one relying on defaults, and re-spells timestamps (`Z`,
  `+00`, sub-second fractions); JSON has no spelling for a
  non-finite float. The signature covers that content, so the lossy
  frame verified nowhere, yet a relay emitted it and counted a
  neighbor reached or the packet relayed -- silent loss. (1) Now
  every transmission emits only bytes of at most 1,000,000 proved by
  round trip to decode to exactly the signed fields (same signing
  bytes, TTL, TTL proof and signature); no faithful spelling inside
  the cap is dropped counted, never partial, reached or stored; a
  spelling no configured profile can carry queues honestly. A
  hand-built reliable packet fragments its faithful spelling, caps
  judge that spelling, a free-form `packet_id` is refused, and no
  spelling is a clear refusal with no side effects. Kotlin encode
  failures (`+0000`, bad base64, overlong fraction) skip that
  transport counted in `encodeFailures`, never bringing `receive`
  down, and `verify()` without a canonical JSON signing spelling
  answers false; JavaScript's own encode exceptions close the same
  way. Declared differences, not smoothed over: Python/Kotlin LoRa
  is CBOR-only (a JSON-only packet stores and waits for a larger
  radio; their reliable send fragments the faithful spelling),
  while the single JavaScript/Rust profile fragments the faithful
  spelling itself; the undeliverable-broadcast status word is
  "relayed" in Python/Kotlin, "delivered" in Rust, and JavaScript
  delivers locally with the onward failure counted. (2) A queue
  written before the send caps is judged at load in all four: no
  faithful spelling inside 1,000,000 is dropped counted
  (`undeliverable_dropped`/`undeliverableDropped`), valid neighbors
  intact (JSON-over/CBOR-under, exact cap, 20,000 bytes -- 15,104 is
  a path cap, never a queue rule), no infinite retry, no false
  delivered. JavaScript/Kotlin/Rust write the drop back; Python
  drops it again next load (any real save serializes without it).
  Direct `store.add`: Python/Kotlin refuse, JavaScript/Rust accept
  and the first retry removes it counted (SPEC 4.3 does not cover
  that door in all four). The payment queue (Python only) transmits
  nothing and keeps signed promises whole. (3) The payment queue's
  batch API is decided, not open: no `batch()` scope now -- no bulk
  caller exists outside tests, and a scope would break
  True-means-persisted with rollback (an accepted promise lost or a
  settled one resurrected in a crash) to save about 64-70 ms a save
  on a byte-full queue (5,621 intents, 8.01 MB); if a real caller
  appears, the decided form is `mark_settled_many`/`add_many`, one
  mutation and one save. Trigger: a real caller. Parity by four new
  behavioral-matrix cases, 288/288 cells (72 cases), named only for
  what is true in all four. Simulation only -- no radio claim
  (1,059 Python tests outside the interop suites plus 23
  Python/JavaScript/Rust interop tests, 88 JS wire checks + 168 node
  checks + 15 transport checks, 518 Kotlin `:core` tests on the JVM,
  207 Rust library tests + 48 vector tests, demo ALL SCENARIOS
  PASSED; interop, matrix and demo re-run on the merged tree, the
  language suites as run by their fronts; the `:app` module was not
  compiled -- no Android SDK on this machine -- and Kotlin live
  interop was not re-run, declared).
* Real pilot in a community: neighborhood mesh network running without
  internet for days. **Post-v1.0 limit** (needs people and hardware
  outside this repository; recorded in SPEC section 14.4, not a
  v1.0 gate and never claimed as done).
* Documentation for adoption by large messaging platforms and banks:
  SPEC section 14.5 (implement against the spec and vectors, payment
  intent is evidence not validation, official trust keys out of
  band, read the limits before promising users anything).

## Ideas outside the roadmap (discuss first)

* Integration with existing mesh networks (e.g. Meshtastic) — interoperate
  instead of reinventing.
* Incentives for repeaters (fixed nodes in shops/schools).
* Formal standardization (IETF/IRTF or equivalent).
