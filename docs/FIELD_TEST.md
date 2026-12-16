# RMP v0.6 — Field test script (2–3 phones)

> **Status: not run yet.** No real phone has run this app. Everything
> so far is simulation in Python/Kotlin. This script is the first real
> test: two phones, one message each way. If a step fails, the failure
> is data, not a reason to edit the script on the spot. Record results
> in the table at the end (or in a GitHub issue).
>
> **Build under test:** `android/app/build/outputs/apk/debug/app-debug.apk`
> (debug build, package `br.dev.scorpioncode.rmp`, version 0.6.0,
> minSdk 33 / targetSdk 34). Rebuilt 2026-12-15 10:38 -03 from the
> current source, including the peer-handle directed-send change
> (the BLE and Wi-Fi Direct transports now report the immediate
> peer — device address / socket remote address — with each frame
> and can send directed to that peer; the node binds that handle
> to a node_id only from an accepted presence beacon, so routed
> packets and ACKs go directed on Android instead of flooding,
> falling back to flooding when no binding exists yet or the
> radio refuses. The 2-phone test sends no fragmented reliable
> message, so no ACKs flow; a short unicast may now ride a
> directed BLE write/notification or a single Wi-Fi Direct socket
> instead of every link, which should be invisible on screen —
> if a message that used to arrive stops arriving while the
> neighbor is listed, record it: that is this area failing.
> Inference from the code, not a phone measurement), the
> completed-id fix (the destination's
> completed-fragment table keyed on packet_id alone, but an id is
> only unique per origin: a different packet reusing a completed
> id, addressed to the same destination, had every fragment
> answered from that table and swallowed -- with the same fragment
> count the sender reported delivery of a message never received,
> and with a different count it reported failure for a reachable
> destination. The table now keys on (packet_id, total) and holds
> each completed chunk's SHA-256, so only a real duplicate draws
> the complete ACK. The 2-phone test reuses no ids, so this should
> be invisible -- if a long message ever reports delivered but
> never arrived, or failure while the other phone is in range,
> record it: that is this area failing. Inference from the code,
> not a phone measurement), the destination-aware reassembly fix
> (the reassembler keyed its partials by packet_id, TTL and total
> alone, but an id is only unique per origin: two packets reusing
> one id for different destinations, interleaving at a relay,
> swallowed each other's fragments as duplicates and only one
> ever completed, and a destination could partial-ACK a bitmap
> lent by a same-id packet addressed elsewhere. Partials now key
> on (packet_id, TTL, total, destination) and the snapshot a
> destination ACKs from names its own destination. The 2-phone
> test reuses no ids and sends no fragmented reliable message,
> so this should be invisible -- if a long message ever vanishes
> at a relay while a same-id message arrived, record it: that is
> this area failing. Inference from the code, not a phone
> measurement), the forged-fragment breadcrumb fix
> (a relay recorded its ACK return path from the first fragment
> it heard for a packet, but fragments are unauthenticated and
> the packet_id travels in cleartext, so one forged fragment
> naming a learned id, raced to the relay before the genuine
> fragments, planted that path at the attacker: every genuine
> ACK was unicast to that reachable wrong neighbor, the flood
> fallback never fired, and the sender reported failure for a
> delivered message. The breadcrumb is now recorded only when a
> reassembly completes and verifies, from the neighbor that
> delivered the completing fragment. The 2-phone test sends no
> fragmented reliable message and no forged fragments, so this
> should be invisible -- if a long message ever arrives while
> the sender side reports failure, record it: that is this area
> failing. Inference from the code, not a phone measurement),
> the destination-aware ACK/fragment
> tables fix (an id is only unique per origin, but the ACK and
> fragment tables still keyed on packet_id alone: a phone that had
> sent or was tracking a packet with id X ate the genuine ACK,
> signed by a different destination, for another origin's packet
> reusing X, and a relay that had completed a packet X addressed
> to itself answered fragments of a different packet X addressed
> elsewhere with a complete ACK it had no right to sign,
> swallowing them instead of relaying. ACKs for another
> destination are now relayed, completed ids answer only
> fragments addressed here, and breadcrumbs key on
> (packet_id, destination). The 2-phone test reuses no ids, so
> this should be invisible -- if a long message ever reports
> failure while it arrived, or vanishes at a relay, record it:
> that is this area failing. Inference from the code, not a
> phone measurement), the packet-id-reuse fix
> (deduplication and store-and-forward keyed on packet_id alone,
> but an id is only unique per origin and travels in cleartext, so
> a node could race a validly signed packet of its own reusing a
> learned id ahead of the genuine one and the genuine packet then
> read as a duplicate -- neither delivered nor relayed; in the
> store the reused id replaced or blocked the genuine packet.
> Both now key on (packet_id, origin). The 2-phone test reuses no
> ids, so this should be invisible -- if a message ever vanishes
> while a same-id message from the other phone arrived, record
> it: that is this area failing. Inference from the code, not a
> phone measurement), the forged-beacon rate-limit fix
> (the beacon rate limiter timestamped every frame before
> verification, keyed by the unauthenticated node_id in the frame,
> so a flood of forged beacons naming a phone kept renewing that
> phone's 0.5 s window and its genuine beacons were rate-limited
> for as long as the flood lasted -- discovery suppressed, the
> neighbor entry expiring after 90 s. Only an accepted beacon now
> advances that clock, so forged or replayed beacons change
> nothing. The 2-phone test sends no forged beacons, so this
> should be invisible -- if one phone ever stops appearing as a
> neighbor while both are beaconing in range, record it: that is
> this area failing. Inference from the code, not a phone
> measurement), the forged-ACK-at-a-relay fix
> (the originator verified an ACK before remembering it, but a
> relay -- which does not know the destination -- remembered and
> forwarded under packet_id + bitmap alone, so a forged ACK
> injected mid-path with the genuine bitmap poisoned the relay's
> seen set and the genuine ACK read as a duplicate and was eaten
> there: the sender would report failure for a delivered message.
> Relays now verify the signature against the signer key in the
> frame and deduplicate per signer, so a garbage-signature copy
> is dropped unremembered and an own-key forgery cannot block the
> genuine ACK. The 2-phone test sends no fragmented reliable
> message, so no ACKs flow and this should be invisible -- if a
> long text ever arrives but the sender side behaves as if it
> failed, record it: that is this area failing. Inference from
> the code, not a phone measurement), the forged
> rotation/revocation fix
> (both handlers wrote the flood seen-set before verification, so
> a forged revocation naming the victim -- the revoked node_id is
> public -- pre-poisoned it and the genuine revocation of a
> compromised key read as a duplicate, never applied or flooded;
> a forged rotation copy racing ahead of the genuine announcement
> did the same. Frames are now remembered only once the registry
> accepts them. The 2-phone test sends no rotation or revocation,
> so this should be invisible -- if a phone ever stops accepting
> packets from the other without a revocation being sent, record
> it: that is this area failing. Inference from the code, not a
> phone measurement), the per-origin packet rate limiter
> (the Kotlin core had none — the Python reference limited valid
> packets to 30/minute per origin since v0.7, but the phones
> accepted every valid packet, so one flooding or stuck-retry peer
> could fill the inbox, the store-and-forward queue and every
> relay path without bound; the limiter now runs in the Android
> core too, after signature verification, with a 5-minute block on
> crossing, and a Sybil flood cannot evict a blocked flooder and
> erase its block. In the 2-phone test nobody should reach
> 30 messages in a minute — if ordinary sends start being dropped
> while the other phone is sending at a human pace, record the
> counts and timing: that is this fix failing. Inference from the
> code, not a phone measurement), the Wi-Fi Direct relay-client cap
> (the group owner's relay server accepted clients without bound
> and its socket listens on every interface, so anything that can
> reach the phone could open connections indefinitely, each
> holding reader/writer threads and a slot in every broadcast
> fan-out; the relay now serves at most 32 clients, a reconnect
> under a registered key replaces and is never refused, and
> refusals are reported once per full episode. With two or three
> phones this cap should never be reached — if a relay refusal
> appears in the 2-phone test, record it: that is this fix
> failing. Inference from the socket contract, not a phone
> measurement), the contact-key cap (a flooded rotation
> announcement left a learned X25519 key in no expiry and nothing
> capped it, so every identity that ever rotated left one entry
> for the whole run; learned keys are now capped at 1,024,
> least recently learned-or-used first, never forgetting a
> current beacon neighbor's key while a rotation-only key can
> go, so a rotation flood cannot silently downgrade a neighbor
> in range to plaintext. Inference from the code, not a phone
> measurement), the packet-heard neighbor expiry and cap (a
> neighbor learned only because it handed this node a packet
> never expired and nothing capped it, so every sender that ever
> spoke stayed "current" for the whole run and a queued send
> could count as handed to a long-gone peer; packet-heard
> neighbors now expire on the same 90 s silence horizon as
> beacon neighbors, cap at 256 longest-silent-first, and the
> node never records itself. If a phone that left range long
> ago still counts as reached, record the timing: that is this
> fix failing. Inference from the code, not a phone
> measurement), the route source-table cap (Babel's source
> table beside the capped route table was unbounded, so one
> neighbor advertising retractions for ever-new destinations
> grew it without bound; it now caps at 1,024 destinations,
> evicting the oldest entry with no live route. Inference from
> the code, not a phone measurement), the partial-ACK bitmap
> cap (the last-ACKed bitmap table dropped an entry only on a
> reset ACK, so every fragmented packet addressed to this node
> left one entry for the whole run; the entry now drops on
> completion and the table caps at 256, oldest evicted first.
> Inference from the code, not a phone measurement), the inbox
> cap (the inbox was the one uncapped table — a long test, or
> many fake identities each under the per-origin rate limit,
> grew it without bound while the screen copies it every 2 s;
> the newest 1,000 delivered messages are kept, drops are
> counted and the status line names the dropped count, so a
> shortened history is never read as the whole record.
> Inference from the code, not a phone measurement), the
> field-test screen push-off fix (the neighbor listing was
> uncapped above the weighted inbox, but the neighbor table
> legitimately holds up to 256 entries — a crowded room, or
> forged beacons filling the table, pushed the destination
> spinner, message input and SEND/SOS buttons off the bottom
> of the screen; the listing now shows 8 neighbors plus an
> "… and N more" line, every neighbor still selectable in the
> spinner, and the status view is height-capped and scrollable.
> If the send controls ever leave the screen, record the
> neighbor count: that is this fix failing. Inference from the
> layout, not a phone measurement), the stale GATT client
> connect/notification fix
> (every GATT client callback identity-guarded against a link
> already dropped and replaced except two: a connection
> completing after its link was dropped ran service discovery
> anyway and left the old GATT connection open and unregistered
> for good, and a notification queued on the dead connection
> delivered its frame after the replacement subscribed,
> resurrecting a neighbor entry for a peer that had left. Both
> now act only for the registered link. If a peer that walked
> away keeps showing as a neighbor, or BLE connections pile up
> across reconnects — record the timing: that is this fix
> failing. Inference from the GATT client contract, not a
> phone measurement), the stale BLE advertising/scan
> callback fix
> (the advertise and scan callbacks name nothing that identifies
> the start they answer, and one shared callback served every
> generation, so a report from an advertisement or scan window
> replaced by a Bluetooth toggle, STOP or beacon-change restart
> could act on the replacement after the restart: a stale
> advertising failure marked the healthy new advertisement
> failed and burned a retry — a stale permanent-cause failure
> left this phone invisible to BLE discovery with no retry at
> all — a stale success cleared the new advertisement's failure
> flag, a stale scan failure warned beside a working window,
> and a stale scan result connected to a peer a dead window had
> seen. Each issued start and scan window now carries its own
> generation and only the current one acts. If, after toggling
> Bluetooth off and on mid-test, an advertising or scan warning
> from before the toggle stands beside a working radio — record
> the timing: that is this fix failing. Inference from the
> advertiser/scanner contracts, not a phone measurement), the
> stale Wi-Fi Direct channel disconnect fix
> (onChannelDisconnected names no channel, and one shared
> listener served every channel generation, so a disconnect for
> a channel already replaced by a Wi-Fi toggle or STOP
> force-reinitialized the healthy replacement, wrote a group
> warning beside the recovered radio and scheduled a reconnect
> the formed group did not need. Each initialized channel now
> carries its own generation and only the current one acts. If
> a formed group drops right after a Wi-Fi toggle for no
> visible reason — record the timing: that is this fix failing.
> Inference from the WifiP2pManager contract, not a phone
> measurement), the stale GATT server callback fix
> (only the service-added answer was identity-guarded; every other
> GATT server report — disconnect, MTU, notification-sent, writes —
> names only the peer device, and one shared callback served every
> server generation, so a report from a server closed by a
> Bluetooth toggle or STOP could act on the new server after the
> restart: a stale disconnect removed the peer that had just
> re-subscribed, and notifications to it stopped while it believed
> itself subscribed. Each opened server now carries its own
> generation and only the current one acts. If, after toggling
> Bluetooth off and on mid-test, one direction over BLE silently
> stops while the other keeps working — record the timing and
> which direction: that is this fix failing. Inference from the
> GATT server contract, not a phone measurement), the BLE
> subscription-retry pause fix
> (the CCCD subscription retry was the last bounded chain that
> gave up for good: 5 retries 30 s apart, then peer -> us
> notifications stayed dead for the life of a link whose writes
> kept flowing, because the watchdog leaves a link alone once
> the write gate opens and the scan never reconnects a known
> address — a cause lasting over ~2.5 minutes, like a permission
> revoked and granted back, needed STOP/START, erasing queued
> messages, while the warning said the subscription was being
> retried. Exhausting the retries is now a pause: the next
> beacon-round broadcast restarts the chain with a fresh budget.
> If a "subscription failed" warning stands for several minutes
> after you fix its cause and frames from that peer still do not
> arrive over BLE — record the timing: that is this fix failing.
> Inference from the code, not a phone measurement), the
> failed-first-radio-start retry fix
> (a radio that failed its first start — Bluetooth off, a permission
> denied — was disarmed twice over, by its own start() and by the
> node stopping it, so fixing the cause mid-test changed nothing and
> only STOP/START, erasing queued messages, brought it back, while a
> radio that failed a later restart recovered on its own. It now
> stays armed beside the surviving radio and retries within ~30 s
> of the fix, and the degraded warning clears when it recovers. If
> you start with Bluetooth off or a radio permission denied, fix it
> without STOP/START and the warning is still standing a couple of
> minutes later — record the timing: that is this fix failing.
> Inference from the code, not a phone measurement), the
> failed-radio-restart retry fix
> (switching Bluetooth or Wi-Fi off and back on restarted that
> transport from the state broadcast — an edge that never fires
> again while the radio stays on — so a restart that failed once,
> e.g. a permission revoked while the radio was off, was never
> attempted again: fixing the cause and waiting changed nothing,
> and only STOP/START, which erases queued messages, brought the
> radio back. A failed restart now retries every ~30 s from the
> beacon-round broadcast in both transports, armed only by a
> failed attempt, so a radio that is simply off is never
> hammered. If you toggle a radio during the test, see "could
> not restart … retrying every 30 s", fix the cause it names,
> and the radio still has not recovered after a couple of
> minutes — record the message and timing: that is this fix
> failing. Inference from the code, not a phone measurement),
> the stale-GATT-service-added fix
> (the asynchronous onServiceAdded answer acted on whichever
> GATT server was current when it arrived, so a failure answer
> for a server a Bluetooth toggle or STOP had already closed
> could land after the restart and close the healthy new
> server, clearing its subscribers and warning beside a
> recovered radio; only the current server's service object may
> now answer. If you toggle Bluetooth during the test and a
> "GATT service could not be added" warning appears right after
> BLE comes back — or peers suddenly cannot subscribe until the
> next beacon round — record the exact order: that is this fix
> failing. Inference from the GATT server contract, not a phone
> measurement), the ghost-relay-client fix
> (the relay server handed each accepted socket to a reader
> thread that registered it checking only that the transport
> was running, so a client accepted just before a group drop
> or role flip — whose reader ran after the cleanup closed the
> registered sockets — came back as a ghost from the dead
> group: its frames were delivered and relayed, the lone-owner
> watchdog counted it as a client and never dissolved a rival
> group, and broadcasts reported success writing into its
> queue, so a message too large for BLE could be lost with a
> success record instead of queued. The reader now carries its
> server generation and registers only while that server is
> still live. If a group drops and reforms during the test and
> a long message sent right after is neither received nor
> shown queued, record the exact order: that is this fix
> failing. Inference from the socket contract, not a phone
> measurement), the Wi-Fi Direct channel
> re-initialization retry fix (when the framework killed the
> WifiP2pManager channel, the listener assigned initialize()'s
> result unchecked — a null return or a throw left the channel
> null for good: discovery returned silently, create/connect
> reported "no channel" and burned the reconnect budget, and
> nothing ever called initialize() again, so once the group
> dropped, formation looped on the missing channel until
> STOP/START erased the queued messages. Every manager call
> now retries initialization through ensureChannel(), and the
> beacon-round broadcast retries too. If a "channel
> disconnected" warning appears during the test and Wi-Fi
> Direct never forms a group again afterwards — or "no
> channel" repeats — record the exact text and order: that is
> this fix failing. Inference from the WifiP2pManager
> contract, not a phone measurement), the
> late-subsystem-warning fix
> (most radio reports already dropped themselves when the
> transport was not running, because a failure from before
> Bluetooth/Wi-Fi was switched off can arrive after the
> whole-radio warning superseded that radio's subsystem
> warnings — and the restart resets the failure flags, so a
> subsystem that comes back healthy reports no recovery and
> the late warning stands beside a working radio. Four
> reporters had no such guard: the BLE GATT server failure,
> the unsupported-BLE-scanner report, and the Wi-Fi Direct
> relay-server and uplink failure helpers. All four now drop
> reports while not running; a subsystem still broken after
> the restart re-reports itself then. If you toggle Bluetooth
> or Wi-Fi during the test and a GATT-server, scan, relay or
> uplink warning appears beside the "turned off" warning — or
> survives the radio coming back — record the exact text and
> order: that is this fix failing. Inference from the code,
> not a phone measurement), the persistent-BLE-link-warning
> fix (link warnings are persistent limits — a granted MTU too
> small for full-size frames, a failed subscription — or
> transient failures that the next confirmed write clears. In
> the ordinary order, subscription succeeds at a small MTU and
> names the limit, then one write at range fails: the
> transient warning overwrote the persistent one in the
> service's one slot per subsystem, and the next confirmed
> write emptied the slot, so the status line read healthy for
> the rest of the test while larger frames still never crossed
> BLE and nothing re-reported the limit. The persistent
> message is now kept and restored when a transient warning
> clears. If a "MTU carries only N-byte frames" warning
> disappears after a failed write and then comes back by
> itself, record both: that is the restore working. Inference
> from the code, not a phone measurement), the
> declined-invitation Wi-Fi Direct wedge fix (the 45 s formation timeout was the
> only exit when an invitation was declined or expired, but a
> "no group" report arriving while already ungrouped cleared
> the forming flag unconditionally — disarming that timeout,
> which then exited silently, while scheduling no reconnect:
> the reconnect chain only starts on a group drop, and the
> broadcast restart only fires after that chain gave up. A
> late group-removal broadcast from a dissolved lone group
> landing on a newer attempt wedged it the same way, so
> Wi-Fi Direct stayed dead with a healthy status line until
> STOP/START erased the queued messages. A "no group" report
> now clears the flag only when a group actually dropped;
> while ungrouped, the attempt keeps its timeout, which
> reports "group did not form within 45 s", cancels the
> pending invitation and retries discovery. If you decline
> an invitation during the test, wait at least 60 s for that
> message and the retry before recording a failure.
> Inference from the WifiP2pManager contract, not a phone
> measurement), the field-test entry-points fix
> (the foreground-service notice — what you see with the screen
> locked — did nothing when tapped, truncated long DEGRADED
> warnings to one line, and carried the generic system info
> icon, while the app itself still had the Android default
> launcher icon, indistinguishable from any other sideloaded
> debug build. Tapping the notice now opens the field-test
> screen, expanding the notice shows the full warning text,
> and the app has its own launcher icon: white mesh nodes on
> dark green. If a tap on the notice does not open the app,
> record that. Inference from the notification contract, not
> a phone measurement), the early-MTU BLE subscription fix
> (the CCCD subscription was enqueued from the MTU callback
> alone, assuming service discovery always finished first — but
> both phones connect as BLE clients over one ACL, so the second
> link can be told the already-negotiated MTU before its own
> discovery finishes; the subscription then ran against an
> undiscovered service table, was never re-armed, and no second
> MTU callback comes — notifications from that peer dead for the
> life of the link, BLE one-way with a permanent warning, and
> any transient subscription failure was terminal the same way.
> The subscription now waits for both discovery and MTU, in
> either order, and a failed subscription retries up to 5 times
> 30 s apart while writes continue. If a "subscription failed"
> warning appears and then clears by itself within a minute or
> two, record both: that is the retry recovering. Inference
> from the GATT contract, not a phone measurement), the
> late-Wi-Fi-Direct-query-answer fix
> (the connection-info and peer-list query callbacks accepted
> answers from any channel, but every restart — Wi-Fi toggle,
> STOP/START, channel re-initialization — replaces the channel,
> so an answer issued on the dead channel could arrive after
> the restart: a stale "no group" answer tore down the healthy
> new group, a stale formed answer adopted a removed group or
> connected the uplink to the old owner, and a stale peer list
> claimed the forming flag for an invitation to a group owner
> that may no longer exist. Query answers now act only for the
> channel that asked. If you toggle Wi-Fi or STOP/START during
> the test and a formed group drops for no visible reason right
> after, record that. Inference from the WifiP2pManager
> contract, not a phone measurement), the
> late-Wi-Fi-Direct-action-failure fix
> (the WifiP2pManager action callbacks — discoverPeers,
> createGroup, connect — had no running or generation guard, so
> a failure from before Wi-Fi was switched off arriving after it
> wrote a fresh group warning beside the whole-radio one that
> nothing cleared until a group formed after the restart, and a
> failure from a superseded formation attempt released the new
> attempt's forming flag, letting the create timer race a
> connect invitation with a rival group. Group reports from a
> transport that is not running are now dropped, a discovery
> failure from a dead channel is dropped, and create/connect
> failures act only for the forming generation that issued
> them. If you toggle Wi-Fi during the test and a group warning
> from before the toggle stands after it, record that.
> Inference from the code, not a phone measurement), the
> late-BLE-callback fix
> (the whole-radio warning supersedes a radio's subsystem
> warnings when Bluetooth is switched off, but the BLE
> callbacks are asynchronous and most had no running guard —
> an advertising failure from before the toggle arriving
> after it wrote a fresh advertising warning beside the
> whole-radio one, and nothing cleared it: the restart resets
> the failure flag, so the successful re-advertise reported
> no recovery. Late scan/notification/link reports and stale
> frames had the same hole, a duplicate link drop reported
> over a healthy replacement, and late GATT server reports
> repopulated the subscriber/MTU maps the stop had cleared.
> Reports from a transport that is not running are now
> dropped; a subsystem still broken after the restart
> re-reports itself. If you toggle Bluetooth during the test
> and a warning from before the toggle stands after it,
> record that. Inference from the code, not a phone
> measurement), the socket-warnings fix
> (the relay, relay-client and uplink warnings could only be
> cleared from inside their own role, but a group drop or role
> flip resets the give-up flags and kills the threads — a relay
> that failed, lost its group and then listened cleanly in the
> next group never cleared its warning, and an uplink warning
> stood beside a working relay once this phone became the
> owner. They now clear on their own recovery, on a group drop,
> and on any grouped report in the other role. If a socket
> warning appears and then clears by itself, record both: that
> is recovery, not a glitch. Inference from the code, not a
> phone measurement), the group-warning fix
> (several Wi-Fi Direct group warnings are reported while this
> phone already counts itself grouped — the framework channel
> dying under a formed group, a discovery failure arriving
> late — and the group recovery only fired when a group first
> formed, so the warning stood for the rest of the test beside
> a working group. It now clears on any usable group report,
> a dead channel is re-initialized and asked whether the group
> survived, and moot failures while grouped are not reported.
> If a "channel disconnected" warning appears and then clears
> by itself, record both: that is recovery, not a glitch.
> Inference from the code, not a phone measurement), the
> group-owner-address warning fix
> (a client told a group had formed while the group owner's
> address was still null re-asks for the address, but that
> warning shared the "group" subsystem, whose only recovery
> fires when a group first forms — and this phone already
> counted itself grouped when the address arrived, so "address
> is not known yet" stood for the rest of the test beside a
> working uplink. It now clears when the address arrives,
> when this phone becomes the owner, or when the group drops.
> If that warning appears and then clears by itself, record
> both: that is recovery, not a glitch. Inference from the
> code, not a phone measurement), the transient BLE
> link-warning fix
> (the only BLE link recovery was a fresh successful
> subscription, which a healthy link that stays up never
> repeats — one dropped frame or unconfirmed notification
> warned for the rest of the test while later frames flowed,
> and a write/notification completing with a failure status was
> silent or log-only. Transient link failures now report and
> clear on the next confirmed write or notification; persistent
> limits — MTU too small for full-size frames, failed or
> impossible subscription, dropped link — still clear only on
> a full subscription. If a link warning appears and then
> clears by itself, record both: that is recovery, not a
> glitch. Inference from the code, not a phone measurement),
> the whole-radio warning fix
> (switching Bluetooth or Wi-Fi off and back on restarted the
> transport, but the restart resets its failure flags, so a
> subsystem that came back healthy reported no recovery and its
> pre-toggle warning stood on the status line for the rest of
> the test — a recovered radio recorded as broken. A
> whole-radio report now supersedes that radio's subsystem
> warnings; a subsystem still broken after the restart
> re-reports itself, and the other radio's warnings stand.
> Inference from the code, not a phone measurement), the
> per-subsystem status-warnings fix
> (warnings were kept per radio, but the subsystems inside a radio
> also fail and recover independently: the BLE scan restarting
> erased a standing advertising failure — this phone invisible to
> discovery while the status line read healthy — and the Wi-Fi
> Direct group forming erased a standing relay-server failure, so
> no client could connect while the status line read healthy.
> Reports now carry their subsystem and a recovery clears only its
> own subsystem's warning, so the status line can show several
> warnings at once; record all of them. The same batch fixes the
> BLE scan warning that never cleared: an asynchronous scan
> failure reported the error without marking it, so the next scan
> window recovered silently and a transient scanner exhaustion
> stayed on the status screen for the rest of the test.
> Inference from the code, not a phone measurement), the
> stale-radio-report fix (radio
> callbacks are asynchronous, but the service accepted every report
> at face value: a retry replaces the radios, yet a late report
> from the previous attempt could write its warning into the new
> attempt or clear a warning the new radio had just reported, a
> report fired while a failed start was stopping overwrote the
> FAILED record, and one arriving after STOP re-posted the
> notification of a stopped mesh. Reports now carry their start
> attempt's generation and a dead attempt's are dropped. The same
> batch closes the last notice path that bypassed the warning
> composition: a delivered message posted the plain "running" line
> unconditionally, erasing DEGRADED from the foreground notice —
> what you see with the screen locked — while the radio was still
> down. Inference from the code, not a phone measurement), the
> per-radio status-warnings fix (the
> service kept one warning string that every radio callback
> overwrote, so a recovery on one radio erased the other radio's
> still-standing warning — the Wi-Fi Direct group forming, a status
> report seconds into every start, wiped a BLE warning reported
> moments earlier, such as a granted MTU too small for full-size
> frames or a failed subscription, and whether the test recorded
> that limit depended on which radio reported last; the wake-lock
> warning was likewise overwritten by the first radio callback
> after start. Warnings are now kept per radio, a recovery clears
> only its own radio's warning, and the degraded-start and
> wake-lock warnings stand beside them. If the status line shows
> two warnings at once, record both — that is this fix working.
> Inference from the code, not a phone measurement), the
> single-advertiser BLE fix (the BLE
> start gated on `isMultipleAdvertisementSupported`, reading false
> as "cannot advertise" — it means a single advertising instance,
> which is all this app ever runs, so the gate killed the whole
> BLE transport on such phones: no scan, no GATT server, discovery
> failing in both directions with the status line blaming the
> hardware. The gate is gone, and a null advertiser or scanner now
> degrades to the surviving half with the missing half named on
> the status line. Inference from the BluetoothAdapter contract,
> not a phone measurement), the pre-existing Wi-Fi Direct group
> adoption fix (start never asked whether this phone was already
> in a P2P group — paired from Settings, left over from an earlier
> run, or formed by a pending invitation after STOP, which also
> never cancelled the invitation or discovery. The connection
> broadcast is not sticky, so the app believed itself ungrouped,
> group creation kept failing BUSY, and every broadcast returned
> false. Start and a BUSY failure now adopt a formed group, and
> stop cancels the pending invitation and discovery. If the
> status line says group creation failed (reason 2) repeatedly,
> record it — that was this bug's signature. Inference from the
> WifiP2pManager contract, not a phone measurement), the
> beacon-thread resurrection fix
> (stopping the mesh joins the beacon thread for only 2 s, so a
> thread stuck longer than that inside a radio call that ignores
> the interrupt outlived the stop — and the next START reset the
> one shared stop flag and revived the old thread beside the new
> one: two beacon streams, the beacon counter advancing twice as
> fast, duplicate route advertisements every round. The stop flag
> is per generation now, like the Python reference, so a stopped
> generation exits after its current round. If the neighbor entry
> ever shows the beacon counter jumping by 2 each round, record
> it — that was this bug's signature. Inference from the code, not
> a phone measurement), the minSdk 33 raise (Android 13 is now
> the install floor: Ed25519/X25519 only exist in `java.security`
> from API 33 and no pure-Kotlin crypto fallback is carried, so an
> older phone now refuses the install instead of installing and
> failing at START MESH; the legacy Bluetooth and location
> permissions capped below API 33 were dropped with it. Inference
> from the platform API levels, not a phone measurement), the
> Wi-Fi Direct socket write-queue
> fix (socket writes were synchronous on the caller's thread and
> a TCP write has no timeout, so a peer that walked out of range
> — send buffer full of unacknowledged frames — blocked the
> beacon thread, stalling BLE beacons too since it is the same
> thread, the group owner's broadcast loop starving later
> clients, and a relay reader starving the healthy client behind
> it, until the 90 s read timeout closed the socket: three
> missed beacon rounds, exactly when neighbor entries expire.
> Each socket now has a bounded writer queue of 32 frames
> drained by its own thread; enqueueing never blocks, a peer
> whose queue fills is refused and closed like a failed write,
> and a write failure closes the socket so the existing reader
> cleanup and retry chains run. If a peer walks out of range
> mid-test, the other phone should keep beaconing and stay
> listed; record any case where discovery still lapses for
> ~90 s. Inference from the socket contract, not a phone
> measurement), the Wi-Fi Direct half-open socket fix
> (a peer that walks out of range or loses power sends no FIN, so
> the TCP uplink/relay sockets were half-open: reads blocked
> forever, writes kept succeeding into the send buffer, broadcasts
> reported frames handed off to a phone that was gone, and no retry
> chain ever ran because nothing ever failed — Wi-Fi Direct dead
> until STOP/START erased the queued messages. Both sockets now
> carry a 90 s read timeout — three missed 30 s beacon rounds, the
> same horizon at which a neighbor entry expires — plus TCP
> keepalive; silence past that closes the dead socket, names it on
> the status line, and the existing retry chains reconnect. If the
> status line says a socket sent nothing for 90 s and is
> reconnecting, wait at least 60 s before recording a failure.
> Inference from the socket contract and the beacon cadence, not a
> phone measurement), the clock-skew beacon warning (a phone
> whose clock is more than 5 minutes ahead of the other has every
> beacon rejected as future-dated: it never appears as a neighbor
> on the other phone, while the other appears normally on it, so
> discovery looks one-way with no radio cause and nothing on either
> screen said why. Both cores now record the rejection and the
> status line names the skew in minutes and the fix — automatic
> date and time on both phones, then wait for the next beacon
> round; the warning clears when that neighbor's beacon is accepted
> again. The checklist below now asks for automatic date and time
> up front. Inference from the code, not a phone measurement), the
> BLE GATT timeouts fix (every exit
> from a GATT client link waited for a callback — connected,
> disconnected, services discovered, MTU changed, write or
> descriptor finished — and a callback that never arrives wedged
> the link for the rest of the test: a peer that advertised and
> then walked out of range left its address registered, so the
> scan never reconnected to it, frame writes queued behind a
> subscription that never happened while broadcasts reported them
> handed off until the queue filled, and a few such peers filled
> the connection cap outright; a lost write callback held a
> subscribed link the same way, and a lost notification
> confirmation held every later notification to every
> subscriber. A per-link watchdog now drops a link still
> unsubscribed after 30 s, or with one operation unconfirmed
> after 30 s (the ATT transaction timeout), so the next scan
> window reconnects, and an unconfirmed notification releases
> the notification queue after 30 s. If the status line says a
> BLE link or operation was not confirmed within 30 s and was
> dropped or released, wait at least 60 s before recording a
> discovery failure — recovery is supposed to happen on its own
> now. Inference from the GATT contract, not a phone
> measurement), the BLE advertising give-up fix
> (the bounded advertising retry chain — 5 attempts, 30 s apart —
> was the last chain that still gave up for good: a transient
> cause lasting longer than the ~2.5 minutes of retries, another
> app owning the advertiser or too many advertisers, left this
> phone invisible to BLE discovery until STOP/START erased the
> queued messages, because nothing else ever restarts
> advertising — real beacon frames are far larger than the
> scan-response path that re-issues it. Giving up is now a pause,
> like every Wi-Fi Direct chain: the next broadcast (the beacon
> round, ~30 s) restarts advertising with a fresh attempt
> budget. If the status line says advertising is "pausing", wait
> at least 60 s before recording a discovery failure — recovery
> is supposed to happen on its own now. Inference from the
> advertiser contract, not a phone measurement), the Wi-Fi Direct group-owner address
> re-query fix (a client could be told a group had formed while
> the group owner's address in that same report was still null —
> grouped with nobody to connect the uplink to, peer handling and
> the reconnect chain returning early because a group existed,
> and the broadcast restart needing the very address that was
> missing, so if that report was the last one Wi-Fi Direct stayed
> dead until STOP/START erased the queued messages, while the
> status line had already announced a formed group. The address
> is now re-asked with backoff, one chain at a time; exhausting
> the attempts pauses loudly until the next broadcast re-asks
> with a fresh budget, and a client report without an address no
> longer reads as a healthy group. If the status line says the
> group owner address is not known yet and is being re-asked,
> wait at least 60 s before recording a failure — recovery is
> supposed to happen on its own now. Inference from the code, not
> a phone measurement), the Wi-Fi Direct reconnect give-up fix
> (the group reconnect chain exhausted its 5 attempts and stopped
> for good — broadcasts returned false at once while ungrouped and
> nothing re-ran discovery, so a peer that appeared, or finally
> accepted the invitation, after the cap was never joined and
> Wi-Fi Direct stayed dead until STOP/START, which erases the
> queued messages. Giving up is now a pause, like the uplink and
> relay-server chains already were: the next broadcast (the beacon
> round, ~30 s) restarts reconnect with a fresh attempt budget. If
> the status line says reconnecting is "paused", wait at least
> 60 s before recording a failure — recovery is supposed to happen
> on its own now. Inference from the code, not a phone
> measurement), the GATT server open-failure fix
> (opening the BLE GATT server was the one start step with no
> retry and no lasting report: `openGattServer` returning null
> was reported once while the node was being constructed, where
> the service then overwrote the status with its empty
> degraded-start warning, a null BluetoothManager returned
> silently, and `addService`'s result plus its asynchronous
> failure callback were ignored — so peers could never write or
> subscribe to that phone, BLE half-dead, while the status line
> stayed healthy and nothing ever tried again. Every failure
> path now names itself on the status line, the beacon-round
> broadcast retries the open every ~30 s, a server that comes
> back clears the stale warning, and radio errors reported
> during construction are kept beside the degraded warning
> instead of overwritten by it. If the status line says the
> GATT server could not open and is retrying, wait at least
> 60 s before recording a discovery failure. Inference from the
> GATT server contract, not a phone measurement), the
> Android-version honesty fix (this
> script used to say any Android 8.0 / API 26 phone works, but
> Ed25519/X25519 only exist in `java.security` from Android 13 /
> API 33 and ChaCha20-Poly1305 from API 28, so on an older phone the
> app installed and then died inside identity generation with a
> message that read like a radio failure; the start now probes the
> platform cryptography first and says plainly that the phone's
> Android is too old and an Android 13+ phone is needed — record
> that as a wrong-phone result, not a discovery failure. Step 0 and
> the checklist now say Android 13+ up front. The same batch replaced
> `Files.readString` (also API 33+) in identity loading with an
> API-26-safe read, so a stored identity is never misread as corrupt
> and silently regenerated. Inference from the platform API levels,
> not a phone measurement), the BLE MTU wedge fix (a refused or
> failed MTU exchange left the GATT link connected at the default
> 23-byte MTU — 20 usable bytes, while a presence beacon alone is
> ~164 — so every frame was refused for that peer while the
> subscription succeeded and the status line claimed frames could
> flow both ways: discovery failing with no warning naming the
> cause, and the scan never reconnecting because the address stayed
> registered. Such links are now dropped so the next scan window
> retries the exchange; if the status line says an MTU exchange
> ended too small and the link was dropped, wait for the next scan
> window (~30 s) before recording a failure. A granted MTU that
> cannot carry full-size frames is now named on the status line
> instead of reported healthy, and the requested MTU is 517, the
> ATT maximum — requesting 512 left the usable payload at 509, so
> 510–512-byte frames were refused on every BLE link. Inference
> from the GATT contract, not a phone measurement), the
> degraded-start-on-denied-permission
> fix (the permission gate was all-or-nothing: denying one radio's
> permission — location on Android 12, nearby Wi-Fi on Android 13+ —
> refused the whole mesh even though the other radio held every
> permission it needs and could still prove discovery and SOS,
> while a radio failing to start for any other reason already
> degraded to the survivor. The mesh now starts degraded when at
> least one radio is fully permitted, a toast says so, and the
> status line names the radio that is down; it refuses only when
> neither radio can run. Inference from the code, not a phone
> measurement), the Wi-Fi Direct socket give-up
> recovery fix (the client uplink and the group owner's relay
> server each retried 12 times and then gave up for the rest of
> the group: a relay server that came back after the uplink chain
> exhausted itself — the owner phone restarted the mesh, a held
> port freed itself — was never reconnected to, because nothing
> re-ran the connect while the group stayed formed and a broadcast
> with no uplink simply returned false, so queued packets retried
> into the same dead end every beacon round until STOP/START
> erased them. Giving up is now a pause: the next broadcast (the
> beacon round guarantees one every ~30 s) restarts the uplink
> with a fresh attempt budget, or the relay server, and a
> recovered socket clears the stale warning; broadcasts during
> the normal backoff do not bypass it. If the status line says a
> socket is "pausing until the next broadcast restarts it", wait
> at least 60 s before recording a failure — recovery is supposed
> to happen on its own now. Inference from the code, not a phone
> measurement), the queued-packet retry fix (a queued
> packet was only retried when a *new* neighbor appeared, so a send
> queued while the destination was already discovered — beacons
> arriving over BLE while the Wi-Fi Direct group had not converged
> yet, or a frame too large for the BLE link — was never
> retransmitted when that radio came back: the destination never
> becomes "new" again, and the packet sat queued until expiry, or
> STOP/START erased the in-memory queue, while the screen had
> promised it would go out. Each beacon round (~30 s) now also
> retries queued packets whose destination is a current neighbor,
> broadcasts with any neighbor present, and packets routed via a
> current neighbor — filtered, so a packet for an absent
> destination is not re-flooded every round; see the queued-wait
> note under the 2-phone minimum path. Inference from the code, not
> a phone measurement), the queued-send honesty fix (a text or
> SOS sent before any neighbor was discovered — or with every radio
> refusing the frame — is stored in store-and-forward and reaches
> nobody, yet the screen cleared the input silently and the SOS
> button claimed "SOS broadcast sent", so the test record could
> read a queued packet as a successful transmission. The screen
> now says the message/SOS is queued and will go out when a
> neighbor appears, and the status line shows the queued count;
> both cores expose `isQueued`/`is_queued` for exactly this check.
> Inference from the code, not a phone measurement), the
> immediate-first-beacon fix (the
> beacon thread slept a full 30 s interval before its first
> announcement, so a freshly started phone could not be discovered
> at all during that window — and with the BLE scan duty cycle
> (10 s on, 20 s off) plus GATT connection setup, a link that
> formed just after a scheduled beacon waited another whole
> interval for the next one, so test 1 could read as a radio
> failure while the mesh was only waiting for its own timer; the
> first beacon and route advertisement now go out at once when
> beaconing starts, in both implementations. Inference from the
> code, not a phone measurement), the BLE-unicast fix (an encrypted
> unicast is ~648 bytes as JSON, over BLE's 512-byte cap, and
> ~245 as CBOR; the node now sends CBOR on any transport whose
> cap the JSON form exceeds, so a short unicast rides BLE as
> well as Wi-Fi Direct instead of depending entirely on Wi-Fi
> Direct group formation — see "Which radio proves what"), the
> v0.8 fixes (flood fallback restarts
> TTL to 5; PacketStore keeps the best-TTL copy), the
> forged-fragment false-delivery fix (a complete ACK is sent only
> after signature verification), the destination-spinner fix
> (the selection follows the chosen neighbor's identity across the
> 2 s refresh instead of its list position, so an expiring neighbor
> cannot silently retarget the next message to someone else; a
> vanished selected neighbor falls back to broadcast), the
> failed-start retry fix (a start that fails, e.g. Bluetooth off,
> now shows `Mesh failed: …` with the reason and retries when
> START MESH is tapped again, instead of wedging until a
> force-stop), and the Wi-Fi Direct rival-groups fix (two phones
> started together could each form a group of one and never join
> each other, so unicast went nowhere; a group owner with no
> clients for ~45 s now dissolves its lone group after a random
> delay and re-discovers to join the peer's group — see the
> wait-and-retry note under the 2-phone minimum path; frame
> writes to the same socket are also serialized so concurrent
> broadcasts/relays cannot interleave bytes and corrupt the
> stream), and the duplicate-uplink fix (Android can repeat the
> Wi-Fi Direct connection broadcast for the same group; each
> repeat used to spawn another uplink socket to the group owner,
> and the older socket's cleanup then closed the newer healthy
> one, silently killing unicast — the uplink is now idempotent
> per group owner and a reader thread closes only its own
> socket), and the radio-toggle recovery fix (switching Bluetooth
> or Wi-Fi off mid-test used to stop that transport for good —
> nothing restarted it when the radio came back, while the status
> still claimed the mesh was running; each transport now pauses
> while its radio is off and restarts itself when it returns, and
> the error notice clears), and the degraded-start fix (one radio
> failing to start — Bluetooth off, or a phone that cannot
> advertise BLE — used to kill the whole mesh and the other radio
> was never even attempted; the mesh now runs degraded on the
> surviving radio with a `Warning: Running degraded …` line on
> the status screen, and fails only when no radio can start), and the
> main-thread send fix (SEND and SOS used to run in the click
> handler, on the main thread, and a unicast writes the Wi-Fi
> Direct socket synchronously — Android refuses networking on the
> main thread with NetworkOnMainThreadException, which the socket
> writer does not catch, so every unicast from this screen would
> have failed with a "Send failed" toast before a byte left the
> phone; sends now run on a single background thread in tap order
> and report back on the screen), and the Wi-Fi Direct uplink-retry
> fix (the client phone could connect to the group owner before
> its relay server was listening, be refused, and never retry —
> the reconnect path only re-forms a group, and the group already
> existed, so unicast stayed dead until STOP/START; a clean socket
> close scheduled nothing at all. The uplink now retries itself
> with backoff while the phone is still a client of the group,
> and gives up loudly after 12 tries), and the BLE subscription
> fix (on connecting to a peer, the app requested a larger MTU
> and immediately wrote the notification-subscription descriptor
> — but the Android GATT client allows only one outstanding
> operation per connection, so the subscription write could be
> refused and dropped, and the peer's notifications to this
> phone would silently go nowhere: BLE appearing to work one
> way only. The subscription now waits for the MTU exchange to
> finish, and a refused subscription is reported instead of
> swallowed), and the BLE operation-queue fix (Android's GATT
> client allows only one outstanding operation per connection, but
> frames were written back-to-back with no queue — and the beacon
> thread guarantees a burst every round, beacon then route updates
> immediately after, so every BLE write after the first in a burst
> could be refused and silently dropped; notifications had the
> same problem and also ignored the negotiated MTU, so a frame
> larger than MTU - 3, e.g. the ~452-byte SOS on a phone granting
> a 247-byte MTU, would be truncated by the stack and dropped as
> corrupt at the other end while the sender believed it was sent.
> Client writes and the subscription now go through a bounded
> per-connection queue, one operation in flight, advanced by the
> write callbacks; notifications queue the same way behind
> onNotificationSent and are refused for a peer whose negotiated
> MTU cannot carry the frame whole. Inference from the Android
> GATT contract, not a phone measurement), and the Wi-Fi Direct
> relay-server retry fix (the group owner's relay server — the
> only path unicast rides in this build — set `reuseAddress`
> after binding, which is a no-op, and a failed bind killed it
> for the rest of the group with no retry: after STOP/START, a
> lone-group dissolve, or a Wi-Fi toggle, the previous socket
> can still hold the port, the client uplink's retries then
> give up, and unicast stays dead until STOP/START. The server
> now sets `reuseAddress` before binding and retries a failed
> bind/accept with backoff while this phone is still group
> owner, giving up loudly after 12 tries; a stale server thread
> from a previous group no longer reports or retries. Inference
> from the socket contract, not a phone measurement), and the BLE
> service-discovery wedge fix (a GATT service-discovery failure —
> a transient status such as 129/133 is common on real stacks —
> used to return and keep the link: the connection was still up,
> so no disconnect callback cleaned it up, the subscription never
> happened, queued frames were held forever yet reported handed
> off, and the scan never reconnected because the address was
> already known, so BLE stayed dead for that peer until STOP/START
> with nothing on the status screen saying why; a refused
> `discoverServices()` wedged the same way, since no callback
> follows it. Such links are now dropped explicitly — queue
> cleared, disconnected, reason reported — so the next scan
> window reconnects from scratch, and a later successful
> subscription clears the stale warning. Inference from the
> Android GATT contract, not a phone measurement), and the
> Wi-Fi Direct formation-timeout fix (a connect/create request
> that Android accepted but that never formed a group — the
> invitation declined or expired on the other phone, with no
> connection broadcast following — used to leave the forming
> flag set forever: peer discovery returned early, the
> create-our-own-group timer could not claim the flag, and
> Wi-Fi Direct, the only radio unicast rides in this build,
> stayed dead until STOP/START with nothing on the status
> screen saying why; each formation attempt now times out
> after 45 s, cancels the pending invitation, reports the
> reason, and retries discovery, and a group that then forms
> clears the stale warning. Inference from the WifiP2pManager
> contract, not a phone measurement), and the notification-
> permission fix (POST_NOTIFICATIONS was declared in the manifest
> but never requested at runtime, so on Android 13+ the
> foreground-service notice carrying the running / DEGRADED /
> FAILED state stayed hidden unless the tester allowed
> notifications by hand in Settings; the app now asks for it
> together with the radio permissions, and denying it does not
> block the start — a toast says the notice will stay hidden),
> and the identity-backup fix (the manifest had
> `allowBackup="true"`, so Android Auto Backup copied
> `identity.pem` — the node's private keys, the only state the app
> keeps — into the cloud backup, and a restore or a
> device-to-device transfer would clone the identity onto a second
> phone: two phones sharing one `node_id`, their beacons fighting
> the replay protection, and the private key held by whoever holds
> the backup. Backup and device transfer are now both off
> (`allowBackup="false"`, `fullBackupContent="false"`, and
> `data_extraction_rules.xml` excluding every domain from cloud
> backup and device transfer — on Android 12+ the transfer is
> governed by that file, not by `allowBackup`); a reinstall
> generates a fresh identity. Verified in the built APK:
> `allowBackup=0` in the packaged manifest. Inference from the
> Android backup contract, not a phone measurement), and the
> inbox-snapshot fix (`MeshNode.inbox` exposed the live mutable
> list: deliveries append on BLE/Wi-Fi Direct callback threads
> while this screen polls and iterates the inbox on the main
> thread every 2 s, so a message arriving mid-refresh could throw
> ConcurrentModificationException and crash the app at the exact
> moment the test was succeeding; `inbox` now returns a snapshot
> copy taken under the node lock — like `presence.all()` already
> did — and the refresh takes one snapshot for both the count and
> the listing), and the BLE subscription-counter fix (the queued
> CCCD subscription operation was a shared singleton carrying its
> own refusal counter, so refusals accumulated across peers and
> restarts: after five refusals in total, every later subscription
> was dropped on its first refusal — and a dropped subscription
> left the link's write gate closed forever, because frame writes
> wait for the subscription to finish, so that peer's queue wedged
> while broadcasts still reported frames handed off. The
> subscription is now a fresh operation per link, and a dropped
> one opens the write gate: writes to the peer continue, only
> notifications from it may not arrive. Inference from the code,
> not a phone measurement), and the atomic identity-save fix
> (saving `identity.pem` truncated the file in place and only
> restricted its permissions after writing: a crash or battery
> death mid-save left a torn identity, which the service silently
> replaces with a fresh one — the phone would return with a
> different `node_id` and the test would read it as a discovery
> failure — and a pre-existing world-readable target kept its old
> permissions with private keys inside. The save now writes a 0600
> temp file in the same directory, fsyncs, and renames it over the
> target, in both the Python reference and the Kotlin port;
> inference from the code, not a phone measurement), and the
> origin store-and-forward fix (a message or SOS sent with nobody
> in range — before the other phone was discovered, or with every
> radio refusing the frame — used to vanish: store-and-forward
> applied only at relays, and a relay can only store what it
> heard, while the sending screen cleared the text as if it had
> left the phone. The origin now stores the packet when the
> transmission reached nobody at all and retries it when the
> destination appears — for an SOS, when any neighbor appears.
> So in this test, a text sent too early is no longer lost: it
> should arrive once the other phone is discovered, within the
> store's 24 h bound. Inference from the code, not a phone
> measurement), and the throwing-transport fix (a radio that
> started healthy and started throwing later — its permission
> revoked in Settings mid-test, or the Bluetooth stack dying
> under it — used to take the whole send down with it: the
> exception escaped the transmit path, the surviving radio was
> never attempted, the packet was never stored for
> store-and-forward, and on the relay path it crashed the thread
> that received the frame. A throwing transport now counts as a
> refusing one, so the other radio still carries the frame and a
> packet reached by nobody is stored. Inference from the Android
> radio contract, not a phone measurement), and the BLE
> GATT-queue wedge fix (the per-connection operation queue and
> the notification queue handled a synchronous refusal from the
> Android GATT APIs, but not a synchronous throw — a
> SecurityException when the Bluetooth permission is revoked
> mid-test, or a dying stack: the throw escaped with the
> in-flight flag still set, no callback would ever clear it, and
> that link's queue wedged forever, every later frame queued and
> reported handed off but never written, even after the
> permission was granted back; `discoverServices` and
> `requestMtu` throwing wedged a fresh link the same way, and a
> late `onNotificationSent` for a peer that had disconnected
> could release the next peer's notification early, putting two
> in flight at once. A throw now counts as a refusal everywhere
> in the BLE transport, so the bounded retry recovers or drops
> the operation and opens the write gate, and only the in-flight
> peer's callback releases the notification queue. Inference
> from the Android GATT contract, not a phone measurement), and
> the deeply nested frame fix (the CBOR and JSON decoders
> recursed without a depth bound, so one frame nested tens of
> thousands of arrays deep — a Wi-Fi Direct frame can carry
> that many — overflowed the stack, and StackOverflowError is
> an Error, so the frame parsers' exception guards missed it
> and the radio callback died instead of the frame being
> dropped as invalid; both decoders now refuse nesting deeper
> than 64 levels as malformed input, and the Python reference
> rejects the same JSON shape instead of propagating
> RecursionError. Inference from the decoder contracts, not a
> phone measurement), and the oversized CBOR length fix (the
> Kotlin CBOR decoder trusted a frame's declared array/map
> length and pre-allocated that list, so a 5-byte header
> declaring two billion elements died with OutOfMemoryError —
> an Error, escaping the frame parsers' exception guards —
> instead of being dropped as invalid; a length past 2^32 also
> truncated and aliased a small valid length. Declared lengths
> are now checked against the bytes that actually remain, and
> lists grow as elements decode, never by declaration. The
> Python reference was already safe here — its CBOR library
> rejects such headers without allocating. Inference from the
> decoder contract, not a phone measurement), and the
> aliased-integer-field fix (every frame decoder truncated its
> integer fields through `toInt()` before the range checks, so a
> value past 2^32 aliased a small valid one — a fragment total of
> 2^32 + 1 passed as 1, a TTL of 2^32 + 5 as 5, a packet type of
> 2^32 as TEXT, a beacon counter of 2^32 + 1 as 1 with its
> signature still verifying, since the signing bytes carry the
> truncated counter; route metric/seqno, ACK total/TTL, rotation
> and revocation TTL, and the JSON packet TTL/version aliased the
> same way. The Python reference range-checks the unbounded
> integer and rejects those frames, so the two implementations
> disagreed on the same bytes. Every integer field now rejects
> out-of-range values instead of aliasing them. Inference from
> the decoder contracts, not a phone measurement), and the
> duplicate CBOR map-key fix (a frame whose CBOR map repeats a
> key was ambiguous: this app's decoder took the first entry,
> the Python reference's dict kept the last, so a signed packet
> with a second TTL entry read TTL 5 here and TTL 0 there —
> signature verifying in both, since TTL is not signed — and
> one node would relay what the other drops; the same ambiguity
> applied to fragment, ACK, beacon, route-update, rotation and
> revocation frames. A repeated key is now malformed input in
> both implementations. Inference from the decoder contracts,
> not a phone measurement), and the
> duplicate JSON key fix (the JSON encoding had the same ambiguity
> the CBOR fix closed: a JSON object repeating a key — a second
> `"ttl"` entry, or a second `"text"` inside the payload — was
> accepted, and first-entry vs last-entry parsers read different
> values from the same signed bytes, signature verifying either
> way since TTL is not signed. A repeated JSON key is now
> malformed input in both implementations, at any nesting level.
> Inference from the decoder contracts, not a phone
> measurement), and the canonical-base64 fix (base64 fields had a
> second spelling: the Python reference's default decoder
> silently discarded characters outside the alphabet, so junk
> inserted into `origin_pubkey` or `signature` — or excess
> padding, or non-zero trailing bits — decoded to the signed
> bytes and the signature still verified there, while this app
> rejected the same packet; one node would relay what the other
> drops. Only the canonical encoding the encoder produces is
> now well-formed, in both implementations, for the packet
> fields, the encrypted-text envelope and a payment intent's
> signature. Inference from the decoder contracts, not a phone
> measurement), and the coerced-field-types fix (JSON field types
> were coerced in the Python reference: `origin`, `destination`,
> `packet_id` and `timestamp` as numbers stringified to the signed
> strings, a payload written as a list of pairs was dict()ed to the
> signed object, `ttl` as `"5"`, `5.9` or `true` was int()ed to a
> hop count and `version: true` compared equal to 1 — accepted and
> signature-verified there, rejected by this app, so one node would
> relay what the other drops; a float spelling of an integer
> (`"ttl": 5.0`) and a non-string or empty `signature` were second
> spellings the same way. Field types are now exact in both
> implementations, never coerced. Inference from the decoder
> contracts, not a phone measurement), and the CBOR
> coerced-field-types fix (the JSON decoder was made exact first;
> the CBOR decoder still int()ed/str()ed/bool()ed its fields in the
> Python reference, so version `2.0`, ttl `"5"`, `5.9` or `true`, a
> float or string timestamp, integer packet_id/destination, a TEXT
> payload of integer `123` stringified to the signed `"123"` and a
> BROADCAST `official` of `1` or `"yes"` bool()ed to the signed
> true were accepted and signature-verified there while this app
> dropped the same bytes; a short encrypted envelope also escaped
> as a bare IndexError instead of a malformed-frame rejection.
> This app had the mirror leniencies: a missing signature key read
> as unsigned, a non-text LOCATION note coerced to `""`, and an
> envelope with extra items ignored the extras. Field types are
> now exact in both encodings and both implementations, never
> coerced. Inference from the decoder contracts, not a phone
> measurement), and the fragment/ACK coerced-field-types fix
> (the packet decoders were made exact first; a fragment's
> index/total/CRC and an ACK's total/TTL still went through
> int() in the Python reference, so index `"0"`/`0.9`, total
> `true` and a signed ACK carrying total `"2"` or `2.9` — or
> ttl `"5"`, `5.9`, `true` — were accepted and, for the ACK,
> signature-verified there while this app dropped the same
> bytes. This app had the mirror leniency: a fragment
> destination written as text, an integer or null read as
> absent, losing its ACK address, while the Python reference
> rejected it; a null destination/TTL also read as absent
> there. Field types are now exact in fragment and ACK frames
> too, and an optional key present with the wrong type is
> malformed, never absent. Inference from the decoder
> contracts, not a phone measurement), and the
> non-canonical CBOR frame fix (a CBOR frame is exactly one
> definite-length value: the Python reference's CBOR library
> ignored trailing bytes after the value and accepted
> indefinite-length maps/strings, so a signed packet or beacon
> with junk appended — or rewritten indefinite-length — decoded
> and verified there while this app dropped the same bytes; this
> app had the mirror leniencies: a CBOR tag wrapping a field was
> ignored, the simple value `undefined` read as null (an
> undefined signature key was a second spelling of unsigned),
> and invalid UTF-8 in a text string was repaired to U+FFFD
> instead of rejected. Trailing bytes, indefinite lengths, tags,
> `undefined`, invalid UTF-8 and nesting past 64 levels are now
> malformed in both implementations, in every CBOR frame.
> Inference from the decoder contracts, not a phone
> measurement), and the BLE scan-retry fix (a scan window whose
> start threw — permission revoked mid-test, Bluetooth stack busy
> or restarting — returned without scheduling another window, so
> BLE discovery stayed dead until STOP/START while advertising
> kept the mesh looking alive; the window now retries on the
> normal 30 s duty cycle and reports recovery when a window starts
> cleanly again. Inference from the scanner contract, not a phone
> measurement), and the Wi-Fi Direct synchronous-refusal fix
> (discoverPeers/requestPeers/createGroup/connect can throw
> synchronously instead of reporting through onFailure —
> permission revoked mid-test, a channel the framework already
> tore down; unguarded, the throw crashed the app from the
> main-thread receiver/listener or the worker timers, and where
> it did not it skipped the caller's next step and left the
> forming flag claimed until the 45 s timeout, killing the only
> radio unicast rides in this build. A synchronous throw is now
> treated exactly like an onFailure: reported, forming flag
> released, reconnect scheduled, caller timers still run.
> Inference from the WifiP2pManager contract, not a phone
> measurement), and the stale-GATT-callback fix (a disconnect or
> MTU callback for a BLE connection already dropped and replaced
> acted on the replacement link for the same peer: the stale
> disconnect removed the healthy new link by address, so
> broadcast stopped writing to it while its connection stayed up,
> and the stale MTU callback stored the old connection's MTU for
> a link still at the default 23 and enqueued its subscription
> before its own MTU exchange finished, so the subscription
> write collided with the exchange, was refused through the
> bounded retries and dropped — peer-to-us notifications never
> started, BLE working one way. Both callbacks now check the
> connection's identity, like the service-discovery, write and
> descriptor callbacks already did. Inference from the GATT
> callback contract, not a phone measurement), and the
> foreground-service refusal fix (`startForeground` ran unguarded
> in the service's `onCreate`: on Android 14 the connectedDevice
> type requires a granted Bluetooth / nearby-Wi-Fi permission at
> that moment, so a sticky restart after a permission was revoked
> in Settings — or any start the system will not foreground —
> crashed the app before the status screen could say why, and the
> sticky restart would crash-loop. The service now stops itself
> promptly, keeps the reason for the status screen, and does not
> start the radios without foreground state; a notification update
> that fails is likewise logged instead of escaping into the radio
> callbacks and delivery path that report through it. Inference
> from the Android 14 foreground-service contract, not a phone
> measurement), and the GATT entry-point guard fix (connecting to a scanned
> peer, answering a GATT write/subscription request, and closing a
> disconnected GATT link all ran unguarded on binder threads, so a
> throw from the Bluetooth stack — permission revoked mid-test, or
> the stack tearing down as Bluetooth is switched off — escaped the
> callback and could kill the process mid-test; a throw now counts
> as a refusal: no link is registered and the next scan window
> retries the peer, a failed write response is dropped, and a
> failed close loses only the handle. Inference from the GATT
> client/server contracts, not a phone measurement), and the
> frame-delivery guard fix (both radios
> handed received frames to the protocol layer unguarded, so one
> throw while handling a frame took the radio callback down with
> it: on BLE it escaped the scan callback before the peer was
> connected to, escaped the GATT write request before the write
> response was sent — stalling the peer's queue — and escaped the
> notification callbacks on binder threads; on Wi-Fi Direct the
> relay server's per-client loop catches only IOException, so the
> throw killed that client's thread, closed its socket and
> skipped relaying the frame to every other client, and on the
> uplink reader it closed a healthy uplink. A handling failure
> now drops and reports that one frame; the connection attempt,
> the write response, the socket and the relay loop all carry
> on. Inference from the callback and socket contracts, not a
> phone measurement), and the stale-uplink-connect fix (if the
> Wi-Fi Direct group changed while the client uplink was still
> connecting to the old group owner — up to the 5 s connect
> timeout — the connection broadcast for the new group called
> `connectUplink` for the new owner, but the in-flight connect
> flag turned that call away and nothing ever retried it: a
> successful stale connect kept a live uplink into the old
> group, a failed one scheduled no retry to the new owner, and
> unicast stayed dead until STOP/START while the status still
> claimed the mesh was grouped. A connect that finishes for a
> group this phone has left is now closed without entering the
> reader loop, and the attempt's cleanup connects to the
> current group owner instead. Inference from the code, not a
> phone measurement), and the Wi-Fi Direct role-flip fix (a role
> change inside a formed group — group owner becoming client or
> client becoming group owner, with no group-dropped broadcast in
> between — retired neither side's sockets: an ex-owner's relay
> server kept listening and relaying for a group it no longer
> owned, and an ex-client's uplink reader kept delivering frames
> from the old group owner, competing with the new role for the
> rest of the group; the old role's sockets are now closed on the
> flip. The same batch makes every client-socket removal remove
> only the socket that failed or exited — a reconnect registered
> under the same remote address could be evicted from broadcasts
> and relays by its predecessor's cleanup — a failed broadcast
> closes only the uplink socket that failed, not a healthy
> replacement, and a refused lone-group watchdog post no longer
> leaves its guard claimed so a lone group owner can still
> dissolve. Inference from the code, not a phone measurement), and
> the Wi-Fi Direct reconnect-chain fix (several failure paths can
> report the same episode — a group drop and a channel disconnect
> together, a create failure followed by the forming timeout — and
> each stacked its own reconnect timer and incremented the attempt
> counter, so the 5-attempt cap could be exhausted by stacked
> calls for one episode instead of by sequential attempts, leaving
> Wi-Fi Direct, the only radio unicast rides in this build, dead
> until STOP/START; the stacked timer also cleared the forming
> flag unconditionally, cancelling a newer connect attempt begun
> during the backoff so its create timer could race that connect
> with a rival group. Reconnect is now one chain at a time, and
> its timer releases the forming flag only for the attempt that
> was already in flight when it was scheduled. Inference from the
> code, not a phone measurement), and the BLE advertising-retry
> fix (a transient advertising failure — another app momentarily
> owning the advertiser, a stack internal error — was reported
> once and never retried, and nothing else ever restarts
> advertising, so this phone stayed invisible to BLE discovery
> until STOP/START while scanning kept the mesh looking alive; a
> synchronous throw from startAdvertising also escaped after the
> previous advertisement had been stopped and the beacon marked
> announced, so later broadcasts still reported handed off.
> Transient failures now retry a bounded number of times, spaced
> 30 s, permanent ones are reported without retry, a throw counts
> as a failure, and no broadcast claims the scan-response path
> while advertising is down. Inference from the advertiser
> contract, not a phone measurement), and the beacon-restart fix
> (the beacon counter is in memory and resets to 1 when the mesh
> restarts — and STOP/START is exactly what this script tells the
> tester to do to retry a failed radio — while the identity
> persists, so the other phone read the restarted phone's beacons
> as replays and kept a stale neighbor entry that then expired and
> was rediscovered, up to ~90 s of appearing/disappearing without
> moving, which test 1 counts as a failure. The signed beacon
> timestamp now tells a restart from a replay: a lower counter
> with a newer timestamp than the last accepted beacon is the same
> phone announcing a new incarnation and is accepted at once, with
> a fresh link-quality window; a replayed frame carries its
> original, older timestamp and is still rejected. Inference from
> the code, not a phone measurement), and the wake-lock fix (the
> foreground service kept the process alive with the screen off
> but nothing kept the CPU awake, so in deep sleep the 30 s beacon
> thread and every transport retry timer stopped, neighbor entries
> expired after ~90 s of missed beacons, and two locked phones
> forgot each other — test 6, the central screen-off claim, failed
> by design and queued packets were never retried while locked.
> The service now holds a partial wake lock for exactly as long as
> the mesh runs, released on a failed start and on stop, and names
> it on the status line if the lock cannot be held; the price is
> battery, which test 8 measures. Inference from the Android
> power-management contract, not a phone measurement), and the
> complete-ACK-means-delivered fix (a fragmented packet that
> reassembled and verified was ACKed complete before routing, so
> when the router then dropped it — the origin over its rate-limit
> budget, or its key revoked — the sender recorded a delivery that
> never reached the inbox and every retransmission drew the same
> complete ACK; the packet is now routed first and only a delivered
> or duplicate packet is confirmed, anything else draws the
> empty-bitmap reset. Inference from the code, not a phone
> measurement), and the canonical-CBOR wire encoding (dict-as-is
> payloads carried construction key order into the CBOR bytes, so
> the same packet re-encoded differently depending on the encoding
> it arrived in; all frames now encode canonical CBOR, decoders
> still accept the older spelling, and the conformance vectors are
> pinned in both test suites — see `docs/INTEROP.md`), and the
> store-and-forward queue persistence (the Kotlin `PacketStore` was
> in-memory only, so STOP/START or process death erased every queued
> packet; it now persists to `store.json` in the private files dir
> in the Python reference's JSON format, atomic saves, corrupt file
> starts empty — inference from the code, not a phone measurement),
> and key-rotation persistence (a rotation swapped the identity only
> in memory, so STOP/START resurrected the retired key; the node now
> re-saves `identity.pem` before announcing — inference from the
> code, not a phone measurement), and the official-announcement
> delivery gate (SPEC section 9 always said a forged official
> announcement is discarded, but delivery never checked the trust
> list, so any key's `official` broadcast landed in the inbox; now
> an untrusted official claim is counted in `officialDropped` and
> never delivered locally, relaying continues for downstream nodes
> that may trust a different official — inference from the code,
> not a phone measurement), and the broadcast send API (no node
> could originate a BROADCAST through its public API, so an
> authority running a node had no way to announce; every core now
> exposes sendBroadcast/sendOfficialAnnouncement, plain needs no
> trust, the official claim is delivered only where the sender's
> key is trusted — inference from the code, not a phone
> measurement) —
> 7,855,232 bytes,
> md5 `593803d70e4bf755232f8e4d3916d0be`,
> sha256 `18afdb2ee84f35a399b65009b51c52db58368ec8100d7f51073cfdaecd1a141a`.
> Verified before the rebuild: 358 Python tests and 302 Kotlin
> `:core` tests pass, `:core:test :app:assembleDebug` BUILD
> SUCCESSFUL. **This APK predates the payment-intent send/gate core
> change** (306 Kotlin `:core` tests verified 2026-12-15; two
> rebuild attempts timed out under CPU contention) — rebuild before
> a field test that exercises payment intents.
> Do not use an older APK copy (the previous 2026-12-15 build
> predates the broadcast send API; the one before it predates the
> official-announcement delivery-gate fix; the one
> before it predates the rotation-persistence fix; the one before it predates
> the queue-persistence fix; the 2026-12-15 10:08 build predates
> the peer-handle directed-send change; the 2026-12-15 08:57 build predates
> the destination-aware reassembly fix; the 2026-12-15 07:57 build predates
> the destination-aware ACK/fragment tables fix; the 2026-12-15
> 07:36 build predates the packet-id-reuse fix; the 2026-12-15 07:20 build predates
> the complete-ACK-means-delivered fix; the 2026-12-15 06:53 build predates
> the forged-beacon rate-limit fix; the 2026-12-15 05:44 build predates
> the forged-ACK-at-a-relay fix; the 2026-12-15 04:59 build predates
> the forged rotation/revocation fix; the 2026-12-15 04:16 build
> predates the per-origin packet rate limiter; the 2026-12-14 23:43 build predates
> the field-test screen push-off, inbox cap, partial-ACK bitmap
> cap, route source-table cap, packet-heard neighbor expiry/cap,
> contact-key cap and Wi-Fi Direct relay-client cap fixes; the
> 2026-12-14 19:56 build predates
> the stale-GATT-service-added fix; the 2026-12-14 18:53 build predates
> the Wi-Fi Direct channel re-initialization retry fix; the
> 2026-12-14 11:43 build predates
> the whole-radio warning fix; the 2026-12-14 10:44 build predates
> the stale-radio-report fix; the 2026-12-14 09:51 build predates
> the per-radio status-warnings fix; the 2026-12-14 09:23 build
> predates the single-advertiser BLE and pre-existing Wi-Fi Direct group
> adoption fixes; the 2026-12-14 08:58 build predates
> the beacon-thread resurrection fix; the 2026-12-14 07:51 build predates
> the minSdk 33 raise and the relayed/forged-origin neighbor fix;
> the 2026-12-14 07:18 build predates
> the Wi-Fi Direct socket write-queue fix; the 2026-12-14 06:55 build predates
> the Wi-Fi Direct half-open socket fix; the 2026-12-14 06:13 build predates
> the clock-skew beacon warning; the 2026-12-14 05:51 build also
> predates the wake-lock fix; the 2026-12-14 05:23 build also predates
> the BLE GATT timeouts fix; the 2026-12-14 04:56 build also predates
> the BLE advertising give-up fix; the 2026-12-14 04:26 build also predates
> the Wi-Fi Direct group-owner address re-query fix; the
> 2026-12-14 04:13 build also predates the Wi-Fi Direct reconnect
> give-up fix; the 2026-12-14 03:19 build also
> predates the GATT server open-failure fix; the 2026-12-14 02:57 build also
> predates the Android-version honesty fix; the 2026-12-14 02:20
> build also predates the BLE MTU wedge fix; the 2026-12-14 01:46 build predates
> the degraded-start-on-denied-permission fix; the 2026-12-14 01:21 build also predates
> the Wi-Fi Direct socket give-up recovery fix; the 2026-12-14 00:49 build also predates
> the queued-packet retry fix; the 2026-12-14 00:25 build also predates
> the queued-send honesty fix; the 2026-12-13 23:58 build also predates
> the immediate-first-beacon fix; the 2026-12-13 23:22 build also
> predates the BLE-unicast fix; the 2026-12-13 22:48 build also predates
> the beacon-restart fix; the 2026-12-13 22:20 build also predates
> the BLE advertising-retry fix; the 2026-12-13 21:49 build also predates
> the Wi-Fi Direct reconnect-chain fix; the 2026-12-13 21:18 build also predates
> the Wi-Fi Direct role-flip fix; the 2026-12-13 20:43 build also predates
> the stale-uplink-connect fix; the 2026-12-13 20:19 build also predates
> the GATT entry-point guard fix; the 2026-12-13 19:46 build also predates
> the frame-delivery guard fix; the 2026-12-13 19:21 build also predates
> the foreground-service refusal fix; the 2026-12-13 18:52 build also predates
> the stale-GATT-callback fix; the 2026-12-13 18:20 build also predates
> the Wi-Fi Direct synchronous-refusal fix; the 2026-12-13 17:54 build also predates
> the BLE scan-retry fix; the 2026-12-13 17:20 build also predates
> the non-canonical CBOR frame fix; the 2026-12-13 16:44 build also predates
> the fragment/ACK coerced-field-types fix; the 2026-12-13 16:14 build also predates
> the CBOR coerced-field-types fix; the 2026-12-13 15:30 build also predates
> the coerced-field-types fix; the 2026-12-13 14:52 build also predates
> the canonical-base64 fix; the 2026-12-13 14:25 build predates
> the duplicate JSON key fix; the 2026-12-13 13:48 build also predates
> the duplicate CBOR map-key fix; the 2026-12-13 13:14 build also predates
> the aliased-integer-field fix; the 2026-12-13 12:44 build also predates
> the oversized CBOR length fix; the 2026-12-13 12:13 build also predates
> the deeply nested frame fix; the 2026-12-13 11:46 build also predates
> the BLE GATT-queue wedge fix; the 2026-12-13 11:14 build also predates
> the throwing-transport fix; the 2026-12-13 10:43 build also predates
> the origin store-and-forward fix; the 2026-12-13 10:24 build also
> predates the atomic identity-save fix; the 2026-12-13 09:49 build also predates
> the BLE subscription-counter fix; the 2026-12-13 09:23 build also
> predates the inbox-snapshot fix; the 2026-12-13 08:46 build also predates
> the identity-backup fix; the 2026-12-13 08:16 build also predates
> the notification-permission fix; the 2026-12-13 07:46 build also
> predates the Wi-Fi Direct formation-timeout fix; the 2026-12-13 07:17
> build also predates the BLE service-discovery wedge fix; the 2026-12-13 06:46 build
> also predates the relay-server retry fix; the 2026-12-13 06:13
> build also predates
> the BLE operation-queue fix; the 2026-12-13 05:42 build also predates
> the BLE subscription fix; the 2026-12-13 05:14 build also predates
> the uplink-retry fix; the 2026-12-13 04:44 build also predates
> the main-thread send fix; the 2026-12-13 04:13 build also predates
> the degraded-start fix; the 2026-12-13 03:41 build also predates
> the radio-toggle recovery fix; the 2026-12-13 03:12 build also
> predates the duplicate-uplink fix; the 2026-12-13 02:41 build also predates
> the rival-groups fix; the 2026-12-12 21:12 build also predates
> the failed-start retry fix; the 2026-12-12 09:09 build also
> predates the destination-spinner fix; the 2026-12-10 build also
> predates the forged-fragment fix). Ask Muse in chat for the APK
> file if you do not have it on the phone yet — see step 0 below.

## 0. Install the APK on both phones

Phone A and phone B are any two Android phones (**Android 13 /
API 33 or newer**, Bluetooth + Wi-Fi) — borrowed phones work fine;
nothing in this test needs a specific model. Check the version
first (Settings > About phone > Android version): the APK declares
minSdk 33, so it does not install on older Android at all — RMP's
cryptography (Ed25519/X25519) only exists in `java.security` from
Android 13 and no fallback is carried. If the install is refused
as incompatible, that is a wrong-phone result, not a radio
failure: record the Android version and swap the phone instead of
debugging discovery. (Inference from the platform API levels, not
a phone measurement.) Install the **same APK file** on both
phones.

### Get the APK onto the phones (pick one way)

1. **Ask Muse in chat** for the APK file (simplest). Muse sends a
   download link; open it on each phone and tap the downloaded file.
2. **USB + adb** (from a computer with the file):
   `adb install android/app/build/outputs/apk/debug/app-debug.apk`
   on each phone, with USB debugging on.
3. **Copy the file** to each phone (USB cable, cloud drive,
   a messaging app, or any file transfer), then open it with the phone's
   file manager and tap to install.

### Allow the install

- Android will ask to allow installs from that source ("Install
  unknown apps"): allow it for the browser / file manager you used.
  This is a debug build, not from the Play Store — that warning is
  expected.
- After installing, you can turn the permission off again.

### First start (on each phone)

1. Open the app (name: "ResilientMesh", launcher icon: white
   mesh nodes on dark green). While the mesh runs, tapping its
   foreground-service notice also opens this screen.
2. Tap **START MESH** first — the permission prompts only appear
   after that tap, not on first open.
3. Grant every permission it then asks for (if one radio's
   permission is denied, the mesh still starts degraded on the
   radio that has permission, a toast says so, and the status line
   names the radio that is down — record that and run the tests
   the surviving radio can prove; the mesh refuses to start only
   when neither radio can run. Notifications never blocks the
   start — see below):
   - **Nearby devices** (Bluetooth scan/connect/advertise, and on
     Android 13+ also Wi-Fi) — needed for BLE discovery.
   - **Notifications** — asked together with the
     radio permissions so the foreground-service notice (running /
     DEGRADED / FAILED) is visible. Denying it does **not** stop
     the mesh from starting; a toast says the notice will stay
     hidden. Grant it if you can — the notice is how you see a
     degraded radio with the screen off. (Older APKs never asked,
     so the notice stayed hidden unless notifications were allowed
     by hand in Settings.)
4. After granting, the status line should change from
   "Mesh stopped. Tap START to run the mesh." to
   `Node <shortId> — …` and the neighbors list should start
   empty (no neighbors yet — that is normal before discovery).
5. If the status line instead reads `Mesh failed: …`, no radio
   could start: fix the cause it names, then tap **START MESH**
   again — the start retries in place; you do not need to
   force-stop or reinstall the app. Record the failure message
   and whether the retry worked. (Older APKs wedged here: the
   status stayed "Mesh stopped" with no reason and START did
   nothing until a force-stop — one more reason to use the build
   named at the top of this script.)
6. If the mesh starts but the status line carries a
   `Warning: Running degraded — a radio failed to start (…)`, one
   radio is down (for example Bluetooth off, or a phone that
   cannot advertise BLE — permanent on some cheap phones) and the
   mesh is running on the other radio only. That is not a failed
   test: record the warning verbatim, run the tests the surviving
   radio can prove (Wi-Fi Direct alone still proves test 2;
   BLE alone proves tests 1 and 3), and note which radio was
   down. To retry the failed radio, fix the cause (turn Bluetooth
   on, grant the permission in Settings) and wait: it retries
   every ~30 s and recovers without STOP/START, and the degraded
   warning clears when it does. Record how long recovery took; if
   the warning is still standing a couple of minutes after the
   fix, record that — the retry is failing. (Inference from the
   code, not a phone measurement.)

### Before you start

- [ ] Same APK installed on A and B (check: Settings > Apps >
      ResilientMesh > version 0.6.0 on both).
- [ ] Each phone runs Android 13 or newer (Settings > About phone >
      Android version) — the APK does not install on older Android
      (see step 0); record both versions in the log.
- [ ] Each phone: Bluetooth on, Wi-Fi on, location on, all runtime
      permissions granted (the app asks after you tap START MESH).
- [ ] Each phone: automatic date and time on (Settings > Date &
      time), so the two clocks agree within a few minutes. A phone
      whose clock is more than 5 minutes ahead of the other has
      every beacon rejected as future-dated: it never appears as a
      neighbor on the other phone, while the other appears normally
      on it — discovery looks one-way with no radio cause. This
      build names that on the status line ("A neighbor's clock is
      about N minutes ahead…"); if you see it, fix the clock, wait
      for the next beacon round (~30 s), and record the skew instead
      of a discovery failure. (Inference from the code, not a phone
      measurement.)
- [ ] Wrote down each phone's short id from its status line
      (`Node <shortId> — …`), so you can tell A from B in the
      neighbor list — both phones show as `node` (see "Phones and
      names").
- [ ] Each phone: battery > 50%, screen timeout set long (or keep
      the app in the foreground for the short tests).
- [ ] A notebook (paper or phone) for the log: time, phones,
      distance, what was sent, what arrived, and what did not.

## The 2-phone minimum path (do this first)

With only A and B you can run tests 1, 2, 3, 5 and 6 below. That is
the whole point of this field test: **a message goes A → B and a
reply comes back B → A.** If that works, the mesh is real. Tests 4
(multi-hop) and 7 (Wi-Fi Direct at 80 m) need a third phone or a
long open space — run them later if you can.

**Pass bar for the minimum path:** test 2 passes both ways
(A → B *and* B → A) within 10 s each. Everything else is bonus
evidence.

**If test 2 fails on the first try, wait 2 minutes and retry
before recording a failure.** Two phones started at the same
moment can each form their own Wi-Fi Direct group of one (rival
groups); this build detects a group owner with no clients for
~45 s, dissolves that lone group after a random delay, and
re-discovers to join the other phone's group. That convergence
can take a minute or two after both phones start. Record how
long after starting the mesh the first unicast got through —
that timing is itself field data. (Inference from the code, not
a phone measurement: no phone has run this yet.)

**Watch both phones for a system Wi-Fi Direct invitation dialog
while the group forms, and accept it on whichever phone shows
it.** Joining a group is a system-level connection: Android may
ask the receiving phone to accept the invitation (the exact
wording varies by phone), and an invitation nobody accepts
expires — the app then retries discovery, so the dialog can
appear again a minute later. Keep both screens on and unlocked
until test 2 passes, and record whether a dialog appeared, on
which phone, and whether accepting it was what let the group
form. If you are testing alone at a distance (test 7), form the
group while the phones are together first, then move apart —
you cannot accept a dialog on a phone 80 m away before it
expires. (Inference from the Wi-Fi Direct contract, not a phone
measurement.)

**If a send says it is queued, wait at least 60 s before
re-sending or recording a failure.** A queued packet is retried
when a neighbor appears and once per beacon round (~30 s) while
its destination is a known neighbor, so a message sent while the
Wi-Fi Direct group was still converging can arrive up to about a
beacon round after the group forms — with the original text, in
the other phone's inbox, and the queued count back to 0.
Re-sending sooner creates a second copy and muddies which send
the arrival proves; record the queued toast, the wait, and
whether the original arrived on its own. (Inference from the
code, not a phone measurement.)

**Which radio proves what (read this before interpreting results):**
an encrypted unicast text is ~650 bytes as JSON (measured in the
Python reference, same JSON format: "hello B" unicast = 648 bytes),
larger than the BLE transport's 512-byte cap — but ~245 bytes as
CBOR, and the node now sends CBOR on any transport whose cap the
JSON form exceeds (the receiver auto-detects the encoding; the
signature verifies in both). So a short unicast (tests 2 and 4)
rides **both** BLE and Wi-Fi Direct, and either radio alone can
deliver it at 2 m. A long text (test 5, 500 characters) exceeds
the BLE cap in both encodings and Android does not fragment
(fragmentation only runs on LoRa-like transports of 200 bytes or
less), so test 5 still proves Wi-Fi Direct specifically, as does
test 7 (out of BLE range). BLE specifically is proven by test 1
(discovery) and test 3 (SOS broadcast, ~452 bytes, fits BLE). If
test 2 passes but tests 5 and 7 fail, record exactly that — BLE
unicast works, Wi-Fi Direct does not — instead of "the mesh
failed". (Inference from the code and the Python/Kotlin tests,
not a phone measurement.)

**If Bluetooth or Wi-Fi is switched off and back on mid-test,**
give that radio a minute to restart itself and re-form its links
before recording a failure, and note the toggle in the log —
recovery timing after a radio toggle is field data too. If the
status line instead says the transport "could not restart" and
that it is "retrying every 30 s", the restart failed once (for
example a permission revoked while the radio was off): fix the
cause it names — re-grant the permission in Settings if that is
the cause — and give it a minute; this build retries the restart
by itself, so do not STOP/START (that erases queued messages).
Record the message and whether the retry recovered the radio.
(Inference from the code, not a phone measurement.)

**About ACKs:** there is no ACK for messages sent from this
screen. The send button uses the best-effort path (no ACK, no
retransmission); ACKs exist only for fragmented unicast over
LoRa-like transports, which Android does not use here. So in this
test, delivery is proven the observable way: the text appears in
the other phone's inbox. The return message proves the reverse
path.

## Phones and names

Name the phones A, B, C and keep the same letters through the whole
test. **The app does not ask for a name, and it does not show one:**
the identity name is empty in this build, so every phone appears as
`node` in the neighbor list and in the inbox. Tell the phones apart
by their short id instead: each phone's status line reads
`Node <shortId> — <first 8 characters of its node id>…`. Before
starting, write down phone A's short id and phone B's short id
(they are the first 8 characters of each phone's node id). In the
neighbor list an entry reads `node — <first 12 characters>…
(beacon #N)`; in the inbox a message reads `TEXT from <first 8
characters>: <text>`. Match those characters against the id you
wrote down for the other phone.

## Test 1 — Discovery (BLE, same room)

1. Start the mesh on A and B, 2 m apart, both screens on.
2. Wait 60 s (beacons go out every ~30 s).
3. **Pass:** A lists B as a neighbor and B lists A — each entry
   reads `node — <first 12 characters of the other phone's id>…
   (beacon #N)`. Match the id against the short id you wrote down
   for the other phone (see "Phones and names" — with no names set,
   both phones show as `node`, so the id is the only way to tell
   them apart).
4. **Fail if:** either list is empty after 90 s, or a neighbor
   appears and disappears without moving.

## Test 2 — Text, one hop (unicast; BLE and Wi-Fi Direct)

1. On A, set the destination spinner to B's entry —
   `node (<first 8 characters of B's id>)` — and re-check that
   label immediately before tapping SEND (the screen refreshes
   every 2 s; the selection follows B's identity, but if B stops
   being discovered the spinner falls back to broadcast). **The spinner starts on "Everyone (broadcast)":**
   sending with that selected is a plaintext broadcast, not a
   unicast, and proves neither unicast delivery nor encryption,
   even though B's inbox shows the same `TEXT from …` line. If
   that happens, record it as a broadcast and redo the test with
   B selected. Then A sends "hello B".
2. **Pass:** B shows the text in its inbox within 10 s, as
   `TEXT from <first 8 characters of A's id>: hello B` — check
   those characters match A's short id from its status line. Check
   it arrived **encrypted**: the sender's screen cannot tell you
   that — the proof is in the protocol
   (beacon key exchange), so also confirm in the neighbor list that
   B had discovered A *before* the message was sent (a neighbor
   entry proves the beacon key exchange happened — there is no log
   screen in the app).
3. Repeat B → A.

## Test 3 — SOS broadcast

1. A taps SOS.
2. **Pass:** B (and C, if present) show the SOS within 10 s.

## Test 4 — Multi-hop (A — B — C) — needs a 3rd phone

Note: a short unicast rides both BLE and Wi-Fi Direct in this
build (see "Which radio proves what"), and Wi-Fi Direct's range
is longer than BLE's, so the distances below may not isolate A
from C. The neighbor-list check in step 3 is what decides
whether the test proved relaying.

1. Place the phones in a line, A–B 20 m, B–C 20 m, A–C 40 m
   (out of BLE range: BLE is ~30 m, so A cannot reach C directly).
2. A sends a text to C (spinner set to C's `node (…)` entry, as
   in test 2).
3. **Pass:** C receives it (via B relaying). Confirm A did *not*
   list C as a neighbor — if A lists C, the phones were too close
   and the test proves nothing; move them apart and repeat.
4. Note the time from send to delivery.

## Test 5 — Long text (Wi-Fi Direct in this build)

This does **not** test fragmentation or ACKs: Android does not
fragment (see "Which radio proves what"), so a 500-character
unicast (~1,304 bytes as JSON) goes whole over Wi-Fi Direct or
not at all. It tests that a long text survives the Wi-Fi Direct
path intact.

1. A sends a 500-character text to B (spinner set to B's
   `node (…)` entry, as in test 2; type it, or paste it).
2. **Pass:** B receives the full text, complete (compare the first
   and last 20 characters with what A sent). Note how many seconds
   it took.
3. Repeat 5 times; count how many arrive complete.

## Test 6 — Screen off (foreground service)

1. With A and B connected, lock both screens (power button).
2. Wait 2 minutes, then A sends a text to B (wake A only).
3. **Pass:** B receives it with its screen still locked (check B
   after unlocking). This is the central v0.6 claim: the mesh must
   keep working with the screen off.
4. **Fail if:** nothing arrives until B is unlocked — that means the
   foreground service is not keeping the radios alive.
5. Note: this build holds a partial wake lock while the mesh runs.
   A foreground service alone keeps the process alive but lets the
   CPU deep-sleep, which stops the 30 s beacon thread — neighbors
   then expire after ~90 s and two locked phones forget each other.
   If the status line ever warns that the wake lock could not be
   held, record it: screen-off delivery is expected to fail then.
   (Inference from the Android power-management contract, not a
   phone measurement.)

## Test 7 — Wi-Fi Direct (100 m)

1. Move A and B ~80 m apart (open space, line of sight if possible),
   out of BLE range.
2. Wait 60 s for Wi-Fi Direct discovery and group formation.
3. A sends a text to B.
4. **Pass:** B receives it. The app does not show which transport
   delivered a message or who became group owner (the status line
   shows only node id, inbox count, and neighbor count), so
   delivery at a distance where BLE cannot reach is the evidence
   for Wi-Fi Direct — record the distance.
5. Repeat with the phones swapped (B starts the group this time)
   if the first attempt fails.

## Test 8 — Battery (overnight, optional)

1. Fully charge A and B, start the mesh, lock the screens, leave
   them 8 h overnight in the same room.
2. In the morning: battery % on each phone, neighbors still listed,
   one text each way.
3. Record `adb shell dumpsys batterystats` if you have adb access.
   See `android/app/Battery.md` for the 8-scenario table. Expect
   real drain: the mesh holds a partial wake lock (see test 6), so
   the CPU never deep-sleeps while it runs — this test measures
   that price; it is not by itself a failure.

## Known limits of this build (read before testing)

- **6 `VERIFY IN ANDROID STUDIO` items are still unverified at
  runtime** (`android/BUILD.md`): BLE `sendResponse` /
  `notifyCharacteristicChanged` / `writeCharacteristic` signatures,
  Wi-Fi Direct `EXTRA_WIFI_P2P_INFO` and `WifiP2pConfig` on API 34,
  and whether the foreground service also needs `dataSync`. The app
  compiles, but these API calls may behave differently on a real
  phone. If discovery or sending fails, one of these is a prime
  suspect — note which step failed, do not assume the radio is broken.
- **No ACK indicator in the UI** (see "About ACKs" above).
- **Long unicast texts do not use BLE in this build**: a short
  encrypted unicast rides BLE as CBOR (~245 bytes, under the
  512-byte cap), but a text whose CBOR form also exceeds 512
  bytes (roughly 270+ characters encrypted) depends entirely on
  Wi-Fi Direct, because Android does not fragment (fragmentation
  is LoRa-only here). Whether BLE should fragment long unicast is
  a post-field-test decision.
- **No phone names in the UI**: the identity name is empty in this
  build, so every phone shows as `node` in the neighbor list and
  the inbox. Identify phones by their short id (see "Phones and
  names") — do not expect a name field anywhere in the app.
- **Debug build**: slower than release, logging on, no Play Store
  signature. Fine for a field test.
- **Queued packets persist** on Android: the store-and-forward
  queue lives in `store.json` in the private files dir (the Python
  reference's JSON format), so restarting the app keeps queued
  packets for retry; the inbox, seen ids and neighbor state are
  still in-memory only and are forgotten on restart.

## What to record for every test

- Date, start time, which phones (A/B/C), distance, screen on/off.
- What the status line said (node id, neighbor count) before sending.
- What was sent (exact text or first/last 20 characters), time sent.
- What arrived, on which phone, time arrived — or that nothing
  arrived after 90 s.
- Whether the *other* transport worked (e.g. BLE failed but
  Wi-Fi Direct delivered) — that narrows the bug to one radio.
- Whether restarting the app fixed it (state bug) or not (radio bug).
- Phone model + Android version of each phone (A: ___,
  Android __; B: ___, Android ___).

## Results log

| Date | Test | Phones | Distance | Result | Notes |
|---|---|---|---|---|---|
| | 0 install | | | | |
| | 1 discovery | | | | |
| | 2 text 1-hop | | | | |
| | 3 SOS | | | | |
| | 4 multi-hop | | | | |
| | 5 long text | | | | |
| | 6 screen off | | | | |
| | 7 Wi-Fi Direct | | | | |
| | 8 battery | | | | |
