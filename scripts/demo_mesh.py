"""RMP v0.5 mesh demo: 3 nodes, multi-hop, SOS, store-and-forward,
fragmentation over LoRa, reliable delivery with ACK and
retransmission, and presence beacons with automatic E2EE.

Scenario (positions in meters, simulated Wi-Fi Direct with 100 m range):

    A (0 m) -------- B (60 m) -------- C (120 m)

A does NOT reach C directly (120 m > 100 m). A's message only reaches C
through B. The demo proves this by showing the path taken, read from
the simulated medium's record — this is not a pretend simulation: the
packets really go through the router, with signature verification,
deduplication and TTL.

What the demo shows, in order:
  1. Text from A to C via B (multi-hop) — path A -> B -> C.
  2. SOS as broadcast — B and C receive it.
  3. C goes offline, A sends text to C, B stores it (store-and-forward);
     C comes back, B resends, C receives it.
  4. A 500-character text from A to C over simulated LoRa (200-byte
     frames): the packet is split into fragments, hops through B, and
     is reassembled at C — long texts now cross LoRa (SPEC 6.5).
  5. The same 500-character text over *lossy* simulated LoRa (10% of
     frames lost) with ACK and retransmission: the receiver ACKs the
     fragments it holds, the sender resends only the missing ones,
     and the message arrives complete (SPEC 6.6).
  6. Presence beacons (v0.5): the nodes discover each other without
     manual setup, and the first message from A to a newly discovered
     neighbor (B) is encrypted automatically — while A never discovers
     C, because beacons are one-hop only (SPEC 4.4).
  7. Rate limiting (v0.7, SPEC 4.5): a node that floods the mesh is
     stopped — after its packet budget, its packets are dropped
     instead of relayed, while a legitimate node still gets through.
  8. Authenticated ACKs (v0.7, SPEC 6.6): an attacker forges a
     "complete" ACK for A's message — the sender ignores it (only
     the destination's signature counts) and the message still
     arrives on the genuine ACK.
  9. Key rotation and revocation (v0.7, SPEC 4.6): B rotates its
     identity — A learns the new address and the new encryption key
     from the announcement and the next message is still encrypted;
     a packet addressed to B's retired address still arrives
     (alias); then a node revokes its own compromised key, the
     revocation floods, and its later packets are dropped.
  10. Distance-vector routing (v0.7, SPEC 4.7): the nodes beacon and
     exchange signed route updates until A routes to C via B — then
     a message from A to C costs exactly 2 transmissions (one per
     hop) instead of a flood, while a message to a node nobody has a
     route to still falls back to flooding and arrives.

Usage:
    python scripts/demo_mesh.py        (or: python -m rmp.cli demo)
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allows running as `python scripts/demo_mesh.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rmp.identity import Identity
from rmp.limits import RateLimiter
from rmp.node import Node
from rmp.packet import Packet, PacketType
from rmp.transports import SimulatedMedium, TransportProfile


def _short(node_id: str) -> str:
    return node_id[:8]


def run_demo(real_time: bool = True, seed: int = 7) -> dict:
    """Run the demo and return a summary with the results.

    `seed` fixes the simulated medium's randomness so the result is
    reproducible. Loss is zeroed in the demo's profiles on purpose: here
    we want to demonstrate routing, not loss (loss is covered by the
    tests, in test_transports.py).
    """
    wifi = TransportProfile(
        name="wifi-direct", range_meters=100.0,
        latency_min_s=0.01, latency_max_s=0.05,
        loss_rate=0.0, max_payload_bytes=1_000_000,
    )
    medium = SimulatedMedium(seed=seed, real_time=real_time)

    node_a = Node(Identity.generate("A"), medium=medium, profiles=[wifi])
    node_b = Node(Identity.generate("B"), medium=medium, profiles=[wifi])
    node_c = Node(Identity.generate("C"), medium=medium, profiles=[wifi])
    medium.set_position(node_a.node_id, 0, 0)
    medium.set_position(node_b.node_id, 60, 0)
    medium.set_position(node_c.node_id, 120, 0)
    names = {node_a.node_id: "A", node_b.node_id: "B", node_c.node_id: "C"}

    def describe_path(packet_id: str) -> str:
        """The path the packet took, as a sequence of visited nodes.

        Since routing is by flooding, the packet may "visit" a node
        more than once (the second visit is discarded by deduplication).
        The sequence below shows ALL deliveries, to make the flooding
        visible — what matters is that C is in the sequence and that
        there is no direct A -> C delivery.
        """
        hops = medium.path_for(packet_id)
        nodes = ["A"] + [names.get(to, _short(to)) for _from, to, _t in hops]
        return " -> ".join(nodes)

    def reached_directly(from_name: str, to_name: str, packet_id: str) -> bool:
        """Was there a direct delivery from one node to another for this packet?"""
        from_id = {"A": node_a.node_id, "B": node_b.node_id, "C": node_c.node_id}[from_name]
        to_id = {"A": node_a.node_id, "B": node_b.node_id, "C": node_c.node_id}[to_name]
        return any(f == from_id and t == to_id for f, t, _ in medium.path_for(packet_id))

    ok = True
    print("=" * 64)
    print("ResilientMesh Protocol (RMP) — mesh demo (v1.0 freeze candidate)")
    print("=" * 64)
    print("Topology: A (0 m) --- B (60 m) --- C (120 m) | Wi-Fi range: 100 m")
    print("A does NOT reach C directly. The message must go through B.\n")

    # -- 1. Multi-hop ------------------------------------------------------
    print("[1] A sends text to C (multi-hop)")
    pkt1 = node_a.send_text(node_c.node_id, "Hi C, this is A — I got here via B!")
    path1 = describe_path(pkt1.packet_id)
    received1 = any(p.packet_id == pkt1.packet_id for p in node_c.inbox)
    # Proof of multi-hop: C received it, B relayed it to C, and A NEVER
    # delivered directly to C (out of range).
    multi_hop_ok = (
        received1
        and reached_directly("B", "C", pkt1.packet_id)
        and not reached_directly("A", "C", pkt1.packet_id)
    )
    print(f"    path taken: {path1}")
    print(f"    Did C receive it? {'YES' if received1 else 'NO'} — "
          f"text: {node_c.inbox[-1].payload.get('text') if received1 else '-'}")
    print(f"    Did B relay to C? {'YES' if reached_directly('B', 'C', pkt1.packet_id) else 'NO'} | "
          f"Did A deliver directly to C? {'YES (error!)' if reached_directly('A', 'C', pkt1.packet_id) else 'NO (correct — out of range)'}")
    ok &= multi_hop_ok
    print()

    # -- 2. SOS as broadcast -----------------------------------------------
    print("[2] A sends SOS as broadcast")
    pkt2 = node_a.send_sos("SOS! I need help at the central square.", -16.68, -49.25)
    sos_b = any(p.packet_id == pkt2.packet_id for p in node_b.inbox)
    sos_c = any(p.packet_id == pkt2.packet_id for p in node_c.inbox)
    print(f"    path taken: {describe_path(pkt2.packet_id)}")
    print(f"    Did B receive it? {'YES' if sos_b else 'NO'} | Did C receive it? {'YES' if sos_c else 'NO'}")
    ok &= sos_b and sos_c
    print()

    # -- 3. Store-and-forward ----------------------------------------------
    print("[3] C goes offline; A sends text to C; B stores it; C comes back")
    medium.set_online(node_c.node_id, False)
    pkt3 = node_a.send_text(node_c.node_id, "C, this message is waiting for you!")
    stored = pkt3.packet_id in node_b.store
    received_while_offline = any(p.packet_id == pkt3.packet_id for p in node_c.inbox)
    print(f"    C offline — did B store the packet? {'YES' if stored else 'NO'}")
    print(f"    Did C receive it while offline? {'YES (error!)' if received_while_offline else 'NO (correct)'}")
    ok &= stored and not received_while_offline

    medium.set_online(node_c.node_id, True)
    delivered = node_b.retry_pending()
    received_after = any(p.packet_id == pkt3.packet_id for p in node_c.inbox)
    print(f"    C is back — B resent {sum(len(v) for v in delivered.values())} stored packet(s)")
    print(f"    Did C receive it after returning? {'YES' if received_after else 'NO'} — "
          f"text: {node_c.inbox[-1].payload.get('text') if received_after else '-'}")
    ok &= received_after
    print()

    # -- 4. Fragmentation over LoRa ---------------------------------------
    print("[4] A sends a 500-character text to C over simulated LoRa (fragmented)")
    lora = TransportProfile(
        name="lora", range_meters=100.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=0.0, max_payload_bytes=200,
    )
    lora_medium = SimulatedMedium(seed=seed, real_time=real_time)
    la = Node(Identity.generate("A"), medium=lora_medium, profiles=[lora])
    lb = Node(Identity.generate("B"), medium=lora_medium, profiles=[lora])
    lc = Node(Identity.generate("C"), medium=lora_medium, profiles=[lora])
    lora_medium.set_position(la.node_id, 0, 0)
    lora_medium.set_position(lb.node_id, 60, 0)
    lora_medium.set_position(lc.node_id, 120, 0)
    long_text = (
        "We are stranded at the central square, need water and shelter. "
        * 8
    )[:500]
    pkt4 = la.send_text(lc.node_id, long_text)
    from rmp.fragment import fragment_bytes as _fragment_bytes
    n_frags = len(_fragment_bytes(pkt4.to_cbor(), pkt4.packet_id))
    received4 = any(p.packet_id == pkt4.packet_id for p in lc.inbox)
    text4 = (
        next(p.payload.get("text", "") for p in lc.inbox if p.packet_id == pkt4.packet_id)
        if received4
        else ""
    )
    frag_ok = received4 and text4 == long_text
    print(f"    CBOR packet: {len(pkt4.to_cbor())} bytes -> {n_frags} fragments of at most 200 bytes")
    print(f"    Did C receive the full 500-character text? {'YES' if frag_ok else 'NO'}")
    ok &= frag_ok
    print()

    # -- 5. Reliable delivery over lossy LoRa (ACK + retransmission) -----
    print("[5] Same 500-character text over LOSSY LoRa (10% of frames lost), with ACK + retransmission")
    lora_lossy = TransportProfile(
        name="lora", range_meters=100.0,
        latency_min_s=0.0, latency_max_s=0.0,
        loss_rate=0.10, max_payload_bytes=200,
    )
    lossy_medium = SimulatedMedium(seed=seed, real_time=real_time)
    ra = Node(Identity.generate("A"), medium=lossy_medium, profiles=[lora_lossy])
    rb = Node(Identity.generate("B"), medium=lossy_medium, profiles=[lora_lossy])
    rc = Node(Identity.generate("C"), medium=lossy_medium, profiles=[lora_lossy])
    lossy_medium.set_position(ra.node_id, 0, 0)
    lossy_medium.set_position(rb.node_id, 60, 0)
    lossy_medium.set_position(rc.node_id, 120, 0)
    # Best-effort first, for contrast: one transmission, no ACK, no resend.
    pkt5_plain = ra.send_text(rc.node_id, long_text)
    plain_ok = any(p.packet_id == pkt5_plain.packet_id for p in rc.inbox)
    print(f"    Best-effort (no ACK): did C receive it? {'YES' if plain_ok else 'NO — a fragment was lost'}")
    pkt5, result5 = ra.send_text_reliable(
        rc.node_id, long_text, max_attempts=4, ack_wait_s=0.05
    )
    received5 = any(p.packet_id == pkt5.packet_id for p in rc.inbox)
    text5 = (
        next(p.payload.get("text", "") for p in rc.inbox if p.packet_id == pkt5.packet_id)
        if received5
        else ""
    )
    reliable_ok = result5.delivered and received5 and text5 == long_text
    print(f"    Reliable (ACK + resend of missing fragments only): "
          f"attempts={result5.attempts}, fragments sent={result5.fragments_sent}")
    print(f"    Did C receive the full 500-character text? {'YES' if reliable_ok else 'NO'}")
    ok &= reliable_ok
    print()

    # -- 6. Presence beacons + automatic E2EE (v0.5) ----------------------
    print("[6] Presence beacons: nodes discover each other, and the first message to a discovered neighbor is encrypted automatically")
    node_a.send_beacon()
    node_b.send_beacon()
    node_c.send_beacon()
    discovered_by_b = {node_a.node_id, node_c.node_id} <= {
        info.node_id for info in node_b.presence.all()
    }
    a_knows_b = node_b.node_id in node_a.presence
    a_knows_c = node_c.node_id in node_a.presence  # must be False: 1-hop only
    pkt6 = node_a.send_text(node_b.node_id, "meet at the shelter, bring water")
    auto_encrypted = pkt6.payload.get("encrypted") is True
    received6 = next(
        (p for p in node_b.inbox if p.packet_id == pkt6.packet_id), None
    )
    decrypted6 = node_b.decrypt_text(received6) if received6 is not None else ""
    presence_ok = (
        discovered_by_b
        and a_knows_b
        and not a_knows_c
        and auto_encrypted
        and decrypted6 == "meet at the shelter, bring water"
    )
    print(f"    Did B discover A and C? {'YES' if discovered_by_b else 'NO'} | "
          f"Did A discover B? {'YES' if a_knows_b else 'NO'} | "
          f"Did A discover C? {'YES (error!)' if a_knows_c else 'NO (correct — beacons are 1-hop only)'}")
    print(f"    Was A -> B encrypted automatically? {'YES' if auto_encrypted else 'NO'} | "
          f"Did B read it? {'YES' if decrypted6 == 'meet at the shelter, bring water' else 'NO'} — "
          f"text: {decrypted6 or '-'}")
    ok &= presence_ok
    print()

    # -- 7. Rate limiting: a flooding node is stopped (v0.7, SPEC 4.5) --
    print("[7] DoS defense: A floods C through B (12 messages); B allows 5 per minute from one origin, then drops the rest")
    flood_medium = SimulatedMedium(seed=seed, real_time=real_time)
    fa = Node(Identity.generate("A"), medium=flood_medium, profiles=[wifi])
    fb = Node(
        Identity.generate("B"),
        medium=flood_medium,
        profiles=[wifi],
        rate_limiter=RateLimiter(max_packets=5, window_s=60, block_s=60),
    )
    fc = Node(Identity.generate("C"), medium=flood_medium, profiles=[wifi])
    flood_medium.set_position(fa.node_id, 0, 0)
    flood_medium.set_position(fb.node_id, 60, 0)
    flood_medium.set_position(fc.node_id, 120, 0)
    for i in range(12):
        fa.send_text(fc.node_id, f"flood {i}")
    flood_received = [p for p in fc.inbox if p.origin == fa.node_id]
    flooder_blocked = fb.router.rate_limiter.is_blocked(fa.node_id)
    # A legitimate node still gets through while the flooder is blocked.
    fb.send_text(fc.node_id, "real message from B")
    legit_ok = any(
        p.origin == fb.node_id and p.payload.get("text") == "real message from B"
        for p in fc.inbox
    )
    flood_ok = len(flood_received) == 5 and flooder_blocked and legit_ok
    print(f"    A sent 12 messages — how many reached C? {len(flood_received)} (budget: 5)")
    print(f"    Is A blocked at B now? {'YES' if flooder_blocked else 'NO'} | "
          f"Did a real message from B still reach C? {'YES' if legit_ok else 'NO'}")
    ok &= flood_ok
    print()

    # -- 8. Authenticated ACKs: a forged "complete" ACK is ignored (v0.7) --
    print("[8] Authenticated ACKs: an attacker forges a 'complete' ACK mid-send - the sender ignores it and the message still arrives")
    from dataclasses import replace as _replace

    from rmp.ack import Ack, encode_ack
    from rmp.fragment import decode_fragment, is_fragment

    class ForgingMedium(SimulatedMedium):
        """A medium where fragment 2 is lost once AND an attacker
        injects a forged 'complete' ACK for the packet in flight,
        signed with the attacker's own key (not the destination's).

        If the sender trusted the forgery, it would stop after round 1
        and report delivery - while C is still missing fragment 2.
        Because the ACK is authenticated, the sender ignores it,
        resends only fragment 2, and the message arrives complete.
        """

        def __init__(self, *args, attacker, **kwargs):
            super().__init__(*args, **kwargs)
            self.attacker = attacker
            self._forged = False
            self._dropped = False

        def transmit(self, sender_id, profile, data, packet_id):
            if is_fragment(data) and not self._dropped:
                if decode_fragment(data).index == 2:
                    self._dropped = True
                    lost = _replace(profile, loss_rate=1.0)
                    return super().transmit(sender_id, lost, data, packet_id)
            reached = super().transmit(sender_id, profile, data, packet_id)
            if not self._forged and is_fragment(data):
                total = decode_fragment(data).total
                forged = Ack(packet_id, total, frozenset(range(total))).sign(
                    self.attacker.identity.sign,
                    self.attacker.identity.public_key_bytes,
                )
                super().transmit(
                    self.attacker.node_id, profile, encode_ack(forged), packet_id
                )
                self._forged = True
            return reached

    forged_medium = ForgingMedium(seed=seed, real_time=real_time, attacker=None)
    # The attacker needs its node before the medium can use it.
    attacker8 = Node(Identity.generate("M"), medium=forged_medium, profiles=[lora])
    forged_medium.attacker = attacker8
    na = Node(Identity.generate("A"), medium=forged_medium, profiles=[lora])
    nc = Node(Identity.generate("C"), medium=forged_medium, profiles=[lora])
    forged_medium.set_position(na.node_id, 0, 0)
    forged_medium.set_position(attacker8.node_id, 25, 0)
    forged_medium.set_position(nc.node_id, 50, 0)
    pkt8, result8 = na.send_text_reliable(
        nc.node_id, long_text, max_attempts=4, ack_wait_s=0.05
    )
    received8 = any(p.packet_id == pkt8.packet_id for p in nc.inbox)
    text8 = (
        next(p.payload.get("text", "") for p in nc.inbox if p.packet_id == pkt8.packet_id)
        if received8
        else ""
    )
    # attempts == 2 proves the forgery was ignored: round 1 lost
    # fragment 2, the forged "complete" ACK did not stop the sender,
    # and round 2 resent only fragment 2.
    forged_ok = (
        result8.delivered
        and received8
        and text8 == long_text
        and result8.attempts == 2
    )
    print("    Forged 'complete' ACK injected mid-send - did A trust it? "
          f"{'YES (error!)' if result8.attempts == 1 else 'NO (correct - only the destination signature counts)'}")
    print(f"    Did C receive the full 500-character text? {'YES' if received8 and text8 == long_text else 'NO'} "
          f"(attempts={result8.attempts}, fragments sent={result8.fragments_sent})")
    ok &= forged_ok
    print()

    # -- 9. Key rotation and revocation (v0.7, SPEC 4.6) -----------------
    print("[9] Key rotation and revocation: B rotates its identity, A follows it - then a compromised key is revoked and its packets dropped")
    rot_medium = SimulatedMedium(seed=seed, real_time=real_time)
    ka = Node(Identity.generate("A"), medium=rot_medium, profiles=[wifi])
    kb = Node(Identity.generate("B"), medium=rot_medium, profiles=[wifi])
    km = Node(Identity.generate("M"), medium=rot_medium, profiles=[wifi])
    rot_medium.set_position(ka.node_id, 0, 0)
    rot_medium.set_position(kb.node_id, 60, 0)
    rot_medium.set_position(km.node_id, 30, 0)
    ka.send_beacon()
    kb.send_beacon()
    discovered = ka.known_encryption_key(kb.node_id) is not None
    old_kb = kb.node_id
    announcement = kb.rotate_identity()
    rotation_bytes = len(announcement.to_bytes())
    rotated_ok = (
        ka.resolve(old_kb) == kb.node_id
        and ka.known_encryption_key(kb.node_id) is not None
    )
    # A message to B's RETIRED address is still encrypted end to end
    # (the new key came with the rotation) and B reads it.
    pkt9 = ka.send_text(old_kb, "meet at the shelter, bring water")
    received9 = next(
        (p for p in kb.inbox if p.packet_id == pkt9.packet_id), None
    )
    decrypted9 = kb.decrypt_text(received9) if received9 is not None else ""
    encrypted9_ok = pkt9.payload.get("encrypted") is True and decrypted9 == "meet at the shelter, bring water"
    # A packet built before the rotation, still addressed to the old
    # id, is delivered through B's alias.
    stale9 = Packet(
        type=PacketType.TEXT,
        origin=ka.node_id,
        origin_pubkey=ka.identity.public_key_bytes,
        destination=old_kb,
        payload={"encrypted": False, "text": "old address, still you?"},
    )
    stale9.sign(ka.identity.sign)
    alias_ok = kb.receive(stale9.to_bytes(), from_node=ka.node_id) == "delivered"
    # M talks to A, then revokes its own compromised key: the
    # revocation floods to A, and M's next packet is dropped.
    pkt9m = km.send_text(ka.node_id, "hello from M")
    m_before = any(p.packet_id == pkt9m.packet_id for p in ka.inbox)
    revocation9 = km.revoke_self("compromised")
    revocation_bytes = len(revocation9.to_bytes())
    forged9 = Packet(
        type=PacketType.TEXT,
        origin=km.node_id,
        origin_pubkey=km.identity.public_key_bytes,
        destination=ka.node_id,
        payload={"encrypted": False, "text": "I am still here"},
    )
    forged9.sign(km.identity.sign)
    dropped9 = ka.receive(forged9.to_bytes()) == "revoked"
    m_after = any(p.packet_id == forged9.packet_id for p in ka.inbox)
    rotation_demo_ok = (
        discovered and rotated_ok and encrypted9_ok and alias_ok
        and m_before and dropped9 and not m_after
    )
    print(f"    Did A discover B by beacon? {'YES' if discovered else 'NO'} | "
          f"Rotation frame: {rotation_bytes} bytes (LoRa frame: 200)")
    print(f"    Did A learn B's new address + key from the rotation? {'YES' if rotated_ok else 'NO'} | "
          f"Was the next message still encrypted? {'YES' if encrypted9_ok else 'NO'} — text: {decrypted9 or '-'}")
    print(f"    Did a packet to B's retired address still arrive? {'YES' if alias_ok else 'NO'}")
    print(f"    Revocation frame: {revocation_bytes} bytes | "
          f"Did A drop M's packet after the revocation? {'YES' if dropped9 and not m_after else 'NO'}")
    ok &= rotation_demo_ok
    print()

    # -- 10. Distance-vector routing (v0.7, SPEC 4.7) --------------------
    print("[10] Distance-vector routing: nodes beacon + exchange signed route updates; A routes to C via B (2 transmissions, not a flood)")
    from rmp.routing import LINK_COST, RouteUpdate, encode_route_update

    rt_medium = SimulatedMedium(seed=seed, real_time=real_time)
    ta = Node(Identity.generate("A"), medium=rt_medium, profiles=[wifi])
    tb = Node(Identity.generate("B"), medium=rt_medium, profiles=[wifi])
    tc = Node(Identity.generate("C"), medium=rt_medium, profiles=[wifi])
    td = Node(Identity.generate("D"), medium=rt_medium, profiles=[wifi])
    rt_medium.set_position(ta.node_id, 0, 0)
    rt_medium.set_position(tb.node_id, 60, 0)
    rt_medium.set_position(tc.node_id, 120, 0)
    rt_medium.set_position(td.node_id, 180, 0)
    # Beacon once, then advertise: triggered updates propagate the
    # routes synchronously, so one round converges this line.
    for node in (ta, tb, tc):
        node.send_beacon()
    for node in (ta, tb, tc):
        node.advertise_routes()
    route_a_c = ta.routes.lookup(tc.node_id)
    route_c_a = tc.routes.lookup(ta.node_id)
    routes_ok = (
        route_a_c is not None
        and route_a_c.next_hop == tb.node_id
        and route_a_c.metric == 2 * LINK_COST
        and route_c_a is not None
        and route_c_a.next_hop == tb.node_id
        and route_c_a.metric == 2 * LINK_COST
    )
    pkt10 = ta.send_text(tc.node_id, "routed, not flooded")
    tx10 = len({
        rec.from_node for rec in rt_medium.deliveries
        if rec.packet_id == pkt10.packet_id
    })
    received10 = any(p.packet_id == pkt10.packet_id for p in tc.inbox)
    routed_ok = routes_ok and received10 and tx10 == 2
    # Fallback: D never beaconed and never advertised, so nobody has
    # a route to it — the message floods and still arrives.
    pkt10b = ta.send_text(td.node_id, "hello D, via flood")
    received10b = any(p.packet_id == pkt10b.packet_id for p in td.inbox)
    senders10b = {
        rec.from_node for rec in rt_medium.deliveries
        if rec.packet_id == pkt10b.packet_id
    }
    fallback_ok = received10b and senders10b == {
        ta.node_id, tb.node_id, tc.node_id,
    }
    # A route-update frame fits a LoRa frame (2 entries at most).
    update10 = RouteUpdate(
        signer_pubkey=ta.identity.public_key_bytes,
        entries=((tb.node_id, 0, 1), (tc.node_id, LINK_COST, 1)),
    ).sign(ta.identity.sign, ta.identity.public_key_bytes)
    update_bytes = len(encode_route_update(update10))
    routing_ok = routed_ok and fallback_ok and update_bytes <= 200
    print(f"    Did A learn a route to C via B (metric {2 * LINK_COST})? {'YES' if routes_ok else 'NO'} | "
          f"Did C learn the way back? {'YES' if route_c_a is not None and route_c_a.next_hop == tb.node_id else 'NO'}")
    print(f"    A -> C: did C receive it? {'YES' if received10 else 'NO'} | "
          f"Transmissions: {tx10} (routed: A -> B -> C, not a flood)")
    print(f"    A -> D (no route): did D receive it anyway, via flood? {'YES' if received10b else 'NO'} | "
          f"Relays: {len(senders10b)} (A, B and C)")
    print(f"    Route-update frame (2 entries): {update_bytes} bytes (LoRa frame: 200)")
    ok &= routing_ok
    print()

    # -- 11. Routed fragments over LoRa (v0.7, SPEC 4.7/6.5) ----------
    print("[11] Routed fragments over LoRa: the same 500-character text crosses a 6-node grid flooded, then routed")
    from rmp.ack import is_ack as _is_ack
    from rmp.fragment import is_fragment as _is_fragment

    def _track_frames(medium):
        """(fragments, acks) per packet_id, counted as transmitted.

        Delivery records cannot tell a fragment from an ACK (both are
        recorded under the packet_id), so the raw bytes are classified
        as they go out — see tests/test_routing.py::track_frames.
        """
        fragments: dict[str, int] = {}
        acks: dict[str, int] = {}
        orig_transmit = medium.transmit
        orig_transmit_to = medium.transmit_to

        def _record(data, packet_id, reached):
            if _is_fragment(data):
                fragments[packet_id] = fragments.get(packet_id, 0) + len(reached)
            elif _is_ack(data):
                acks[packet_id] = acks.get(packet_id, 0) + len(reached)

        def transmit(sender_id, profile, data, packet_id):
            reached = orig_transmit(sender_id, profile, data, packet_id)
            _record(data, packet_id, reached)
            return reached

        def transmit_to(sender_id, profile, data, packet_id, target_id):
            reached = orig_transmit_to(
                sender_id, profile, data, packet_id, target_id
            )
            _record(data, packet_id, reached)
            return reached

        medium.transmit = transmit
        medium.transmit_to = transmit_to
        return fragments, acks

    grid_medium = SimulatedMedium(seed=seed, real_time=real_time)
    grid_nodes = {}
    for name, (x, y) in {
        "A": (0, 0), "B": (60, 0), "C": (120, 0), "D": (180, 0),
        "E": (60, 60), "F": (120, 60),
    }.items():
        node = Node(Identity.generate(name), medium=grid_medium, profiles=[lora])
        grid_medium.set_position(node.node_id, x, y)
        grid_nodes[name] = node
    ga, gd = grid_nodes["A"], grid_nodes["D"]
    frag11, ack11 = _track_frames(grid_medium)
    # Beacon first, but do not advertise routes yet: the first send
    # floods. (Both sends are plaintext here: beacons are 1-hop, so A
    # never learns D's key 3 hops away — automatic E2EE only covers
    # direct neighbors. The comparison is still apples-to-apples:
    # the same 6-fragment text in both modes.)
    for node in grid_nodes.values():
        node.send_beacon()
    pkt11f = ga.send_text(gd.node_id, long_text)
    n_frags11 = len(_fragment_bytes(pkt11f.to_cbor(), pkt11f.packet_id))
    received11f = any(p.packet_id == pkt11f.packet_id for p in gd.inbox)
    text11f = (
        next(p.payload.get("text", "") for p in gd.inbox if p.packet_id == pkt11f.packet_id)
        if received11f
        else ""
    )
    flooded_frags11 = frag11.get(pkt11f.packet_id, 0)
    # Now converge the routes and send again: each fragment is
    # unicast to the next hop, one transmission per fragment per hop.
    # (Three rounds, like the tests: the first converges reachability,
    # the next two let the metrics settle on the 3-hop path.)
    for _ in range(3):
        for node in grid_nodes.values():
            node.advertise_routes()
    steps11 = []
    current = ga
    while current.node_id != gd.node_id:
        route = current.routes.lookup(gd.node_id)
        steps11.append(route.next_hop)
        current = next(
            node for node in grid_nodes.values()
            if node.node_id == route.next_hop
        )
    pkt11r = ga.send_text(gd.node_id, long_text)
    received11r = any(p.packet_id == pkt11r.packet_id for p in gd.inbox)
    text11r = (
        next(p.payload.get("text", "") for p in gd.inbox if p.packet_id == pkt11r.packet_id)
        if received11r
        else ""
    )
    routed_frags11 = frag11.get(pkt11r.packet_id, 0)
    routed_acks11 = ack11.get(pkt11r.packet_id, 0)
    routed_ok11 = (
        received11f and text11f == long_text
        and received11r and text11r == long_text
        and len(steps11) == 3
        and routed_frags11 == n_frags11 * len(steps11)
        and routed_acks11 == n_frags11 * len(steps11)
        and flooded_frags11 > routed_frags11
    )
    print(f"    Flooded: did D receive the full text? {'YES' if received11f and text11f == long_text else 'NO'} | "
          f"Fragment transmissions: {flooded_frags11} ({n_frags11} fragments, re-broadcast by every node that reassembles them)")
    print(f"    Routed (A -> D in {len(steps11)} hops): did D receive the full text? {'YES' if received11r and text11r == long_text else 'NO'} | "
          f"Fragment transmissions: {routed_frags11} ({n_frags11} fragments x {len(steps11)} hops — the shortest path, not a flood)")
    print(f"    Routed ACKs (v0.7): {routed_acks11} ACK transmissions ({n_frags11} ACKs x {len(steps11)} hops back to A — one per ACK per hop, not a flood)")
    ok &= routed_ok11
    print()

    print("=" * 64)
    print(f"RESULT: {'ALL SCENARIOS PASSED' if ok else 'FAILURE — see above'}")
    print("=" * 64)
    return {
        "ok": ok,
        "path_a_to_c": path1,
        "sos_b": sos_b,
        "sos_c": sos_c,
        "stored_while_offline": stored,
        "received_after_return": received_after,
        "lora_fragments": n_frags,
        "lora_long_text_ok": frag_ok,
        "lora_lossy_best_effort_ok": plain_ok,
        "lora_reliable_ok": reliable_ok,
        "lora_reliable_attempts": result5.attempts,
        "lora_reliable_fragments_sent": result5.fragments_sent,
        "presence_ok": presence_ok,
        "auto_e2ee_ok": auto_encrypted
        and decrypted6 == "meet at the shelter, bring water",
        "rate_limit_ok": flood_ok,
        "flood_received_by_c": len(flood_received),
        "flooder_blocked": flooder_blocked,
        "forged_ack_ok": forged_ok,
        "forged_ack_attempts": result8.attempts,
        "forged_ack_fragments_sent": result8.fragments_sent,
        "rotation_ok": rotation_demo_ok,
        "rotation_frame_bytes": rotation_bytes,
        "revocation_frame_bytes": revocation_bytes,
        "routing_ok": routing_ok,
        "routing_tx_a_to_c": tx10,
        "routing_fallback_ok": fallback_ok,
        "route_update_frame_bytes": update_bytes,
        "routed_fragments_ok": routed_ok11,
        "routed_fragments_flooded": flooded_frags11,
        "routed_fragments_routed": routed_frags11,
        "routed_fragments_acks": routed_acks11,
    }


if __name__ == "__main__":
    summary = run_demo(real_time=True)
    sys.exit(0 if summary["ok"] else 1)
