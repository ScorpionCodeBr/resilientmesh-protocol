#!/usr/bin/env python3
"""Behavioral conformance matrix: same node cases, four implementations.

The wire vectors (docs/INTEROP.md) prove every implementation reads
and writes the same frame bytes. This matrix is the node-behavior
counterpart: one list of named behavioral cases (SPEC sections 4-6),
each pinned to the test that proves it in each implementation
(Python reference, Kotlin :core, JavaScript, Rust). A cell is only
"proven" while its evidence test exists in the tree, so deleting or
renaming the proving test turns this check red instead of silently
shrinking the parity claim.

    .venv/bin/python scripts/behavioral_matrix.py          # table
    .venv/bin/python scripts/behavioral_matrix.py --check  # exit code

Live cross-implementation exchange is separate evidence (the
tests/test_*_interop.py suites): this matrix says each node behaves
the same way on its own; the interop suites say they behave that way
toward each other. Simulation/emulation only; no radio is involved.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PY = "tests"
KT = "android/core/src/test/kotlin/br/dev/scorpioncode/rmp"
JS = "impl-js"
RS = "impl-rs/src"

# case -> {implementation: (file, evidence substring in that file)}
CASES: dict[str, dict[str, tuple[str, str]]] = {
    "beacon teaches neighbor + encryption key, text auto-encrypts": {
        "Python": (f"{PY}/test_presence.py", "test_auto_e2ee_after_discovery"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "beacon discovery enables automatic e2ee"),
        "JavaScript": (f"{JS}/test-node.mjs", "beacon teaches the neighbor"),
        "Rust": (f"{RS}/node.rs", "beacon_teaches_neighbor_and_key_text_auto_encrypts"),
    },
    "multi-hop relay cannot read encrypted text, destination decrypts": {
        "Python": (f"{PY}/test_node.py", "test_texto_e2ee_so_destinatario_le"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "multi-hop delivery through a relay"),
        "JavaScript": (f"{JS}/test-node.mjs", "multi-hop: B relays an encrypted text it cannot read"),
        "Rust": (f"{RS}/node.rs", "multi_hop_relay_cannot_read_encrypted_text_destination_decrypts"),
    },
    "duplicate copies dropped, better-TTL copy relays again": {
        "Python": (f"{PY}/test_router.py", "test_melhor_ttl_retransmite_de_novo"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "duplicate packets are delivered once"),
        "JavaScript": (f"{JS}/test-node.mjs", "duplicate copies are dropped; a better-TTL copy relays again"),
        "Rust": (f"{RS}/node.rs", "duplicate_copies_dropped_better_ttl_relays_again"),
    },
    "TTL 0 dropped unremembered, absurd TTL invalid": {
        "Python": (f"{PY}/test_router.py", "test_ttl_zero_nao_envenena_copia_viva"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "ttl-zero copy does not poison a later live copy"),
        "JavaScript": (f"{JS}/test-node.mjs", "TTL 0 is dropped unremembered"),
        "Rust": (f"{RS}/node.rs", "ttl_zero_dropped_unremembered_absurd_ttls_invalid"),
    },
    "TTL 1 relay dropped, never stored or reported delivered": {
        "Python": (f"{PY}/test_router.py", "test_ttl_one_relay_is_dropped_never_stored_or_reported_delivered"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "ttl-one relay is dropped, never stored or reported delivered"),
        "JavaScript": (f"{JS}/test-node.mjs", "TTL 1 relay is dropped, never stored or reported delivered"),
        "Rust": (f"{RS}/node.rs", "ttl_one_relay_is_dropped_never_stored_or_reported_delivered"),
    },
    "forged/tampered/malformed frames dropped silently": {
        "Python": (f"{PY}/test_packet.py", "test_adulterar_payload_invalida_assinatura"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "tampered packet is rejected"),
        "JavaScript": (f"{JS}/test-node.mjs", "forged, tampered and malformed frames are dropped silently"),
        "Rust": (f"{RS}/node.rs", "forged_tampered_and_malformed_frames_dropped_silently"),
    },
    "beacon replay/forgery/future rejected, beacons never relay": {
        "Python": (f"{PY}/test_presence.py", "test_replay_at_node_level"),
        "Kotlin": (f"{KT}/PresenceTest.kt", "neighbor table rejects replays"),
        "JavaScript": (f"{JS}/test-node.mjs", "beacon replay, forgery and future timestamps are rejected"),
        "Rust": (f"{RS}/node.rs", "beacon_replay_forgery_and_future_rejected_never_relayed"),
    },
    "restarted node beacon accepted, equal counter is replay": {
        "Python": (f"{PY}/test_presence.py", "test_counter_restart_with_newer_timestamp_accepted_immediately"),
        "Kotlin": (f"{KT}/PresenceTest.kt", "restarted counter with a newer timestamp is accepted at once"),
        "JavaScript": (f"{JS}/test-node.mjs", "restarted node beacon is accepted; replay is not"),
        "Rust": (f"{RS}/node.rs", "restarted_node_beacon_accepted_equal_counter_is_not"),
    },
    "neighbors expire after silence, key included": {
        "Python": (f"{PY}/test_presence.py", "test_beacon_expiry_after_silence"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "pruneNeighbors drops expired neighbors and their keys"),
        "JavaScript": (f"{JS}/test-node.mjs", "neighbors expire after 90 s of silence"),
        "Rust": (f"{RS}/node.rs", "neighbors_expire_after_90s_key_included_table_capped"),
    },
    "SOS broadcast delivered and relayed once per node": {
        "Python": (f"{PY}/test_router.py", "test_broadcast_sos_chega_a_todos"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "sos broadcast reaches every node"),
        "JavaScript": (f"{JS}/test-node.mjs", "SOS broadcast is delivered and relayed, once per node"),
        "Rust": (f"{RS}/node.rs", "sos_broadcast_delivered_and_relayed_once"),
    },
    "official announcement only from a trusted key": {
        "Python": (f"{PY}/test_broadcast.py", "test_anuncio_forjado_nao_e_entregue_mas_e_retransmitido"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "official announcement delivered only from a trusted key"),
        "JavaScript": (f"{JS}/test-node.mjs", "official announcement delivered only from a trusted key"),
        "Rust": (f"{RS}/node.rs", "official_announcement_delivered_only_from_a_trusted_key"),
    },
    "payment intent signed, delivered, forged dropped and counted": {
        "Python": (f"{PY}/test_payment.py", "test_no_envia_intencao_pela_api_publica_e_entrega_verificada"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "payment intent delivered with a verifiable signature"),
        "JavaScript": (f"{JS}/test-node.mjs", "payment intent is signed, delivered to the payee"),
        "Rust": (f"{RS}/node.rs", "payment_intent_delivered_with_verifiable_signed_intent"),
    },
    "store-and-forward queued alone, retried on new neighbor": {
        "Python": (f"{PY}/test_presence.py", "test_beacon_discovery_triggers_retry_of_stored_packet"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "store and forward retries when the destination reappears"),
        "JavaScript": (f"{JS}/test-node.mjs", "store-and-forward: queued while alone"),
        "Rust": (f"{RS}/node.rs", "store_and_forward_queued_alone_retried_on_new_neighbor_beacon"),
    },
    "fragmented packet reassembles on receive and delivers": {
        "Python": (f"{PY}/test_fragment.py", "test_fragmentos_fora_de_ordem_remontam"),
        "Kotlin": (f"{KT}/FragmentTest.kt", "out-of-order fragments reassemble"),
        "JavaScript": (f"{JS}/test-node.mjs", "fragmented packet reassembles on receive and then delivers"),
        "Rust": (f"{RS}/node.rs", "fragmented_packet_reassembles_on_receive_and_delivers"),
    },
    "per-origin rate limit blocks after the budget": {
        "Python": (f"{PY}/test_limits.py", "test_router_rate_limits_a_flooding_origin"),
        "Kotlin": (f"{KT}/LimitsTest.kt", "node rate limits a flooding origin"),
        "JavaScript": (f"{JS}/test-node.mjs", "per-origin rate limit: 30 packets a minute, then blocked"),
        "Rust": (f"{RS}/node.rs", "per_origin_rate_limit_30_a_minute_then_blocked"),
    },
    "rotation: peers follow, old address still delivers": {
        "Python": (f"{PY}/test_rotation.py", "test_node_rotate_changes_id_and_keeps_old_address"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "rotate changes id and keeps the old address"),
        "JavaScript": (f"{JS}/test-node.mjs", "rotation: peers follow to the new address/key"),
        "Rust": (f"{RS}/node.rs", "node_rotate_identity_alias_e2ee_and_beacon_restart"),
    },
    "revoked origin dropped; revoked node stops sending": {
        "Python": (f"{PY}/test_rotation.py", "test_node_revoked_origin_packets_dropped"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "revoked origin packets are dropped"),
        "JavaScript": (f"{JS}/test-node.mjs", "revoked origin is dropped"),
        "Rust": (f"{RS}/node.rs", "revocation_drops_packets_beacons_routes_and_sender_stops"),
    },
    "route feasibility: worse/stale updates rejected": {
        "Python": (f"{PY}/test_routing.py", "test_feasibility_same_seqno_worse_metric_rejected"),
        "Kotlin": (f"{KT}/RoutingTest.kt", "feasibility same seqno worse metric rejected"),
        "JavaScript": (f"{JS}/test-node.mjs", "route table: feasibility"),
        "Rust": (f"{RS}/node.rs", "feasibility_condition_rejects_worse_and_stale"),
    },
    "retraction removes route, stale finite update blocked": {
        "Python": (f"{PY}/test_routing.py", "test_retraction_removes_and_blocks_stale_then_expires"),
        "Kotlin": (f"{KT}/RoutingTest.kt", "retraction removes and blocks stale then expires"),
        "JavaScript": (f"{JS}/test-node.mjs", "retraction"),
        "Rust": (f"{RS}/node.rs", "retraction_only_via_sender_stale_finite_rejected"),
    },
    "ACK breadcrumb directed, flood fallback without one": {
        "Python": (f"{PY}/test_ack.py", "test_ack_without_breadcrumb_falls_back_to_flood"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "ack without breadcrumb falls back to flooding"),
        "JavaScript": (f"{JS}/test-node.mjs", "ACK without a breadcrumb floods"),
        "Rust": (f"{RS}/node.rs", "ack_relay_breadcrumb_directed_and_flood_fallback"),
    },
    "reliable send: selective retransmission of missing fragments": {
        "Python": (f"{PY}/test_ack.py", "test_pacote_curto_e_broadcast_sem_retransmissao"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "reliable long text over lora delivers in one attempt"),
        "JavaScript": (f"{JS}/test-node.mjs", "poisoned reassembly draws a reset ACK"),
        "Rust": (f"{RS}/node.rs", "selective_retransmission_resends_only_missing"),
    },
    "oversized packet frame rejected at receiver cap": {
        "Python": (f"{PY}/test_node.py", "test_oversized_packet_frame_rejected_at_receiver_cap"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "oversized packet frame rejected at receiver cap"),
        "JavaScript": (f"{JS}/test-node.mjs", "oversized packet frame rejected at receiver cap"),
        "Rust": (f"{RS}/node.rs", "oversized_packet_frame_rejected_at_receiver_cap"),
    },
    "local destination and payment validation bounds": {
        "Python": (f"{PY}/test_payment.py", "test_local_destination_and_payment_validation_bounds"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "local destination and payment validation bounds"),
        "JavaScript": (f"{JS}/test-node.mjs", "local destination and payment validation bounds"),
        "Rust": (f"{RS}/node.rs", "local_destination_and_payment_validation_bounds"),
    },
    "corrupt store file quarantined, evidence preserved": {
        "Python": (f"{PY}/test_store.py", "test_store_corrupt_file_is_quarantined_and_store_stays_usable"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "corrupt file is quarantined and the store stays usable"),
        "JavaScript": (f"{JS}/test-node.mjs", "persistence: store quarantine naming, empty and non-object"),
        "Rust": (f"{RS}/store.rs", "corrupt_quarantine_numbering_non_object_empty_valid_missing"),
    },
    "signed malformed payload/schema invalid, unremembered": {
        "Python": (f"{PY}/test_payload_schema.py", "test_malformed_text_payload_is_invalid"),
        "Kotlin": (f"{KT}/PayloadSchemaTest.kt", "malformed text payload is invalid"),
        "JavaScript": (f"{JS}/test-node.mjs", "malformed TEXT payloads are invalid; well-formed ones delivered"),
        "Rust": (f"{RS}/node.rs", "malformed_text_payloads_are_invalid_and_unremembered"),
    },
    "malformed store entries dropped, load capped and clamped": {
        "Python": (f"{PY}/test_store.py", "test_malformed_store_entries_dropped_load_capped_and_clamped"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "malformed store entries dropped, load capped and clamped"),
        "JavaScript": (f"{JS}/test-node.mjs", "malformed store entries dropped, load capped and clamped"),
        "Rust": (f"{RS}/store.rs", "malformed_store_entries_dropped_load_capped_and_clamped"),
    },
    "control-frame budget caps ACK generation and rotation forwarding": {
        "Python": (f"{PY}/test_limits.py", "test_control_frame_budget_caps_ack_generation_and_rotation_forwarding"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "control-frame budget caps ack generation and rotation forwarding"),
        "JavaScript": (f"{JS}/test-node.mjs", "control-frame budget caps ack generation and rotation forwarding"),
        "Rust": (f"{RS}/node.rs", "control_frame_budget_caps_ack_generation_and_rotation_forwarding"),
    },
    "triggered route flood capped per destination, nobody starved": {
        "Python": (f"{PY}/test_triggered_route_budget.py", "test_triggered_route_updates_are_budgeted_per_destination_and_in_aggregate"),
        "Kotlin": (f"{KT}/TriggeredRouteBudgetTest.kt", "flip-flopping one destination draws four triggered frames, not hundreds"),
        "JavaScript": (f"{JS}/test-node.mjs", "triggered route flood caps at 4 per destination, starves nobody"),
        "Rust": (f"{RS}/node.rs", "triggered_route_flood_capped_per_destination_without_starving_others"),
    },
    "triggered route aggregate budget slides, periodic exempt": {
        "Python": (f"{PY}/test_triggered_route_budget.py", "test_triggered_route_aggregate_cap_periodic_exempt_and_window_slides"),
        "Kotlin": (f"{KT}/TriggeredRouteBudgetTest.kt", "aggregate budget caps distinct destinations and the window frees it"),
        "JavaScript": (f"{JS}/test-node.mjs", "triggered route aggregate budget slides; periodic and ACKs exempt"),
        "Rust": (f"{RS}/node.rs", "triggered_route_budget_aggregate_periodic_exempt_and_window_frees"),
    },
    "neighbor-expiry retractions share the triggered route budget": {
        "Python": (f"{PY}/test_triggered_route_budget.py", "test_neighbor_expiry_retractions_share_the_triggered_budget"),
        "Kotlin": (f"{KT}/TriggeredRouteBudgetTest.kt", "neighbor-expiry retractions ride the same triggered budget"),
        "JavaScript": (f"{JS}/test-node.mjs", "neighbor-expiry retractions share the triggered route budget"),
        "Rust": (f"{RS}/node.rs", "neighbor_expiry_retractions_share_the_triggered_budget"),
    },
    "reassembly slot eviction under first-fragment flood": {
        "Python": (f"{PY}/test_fragment.py", "test_reassembly_slot_eviction_under_first_fragment_flood"),
        "Kotlin": (f"{KT}/FragmentTest.kt", "reassembly slot eviction under first-fragment flood"),
        "JavaScript": (f"{JS}/test.mjs", "reassembly slot eviction under first-fragment flood"),
        "Rust": (f"{RS}/lib.rs", "reassembly_slot_eviction_under_first_fragment_flood"),
    },
    "control frames over 200 bytes or with extra keys rejected": {
        "Python": (f"{PY}/test_limits.py", "test_control_frames_over_200_bytes_or_extra_keys_rejected"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "control frames over 200 bytes or with extra keys are rejected"),
        "JavaScript": (f"{JS}/test-node.mjs", "control frames over 200 bytes or with extra keys are rejected"),
        "Rust": (f"{RS}/node.rs", "control_frames_over_200_bytes_or_extra_keys_are_rejected"),
    },
    "payment intent replay by rewrap delivered once": {
        "Python": (f"{PY}/test_payment.py", "test_payment_intent_rewrap_replay_delivered_once"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "payment intent replay by rewrap delivered only once"),
        "JavaScript": (f"{JS}/test-node.mjs", "payment intent replay by rewrap is delivered only once"),
        "Rust": (f"{RS}/node.rs", "payment_intent_rewrap_replay_delivered_once_forged_copy_does_not_block_genuine"),
    },
    "timestamp freshness: future packet invalid, stale beacon rejected, old packet delivered": {
        "Python": (f"{PY}/test_node.py", "test_future_packet_invalid_and_genuine_same_id_still_delivered"),
        "Kotlin": (f"{KT}/TimestampFreshnessTest.kt", "future packet is invalid and does not poison dedup"),
        "JavaScript": (f"{JS}/test-node.mjs", "future-dated packet is invalid and leaves no trace"),
        "Rust": (f"{RS}/node.rs", "future_packet_rejected_without_state_genuine_same_id_delivered"),
    },
    "captured copy cannot inflate TTL (hash-chain proof)": {
        "Python": (f"{PY}/test_router.py", "test_inflated_ttl_copy_is_invalid_and_genuine_relays"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "inflated ttl copy is invalid and genuine copy relays"),
        "JavaScript": (f"{JS}/test-node.mjs", "inflated TTL copy is invalid; genuine copy relays with advanced proof"),
        "Rust": (f"{RS}/node.rs", "inflated_ttl_copy_is_invalid_and_genuine_relays"),
    },
    "inbox byte budget evicts oldest past the byte cap, newest kept": {
        "Python": (f"{PY}/test_node.py", "test_inbox_byte_budget_evicts_oldest"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "inbox byte budget evicts oldest past the byte cap"),
        "JavaScript": (f"{JS}/test-node.mjs", "inbox byte budget evicts oldest past the byte cap"),
        "Rust": (f"{RS}/node.rs", "inbox_byte_budget_evicts_oldest_past_byte_cap"),
    },
    "lost reset ACK: union of partials never stops retransmission": {
        "Python": (f"{PY}/test_ack.py", "test_lost_reset_ack_union_of_partials_retransmits_all"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "lost reset ack union of partials retransmits all"),
        "JavaScript": (f"{JS}/test-node.mjs", "lost reset ACK: union of partials retransmits all"),
        "Rust": (f"{RS}/node.rs", "lost_reset_ack_union_of_partials_retransmits_all"),
    },
    "future stored_at clamp persisted at load, expiry survives restart": {
        "Python": (f"{PY}/test_store.py", "test_future_stored_at_clamp_persisted_at_load_expiry_survives_restart"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "future stored_at clamp persisted at load, expiry survives restart"),
        "JavaScript": (f"{JS}/test-node.mjs", "future stored_at clamp persisted at load, expiry survives restart"),
        "Rust": (f"{RS}/store.rs", "future_stored_at_clamp_persisted_at_load_expiry_survives_restart"),
    },
    "captured frames from two incarnations cannot ping-pong presence": {
        "Python": (f"{PY}/test_presence.py", "test_captured_frames_from_two_incarnations_cannot_ping_pong"),
        "Kotlin": (f"{KT}/PresenceTest.kt", "captured frames from two incarnations cannot ping pong a ghost neighbor"),
        "JavaScript": (f"{JS}/test-node.mjs", "captured pre-restart beacon cannot ping-pong presence"),
        "Rust": (f"{RS}/node.rs", "captured_pre_restart_beacon_cannot_ping_pong_presence"),
    },
    "same-pair rotation with another encryption key never flooded": {
        "Python": (f"{PY}/test_limits.py", "test_same_pair_rotation_with_other_encryption_key_is_never_flooded"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "same-pair rotation with another encryption key is never flooded"),
        "JavaScript": (f"{JS}/test-node.mjs", "same-pair rotation with another encryption key is never flooded"),
        "Rust": (f"{RS}/node.rs", "same_pair_rotation_with_other_encryption_key_is_never_flooded"),
    },
    "different genuine revocation does not block the recorded retry": {
        "Python": (f"{PY}/test_limits.py", "test_different_genuine_revocation_does_not_block_the_recorded_retry"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "different genuine revocation does not block the recorded retry"),
        "JavaScript": (f"{JS}/test-node.mjs", "different genuine revocation does not block the recorded retry"),
        "Rust": (f"{RS}/node.rs", "different_genuine_revocation_does_not_block_the_recorded_retry"),
    },
    "spent-TTL rotation copy does not block the healthy flood": {
        "Python": (f"{PY}/test_limits.py", "test_spent_ttl_rotation_copy_does_not_block_the_healthy_flood"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "spent-TTL rotation copy does not block the healthy flood"),
        "JavaScript": (f"{JS}/test-node.mjs", "spent-TTL rotation copy does not block the healthy flood"),
        "Rust": (f"{RS}/node.rs", "spent_ttl_rotation_copy_does_not_block_the_healthy_flood"),
    },
    "spent-TTL revocation copy does not block the healthy flood": {
        "Python": (f"{PY}/test_limits.py", "test_spent_ttl_revocation_copy_does_not_block_the_healthy_flood"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "spent-TTL revocation copy does not block the healthy flood"),
        "JavaScript": (f"{JS}/test-node.mjs", "spent-TTL revocation copy does not block the healthy flood"),
        "Rust": (f"{RS}/node.rs", "spent_ttl_revocation_copy_does_not_block_the_healthy_flood"),
    },
    "spent-TTL ACK copy does not block the healthy forward": {
        "Python": (f"{PY}/test_ack.py", "test_spent_ttl_ack_copy_does_not_block_the_healthy_forward"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "spent-TTL ACK copy does not block the healthy forward"),
        "JavaScript": (f"{JS}/test-node.mjs", "spent-TTL ACK copy does not block the healthy forward"),
        "Rust": (f"{RS}/node.rs", "spent_ttl_ack_copy_does_not_block_the_healthy_forward"),
    },
    "better-TTL control copy re-floods past a deflated forward": {
        "Python": (f"{PY}/test_limits.py", "test_better_ttl_control_copy_re_floods_past_a_deflated_forward"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "better-TTL control copy re-floods past a deflated forward"),
        "JavaScript": (f"{JS}/test-node.mjs", "better-TTL control copy re-floods past a deflated forward"),
        "Rust": (f"{RS}/node.rs", "better_ttl_control_copy_re_floods_past_a_deflated_forward"),
    },
    "same-bitmap ACK for another total does not block the genuine forward": {
        "Python": (f"{PY}/test_limits.py", "test_same_bitmap_ack_for_another_total_does_not_block_the_genuine_forward"),
        "Kotlin": (f"{KT}/MeshNodeTest.kt", "same-bitmap ACK for another total does not block the genuine forward"),
        "JavaScript": (f"{JS}/test-node.mjs", "same-bitmap ACK for another total does not block the genuine forward"),
        "Rust": (f"{RS}/node.rs", "same_bitmap_ack_for_another_total_does_not_block_the_genuine_forward"),
    },
    "route metric never reaches infinity: too-far rejected unremembered, ETX crossing drops and recovers": {
        "Python": (f"{PY}/test_routing.py", "test_route_metric_never_reaches_infinity_too_far_rejected_etx_crossing_recovers"),
        "Kotlin": (f"{KT}/RoutingTest.kt", "route metric never reaches infinity too-far rejected ETX crossing recovers"),
        "JavaScript": (f"{JS}/test-node.mjs", "route metric never reaches infinity: too-far rejected unremembered, ETX crossing drops and recovers"),
        "Rust": (f"{RS}/node.rs", "route_metric_never_reaches_infinity_too_far_rejected_etx_crossing_recovers"),
    },
    "replayed retraction cannot keep a destination dead": {
        "Python": (f"{PY}/test_routing.py", "test_replayed_retraction_cannot_keep_a_destination_dead"),
        "Kotlin": (f"{KT}/RoutingTest.kt", "replayed retraction cannot keep a destination dead"),
        "JavaScript": (f"{JS}/test-node.mjs", "replayed retraction cannot keep a destination dead"),
        "Rust": (f"{RS}/node.rs", "replayed_retraction_cannot_keep_a_destination_dead"),
    },
    "relay repairs a fragment lost downstream from signed ACK evidence": {
        "Python": (f"{PY}/test_ack.py", "test_relay_repairs_fragment_lost_downstream"),
        "Kotlin": (f"{KT}/RelayRepairTest.kt", "relay repairs a fragment lost downstream"),
        "JavaScript": (f"{JS}/test-node.mjs", "relay repairs a fragment lost downstream"),
        "Rust": (f"{RS}/node.rs", "relay_repairs_a_fragment_lost_downstream"),
    },
    "throwing application callback cannot kill the relay or the inbox": {
        "Python": (f"{PY}/test_callback_lock.py", "test_callback_exception_kills_neither_relay_nor_later_callbacks"),
        "Kotlin": (f"{KT}/CallbackLockTest.kt", "a throwing callback does not abort the relay"),
        "JavaScript": (f"{JS}/test-node.mjs", "a throwing onMessage cannot kill the relay, which is emitted first"),
        "Rust": (f"{RS}/node.rs", "panicking_message_callback_loses_neither_inbox_relay_nor_itself"),
    },
    "store byte budget evicts oldest, newest always kept": {
        "Python": (f"{PY}/test_store.py", "test_store_byte_budget_evicts_oldest_newest_always_kept"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "store byte budget evicts oldest, newest always kept"),
        "JavaScript": (f"{JS}/test-node.mjs", "store byte budget evicts oldest, newest always kept"),
        "Rust": (f"{RS}/store.rs", "store_byte_budget_evicts_oldest_newest_always_kept"),
    },
    "better copy cannot grow the store past the byte cap": {
        "Python": (f"{PY}/test_store.py", "test_store_better_copy_cannot_grow_queue_past_byte_cap"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "better copy cannot grow the store past the byte cap"),
        "JavaScript": (f"{JS}/test-node.mjs", "better copy cannot grow the store past the byte cap"),
        "Rust": (f"{RS}/store.rs", "store_better_copy_cannot_grow_queue_past_byte_cap"),
    },
    "store load trims past the byte cap without quarantine": {
        "Python": (f"{PY}/test_store.py", "test_store_load_trims_past_byte_cap_without_quarantine"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "store load trims past the byte cap without quarantine"),
        "JavaScript": (f"{JS}/test-node.mjs", "store load trims past the byte cap without quarantine"),
        "Rust": (f"{RS}/store.rs", "store_load_trims_past_byte_cap_without_quarantine"),
    },
    "full disk does not crash receive, queue kept in memory": {
        "Python": (f"{PY}/test_store.py", "test_full_disk_does_not_crash_receive"),
        "Kotlin": (f"{KT}/PacketStoreTest.kt", "full disk does not crash receive"),
        "JavaScript": (f"{JS}/test-node.mjs", "full disk does not crash receive"),
        "Rust": (f"{RS}/node.rs", "full_disk_does_not_crash_receive"),
    },
    "retired-alias completion confirmed when chain known, no partials": {
        "Python": (f"{PY}/test_ack.py", "test_alias_completion_confirmed_when_chain_known_no_partials"),
        "Kotlin": (f"{KT}/RetiredAliasAckTest.kt", "alias completion confirmed when chain known no partials"),
        "JavaScript": (f"{JS}/test-node.mjs", "alias completion confirmed when chain known, no partials"),
        "Rust": (f"{RS}/node.rs", "alias_completion_confirmed_when_chain_known_no_partials"),
    },
    "unknown rotation delivered, honestly unconfirmed": {
        "Python": (f"{PY}/test_ack.py", "test_unknown_rotation_delivered_honestly_unconfirmed"),
        "Kotlin": (f"{KT}/RetiredAliasAckTest.kt", "unknown rotation delivered honestly unconfirmed"),
        "JavaScript": (f"{JS}/test-node.mjs", "unknown rotation delivered, honestly unconfirmed"),
        "Rust": (f"{RS}/node.rs", "unknown_rotation_delivered_honestly_unconfirmed"),
    },
    "alias ACK forgery and broken chain refused": {
        "Python": (f"{PY}/test_ack.py", "test_alias_ack_forgery_and_broken_chain_refused"),
        "Kotlin": (f"{KT}/RetiredAliasAckTest.kt", "alias ack forgery and broken chain refused"),
        "JavaScript": (f"{JS}/test-node.mjs", "alias ACK forgery and broken chain refused"),
        "Rust": (f"{RS}/node.rs", "alias_ack_forgery_and_broken_chain_refused"),
    },
    "route seqno past int32 cap rejected whole frame": {
        "Python": (f"{PY}/test_wire_counter_cap.py", "test_route_seqno_past_int32_cap_rejected_whole_frame"),
        "Kotlin": (f"{KT}/WireCounterCapTest.kt", "route seqno past int32 cap rejected whole frame"),
        "JavaScript": (f"{JS}/test-node.mjs", "route seqno past int32 cap rejected whole frame"),
        "Rust": (f"{RS}/node.rs", "route_seqno_past_int32_cap_rejected_whole_frame"),
    },
    "beacon counter past int32 cap rejected, cap accepted": {
        "Python": (f"{PY}/test_wire_counter_cap.py", "test_beacon_counter_past_int32_cap_rejected_cap_accepted"),
        "Kotlin": (f"{KT}/WireCounterCapTest.kt", "beacon counter past int32 cap rejected, cap accepted"),
        "JavaScript": (f"{JS}/test-node.mjs", "beacon counter past int32 cap rejected, cap accepted"),
        "Rust": (f"{RS}/node.rs", "beacon_counter_past_int32_cap_rejected_cap_accepted"),
    },
    "own beacon counter resets at cap, peer accepts restart": {
        "Python": (f"{PY}/test_wire_counter_cap.py", "test_own_beacon_counter_resets_at_cap_peer_accepts_restart"),
        "Kotlin": (f"{KT}/WireCounterCapTest.kt", "own beacon counter resets at cap, peer accepts restart"),
        "JavaScript": (f"{JS}/test-node.mjs", "own beacon counter resets at cap, peer accepts restart"),
        "Rust": (f"{RS}/node.rs", "own_beacon_counter_resets_at_cap_peer_accepts_restart"),
    },
    "TTL-only better copy saves nothing, piggybacks on next real save": {
        "Python": (f"{PY}/test_store_ttl_frame_saves.py", "test_ttl_only_copy_saves_nothing_and_piggybacks_on_next_save"),
        "Kotlin": (f"{KT}/PacketStoreTtlOnlyFrameTest.kt", "a TTL-only better copy saves nothing, improves memory, and rides the next real save"),
        "JavaScript": (f"{JS}/test-node.mjs", "TTL-only better copy: no save, piggybacks on the next real one"),
        "Rust": (f"{RS}/store.rs", "ttl_only_replacement_requests_no_save_and_piggybacks"),
    },
    "one received frame rewrites the store file at most once": {
        "Python": (f"{PY}/test_store_ttl_frame_saves.py", "test_one_received_frame_saves_at_most_once"),
        "Kotlin": (f"{KT}/PacketStoreTtlOnlyFrameTest.kt", "a frame that discovers a neighbor and stores its packet is one save, not two"),
        "JavaScript": (f"{JS}/test-node.mjs", "one received frame pays at most one store save"),
        "Rust": (f"{RS}/node.rs", "one_received_frame_rewrites_the_store_file_at_most_once"),
    },
    "store entry caps refused intact, exact caps load": {
        "Python": (f"{PY}/test_store_entry_caps.py", "test_store_entry_caps_refused_intact_exact_caps_load"),
        "Kotlin": (f"{KT}/StoreEntryCapsTest.kt", "store entry caps refused intact, exact caps load"),
        "JavaScript": (f"{JS}/test-node.mjs", "store entry caps refused intact, exact caps load"),
        "Rust": (f"{RS}/store.rs", "store_entry_caps_refused_intact_exact_caps_load"),
    },
    "identity file cap refused intact, exact cap loads": {
        "Python": (f"{PY}/test_identity_cap_error_tokens.py", "test_identity_file_one_byte_past_the_cap_is_refused_intact"),
        "Kotlin": (f"{KT}/IdentityTest.kt", "identity file one byte past the cap is refused intact"),
        "JavaScript": (f"{JS}/test-node.mjs", "persistence: identity file at the 65536-byte cap loads, one byte past refused intact"),
        "Rust": (f"{RS}/identity.rs", "identity_file_one_byte_over_the_cap_is_refused_intact"),
    },
    "untrusted error tokens bounded at 64 characters": {
        "Python": (f"{PY}/test_identity_cap_error_tokens.py", "test_400000_character_duplicate_json_key_is_bounded"),
        "Kotlin": (f"{KT}/ErrorTokenTest.kt", "store retained load error does not retain a long duplicate key"),
        "JavaScript": (f"{JS}/test.mjs", "error messages bound an untrusted token at 64 characters"),
        "Rust": (f"{RS}/lib.rs", "long_untrusted_error_tokens_are_truncated_with_the_exact_total"),
    },
    "send size cap: exact encoded cap accepted, one byte past refused": {
        "Python": (f"{PY}/test_send_size_caps.py", "test_send_size_cap_exact_encoded_cap_accepted_one_byte_past_refused"),
        "Kotlin": (f"{KT}/SendSizeCapsTest.kt", "send size cap exact encoded cap accepted one byte past refused"),
        "JavaScript": (f"{JS}/test-node.mjs", "send size cap: exact encoded cap accepted, one byte past refused"),
        "Rust": (f"{RS}/node.rs", "send_size_cap_exact_encoded_cap_accepted_one_byte_past_refused"),
    },
    "fragment size cap: exact accepted, one past refused before copying": {
        "Python": (f"{PY}/test_send_size_caps.py", "test_fragment_bytes_cap_exact_accepted_one_past_refused_before_copying"),
        "Kotlin": (f"{KT}/SendSizeCapsTest.kt", "fragment size cap exact accepted one past refused before copying"),
        "JavaScript": (f"{JS}/test-node.mjs", "fragment size cap: exact accepted, one past refused before copying"),
        "Rust": (f"{RS}/lib.rs", "fragment_bytes_cap_exact_accepted_one_past_refused_before_copying"),
    },
    "neighbor table refuses a directly assembled overlong name": {
        "Python": (f"{PY}/test_send_size_caps.py", "test_neighbor_table_refuses_directly_assembled_overlong_name"),
        "Kotlin": (f"{KT}/SendSizeCapsTest.kt", "neighbor table refuses a directly assembled overlong name"),
        "JavaScript": (f"{JS}/test-node.mjs", "neighbor table refuses a directly assembled overlong name"),
        "Rust": (f"{RS}/node.rs", "neighbor_table_refuses_directly_assembled_overlong_name"),
    },
    # The next four cases pin only what is true in all four. The
    # declared differences stay out of the case names on purpose:
    # Python/Kotlin LoRa is CBOR-only (a JSON-only packet queues for
    # a larger radio) while the single JavaScript/Rust profile
    # fragments the faithful spelling, and the status word for an
    # undeliverable broadcast differs (SPEC section 2.2).
    "relay never emits a lossy dead frame as reached": {
        "Python": (f"{PY}/test_relay_spellings_pre_cap_queues.py", "test_lossy_cbor_transcode_queues_instead_of_counting_reached"),
        "Kotlin": (f"{KT}/FaithfulSpellingTest.kt", "lossy relay on lora alone is stored never reached and retry keeps it"),
        "JavaScript": (f"{JS}/test-node.mjs", "lossy-CBOR packets relay intact in JSON, never as dead frames"),
        "Rust": (f"{RS}/node.rs", "relay_reencode_never_loses_signed_content"),
    },
    "no faithful spelling inside the cap: dropped counted, never stored": {
        "Python": (f"{PY}/test_relay_spellings_pre_cap_queues.py", "test_packet_with_no_spelling_this_node_can_produce_is_dropped_counted"),
        "Kotlin": (f"{KT}/FaithfulSpellingTest.kt", "no faithful spelling inside the cap drops counted never stored"),
        "JavaScript": (f"{JS}/test-node.mjs", "no faithful spelling in the cap: dropped counted; too big for the profile: queued"),
        "Rust": (f"{RS}/node.rs", "relay_with_no_faithful_frame_inside_the_cap_drops_honestly"),
    },
    "pre-cap queue drops the undeliverable at load, valid neighbors survive": {
        "Python": (f"{PY}/test_relay_spellings_pre_cap_queues.py", "test_pre_cap_queue_drops_the_undeliverable_and_keeps_its_neighbors"),
        "Kotlin": (f"{KT}/RelayEncodeAndPreCapQueueTest.kt", "pre cap oversized packet is dropped counted and the valid neighbor delivers"),
        "JavaScript": (f"{JS}/test-node.mjs", "a pre-cap queue drops the undeliverable and keeps its neighbors"),
        "Rust": (f"{RS}/node.rs", "pre_cap_queue_oversized_dropped_at_load_valid_neighbors_survive"),
    },
    "hand-built reliable: no faithful spelling refused, nothing tracked": {
        "Python": (f"{PY}/test_reliable_faithful_spelling.py", "test_packet_no_spelling_carries_is_refused_without_side_effects"),
        "Kotlin": (f"{KT}/FaithfulSpellingTest.kt", "reliable packet with no spelling is refused plainly"),
        "JavaScript": (f"{JS}/test-node.mjs", "hand-built reliable: no spelling refused plainly, nothing tracked"),
        "Rust": (f"{RS}/node.rs", "reliable_hand_built_packet_fragments_its_faithful_spelling"),
    },
}

IMPLS = ["Python", "Kotlin", "JavaScript", "Rust"]


def check(root: Path = ROOT) -> list[str]:
    """Return the list of missing-evidence cells (empty = full matrix)."""
    missing: list[str] = []
    cache: dict[str, str] = {}
    for case, cells in CASES.items():
        for impl in IMPLS:
            if impl not in cells:
                missing.append(f"{case} [{impl}]: no evidence pinned")
                continue
            rel, needle = cells[impl]
            if rel not in cache:
                path = root / rel
                cache[rel] = path.read_text(encoding="utf-8", errors="ignore") \
                    if path.exists() else ""
            if needle not in cache[rel]:
                missing.append(f"{case} [{impl}]: {needle!r} not in {rel}")
    return missing


def main(argv: list[str]) -> int:
    missing = check()
    width = max(len(c) for c in CASES)
    print(f"{'behavioral case':<{width}}  " + "  ".join(f"{i:<10}" for i in IMPLS))
    bad = {(m.split(' [')[0], m.split(' [')[1].split(']')[0]) for m in missing}
    for case in CASES:
        row = "  ".join(
            f"{'MISSING' if (case, i) in bad else 'proven':<10}" for i in IMPLS)
        print(f"{case:<{width}}  {row}")
    total = len(CASES) * len(IMPLS)
    print(f"\n{total - len(missing)}/{total} cells proven "
          f"({len(CASES)} cases x {len(IMPLS)} implementations)")
    for m in missing:
        print(f"MISSING: {m}")
    if "--check" in argv:
        return 1 if missing else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))