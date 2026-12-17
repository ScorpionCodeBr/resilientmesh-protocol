"""Conformance vectors, pinned in the Python suite too.

`android/core/src/test/resources/vectors.json` is the wire-format
conformance suite for independent implementations (see
`docs/INTEROP.md`): fixed keys, ids and timestamps, generated from
this implementation by `android/scripts/gen_vectors.py`, and consumed
by the Kotlin port's `VectorsTest`.

Until now only the Kotlin suite consumed the file. That left a hole:
if the Python implementation changed a wire format and the vectors
were regenerated, both suites would pass against the new bytes and
the format would have drifted silently — exactly what a frozen spec
must not do. These tests make the Python implementation answer to
the same pinned bytes: every vector must decode, verify and
re-encode byte-identically here as well. Regenerating the vectors is
still possible, but it now shows up as a deliberate diff that both
suites judge, never as a silent side effect.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from rmp import crypto
from rmp.ack import decode_ack, encode_ack
from rmp.fragment import FragmentReassembler, decode_fragment, encode_fragment
from rmp.packet import Packet, canonical_bytes
from rmp.presence import Beacon
from rmp.rotation import Revocation, RotationAnnouncement
from rmp.routing import decode_route_update, encode_route_update

VECTORS_PATH = (
    Path(__file__).resolve().parents[1]
    / "android" / "core" / "src" / "test" / "resources" / "vectors.json"
)
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_vectors_file_shape():
    assert VECTORS["version"] == 1
    assert len(VECTORS["packets"]) == 11
    assert len(VECTORS["acks"]) == 2
    assert len(VECTORS["beacons"]) == 2
    assert len(VECTORS["rotations"]) == 1
    assert len(VECTORS["revocations"]) == 2
    assert len(VECTORS["route_updates"]) == 2
    assert len(VECTORS["negative_cases"]) == 28


def test_vector_keys_derive_the_vector_node_ids():
    keys = VECTORS["keys"]
    for who in ("alice", "bob"):
        pubkey = bytes.fromhex(keys[f"{who}_signing_pubkey_hex"])
        assert hashlib.sha256(pubkey).hexdigest() == keys[f"{who}_node_id"]
        assert crypto.node_id_from_public_key(pubkey) == keys[f"{who}_node_id"]


def test_every_vector_packet_decodes_verifies_and_reencodes_identically():
    for vector in VECTORS["packets"]:
        name = vector["name"]
        cbor = bytes.fromhex(vector["cbor_hex"])
        packet = Packet.from_bytes(cbor)
        assert packet.type.value == vector["type"], name
        assert packet.packet_id == vector["packet_id"], name
        assert packet.origin == vector["origin"], name
        assert base64.b64encode(packet.origin_pubkey).decode() == (
            vector["origin_pubkey_b64"]
        ), name
        assert packet.destination == vector["destination"], name
        assert packet.ttl == vector["ttl"], name
        assert packet.ttl_proof.hex() == vector["ttl_proof_hex"], name
        assert packet.timestamp == vector["timestamp"], name
        assert packet.payload == vector["payload"], name
        assert packet.signature.hex() == vector["signature_hex"], name
        assert packet.verify(crypto.verify_signature), name
        # The exact bytes the signature covers.
        assert canonical_bytes(packet.fields_for_signing()).decode() == (
            vector["canonical_signing_bytes"]
        ), name
        # Byte-identical re-encoding, both encodings.
        assert packet.to_cbor() == cbor, name
        assert packet.to_bytes().decode() == vector["json"], name
        # And the JSON form decodes to the same packet.
        from_json = Packet.from_bytes(vector["json"].encode())
        assert from_json.to_cbor() == cbor, name
        assert from_json.verify(crypto.verify_signature), name


def test_vector_packet_with_tampered_signature_does_not_verify():
    vector = VECTORS["packets"][0]
    packet = Packet.from_bytes(bytes.fromhex(vector["cbor_hex"]))
    packet.signature = bytes([packet.signature[0] ^ 0x01]) + packet.signature[1:]
    assert packet.verify(crypto.verify_signature) is False


def test_vector_fragments_reassemble_out_of_order_to_the_pinned_packet():
    fragments = VECTORS["fragments"]
    reassembler = FragmentReassembler()
    reassembled = None
    # Reverse order: reassembly must not depend on arrival order.
    for entry in reversed(fragments["fragments"]):
        raw = bytes.fromhex(entry["hex"])
        fragment = decode_fragment(raw)
        assert fragment.index == entry["index"]
        assert fragment.total == entry["total"]
        assert fragment.destination == entry["destination"]
        assert fragment.ttl == entry["ttl"]
        assert encode_fragment(fragment) == raw
        result = reassembler.add(raw)
        if result is not None:
            reassembled = result
    assert reassembled is not None
    assert reassembled.hex() == fragments["cbor_hex"]
    assert len(reassembled) == fragments["cbor_len"]
    packet = Packet.from_bytes(reassembled)
    assert packet.packet_id == fragments["packet_id"]
    assert packet.ttl == fragments["ttl"]
    assert packet.ttl_proof.hex() == fragments["ttl_proof_hex"]
    assert packet.verify(crypto.verify_signature)


def test_every_vector_ack_decodes_verifies_and_reencodes_identically():
    for vector in VECTORS["acks"]:
        raw = bytes.fromhex(vector["hex"])
        ack = decode_ack(raw)
        assert ack.packet_id == vector["packet_id"], vector["name"]
        assert ack.total == vector["total"], vector["name"]
        assert sorted(ack.received) == vector["received"], vector["name"]
        assert ack.ttl == vector["ttl"], vector["name"]
        assert ack.bitmap().hex() == vector["bitmap_hex"], vector["name"]
        assert ack.signer_pubkey.hex() == vector["signer_pubkey_hex"], vector["name"]
        assert ack.signature.hex() == vector["signature_hex"], vector["name"]
        assert ack.signing_bytes().hex() == vector["signing_bytes_hex"], vector["name"]
        # Only the packet's destination may ACK it.
        assert ack.verify(vector["destination_node_id"]), vector["name"]
        assert not ack.verify(VECTORS["keys"]["alice_node_id"]), vector["name"]
        assert encode_ack(ack) == raw, vector["name"]


def test_every_vector_beacon_decodes_verifies_and_reencodes_identically():
    for vector in VECTORS["beacons"]:
        raw = bytes.fromhex(vector["hex"])
        beacon = Beacon.from_bytes(raw)
        assert beacon.node_id == vector["node_id"], vector["name"]
        assert beacon.signing_pubkey.hex() == vector["signing_pubkey_hex"]
        assert beacon.encryption_pubkey.hex() == vector["encryption_pubkey_hex"]
        assert beacon.counter == vector["counter"], vector["name"]
        assert beacon.timestamp_us == vector["timestamp_us"], vector["name"]
        assert beacon.name == vector["name_field"], vector["name"]
        assert beacon.signature.hex() == vector["signature_hex"], vector["name"]
        assert beacon.signing_bytes().hex() == vector["signing_bytes_hex"]
        assert beacon.verify(), vector["name"]
        assert beacon.to_bytes() == raw, vector["name"]


def test_vector_rotation_decodes_verifies_and_reencodes_identically():
    for vector in VECTORS["rotations"]:
        raw = bytes.fromhex(vector["hex"])
        rotation = RotationAnnouncement.from_bytes(raw)
        assert rotation.old_node_id == vector["old_node_id"]
        assert rotation.new_node_id == vector["new_node_id"]
        assert rotation.old_pubkey.hex() == vector["old_pubkey_hex"]
        assert rotation.new_pubkey.hex() == vector["new_pubkey_hex"]
        assert rotation.new_enc_pubkey.hex() == vector["new_enc_pubkey_hex"]
        assert rotation.timestamp_us == vector["timestamp_us"]
        assert rotation.ttl == vector["ttl"]
        assert rotation.signature.hex() == vector["signature_hex"]
        assert rotation.signing_bytes().hex() == vector["signing_bytes_hex"]
        assert rotation.verify()
        assert rotation.to_bytes() == raw


def test_vector_revocations_decode_verify_and_reencode_identically():
    for vector in VECTORS["revocations"]:
        raw = bytes.fromhex(vector["hex"])
        revocation = Revocation.from_bytes(raw)
        assert revocation.node_id == vector["node_id"], vector["name"]
        assert revocation.pubkey.hex() == vector["pubkey_hex"], vector["name"]
        assert revocation.revoker_pubkey.hex() == vector["revoker_pubkey_hex"]
        assert revocation.reason == vector["reason"], vector["name"]
        assert revocation.timestamp_us == vector["timestamp_us"], vector["name"]
        assert revocation.ttl == vector["ttl"], vector["name"]
        assert revocation.signature.hex() == vector["signature_hex"], vector["name"]
        assert revocation.signing_bytes().hex() == vector["signing_bytes_hex"]
        if "official_pubkey_hex" in vector:
            # An official revocation counts only for nodes that trust
            # that official key; without the trust it must not verify.
            official = bytes.fromhex(vector["official_pubkey_hex"])
            assert revocation.verify() is False, vector["name"]
            assert revocation.verify({official}), vector["name"]
        else:
            assert revocation.verify(), vector["name"]
        assert revocation.to_bytes() == raw, vector["name"]


def test_vector_route_updates_decode_verify_and_reencode_identically():
    for vector in VECTORS["route_updates"]:
        raw = bytes.fromhex(vector["hex"])
        update = decode_route_update(raw)
        assert len(raw) == vector["cbor_len"], vector["name"]
        assert update.signer_pubkey.hex() == vector["signer_pubkey_hex"]
        assert [
            {"destination": dest, "metric": metric, "seqno": seqno}
            for dest, metric, seqno in update.entries
        ] == vector["entries"], vector["name"]
        assert update.signature.hex() == vector["signature_hex"], vector["name"]
        assert update.signing_bytes().hex() == vector["signing_bytes_hex"]
        assert update.verify(vector["signer_node_id"]), vector["name"]
        assert not update.verify(VECTORS["keys"]["bob_node_id"]), vector["name"]
        assert encode_route_update(update) == raw, vector["name"]


def test_dict_payload_key_order_does_not_change_the_cbor_bytes():
    """Canonical wire encoding: the same logical packet must produce
    the same frame however its payload dict was ordered — built by
    the originator, decoded from JSON (sorted keys) or decoded from
    CBOR (wire order). Before canonical encoding, a PAYMENT_INTENT
    re-encoded differently depending on the encoding it arrived in.
    """
    vector = next(v for v in VECTORS["packets"] if v["name"] == "payment_intent")
    from_cbor = Packet.from_bytes(bytes.fromhex(vector["cbor_hex"]))
    from_json = Packet.from_bytes(vector["json"].encode())
    assert from_cbor.to_cbor() == from_json.to_cbor() == bytes.fromhex(
        vector["cbor_hex"]
    )


def test_decoder_still_accepts_the_pre_canonical_spelling():
    """Encoders write canonical CBOR; decoders keep accepting the old
    construction-order spelling, so frames written before this change
    still verify and relay (and come out canonical)."""
    import cbor2

    vector = next(v for v in VECTORS["packets"] if v["name"] == "payment_intent")
    canonical = bytes.fromhex(vector["cbor_hex"])
    structure = cbor2.loads(canonical)
    # Reverse every nested dict's key order: a valid but
    # non-canonical spelling of the same packet.
    def reversed_dicts(value):
        if isinstance(value, dict):
            return {
                key: reversed_dicts(item)
                for key, item in reversed(list(value.items()))
            }
        if isinstance(value, list):
            return [reversed_dicts(item) for item in value]
        return value

    legacy = cbor2.dumps(reversed_dicts(structure))
    assert legacy != canonical
    packet = Packet.from_bytes(legacy)
    assert packet.verify(crypto.verify_signature)
    assert packet.to_cbor() == canonical


def test_every_shared_negative_case_is_rejected():
    """The same SPEC 2.2 malformed bytes judged by all four suites."""
    import pytest

    for case in VECTORS["negative_cases"]:
        raw = (
            bytes.fromhex(case["hex"])
            if case["encoding"] == "cbor"
            else case["text"].encode("utf-8")
        )
        with pytest.raises(ValueError):
            Packet.from_bytes(raw)
