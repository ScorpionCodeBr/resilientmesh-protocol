#!/usr/bin/env python3
"""Generate cross-language test vectors for the Kotlin port.

Reads the REAL Python implementation (rmp/) and writes
`android/core/src/test/resources/vectors.json`: packets (JSON + CBOR),
fragments, ACKs and beacons, all built from FIXED keys, FIXED TTL
hash-chain seeds (each packet_id is the commitment derived from its
seed) and FIXED timestamps, so the output is deterministic — run it twice and
the file is byte-identical (except for nothing: even the encrypted
envelope uses a fixed ephemeral key and a fixed nonce).

The Kotlin tests in `android/core/src/test` decode and verify every
vector, and re-encode packets to byte-identical CBOR. If a vector
fails, the port is wrong, not the vector.

Run from the repository root (or anywhere — paths are resolved
relative to this file):
    .venv/bin/python android/scripts/gen_vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import cbor2

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from rmp import crypto
from rmp.ack import Ack, encode_ack
from rmp.fragment import fragment_bytes
from rmp.identity import Identity
from rmp.packet import Packet, PacketType, canonical_bytes, ttl_chain_step
from rmp.payment import PaymentIntent
from rmp.presence import Beacon
from rmp.rotation import Revocation, RotationAnnouncement
from rmp.routing import RouteUpdate, encode_route_update

OUT_PATH = REPO_ROOT / "android" / "core" / "src" / "test" / "resources" / "vectors.json"

# ---------------------------------------------------------------------------
# Fixed keys, ids and timestamps (deterministic vectors).
# ---------------------------------------------------------------------------

ALICE_SIGN_SEED = bytes.fromhex("11" * 32)
ALICE_ENC_SEED = bytes.fromhex("22" * 32)
BOB_SIGN_SEED = bytes.fromhex("33" * 32)
BOB_ENC_SEED = bytes.fromhex("44" * 32)
EPHEMERAL_SEED = bytes.fromhex("55" * 32)
FIXED_NONCE = bytes.fromhex("000102030405060708090a0b")

FIXED_TS = "2026-12-07T12:00:00+00:00"
FIXED_TS_MICROS = "2026-12-07T12:00:00.123456+00:00"
BEACON_TS_US = 1_796_000_000_000_000  # 2026-11-30T00:53:20Z, fixed wall-clock time
CREATED_AT = 1_796_123_456.789
EXPIRES_AT = 1_796_728_256.789  # created_at + 7 days

TEXT_500 = "abcdefghij" * 50  # exactly 500 chars


def make_identity(sign_seed: bytes, enc_seed: bytes, name: str) -> Identity:
    return Identity(
        ed25519.Ed25519PrivateKey.from_private_bytes(sign_seed),
        x25519.X25519PrivateKey.from_private_bytes(enc_seed),
        name=name,
    )


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def deterministic_envelope(recipient_enc_pubkey: bytes, plaintext: bytes) -> dict:
    """The same envelope `crypto.encrypt_for` builds, but with a fixed
    ephemeral key and a fixed nonce, so the vector is deterministic."""
    ephemeral = x25519.X25519PrivateKey.from_private_bytes(EPHEMERAL_SEED)
    recipient_public = crypto.load_encryption_public_key(recipient_enc_pubkey)
    shared_secret = ephemeral.exchange(recipient_public)
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"rmp-v1-e2ee"
    ).derive(shared_secret)
    ciphertext = ChaCha20Poly1305(key).encrypt(FIXED_NONCE, plaintext, None)
    return {
        "ephemeral_pubkey": crypto.encryption_public_key_bytes(ephemeral),
        "nonce": FIXED_NONCE,
        "ciphertext": ciphertext,
    }


def packet_vector(name: str, packet: Packet) -> dict:
    return {
        "name": name,
        "type": packet.type.value,
        "packet_id": packet.packet_id,
        "origin": packet.origin,
        "origin_pubkey_b64": b64(packet.origin_pubkey),
        "destination": packet.destination,
        "ttl": packet.ttl,
        "ttl_proof_hex": packet.ttl_proof.hex(),
        "timestamp": packet.timestamp,
        "payload": packet.payload,
        "signature_hex": packet.signature.hex() if packet.signature else None,
        "canonical_signing_bytes": canonical_bytes(packet.fields_for_signing()).decode("utf-8"),
        "json": packet.to_bytes().decode("utf-8"),
        "cbor_hex": packet.to_cbor().hex(),
    }


def chain_from_seed(seed: bytes, ttl: int) -> tuple[str, bytes]:
    """(packet_id, ttl_proof) for a fixed seed at `ttl`: the proof is
    step^(5-ttl)(seed), the signed commitment step^6(seed)."""
    proof = seed
    for _ in range(5 - ttl):
        proof = ttl_chain_step(proof)
    commitment = seed
    for _ in range(6):
        commitment = ttl_chain_step(commitment)
    return commitment.hex(), proof


def build_packet(
    identity: Identity,
    pkt_type: PacketType,
    destination: str,
    payload: dict,
    seed: bytes,
    timestamp: str,
    ttl: int = 5,
) -> Packet:
    packet_id, ttl_proof = chain_from_seed(seed, ttl)
    packet = Packet(
        type=pkt_type,
        origin=identity.node_id,
        origin_pubkey=identity.public_key_bytes,
        destination=destination,
        payload=payload,
        ttl=ttl,
        packet_id=packet_id,
        timestamp=timestamp,
        ttl_proof=ttl_proof,
    )
    packet.sign(identity.sign)
    return packet


def negative_cases(packet: dict, packet_ttl4: dict) -> list[dict]:
    """Shared SPEC 2.2 malformed packet frames.

    Every case is derived deterministically from the first positive
    packet vector. All four implementations must reject the exact same
    bytes; keeping the mutations here prevents each suite from quietly
    testing a slightly different negative contract.
    """
    raw = bytes.fromhex(packet["cbor_hex"])
    text = packet["json"]
    structure = cbor2.loads(raw)
    structure_ttl4 = cbor2.loads(bytes.fromhex(packet_ttl4["cbor_hex"]))

    def mutated(key: int, value: object) -> bytes:
        data = dict(structure)
        data[key] = value
        return cbor2.dumps(data, canonical=True)

    def without(key: int) -> bytes:
        data = dict(structure)
        del data[key]
        return cbor2.dumps(data, canonical=True)

    def cbor(name: str, frame: bytes, rule: str) -> dict:
        return {
            "name": name,
            "frame": "packet",
            "encoding": "cbor",
            "hex": frame.hex(),
            "rule": rule,
        }

    def json_case(name: str, frame: str, rule: str) -> dict:
        return {
            "name": name,
            "frame": "packet",
            "encoding": "json",
            "text": frame,
            "rule": rule,
        }

    signature = json.loads(text)["signature"]
    ttl_proof_b64 = json.loads(text)["ttl_proof"]
    inflated = dict(structure_ttl4)
    inflated[6] = 5  # TTL 4 copy claiming TTL 5, proof unchanged
    return [
        cbor(
            "repeated_cbor_map_key",
            bytes([0xAB]) + raw[1:] + bytes([0x06, 0x00]),
            "a repeated CBOR map key is malformed",
        ),
        cbor(
            "trailing_bytes_after_cbor_frame",
            raw + b"\x00",
            "a CBOR frame is exactly one value",
        ),
        cbor(
            "indefinite_length_cbor_map",
            b"\xbf" + raw[1:] + b"\xff",
            "indefinite-length CBOR is malformed",
        ),
        cbor(
            "cbor_tag_wrapping_ttl",
            raw.replace(b"\x06\x05\x07", b"\x06\xc1\x05\x07", 1),
            "a CBOR tag wrapping a field is malformed",
        ),
        cbor(
            "undefined_signature",
            bytes([0xAA]) + b"".join(
                cbor2.dumps(key)
                + (b"\xf7" if key == 9 else cbor2.dumps(structure[key],
                                                        canonical=True))
                for key in sorted(structure)
            ),
            "undefined is not a second spelling of null",
        ),
        cbor(
            "invalid_utf8_text",
            raw.replace(b"\x6bHello, Bob!", b"\x62\xff\xfe", 1),
            "CBOR text must be valid UTF-8",
        ),
        cbor(
            "cbor_nesting_deeper_than_64",
            b"\x81" * 65 + b"\x01",
            "CBOR nesting deeper than 64 levels is malformed",
        ),
        cbor(
            "coerced_ttl_text",
            mutated(6, "5"),
            "ttl is a CBOR integer, never coerced from text",
        ),
        cbor(
            "coerced_ttl_float",
            mutated(6, 5.0),
            "ttl is a CBOR integer, never coerced from a float",
        ),
        cbor(
            "coerced_ttl_boolean",
            mutated(6, True),
            "ttl is a CBOR integer, never coerced from a boolean",
        ),
        cbor(
            "ttl_outside_signed_32_bit",
            mutated(6, 2**31),
            "ttl fits a signed 32-bit integer",
        ),
        cbor(
            "missing_signature_key",
            without(9),
            "a missing signature key is not unsigned",
        ),
        cbor(
            "unknown_packet_key",
            mutated(11, 1),
            "unknown packet keys are malformed",
        ),
        cbor(
            "missing_ttl_proof_key",
            without(10),
            "a missing ttl_proof key is malformed; there is no legacy form",
        ),
        cbor(
            "ttl_proof_mismatch",
            mutated(10, bytes(16)),
            "a ttl_proof that does not hash to the packet_id is malformed",
        ),
        cbor(
            "inflated_ttl",
            cbor2.dumps(inflated, canonical=True),
            "a captured copy cannot inflate its TTL past its proof",
        ),
        cbor(
            "ttl_proof_wrong_length",
            mutated(10, b"short"),
            "ttl_proof is exactly 16 raw bytes",
        ),
        cbor(
            "ttl_proof_wrong_type",
            mutated(10, "proof"),
            "ttl_proof is raw bytes, never text",
        ),
        json_case(
            "repeated_json_key",
            text.replace('"ttl": 5', '"ttl": 5, "ttl": 0', 1),
            "a repeated JSON object key is malformed",
        ),
        json_case(
            "repeated_nested_json_key",
            text.replace(
                '"encrypted": false',
                '"encrypted": false, "encrypted": true',
                1,
            ),
            "a repeated nested JSON object key is malformed",
        ),
        json_case(
            "nan_literal_in_json",
            text.replace('"ttl": 5', '"ttl": NaN', 1),
            "NaN is not JSON",
        ),
        json_case(
            "float_spelled_ttl_in_json",
            text.replace('"ttl": 5', '"ttl": 5.0', 1),
            "ttl is a JSON integer, never a float spelling",
        ),
        json_case(
            "noncanonical_base64_signature",
            text.replace(signature, signature + "=", 1),
            "base64 fields use the canonical spelling only",
        ),
        json_case(
            "empty_string_signature",
            text.replace(f'"{signature}"', '""', 1),
            "an empty signature string is not null",
        ),
        json_case(
            "unknown_json_field",
            text.replace('"version": 1}', '"version": 1, "extra": 1}', 1),
            "unknown JSON packet fields are malformed",
        ),
        json_case(
            "missing_json_signature",
            text.replace(f'"signature": "{signature}", ', "", 1),
            "a missing JSON signature field is not unsigned",
        ),
        json_case(
            "missing_json_ttl_proof",
            text.replace(f'"ttl_proof": "{ttl_proof_b64}", ', "", 1),
            "a missing JSON ttl_proof field is malformed; no legacy form",
        ),
        json_case(
            "noncanonical_base64_ttl_proof",
            text.replace(ttl_proof_b64, ttl_proof_b64 + "=", 1),
            "ttl_proof uses the canonical base64 spelling only",
        ),
    ]


def main() -> None:
    alice = make_identity(ALICE_SIGN_SEED, ALICE_ENC_SEED, "Alice")
    bob = make_identity(BOB_SIGN_SEED, BOB_ENC_SEED, "Bob")

    vectors: dict = {
        "version": 1,
        "generator": "android/scripts/gen_vectors.py (rmp v0.8)",
        "keys": {
            "alice_signing_pubkey_hex": alice.public_key_bytes.hex(),
            "alice_encryption_pubkey_hex": alice.encryption_public_key_bytes.hex(),
            "alice_node_id": alice.node_id,
            "bob_signing_pubkey_hex": bob.public_key_bytes.hex(),
            "bob_encryption_pubkey_hex": bob.encryption_public_key_bytes.hex(),
            "bob_node_id": bob.node_id,
        },
        # Alice's identity file, exactly as Identity.save() writes it
        # (two PKCS#8 PEM blocks). The Kotlin test loads it and checks
        # the node_id matches — a cross-language identity check.
        "identity_pem_alice": b"".join(
            key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            for key in (alice.signing_key, alice.encryption_key)
        ).decode("ascii"),
        "packets": [],
        "fragments": {},
        "acks": [],
        "beacons": [],
        "rotations": [],
        "revocations": [],
        "route_updates": [],
        "negative_cases": [],
    }

    packets = vectors["packets"]

    # -- TEXT, plain, short -------------------------------------------------
    packets.append(
        packet_vector(
            "text_plain_short",
            build_packet(
                alice, PacketType.TEXT, bob.node_id,
                {"encrypted": False, "text": "Hello, Bob!"},
                seed=bytes.fromhex("aa" * 16), timestamp=FIXED_TS,
            ),
        )
    )

    # -- TEXT, plain, short, one relay hop later (TTL 4) ------------------
    # The same packet as text_plain_short after one relay: same seed,
    # same signed commitment and signature, TTL 4 and the proof
    # advanced by one chain step. Pins the relay form in the vectors.
    packets.append(
        packet_vector(
            "text_plain_short_ttl4",
            build_packet(
                alice, PacketType.TEXT, bob.node_id,
                {"encrypted": False, "text": "Hello, Bob!"},
                seed=bytes.fromhex("aa" * 16), timestamp=FIXED_TS, ttl=4,
            ),
        )
    )

    # -- TEXT, plain, non-ASCII (exercises ensure_ascii in signatures) -----
    packets.append(
        packet_vector(
            "text_plain_unicode",
            build_packet(
                alice, PacketType.TEXT, bob.node_id,
                {"encrypted": False, "text": "Olá, mundo! 🎉 Café na praia?"},
                seed=bytes.fromhex("ab" * 16), timestamp=FIXED_TS_MICROS,
            ),
        )
    )

    # -- TEXT, encrypted (deterministic envelope) ---------------------------
    envelope = deterministic_envelope(
        bob.encryption_public_key_bytes, "Secret for Bob only.".encode("utf-8")
    )
    packets.append(
        packet_vector(
            "text_encrypted",
            build_packet(
                alice, PacketType.TEXT, bob.node_id,
                {
                    "encrypted": True,
                    "ephemeral_pubkey": b64(envelope["ephemeral_pubkey"]),
                    "nonce": b64(envelope["nonce"]),
                    "ciphertext": b64(envelope["ciphertext"]),
                },
                seed=bytes.fromhex("ac" * 16), timestamp=FIXED_TS,
            ),
        )
    )

    # -- LOCATION (floats in the payload and in the signature) --------------
    packets.append(
        packet_vector(
            "location",
            build_packet(
                alice, PacketType.LOCATION, bob.node_id,
                {"latitude": -15.7801, "longitude": -47.9292, "note": "Goiânia"},
                seed=bytes.fromhex("ad" * 16), timestamp=FIXED_TS,
            ),
        )
    )

    # -- SOS with location (broadcast) --------------------------------------
    packets.append(
        packet_vector(
            "sos_with_location",
            build_packet(
                alice, PacketType.SOS, "*",
                {"text": "Help! Flood at the bridge.", "latitude": -15.7801, "longitude": -47.9292},
                seed=bytes.fromhex("ae" * 16), timestamp=FIXED_TS,
            ),
        )
    )

    # -- SOS without location (broadcast, plain string payload) -------------
    packets.append(
        packet_vector(
            "sos_plain",
            build_packet(
                alice, PacketType.SOS, "*",
                {"text": "SOS!"},
                seed=bytes.fromhex("af" * 16), timestamp=FIXED_TS_MICROS,
            ),
        )
    )

    # -- BROADCAST (official announcement) ----------------------------------
    packets.append(
        packet_vector(
            "broadcast_official",
            build_packet(
                alice, PacketType.BROADCAST, "*",
                {"text": "Shelter open at the school.", "category": "alert", "official": True},
                seed=bytes.fromhex("b0" * 16), timestamp=FIXED_TS,
            ),
        )
    )

    # -- PAYMENT_INTENT (nested dict, int + float + null-free payload) ------
    intent = PaymentIntent(
        intent_id="intent-0001",
        payer=alice.node_id,
        payee=bob.node_id,
        amount=1500,  # cents: R$ 15.00
        currency="BRL",
        memo="bread and milk — pão 🍞",
        created_at=CREATED_AT,
        expires_at=EXPIRES_AT,
    )
    intent.sign(alice)
    payment_packet = intent.to_packet(alice)
    payment_packet.packet_id, payment_packet.ttl_proof = chain_from_seed(
        bytes.fromhex("b1" * 16), payment_packet.ttl
    )
    payment_packet.timestamp = FIXED_TS
    payment_packet.sign(alice.sign)
    packets.append(packet_vector("payment_intent", payment_packet))

    # -- ACK packet (dict-as-is payload) ------------------------------------
    packets.append(
        packet_vector(
            "ack_packet",
            build_packet(
                bob, PacketType.ACK, alice.node_id,
                {"received": True, "packet_id": packets[0]["packet_id"]},
                seed=bytes.fromhex("b2" * 16), timestamp=FIXED_TS,
            ),
        )
    )

    # -- Fragments: the 500-char text packet, split for Bob -----------------
    long_packet = build_packet(
        alice, PacketType.TEXT, bob.node_id,
        {"encrypted": False, "text": TEXT_500},
        seed=bytes.fromhex("c0" * 16), timestamp=FIXED_TS,
    )
    long_cbor = long_packet.to_cbor()
    # Fragment versioning (v0.8): the vectors carry the packet's TTL
    # (5, as created) in every fragment, like a real originator.
    frags = fragment_bytes(
        long_cbor, long_packet.packet_id,
        destination=bob.node_id, ttl=long_packet.ttl,
    )
    from rmp.fragment import decode_fragment

    vectors["fragments"] = {
        "packet_name": "text_long_500",
        "packet_id": long_packet.packet_id,
        "ttl": long_packet.ttl,
        "ttl_proof_hex": long_packet.ttl_proof.hex(),
        "destination": bob.node_id,
        "cbor_hex": long_cbor.hex(),
        "cbor_len": len(long_cbor),
        "packet_json": long_packet.to_bytes().decode("utf-8"),
        "canonical_signing_bytes": canonical_bytes(
            long_packet.fields_for_signing()
        ).decode("utf-8"),
        "fragments": [
            {
                "hex": frag.hex(),
                "index": decode_fragment(frag).index,
                "total": decode_fragment(frag).total,
                "destination": decode_fragment(frag).destination,
                "ttl": decode_fragment(frag).ttl,
            }
            for frag in frags
        ],
    }
    packets.append(packet_vector("text_long_500", long_packet))

    # -- ACKs for the fragmented packet (signed by Bob, the destination) --
    total = len(frags)
    full_ack = Ack(long_packet.packet_id, total, frozenset(range(total))).sign(
        bob.sign, bob.public_key_bytes
    )
    partial_ack = Ack(long_packet.packet_id, total, frozenset({0, 2, 5})).sign(
        bob.sign, bob.public_key_bytes
    )
    vectors["acks"] = [
        {
            "name": "ack_full",
            "hex": encode_ack(full_ack).hex(),
            "packet_id": full_ack.packet_id,
            "total": full_ack.total,
            "received": sorted(full_ack.received),
            "ttl": full_ack.ttl,
            "bitmap_hex": full_ack.bitmap().hex(),
            "signer_pubkey_hex": full_ack.signer_pubkey.hex(),
            "signature_hex": full_ack.signature.hex(),
            "signing_bytes_hex": full_ack.signing_bytes().hex(),
            "destination_node_id": bob.node_id,
        },
        {
            "name": "ack_partial",
            "hex": encode_ack(partial_ack).hex(),
            "packet_id": partial_ack.packet_id,
            "total": partial_ack.total,
            "received": sorted(partial_ack.received),
            "ttl": partial_ack.ttl,
            "bitmap_hex": partial_ack.bitmap().hex(),
            "signer_pubkey_hex": partial_ack.signer_pubkey.hex(),
            "signature_hex": partial_ack.signature.hex(),
            "signing_bytes_hex": partial_ack.signing_bytes().hex(),
            "destination_node_id": bob.node_id,
        },
    ]

    # -- Beacons from Alice (counters 1 and 2) -------------------------------
    for counter in (1, 2):
        beacon = Beacon.create(
            alice, counter, timestamp_us=BEACON_TS_US + (counter - 1) * 30_000_000
        )
        vectors["beacons"].append(
            {
                "name": f"beacon_alice_{counter}",
                "hex": beacon.to_bytes().hex(),
                "node_id": beacon.node_id,
                "signing_pubkey_hex": beacon.signing_pubkey.hex(),
                "encryption_pubkey_hex": beacon.encryption_pubkey.hex(),
                "counter": beacon.counter,
                "timestamp_us": beacon.timestamp_us,
                "name_field": beacon.name,
                "signature_hex": beacon.signature.hex(),
                "signing_bytes_hex": beacon.signing_bytes().hex(),
            }
        )

    # -- Rotation: Alice rotates to a new identity (fixed seeds) --------
    alice2 = make_identity(bytes.fromhex("66" * 32), bytes.fromhex("77" * 32), "Alice (rotated)")
    rotation = RotationAnnouncement.create(alice, alice2, timestamp_us=BEACON_TS_US)
    vectors["rotations"] = [
        {
            "name": "rotation_alice",
            "hex": rotation.to_bytes().hex(),
            "old_node_id": rotation.old_node_id,
            "new_node_id": rotation.new_node_id,
            "old_pubkey_hex": rotation.old_pubkey.hex(),
            "new_pubkey_hex": rotation.new_pubkey.hex(),
            "new_enc_pubkey_hex": rotation.new_enc_pubkey.hex(),
            "timestamp_us": rotation.timestamp_us,
            "ttl": rotation.ttl,
            "signature_hex": rotation.signature.hex(),
            "signing_bytes_hex": rotation.signing_bytes().hex(),
        }
    ]

    # -- Revocations: Alice self-revokes; Bob (official) revokes Alice --
    self_rev = Revocation.create(
        alice, alice.public_key_bytes, "compromised", timestamp_us=BEACON_TS_US
    )
    official_rev = Revocation.create(
        bob, alice.public_key_bytes, "abuse", timestamp_us=BEACON_TS_US
    )
    vectors["revocations"] = [
        {
            "name": "revocation_self",
            "hex": self_rev.to_bytes().hex(),
            "node_id": self_rev.node_id,
            "pubkey_hex": self_rev.pubkey.hex(),
            "revoker_pubkey_hex": self_rev.revoker_pubkey.hex(),
            "reason": self_rev.reason,
            "timestamp_us": self_rev.timestamp_us,
            "ttl": self_rev.ttl,
            "signature_hex": self_rev.signature.hex(),
            "signing_bytes_hex": self_rev.signing_bytes().hex(),
        },
        {
            "name": "revocation_official",
            "hex": official_rev.to_bytes().hex(),
            "node_id": official_rev.node_id,
            "pubkey_hex": official_rev.pubkey.hex(),
            "revoker_pubkey_hex": official_rev.revoker_pubkey.hex(),
            "reason": official_rev.reason,
            "timestamp_us": official_rev.timestamp_us,
            "ttl": official_rev.ttl,
            "signature_hex": official_rev.signature.hex(),
            "signing_bytes_hex": official_rev.signing_bytes().hex(),
            "official_pubkey_hex": bob.public_key_bytes.hex(),
        },
    ]

    # -- Route updates (v0.7): Alice advertises Bob and Carol, then
    # retracts Carol. Fixed keys, so the frames are deterministic. --
    carol = make_identity(bytes.fromhex("88" * 32), bytes.fromhex("99" * 32), "Carol")
    update_two = RouteUpdate(
        signer_pubkey=alice.public_key_bytes,
        entries=((bob.node_id, 0, 1), (carol.node_id, 256, 2)),
    ).sign(alice.sign, alice.public_key_bytes)
    update_retract = RouteUpdate(
        signer_pubkey=alice.public_key_bytes,
        entries=((carol.node_id, 65535, 2),),
    ).sign(alice.sign, alice.public_key_bytes)
    vectors["route_updates"] = [
        {
            "name": "route_update_alice_two_entries",
            "hex": encode_route_update(update_two).hex(),
            "cbor_len": len(encode_route_update(update_two)),
            "signer_pubkey_hex": update_two.signer_pubkey.hex(),
            "entries": [
                {"destination": dest, "metric": metric, "seqno": seqno}
                for dest, metric, seqno in update_two.entries
            ],
            "signature_hex": update_two.signature.hex(),
            "signing_bytes_hex": update_two.signing_bytes().hex(),
            "signer_node_id": alice.node_id,
        },
        {
            "name": "route_update_alice_retraction",
            "hex": encode_route_update(update_retract).hex(),
            "cbor_len": len(encode_route_update(update_retract)),
            "signer_pubkey_hex": update_retract.signer_pubkey.hex(),
            "entries": [
                {"destination": dest, "metric": metric, "seqno": seqno}
                for dest, metric, seqno in update_retract.entries
            ],
            "signature_hex": update_retract.signature.hex(),
            "signing_bytes_hex": update_retract.signing_bytes().hex(),
            "signer_node_id": alice.node_id,
        },
    ]

    vectors["negative_cases"] = negative_cases(packets[0], packets[1])

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(vectors, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT_PATH} ({OUT_PATH.stat().st_size} bytes)")
    print(f"  packets: {len(packets)}, fragments: {len(frags)}, acks: 2, beacons: 2, rotations: 1, revocations: 2, route_updates: 2, negative_cases: {len(vectors['negative_cases'])}")
    print(f"  long packet CBOR: {len(long_cbor)} bytes -> {len(frags)} fragments")
    print(f"  rotation frame: {len(rotation.to_bytes())} bytes, self-revocation: {len(self_rev.to_bytes())} bytes")
    print(f"  route update (2 entries): {len(encode_route_update(update_two))} bytes, retraction: {len(encode_route_update(update_retract))} bytes")


if __name__ == "__main__":
    main()
