// Conformance-vector suite for the fourth (Rust) implementation.
//
// Consumes the same vectors.json as the Python suite
// (tests/test_vectors.py), the Kotlin VectorsTest and the JavaScript
// suite (impl-js/test.mjs): every vector must decode, verify and
// re-encode byte-identically here too. The negative cases at the end
// pin the SPEC 2.2 malformed-frame rules this implementation claims
// to enforce, mirroring impl-js/test.mjs.
//
// Run: cargo test   (in impl-rs/)

use std::path::PathBuf;
use std::sync::OnceLock;

use rmp_wire::*;
use serde_json::Value as Json;

fn vectors() -> &'static Json {
    static VECTORS: OnceLock<Json> = OnceLock::new();
    VECTORS.get_or_init(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../android/core/src/test/resources/vectors.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        serde_json::from_str(&text).expect("vectors.json parses")
    })
}

fn hex(text: &Json) -> Vec<u8> {
    from_hex(text.as_str().unwrap(), "vector hex").unwrap()
}

fn str_field<'a>(vector: &'a Json, key: &str) -> &'a str {
    vector[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

/// Deep equality between a wire value and the vector's JSON spelling,
/// keeping Int and Float apart.
fn assert_value_matches_json(value: &Value, json: &Json, what: &str) {
    match (value, json) {
        (Value::Null, Json::Null) => {}
        (Value::Bool(a), Json::Bool(b)) => assert_eq!(a, b, "{what}"),
        (Value::Int(a), Json::Number(b)) => {
            assert_eq!(
                *a,
                b.as_i64().expect("vector int fits i64") as i128,
                "{what}"
            )
        }
        (Value::Float(a), Json::Number(b)) => {
            assert_eq!(*a, b.as_f64().unwrap(), "{what}")
        }
        (Value::Text(a), Json::String(b)) => assert_eq!(a, b, "{what}"),
        (Value::Array(a), Json::Array(b)) => {
            assert_eq!(a.len(), b.len(), "{what}");
            for (item, expected) in a.iter().zip(b) {
                assert_value_matches_json(item, expected, what);
            }
        }
        (Value::Map(a), Json::Object(b)) => {
            assert_eq!(a.len(), b.len(), "{what}");
            for (key, expected) in b {
                let actual = value
                    .get_text_key(key)
                    .unwrap_or_else(|| panic!("{what}: missing key {key}"));
                assert_value_matches_json(actual, expected, what);
            }
        }
        _ => panic!("{what}: {value:?} does not match {json}"),
    }
}

#[test]
fn vectors_file_shape() {
    let v = vectors();
    assert_eq!(v["version"], 1);
    assert_eq!(v["packets"].as_array().unwrap().len(), 11);
    assert_eq!(v["acks"].as_array().unwrap().len(), 2);
    assert_eq!(v["beacons"].as_array().unwrap().len(), 2);
    assert_eq!(v["rotations"].as_array().unwrap().len(), 1);
    assert_eq!(v["revocations"].as_array().unwrap().len(), 2);
    assert_eq!(v["route_updates"].as_array().unwrap().len(), 2);
    assert_eq!(v["negative_cases"].as_array().unwrap().len(), 28);
}

#[test]
fn vector_keys_derive_the_vector_node_ids() {
    let keys = &vectors()["keys"];
    for who in ["alice", "bob"] {
        let pubkey = hex(&keys[format!("{who}_signing_pubkey_hex")]);
        assert_eq!(
            node_id_from_public_key(&pubkey),
            str_field(keys, &format!("{who}_node_id"))
        );
    }
}

fn check_packet(index: usize) {
    let vector = &vectors()["packets"][index];
    let cbor = hex(&vector["cbor_hex"]);
    let json = str_field(vector, "json");

    for packet in [
        Packet::from_bytes(&cbor).unwrap(),
        Packet::from_bytes(json.as_bytes()).unwrap(),
    ] {
        assert_eq!(packet.packet_type, str_field(vector, "type"));
        assert_eq!(packet.packet_id, str_field(vector, "packet_id"));
        assert_eq!(packet.origin, str_field(vector, "origin"));
        assert_eq!(
            encode_base64(&packet.origin_pubkey),
            str_field(vector, "origin_pubkey_b64")
        );
        assert_eq!(packet.destination, str_field(vector, "destination"));
        assert_eq!(packet.ttl as i64, vector["ttl"].as_i64().unwrap());
        assert_eq!(packet.ttl_proof.len(), 16);
        assert!(packet.ttl_proof_valid());
        assert_eq!(packet.timestamp, str_field(vector, "timestamp"));
        assert_value_matches_json(&packet.payload, &vector["payload"], "payload");
        assert_eq!(
            to_hex(packet.signature.as_ref().unwrap()),
            str_field(vector, "signature_hex")
        );
        assert_eq!(
            packet.signing_bytes().unwrap(),
            str_field(vector, "canonical_signing_bytes").as_bytes()
        );
        assert!(packet.verify());
        assert_eq!(packet.to_cbor().unwrap(), cbor);
        assert_eq!(packet.to_json().unwrap(), json);
    }
}

macro_rules! packet_tests {
    ($($name:ident => $index:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                check_packet($index);
            }
        )*
    };
}

packet_tests! {
    packet_0_text_plain_short => 0,
    packet_1_text_plain_unicode => 1,
    packet_2_text_encrypted => 2,
    packet_3_location => 3,
    packet_4_sos_with_location => 4,
    packet_5_sos_plain => 5,
    packet_6_broadcast_official => 6,
    packet_7_payment_intent => 7,
    packet_8_ack_packet => 8,
    packet_9_text_long_500 => 9,
}

#[test]
fn tampered_packet_signature_does_not_verify() {
    let mut packet = Packet::from_bytes(&hex(&vectors()["packets"][0]["cbor_hex"])).unwrap();
    packet.signature.as_mut().unwrap()[0] ^= 0x01;
    assert!(!packet.verify());
}

#[test]
fn fragments_reassemble_out_of_order_to_the_pinned_packet() {
    let fragments = &vectors()["fragments"];
    let entries = fragments["fragments"].as_array().unwrap();
    let mut reassembler = FragmentReassembler::new();
    let mut reassembled = None;
    for entry in entries.iter().rev() {
        let raw = hex(&entry["hex"]);
        let fragment = decode_fragment(&raw).unwrap();
        assert_eq!(fragment.index, entry["index"].as_i64().unwrap() as i128);
        assert_eq!(fragment.total, entry["total"].as_i64().unwrap() as i128);
        assert_eq!(
            fragment.destination.as_deref(),
            Some(str_field(entry, "destination"))
        );
        assert_eq!(fragment.ttl, Some(entry["ttl"].as_i64().unwrap() as i32));
        assert_eq!(encode_fragment(&fragment).unwrap(), raw);
        if let Some(result) = reassembler.add(&raw).unwrap() {
            reassembled = Some(result);
        }
    }
    let reassembled = reassembled.expect("fragments reassemble");
    assert_eq!(to_hex(&reassembled), str_field(fragments, "cbor_hex"));
    assert_eq!(
        reassembled.len() as u64,
        fragments["cbor_len"].as_u64().unwrap()
    );
    let packet = Packet::from_bytes(&reassembled).unwrap();
    assert_eq!(packet.packet_id, str_field(fragments, "packet_id"));
    assert!(packet.verify());
}

fn check_ack(index: usize) {
    let vector = &vectors()["acks"][index];
    let raw = hex(&vector["hex"]);
    let ack = decode_ack(&raw).unwrap();
    assert_eq!(ack.packet_id, str_field(vector, "packet_id"));
    assert_eq!(ack.total, vector["total"].as_i64().unwrap() as i128);
    let received: Vec<i128> = vector["received"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap() as i128)
        .collect();
    assert_eq!(ack.received, received);
    assert_eq!(ack.ttl as i64, vector["ttl"].as_i64().unwrap());
    assert_eq!(to_hex(&ack.bitmap), str_field(vector, "bitmap_hex"));
    assert_eq!(
        to_hex(&ack.signer_pubkey),
        str_field(vector, "signer_pubkey_hex")
    );
    assert_eq!(to_hex(&ack.signature), str_field(vector, "signature_hex"));
    assert_eq!(
        to_hex(&ack.signing_bytes().unwrap()),
        str_field(vector, "signing_bytes_hex")
    );
    assert!(ack.verify(str_field(vector, "destination_node_id")));
    assert!(!ack.verify(str_field(&vectors()["keys"], "alice_node_id")));
    assert_eq!(encode_ack(&ack).unwrap(), raw);
}

#[test]
fn ack_0_full_decodes_verifies_for_destination_only_reencodes() {
    check_ack(0);
}

#[test]
fn ack_1_partial_decodes_verifies_for_destination_only_reencodes() {
    check_ack(1);
}

fn check_beacon(index: usize) {
    let vector = &vectors()["beacons"][index];
    let raw = hex(&vector["hex"]);
    let beacon = decode_beacon(&raw).unwrap();
    assert_eq!(beacon.node_id, str_field(vector, "node_id"));
    assert_eq!(
        to_hex(&beacon.signing_pubkey),
        str_field(vector, "signing_pubkey_hex")
    );
    assert_eq!(
        to_hex(&beacon.encryption_pubkey),
        str_field(vector, "encryption_pubkey_hex")
    );
    assert_eq!(beacon.counter, vector["counter"].as_i64().unwrap() as i128);
    assert_eq!(
        beacon.timestamp_us,
        vector["timestamp_us"].as_i64().unwrap() as i128
    );
    assert_eq!(beacon.name, str_field(vector, "name_field"));
    assert_eq!(
        to_hex(&beacon.signature),
        str_field(vector, "signature_hex")
    );
    assert_eq!(
        to_hex(&beacon.signing_bytes().unwrap()),
        str_field(vector, "signing_bytes_hex")
    );
    assert!(beacon.verify());
    assert_eq!(encode_beacon(&beacon).unwrap(), raw);
}

#[test]
fn beacon_0_decodes_verifies_reencodes() {
    check_beacon(0);
}

#[test]
fn beacon_1_decodes_verifies_reencodes() {
    check_beacon(1);
}

#[test]
fn rotation_0_decodes_verifies_reencodes() {
    let vector = &vectors()["rotations"][0];
    let raw = hex(&vector["hex"]);
    let rotation = decode_rotation(&raw).unwrap();
    assert_eq!(rotation.old_node_id, str_field(vector, "old_node_id"));
    assert_eq!(rotation.new_node_id, str_field(vector, "new_node_id"));
    assert_eq!(
        to_hex(&rotation.old_pubkey),
        str_field(vector, "old_pubkey_hex")
    );
    assert_eq!(
        to_hex(&rotation.new_pubkey),
        str_field(vector, "new_pubkey_hex")
    );
    assert_eq!(
        to_hex(&rotation.new_enc_pubkey),
        str_field(vector, "new_enc_pubkey_hex")
    );
    assert_eq!(
        rotation.timestamp_us,
        vector["timestamp_us"].as_i64().unwrap() as i128
    );
    assert_eq!(rotation.ttl as i64, vector["ttl"].as_i64().unwrap());
    assert_eq!(
        to_hex(&rotation.signature),
        str_field(vector, "signature_hex")
    );
    assert_eq!(
        to_hex(&rotation.signing_bytes().unwrap()),
        str_field(vector, "signing_bytes_hex")
    );
    assert!(rotation.verify());
    assert_eq!(encode_rotation(&rotation).unwrap(), raw);
}

fn check_revocation(index: usize) {
    let vector = &vectors()["revocations"][index];
    let raw = hex(&vector["hex"]);
    let revocation = decode_revocation(&raw).unwrap();
    assert_eq!(revocation.node_id, str_field(vector, "node_id"));
    assert_eq!(to_hex(&revocation.pubkey), str_field(vector, "pubkey_hex"));
    assert_eq!(
        to_hex(&revocation.revoker_pubkey),
        str_field(vector, "revoker_pubkey_hex")
    );
    assert_eq!(revocation.reason, str_field(vector, "reason"));
    assert_eq!(
        revocation.timestamp_us,
        vector["timestamp_us"].as_i64().unwrap() as i128
    );
    assert_eq!(revocation.ttl as i64, vector["ttl"].as_i64().unwrap());
    assert_eq!(
        to_hex(&revocation.signature),
        str_field(vector, "signature_hex")
    );
    assert_eq!(
        to_hex(&revocation.signing_bytes().unwrap()),
        str_field(vector, "signing_bytes_hex")
    );
    if let Some(official) = vector.get("official_pubkey_hex") {
        assert!(!revocation.verify(&[]));
        let official = hex(official);
        assert!(revocation.verify(&[official.as_slice()]));
        // A different trusted key does not authorize it either.
        let alice = hex(&vectors()["keys"]["alice_signing_pubkey_hex"]);
        assert!(!revocation.verify(&[alice.as_slice()]));
    } else {
        assert!(revocation.verify(&[]));
    }
    assert_eq!(encode_revocation(&revocation).unwrap(), raw);
}

#[test]
fn revocation_0_self_decodes_verifies_reencodes() {
    check_revocation(0);
}

#[test]
fn revocation_1_official_decodes_verifies_under_right_trust_reencodes() {
    check_revocation(1);
}

fn check_route_update(index: usize) {
    let vector = &vectors()["route_updates"][index];
    let raw = hex(&vector["hex"]);
    let update = decode_route_update(&raw).unwrap();
    assert_eq!(raw.len() as u64, vector["cbor_len"].as_u64().unwrap());
    assert_eq!(
        to_hex(&update.signer_pubkey),
        str_field(vector, "signer_pubkey_hex")
    );
    let entries = vector["entries"].as_array().unwrap();
    assert_eq!(update.entries.len(), entries.len());
    for (entry, expected) in update.entries.iter().zip(entries) {
        assert_eq!(entry.destination, str_field(expected, "destination"));
        assert_eq!(entry.metric, expected["metric"].as_i64().unwrap() as i128);
        assert_eq!(entry.seqno, expected["seqno"].as_i64().unwrap() as i128);
    }
    assert_eq!(
        to_hex(&update.signature),
        str_field(vector, "signature_hex")
    );
    assert_eq!(
        to_hex(&update.signing_bytes().unwrap()),
        str_field(vector, "signing_bytes_hex")
    );
    assert!(update.verify(str_field(vector, "signer_node_id")));
    assert!(!update.verify(str_field(&vectors()["keys"], "bob_node_id")));
    assert_eq!(encode_route_update(&update).unwrap(), raw);
}

#[test]
fn route_update_0_decodes_verifies_for_signer_only_reencodes() {
    check_route_update(0);
}

#[test]
fn route_update_1_retraction_decodes_verifies_for_signer_only_reencodes() {
    check_route_update(1);
}

#[test]
fn dict_payload_key_order_does_not_change_the_cbor_bytes() {
    let vector = vectors()["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "payment_intent")
        .unwrap();
    let from_cbor = Packet::from_bytes(&hex(&vector["cbor_hex"])).unwrap();
    let from_json = Packet::from_bytes(str_field(vector, "json").as_bytes()).unwrap();
    assert_eq!(from_cbor.to_cbor().unwrap(), from_json.to_cbor().unwrap());
    assert_eq!(from_cbor.to_cbor().unwrap(), hex(&vector["cbor_hex"]));
}

#[test]
fn decoder_still_accepts_the_pre_canonical_spelling() {
    // Re-spell the payment-intent packet with every map's entries
    // reversed: valid CBOR, non-canonical order. It must decode,
    // verify, and come out canonical.
    let vector = vectors()["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "payment_intent")
        .unwrap();
    let canonical = hex(&vector["cbor_hex"]);
    fn encode_reversed(value: &Value) -> Vec<u8> {
        match value {
            Value::Map(entries) => {
                assert!(entries.len() < 24);
                let mut out = vec![0xa0 | entries.len() as u8];
                for (k, v) in entries.iter().rev() {
                    out.extend(encode_cbor(k).unwrap());
                    out.extend(encode_reversed(v));
                }
                out
            }
            Value::Array(items) => {
                assert!(items.len() < 24);
                let mut out = vec![0x80 | items.len() as u8];
                for item in items {
                    out.extend(encode_reversed(item));
                }
                out
            }
            other => encode_cbor(other).unwrap(),
        }
    }
    let legacy = encode_reversed(&decode_cbor(&canonical).unwrap());
    assert_ne!(legacy, canonical);
    let packet = Packet::from_bytes(&legacy).unwrap();
    assert!(packet.verify());
    assert_eq!(packet.to_cbor().unwrap(), canonical);
}

// --- Negative cases: SPEC 2.2 malformed frames ---------------------------

fn good_packet_cbor() -> Vec<u8> {
    hex(&vectors()["packets"][0]["cbor_hex"])
}

fn good_packet_json() -> String {
    str_field(&vectors()["packets"][0], "json").to_string()
}

/// Decode the good packet's CBOR map, mutate it, re-encode.
fn mutated_packet(mutate: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let mut entries = match decode_cbor(&good_packet_cbor()).unwrap() {
        Value::Map(entries) => entries,
        _ => unreachable!(),
    };
    mutate(&mut entries);
    encode_cbor(&Value::Map(entries)).unwrap()
}

fn set_key(entries: &mut Vec<(Value, Value)>, key: i128, value: Value) {
    for (k, v) in entries.iter_mut() {
        if *k == Value::Int(key) {
            *v = value;
            return;
        }
    }
    entries.push((Value::Int(key), value));
}

#[test]
fn repeated_cbor_map_key_is_malformed() {
    // {1: 2, 1: 2} — a second spelling of the version.
    assert!(decode_cbor(&from_hex("a201020102", "x").unwrap()).is_err());
}

#[test]
fn trailing_bytes_after_a_cbor_frame_are_malformed() {
    let mut buf = good_packet_cbor();
    buf.push(0x00);
    assert!(Packet::from_bytes(&buf).is_err());
}

#[test]
fn indefinite_length_map_is_malformed() {
    assert!(decode_cbor(&from_hex("bf0102ff", "x").unwrap()).is_err());
    assert!(decode_cbor(&from_hex("9f01ff", "x").unwrap()).is_err());
    assert!(decode_cbor(&from_hex("5f4100ff", "x").unwrap()).is_err());
    assert!(decode_cbor(&from_hex("7f6161ff", "x").unwrap()).is_err());
}

#[test]
fn cbor_tag_wrapping_a_value_is_malformed() {
    assert!(decode_cbor(&from_hex("c101", "x").unwrap()).is_err());
}

#[test]
fn undefined_is_not_a_second_spelling_of_null() {
    assert!(decode_cbor(&from_hex("f7", "x").unwrap()).is_err());
    // Other simple values are malformed too.
    assert!(decode_cbor(&from_hex("f0", "x").unwrap()).is_err());
    assert!(decode_cbor(&from_hex("f820", "x").unwrap()).is_err());
}

#[test]
fn invalid_utf8_text_is_malformed() {
    assert!(decode_cbor(&from_hex("62fffe", "x").unwrap()).is_err());
}

#[test]
fn nesting_deeper_than_64_is_malformed() {
    let mut buf = vec![0x81u8; 70];
    buf.push(0x01);
    assert!(decode_cbor(&buf).is_err());
    let json = format!("{}{}", "[".repeat(70), "]".repeat(70));
    assert!(parse_json_strict(&json).is_err());
}

/// The container-entry cap (SPEC 2.2), exact boundary: at most
/// 1,024 entries in total over every map and array in the frame, a
/// map entry counting once, containers in keys or values adding
/// their own, strings not entries. The largest real frame carries
/// 20 (a payment-intent packet); without the cap a ~1 MB map of
/// ~200,000 entries was materialized whole before any signature was
/// checked. The same constructed cases run in Python
/// (tests/test_cbor_entry_cap.py), JavaScript and Kotlin; decoder
/// level, because a packet-level case would be rejected for its
/// shape with or without the cap.
#[test]
fn cbor_container_entry_cap_exact_boundary() {
    const CAP: usize = 1_024; // SPEC 2.2, spelled out: the test is the oracle
    let zeros = |n: usize| Value::Array(vec![Value::Int(0); n]);
    let int_map = |n: usize| {
        Value::Map(
            (0..n)
                .map(|i| (Value::Int(i as i128), Value::Int(0)))
                .collect(),
        )
    };
    let key_container = |n: usize| {
        let mut raw = vec![0xa1u8];
        raw.extend(encode_cbor(&zeros(n)).unwrap());
        raw.push(0x00);
        raw
    };
    let at_cap = [
        encode_cbor(&zeros(CAP)).unwrap(),
        encode_cbor(&int_map(CAP)).unwrap(),
        // 2 outer + 511 + 511: the frame total, not one container.
        encode_cbor(&Value::Array(vec![zeros(511), zeros(511)])).unwrap(),
        encode_cbor(&Value::Map(vec![(Value::Int(1), zeros(CAP - 1))])).unwrap(),
        key_container(CAP - 1),
        // Strings are not entries, however long: two items here.
        encode_cbor(&Value::Array(vec![
            Value::Bytes(vec![b'x'; 100_000]),
            Value::Text("a".repeat(100_000)),
        ]))
        .unwrap(),
    ];
    for raw in &at_cap {
        assert!(decode_cbor(raw).is_ok(), "{} bytes at the cap", raw.len());
    }
    let past_cap = [
        encode_cbor(&zeros(CAP + 1)).unwrap(),
        encode_cbor(&int_map(CAP + 1)).unwrap(),
        encode_cbor(&Value::Array(vec![zeros(511), zeros(512)])).unwrap(),
        encode_cbor(&Value::Map(vec![(Value::Int(1), zeros(CAP))])).unwrap(),
        key_container(CAP),
        // No container over 100, 10,100 in total.
        encode_cbor(&Value::Array(vec![zeros(100); 100])).unwrap(),
        // A five-byte header declaring 200,000 entries, no body at
        // all: refused for the cap at the header, not entry by entry.
        {
            let mut raw = vec![0xbau8];
            raw.extend(200_000u32.to_be_bytes());
            raw
        },
    ];
    for raw in &past_cap {
        let error = decode_cbor(raw).unwrap_err().to_string();
        assert!(error.contains("1024 container entries"), "{error}");
    }
}

/// The JSON packet entry cap (SPEC 2.2), exact boundary: the same
/// 1,024 and counting as the CBOR cap -- an object member once,
/// nested containers adding their own, strings not entries however
/// structural-looking. The largest real JSON packet carries 21;
/// without the cap a ~1 MB packet of ~450,000 items was built whole
/// before any signature was checked. Wire packet only: the store
/// file parses uncapped. The same constructed cases run in Python
/// (tests/test_json_entry_cap.py), JavaScript and Kotlin.
#[test]
fn json_packet_entry_cap_exact_boundary() {
    const CAP: usize = 1_024; // SPEC 2.2, spelled out: the test is the oracle
    let zeros = |n: usize| format!("[{}]", vec!["0"; n].join(","));
    let object = |n: usize| {
        format!(
            "{{{}}}",
            (0..n)
                .map(|i| format!("\"k{i}\":0"))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    // Commas, brackets, a colon and an escaped quote, 10,000 times
    // over, all inside one string: none of it is structure.
    let junk = format!("\"{}\"", ",[{\\\"\\\\,:}]".repeat(10_000));
    let at_cap = [
        zeros(CAP),
        object(CAP),
        format!("[{},{}]", zeros(511), zeros(511)), // 2 + 511 + 511
        format!("{{\"a\":{}}}", zeros(CAP - 1)),
        format!("[{}]", vec!["[]"; CAP].join(",")),
        format!("[{junk},\"{}\"]", "a".repeat(100_000)),
    ];
    for text in &at_cap {
        assert!(
            parse_json_strict_capped(text, Some(CAP)).is_ok(),
            "{} bytes at the cap",
            text.len()
        );
    }
    let past_cap = [
        zeros(CAP + 1),
        object(CAP + 1),
        format!("[{},{}]", zeros(511), zeros(512)),
        format!("{{\"a\":{}}}", zeros(CAP)),
        format!("[{}]", vec!["[]"; CAP + 1].join(",")),
        format!("[{}]", vec![zeros(100); 100].join(",")), // 10,100 total
    ];
    for text in &past_cap {
        let error = parse_json_strict_capped(text, Some(CAP))
            .unwrap_err()
            .to_string();
        assert!(error.contains("1024 container entries"), "{error}");
    }
    // The wire door itself, and the store shape uncapped.
    let error = Packet::from_json_bytes(object(CAP + 1).as_bytes())
        .unwrap_err()
        .to_string();
    assert!(error.contains("1024 container entries"), "{error}");
    assert!(parse_json_strict(&object(5_000)).is_ok());
}

#[test]
fn coerced_ttl_text_in_cbor_packet_is_malformed() {
    let buf = mutated_packet(|entries| set_key(entries, 6, Value::text("5")));
    assert!(Packet::from_bytes(&buf).is_err());
}

#[test]
fn coerced_ttl_float_in_cbor_packet_is_malformed() {
    let buf = mutated_packet(|entries| set_key(entries, 6, Value::Float(5.0)));
    assert!(Packet::from_bytes(&buf).is_err());
}

#[test]
fn missing_signature_key_is_not_unsigned() {
    let buf = mutated_packet(|entries| entries.retain(|(k, _)| *k != Value::Int(9)));
    assert!(Packet::from_bytes(&buf).is_err());
}

#[test]
fn missing_ttl_proof_key_is_malformed() {
    // Key 10 is the TTL hash-chain proof: always present, always
    // 16 bytes. A packet without it predates authenticated TTL.
    let buf = mutated_packet(|entries| entries.retain(|(k, _)| *k != Value::Int(10)));
    assert!(Packet::from_bytes(&buf).is_err());
    let buf = mutated_packet(|entries| set_key(entries, 10, Value::Bytes(vec![0; 15])));
    assert!(Packet::from_bytes(&buf).is_err());
}

#[test]
fn unknown_and_missing_packet_keys_are_malformed() {
    let buf = mutated_packet(|entries| set_key(entries, 11, Value::Int(1)));
    assert!(Packet::from_bytes(&buf).is_err());
    let buf = mutated_packet(|entries| set_key(entries, 1, Value::Int(3)));
    assert!(Packet::from_bytes(&buf).is_err());
    let buf = mutated_packet(|entries| set_key(entries, 2, Value::Int(99)));
    assert!(Packet::from_bytes(&buf).is_err());
    // ttl must fit int32.
    let buf = mutated_packet(|entries| set_key(entries, 6, Value::Int(1 << 31)));
    assert!(Packet::from_bytes(&buf).is_err());
}

#[test]
fn repeated_json_key_is_malformed() {
    let json = good_packet_json().replace("\"ttl\": 5", "\"ttl\": 5, \"ttl\": 0");
    assert!(Packet::from_bytes(json.as_bytes()).is_err());
    // Nested in the payload too.
    let json = good_packet_json().replace(
        "\"encrypted\": false",
        "\"encrypted\": false, \"encrypted\": true",
    );
    assert!(Packet::from_bytes(json.as_bytes()).is_err());
}

#[test]
fn nan_literal_in_json_packet_is_malformed() {
    for literal in ["NaN", "Infinity", "-Infinity"] {
        let json = good_packet_json().replace("\"ttl\": 5", &format!("\"ttl\": {literal}"));
        assert!(Packet::from_bytes(json.as_bytes()).is_err(), "{literal}");
    }
}

#[test]
fn float_spelled_ttl_in_json_packet_is_malformed() {
    let json = good_packet_json().replace("\"ttl\": 5", "\"ttl\": 5.0");
    assert!(Packet::from_bytes(json.as_bytes()).is_err());
}

#[test]
fn non_canonical_base64_signature_in_json_is_malformed() {
    let mut obj: Json = serde_json::from_str(&good_packet_json()).unwrap();
    let signature = obj["signature"].as_str().unwrap().to_string();
    obj["signature"] = Json::String(format!("{signature}=")); // excess padding
    assert!(Packet::from_bytes(obj.to_string().as_bytes()).is_err());
    // Junk characters and non-zero trailing bits reject at the codec.
    assert!(decode_base64_canonical("aGVs bG8=", "x").is_err());
    assert!(decode_base64_canonical("QR==", "x").is_err());
}

#[test]
fn empty_string_signature_is_not_null() {
    let mut obj: Json = serde_json::from_str(&good_packet_json()).unwrap();
    obj["signature"] = Json::String(String::new());
    assert!(Packet::from_bytes(obj.to_string().as_bytes()).is_err());
}

#[test]
fn fragment_with_a_corrupt_crc_is_malformed() {
    let raw = hex(&vectors()["fragments"]["fragments"][0]["hex"]);
    let mut fragment = decode_fragment(&raw).unwrap();
    fragment.chunk[0] ^= 0xff;
    // Re-encode with a stale CRC: encode_fragment recomputes it, so
    // craft the frame by hand with a wrong CRC instead.
    let stale = encode_cbor_entries_unsorted(&[
        (Value::Int(1), Value::text("RMP-FRAG")),
        (
            Value::Int(2),
            Value::Bytes(from_hex(&fragment.packet_id, "x").unwrap()),
        ),
        (Value::Int(3), Value::Int(fragment.index)),
        (Value::Int(4), Value::Int(fragment.total)),
        (Value::Int(5), Value::Bytes(fragment.chunk.clone())),
        (Value::Int(6), Value::Int(0)),
        (
            Value::Int(7),
            Value::Bytes(from_hex(fragment.destination.as_ref().unwrap(), "x").unwrap()),
        ),
        (Value::Int(8), Value::Int(fragment.ttl.unwrap() as i128)),
    ])
    .unwrap();
    assert!(decode_fragment(&stale).is_err());
}

#[test]
fn fragment_null_destination_is_not_absent() {
    let raw = hex(&vectors()["fragments"]["fragments"][0]["hex"]);
    let mut entries = match decode_cbor(&raw).unwrap() {
        Value::Map(entries) => entries,
        _ => unreachable!(),
    };
    set_key(&mut entries, 7, Value::Null);
    assert!(decode_fragment(&encode_cbor(&Value::Map(entries)).unwrap()).is_err());
}

#[test]
fn coerced_ack_total_is_malformed() {
    let raw = hex(&vectors()["acks"][0]["hex"]);
    let mut entries = match decode_cbor(&raw).unwrap() {
        Value::Map(entries) => entries,
        _ => unreachable!(),
    };
    set_key(&mut entries, 3, Value::text("6"));
    assert!(decode_ack(&encode_cbor(&Value::Map(entries)).unwrap()).is_err());
}

#[test]
fn every_shared_negative_case_is_rejected() {
    // Exact SPEC 2.2 malformed bytes judged by all four suites, not
    // local mutations that can drift apart implementation by
    // implementation.
    for case in vectors()["negative_cases"].as_array().unwrap() {
        let raw = if case["encoding"] == "cbor" {
            hex(&case["hex"])
        } else {
            case["text"].as_str().unwrap().as_bytes().to_vec()
        };
        assert!(
            Packet::from_bytes(&raw).is_err(),
            "shared negative case {} must be rejected",
            case["name"].as_str().unwrap()
        );
    }
}
