// Conformance-vector suite for the third (JavaScript) implementation.
//
// Consumes the same vectors.json as the Python suite
// (tests/test_vectors.py) and the Kotlin VectorsTest: every vector
// must decode, verify and re-encode byte-identically here too. The
// negative cases at the end pin the SPEC 2.2 malformed-frame rules
// this implementation claims to enforce.
//
// Run: node impl-js/test.mjs   (exit code 0 = all checks passed)

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CborFloat,
  Malformed,
  Packet,
  FragmentReassembler,
  decodeAck,
  decodeBeacon,
  decodeCbor,
  decodeFragment,
  decodeRevocation,
  decodeRotation,
  decodeRouteUpdate,
  encodeAck,
  encodeBeacon,
  encodeCbor,
  encodeCborEntriesUnsorted,
  encodeFragment,
  encodeRevocation,
  encodeRotation,
  encodeRouteUpdate,
  canonicalJson,
  isoToMicros,
  microsToIso,
  nodeIdFromPublicKey,
} from "./rmp.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  readFileSync(
    join(here, "..", "android", "core", "src", "test", "resources", "vectors.json"),
    "utf8",
  ),
);

let checks = 0;
function check(name, fn) {
  fn();
  checks++;
  console.log(`ok ${checks} - ${name}`);
}

// Deep equality that sees through CborFloat wrappers.
function unwrap(value) {
  if (value instanceof CborFloat) return value.value;
  if (Array.isArray(value)) return value.map(unwrap);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = unwrap(v);
    return out;
  }
  return value;
}

check("vectors file shape", () => {
  assert.equal(vectors.version, 1);
  assert.equal(vectors.packets.length, 10);
  assert.equal(vectors.acks.length, 2);
  assert.equal(vectors.beacons.length, 2);
  assert.equal(vectors.rotations.length, 1);
  assert.equal(vectors.revocations.length, 2);
  assert.equal(vectors.route_updates.length, 2);
  assert.equal(vectors.negative_cases.length, 21);
});

check("vector keys derive the vector node ids", () => {
  for (const who of ["alice", "bob"]) {
    const pubkey = Buffer.from(vectors.keys[`${who}_signing_pubkey_hex`], "hex");
    assert.equal(nodeIdFromPublicKey(pubkey), vectors.keys[`${who}_node_id`]);
  }
});

for (const vector of vectors.packets) {
  check(`packet ${vector.name} decodes, verifies, re-encodes identically`, () => {
    const cbor = Buffer.from(vector.cbor_hex, "hex");
    const packet = Packet.fromBytes(cbor);
    assert.equal(packet.type, vector.type);
    assert.equal(packet.packet_id, vector.packet_id);
    assert.equal(packet.origin, vector.origin);
    assert.equal(packet.origin_pubkey.toString("base64"), vector.origin_pubkey_b64);
    assert.equal(packet.destination, vector.destination);
    assert.equal(packet.ttl, vector.ttl);
    assert.equal(packet.timestamp, vector.timestamp);
    assert.deepEqual(unwrap(packet.payload), vector.payload);
    assert.equal(packet.signature.toString("hex"), vector.signature_hex);
    assert.equal(packet.verify(), true);
    assert.equal(packet.signingBytes().toString("utf8"), vector.canonical_signing_bytes);
    assert.deepEqual(packet.toCbor(), cbor);
    assert.equal(packet.toJson(), vector.json);
    const fromJson = Packet.fromBytes(Buffer.from(vector.json, "utf8"));
    assert.deepEqual(fromJson.toCbor(), cbor);
    assert.equal(fromJson.verify(), true);
  });
}

check("tampered packet signature does not verify", () => {
  const packet = Packet.fromBytes(Buffer.from(vectors.packets[0].cbor_hex, "hex"));
  packet.signature = Buffer.from(packet.signature);
  packet.signature[0] ^= 0x01;
  assert.equal(packet.verify(), false);
});

check("fragments reassemble out of order to the pinned packet", () => {
  const { fragments } = vectors;
  const reassembler = new FragmentReassembler();
  let reassembled = null;
  for (const entry of [...fragments.fragments].reverse()) {
    const raw = Buffer.from(entry.hex, "hex");
    const fragment = decodeFragment(raw);
    assert.equal(fragment.index, entry.index);
    assert.equal(fragment.total, entry.total);
    assert.equal(fragment.destination, entry.destination);
    assert.equal(fragment.ttl, entry.ttl);
    assert.deepEqual(encodeFragment(fragment), raw);
    const result = reassembler.add(raw);
    if (result !== null) reassembled = result;
  }
  assert.ok(reassembled);
  assert.equal(reassembled.toString("hex"), fragments.cbor_hex);
  assert.equal(reassembled.length, fragments.cbor_len);
  const packet = Packet.fromBytes(reassembled);
  assert.equal(packet.packet_id, fragments.packet_id);
  assert.equal(packet.verify(), true);
});

for (const vector of vectors.acks) {
  check(`ack ${vector.name} decodes, verifies for destination only, re-encodes`, () => {
    const raw = Buffer.from(vector.hex, "hex");
    const ack = decodeAck(raw);
    assert.equal(ack.packet_id, vector.packet_id);
    assert.equal(ack.total, vector.total);
    assert.deepEqual(ack.received, vector.received);
    assert.equal(ack.ttl, vector.ttl);
    assert.equal(ack.bitmap.toString("hex"), vector.bitmap_hex);
    assert.equal(ack.signer_pubkey.toString("hex"), vector.signer_pubkey_hex);
    assert.equal(ack.signature.toString("hex"), vector.signature_hex);
    assert.equal(ack.signingBytes().toString("hex"), vector.signing_bytes_hex);
    assert.equal(ack.verify(vector.destination_node_id), true);
    assert.equal(ack.verify(vectors.keys.alice_node_id), false);
    assert.deepEqual(encodeAck(ack), raw);
  });
}

for (const vector of vectors.beacons) {
  check(`beacon ${vector.name} decodes, verifies, re-encodes`, () => {
    const raw = Buffer.from(vector.hex, "hex");
    const beacon = decodeBeacon(raw);
    assert.equal(beacon.node_id, vector.node_id);
    assert.equal(beacon.signing_pubkey.toString("hex"), vector.signing_pubkey_hex);
    assert.equal(beacon.encryption_pubkey.toString("hex"), vector.encryption_pubkey_hex);
    assert.equal(beacon.counter, vector.counter);
    assert.equal(beacon.timestamp_us, vector.timestamp_us);
    assert.equal(beacon.name, vector.name_field);
    assert.equal(beacon.signature.toString("hex"), vector.signature_hex);
    assert.equal(beacon.signingBytes().toString("hex"), vector.signing_bytes_hex);
    assert.equal(beacon.verify(), true);
    assert.deepEqual(encodeBeacon(beacon), raw);
  });
}

for (const vector of vectors.rotations) {
  check(`rotation ${vector.name} decodes, verifies, re-encodes`, () => {
    const raw = Buffer.from(vector.hex, "hex");
    const rotation = decodeRotation(raw);
    assert.equal(rotation.old_node_id, vector.old_node_id);
    assert.equal(rotation.new_node_id, vector.new_node_id);
    assert.equal(rotation.old_pubkey.toString("hex"), vector.old_pubkey_hex);
    assert.equal(rotation.new_pubkey.toString("hex"), vector.new_pubkey_hex);
    assert.equal(rotation.new_enc_pubkey.toString("hex"), vector.new_enc_pubkey_hex);
    assert.equal(rotation.timestamp_us, vector.timestamp_us);
    assert.equal(rotation.ttl, vector.ttl);
    assert.equal(rotation.signature.toString("hex"), vector.signature_hex);
    assert.equal(rotation.signingBytes().toString("hex"), vector.signing_bytes_hex);
    assert.equal(rotation.verify(), true);
    assert.deepEqual(encodeRotation(rotation), raw);
  });
}

for (const vector of vectors.revocations) {
  check(`revocation ${vector.name} decodes, verifies under the right trust, re-encodes`, () => {
    const raw = Buffer.from(vector.hex, "hex");
    const revocation = decodeRevocation(raw);
    assert.equal(revocation.node_id, vector.node_id);
    assert.equal(revocation.pubkey.toString("hex"), vector.pubkey_hex);
    assert.equal(revocation.revoker_pubkey.toString("hex"), vector.revoker_pubkey_hex);
    assert.equal(revocation.reason, vector.reason);
    assert.equal(revocation.timestamp_us, vector.timestamp_us);
    assert.equal(revocation.ttl, vector.ttl);
    assert.equal(revocation.signature.toString("hex"), vector.signature_hex);
    assert.equal(revocation.signingBytes().toString("hex"), vector.signing_bytes_hex);
    if (vector.official_pubkey_hex) {
      assert.equal(revocation.verify(), false);
      assert.equal(
        revocation.verify(new Set([Buffer.from(vector.official_pubkey_hex, "hex")])),
        true,
      );
    } else {
      assert.equal(revocation.verify(), true);
    }
    assert.deepEqual(encodeRevocation(revocation), raw);
  });
}

for (const vector of vectors.route_updates) {
  check(`route update ${vector.name} decodes, verifies for signer only, re-encodes`, () => {
    const raw = Buffer.from(vector.hex, "hex");
    const update = decodeRouteUpdate(raw);
    assert.equal(raw.length, vector.cbor_len);
    assert.equal(update.signer_pubkey.toString("hex"), vector.signer_pubkey_hex);
    assert.deepEqual(update.entries, vector.entries);
    assert.equal(update.signature.toString("hex"), vector.signature_hex);
    assert.equal(update.signingBytes().toString("hex"), vector.signing_bytes_hex);
    assert.equal(update.verify(vector.signer_node_id), true);
    assert.equal(update.verify(vectors.keys.bob_node_id), false);
    assert.deepEqual(encodeRouteUpdate(update), raw);
  });
}

check("dict payload key order does not change the CBOR bytes", () => {
  const vector = vectors.packets.find((p) => p.name === "payment_intent");
  const fromCbor = Packet.fromBytes(Buffer.from(vector.cbor_hex, "hex"));
  const fromJson = Packet.fromBytes(Buffer.from(vector.json, "utf8"));
  assert.deepEqual(fromCbor.toCbor(), fromJson.toCbor());
  assert.deepEqual(fromCbor.toCbor(), Buffer.from(vector.cbor_hex, "hex"));
});

check("decoder still accepts the pre-canonical spelling", () => {
  // Re-spell the payment-intent packet with every map's entries
  // reversed: valid CBOR, non-canonical order. It must decode,
  // verify, and come out canonical.
  const vector = vectors.packets.find((p) => p.name === "payment_intent");
  const canonical = Buffer.from(vector.cbor_hex, "hex");
  const structure = decodeCbor(canonical);
  function encodeReversed(value) {
    if (value instanceof Map) {
      const entries = [...value.entries()].reverse();
      return Buffer.concat([
        Buffer.from([0xa0 | entries.length]),
        ...entries.flatMap(([k, v]) => [encodeCbor(k), encodeReversed(v)]),
      ]);
    }
    if (Array.isArray(value))
      return Buffer.concat([
        Buffer.from([0x80 | value.length]),
        ...value.map(encodeReversed),
      ]);
    return encodeCbor(value);
  }
  const legacy = encodeReversed(structure);
  assert.notDeepEqual(legacy, canonical);
  const packet = Packet.fromBytes(legacy);
  assert.equal(packet.verify(), true);
  assert.deepEqual(packet.toCbor(), canonical);
});

// --- Negative cases: SPEC 2.2 malformed frames ---------------------------

function expectMalformed(name, fn) {
  check(name, () => assert.throws(fn, Malformed));
}

const goodPacket = Buffer.from(vectors.packets[0].cbor_hex, "hex");

// The shared negative vectors: exact SPEC 2.2 malformed bytes that
// Python, Kotlin and Rust must reject too, not local mutations that
// can drift apart suite by suite.
for (const negative of vectors.negative_cases) {
  expectMalformed(`shared negative case ${negative.name} is malformed`, () => {
    const raw = negative.encoding === "cbor"
      ? Buffer.from(negative.hex, "hex")
      : Buffer.from(negative.text, "utf8");
    Packet.fromBytes(raw);
  });
}

expectMalformed("repeated CBOR map key is malformed", () => {
  // {1: 2, 1: 2} — a second spelling of the version.
  decodeCbor(Buffer.from("a201020102", "hex"));
});

expectMalformed("trailing bytes after a CBOR frame are malformed", () => {
  Packet.fromBytes(Buffer.concat([goodPacket, Buffer.from([0x00])]));
});

expectMalformed("indefinite-length map is malformed", () => {
  decodeCbor(Buffer.from("bf0102ff", "hex"));
});

expectMalformed("CBOR tag wrapping a value is malformed", () => {
  decodeCbor(Buffer.from("c101", "hex"));
});

expectMalformed("undefined is not a second spelling of null", () => {
  decodeCbor(Buffer.from("f7", "hex"));
});

expectMalformed("invalid UTF-8 text is malformed", () => {
  decodeCbor(Buffer.from("62fffe", "hex"));
});

expectMalformed("nesting deeper than 64 is malformed", () => {
  decodeCbor(Buffer.concat([Buffer.alloc(70, 0x81), Buffer.from([0x01])]));
});

expectMalformed("coerced ttl (text) in CBOR packet is malformed", () => {
  const map = decodeCbor(goodPacket);
  map.set(6, "5");
  Packet.fromBytes(encodeCbor(map));
});

expectMalformed("coerced ttl (float) in CBOR packet is malformed", () => {
  const map = decodeCbor(goodPacket);
  map.set(6, new CborFloat(5.0));
  Packet.fromBytes(encodeCbor(map));
});

expectMalformed("missing signature key is not unsigned", () => {
  const map = decodeCbor(goodPacket);
  map.delete(9);
  Packet.fromBytes(encodeCbor(map));
});

expectMalformed("repeated JSON key is malformed", () => {
  const json = vectors.packets[0].json.replace('"ttl": 5', '"ttl": 5, "ttl": 0');
  Packet.fromBytes(Buffer.from(json, "utf8"));
});

expectMalformed("NaN literal in JSON packet is malformed", () => {
  const json = vectors.packets[0].json.replace('"ttl": 5', '"ttl": NaN');
  Packet.fromBytes(Buffer.from(json, "utf8"));
});

expectMalformed("float-spelled ttl in JSON packet is malformed", () => {
  const json = vectors.packets[0].json.replace('"ttl": 5', '"ttl": 5.0');
  Packet.fromBytes(Buffer.from(json, "utf8"));
});

expectMalformed("non-canonical base64 signature in JSON is malformed", () => {
  const obj = JSON.parse(vectors.packets[0].json);
  obj.signature = obj.signature + "="; // excess padding
  Packet.fromBytes(Buffer.from(JSON.stringify(obj), "utf8"));
});

expectMalformed("empty-string signature is not null", () => {
  const obj = JSON.parse(vectors.packets[0].json);
  obj.signature = "";
  Packet.fromBytes(Buffer.from(JSON.stringify(obj), "utf8"));
});

expectMalformed("fragment with a corrupt CRC is malformed", () => {
  const raw = Buffer.from(vectors.fragments.fragments[0].hex, "hex");
  const fragment = decodeFragment(raw);
  fragment.chunk = Buffer.from(fragment.chunk);
  fragment.chunk[0] ^= 0xff;
  // Re-encode with the original CRC: encodeFragment recomputes it, so
  // craft the frame by hand with a stale CRC instead.
  const stale = encodeCborEntriesUnsorted([
    [1, "RMP-FRAG"],
    [2, Buffer.from(fragment.packet_id, "hex")],
    [3, fragment.index],
    [4, fragment.total],
    [5, fragment.chunk],
    [6, 0],
    [7, Buffer.from(fragment.destination, "hex")],
    [8, fragment.ttl],
  ]);
  decodeFragment(stale);
});

check("canonical JSON floats use the Python repr spelling", () => {
  // The signing form is Python's json spelling: exponent below 1e-4
  // and at 1e16. JS String() switches at 1e-6/1e21, which spelled
  // these differently and diverged the signing bytes.
  const cases = [
    [1e15, "1000000000000000.0"],
    [1e16, "1e+16"],
    [1.5e16, "1.5e+16"],
    [0.0001, "0.0001"],
    [0.00001, "1e-05"],
    [1.23e-5, "1.23e-05"],
    [-0.0, "-0.0"],
    [5.0, "5.0"],
    [123.45, "123.45"],
  ];
  for (const [value, spelling] of cases)
    assert.equal(canonicalJson(new CborFloat(value)), spelling);
});

check("timestamps round-trip before the epoch and pad the year", () => {
  assert.equal(microsToIso(-1), "1969-12-31T23:59:59.999999+00:00");
  assert.equal(isoToMicros("1969-12-31T23:59:59.999999+00:00"), -1);
  assert.equal(microsToIso(isoToMicros("0005-01-02T03:04:05+00:00")),
    "0005-01-02T03:04:05+00:00");
});

expectMalformed("impossible calendar date is malformed", () => {
  isoToMicros("2026-02-30T00:00:00+00:00");
});

check("reassembly caps: full table ignores strangers, expiry frees it", () => {
  let nowMs = 1_000_000;
  const reassembler = new FragmentReassembler({
    maxConcurrent: 2,
    maxTotalBytes: 10,
    timeoutMs: 60_000,
    now: () => nowMs,
  });
  const frag = (id, index, chunk) =>
    encodeFragment({
      packet_id: id.toString(16).padStart(32, "0"),
      index,
      total: 2,
      chunk: Buffer.from(chunk),
      destination: null,
      ttl: 5,
    });
  assert.equal(reassembler.add(frag(1, 0, "aaaa")), null);
  assert.equal(reassembler.add(frag(1, 0, "aaaa")), null); // duplicate
  assert.equal(reassembler.bytesHeld(), 4); // not double-counted
  assert.equal(reassembler.add(frag(2, 0, "bbbb")), null);
  // Table full: a stranger's first fragment is ignored, and the
  // partials already held are never dropped to make room.
  assert.equal(reassembler.add(frag(3, 0, "cccc")), null);
  assert.equal(reassembler.pendingCount(), 2);
  assert.equal(
    reassembler.snapshot("3".padStart(32, "0"), { total: 2, ttl: 5 }),
    null,
  );
  // Byte budget: 8 held of 10, a 4-byte chunk does not fit.
  assert.equal(reassembler.add(frag(1, 1, "dddd")), null);
  assert.equal(reassembler.bytesHeld(), 8);
  // After the timeout the stale partials expire on the next add,
  // freeing both the slots and the byte budget.
  nowMs += 60_001;
  assert.equal(reassembler.add(frag(3, 0, "cccc")), null);
  assert.equal(reassembler.pendingCount(), 1);
  assert.equal(reassembler.bytesHeld(), 4);
  assert.equal(reassembler.add(frag(3, 1, "eeee")).toString(), "cccceeee");
  assert.equal(reassembler.pendingCount(), 0);
  assert.equal(reassembler.bytesHeld(), 0);
});

console.log(`\n${checks} checks passed`);
