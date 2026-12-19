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
  parseJsonStrict,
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
  assert.equal(vectors.packets.length, 11);
  assert.equal(vectors.acks.length, 2);
  assert.equal(vectors.beacons.length, 2);
  assert.equal(vectors.rotations.length, 1);
  assert.equal(vectors.revocations.length, 2);
  assert.equal(vectors.route_updates.length, 2);
  assert.equal(vectors.negative_cases.length, 28);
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
    assert.equal(packet.ttl_proof.length, 16);
    if (vector.ttl_proof_b64)
      assert.equal(packet.ttl_proof.toString("base64"), vector.ttl_proof_b64);
    assert.equal(packet.timestamp, vector.timestamp);
    assert.deepEqual(unwrap(packet.payload), vector.payload);
    assert.equal(packet.signature.toString("hex"), vector.signature_hex);
    assert.equal(packet.verify(), true);
    assert.equal(packet.signingBytes().toString("utf8"), vector.canonical_signing_bytes);
    assert.deepEqual(packet.toCbor(), cbor);
    assert.equal(packet.toJson(), vector.json);
    const fromJson = Packet.fromBytes(Buffer.from(vector.json, "utf8"));
    assert.deepEqual(fromJson.ttl_proof, packet.ttl_proof);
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

// The container-entry cap (SPEC 2.2), exact boundary: at most 1,024
// entries in total over every map and array in the frame, a map
// entry counting once, containers in keys or values adding their
// own, strings not entries. The largest real frame carries 20 (a
// payment-intent packet); without the cap a ~1 MB map of ~200,000
// entries cost hundreds of milliseconds of CPU here before any
// signature was checked. The same constructed cases run in Python
// (tests/test_cbor_entry_cap.py), Rust and Kotlin; decoder level,
// because a packet-level case would be rejected for its shape with
// or without the cap.
{
  const CAP = 1024; // SPEC 2.2, spelled out: the test is the oracle
  const zeros = (n) => Array(n).fill(0);
  const intMap = (n) => new Map(Array.from({ length: n }, (_, i) => [i, 0]));
  const keyContainer = (n) =>
    Buffer.concat([Buffer.from([0xa1]), encodeCbor(zeros(n)), Buffer.from([0x00])]);
  const atCap = [
    encodeCbor(zeros(CAP)),
    encodeCbor(intMap(CAP)),
    encodeCbor([zeros(511), zeros(511)]), // 2 + 511 + 511
    encodeCbor(new Map([[1, zeros(CAP - 1)]])),
    keyContainer(CAP - 1),
    encodeCbor([Buffer.alloc(100000, 120), "a".repeat(100000)]),
  ];
  const pastCap = [
    encodeCbor(zeros(CAP + 1)),
    encodeCbor(intMap(CAP + 1)),
    encodeCbor([zeros(511), zeros(512)]),
    encodeCbor(new Map([[1, zeros(CAP)]])),
    keyContainer(CAP),
    encodeCbor(Array.from({ length: 100 }, () => zeros(100))), // 10,100 total
  ];
  check("frame at the 1,024-entry cap decodes", () => {
    for (const raw of atCap) assert.notEqual(decodeCbor(raw), null);
  });
  check("frame past the 1,024-entry cap is malformed", () => {
    for (const raw of pastCap)
      assert.throws(() => decodeCbor(raw), /1024 container entries/);
    // A five-byte header declaring 200,000 entries, no body at all:
    // refused for the cap at the header, not entry by entry.
    const header = Buffer.alloc(5);
    header[0] = 0xba;
    header.writeUInt32BE(200000, 1);
    assert.throws(() => decodeCbor(header), /1024 container entries/);
  });
}

// The JSON packet entry cap (SPEC 2.2), exact boundary: the same
// 1,024 and counting as the CBOR cap above -- an object member once,
// nested containers adding their own, strings not entries however
// structural-looking. The largest real JSON packet carries 21;
// without the cap a ~1 MB packet of ~450,000 items was parsed whole
// before any signature was checked. Wire packet only: the store
// file parses uncapped. The same constructed cases run in Python
// (tests/test_json_entry_cap.py), Rust and Kotlin.
{
  const CAP = 1024; // SPEC 2.2, spelled out: the test is the oracle
  const zeros = (n) => "[" + Array(n).fill("0").join(",") + "]";
  const object = (n) =>
    "{" + Array.from({ length: n }, (_, i) => `"k${i}":0`).join(",") + "}";
  const junk = JSON.stringify(',[{"\\,:}]'.repeat(10000));
  const atCap = [
    zeros(CAP),
    object(CAP),
    `[${zeros(511)},${zeros(511)}]`, // 2 + 511 + 511
    `{"a":${zeros(CAP - 1)}}`,
    "[" + Array(CAP).fill("[]").join(",") + "]",
    `[${junk},"${"a".repeat(100000)}"]`,
  ];
  const pastCap = [
    zeros(CAP + 1),
    object(CAP + 1),
    `[${zeros(511)},${zeros(512)}]`,
    `{"a":${zeros(CAP)}}`,
    "[" + Array(CAP + 1).fill("[]").join(",") + "]",
    "[" + Array(100).fill(zeros(100)).join(",") + "]", // 10,100 total
  ];
  check("JSON packet at the 1,024-entry cap parses", () => {
    for (const text of atCap) assert.notEqual(parseJsonStrict(text, CAP), null);
  });
  check("JSON packet past the 1,024-entry cap is malformed", () => {
    for (const text of pastCap)
      assert.throws(() => parseJsonStrict(text, CAP), /1024 container entries/);
    // The wire door itself, and the store shape uncapped.
    assert.throws(
      () => Packet.fromJsonBytes(Buffer.from(object(CAP + 1))),
      /1024 container entries/,
    );
    assert.equal(Object.keys(parseJsonStrict(object(5000))).length, 5000);
  });
}

// The JSON integer digit cap, exact boundary: 4,300 digits, the
// Python reference's own bound (its json.loads refuses an integer
// past 4,300 digits, sign not counted). Without it BigInt() on
// decimal text is superlinear and a ~1 MB frame carrying one
// ~1,000,000-digit integer cost hundreds of milliseconds of
// synchronous CPU before any signature was checked (measured
// Dec/2026: ~580 ms at best here, against a few milliseconds for
// a ~1 MB float). Hundreds of digits must keep parsing: the same
// parser reads the store-and-forward file, where an entry with
// such a stored_at is dropped as a malformed entry, not a reason
// to quarantine the whole file. Float spellings are not capped.
{
  const DIGITS = 4300; // spelled out: the test is the oracle
  check("JSON integer at the 4,300-digit cap parses exactly", () => {
    const atCap = "9".repeat(DIGITS);
    assert.equal(String(parseJsonStrict(atCap)), atCap);
    assert.equal(String(parseJsonStrict("-" + atCap)), "-" + atCap);
    // Hundreds of digits, in the store file's shape: a BigInt the
    // store then drops entry by entry.
    const store = parseJsonStrict(`{"k":{"stored_at":${"9".repeat(300)}}}`);
    assert.equal(typeof store.k.stored_at, "bigint");
    // Ordinary integers unchanged: safe stays a Number, past safe
    // stays an exact BigInt.
    assert.equal(parseJsonStrict("9007199254740991"), 9007199254740991);
    assert.equal(parseJsonStrict("-42"), -42);
    assert.equal(parseJsonStrict("0"), 0);
    assert.equal(parseJsonStrict("9007199254740993"), 9007199254740993n);
    assert.equal(parseJsonStrict("-170141183460469231731687303715884105728"),
      -170141183460469231731687303715884105728n);
    // A float spelling past the digit cap still parses as a float.
    assert.ok(parseJsonStrict("9".repeat(DIGITS + 1) + ".0") instanceof CborFloat);
    assert.ok(parseJsonStrict("1e" + "9".repeat(DIGITS + 1)) instanceof CborFloat);
  });
  check("JSON integer past the 4,300-digit cap is malformed, fast", () => {
    for (const text of [
      "9".repeat(DIGITS + 1),
      "-" + "9".repeat(DIGITS + 1),
      `{"a":[1,${"9".repeat(DIGITS + 1)}]}`,
    ])
      assert.throws(() => parseJsonStrict(text), /more than 4300 digits/);
    // The hostile frame itself, through the wire door: refused on
    // the digit count, so the best of five runs stays far under the
    // hundreds of milliseconds the conversion used to cost. The
    // bound is generous for a loaded machine; the refusal itself
    // is the assertion that matters.
    const frame = Buffer.from(`{"a":${"9".repeat(1024 * 1024 - 6)}}`);
    let best = Infinity;
    for (let i = 0; i < 5; i++) {
      const started = performance.now();
      assert.throws(() => Packet.fromJsonBytes(frame), /more than 4300 digits/);
      best = Math.min(best, performance.now() - started);
    }
    assert.ok(best < 250, `1 MB giant-integer frame took ${best.toFixed(1)} ms`);
  });
}

// The number scanner, measured before it was suspected (Dec/2026):
// parseNumber matches its pattern against text.slice(pos), which
// would be quadratic if the slice copied the remainder per number.
// It does not, on either engine this code can run on: a wire packet
// at both caps (1,023 small numbers, then a string filling the
// 1,000,000-byte frame) parsed in ~1-2 ms through
// Packet.fromJsonBytes -- copying the ~1 MB remainder 1,023 times
// cannot take 2 ms -- and an uncapped store-shaped array of zeros
// grew roughly linearly, not fourfold per doubling (128k/256k/512k/
// 1M/2M characters: ~133/83/109/378/425 ms best-of-five on a loaded
// shared machine, Node 24; Bun/JavaScriptCore the same shape). The
// other token scanners measured linear too: escapes, whitespace,
// literals, small strings, and the pattern itself refuses hostile
// spellings (a 1 MB digit run ending in ".", ".x" or "e+") in under
// a millisecond, no backtracking blowup. So the scanner stays as it
// is; what is pinned here is the grammar, against the platform
// parser as the independent oracle, and the linear cost, with a
// bound only a copying slice could cross. The honest residual: the
// parser is linear with a large constant (JSON.parse read the same
// 1 MB zeros in ~16 ms), so a store file at its byte cap filled
// with tiny tokens is seconds of synchronous CPU at startup --
// bounded by the byte cap, not by an entry cap, and an entry cap
// for the store is a four-implementation design decision, not a
// scanner fix.
check("JSON number grammar agrees with the platform parser", () => {
  const valid = [
    "0", "-0", "123", "-123", "9007199254740991", "-9007199254740991",
    "0.5", "-0.0", "5.0", "1e10", "1E+10", "1e-10", "1.5e-3", "0e0",
    "1e999", "1e-999", "123.456e789", "0.000001",
  ];
  for (const text of valid) {
    // Where the semantics coincide the values are identical, -0
    // and the overflowed exponent included; a float spelling
    // arrives wrapped, which is this parser's declared difference.
    assert.equal(unwrap(parseJsonStrict(text)), JSON.parse(text), text);
    // The same number at other offsets -- after whitespace, a
    // string, nested -- is the same number: position is not an input.
    assert.equal(unwrap(parseJsonStrict(`  [${text}]`)[0]), JSON.parse(text), text);
    assert.equal(
      unwrap(parseJsonStrict(`{"s":"${"x".repeat(1000)}","n":[${text}]}`).n[0]),
      JSON.parse(text),
      text,
    );
  }
  const invalid = [
    "01", "-01", "+1", ".5", "1.", "1e", "1e+", "1e++1", "--1", "-",
    "0x10", "1..2", "1a", "1_000", "NaN", "Infinity", "-Infinity",
    "1e1.5", "[1 2]", "[1,]", "١", "１", "1 2", "[01]", '{"a":1.}',
  ];
  for (const text of invalid) {
    assert.throws(() => JSON.parse(text), SyntaxError, text); // the oracle refuses it too
    assert.throws(() => parseJsonStrict(text), Malformed, text);
  }
  // The declared divergences from JSON.parse, each pinned above or
  // in the digit-cap checks: float spellings stay CborFloat, an
  // integer past the safe range stays exact instead of rounding,
  // and an integer past 4,300 digits is malformed where the
  // platform parser answers Infinity.
  assert.ok(parseJsonStrict("5.0") instanceof CborFloat);
  assert.equal(parseJsonStrict("9007199254740993"), 9007199254740993n);
  assert.equal(JSON.parse("9007199254740993"), 9007199254740992);
  assert.equal(JSON.parse("9".repeat(4301)), Infinity);
});
check("many small JSON numbers cost linear time, not a copy each", () => {
  // 256,000 numbers in 512,001 characters, the store file's
  // uncapped shape: a slice that copied the remainder per number
  // would move ~65 GB here and take seconds; the linear scanner
  // measured ~109 ms best-of-five on a loaded machine. The bound
  // is generous for a loaded machine and still far under what
  // copying costs; the parsed value is asserted, not just the time.
  const text = "[" + "0,".repeat(255_999) + "7]";
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const started = performance.now();
    const items = parseJsonStrict(text);
    best = Math.min(best, performance.now() - started);
    assert.equal(items.length, 256_000);
    assert.equal(items.at(-1), 7);
  }
  assert.ok(best < 2000, `256k-number array took ${best.toFixed(1)} ms`);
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

check("rotation and revocation TTLs are capped at 0..5 at decode", () => {
  // Parity with Python, Kotlin and Rust, and with the ACK decode:
  // the TTL is unsigned, so an inflated copy must not flood past
  // the TTL-5 radius or extend the node's better-TTL dedup
  // staircase (at most 4 forwards per frame per node). The
  // boundaries still decode -- TTL 0 is spent, not malformed.
  // Only the unsigned TTL changes; every signed field is the
  // genuine vector's.
  const rotation = decodeRotation(Buffer.from(vectors.rotations[0].hex, "hex"));
  const revocation = decodeRevocation(
    Buffer.from(vectors.revocations[0].hex, "hex"),
  );
  for (const ttl of [0, 5]) {
    assert.equal(decodeRotation(encodeRotation({ ...rotation, ttl })).ttl, ttl);
    assert.equal(
      decodeRevocation(encodeRevocation({ ...revocation, ttl })).ttl,
      ttl,
    );
  }
  for (const ttl of [6, -1]) {
    assert.throws(
      () => decodeRotation(encodeRotation({ ...rotation, ttl })),
      /rotation ttl out of range/,
    );
    assert.throws(
      () => decodeRevocation(encodeRevocation({ ...revocation, ttl })),
      /revocation ttl out of range/,
    );
  }
});

check("ACK TTL is capped at 0..5 at decode", () => {
  // The ACK mirror of the rotation/revocation pin above, and
  // parity with Python, Kotlin and Rust: the TTL is the one
  // unsigned field (relays decrement it), so an inflated copy
  // must not flood past the TTL-5 radius or extend the node's
  // better-TTL dedup staircase (at most 4 forwards per frame
  // per node). The boundaries still decode -- TTL 0 is spent,
  // not malformed. Only the unsigned TTL changes; every signed
  // field is the genuine vector's.
  const ack = decodeAck(Buffer.from(vectors.acks[0].hex, "hex"));
  for (const ttl of [0, 5])
    assert.equal(decodeAck(encodeAck({ ...ack, ttl })).ttl, ttl);
  for (const ttl of [6, -1])
    assert.throws(
      () => decodeAck(encodeAck({ ...ack, ttl })),
      /ACK ttl out of range/,
    );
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

check("reassembly caps: full table evicts least-progress, expiry frees it", () => {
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
  // Table full: a stranger's first fragment evicts the
  // least-progress partial instead of being refused. Both held
  // partials have one chunk and the same receivedAt (the clock is
  // frozen), so the earliest inserted (packet 1) is the victim.
  assert.equal(reassembler.add(frag(3, 0, "cccc")), null);
  assert.equal(reassembler.pendingCount(), 2);
  assert.equal(reassembler.bytesHeld(), 8);
  assert.equal(
    reassembler.snapshot("1".padStart(32, "0"), { total: 2, ttl: 5 }),
    null,
  );
  assert.deepEqual(
    reassembler.snapshot("3".padStart(32, "0"), { total: 2, ttl: 5 }),
    { total: 2, received: [0] },
  );
  // Byte budget: 8 held of 10, a 4-byte chunk for an existing
  // partial does not fit and leaves the partial intact.
  assert.equal(reassembler.add(frag(3, 1, "dddd")), null);
  assert.equal(reassembler.bytesHeld(), 8);
  assert.deepEqual(
    reassembler.snapshot("3".padStart(32, "0"), { total: 2, ttl: 5 }),
    { total: 2, received: [0] },
  );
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

check("reassembly slot eviction under first-fragment flood", () => {
  const packetId = (id) => id.toString(16).padStart(32, "0");
  const frag = (id, index, total, chunk) =>
    encodeFragment({
      packet_id: packetId(id),
      index,
      total,
      chunk: Buffer.from(chunk),
      destination: null,
      ttl: 5,
    });
  const held = (reassembler, id, total) =>
    reassembler.snapshot(packetId(id), { total, ttl: 5 });

  // (a) A table full of 1-chunk junk partials does not block a
  // legitimate multi-fragment packet: its first fragment evicts
  // the oldest junk partial and the packet completes.
  {
    let nowMs = 1_000;
    const reassembler = new FragmentReassembler({
      maxConcurrent: 3,
      maxTotalBytes: 1_000,
      timeoutMs: 60_000,
      now: () => nowMs,
    });
    for (const junk of [1, 2, 3]) {
      assert.equal(reassembler.add(frag(junk, 0, 2, `j${junk}`)), null);
      nowMs += 1_000;
    }
    assert.equal(reassembler.pendingCount(), 3);
    assert.equal(reassembler.bytesHeld(), 6);
    assert.equal(reassembler.add(frag(9, 0, 3, "aa")), null);
    assert.equal(held(reassembler, 1, 2), null); // oldest junk evicted
    assert.deepEqual(held(reassembler, 2, 2), { total: 2, received: [0] });
    assert.deepEqual(held(reassembler, 3, 2), { total: 2, received: [0] });
    assert.deepEqual(held(reassembler, 9, 3), { total: 3, received: [0] });
    assert.equal(reassembler.pendingCount(), 3);
    assert.equal(reassembler.bytesHeld(), 6);
    assert.equal(reassembler.add(frag(9, 1, 3, "bb")), null);
    assert.equal(reassembler.add(frag(9, 2, 3, "cc")).toString(), "aabbcc");
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 4);
  }

  // (b) Least progress is the victim: a partial holding two
  // chunks survives while a 1-chunk partial exists, and later
  // completes.
  {
    let nowMs = 1_000;
    const reassembler = new FragmentReassembler({
      maxConcurrent: 2,
      maxTotalBytes: 1_000,
      timeoutMs: 60_000,
      now: () => nowMs,
    });
    assert.equal(reassembler.add(frag(10, 0, 3, "a0")), null);
    nowMs += 1_000;
    assert.equal(reassembler.add(frag(11, 0, 2, "jj")), null);
    nowMs += 1_000;
    assert.equal(reassembler.add(frag(10, 1, 3, "a1")), null);
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 6);
    // The newcomer's first fragment evicts the 1-chunk junk
    // (packet 11), not the two-chunk packet 10, even though
    // packet 10's first fragment is older.
    assert.equal(reassembler.add(frag(12, 0, 2, "nn")), null);
    assert.deepEqual(held(reassembler, 10, 3), {
      total: 3,
      received: [0, 1],
    });
    assert.equal(held(reassembler, 11, 2), null);
    assert.deepEqual(held(reassembler, 12, 2), { total: 2, received: [0] });
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 6);
    assert.equal(reassembler.add(frag(10, 2, 3, "a2")).toString(), "a0a1a2");
    assert.equal(reassembler.pendingCount(), 1);
    assert.equal(reassembler.bytesHeld(), 2);
    assert.equal(reassembler.add(frag(12, 1, 2, "mm")).toString(), "nnmm");
    assert.equal(reassembler.pendingCount(), 0);
    assert.equal(reassembler.bytesHeld(), 0);
  }

  // (c) Equal chunks: the oldest partial is the victim; with
  // equal age too, the earliest inserted is.
  {
    let nowMs = 1_000;
    const reassembler = new FragmentReassembler({
      maxConcurrent: 2,
      maxTotalBytes: 1_000,
      timeoutMs: 60_000,
      now: () => nowMs,
    });
    assert.equal(reassembler.add(frag(20, 0, 2, "o0")), null);
    nowMs = 2_000;
    assert.equal(reassembler.add(frag(21, 0, 2, "o1")), null);
    nowMs = 3_000;
    assert.equal(reassembler.add(frag(22, 0, 2, "o2")), null);
    assert.equal(held(reassembler, 20, 2), null); // oldest evicted
    assert.deepEqual(held(reassembler, 21, 2), { total: 2, received: [0] });
    assert.deepEqual(held(reassembler, 22, 2), { total: 2, received: [0] });
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 4);

    const sameAge = new FragmentReassembler({
      maxConcurrent: 2,
      maxTotalBytes: 1_000,
      timeoutMs: 60_000,
      now: () => 5_000, // frozen clock: identical receivedAt
    });
    assert.equal(sameAge.add(frag(30, 0, 2, "s0")), null);
    assert.equal(sameAge.add(frag(31, 0, 2, "s1")), null);
    assert.equal(sameAge.add(frag(32, 0, 2, "s2")), null);
    assert.equal(held(sameAge, 30, 2), null); // earliest inserted evicted
    assert.deepEqual(held(sameAge, 31, 2), { total: 2, received: [0] });
    assert.deepEqual(held(sameAge, 32, 2), { total: 2, received: [0] });
    assert.equal(sameAge.pendingCount(), 2);
    assert.equal(sameAge.bytesHeld(), 4);
  }

  // (d) A byte-budget refusal of a new fragment creates no
  // partial and evicts none — at a full table and below it.
  {
    const reassembler = new FragmentReassembler({
      maxConcurrent: 2,
      maxTotalBytes: 10,
      timeoutMs: 60_000,
      now: () => 1_000,
    });
    assert.equal(reassembler.add(frag(40, 0, 2, "aaaa")), null);
    assert.equal(reassembler.add(frag(41, 0, 2, "bbbb")), null);
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 8);
    // Evicting packet 40 would free 4 bytes, but 8 - 4 + 7 = 11
    // still exceeds the 10-byte budget: refuse, evict nothing,
    // create nothing.
    assert.equal(reassembler.add(frag(42, 0, 2, "ccccccc")), null);
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 8);
    assert.deepEqual(held(reassembler, 40, 2), { total: 2, received: [0] });
    assert.deepEqual(held(reassembler, 41, 2), { total: 2, received: [0] });
    assert.equal(held(reassembler, 42, 2), null);
    // A 6-byte first chunk does fit once the victim's bytes are
    // freed (8 - 4 + 6 = 10): packet 40 is evicted for it.
    assert.equal(reassembler.add(frag(42, 0, 2, "cccccc")), null);
    assert.equal(reassembler.pendingCount(), 2);
    assert.equal(reassembler.bytesHeld(), 10);
    assert.equal(held(reassembler, 40, 2), null);
    assert.deepEqual(held(reassembler, 41, 2), { total: 2, received: [0] });
    assert.deepEqual(held(reassembler, 42, 2), { total: 2, received: [0] });

    // Below the slot cap, a refused first fragment must not
    // leave an empty partial occupying a slot.
    const roomy = new FragmentReassembler({
      maxConcurrent: 3,
      maxTotalBytes: 5,
      timeoutMs: 60_000,
      now: () => 1_000,
    });
    assert.equal(roomy.add(frag(50, 0, 2, "aaa")), null);
    assert.equal(roomy.add(frag(51, 0, 2, "bbb")), null); // 3 + 3 > 5
    assert.equal(roomy.pendingCount(), 1);
    assert.equal(roomy.bytesHeld(), 3);
    assert.deepEqual(held(roomy, 50, 2), { total: 2, received: [0] });
    assert.equal(held(roomy, 51, 2), null);
  }
});


// -- JSON string fast paths, against the slow spelling kept here ----
// escapeJsonString and the strict parser's parseString slice runs
// of ordinary characters instead of appending one by one (a large
// packet is mostly one long run, and the character-by-character
// versions were most of a store load's cost at the byte cap). The
// oracles below are those character-by-character versions,
// preserved verbatim in the check: the fast paths must spell,
// accept, refuse and name error positions exactly as they did.
// The conformance vectors above separately pin the wire bytes.

function slowEscapeJsonString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    const ch = s[i];
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code < 0x20 || code > 0x7e)
      out += "\\u" + code.toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

// One JSON string literal through the old parseString, with the
// strict parser's own trailing-character rule after it.
function slowParseJsonString(text) {
  let pos = 0;
  const err = (m) => {
    throw new Error(`malformed JSON: ${m} at ${pos}`);
  };
  pos++; // opening quote
  let out = "";
  for (;;) {
    if (pos >= text.length) err("unterminated string");
    const ch = text[pos++];
    if (ch === '"') break;
    if (ch === "\\") {
      const esc = text[pos++];
      const simple = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
      if (esc in simple) out += simple[esc];
      else if (esc === "u") {
        const hex = text.slice(pos, pos + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) err("bad \\u escape");
        out += String.fromCharCode(parseInt(hex, 16));
        pos += 4;
      } else err("bad escape");
    } else if (ch.charCodeAt(0) < 0x20) {
      err("raw control character in string");
    } else {
      out += ch;
    }
  }
  while (pos < text.length && " \t\n\r".includes(text[pos])) pos++;
  if (pos !== text.length) err("trailing characters");
  return out;
}

function outcome(fn) {
  try {
    return { value: fn() };
  } catch (error) {
    return { error: error.message };
  }
}

// Deterministic pseudo-random strings over an alphabet weighted
// toward the boundaries: ordinary runs, quotes, backslashes,
// controls, DEL, non-ASCII and both surrogate halves.
function seededStrings(count, alphabet, maxLength) {
  let state = 0x2f6e2b1;
  const next = () =>
    (state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff) /
      0x80000000;
  return Array.from({ length: count }, () =>
    Array.from(
      { length: Math.floor(next() * maxLength) },
      () => alphabet[Math.floor(next() * alphabet.length)],
    ).join(""),
  );
}

check("JSON string spelling: run slicing equals character by character", () => {
  const everyCodeUnit = Array.from({ length: 0x10000 }, (_, i) =>
    String.fromCharCode(i),
  ).join("");
  const corpus = [
    "",
    "plain ordinary text 123 ~!@#$%^&*()_+-=[]{}|;':,.<>/?`",
    everyCodeUnit,
    // Every code unit again in slices, so runs start and end at
    // every kind of boundary, not only where the whole string's
    // runs happen to fall.
    ...Array.from({ length: 256 }, (_, i) =>
      everyCodeUnit.slice(i * 256, (i + 1) * 256),
    ),
    '"',
    "\\",
    '""""\\\\\\\\',
    "\b\f\n\r\t\u0000\u000b\u001f\u007f",
    "olá ☂ \u{1f600}\u{1f64f} éèê",
    "\ud800",
    "\udfff",
    "\udfff\ud800", // reversed pair
    "a\ud800b\udc00c",
    "x".repeat(50_000),
    "x".repeat(10_000) + '"' + "y".repeat(10_000) + "\\" + "é".repeat(1_000),
    ...seededStrings(300, [
      "a", "Z", "0", " ", "~", '"', "\\", "\n", "\t", "\u0000", "\u001f",
      "\u007f", "é", "☂", "\ud83d", "\ude00", "\ud800", "\udfff", "/",
    ], 200),
  ];
  for (const s of corpus) {
    assert.equal(canonicalJson(s), slowEscapeJsonString(s));
    assert.equal(canonicalJson(s, true), slowEscapeJsonString(s));
    // As an object key and a value, the places packets carry it.
    assert.equal(
      canonicalJson({ [s]: s }),
      "{" + slowEscapeJsonString(s) + ":" + slowEscapeJsonString(s) + "}",
    );
  }
});

check("strict JSON strings: same acceptance, refusal and positions", () => {
  const valid = [
    '""',
    '"plain"',
    '"\\"\\\\\\/\\b\\f\\n\\r\\t"',
    '"\\u0000\\u0001\\u001f\\u0020\\u0022\\u005c\\u007e\\u007f"',
    '"\\u00e9\\u00E9\\u2602\\uFFFF"',
    '"\\ud83d\\ude00"', // surrogate pair
    '"\\ud800"', // lone high
    '"\\udfff"', // lone low
    '"\\udfff\\ud800"', // reversed
    '"raw é ☂ \u{1f600} \u007f \ud800 \udfff"',
    '"\\nat the start"',
    '"at the end\\n"',
    '"\\u0061\\u0062"',
    '"' + "x".repeat(50_000) + '"',
    '"' + "x".repeat(10_000) + "\\n" + "é".repeat(5_000) + '\\""',
    // Every code unit a raw string may carry, in one run.
    '"' +
      Array.from({ length: 0x10000 }, (_, i) => i)
        .filter((i) => i >= 0x20 && i !== 0x22 && i !== 0x5c)
        .map((i) => String.fromCharCode(i))
        .join("") +
      '"',
  ];
  const invalid = [
    '"',
    '"unterminated',
    '"unterminated\\',
    '"unterminated\\u12',
    '"bad \\x escape"',
    '"bad \\0 escape"',
    "\"bad \\' escape\"",
    '"bad \\u escape"',
    '"\\uzzzz"',
    '"\\u12g4"',
    '"\\u123"',
    '"\\u"',
    '"a" trailing',
    '"a""b"',
    // Every raw control, alone and after an ordinary run.
    ...Array.from({ length: 0x20 }, (_, i) => '"' + String.fromCharCode(i) + '"'),
    ...Array.from(
      { length: 0x20 },
      (_, i) => '"ordinary run' + String.fromCharCode(i) + 'more"',
    ),
  ];
  // Seeded mixtures of literal fragments, most of them malformed
  // in some way: whatever each one is, both parsers must agree.
  const mixtures = seededStrings(400, [
    "a", "xy", " ", "é", "\\n", "\\u00e9", "\\u12", "\\x", "\\", '"',
    "\u0001", "\u007f", "\ud800", "\\ud83d", "\\ude00", "/",
  ], 30).map((body) => '"' + body + '"');

  for (const text of [...valid, ...invalid, ...mixtures])
    assert.deepEqual(
      outcome(() => parseJsonStrict(text)),
      outcome(() => slowParseJsonString(text)),
      JSON.stringify(text.slice(0, 60)),
    );
  for (const text of valid) {
    // Where the semantics coincide — one well-formed string
    // literal, no repeated keys or float spellings in play —
    // the platform parser is a third opinion.
    assert.equal(parseJsonStrict(text), JSON.parse(text));
  }
  for (const text of invalid)
    assert.ok("error" in outcome(() => parseJsonStrict(text)), text);

  // Round trips over the spelling corpus's hard cases, and the
  // same strings nested as keys and values.
  const hard = [
    "",
    'quote " backslash \\ \b\f\n\r\t\u0000\u001f\u007f',
    "olá ☂ \u{1f600}",
    "\ud800 lone \udfff",
    "x".repeat(20_000) + "é".repeat(1_000),
  ];
  for (const s of hard) {
    assert.equal(parseJsonStrict(slowEscapeJsonString(s)), s);
    assert.deepEqual(parseJsonStrict(canonicalJson({ [s]: [s, s] })), {
      [s]: [s, s],
    });
  }
  // The strict rules around strings are untouched: a repeated
  // key spelled two ways is still repeated.
  assert.throws(
    () => parseJsonStrict('{"é": 1, "\\u00e9": 2}'),
    /repeated JSON object key/,
  );
});

check("error messages bound an untrusted token at 64 characters", () => {
  // Hand-written expectations throughout: at most 64 characters
  // the message is exactly what it always was, past 64 the token
  // keeps its first 64 characters and names the true total.
  // Characters are code points, so a surrogate pair counts once
  // and is never split. Before this bound the 100,000-character
  // unknown field below made a 100,034-character message.
  const unknownField = (key) => () => Packet.fromDict({ [key]: 1 });
  assert.throws(unknownField("surprise"), {
    message: "JSON packet carries unknown field surprise",
  });
  assert.throws(unknownField("x".repeat(64)), {
    message: "JSON packet carries unknown field " + "x".repeat(64),
  });
  assert.throws(unknownField("x".repeat(65)), {
    message:
      "JSON packet carries unknown field " +
      "x".repeat(64) +
      "... (65 characters total)",
  });
  assert.throws(unknownField("x".repeat(100_000)), {
    message:
      "JSON packet carries unknown field " +
      "x".repeat(64) +
      "... (100000 characters total)",
  });
  // The hand JSON parser never named the token at all: a repeated
  // 1,000-character key is refused by position only.
  assert.throws(
    () =>
      parseJsonStrict(
        `{"${"k".repeat(1000)}":1,"${"k".repeat(1000)}":2}`,
      ),
    { message: "malformed JSON: repeated JSON object key at 2008" },
  );
  // CBOR unknown keys, packet (unbounded frame) and control
  // frame (a 100-character key still fits 200 bytes) alike.
  assert.throws(
    () => Packet.fromCborBytes(encodeCbor(new Map([["zzz", 1]]))),
    { message: "packet carries unknown key zzz" },
  );
  assert.throws(
    () =>
      Packet.fromCborBytes(encodeCbor(new Map([["y".repeat(100), 1]]))),
    {
      message:
        "packet carries unknown key " +
        "y".repeat(64) +
        "... (100 characters total)",
    },
  );
  assert.throws(
    () =>
      decodeAck(
        encodeCbor(new Map([[1, "RMP-ACK"], ["k".repeat(100), 1]])),
      ),
    {
      message:
        "ACK carries unknown key " +
        "k".repeat(64) +
        "... (100 characters total)",
    },
  );
  // JSON version and type, whatever shape a third party sent.
  const dict = (fields) => ({
    version: 1, type: "TEXT", packet_id: 1, origin: 1,
    origin_pubkey: 1, destination: 1, ttl: 1, timestamp: 1,
    payload: 1, signature: 1, ttl_proof: 1, ...fields,
  });
  assert.throws(() => Packet.fromDict(dict({ version: 99 })), {
    message: "unsupported JSON packet version 99",
  });
  assert.throws(() => Packet.fromDict(dict({ version: "v".repeat(70) })), {
    message:
      "unsupported JSON packet version " +
      "v".repeat(64) +
      "... (70 characters total)",
  });
  assert.throws(() => Packet.fromDict(dict({ type: "PIGEON" })), {
    message: "unknown packet type PIGEON",
  });
  assert.throws(() => Packet.fromDict(dict({ type: "t".repeat(70) })), {
    message:
      "unknown packet type " + "t".repeat(64) + "... (70 characters total)",
  });
  // Timestamps: short exact, 64 code points of surrogate pairs
  // (128 code units) still whole, 65 cut between pairs.
  assert.throws(() => isoToMicros("yesterday"), {
    message: "timestamp is not ISO 8601 UTC: yesterday",
  });
  assert.throws(() => isoToMicros("\u{1f600}".repeat(64)), {
    message: "timestamp is not ISO 8601 UTC: " + "\u{1f600}".repeat(64),
  });
  assert.throws(() => isoToMicros("\u{1f600}".repeat(65)), {
    message:
      "timestamp is not ISO 8601 UTC: " +
      "\u{1f600}".repeat(64) +
      "... (65 characters total)",
  });
  // A number-shaped parameter filled with a many-digit BigInt:
  // the wire spelling of a counter is at most 21 digits, a local
  // caller's need not be.
  assert.throws(() => encodeBeacon({ counter: 0 }), {
    message: "beacon counter out of range: 0",
  });
  assert.throws(() => encodeBeacon({ counter: 10n ** 70n }), {
    message:
      "beacon counter out of range: 1" +
      "0".repeat(63) +
      "... (71 characters total)",
  });
});

console.log(`\n${checks} checks passed`);
