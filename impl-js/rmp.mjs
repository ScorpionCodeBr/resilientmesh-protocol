// ResilientMesh Protocol (RMP) — third implementation, wire layer only.
//
// Written from docs/SPEC.md and the conformance vectors in
// android/core/src/test/resources/vectors.json (see docs/INTEROP.md),
// using only the Node.js standard library: no dependencies, so anyone
// with Node 18+ can run the vector suite (`node impl-js/test.mjs`).
//
// Scope, honestly: this is the wire layer — canonical CBOR, the JSON
// packet encoding, packet/fragment/ACK/beacon/rotation/revocation/
// route-update frames, signature verification, the hash-chain
// ttl_proof authenticating each packet copy's TTL against its
// signed packet_id, and byte-identical re-encoding. It is NOT a
// node: no routing, no store-and-forward, no E2EE, no transports,
// no radio. Those remain Python/Kotlin only.

import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

// ---------------------------------------------------------------------------
// Values
//
// CBOR distinguishes integers from floats, and the distinction is signed
// content (a latitude spelled 1 and 1.0 are different packets), so a
// decoded CBOR/JSON float is wrapped in CborFloat instead of collapsing
// into a JS number. Plain JS numbers are integers; a non-integer JS
// number encodes as a float.

export class CborFloat {
  constructor(value) {
    this.value = value;
  }
}

export class Malformed extends Error {}

// A declared JSON entry cap was crossed while parsing (see
// parseJsonStrict's `entryCaps`): its own error, not ordinary
// malformed JSON, because the store-and-forward loader refuses
// such a file intact instead of quarantining it as corrupt.
// `scope` is "top-level" or "total" and `cap` the cap crossed;
// parsing stops at the crossing entry, so no exact count for
// the whole text is known or claimed.
export class JsonEntryCapError extends Malformed {
  constructor(scope, cap) {
    super(`JSON crosses the ${cap}-entry ${scope} entry cap`);
    this.scope = scope;
    this.cap = cap;
  }
}

function fail(message) {
  throw new Malformed(message);
}

// One untrusted token named in an error message, bounded: a token
// of at most 64 characters is spelled exactly as it arrived
// (quoting and all, so every short message is byte-identical to
// what it always was), and a longer one keeps its first 64
// characters followed by "... (<N> characters total)". Without
// this a third party chooses the length of our error strings —
// a JSON packet carrying a 100,000-character unknown field made
// a 100,034-character Malformed message here (measured Dec/2026),
// for whoever logs, retains or displays it to carry whole.
// Characters are code points (Array.from), never code units, so
// a surrogate pair is one character and is never split at the
// cut; N is that same
// code-point count. Local paths, numbers and tokens already
// capped at or under 64 before the message (a 64-hex destination,
// a regex-matched timestamp) are not passed through here; a
// number-shaped parameter is, where JavaScript lets a caller fill
// it with a long string or a many-digit BigInt instead. The
// one helper every module shares, so no message invents its own
// spelling; rmp.mjs imports nothing local, so nothing cycles.
export function boundedErrorToken(value) {
  const text = String(value);
  // Code points never outnumber code units, so a short token
  // needs no walk at all.
  if (text.length <= 64) return text;
  const characters = Array.from(text);
  if (characters.length <= 64) return text;
  return (
    characters.slice(0, 64).join("") +
    `... (${characters.length} characters total)`
  );
}

// ---------------------------------------------------------------------------
// Canonical CBOR encoding (RFC 8949 deterministic encoding: shortest
// integer/length forms, map keys sorted by their encoded bytes,
// shortest exact float form).

function encodeHead(major, arg, out) {
  // arg: BigInt >= 0
  const mt = major << 5;
  if (arg < 24n) out.push(Buffer.from([mt | Number(arg)]));
  else if (arg < 256n) out.push(Buffer.from([mt | 24, Number(arg)]));
  else if (arg < 65536n) {
    const b = Buffer.alloc(3);
    b[0] = mt | 25;
    b.writeUInt16BE(Number(arg), 1);
    out.push(b);
  } else if (arg < 4294967296n) {
    const b = Buffer.alloc(5);
    b[0] = mt | 26;
    b.writeUInt32BE(Number(arg), 1);
    out.push(b);
  } else {
    const b = Buffer.alloc(9);
    b[0] = mt | 27;
    b.writeBigUInt64BE(arg, 1);
    out.push(b);
  }
}

function float16Bits(value) {
  // Returns the half-precision bits if `value` is exactly representable,
  // else null. NaN/Infinity are exact by definition here.
  if (Number.isNaN(value)) return 0x7e00;
  if (value === Infinity) return 0x7c00;
  if (value === -Infinity) return 0xfc00;
  const buf = Buffer.alloc(8);
  buf.writeDoubleBE(value);
  const bits = buf.readBigUInt64BE();
  const sign = Number(bits >> 63n) << 15;
  const exp = Number((bits >> 52n) & 0x7ffn);
  const frac = bits & ((1n << 52n) - 1n);
  if (exp === 0) {
    // Zero or double subnormal: only zero survives in half precision.
    return frac === 0n ? sign : null;
  }
  const e = exp - 1023;
  if (e > 15) return null;
  if (e >= -14) {
    if (frac & ((1n << 42n) - 1n)) return null;
    return sign | ((e + 15) << 10) | Number(frac >> 42n);
  }
  // Half subnormal: value = (1.frac) * 2^e, mantissa scaled by 2^(e+24).
  const mantissa = (1n << 52n) | frac;
  const shift = BigInt(-(e + 24) + 52);
  if (shift > 63n) return null;
  if (mantissa & ((1n << shift) - 1n)) return null;
  return sign | Number(mantissa >> shift);
}

function encodeFloat(value, out) {
  const half = float16Bits(value);
  if (half !== null) {
    const b = Buffer.alloc(3);
    b[0] = 0xf9;
    b.writeUInt16BE(half, 1);
    out.push(b);
    return;
  }
  const f32 = Buffer.alloc(4);
  f32.writeFloatBE(value);
  if (f32.readFloatBE() === value) {
    out.push(Buffer.from([0xfa]), f32);
    return;
  }
  const f64 = Buffer.alloc(8);
  f64.writeDoubleBE(value);
  out.push(Buffer.from([0xfb]), f64);
}

function encodeInto(value, out) {
  if (value === null) {
    out.push(Buffer.from([0xf6]));
  } else if (value === true) {
    out.push(Buffer.from([0xf5]));
  } else if (value === false) {
    out.push(Buffer.from([0xf4]));
  } else if (value instanceof CborFloat) {
    encodeFloat(value.value, out);
  } else if (typeof value === "bigint") {
    if (value >= 0n) encodeHead(0, value, out);
    else encodeHead(1, -1n - value, out);
  } else if (typeof value === "number") {
    if (Number.isInteger(value)) {
      const v = BigInt(value);
      if (v >= 0n) encodeHead(0, v, out);
      else encodeHead(1, -1n - v, out);
    } else {
      encodeFloat(value, out);
    }
  } else if (typeof value === "string") {
    const bytes = Buffer.from(value, "utf8");
    encodeHead(3, BigInt(bytes.length), out);
    out.push(bytes);
  } else if (value instanceof Uint8Array) {
    encodeHead(2, BigInt(value.length), out);
    out.push(Buffer.from(value));
  } else if (Array.isArray(value)) {
    encodeHead(4, BigInt(value.length), out);
    for (const item of value) encodeInto(item, out);
  } else if (value instanceof Map || isPlainObject(value)) {
    const entries =
      value instanceof Map ? [...value.entries()] : Object.entries(value);
    const encoded = entries.map(([k, v]) => [encodeCbor(k), v]);
    encoded.sort((a, b) => Buffer.compare(a[0], b[0]));
    encodeHead(5, BigInt(encoded.length), out);
    for (const [keyBytes, v] of encoded) {
      out.push(keyBytes);
      encodeInto(v, out);
    }
  } else {
    fail(`cannot CBOR-encode ${typeof value}`);
  }
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null;
}

export function encodeCbor(value) {
  const out = [];
  encodeInto(value, out);
  return Buffer.concat(out);
}

// Encode map entries in the given order, without canonical sorting.
// Only for tests that need the pre-canonical spelling a decoder must
// still accept; encoders in this file never use it.
export function encodeCborEntriesUnsorted(entries) {
  const out = [];
  encodeHead(5, BigInt(entries.length), out);
  for (const [k, v] of entries) {
    encodeInto(k, out);
    encodeInto(v, out);
  }
  return Buffer.concat(out);
}

// ---------------------------------------------------------------------------
// Strict CBOR decoding. SPEC section 2.2: a frame is exactly one
// definite-length value; repeated map keys, trailing bytes,
// indefinite lengths, tags, `undefined`, invalid UTF-8, nesting
// deeper than 64 and more than 1,024 container entries in total
// are malformed. Non-canonical map order and
// non-shortest float/int forms are accepted on decode (older frames
// still verify and relay, and come out canonical).

const MAX_DEPTH = 64;
// Most container entries one frame may carry in total (SPEC 2.2):
// the sum over every map and array in the frame, a map entry
// counting once, containers nested in keys or values adding their
// own, strings and scalars not entries. The largest frame any
// encoder here produces carries 20 (a payment-intent packet), but
// payload extra fields from a newer sender are tolerated, so this
// is generous headroom like the depth bound, not a fit. Without
// it a ~1 MB map of ~200,000 entries cost hundreds of milliseconds
// of CPU here before any signature was checked (measured
// Dec/2026). Each container is charged its declared count at its
// header, so the frame is refused before the contents that cross
// the cap are materialized.
const MAX_FRAME_ENTRIES = 1024;
const utf8Strict = new TextDecoder("utf-8", { fatal: true });

class Reader {
  constructor(buf) {
    this.buf = buf;
    this.pos = 0;
    this.entries = 0;
  }
  chargeEntries(count) {
    if (count > BigInt(MAX_FRAME_ENTRIES - this.entries))
      fail(`CBOR frame carries more than ${MAX_FRAME_ENTRIES} container entries`);
    this.entries += Number(count);
  }
  byte() {
    if (this.pos >= this.buf.length) fail("unexpected end of CBOR frame");
    return this.buf[this.pos++];
  }
  bytes(n) {
    if (this.pos + n > this.buf.length) fail("unexpected end of CBOR frame");
    const slice = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return Buffer.from(slice);
  }
  argument(info) {
    if (info < 24) return BigInt(info);
    if (info === 24) return BigInt(this.byte());
    if (info === 25) return BigInt(this.bytes(2).readUInt16BE());
    if (info === 26) return BigInt(this.bytes(4).readUInt32BE());
    if (info === 27) return this.bytes(8).readBigUInt64BE();
    fail("indefinite or reserved CBOR length");
  }
}

function decodeHalf(bits) {
  const sign = bits & 0x8000 ? -1 : 1;
  const exp = (bits >> 10) & 0x1f;
  const frac = bits & 0x3ff;
  if (exp === 0) return sign * (frac / 1024) * 2 ** -14;
  if (exp === 31) return frac === 0 ? sign * Infinity : NaN;
  return sign * (1 + frac / 1024) * 2 ** (exp - 15);
}

function decodeValue(reader, depth) {
  if (depth > MAX_DEPTH) fail("CBOR nesting deeper than 64");
  const initial = reader.byte();
  const major = initial >> 5;
  const info = initial & 0x1f;
  switch (major) {
    case 0:
    case 1: {
      const arg = reader.argument(info);
      const value = major === 0 ? arg : -1n - arg;
      return value >= BigInt(Number.MIN_SAFE_INTEGER) &&
        value <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(value)
        : value;
    }
    case 2: {
      const len = reader.argument(info);
      if (len > BigInt(reader.buf.length)) fail("byte string overruns frame");
      return reader.bytes(Number(len));
    }
    case 3: {
      const len = reader.argument(info);
      if (len > BigInt(reader.buf.length)) fail("text string overruns frame");
      const raw = reader.bytes(Number(len));
      try {
        return utf8Strict.decode(raw);
      } catch {
        fail("text string is not valid UTF-8");
      }
      break;
    }
    case 4: {
      const len = reader.argument(info);
      reader.chargeEntries(len);
      if (len > BigInt(reader.buf.length)) fail("array overruns frame");
      const items = [];
      for (let i = 0n; i < len; i++) items.push(decodeValue(reader, depth + 1));
      return items;
    }
    case 5: {
      const len = reader.argument(info);
      reader.chargeEntries(len);
      if (len > BigInt(reader.buf.length)) fail("map overruns frame");
      const map = new Map();
      const seen = new Set();
      for (let i = 0n; i < len; i++) {
        const key = decodeValue(reader, depth + 1);
        const keyId = encodeCbor(key).toString("hex");
        if (seen.has(keyId)) fail("repeated CBOR map key");
        seen.add(keyId);
        map.set(key, decodeValue(reader, depth + 1));
      }
      return map;
    }
    case 6:
      fail("CBOR tags are malformed in RMP frames");
      break;
    case 7: {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      if (info === 25) return new CborFloat(decodeHalf(reader.bytes(2).readUInt16BE()));
      if (info === 26) return new CborFloat(reader.bytes(4).readFloatBE());
      if (info === 27) return new CborFloat(reader.bytes(8).readDoubleBE());
      fail("CBOR simple value is malformed in RMP frames");
      break;
    }
    default:
      fail("invalid CBOR major type");
  }
}

export function decodeCbor(buf) {
  const reader = new Reader(Buffer.from(buf));
  const value = decodeValue(reader, 0);
  if (reader.pos !== reader.buf.length) fail("trailing bytes after CBOR frame");
  return value;
}

// ---------------------------------------------------------------------------
// Canonical JSON (the packet signing form, SPEC section 2): sorted
// keys, no spaces, ASCII-escaped strings, Python-style float spelling.
// The spaced form (", " / ": ") is the JSON wire encoding.

// The characters a JSON string may not carry raw: the quote, the
// backslash, controls, and (in this canonical ASCII spelling)
// DEL and everything past ~. Without the u flag a pattern matches
// code units, so a surrogate pair is two matches and a lone
// surrogate one, exactly as the character-by-character spelling
// treated them.
const JSON_STRING_SPECIAL = /["\\]|[^\x20-\x7e]/g;
// What ends an ordinary run when parsing: the closing quote, a
// backslash, or a raw control. Shared and stateful (the g flag),
// but lastIndex is set immediately before every exec and no
// caller code runs in between, so no call can see another's.
const JSON_STRING_END = /["\\\u0000-\u001f]/g;
const JSON_ESCAPES = {
  '"': '\\"',
  "\\": "\\\\",
  "\b": "\\b",
  "\f": "\\f",
  "\n": "\\n",
  "\r": "\\r",
  "\t": "\\t",
};

function escapeJsonString(s) {
  // Only the special characters are visited, the ordinary runs
  // between them copied whole by replace: a large packet is
  // mostly one long base64 or text run, and visiting every
  // character in JavaScript was most of the cost of serializing
  // and loading a store at its byte cap. The spelling is
  // unchanged, code unit by code unit — proved against the
  // character-by-character spelling kept as an oracle in
  // test.mjs, over every code unit among other corpora.
  return (
    '"' +
    s.replace(
      JSON_STRING_SPECIAL,
      (ch) =>
        JSON_ESCAPES[ch] ??
        "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"),
    ) +
    '"'
  );
}

function formatJsonFloat(value) {
  if (!Number.isFinite(value)) {
    // No JSON spelling exists; the canonical signing form spells it
    // the way the reference does, and such a packet simply cannot
    // cross the JSON encoding (SPEC section 2.2).
    return value > 0 ? "Infinity" : value < 0 ? "-Infinity" : "NaN";
  }
  // Python repr spelling, not JS String(): the reference switches to
  // exponent form below 1e-4 and at 1e16, JS below 1e-6 and at 1e21,
  // so String() spelled 1e16 and 0.00001 differently and the signing
  // bytes of a dict payload carrying such a float diverged.
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const sign = value < 0 ? "-" : "";
  const [mantissa, exp] = Math.abs(value).toExponential().split("e");
  const digits = mantissa.replace(".", "");
  const e = parseInt(exp, 10);
  if (e >= -4 && e < 16) {
    if (e >= digits.length - 1)
      return sign + digits + "0".repeat(e - (digits.length - 1)) + ".0";
    if (e >= 0) return sign + digits.slice(0, e + 1) + "." + digits.slice(e + 1);
    return sign + "0." + "0".repeat(-e - 1) + digits;
  }
  const mant = digits.length > 1 ? digits[0] + "." + digits.slice(1) : digits;
  const expSign = e < 0 ? "-" : "+";
  return `${sign}${mant}e${expSign}${String(Math.abs(e)).padStart(2, "0")}`;
}

export function canonicalJson(value, spaced = false) {
  const itemSep = spaced ? ", " : ",";
  const keySep = spaced ? ": " : ":";
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (value instanceof CborFloat) return formatJsonFloat(value.value);
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number")
    return Number.isInteger(value) ? String(value) : formatJsonFloat(value);
  if (typeof value === "string") return escapeJsonString(value);
  if (Array.isArray(value))
    return "[" + value.map((v) => canonicalJson(v, spaced)).join(itemSep) + "]";
  if (isPlainObject(value) && !(value instanceof Uint8Array) && !(value instanceof Map)) {
    const keys = Object.keys(value).sort();
    return (
      "{" +
      keys
        .map((k) => escapeJsonString(k) + keySep + canonicalJson(value[k], spaced))
        .join(itemSep) +
      "}"
    );
  }
  fail(`cannot JSON-encode ${typeof value}`);
}

// Strict JSON parsing for the packet encoding: repeated keys (at any
// level) and the NaN/Infinity literals are malformed (SPEC 2.2), and
// a float spelling (5.0, 5e0) stays a float so exact-type checks can
// reject it where an integer is required. `maxEntries`, when given,
// caps the container entries in total -- an object member once (key
// and value together), an array item once, nested containers adding
// their own, strings and scalars not entries -- charged as each
// entry starts, so the entry that crosses the cap is refused before
// it is materialized. Only the wire packet passes it (the same
// 1,024 as the CBOR frame cap, SPEC 2.2; the largest JSON packet
// any encoder here produces carries 21). `entryCaps`, when given
// as {topLevel, total}, is the store-and-forward file's pair of
// caps instead (storeLoadEntryCaps in store.mjs, the only caller
// that passes it): members of the top-level object, and every
// container entry in the text with those members included,
// crossing either throwing JsonEntryCapError at the crossing
// entry so the rest of the text is never parsed -- counting
// after a whole parse would save none of the parse. The
// top-level cap is checked first when one entry crosses both.
// Entries are charged as encountered, before the key is even
// read, so a repeated key counts toward both caps (conservative:
// a file whose repeated keys carry it past a cap is refused for
// the cap, not quarantined for the repetition), and a cap
// crossed before a later syntax error is reported as the cap.
// Without either argument the parse is uncapped, as before.
export function parseJsonStrict(text, maxEntries = null, entryCaps = null) {
  let pos = 0;
  let entries = 0;
  let topLevelEntries = 0;
  const err = (m) => fail(`malformed JSON: ${m} at ${pos}`);
  function chargeEntry(topLevel = false) {
    entries++;
    if (topLevel) topLevelEntries++;
    if (entryCaps !== null) {
      if (topLevel && topLevelEntries > entryCaps.topLevel)
        throw new JsonEntryCapError("top-level", entryCaps.topLevel);
      if (entries > entryCaps.total)
        throw new JsonEntryCapError("total", entryCaps.total);
    }
    if (maxEntries !== null && entries > maxEntries)
      fail(`JSON packet carries more than ${maxEntries} container entries`);
  }
  function skipWs() {
    while (pos < text.length && " \t\n\r".includes(text[pos])) pos++;
  }
  function parseValue(depth) {
    if (depth > MAX_DEPTH) err("nesting deeper than 64");
    skipWs();
    const ch = text[pos];
    if (ch === "{") return parseObject(depth);
    if (ch === "[") return parseArray(depth);
    if (ch === '"') return parseString();
    if (text.startsWith("true", pos)) { pos += 4; return true; }
    if (text.startsWith("false", pos)) { pos += 5; return false; }
    if (text.startsWith("null", pos)) { pos += 4; return null; }
    return parseNumber();
  }
  function parseObject(depth) {
    pos++; // {
    const obj = {};
    const seen = new Set();
    skipWs();
    if (text[pos] === "}") { pos++; return obj; }
    for (;;) {
      // Depth 0 is the top level itself; every nested object is
      // parsed at depth 1 or more.
      chargeEntry(depth === 0);
      skipWs();
      if (text[pos] !== '"') err("object key is not a string");
      const key = parseString();
      if (seen.has(key)) err("repeated JSON object key");
      seen.add(key);
      skipWs();
      if (text[pos] !== ":") err("expected ':'");
      pos++;
      obj[key] = parseValue(depth + 1);
      skipWs();
      if (text[pos] === ",") { pos++; continue; }
      if (text[pos] === "}") { pos++; return obj; }
      err("expected ',' or '}'");
    }
  }
  function parseArray(depth) {
    pos++; // [
    const items = [];
    skipWs();
    if (text[pos] === "]") { pos++; return items; }
    for (;;) {
      chargeEntry();
      items.push(parseValue(depth + 1));
      skipWs();
      if (text[pos] === ",") { pos++; continue; }
      if (text[pos] === "]") { pos++; return items; }
      err("expected ',' or ']'");
    }
  }
  function parseString() {
    pos++; // opening quote
    // The next character that is not ordinary string content —
    // the closing quote, a backslash or a raw control — is found
    // by pattern, and the ordinary run before it sliced whole,
    // as in escapeJsonString: non-ASCII, DEL and lone surrogates
    // are ordinary here and pass through in the slice.
    // Acceptance, refusal and the position each error names are
    // exactly the character-by-character parser's — an
    // unterminated string is refused at the end of the text, a
    // raw control is consumed before it is refused, a bad \u is
    // refused at its first hex digit — proved against that
    // parser kept as an oracle in test.mjs.
    let out = "";
    for (;;) {
      JSON_STRING_END.lastIndex = pos;
      const found = JSON_STRING_END.exec(text);
      if (found === null) {
        pos = text.length;
        err("unterminated string");
      }
      out += text.slice(pos, found.index);
      pos = found.index;
      const ch = text[pos++];
      if (ch === '"') return out;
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
      } else {
        err("raw control character in string");
      }
    }
  }
  function parseNumber() {
    const match = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(pos));
    if (!match) err("not a JSON value");
    // An integer past 4,300 digits is malformed, refused on its
    // digit count before any conversion: BigInt() on decimal text
    // is superlinear, so a ~1 MB frame carrying one ~1,000,000-digit
    // integer cost hundreds of milliseconds of synchronous CPU here
    // before any signature was checked (measured Dec/2026), while
    // 4,300 digits convert in well under a millisecond. The bound
    // is the Python reference's own -- its json.loads refuses an
    // integer past 4,300 digits (the interpreter's integer-string
    // conversion limit, sign not counted) -- so both parsers accept
    // and refuse the same integers, and an integer of hundreds of
    // digits still parses, leaving a store entry carrying one to be
    // dropped as a malformed entry rather than quarantining the
    // whole file. Float spellings are not capped: Number() on a
    // ~1 MB mantissa, fraction or exponent measured a few
    // milliseconds.
    if (!match[2] && !match[3] && match[1].length > 4300)
      err("integer with more than 4300 digits");
    pos += match[0].length;
    if (match[2] || match[3]) return new CborFloat(Number(match[0]));
    const value = Number(match[0]);
    return Number.isSafeInteger(value) ? value : BigInt(match[0]);
  }
  const value = parseValue(0);
  skipWs();
  if (pos !== text.length) err("trailing characters");
  return value;
}

// ---------------------------------------------------------------------------
// Identity and signatures (SPEC sections 3 and 5.1)

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function nodeIdFromPublicKey(pubkey) {
  return createHash("sha256").update(pubkey).digest("hex");
}

export function verifySignature(pubkey, message, signature) {
  if (pubkey.length !== 32 || signature.length !== 64) return false;
  try {
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkey)]),
      format: "der",
      type: "spki",
    });
    return cryptoVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

// Canonical base64 only (SPEC 2.2): the exact spelling the encoder
// produces. Junk, excess padding and non-zero trailing bits reject.
export function decodeBase64Canonical(text, what = "base64 field") {
  if (typeof text !== "string" || text.length % 4 !== 0)
    fail(`${what} is not canonical base64`);
  const bytes = Buffer.from(text, "base64");
  if (bytes.toString("base64") !== text)
    fail(`${what} is not canonical base64`);
  return bytes;
}

// ---------------------------------------------------------------------------
// Field-type helpers: exact types, never coerced (SPEC 2.2).

function isInt(value) {
  return typeof value === "number" && Number.isInteger(value);
}
function requireInt(value, what) {
  if (!isInt(value) && typeof value !== "bigint") fail(`${what} is not an integer`);
  return value;
}
function requireInt32(value, what) {
  requireInt(value, what);
  const v = Number(value);
  if (v < -2147483648 || v > 2147483647) fail(`${what} does not fit int32`);
  return v;
}
function requireBytes(value, length, what) {
  if (!(value instanceof Uint8Array)) fail(`${what} is not a byte string`);
  if (length !== null && value.length !== length)
    fail(`${what} is not ${length} bytes`);
  return Buffer.from(value);
}
function requireText(value, what) {
  if (typeof value !== "string") fail(`${what} is not text`);
  return value;
}
function requireMap(value, what) {
  if (!(value instanceof Map)) fail(`${what} is not a CBOR map`);
  return value;
}
function mapField(map, key, what) {
  if (!map.has(key)) fail(`${what} is missing key ${key}`);
  return map.get(key);
}
function requireOnlyKeys(map, allowed, what) {
  for (const key of map.keys())
    if (!allowed.includes(key))
      fail(`${what} carries unknown key ${boundedErrorToken(key)}`);
}
// Control frames carry exactly the encoder's keys (SPEC 6.3): every
// required key present, optional keys only where the frame defines
// them, and every key an exact integer — a float-, text- or
// bigint-spelled key is not the integer key it resembles.
function requireExactKeys(map, required, optional, what) {
  const allowed = new Set([...required, ...optional]);
  for (const key of map.keys())
    if (typeof key !== "number" || !Number.isInteger(key) || !allowed.has(key))
      fail(`${what} carries unknown key ${boundedErrorToken(key)}`);
  for (const key of required)
    if (!map.has(key)) fail(`${what} is missing key ${key}`);
}

// Timestamps: ISO 8601 UTC in JSON/signing form, integer microseconds
// since the Unix epoch in CBOR (SPEC 2.2 key 7).
export function microsToIso(micros) {
  const ms = Math.floor(micros / 1000);
  const rem = micros - ms * 1000;
  const date = new Date(ms);
  const pad = (n, w = 2) => String(n).padStart(w, "0");
  let out =
    `${pad(date.getUTCFullYear(), 4)}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}` +
    `T${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}`;
  // Euclidean remainder: ms % 1000 is negative before 1970, which
  // used to corrupt the fraction of a pre-epoch timestamp.
  const fraction = (((ms % 1000) + 1000) % 1000) * 1000 + rem;
  if (fraction !== 0) out += "." + pad(fraction, 6);
  return out + "+00:00";
}

export function isoToMicros(iso) {
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,6})?(\+00:00|Z)$/.exec(iso);
  if (!match)
    fail(`timestamp is not ISO 8601 UTC: ${boundedErrorToken(iso)}`);
  const [, y, mo, d, h, mi, s, frac] = match;
  // Date.UTC normalizes impossible dates (30 February, month 13,
  // hour 25) into a different instant instead of rejecting them;
  // build the date and check every field came back unchanged.
  const date = new Date(0);
  date.setUTCFullYear(+y, +mo - 1, +d);
  date.setUTCHours(+h, +mi, +s, 0);
  if (
    date.getUTCFullYear() !== +y ||
    date.getUTCMonth() !== +mo - 1 ||
    date.getUTCDate() !== +d ||
    date.getUTCHours() !== +h ||
    date.getUTCMinutes() !== +mi ||
    date.getUTCSeconds() !== +s
  )
    fail(`timestamp is not a real date: ${iso}`);
  const ms = date.getTime();
  const micros = frac ? Number(frac.slice(1).padEnd(6, "0")) : 0;
  return ms * 1000 + micros;
}

// ---------------------------------------------------------------------------
// Packets (SPEC section 2)

export const PACKET_TYPES = [
  "TEXT",
  "LOCATION",
  "SOS",
  "BROADCAST",
  "PAYMENT_INTENT",
  "ACK",
];

function payloadFromCbor(type, raw) {
  switch (type) {
    case "TEXT": {
      if (typeof raw === "string") return { encrypted: false, text: raw };
      if (Array.isArray(raw) && raw.length === 3) {
        const [eph, nonce, ciphertext] = raw.map((v, i) =>
          requireBytes(v, null, `encrypted TEXT envelope[${i}]`),
        );
        return {
          encrypted: true,
          ephemeral_pubkey: eph.toString("base64"),
          nonce: nonce.toString("base64"),
          ciphertext: ciphertext.toString("base64"),
        };
      }
      fail("TEXT payload is neither text nor a 3-part envelope");
      break;
    }
    case "LOCATION": {
      const map = requireMap(raw, "LOCATION payload");
      requireOnlyKeys(map, [1, 2, 3], "LOCATION payload");
      const payload = {
        latitude: requireNumber(mapField(map, 1, "LOCATION payload"), "latitude"),
        longitude: requireNumber(mapField(map, 2, "LOCATION payload"), "longitude"),
      };
      if (map.has(3)) payload.note = requireText(map.get(3), "LOCATION note");
      return payload;
    }
    case "SOS": {
      if (typeof raw === "string") return { text: raw };
      const map = requireMap(raw, "SOS payload");
      requireOnlyKeys(map, [1, 2, 3], "SOS payload");
      return {
        text: requireText(mapField(map, 1, "SOS payload"), "SOS text"),
        latitude: requireNumber(mapField(map, 2, "SOS payload"), "latitude"),
        longitude: requireNumber(mapField(map, 3, "SOS payload"), "longitude"),
      };
    }
    case "BROADCAST": {
      const map = requireMap(raw, "BROADCAST payload");
      requireOnlyKeys(map, [1, 2, 3], "BROADCAST payload");
      const official = mapField(map, 3, "BROADCAST payload");
      if (typeof official !== "boolean") fail("BROADCAST official is not a boolean");
      return {
        text: requireText(mapField(map, 1, "BROADCAST payload"), "BROADCAST text"),
        category: requireText(mapField(map, 2, "BROADCAST payload"), "BROADCAST category"),
        official,
      };
    }
    default: {
      // PAYMENT_INTENT / ACK: the dict as-is, JSON-shaped.
      return dictPayloadFromCbor(raw);
    }
  }
}

function requireNumber(value, what) {
  if (value instanceof CborFloat || isInt(value) || typeof value === "bigint")
    return value;
  fail(`${what} is not a number`);
}

function dictPayloadFromCbor(raw) {
  if (raw instanceof Map) {
    const obj = {};
    for (const [k, v] of raw) {
      if (typeof k !== "string") fail("dict payload key is not text");
      obj[k] = dictPayloadFromCbor(v);
    }
    return obj;
  }
  if (Array.isArray(raw)) return raw.map(dictPayloadFromCbor);
  if (raw instanceof Uint8Array) fail("dict payload carries a byte string");
  return raw;
}

function payloadToCbor(type, payload) {
  switch (type) {
    case "TEXT":
      if (payload.encrypted)
        return [
          decodeBase64Canonical(payload.ephemeral_pubkey, "ephemeral_pubkey"),
          decodeBase64Canonical(payload.nonce, "nonce"),
          decodeBase64Canonical(payload.ciphertext, "ciphertext"),
        ];
      return requireText(payload.text, "TEXT text");
    case "LOCATION": {
      const map = new Map([
        [1, payload.latitude],
        [2, payload.longitude],
      ]);
      if ("note" in payload) map.set(3, payload.note);
      return map;
    }
    case "SOS":
      if (!("latitude" in payload) && !("longitude" in payload))
        return requireText(payload.text, "SOS text");
      return new Map([
        [1, payload.text],
        [2, payload.latitude],
        [3, payload.longitude],
      ]);
    case "BROADCAST":
      return new Map([
        [1, payload.text],
        [2, payload.category],
        [3, payload.official],
      ]);
    default:
      return payload;
  }
}

// Authenticated TTL (hash chain): step(x) is the first 16 bytes
// of SHA-256(x). The originator draws a random 16-byte seed;
// packet_id is hex(step^6(seed)) and is covered by the signature,
// so it is a commitment to the chain, not a free UUID. The copy
// at TTL t carries ttl_proof = step^(5-t)(seed) — the seed itself
// at TTL 5 — in an unsigned field, and each relay advances the
// proof one step as it spends one hop (Packet.forwarded). A
// receiver checks step^(ttl+1)(ttl_proof) == bytes(packet_id):
// inflating the TTL would need a preimage of the proof, so a
// relay can only ever spend hops, never mint them.
export const MAX_PACKET_TTL = 5;
export const TTL_PROOF_BYTES = 16;

export function ttlProofStep(value) {
  return Buffer.from(
    createHash("sha256").update(value).digest().subarray(0, TTL_PROOF_BYTES),
  );
}

// The packet_id commitment and the TTL-5 proof for a fresh
// originator seed (16 random bytes; the caller draws them).
export function ttlChainFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== TTL_PROOF_BYTES)
    fail("TTL chain seed is not 16 bytes");
  let value = Buffer.from(seed);
  for (let i = 0; i <= MAX_PACKET_TTL; i++) value = ttlProofStep(value);
  return { packet_id: value.toString("hex"), ttl_proof: Buffer.from(seed) };
}

// Whether ttl_proof authenticates ttl against the signed
// packet_id commitment: 0 <= ttl <= 5, a 16-byte proof, and
// step^(ttl+1)(proof) equal to the packet_id bytes.
export function ttlProofValid(packetId, ttl, ttlProof) {
  if (!Number.isInteger(ttl) || ttl < 0 || ttl > MAX_PACKET_TTL)
    return false;
  if (!(ttlProof instanceof Uint8Array) || ttlProof.length !== TTL_PROOF_BYTES)
    return false;
  if (typeof packetId !== "string" || !/^[0-9a-fA-F]{32}$/.test(packetId))
    return false;
  let value = Buffer.from(ttlProof);
  for (let i = 0; i <= ttl; i++) value = ttlProofStep(value);
  return value.equals(Buffer.from(packetId, "hex"));
}

export class Packet {
  constructor(fields) {
    Object.assign(this, fields);
    // Own the proof buffer: a shallow spread of a packet must
    // never share it, or advancing one copy would rewrite the
    // other's proof in place.
    if (this.ttl_proof instanceof Uint8Array)
      this.ttl_proof = Buffer.from(this.ttl_proof);
  }

  // The relayed copy: one hop spent, the proof advanced one
  // step into a fresh buffer. The signature is untouched — it
  // covers neither ttl nor ttl_proof, and the proof is what
  // authenticates the new TTL against the signed packet_id.
  forwarded() {
    if (!Number.isInteger(this.ttl) || this.ttl < 1)
      throw new RangeError("cannot forward a packet with no hops left");
    return new Packet({
      ...this,
      ttl: this.ttl - 1,
      ttl_proof: ttlProofStep(this.ttl_proof),
    });
  }

  static fromBytes(buf) {
    buf = Buffer.from(buf);
    return buf[0] === 0x7b ? Packet.fromJsonBytes(buf) : Packet.fromCborBytes(buf);
  }

  static fromCborBytes(buf) {
    const map = requireMap(decodeCbor(buf), "packet");
    requireOnlyKeys(map, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], "packet");
    const version = requireInt(mapField(map, 1, "packet"), "packet version");
    if (version !== 2) fail(`unsupported CBOR packet version ${version}`);
    const typeCode = requireInt(mapField(map, 2, "packet"), "packet type code");
    if (typeCode < 0 || typeCode >= PACKET_TYPES.length)
      fail(`unknown packet type code ${typeCode}`);
    const type = PACKET_TYPES[typeCode];
    const packetIdRaw = mapField(map, 3, "packet");
    const packet_id =
      packetIdRaw instanceof Uint8Array
        ? requireBytes(packetIdRaw, 16, "packet_id").toString("hex")
        : requireText(packetIdRaw, "packet_id");
    const origin_pubkey = requireBytes(
      mapField(map, 4, "packet"),
      32,
      "origin_pubkey",
    );
    const destinationRaw = mapField(map, 5, "packet");
    const destination =
      destinationRaw instanceof Uint8Array
        ? requireBytes(destinationRaw, 32, "destination").toString("hex")
        : requireText(destinationRaw, "destination");
    const ttl = requireInt32(mapField(map, 6, "packet"), "ttl");
    const timestampUs = requireInt(mapField(map, 7, "packet"), "timestamp");
    const payload = payloadFromCbor(type, mapField(map, 8, "packet"));
    const signatureRaw = mapField(map, 9, "packet"); // always present
    const signature =
      signatureRaw === null
        ? null
        : requireBytes(signatureRaw, 64, "signature");
    const ttl_proof = requireBytes(
      mapField(map, 10, "packet"),
      TTL_PROOF_BYTES,
      "ttl_proof",
    );
    if (!ttlProofValid(packet_id, ttl, ttl_proof))
      fail("ttl_proof does not authenticate the ttl");
    return new Packet({
      type,
      packet_id,
      origin: nodeIdFromPublicKey(origin_pubkey),
      origin_pubkey,
      destination,
      ttl,
      timestamp: microsToIso(Number(timestampUs)),
      payload,
      signature,
      ttl_proof,
    });
  }

  static fromJsonBytes(buf) {
    let text;
    try {
      text = utf8Strict.decode(buf);
    } catch {
      fail("JSON packet is not valid UTF-8");
    }
    return Packet.fromDict(parseJsonStrict(text, MAX_FRAME_ENTRIES));
  }

  // Rebuild a packet from its JSON dict form (toDict), with the
  // same exact-type rules as the JSON wire encoding — this is how
  // a stored packet comes back from the store-and-forward file
  // (store.mjs), whose packet dict is the Python reference's
  // Packet.to_dict shape.
  static fromDict(obj) {
    if (!isPlainObject(obj) || Array.isArray(obj)) fail("JSON packet is not an object");
    const allowed = [
      "version", "type", "packet_id", "origin", "origin_pubkey",
      "destination", "ttl", "timestamp", "payload", "signature",
      "ttl_proof",
    ];
    for (const key of Object.keys(obj))
      if (!allowed.includes(key))
        fail(`JSON packet carries unknown field ${boundedErrorToken(key)}`);
    for (const key of allowed)
      if (!(key in obj)) fail(`JSON packet is missing field ${key}`);
    if (obj.version !== 1)
      fail(`unsupported JSON packet version ${boundedErrorToken(obj.version)}`);
    if (!PACKET_TYPES.includes(obj.type))
      fail(`unknown packet type ${boundedErrorToken(obj.type)}`);
    const origin_pubkey = decodeBase64Canonical(obj.origin_pubkey, "origin_pubkey");
    if (origin_pubkey.length !== 32) fail("origin_pubkey is not 32 bytes");
    const signature =
      obj.signature === null
        ? null
        : decodeBase64Canonical(obj.signature, "signature");
    if (signature !== null && signature.length !== 64)
      fail("signature is not 64 bytes");
    const ttl_proof = decodeBase64Canonical(obj.ttl_proof, "ttl_proof");
    if (ttl_proof.length !== TTL_PROOF_BYTES)
      fail(`ttl_proof is not ${TTL_PROOF_BYTES} bytes`);
    if (!isPlainObject(obj.payload) || Array.isArray(obj.payload))
      fail("payload is not an object");
    if (
      !ttlProofValid(
        requireText(obj.packet_id, "packet_id"),
        requireInt32(obj.ttl, "ttl"),
        ttl_proof,
      )
    )
      fail("ttl_proof does not authenticate the ttl");
    return new Packet({
      type: obj.type,
      packet_id: requireText(obj.packet_id, "packet_id"),
      origin: requireText(obj.origin, "origin"),
      origin_pubkey,
      destination: requireText(obj.destination, "destination"),
      ttl: requireInt32(obj.ttl, "ttl"),
      timestamp: requireText(obj.timestamp, "timestamp"),
      payload: obj.payload,
      signature,
      ttl_proof,
    });
  }

  fieldsForSigning() {
    return {
      destination: this.destination,
      origin: this.origin,
      origin_pubkey: this.origin_pubkey.toString("base64"),
      packet_id: this.packet_id,
      payload: this.payload,
      timestamp: this.timestamp,
      type: this.type,
    };
  }

  signingBytes() {
    return Buffer.from(canonicalJson(this.fieldsForSigning()), "utf8");
  }

  // Both halves: the signature over the signed fields (the
  // packet_id commitment included) and the ttl_proof chain
  // authenticating this copy's TTL against that commitment.
  verify() {
    if (this.signature === null) return false;
    if (!ttlProofValid(this.packet_id, this.ttl, this.ttl_proof))
      return false;
    if (nodeIdFromPublicKey(this.origin_pubkey) !== this.origin) return false;
    return verifySignature(this.origin_pubkey, this.signingBytes(), this.signature);
  }

  toCbor() {
    const map = new Map([
      [1, 2],
      [2, PACKET_TYPES.indexOf(this.type)],
      [3, Buffer.from(this.packet_id, "hex")],
      [4, this.origin_pubkey],
      [
        5,
        this.destination === "*"
          ? "*"
          : Buffer.from(this.destination, "hex"),
      ],
      [6, this.ttl],
      [7, isoToMicros(this.timestamp)],
      [8, payloadToCbor(this.type, this.payload)],
      [9, this.signature],
      [
        10,
        requireBytes(this.ttl_proof, TTL_PROOF_BYTES, "ttl_proof"),
      ],
    ]);
    return encodeCbor(map);
  }

  // The packet as a JSON-ready dict (bytes become base64), the
  // Python reference's Packet.to_dict shape — what the
  // store-and-forward file holds (store.mjs). The payload is
  // deep-copied through its canonical JSON spelling, so a float
  // payload value stays a float (CborFloat) and a big integer
  // stays exact: the signature covers that spelling, and a plain
  // JSON round-trip would silently respell 5.0 as 5.
  toDict() {
    return {
      type: this.type,
      packet_id: this.packet_id,
      origin: this.origin,
      origin_pubkey: this.origin_pubkey.toString("base64"),
      destination: this.destination,
      timestamp: this.timestamp,
      payload: parseJsonStrict(canonicalJson(this.payload)),
      version: 1,
      ttl: this.ttl,
      signature:
        this.signature === null ? null : this.signature.toString("base64"),
      ttl_proof: requireBytes(
        this.ttl_proof,
        TTL_PROOF_BYTES,
        "ttl_proof",
      ).toString("base64"),
    };
  }

  toJson() {
    return canonicalJson(this.toDict(), true);
  }
}

// The one wire spelling a node sends for a packet, or null when
// the packet has none: CBOR first, as the compact form, JSON
// when only it works -- and either only when it is proved
// FAITHFUL, because encoding can succeed and still produce a
// frame no receiver can accept, which is worse than an
// exception: the transport reports a neighbor reached, the
// receiver drops the frame as invalid, and the packet leaves
// store-and-forward without arriving anywhere (measured
// Dec/2026, simulation: every shape below relayed
// "successfully" to an empty inbox, with nothing left queued).
// The per-type CBOR forms are lossy for packets the schema gate
// tolerates: a newer sender's payload extra field is dropped
// (TEXT, LOCATION, SOS and BROADCAST alike), a bare
// {"text": ...} payload gains "encrypted": false, the timestamp
// travels as integer microseconds so a signed ...Z, millisecond
// or zero-fraction spelling decodes respelled +00:00 (and a
// year-9999 microsecond value no longer fits a JS number
// exactly), and a lone surrogate in a string becomes U+FFFD in
// UTF-8. All of it is signed content, so that frame verifies
// nowhere. A schema-valid payload can also have no CBOR
// encoding at all -- a BROADCAST without the category/official
// fields the CBOR form requires, an encrypted envelope whose
// fields are strings but not base64, a +00 or seven-digit
// timestamp the encoder cannot read, an integer past CBOR's
// 64-bit argument -- and the CBOR form spells
// packet_id/destination as raw bytes, so it only represents the
// canonical hex forms. Either way the JSON form is the spelling
// when it carries the packet whole, as in the Python node's
// transcode fallback (rmp/node.py _encode_for_profile,
// rmp/packet.py cbor_wire_bytes / json_wire_bytes) and the Rust
// Packet::faithful_frame; JSON is proved the same way, so a
// packet past the 1,024-entry wire cap, a free-form packet_id
// no decoder's ttl_proof check accepts, or a non-finite extra
// field (a legal JSON 1e999 on the way in, the malformed
// literal Infinity on the way out, SPEC section 2.2) answers
// null rather than bytes that die downstream. Both can fail at
// once, and a third party can sign such a packet on purpose.
// Null is a property of the packet, never a throw, so every
// caller -- relay, fragmentation, repair, delivery accounting,
// retry, the store's load gate -- drops or queues it honestly
// instead of letting a stranger's packet crash receive().
//
// The proof is a round trip, not a hand-kept list of the shapes
// above to drift from the codec: the frame must decode, through
// the very decoder a receiver runs, to the TTL, ttl_proof and
// signature unchanged and to the signed content as the
// canonical signing bytes themselves, which is the one
// comparison the signature cares about (key order and a NaN's
// payload bits are not signed content, and every signed field
// is in there). Its price is one decode and two canonical
// encodings of the frame just written, on the transmit, send
// and queue-load paths only; an ordinary packet pays it once,
// on its CBOR form, and never encodes JSON at all.
// `maxBytes`, when given, is the caller's receiver cap: a
// candidate past it is no spelling for that caller and is not
// even round-tripped, and the other encoding still gets its
// chance inside the cap -- so "null" there means no faithful
// spelling inside the cap, never merely that the compact form
// was lossy or the first form tried was too big. Without it the
// faithful spelling answers at whatever size it is, which is
// what a send-size refusal (it names the true size) and the
// inbox byte charge for a packet already honestly delivered
// here both need.
// Exact structural equality of two payload values: same keys,
// same strings (a native compare, however long), a float only
// ever equal to a float of the same value, an integer to the
// same integer of the same kind. Anything respelled -- a plain
// 1.5 against the CborFloat a decoder returns, a 1e21 against a
// BigInt -- answers false here and is judged by the signing
// bytes below, exactly as the Rust frame_carries_whole tries
// struct equality before serializing anything.
function exactValueEqual(one, other) {
  if (one instanceof CborFloat || other instanceof CborFloat)
    return (
      one instanceof CborFloat &&
      other instanceof CborFloat &&
      (Object.is(one.value, other.value) ||
        (Number.isNaN(one.value) && Number.isNaN(other.value)))
    );
  if (Array.isArray(one) || Array.isArray(other))
    return (
      Array.isArray(one) &&
      Array.isArray(other) &&
      one.length === other.length &&
      one.every((value, i) => exactValueEqual(value, other[i]))
    );
  if (isPlainObject(one) || isPlainObject(other)) {
    if (!isPlainObject(one) || !isPlainObject(other)) return false;
    if (one instanceof Uint8Array || other instanceof Uint8Array) return false;
    if (one instanceof Map || other instanceof Map) return false;
    const keys = Object.keys(one);
    return (
      keys.length === Object.keys(other).length &&
      keys.every(
        (key) => Object.hasOwn(other, key) && exactValueEqual(one[key], other[key]),
      )
    );
  }
  return Object.is(one, other);
}

// A lower bound on a value's canonical JSON length, stopping as
// soon as it passes `budget`: every code unit past ~ (DEL and
// everything non-ASCII) spells as a six-byte \u escape, a
// control, quote or backslash as at least two, the rest one;
// numbers count one and punctuation only what is certain. It
// can therefore never refuse a spelling that fits, and a
// hostile packet whose JSON escapes far past the receiver cap
// is refused by counting, not by building the escaped text
// whole only to measure it.
function jsonLengthLowerBound(value, budget) {
  if (typeof value === "string") {
    let total = 2;
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      total += code > 0x7e ? 6 : code < 0x20 || code === 0x22 || code === 0x5c ? 2 : 1;
      if (total > budget) return total;
    }
    return total;
  }
  if (Array.isArray(value)) {
    let total = 2;
    for (const item of value) {
      total += jsonLengthLowerBound(item, budget - total) + 1;
      if (total > budget) return total;
    }
    return total;
  }
  if (isPlainObject(value) && !(value instanceof CborFloat)) {
    let total = 2;
    for (const [key, item] of Object.entries(value)) {
      total +=
        jsonLengthLowerBound(key, budget - total) +
        jsonLengthLowerBound(item, budget - total) +
        2;
      if (total > budget) return total;
    }
    return total;
  }
  return 1;
}

export function encodePacket(packet, maxBytes = null) {
  let signing = null; // this packet's, at most once across candidates
  const faithful = (frame) => {
    if (maxBytes !== null && frame.length > maxBytes) return null;
    try {
      const decoded = Packet.fromBytes(frame);
      if (decoded.ttl !== packet.ttl) return null;
      if (!decoded.ttl_proof.equals(packet.ttl_proof)) return null;
      if ((decoded.signature === null) !== (packet.signature === null))
        return null;
      if (decoded.signature !== null && !decoded.signature.equals(packet.signature))
        return null;
      // Exact first, so an ordinary packet -- a near-cap one
      // included, its long text a native string compare -- pays
      // no signing-form serialization for the proof; only a
      // respelled or lossy candidate reaches the signing bytes.
      if (
        decoded.type === packet.type &&
        decoded.packet_id === packet.packet_id &&
        decoded.origin === packet.origin &&
        decoded.destination === packet.destination &&
        decoded.timestamp === packet.timestamp &&
        decoded.origin_pubkey.equals(packet.origin_pubkey) &&
        exactValueEqual(decoded.payload, packet.payload)
      )
        return frame;
      signing ??= packet.signingBytes();
      return decoded.signingBytes().equals(signing) ? frame : null;
    } catch {
      return null; // no receiver could decode it, or no signing form
    }
  };
  const cborFits =
    typeof packet.packet_id === "string" &&
    /^[0-9a-f]{32}$/.test(packet.packet_id) &&
    (packet.destination === "*" ||
      (typeof packet.destination === "string" &&
        /^[0-9a-f]{64}$/.test(packet.destination)));
  if (cborFits) {
    try {
      const frame = faithful(packet.toCbor());
      if (frame !== null) return frame;
    } catch {
      // No CBOR encoding: fall through to the JSON form.
    }
  }
  try {
    // The toDict field set spelled directly, not through
    // toJson(): toDict deep-copies the payload through a
    // canonical-JSON parse, and a hostile near-cap packet of
    // escaped characters paid that parse (300,000 \u escapes)
    // on top of the round trip -- hundreds of milliseconds of
    // synchronous CPU for a frame that is then refused for size
    // (measured Dec/2026). Spelling the payload as it stands
    // can only differ where the copy respelled a value (a plain
    // 1e21, a -0, a non-finite float's malformed literal), and
    // the round trip above is the judge of exactly that: a
    // spelling a receiver cannot decode back to the signed
    // bytes answers null either way.
    const dict = {
      type: packet.type,
      packet_id: packet.packet_id,
      origin: packet.origin,
      origin_pubkey: packet.origin_pubkey.toString("base64"),
      destination: packet.destination,
      timestamp: packet.timestamp,
      payload: packet.payload,
      version: 1,
      ttl: packet.ttl,
      signature:
        packet.signature === null
          ? null
          : packet.signature.toString("base64"),
      ttl_proof: requireBytes(
        packet.ttl_proof,
        TTL_PROOF_BYTES,
        "ttl_proof",
      ).toString("base64"),
    };
    if (
      maxBytes !== null &&
      jsonLengthLowerBound(dict, maxBytes) > maxBytes
    )
      return null; // past the cap by counting, never spelled
    return faithful(Buffer.from(canonicalJson(dict, true), "utf8"));
  } catch {
    return null; // no faithful spelling at all (see above)
  }
}

// ---------------------------------------------------------------------------
// Fragments (SPEC 6.5): {1:"RMP-FRAG", 2:packet_id, 3:index, 4:total,
// 5:chunk, 6:crc32(chunk), 7:destination?, 8:ttl?}. Keys 7/8 are
// optional for older implementations; when present they carry their
// exact type — a null is not a second spelling of absent.

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

export function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Control-frame bound (SPEC 6.3): every control frame — fragment,
// ACK, beacon, route update, rotation, revocation — fits one
// 200-byte LoRa frame. Decoders reject a longer frame before any
// CBOR decoding, so oversized junk costs no decode work, and
// encoders refuse to emit one.
export const MAX_CONTROL_FRAME_BYTES = 200;

// Wire-counter bound (SPEC sections 4.4 and 4.7): the beacon
// counter and the route sequence number both live in
// 1..MAX_WIRE_COUNTER, the positive int32 range every
// implementation can carry exactly. A frame past the cap is
// malformed whole, never clamped — a clamped counter or seqno is
// a value no origin issued, and equal clamped generations can
// close what feasibility exists to prevent. Without one shared
// cap, an honest node that stored a past-cap route would
// re-advertise it in 2-entry chunks that stricter peers drop
// whole, starving the innocent co-chunked destination.
export const MAX_WIRE_COUNTER = 2_147_483_647;

// One wire counter (beacon counter or route seqno), exact: the
// range is judged in BigInt before any Number conversion, because
// a CBOR integer past 2^53 decodes as a BigInt and Number(BigInt)
// would silently round it to a counter nobody signed.
function requireWireCounter(value, what) {
  requireInt(value, what);
  const exact = typeof value === "bigint" ? value : BigInt(value);
  if (exact < 1n || exact > BigInt(MAX_WIRE_COUNTER))
    fail(`${what} out of range: ${boundedErrorToken(value)}`);
  return Number(exact);
}

function requireControlFrameBytes(buf, what) {
  if (!(buf instanceof Uint8Array)) fail(`${what} frame is not bytes`);
  if (buf.length > MAX_CONTROL_FRAME_BYTES)
    fail(
      `${what} frame is ${buf.length} bytes, over the ` +
        `${MAX_CONTROL_FRAME_BYTES}-byte control-frame limit`,
    );
}

function controlFrameBytes(frame, what) {
  if (frame.length > MAX_CONTROL_FRAME_BYTES)
    fail(
      `${what} frame would be ${frame.length} bytes, over the ` +
        `${MAX_CONTROL_FRAME_BYTES}-byte control-frame limit`,
    );
  return frame;
}

// Fragment bounds (SPEC section 6.5, rmp/fragment.py): a fragment
// fits one 200-byte LoRa frame, carries at most 118 bytes of packet,
// and a packet is at most 128 fragments — so no fragmented packet
// is ever over 128 x 118 = 15,104 encoded bytes, whatever frame
// size a caller asks for.
export const MAX_FRAGMENT_BYTES = MAX_CONTROL_FRAME_BYTES;
export const FRAGMENT_PAYLOAD_BYTES = 118;
export const MAX_FRAGMENTS_PER_PACKET = 128;
export const MAX_FRAGMENTED_PACKET_BYTES =
  MAX_FRAGMENTS_PER_PACKET * FRAGMENT_PAYLOAD_BYTES; // 15,104

export function decodeFragment(buf) {
  requireControlFrameBytes(buf, "fragment");
  const map = requireMap(decodeCbor(buf), "fragment");
  requireExactKeys(map, [1, 2, 3, 4, 5, 6], [7, 8], "fragment");
  if (mapField(map, 1, "fragment") !== "RMP-FRAG") fail("not a fragment frame");
  const packet_id = requireBytes(
    mapField(map, 2, "fragment"),
    16,
    "fragment packet_id",
  ).toString("hex");
  const index = Number(requireInt(mapField(map, 3, "fragment"), "fragment index"));
  const total = Number(requireInt(mapField(map, 4, "fragment"), "fragment total"));
  const chunk = requireBytes(mapField(map, 5, "fragment"), null, "fragment chunk");
  const crc = requireInt(mapField(map, 6, "fragment"), "fragment crc");
  if (Number(crc) !== crc32(chunk)) fail("fragment CRC mismatch");
  const destination = map.has(7)
    ? requireBytes(map.get(7), 32, "fragment destination").toString("hex")
    : null;
  const ttl = map.has(8) ? requireInt32(map.get(8), "fragment ttl") : null;
  // The same range checks as rmp/fragment.py decode_fragment: an
  // out-of-range total/index/chunk/TTL is malformed, never a partial
  // reassembly waiting to happen.
  if (total < 1 || total > MAX_FRAGMENTS_PER_PACKET)
    fail("fragment total out of range");
  if (index < 0 || index >= total) fail("fragment index out of range");
  if (chunk.length > FRAGMENT_PAYLOAD_BYTES) fail("fragment chunk too large");
  if (ttl !== null && (ttl < 0 || ttl > 5)) fail("fragment ttl out of range");
  return { packet_id, index, total, chunk, destination, ttl };
}

export function encodeFragment(fragment) {
  const map = new Map([
    [1, "RMP-FRAG"],
    [2, Buffer.from(fragment.packet_id, "hex")],
    [3, fragment.index],
    [4, fragment.total],
    [5, fragment.chunk],
    [6, crc32(fragment.chunk)],
  ]);
  if (fragment.destination !== null && fragment.destination !== undefined)
    map.set(7, Buffer.from(fragment.destination, "hex"));
  if (fragment.ttl !== null && fragment.ttl !== undefined)
    map.set(8, fragment.ttl);
  return controlFrameBytes(encodeCbor(map), "fragment");
}

// Split an encoded packet into fragment frames of at most maxBytes
// (rmp/fragment.py fragment_bytes): 118-byte chunks, shrinking if a
// fragment ever comes out too large, so the size guarantee holds.
// `destination` is the unicast destination node_id written into every
// fragment so the destination can ACK a partial reassembly; omit it
// (or pass "*") for broadcasts. `ttl` is the packet version's TTL.
export function fragmentBytes(data, packetId, options = {}) {
  const {
    maxBytes = MAX_FRAGMENT_BYTES,
    destination = null,
    ttl = null,
  } = options;
  if (!(data instanceof Uint8Array) || data.length === 0)
    fail("cannot fragment empty data");
  // The byte cap is judged on the length alone, before the copy
  // below and before any slicing: data over 128 x 118 bytes can
  // never become at most 128 fragments of 118, so copying and
  // chunking it first (a 100 MB input paid a 100 MB copy and
  // some 847,000 chunk views) only buys the same refusal later.
  // Exactly the cap still fragments at the default frame size,
  // and a custom smaller frame inside the cap keeps the shrink
  // loop below, including its fragment-count refusal when the
  // smaller chunks no longer fit 128.
  if (data.length > MAX_FRAGMENTED_PACKET_BYTES)
    fail(
      `cannot fragment ${data.length} bytes, over the ` +
        `${MAX_FRAGMENTED_PACKET_BYTES}-byte limit ` +
        `(${MAX_FRAGMENTS_PER_PACKET} fragments of ` +
        `${FRAGMENT_PAYLOAD_BYTES} bytes)`,
    );
  data = Buffer.from(data);
  let chunkSize = FRAGMENT_PAYLOAD_BYTES;
  for (;;) {
    const chunks = [];
    for (let i = 0; i < data.length; i += chunkSize)
      chunks.push(data.subarray(i, i + chunkSize));
    const total = chunks.length;
    if (total > MAX_FRAGMENTS_PER_PACKET)
      fail(`packet needs ${total} fragments, over the limit of ${MAX_FRAGMENTS_PER_PACKET}`);
    const encoded = chunks.map((chunk, index) =>
      encodeFragment({
        packet_id: packetId,
        index,
        total,
        chunk,
        destination:
          destination !== null && destination !== "*" ? destination : null,
        ttl,
      }),
    );
    if (encoded.every((frag) => frag.length <= maxBytes) || chunkSize <= 16)
      return encoded;
    chunkSize -= 16; // header grew (large index/total); retry smaller
  }
}

// Reassembly with the Python reference's DoS limits
// (rmp/fragment.py): chunks of one (packet_id, total, destination,
// ttl) version, duplicates ignored, out-of-order fine, but at most
// `maxConcurrent` incomplete reassemblies and `maxTotalBytes` held
// across them. Fragments are unauthenticated, so refusing new
// packet versions at a full table would let a flood of junk
// first-fragments block every legitimate fragmented packet until
// the timeout, repeatably; instead, a fragment that needs a new
// partial at a full table evicts the partial with the fewest
// chunks held (ties: oldest first fragment, then earliest
// inserted) and takes its slot. A partial holding more chunks is
// protected until every other partial catches up, but a sustained
// flood still churns the slots — eviction raises the cost of
// blocking reassembly, it does not make blocking impossible, and
// an evicted packet relies on reliable retransmission or another
// flood copy to re-create its partial. A fragment that would push
// held bytes over the budget (counting the victim's bytes as freed
// when one would be evicted) is ignored, evicting and creating
// nothing. An incomplete reassembly older than `timeoutMs` (from
// its first fragment) is discarded, lazily on the next add() or by
// expire(). Without these limits, one neighbor flooding
// first-fragments of ever-new packet ids grew this table without
// bound for the whole run. The clock is injectable (`now`,
// milliseconds) so tests can move time without sleeping. The
// snapshot/chunks views exist so the node can ACK what it holds and
// remember a completed packet's chunk hashes (SPEC section 6.6).
export const REASSEMBLY_MAX_CONCURRENT = 16;
export const REASSEMBLY_MAX_TOTAL_BYTES = 1_000_000;
export const REASSEMBLY_TIMEOUT_MS = 60_000;

export class FragmentReassembler {
  constructor({
    maxConcurrent = REASSEMBLY_MAX_CONCURRENT,
    maxTotalBytes = REASSEMBLY_MAX_TOTAL_BYTES,
    timeoutMs = REASSEMBLY_TIMEOUT_MS,
    now = () => Date.now(),
  } = {}) {
    for (const [what, cap] of [
      ["maxConcurrent", maxConcurrent],
      ["maxTotalBytes", maxTotalBytes],
      ["timeoutMs", timeoutMs],
    ]) {
      if (!Number.isInteger(cap) || cap < 1)
        throw new TypeError(`${what} must be a positive integer`);
    }
    this.maxConcurrent = maxConcurrent;
    this.maxTotalBytes = maxTotalBytes;
    this.timeoutMs = timeoutMs;
    this._now = now;
    this.partials = new Map(); // key -> {total, chunks, receivedAt, bytes}
    this._bytesHeld = 0;
  }
  _key(packetId, total, destination, ttl) {
    return [packetId, total, destination ?? "", ttl ?? ""].join(":");
  }
  // Discard incomplete reassemblies older than the timeout.
  // Returns how many were discarded.
  expire(nowMs = this._now()) {
    let discarded = 0;
    for (const [key, partial] of this.partials) {
      if (nowMs - partial.receivedAt > this.timeoutMs) {
        this.partials.delete(key);
        this._bytesHeld -= partial.bytes;
        discarded++;
      }
    }
    return discarded;
  }
  pendingCount() {
    return this.partials.size;
  }
  bytesHeld() {
    return this._bytesHeld;
  }
  add(buf) {
    const completed = this.addWithChunks(buf);
    return completed === null ? null : completed.packet;
  }
  // Like add(), but a completion also returns the ordered chunks.
  addWithChunks(buf) {
    const fragment = decodeFragment(buf);
    this.expire();
    const key = this._key(
      fragment.packet_id,
      fragment.total,
      fragment.destination,
      fragment.ttl,
    );
    let partial = this.partials.get(key);
    if (!partial) {
      // A new partial at a full table evicts the least-progress
      // partial (fewest chunks; ties: oldest receivedAt, then
      // earliest inserted — Map iteration order, so only a strictly
      // better victim replaces the current candidate) instead of
      // being refused. The byte budget is checked first, with the
      // victim's bytes counted as freed: a refused fragment evicts
      // nothing and creates no (empty) partial.
      let victimKey = null;
      let victim = null;
      if (this.partials.size >= this.maxConcurrent) {
        for (const [candidateKey, candidate] of this.partials) {
          if (
            victim === null ||
            candidate.chunks.size < victim.chunks.size ||
            (candidate.chunks.size === victim.chunks.size &&
              candidate.receivedAt < victim.receivedAt)
          ) {
            victimKey = candidateKey;
            victim = candidate;
          }
        }
        if (victim === null) return null; // no victim available
      }
      const victimBytes = victim === null ? 0 : victim.bytes;
      if (
        this._bytesHeld - victimBytes + fragment.chunk.length >
        this.maxTotalBytes
      )
        return null; // would exceed the memory budget: ignore
      if (victim !== null) {
        this.partials.delete(victimKey);
        this._bytesHeld -= victim.bytes;
      }
      partial = {
        total: fragment.total,
        chunks: new Map(),
        receivedAt: this._now(),
        bytes: 0,
      };
      this.partials.set(key, partial);
    }
    if (partial.chunks.has(fragment.index)) return null; // duplicate
    if (this._bytesHeld + fragment.chunk.length > this.maxTotalBytes)
      return null; // would exceed the memory budget: ignore
    partial.chunks.set(fragment.index, fragment.chunk);
    partial.bytes += fragment.chunk.length;
    this._bytesHeld += fragment.chunk.length;
    if (partial.chunks.size !== partial.total) return null;
    const ordered = [];
    for (let i = 0; i < partial.total; i++) ordered.push(partial.chunks.get(i));
    this.partials.delete(key);
    this._bytesHeld -= partial.bytes;
    return { packet: Buffer.concat(ordered), chunks: ordered };
  }
  // What one partial version holds: {total, received: [indices]} or
  // null when that version is unknown (never seen, or completed).
  snapshot(packetId, { total, destination = null, ttl = null } = {}) {
    const partial = this.partials.get(
      this._key(packetId, total, destination, ttl),
    );
    if (!partial) return null;
    return {
      total: partial.total,
      received: [...partial.chunks.keys()].sort((a, b) => a - b),
    };
  }
}

// ---------------------------------------------------------------------------
// Signed link-layer frames. Each is a CBOR map whose key 1 is a marker
// string; the signature covers a prefix of the keys as canonical CBOR
// (the ttl, where present, is unsigned so relays can decrement it).

function signedFrame(buf, marker, what, requiredKeys) {
  // The 200-byte bound is checked before decoding: an oversized
  // control frame is rejected without paying a CBOR decode for it.
  requireControlFrameBytes(buf, what);
  const map = requireMap(decodeCbor(buf), what);
  if (mapField(map, 1, what) !== marker) fail(`not a ${what} frame`);
  requireExactKeys(map, requiredKeys, [], what);
  return map;
}

function prefixSigningBytes(map, lastKey) {
  const prefix = new Map();
  for (const [k, v] of map) if (k <= lastKey) prefix.set(k, v);
  return encodeCbor(prefix);
}

// ACK (SPEC 6.6): {1:"RMP-ACK", 2:packet_id, 3:total, 4:bitmap,
// 5:ttl, 6:signer_pubkey, 7:signature over keys 1-4}. Only the
// packet's destination may ACK it.
export function decodeAck(buf) {
  const map = signedFrame(buf, "RMP-ACK", "ACK", [1, 2, 3, 4, 5, 6, 7]);
  const packet_id = requireBytes(mapField(map, 2, "ACK"), 16, "ACK packet_id").toString("hex");
  const total = Number(requireInt(mapField(map, 3, "ACK"), "ACK total"));
  const bitmap = requireBytes(mapField(map, 4, "ACK"), null, "ACK bitmap");
  const ttl = requireInt32(mapField(map, 5, "ACK"), "ACK ttl");
  const signer_pubkey = requireBytes(mapField(map, 6, "ACK"), 32, "ACK signer_pubkey");
  const signature = requireBytes(mapField(map, 7, "ACK"), 64, "ACK signature");
  // The same structural checks as rmp/ack.py decode_ack: total in
  // range, bitmap exactly ceil(total/8) bytes with no bits past
  // total, TTL within bounds. Signature genuineness is verify()'s.
  if (total < 1 || total > MAX_FRAGMENTS_PER_PACKET)
    fail("ACK total out of range");
  if (bitmap.length !== Math.ceil(total / 8))
    fail("ACK bitmap has the wrong length");
  if (ttl < 0 || ttl > 5) fail("ACK ttl out of range");
  const received = [];
  for (let i = 0; i < total; i++)
    if (bitmap[i >> 3] & (1 << (i & 7))) received.push(i);
  const excessBits = bitmap.length * 8 - total;
  if (excessBits && bitmap[bitmap.length - 1] >> (8 - excessBits))
    fail("ACK bitmap has bits set past the fragment count");
  return {
    packet_id,
    total,
    bitmap,
    received,
    ttl,
    signer_pubkey,
    signature,
    signingBytes: () => prefixSigningBytes(map, 4),
    verify(destinationNodeId) {
      return (
        nodeIdFromPublicKey(signer_pubkey) === destinationNodeId &&
        verifySignature(signer_pubkey, prefixSigningBytes(map, 4), signature)
      );
    },
    // Signature valid for the signer key in the frame, whoever that
    // is — the check a relay can run before remembering/forwarding.
    verifySigner() {
      return this.verify(nodeIdFromPublicKey(signer_pubkey));
    },
  };
}

// The bytes an ACK signature covers (keys 1-4; the TTL is unsigned so
// relays can decrement it), for a node signing its own ACK.
export function ackSigningBytes({ packet_id, total, received }) {
  const bitmap = Buffer.alloc(Math.ceil(total / 8));
  for (const i of received) bitmap[i >> 3] |= 1 << (i & 7);
  return encodeCbor(
    new Map([
      [1, "RMP-ACK"],
      [2, Buffer.from(packet_id, "hex")],
      [3, total],
      [4, bitmap],
    ]),
  );
}

export function encodeAck(ack) {
  // Since v0.7 an ACK is always signed; an unsigned one never goes
  // on the wire (rmp/ack.py encode_ack).
  if (ack.signer_pubkey?.length !== 32 || ack.signature?.length !== 64)
    fail("ACK must be signed before encoding");
  const bitmap = Buffer.alloc(Math.ceil(ack.total / 8));
  for (const i of ack.received) bitmap[i >> 3] |= 1 << (i & 7);
  return controlFrameBytes(
    encodeCbor(
      new Map([
        [1, "RMP-ACK"],
        [2, Buffer.from(ack.packet_id, "hex")],
        [3, ack.total],
        [4, bitmap],
        [5, ack.ttl],
        [6, ack.signer_pubkey],
        [7, ack.signature],
      ]),
    ),
    "ACK",
  );
}

// Presence beacon (SPEC 4.4): {1:"RMP-BEACON", 2:signing_pubkey,
// 3:encryption_pubkey, 4:counter, 5:timestamp_us, 6:name,
// 7:signature over keys 1-6}.
export function decodeBeacon(buf) {
  const map = signedFrame(buf, "RMP-BEACON", "beacon", [1, 2, 3, 4, 5, 6, 7]);
  const signing_pubkey = requireBytes(mapField(map, 2, "beacon"), 32, "beacon signing_pubkey");
  const encryption_pubkey = requireBytes(mapField(map, 3, "beacon"), 32, "beacon encryption_pubkey");
  const counter = requireWireCounter(mapField(map, 4, "beacon"), "beacon counter");
  const timestamp_us = Number(requireInt(mapField(map, 5, "beacon"), "beacon timestamp_us"));
  const name = requireText(mapField(map, 6, "beacon"), "beacon name");
  const signature = requireBytes(mapField(map, 7, "beacon"), 64, "beacon signature");
  return {
    node_id: nodeIdFromPublicKey(signing_pubkey),
    signing_pubkey,
    encryption_pubkey,
    counter,
    timestamp_us,
    name,
    signature,
    signingBytes: () => prefixSigningBytes(map, 6),
    verify() {
      return verifySignature(signing_pubkey, prefixSigningBytes(map, 6), signature);
    },
  };
}

export function encodeBeacon(beacon) {
  // Creation refuses what decode would: a counter outside
  // 1..MAX_WIRE_COUNTER never goes on the wire from here (the node
  // resets its own counter to 1 at the cap, so an honest node
  // never asks).
  const counter = requireWireCounter(beacon.counter, "beacon counter");
  return controlFrameBytes(
    encodeCbor(
      new Map([
        [1, "RMP-BEACON"],
        [2, beacon.signing_pubkey],
        [3, beacon.encryption_pubkey],
        [4, counter],
        [5, beacon.timestamp_us],
        [6, beacon.name],
        [7, beacon.signature],
      ]),
    ),
    "beacon",
  );
}

// Key rotation (SPEC 4.6): {1:"RMP-ROTATE", 2:old_pubkey,
// 3:new_pubkey, 4:new_enc_pubkey, 5:timestamp_us, 6:ttl,
// 7:signature by the old key over keys 1-5}.
export function decodeRotation(buf) {
  const map = signedFrame(buf, "RMP-ROTATE", "rotation", [1, 2, 3, 4, 5, 6, 7]);
  const old_pubkey = requireBytes(mapField(map, 2, "rotation"), 32, "rotation old_pubkey");
  const new_pubkey = requireBytes(mapField(map, 3, "rotation"), 32, "rotation new_pubkey");
  const new_enc_pubkey = requireBytes(mapField(map, 4, "rotation"), 32, "rotation new_enc_pubkey");
  const timestamp_us = Number(requireInt(mapField(map, 5, "rotation"), "rotation timestamp_us"));
  const ttl = requireInt32(mapField(map, 6, "rotation"), "rotation ttl");
  const signature = requireBytes(mapField(map, 7, "rotation"), 64, "rotation signature");
  // The same 0..5 cap the other three implementations enforce
  // (Python rmp/rotation.py MAX_KEY_FRAME_TTL, Kotlin
  // Rotation.kt, the Rust node.rs handler) and the ACK decode
  // above. The TTL is unsigned, so without it an inflated copy
  // would flood past the TTL-5 radius and break the bounded
  // price of the node's better-TTL control-frame dedup (at most
  // 4 budget-charged forwards per frame per node, the TTL 2..5
  // staircase). TTL 0 still decodes: spent, applied locally,
  // never forwarded.
  if (ttl < 0 || ttl > 5) fail("rotation ttl out of range");
  return {
    old_node_id: nodeIdFromPublicKey(old_pubkey),
    new_node_id: nodeIdFromPublicKey(new_pubkey),
    old_pubkey,
    new_pubkey,
    new_enc_pubkey,
    timestamp_us,
    ttl,
    signature,
    signingBytes: () => prefixSigningBytes(map, 5),
    verify() {
      return verifySignature(old_pubkey, prefixSigningBytes(map, 5), signature);
    },
  };
}

export function encodeRotation(rotation) {
  return controlFrameBytes(
    encodeCbor(
      new Map([
        [1, "RMP-ROTATE"],
        [2, rotation.old_pubkey],
        [3, rotation.new_pubkey],
        [4, rotation.new_enc_pubkey],
        [5, rotation.timestamp_us],
        [6, rotation.ttl],
        [7, rotation.signature],
      ]),
    ),
    "rotation",
  );
}

// Revocation (SPEC 4.6): {1:"RMP-REVOKE", 2:pubkey, 3:revoker_pubkey,
// 4:reason, 5:timestamp_us, 6:ttl, 7:signature by the revoker over
// keys 1-5}. Counts only when the revoker is the key itself or a
// trusted official key.
export function decodeRevocation(buf) {
  const map = signedFrame(buf, "RMP-REVOKE", "revocation", [1, 2, 3, 4, 5, 6, 7]);
  const pubkey = requireBytes(mapField(map, 2, "revocation"), 32, "revocation pubkey");
  const revoker_pubkey = requireBytes(mapField(map, 3, "revocation"), 32, "revocation revoker_pubkey");
  const reason = requireText(mapField(map, 4, "revocation"), "revocation reason");
  const timestamp_us = Number(requireInt(mapField(map, 5, "revocation"), "revocation timestamp_us"));
  const ttl = requireInt32(mapField(map, 6, "revocation"), "revocation ttl");
  const signature = requireBytes(mapField(map, 7, "revocation"), 64, "revocation signature");
  // The same 0..5 cap as the rotation decode above, for the same
  // reason: parity with Python, Kotlin and Rust, no flooding
  // past the TTL-5 radius, and the better-TTL dedup staircase
  // stays bounded. TTL 0 still decodes.
  if (ttl < 0 || ttl > 5) fail("revocation ttl out of range");
  return {
    node_id: nodeIdFromPublicKey(pubkey),
    pubkey,
    revoker_pubkey,
    reason,
    timestamp_us,
    ttl,
    signature,
    signingBytes: () => prefixSigningBytes(map, 5),
    verify(trustedOfficials = new Set()) {
      const trusted = new Set(
        [...trustedOfficials].map((k) =>
          Buffer.isBuffer(k) || k instanceof Uint8Array
            ? Buffer.from(k).toString("hex")
            : k,
        ),
      );
      const authorized =
        revoker_pubkey.equals(pubkey) || trusted.has(revoker_pubkey.toString("hex"));
      return (
        authorized &&
        verifySignature(revoker_pubkey, prefixSigningBytes(map, 5), signature)
      );
    },
  };
}

export function encodeRevocation(revocation) {
  return controlFrameBytes(
    encodeCbor(
      new Map([
        [1, "RMP-REVOKE"],
        [2, revocation.pubkey],
        [3, revocation.revoker_pubkey],
        [4, revocation.reason],
        [5, revocation.timestamp_us],
        [6, revocation.ttl],
        [7, revocation.signature],
      ]),
    ),
    "revocation",
  );
}

// Route update (SPEC 4.7): {1:"RMP-ROUTE", 2:signer_pubkey,
// 3:[[destination, metric, seqno], ...], 4:signature over keys 1-3}.
// The table and the node wiring live in routing.mjs/node.mjs; this
// is the wire form, with the reference's structural validation
// (rmp/routing.py decode_route_update): at most 2 entries (a frame
// must fit LoRa), each destination 32 raw bytes, metric in
// [0, 65535] (65535 is a retraction), seqno in 1..MAX_WIRE_COUNTER
// (positive int32, the same cap as the beacon counter), no
// destination twice. Entries are sorted by destination in the
// signing bytes and on the wire, so the same table always signs
// and encodes the same bytes. A seqno past the cap is malformed
// whole-frame here, never clamped.
const MAX_ROUTES_PER_UPDATE = 2;
const INFINITY_METRIC = 65_535;

function sortedRouteEntries(entries) {
  return [...entries].sort((a, b) =>
    a.destination < b.destination ? -1 : a.destination > b.destination ? 1 : 0,
  );
}

export function routeUpdateSigningBytes(signerPubkey, entries) {
  // The seqno cap is judged here too, so signing (creation) and
  // verifying a hand-built update object refuse what decode would;
  // a decoded frame's entries already passed it.
  return encodeCbor(
    new Map([
      [1, "RMP-ROUTE"],
      [2, Buffer.from(signerPubkey)],
      [
        3,
        sortedRouteEntries(entries).map((e) => [
          Buffer.from(e.destination, "hex"),
          e.metric,
          requireWireCounter(e.seqno, "route entry seqno"),
        ]),
      ],
    ]),
  );
}

export function decodeRouteUpdate(buf) {
  const map = signedFrame(buf, "RMP-ROUTE", "route update", [1, 2, 3, 4]);
  const signer_pubkey = requireBytes(mapField(map, 2, "route update"), 32, "route signer_pubkey");
  const rawEntries = mapField(map, 3, "route update");
  if (!Array.isArray(rawEntries) || rawEntries.length > MAX_ROUTES_PER_UPDATE)
    fail(
      `route update has ${Array.isArray(rawEntries) ? rawEntries.length : "?"} ` +
        `entries, at most ${MAX_ROUTES_PER_UPDATE} allowed`,
    );
  const seenDestinations = new Set();
  const entries = rawEntries.map((entry) => {
    if (!Array.isArray(entry) || entry.length !== 3)
      fail("route entry is not a 3-element array");
    const destination = requireBytes(entry[0], 32, "route destination").toString("hex");
    const metric = requireInt(entry[1], "route metric");
    if (metric < 0 || metric > INFINITY_METRIC)
      fail(`route entry metric out of range: ${metric}`);
    const seqno = requireWireCounter(entry[2], "route entry seqno");
    if (seenDestinations.has(destination))
      fail(`route update lists ${destination} twice`);
    seenDestinations.add(destination);
    return { destination, metric: Number(metric), seqno };
  });
  const signature = requireBytes(mapField(map, 4, "route update"), 64, "route signature");
  return {
    signer_pubkey,
    entries,
    signature,
    signingBytes: () => routeUpdateSigningBytes(signer_pubkey, entries),
    verify(signerNodeId) {
      return (
        nodeIdFromPublicKey(signer_pubkey) === signerNodeId &&
        verifySignature(
          signer_pubkey,
          routeUpdateSigningBytes(signer_pubkey, entries),
          signature,
        )
      );
    },
  };
}

export function encodeRouteUpdate(update) {
  // Updates are always signed, and at most 2 entries fit a LoRa
  // frame — an unsigned or oversized update never goes on the wire
  // (rmp/routing.py encode_route_update). A seqno outside
  // 1..MAX_WIRE_COUNTER never does either, even in a hand-built
  // update that skipped the signing helpers.
  if (update.signer_pubkey?.length !== 32 || update.signature?.length !== 64)
    fail("route update must be signed before encoding");
  if (update.entries.length > MAX_ROUTES_PER_UPDATE)
    fail(
      `route update has ${update.entries.length} entries, at most ` +
        `${MAX_ROUTES_PER_UPDATE} fit a LoRa frame — split the table`,
    );
  return controlFrameBytes(
    encodeCbor(
      new Map([
        [1, "RMP-ROUTE"],
        [2, update.signer_pubkey],
        [
          3,
          sortedRouteEntries(update.entries).map((e) => [
            Buffer.from(e.destination, "hex"),
            e.metric,
            requireWireCounter(e.seqno, "route entry seqno"),
          ]),
        ],
        [4, update.signature],
      ]),
    ),
    "route update",
  );
}
