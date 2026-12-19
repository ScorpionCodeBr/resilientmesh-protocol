//! ResilientMesh Protocol (RMP) — fourth implementation: wire layer
//! and node.
//!
//! Written from `docs/SPEC.md` and the conformance vectors in
//! `android/core/src/test/resources/vectors.json` (see
//! `docs/INTEROP.md`), mirroring the scope of the JavaScript
//! implementation in `impl-js/` (wire layer `rmp.mjs`, node
//! `node.mjs`).
//!
//! Scope, honestly: this crate is the wire layer — canonical CBOR,
//! the JSON packet encoding, packet/fragment/ACK/beacon/rotation/
//! revocation/route-update frames, signature verification and
//! byte-identical re-encoding — plus a node ([`node`]) that joins a
//! mesh in simulation: signed beacons and neighbor discovery,
//! automatic E2EE, controlled-flooding relay, per-origin rate
//! limiting, fragmentation on send and reassembly on receive,
//! signed bitmap ACKs with selective retransmission, distance-
//! vector routing, key rotation and revocation, and
//! store-and-forward — plus transports ([`transport`]): the
//! emulated simulated medium and a real loopback-TCP transport,
//! mirroring `rmp/transports.py`, and persistence ([`identity`],
//! [`store`]): the identity as two PKCS#8 PEM blocks and the
//! store-and-forward queue as JSON, in the Python reference's file
//! formats, so a file written by one implementation loads in the
//! other. It has no radio.
//! Nothing here has ever run on a phone; the evidence is the
//! conformance-vector suite, the node unit tests, and the live
//! exchange with the Python reference in `tests/test_rs_interop.py`
//! (`cargo test`, simulation only).

pub mod identity;
pub mod node;
pub mod store;
pub mod transport;

pub use identity::{load_or_create_identity, Identity};
pub use node::{
    DeliveryResult, KeyRegistry, MeshNode, ReliableOptions, RevocationOutcome, RotationOutcome,
    MAX_PACKET_BYTES, MAX_PAYMENT_AMOUNT_CENTS, MAX_PAYMENT_MEMO_BYTES,
};
pub use store::{
    PacketStore, DEFAULT_MAX_AGE_SECONDS, DEFAULT_MAX_PACKETS, DEFAULT_MAX_STORE_BYTES,
};
pub use transport::{
    profile_by_name, Delivery, DeliveryRecord, LoopbackTcpTransport, SimulatedMedium, TcpNodeLink,
    Transmission, TransportProfile, BLE, LOOPBACK, LORA, MAX_TCP_CONNECTIONS, MAX_TCP_FRAME_BYTES,
    TCP_FRAME_DEADLINE, WIFI_DIRECT,
};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// A frame that does not follow the wire format (SPEC section 2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed(pub String);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed frame: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

pub type Result<T> = std::result::Result<T, Malformed>;

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(Malformed(message.into()))
}

/// An untrusted token as an error message may carry it: at most
/// 64 characters verbatim, so a short token's message is
/// byte-identical to interpolating it raw; a longer one keeps
/// its first 64 characters (characters, not bytes — a multibyte
/// token is never cut mid-character) followed by
/// `... (<N> characters total)` with the exact count. Without
/// this, one crafted frame could make the retained error string
/// as large as the frame itself — a 100,000-character unknown
/// JSON field produced a 100,042-character message, and a
/// 100,000-byte CBOR byte-string key some 300,000 characters of
/// `Debug` list (measured Dec/2026) — to be stored, logged or
/// forwarded by whoever handles the error. Local paths, numbers
/// and constants are not untrusted tokens and never pass here.
pub fn bounded_error_token(token: &str) -> String {
    let total = token.chars().count();
    if total <= 64 {
        token.to_string()
    } else {
        let head: String = token.chars().take(64).collect();
        format!("{head}... ({total} characters total)")
    }
}

/// A wire [`Value`] as an error message may carry it, in the
/// `Debug` spelling the messages always used. A text value's
/// token is its own string, so the count a truncated message
/// names is the string's, and the kept head stays quoted and
/// escaped exactly as `Debug` spells it; any other value's
/// token is its `Debug` rendering (a byte string, an array or a
/// map has no string of its own to count). A value whose token
/// fits 64 characters renders byte-identically to `{value:?}`.
fn bounded_value_token(value: &Value) -> String {
    match value {
        Value::Text(text) => format!("Text({:?})", bounded_error_token(text)),
        other => bounded_error_token(&format!("{other:?}")),
    }
}

/// A wire value. CBOR and the JSON packet encoding both distinguish
/// integers from floats, and the distinction is signed content (a
/// latitude spelled `1` and `1.0` are different packets), so they are
/// separate variants and are never coerced into each other.
///
/// Integers are `i128` internally: every CBOR integer (major type 0
/// up to `u64::MAX`, major type 1 down to `-1 - u64::MAX`) fits, so
/// decoding an extreme integer cannot overflow or panic. Encoding an
/// integer outside the CBOR 64-bit argument range is an error (the
/// bignum tags that could carry it are malformed in RMP frames).
///
/// Maps keep their entries in decode (or construction) order;
/// canonical encoding sorts them. Repeated keys are rejected on
/// decode and on canonical encode.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i128),
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    pub fn text(s: impl Into<String>) -> Value {
        Value::Text(s.into())
    }

    /// Look up an integer key in a map value.
    pub fn get_int_key(&self, key: i128) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries
                .iter()
                .find(|(k, _)| *k == Value::Int(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// Look up a text key in a map value.
    pub fn get_text_key(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(entries) => Some(entries),
            _ => None,
        }
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Value {
        Value::Int(v as i128)
    }
}
impl From<i32> for Value {
    fn from(v: i32) -> Value {
        Value::Int(v as i128)
    }
}
impl From<usize> for Value {
    fn from(v: usize) -> Value {
        Value::Int(v as i128)
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Value {
        Value::Float(v)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Value {
        Value::Bool(v)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Value {
        Value::Text(v.to_string())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Value {
        Value::Text(v)
    }
}
impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Value {
        Value::Bytes(v)
    }
}

// ---------------------------------------------------------------------------
// Canonical CBOR encoding (RFC 8949 deterministic encoding: shortest
// integer/length forms, map keys sorted by their encoded bytes,
// shortest exact float form).

fn encode_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if arg < 24 {
        out.push(mt | arg as u8);
    } else if arg < 256 {
        out.push(mt | 24);
        out.push(arg as u8);
    } else if arg < 65536 {
        out.push(mt | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg < 4294967296 {
        out.push(mt | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Half-precision bits if `value` is exactly representable, else
/// `None`. NaN/Infinity are exact by definition here.
fn float16_bits(value: f64) -> Option<u16> {
    if value.is_nan() {
        return Some(0x7e00);
    }
    if value == f64::INFINITY {
        return Some(0x7c00);
    }
    if value == f64::NEG_INFINITY {
        return Some(0xfc00);
    }
    let bits = value.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exp = ((bits >> 52) & 0x7ff) as i64;
    let frac = bits & ((1u64 << 52) - 1);
    if exp == 0 {
        // Zero or double subnormal: only zero survives in half precision.
        return if frac == 0 { Some(sign) } else { None };
    }
    let e = exp - 1023;
    if e > 15 {
        return None;
    }
    if e >= -14 {
        if frac & ((1u64 << 42) - 1) != 0 {
            return None;
        }
        return Some(sign | (((e + 15) as u16) << 10) | (frac >> 42) as u16);
    }
    // Half subnormal: value = (1.frac) * 2^e, mantissa scaled by 2^(e+24).
    let mantissa = (1u64 << 52) | frac;
    let shift = (-(e + 24) + 52) as u32;
    if shift > 63 {
        return None;
    }
    if mantissa & ((1u64 << shift) - 1) != 0 {
        return None;
    }
    Some(sign | (mantissa >> shift) as u16)
}

fn encode_float(value: f64, out: &mut Vec<u8>) {
    if let Some(half) = float16_bits(value) {
        out.push(0xf9);
        out.extend_from_slice(&half.to_be_bytes());
        return;
    }
    let f32_value = value as f32;
    if f32_value as f64 == value {
        out.push(0xfa);
        out.extend_from_slice(&f32_value.to_bits().to_be_bytes());
        return;
    }
    out.push(0xfb);
    out.extend_from_slice(&value.to_bits().to_be_bytes());
}

fn encode_into(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(true) => out.push(0xf5),
        Value::Bool(false) => out.push(0xf4),
        Value::Float(v) => encode_float(*v, out),
        Value::Int(v) => {
            if *v >= 0 {
                let arg =
                    u64::try_from(*v).map_err(|_| Malformed("integer does not fit CBOR".into()))?;
                encode_head(0, arg, out);
            } else {
                let arg = u64::try_from(-1 - *v)
                    .map_err(|_| Malformed("integer does not fit CBOR".into()))?;
                encode_head(1, arg, out);
            }
        }
        Value::Text(s) => {
            encode_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Value::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out)?;
            }
        }
        Value::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                encoded.push((encode_cbor(k)?, v));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in encoded.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return fail("repeated CBOR map key");
                }
            }
            encode_head(5, encoded.len() as u64, out);
            for (key_bytes, v) in encoded {
                out.extend_from_slice(&key_bytes);
                encode_into(v, out)?;
            }
        }
    }
    Ok(())
}

/// Encode a value as canonical CBOR.
pub fn encode_cbor(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(value, &mut out)?;
    Ok(out)
}

/// Encode map entries in the given order, without canonical sorting.
/// Only for tests that need the pre-canonical spelling a decoder must
/// still accept; encoders in this crate never use it.
pub fn encode_cbor_entries_unsorted(entries: &[(Value, Value)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_head(5, entries.len() as u64, &mut out);
    for (k, v) in entries {
        encode_into(k, &mut out)?;
        encode_into(v, &mut out)?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Strict CBOR decoding. SPEC section 2.2: a frame is exactly one
// definite-length value; repeated map keys, trailing bytes,
// indefinite lengths, tags, `undefined`, invalid UTF-8, nesting
// deeper than 64 and more than 1,024 container entries in total
// are malformed. Non-canonical map order and
// non-shortest float/int forms are accepted on decode (older frames
// still verify and relay, and come out canonical).

const MAX_DEPTH: usize = 64;

/// Most container entries one frame may carry in total (SPEC 2.2):
/// the sum over every map and array in the frame, a map entry
/// counting once, containers nested in keys or values adding their
/// own, strings and scalars not entries. The largest frame any
/// encoder here produces carries 20 (a payment-intent packet), but
/// payload extra fields from a newer sender are tolerated, so this
/// is generous headroom like the depth bound, not a fit. Without
/// it a ~1 MB map of ~200,000 entries was materialized whole before
/// any signature was checked (measured Dec/2026). Each container
/// is charged its declared count at its header, so the frame is
/// refused before the contents that cross the cap are built — and
/// the declared count never sizes an allocation past the cap.
const MAX_FRAME_ENTRIES: usize = 1_024;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    entries: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        if self.pos >= self.buf.len() {
            return fail("unexpected end of CBOR frame");
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return fail("unexpected end of CBOR frame");
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn argument(&mut self, info: u8) -> Result<u64> {
        match info {
            0..=23 => Ok(info as u64),
            24 => Ok(self.byte()? as u64),
            25 => Ok(u16::from_be_bytes(self.bytes(2)?.try_into().unwrap()) as u64),
            26 => Ok(u32::from_be_bytes(self.bytes(4)?.try_into().unwrap()) as u64),
            27 => Ok(u64::from_be_bytes(self.bytes(8)?.try_into().unwrap())),
            _ => fail("indefinite or reserved CBOR length"),
        }
    }

    fn length(&mut self, info: u8) -> Result<usize> {
        let len = self.argument(info)?;
        if len > self.buf.len() as u64 {
            return fail("CBOR length overruns frame");
        }
        Ok(len as usize)
    }

    /// A map/array count, charged against `MAX_FRAME_ENTRIES` at
    /// the header. The comparison runs on the u64 declaration, so
    /// a count past the cap is refused before it can size anything.
    fn container_length(&mut self, info: u8) -> Result<usize> {
        let len = self.argument(info)?;
        if len > (MAX_FRAME_ENTRIES - self.entries) as u64 {
            return fail(format!(
                "CBOR frame carries more than {MAX_FRAME_ENTRIES} container entries"
            ));
        }
        self.entries += len as usize;
        Ok(len as usize)
    }
}

fn decode_half(bits: u16) -> f64 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = (bits >> 10) & 0x1f;
    let frac = (bits & 0x3ff) as f64;
    if exp == 0 {
        sign * (frac / 1024.0) * 2f64.powi(-14)
    } else if exp == 31 {
        if frac == 0.0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        sign * (1.0 + frac / 1024.0) * 2f64.powi(exp as i32 - 15)
    }
}

fn decode_value(reader: &mut Reader, depth: usize) -> Result<Value> {
    if depth > MAX_DEPTH {
        return fail("CBOR nesting deeper than 64");
    }
    let initial = reader.byte()?;
    let major = initial >> 5;
    let info = initial & 0x1f;
    match major {
        0 => Ok(Value::Int(reader.argument(info)? as i128)),
        1 => Ok(Value::Int(-1 - reader.argument(info)? as i128)),
        2 => {
            let len = reader.length(info)?;
            Ok(Value::Bytes(reader.bytes(len)?.to_vec()))
        }
        3 => {
            let len = reader.length(info)?;
            let raw = reader.bytes(len)?;
            match std::str::from_utf8(raw) {
                Ok(s) => Ok(Value::Text(s.to_string())),
                Err(_) => fail("text string is not valid UTF-8"),
            }
        }
        4 => {
            let len = reader.container_length(info)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_value(reader, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        5 => {
            let len = reader.container_length(info)?;
            let mut entries = Vec::with_capacity(len);
            let mut seen: HashSet<Vec<u8>> = HashSet::new();
            for _ in 0..len {
                let key = decode_value(reader, depth + 1)?;
                // Repeated keys are judged by their canonical spelling,
                // so 1.0 in half and double precision still collide.
                if !seen.insert(encode_cbor(&key)?) {
                    return fail("repeated CBOR map key");
                }
                let value = decode_value(reader, depth + 1)?;
                entries.push((key, value));
            }
            Ok(Value::Map(entries))
        }
        6 => fail("CBOR tags are malformed in RMP frames"),
        _ => match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            25 => {
                let bits = u16::from_be_bytes(reader.bytes(2)?.try_into().unwrap());
                Ok(Value::Float(decode_half(bits)))
            }
            26 => {
                let bits = u32::from_be_bytes(reader.bytes(4)?.try_into().unwrap());
                Ok(Value::Float(f32::from_bits(bits) as f64))
            }
            27 => {
                let bits = u64::from_be_bytes(reader.bytes(8)?.try_into().unwrap());
                Ok(Value::Float(f64::from_bits(bits)))
            }
            _ => fail("CBOR simple value is malformed in RMP frames"),
        },
    }
}

/// Decode exactly one CBOR value; trailing bytes are malformed.
pub fn decode_cbor(buf: &[u8]) -> Result<Value> {
    let mut reader = Reader {
        buf,
        pos: 0,
        entries: 0,
    };
    let value = decode_value(&mut reader, 0)?;
    if reader.pos != reader.buf.len() {
        return fail("trailing bytes after CBOR frame");
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Canonical JSON (the packet signing form, SPEC section 2): sorted
// keys, no spaces, ASCII-escaped strings, Python-style float
// spelling. The spaced form (", " / ": ") is the JSON wire encoding.

/// `\u` and exactly four lowercase hex digits, written into
/// `out` directly: the `format!("\\u{code:04x}")` this replaced
/// allocated a string for every escaped character, so spelling a
/// non-ASCII text cost an allocation a character on top of the
/// text itself (measured Dec/2026). Callers pass a code at or
/// below 0xffff — a BMP character or one surrogate half — so
/// four digits are the whole spelling, never a truncation.
fn push_u_escape(out: &mut String, code: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\u");
    for shift in [12, 8, 4, 0] {
        out.push(HEX[((code >> shift) & 0xf) as usize] as char);
    }
}

pub(crate) fn escape_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let code = c as u32;
                if code <= 0xffff {
                    push_u_escape(out, code);
                } else {
                    // Astral characters escape as a UTF-16 surrogate pair,
                    // the way Python's json (ensure_ascii) and JS spell them.
                    let v = code - 0x10000;
                    push_u_escape(out, 0xd800 + (v >> 10));
                    push_u_escape(out, 0xdc00 + (v & 0x3ff));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python `repr(float)` spelling: shortest round-trip digits, fixed
/// notation unless the decimal point would sit at or before -4 or
/// past 16, then exponential with a signed at-least-two-digit
/// exponent; integral floats keep a trailing `.0` in fixed notation.
pub(crate) fn format_json_float(value: f64) -> String {
    if value.is_nan() {
        // No JSON spelling exists; the canonical signing form spells
        // it the way the reference does, and such a packet simply
        // cannot cross the JSON encoding (SPEC section 2.2).
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        }
        .to_string();
    }
    // Rust's LowerExp gives the shortest round-trip digits, e.g.
    // -15.7801 -> "-1.57801e1", 1796123456.789 -> "1.796123456789e9".
    let sci = format!("{value:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap();
    let exp10: i32 = exp.parse().unwrap();
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let decpt = exp10 + 1; // value = 0.digits * 10^decpt
    if decpt <= -4 || decpt > 16 {
        let mut out = format!("{sign}{}", &digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str(&format!(
            "e{}{:02}",
            if exp10 < 0 { "-" } else { "+" },
            exp10.abs()
        ));
        out
    } else if decpt <= 0 {
        format!("{sign}0.{}{digits}", "0".repeat((-decpt) as usize))
    } else if (decpt as usize) >= digits.len() {
        format!(
            "{sign}{digits}{}.0",
            "0".repeat(decpt as usize - digits.len())
        )
    } else {
        format!(
            "{sign}{}.{}",
            &digits[..decpt as usize],
            &digits[decpt as usize..]
        )
    }
}

fn canonical_json_into(value: &Value, spaced: bool, out: &mut String) -> Result<()> {
    let item_sep = if spaced { ", " } else { "," };
    let key_sep = if spaced { ": " } else { ":" };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Float(v) => out.push_str(&format_json_float(*v)),
        Value::Int(v) => out.push_str(&v.to_string()),
        Value::Text(s) => escape_json_string(s, out),
        Value::Bytes(_) => return fail("cannot JSON-encode a byte string"),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                canonical_json_into(item, spaced, out)?;
            }
            out.push(']');
        }
        Value::Map(entries) => {
            let mut pairs: Vec<(&str, &Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                match k {
                    Value::Text(s) => pairs.push((s.as_str(), v)),
                    _ => return fail("cannot JSON-encode a non-text map key"),
                }
            }
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            for pair in pairs.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return fail("repeated JSON object key");
                }
            }
            out.push('{');
            for (i, (k, v)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                escape_json_string(k, out);
                out.push_str(key_sep);
                canonical_json_into(v, spaced, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Canonical JSON: sorted keys, ASCII-escaped strings. `spaced`
/// selects the JSON wire form (", " / ": ") over the signing form.
pub fn canonical_json(value: &Value, spaced: bool) -> Result<String> {
    let mut out = String::new();
    canonical_json_into(value, spaced, &mut out)?;
    Ok(out)
}

// Strict JSON parsing for the packet encoding: repeated keys (at any
// level) and the NaN/Infinity literals are malformed (SPEC 2.2), and
// a float spelling (5.0, 5e0) stays a float so exact-type checks can
// reject it where an integer is required.
/// Which entry cap a capped JSON parse crossed, and the cap
/// itself. The parser stops at the entry that crosses it, so the
/// text is known to carry *more than* the cap and nothing exact
/// past that: no caller may report a total count from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonEntryCap {
    /// Members of the top-level object (the store file's queue
    /// entries, valid or not).
    TopObjectMembers(usize),
    /// Container entries in total: object members plus array
    /// items, at every level, the top level included.
    TotalEntries(usize),
}

/// Why a store-capped JSON parse failed: the text is malformed,
/// or it crossed an entry cap partway through. The store must
/// tell the two apart — malformed is quarantined, over a cap is
/// refused untouched — so the cap never travels as a message
/// string to be matched on.
pub(crate) enum CappedJsonError {
    Malformed(Malformed),
    EntryCap(JsonEntryCap),
}

struct JsonParser<'a> {
    /// The caller's text, parsed in place: `pos` is a byte index,
    /// always on a character boundary. Every structural character
    /// JSON defines is ASCII, and a UTF-8 multibyte sequence
    /// contains no byte below 0x80, so scanning bytes for
    /// punctuation, digits, escapes and raw controls can never
    /// mistake part of a character for structure; string runs
    /// between those bytes are copied as slices. This replaced a
    /// `Vec<char>` collected up front — some four bytes a
    /// character, the dominant memory cost of a store file at its
    /// byte cap, paid whole even when an entry cap refused the
    /// file at its first entries (measured Dec/2026).
    text: &'a str,
    pos: usize,
    /// Container entries seen so far, and the cap on them when
    /// the caller passes one: the wire packet's 1,024 (SPEC 2.2)
    /// or the store file's total. `None` parses uncapped.
    entries: usize,
    max_entries: Option<usize>,
    /// Members of the top-level object seen so far, and the
    /// store file's cap on them. Only the store load passes one;
    /// a top level that is not an object has no members to cap
    /// and is bounded by the total alone.
    top_members: usize,
    max_top_members: Option<usize>,
    /// The cap the parse stopped at, when it stopped at one.
    crossed: Option<JsonEntryCap>,
}

impl JsonParser<'_> {
    fn err<T>(&self, message: &str) -> Result<T> {
        // The position reported is a character index, as it was
        // when the parser held chars; `pos` is a byte index on a
        // character boundary, and converting it costs one scan of
        // the text already read, on the error path only.
        fail(format!(
            "malformed JSON: {message} at {}",
            self.text[..self.pos].chars().count()
        ))
    }

    /// One container entry starting: an object member (key and value
    /// together) or an array item, charged before it is built, so
    /// the entry that crosses a cap is refused unmaterialized and
    /// nothing past it is parsed at all. Charged as encountered,
    /// before the key is even read: a repeated key counts like
    /// any other member, so a member that is both repeated and
    /// one past a cap stops the parse at the cap, while a repeat
    /// within the caps stays the malformed JSON it always was.
    /// `top_object_member` also charges the store file's
    /// top-level cap, checked first when one member crosses both
    /// caps at once (either refusal is true; the top level is
    /// the one a queue file is judged by first). Counters
    /// saturate, so a cap saturated at `usize::MAX` by an extreme
    /// configuration can never wrap into a refusal.
    fn charge_entry(&mut self, top_object_member: bool) -> Result<()> {
        self.entries = self.entries.saturating_add(1);
        if top_object_member {
            self.top_members = self.top_members.saturating_add(1);
            if let Some(cap) = self.max_top_members {
                if self.top_members > cap {
                    self.crossed = Some(JsonEntryCap::TopObjectMembers(cap));
                    return fail(format!(
                        "JSON top-level object carries more than {cap} members"
                    ));
                }
            }
        }
        if let Some(cap) = self.max_entries {
            if self.entries > cap {
                self.crossed = Some(JsonEntryCap::TotalEntries(cap));
                // The wire packet's wording, kept exact: it is the
                // only caller this message reaches, because the
                // store load reads `crossed` and words its own
                // refusal.
                return fail(format!(
                    "JSON packet carries more than {cap} container entries"
                ));
            }
        }
        Ok(())
    }

    /// The byte at `pos`. Compared only against ASCII, which no
    /// byte of a multibyte character can equal (see the struct).
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn starts_with(&self, literal: &[u8]) -> bool {
        self.text.as_bytes()[self.pos..].starts_with(literal)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return self.err("nesting deeper than 64");
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(Value::Text(self.parse_string()?)),
            Some(_) if self.starts_with(b"true") => {
                self.pos += 4;
                Ok(Value::Bool(true))
            }
            Some(_) if self.starts_with(b"false") => {
                self.pos += 5;
                Ok(Value::Bool(false))
            }
            Some(_) if self.starts_with(b"null") => {
                self.pos += 4;
                Ok(Value::Null)
            }
            _ => self.parse_number(),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1; // {
        let mut entries: Vec<(Value, Value)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Map(entries));
        }
        loop {
            self.charge_entry(depth == 0)?;
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return self.err("object key is not a string");
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return self.err("repeated JSON object key");
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return self.err("expected ':'");
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            entries.push((Value::Text(key), value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Map(entries));
                }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.charge_entry(false)?;
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            // `char::to_digit` accepts ASCII digits and letters only,
            // so a byte at or past 0x80 is refused here, as the
            // character it starts was.
            match self.peek().and_then(|b| (b as char).to_digit(16)) {
                Some(d) => {
                    value = value * 16 + d;
                    self.pos += 1;
                }
                None => return self.err("bad \\u escape"),
            }
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            // Copy the run up to the next quote, escape or raw
            // control whole. All three are bytes below 0x80, so no
            // byte of a multibyte character ends the run early, and
            // both ends sit on character boundaries: the slice is
            // exactly the characters a char-at-a-time scan pushed,
            // DEL (0x7f) and every multibyte character included.
            let start = self.pos;
            let bytes = self.text.as_bytes();
            while self.pos < bytes.len() {
                let byte = bytes[self.pos];
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(&self.text[start..self.pos]);
            let Some(byte) = self.peek() else {
                return self.err("unterminated string");
            };
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    // The escaped character whole, not its first
                    // byte: a bad escape spelled with a multibyte
                    // character is refused past that character, the
                    // position the char parser reported.
                    let Some(esc) = self.text[self.pos..].chars().next() else {
                        return self.err("unterminated string");
                    };
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let first = self.parse_hex4()?;
                            if (0xd800..0xdc00).contains(&first) {
                                // High surrogate: only a following low
                                // surrogate makes a character. (A lone
                                // surrogate has no Rust String spelling,
                                // so it is malformed here.)
                                if self.peek() == Some(b'\\')
                                    && self.text.as_bytes().get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let second = self.parse_hex4()?;
                                    if !(0xdc00..0xe000).contains(&second) {
                                        return self.err("lone surrogate in string");
                                    }
                                    let code =
                                        0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                                    match char::from_u32(code) {
                                        Some(c) => out.push(c),
                                        None => return self.err("bad \\u escape"),
                                    }
                                } else {
                                    return self.err("lone surrogate in string");
                                }
                            } else if (0xdc00..0xe000).contains(&first) {
                                return self.err("lone surrogate in string");
                            } else {
                                match char::from_u32(first) {
                                    Some(c) => out.push(c),
                                    None => return self.err("bad \\u escape"),
                                }
                            }
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                // The run above stopped only at a quote, an escape
                // or a byte below 0x20, and a byte below 0x20 is
                // the raw control character itself.
                _ => return self.err("raw control character in string"),
            }
        }
    }

    fn parse_number(&mut self) -> Result<Value> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        // Integer part: 0, or a non-zero digit followed by digits.
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return self.err("not a JSON value"),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return self.err("not a JSON value");
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return self.err("not a JSON value");
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let text = &self.text[start..self.pos];
        if is_float {
            match text.parse::<f64>() {
                Ok(v) => Ok(Value::Float(v)),
                Err(_) => self.err("not a JSON value"),
            }
        } else {
            match text.parse::<i128>() {
                Ok(v) => Ok(Value::Int(v)),
                Err(_) => self.err("integer does not fit i128"),
            }
        }
    }
}

/// Parse JSON strictly (SPEC 2.2): repeated keys at any level, the
/// `NaN`/`Infinity` literals, trailing characters, raw control
/// characters and bad escapes are malformed. Float spellings stay
/// [`Value::Float`]; integers stay [`Value::Int`].
pub fn parse_json_strict(text: &str) -> Result<Value> {
    parse_json_strict_capped(text, None)
}

/// [`parse_json_strict`] with a cap on container entries in total
/// (SPEC 2.2): an object member counts once, an array item once,
/// nested containers add their own, strings and scalars are not
/// entries however long. The wire packet passes the same 1,024 as
/// the CBOR frame cap, against 21 for the largest JSON packet any
/// encoder here produces, because a ~1 MB packet of hundreds of
/// thousands of entries was materialized whole before any
/// signature was checked (measured Dec/2026); the store load has
/// its own two caps (`parse_json_store_capped`). The parser runs
/// byte-indexed over the caller's text and stops at the crossing
/// entry, so nothing proportional to the bytes past it is built
/// or scanned; a single string or scalar is still read whole
/// however long, which is the caller's byte cap to bound.
pub fn parse_json_strict_capped(text: &str, max_entries: Option<usize>) -> Result<Value> {
    parse_json_limits(text, max_entries, None).0
}

/// The store file's parse: [`parse_json_strict`] stopped inside
/// the parser at either entry cap — members of the top-level
/// object, or container entries in total at every level, the top
/// included — so a byte-capped file of tiny tokens is never
/// materialized whole just to be refused (see
/// `store::store_file_entry_caps` for the numbers). Exactly at a
/// cap parses; one entry past it returns
/// [`CappedJsonError::EntryCap`] with nothing past that entry
/// read, which also means a file malformed only *after* the
/// crossing entry is refused at the cap, not judged malformed —
/// the parse never reached the damage. Malformed before any
/// crossing stays malformed. Entries count as encountered,
/// repeated keys included (see `JsonParser::charge_entry`). The
/// parser runs byte-indexed over the file text the store already
/// read, so a file at the byte cap costs that text and the
/// entries up to the crossing, and no scan of the bytes past it;
/// the `Vec<char>` it used to collect first — some four bytes a
/// character, whole file, whatever the caps refused — is gone.
pub(crate) fn parse_json_store_capped(
    text: &str,
    max_top_members: usize,
    max_entries: usize,
) -> std::result::Result<Value, CappedJsonError> {
    let (value, crossed) = parse_json_limits(text, Some(max_entries), Some(max_top_members));
    match (value, crossed) {
        (Ok(value), _) => Ok(value),
        (Err(_), Some(cap)) => Err(CappedJsonError::EntryCap(cap)),
        (Err(error), None) => Err(CappedJsonError::Malformed(error)),
    }
}

fn parse_json_limits(
    text: &str,
    max_entries: Option<usize>,
    max_top_members: Option<usize>,
) -> (Result<Value>, Option<JsonEntryCap>) {
    let mut parser = JsonParser {
        text,
        pos: 0,
        entries: 0,
        max_entries,
        top_members: 0,
        max_top_members,
        crossed: None,
    };
    let value = parser.parse_value(0).and_then(|value| {
        parser.skip_ws();
        if parser.pos != parser.text.len() {
            return parser.err("trailing characters");
        }
        Ok(value)
    });
    (value, parser.crossed)
}

// ---------------------------------------------------------------------------
// Identity and signatures (SPEC sections 3 and 5.1)

/// `node_id` is the SHA-256 of the signing public key, hex.
pub fn node_id_from_public_key(pubkey: &[u8]) -> String {
    to_hex(&Sha256::digest(pubkey))
}

/// Verify an Ed25519 signature. Wrong key/signature lengths are
/// simply `false`. Uses strict verification (rejects small-order
/// public keys and non-canonical `S`), which the conformance
/// vectors pass.
pub fn verify_signature(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pubkey) = <[u8; 32]>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&pubkey) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(&signature))
        .is_ok()
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(BASE64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(BASE64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Canonical base64 only (SPEC 2.2): the exact spelling the encoder
/// produces. Junk characters, wrong length, excess/misplaced padding
/// and non-zero trailing bits reject.
pub fn decode_base64_canonical(text: &str, what: &str) -> Result<Vec<u8>> {
    let bad = || Malformed(format!("{what} is not canonical base64"));
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(bad());
    }
    let value_of = |c: u8| -> Option<u32> {
        BASE64_ALPHABET
            .iter()
            .position(|&a| a == c)
            .map(|p| p as u32)
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, quad) in bytes.chunks(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        let padding = quad.iter().filter(|&&c| c == b'=').count();
        if padding > 0 && (!last || padding > 2 || quad[4 - padding..].iter().any(|&c| c != b'=')) {
            return Err(bad());
        }
        let mut vals = [0u32; 4];
        for (j, &c) in quad.iter().enumerate() {
            if c == b'=' {
                vals[j] = 0;
            } else {
                vals[j] = value_of(c).ok_or_else(bad)?;
            }
        }
        // Non-zero trailing bits are a second spelling of the bytes.
        if padding == 1 && vals[2] & 0b11 != 0 {
            return Err(bad());
        }
        if padding == 2 && vals[1] & 0b1111 != 0 {
            return Err(bad());
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if padding < 2 {
            out.push((n >> 8) as u8);
        }
        if padding < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Strict hex: even length, hex digits only.
pub fn from_hex(text: &str, what: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return fail(format!("{what} is not hex"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(hi), Some(lo)) => out.push(((hi << 4) | lo) as u8),
            _ => return fail(format!("{what} is not hex")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Field-type helpers: exact types, never coerced (SPEC 2.2).

fn require_int(value: &Value, what: &str) -> Result<i128> {
    match value {
        Value::Int(v) => Ok(*v),
        _ => fail(format!("{what} is not an integer")),
    }
}

fn require_int32(value: &Value, what: &str) -> Result<i32> {
    let v = require_int(value, what)?;
    i32::try_from(v).map_err(|_| Malformed(format!("{what} does not fit int32")))
}

fn require_bytes<'a>(value: &'a Value, length: Option<usize>, what: &str) -> Result<&'a [u8]> {
    match value {
        Value::Bytes(b) => {
            if let Some(length) = length {
                if b.len() != length {
                    return fail(format!("{what} is not {length} bytes"));
                }
            }
            Ok(b)
        }
        _ => fail(format!("{what} is not a byte string")),
    }
}

fn require_text<'a>(value: &'a Value, what: &str) -> Result<&'a str> {
    match value {
        Value::Text(s) => Ok(s),
        _ => fail(format!("{what} is not text")),
    }
}

fn require_map<'a>(value: &'a Value, what: &str) -> Result<&'a [(Value, Value)]> {
    match value {
        Value::Map(entries) => Ok(entries),
        _ => fail(format!("{what} is not a CBOR map")),
    }
}

fn map_field<'a>(map: &'a [(Value, Value)], key: i128, what: &str) -> Result<&'a Value> {
    map.iter()
        .find(|(k, _)| *k == Value::Int(key))
        .map(|(_, v)| v)
        .ok_or_else(|| Malformed(format!("{what} is missing key {key}")))
}

fn require_only_keys(map: &[(Value, Value)], allowed: &[i128], what: &str) -> Result<()> {
    for (key, _) in map {
        match key {
            Value::Int(k) if allowed.contains(k) => {}
            other => {
                return fail(format!(
                    "{what} carries unknown key {}",
                    bounded_value_token(other)
                ))
            }
        }
    }
    Ok(())
}

/// Control frames carry exactly the keys their encoder writes
/// (SPEC 6.3): every key an exact integer, every required key
/// present once, no key outside `required` + `optional`, and no
/// repeats. A frame with an extra key is malformed even when
/// its signature over the signed prefix is genuine — the extra
/// key is unsigned content no receiver may act on.
fn require_exact_keys(
    map: &[(Value, Value)],
    required: &[i128],
    optional: &[i128],
    what: &str,
) -> Result<()> {
    let mut seen: Vec<i128> = Vec::with_capacity(map.len());
    for (key, _) in map {
        match key {
            Value::Int(k) if required.contains(k) || optional.contains(k) => {
                if seen.contains(k) {
                    return fail(format!("{what} repeats key {k}"));
                }
                seen.push(*k);
            }
            other => {
                return fail(format!(
                    "{what} carries unknown key {}",
                    bounded_value_token(other)
                ))
            }
        }
    }
    for key in required {
        if !seen.contains(key) {
            return fail(format!("{what} is missing key {key}"));
        }
    }
    Ok(())
}

/// Reject an oversized control frame before any CBOR decoding
/// (SPEC 6.3): control frames fit one 200-byte LoRa frame by
/// construction, so a longer frame is malformed whatever it
/// carries, and rejecting on length alone keeps a large junk
/// frame from costing a full decode per control type.
fn require_frame_len(buf: &[u8], max_bytes: usize, what: &str) -> Result<()> {
    if buf.len() > max_bytes {
        return fail(format!(
            "{what} frame is {} bytes, over the {max_bytes}-byte control-frame limit",
            buf.len()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Timestamps: ISO 8601 UTC in JSON/signing form, integer microseconds
// since the Unix epoch in CBOR (SPEC 2.2 key 7). Civil-date
// conversion is done by hand (Howard Hinnant's algorithms); no
// calendar dependency.

fn days_from_civil(y: i128, m: i128, d: i128) -> i128 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = (m + 9) % 12; // March = 0
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i128) -> (i128, i128, i128) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // March = 0
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Microseconds since the Unix epoch to ISO 8601 UTC, with a
/// six-digit fraction only when the instant is not a whole second,
/// and a `+00:00` suffix.
pub fn micros_to_iso(micros: i128) -> String {
    let days = micros.div_euclid(86_400_000_000);
    let mut rem = micros.rem_euclid(86_400_000_000);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600_000_000;
    rem %= 3_600_000_000;
    let minute = rem / 60_000_000;
    rem %= 60_000_000;
    let second = rem / 1_000_000;
    let frac = rem % 1_000_000;
    let year = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else {
        year.to_string()
    };
    let mut out = format!("{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if frac != 0 {
        out.push_str(&format!(".{frac:06}"));
    }
    out.push_str("+00:00");
    out
}

/// ISO 8601 UTC to microseconds since the Unix epoch. Accepts a `Z`
/// or `+00:00` suffix and 1–6 fractional digits; the date must be a
/// real calendar date (no normalization of e.g. February 30).
pub fn iso_to_micros(iso: &str) -> Result<i128> {
    let bad = || {
        Malformed(format!(
            "timestamp is not ISO 8601 UTC: {}",
            bounded_error_token(iso)
        ))
    };
    let bytes = iso.as_bytes();
    let digit = |i: usize| -> Result<i128> {
        match bytes.get(i) {
            Some(b) if b.is_ascii_digit() => Ok((b - b'0') as i128),
            _ => Err(bad()),
        }
    };
    let number = |start: usize, len: usize| -> Result<i128> {
        let mut value: i128 = 0;
        for i in start..start + len {
            value = value * 10 + digit(i)?;
        }
        Ok(value)
    };
    let expect = |i: usize, c: u8| -> Result<()> {
        if bytes.get(i) == Some(&c) {
            Ok(())
        } else {
            Err(bad())
        }
    };
    let year = number(0, 4)?;
    expect(4, b'-')?;
    let month = number(5, 2)?;
    expect(7, b'-')?;
    let day = number(8, 2)?;
    expect(10, b'T')?;
    let hour = number(11, 2)?;
    expect(13, b':')?;
    let minute = number(14, 2)?;
    expect(16, b':')?;
    let second = number(17, 2)?;
    let mut pos = 19;
    let mut frac_micros: i128 = 0;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        let mut value: i128 = 0;
        while matches!(bytes.get(pos), Some(b) if b.is_ascii_digit()) {
            if pos - start >= 6 {
                return Err(bad());
            }
            value = value * 10 + digit(pos)?;
            pos += 1;
        }
        let digits = pos - start;
        if digits == 0 {
            return Err(bad());
        }
        frac_micros = value * 10i128.pow((6 - digits) as u32);
    }
    let rest = &iso[pos..];
    if rest != "Z" && rest != "+00:00" {
        return Err(bad());
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return Err(bad()),
    };
    if day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return Err(bad());
    }
    let days = days_from_civil(year, month, day);
    Ok((((days * 24 + hour) * 60 + minute) * 60 + second) * 1_000_000 + frac_micros)
}

// ---------------------------------------------------------------------------
// Packets (SPEC section 2)

pub const PACKET_TYPES: [&str; 6] = [
    "TEXT",
    "LOCATION",
    "SOS",
    "BROADCAST",
    "PAYMENT_INTENT",
    "ACK",
];

fn require_number(value: &Value, what: &str) -> Result<Value> {
    match value {
        Value::Int(_) | Value::Float(_) => Ok(value.clone()),
        _ => fail(format!("{what} is not a number")),
    }
}

fn dict_payload_from_cbor(raw: &Value) -> Result<Value> {
    match raw {
        Value::Map(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                match k {
                    Value::Text(_) => out.push((k.clone(), dict_payload_from_cbor(v)?)),
                    _ => return fail("dict payload key is not text"),
                }
            }
            Ok(Value::Map(out))
        }
        Value::Array(items) => Ok(Value::Array(
            items
                .iter()
                .map(dict_payload_from_cbor)
                .collect::<Result<_>>()?,
        )),
        Value::Bytes(_) => fail("dict payload carries a byte string"),
        other => Ok(other.clone()),
    }
}

fn text_map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_string()), v))
            .collect(),
    )
}

fn payload_from_cbor(packet_type: &str, raw: &Value) -> Result<Value> {
    match packet_type {
        "TEXT" => {
            if let Value::Text(s) = raw {
                return Ok(text_map(vec![
                    ("encrypted", Value::Bool(false)),
                    ("text", Value::Text(s.clone())),
                ]));
            }
            if let Value::Array(items) = raw {
                if items.len() == 3 {
                    let mut parts = Vec::with_capacity(3);
                    for (i, item) in items.iter().enumerate() {
                        parts.push(
                            require_bytes(item, None, &format!("encrypted TEXT envelope[{i}]"))?
                                .to_vec(),
                        );
                    }
                    return Ok(text_map(vec![
                        ("encrypted", Value::Bool(true)),
                        ("ephemeral_pubkey", Value::Text(encode_base64(&parts[0]))),
                        ("nonce", Value::Text(encode_base64(&parts[1]))),
                        ("ciphertext", Value::Text(encode_base64(&parts[2]))),
                    ]));
                }
            }
            fail("TEXT payload is neither text nor a 3-part envelope")
        }
        "LOCATION" => {
            let map = require_map(raw, "LOCATION payload")?;
            require_only_keys(map, &[1, 2, 3], "LOCATION payload")?;
            let mut pairs = vec![
                (
                    "latitude",
                    require_number(map_field(map, 1, "LOCATION payload")?, "latitude")?,
                ),
                (
                    "longitude",
                    require_number(map_field(map, 2, "LOCATION payload")?, "longitude")?,
                ),
            ];
            if let Some(note) = raw.get_int_key(3) {
                pairs.push((
                    "note",
                    Value::Text(require_text(note, "LOCATION note")?.to_string()),
                ));
            }
            Ok(text_map(pairs))
        }
        "SOS" => {
            if let Value::Text(s) = raw {
                return Ok(text_map(vec![("text", Value::Text(s.clone()))]));
            }
            let map = require_map(raw, "SOS payload")?;
            require_only_keys(map, &[1, 2, 3], "SOS payload")?;
            Ok(text_map(vec![
                (
                    "text",
                    Value::Text(
                        require_text(map_field(map, 1, "SOS payload")?, "SOS text")?.to_string(),
                    ),
                ),
                (
                    "latitude",
                    require_number(map_field(map, 2, "SOS payload")?, "latitude")?,
                ),
                (
                    "longitude",
                    require_number(map_field(map, 3, "SOS payload")?, "longitude")?,
                ),
            ]))
        }
        "BROADCAST" => {
            let map = require_map(raw, "BROADCAST payload")?;
            require_only_keys(map, &[1, 2, 3], "BROADCAST payload")?;
            let official = match map_field(map, 3, "BROADCAST payload")? {
                Value::Bool(b) => *b,
                _ => return fail("BROADCAST official is not a boolean"),
            };
            Ok(text_map(vec![
                (
                    "text",
                    Value::Text(
                        require_text(map_field(map, 1, "BROADCAST payload")?, "BROADCAST text")?
                            .to_string(),
                    ),
                ),
                (
                    "category",
                    Value::Text(
                        require_text(
                            map_field(map, 2, "BROADCAST payload")?,
                            "BROADCAST category",
                        )?
                        .to_string(),
                    ),
                ),
                ("official", Value::Bool(official)),
            ]))
        }
        // PAYMENT_INTENT / ACK: the dict as-is, JSON-shaped.
        _ => dict_payload_from_cbor(raw),
    }
}

fn payload_field<'a>(payload: &'a Value, key: &str) -> Result<&'a Value> {
    payload
        .get_text_key(key)
        .ok_or_else(|| Malformed(format!("payload is missing field {key}")))
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Int(v)) => *v != 0,
        Some(Value::Float(v)) => *v != 0.0 && !v.is_nan(),
        Some(Value::Text(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

fn payload_to_cbor(packet_type: &str, payload: &Value) -> Result<Value> {
    if !matches!(payload, Value::Map(_)) {
        return fail("payload is not an object");
    }
    let int_map = |pairs: Vec<(i128, Value)>| {
        Value::Map(pairs.into_iter().map(|(k, v)| (Value::Int(k), v)).collect())
    };
    match packet_type {
        "TEXT" => {
            if truthy(payload.get_text_key("encrypted")) {
                let mut parts = Vec::with_capacity(3);
                for key in ["ephemeral_pubkey", "nonce", "ciphertext"] {
                    let text = require_text(payload_field(payload, key)?, key)?;
                    parts.push(Value::Bytes(decode_base64_canonical(text, key)?));
                }
                Ok(Value::Array(parts))
            } else {
                Ok(Value::Text(
                    require_text(payload_field(payload, "text")?, "TEXT text")?.to_string(),
                ))
            }
        }
        "LOCATION" => {
            let mut pairs = vec![
                (1, payload_field(payload, "latitude")?.clone()),
                (2, payload_field(payload, "longitude")?.clone()),
            ];
            if let Some(note) = payload.get_text_key("note") {
                pairs.push((3, note.clone()));
            }
            Ok(int_map(pairs))
        }
        "SOS" => {
            if payload.get_text_key("latitude").is_none()
                && payload.get_text_key("longitude").is_none()
            {
                Ok(Value::Text(
                    require_text(payload_field(payload, "text")?, "SOS text")?.to_string(),
                ))
            } else {
                Ok(int_map(vec![
                    (1, payload_field(payload, "text")?.clone()),
                    (2, payload_field(payload, "latitude")?.clone()),
                    (3, payload_field(payload, "longitude")?.clone()),
                ]))
            }
        }
        "BROADCAST" => Ok(int_map(vec![
            (1, payload_field(payload, "text")?.clone()),
            (2, payload_field(payload, "category")?.clone()),
            (3, payload_field(payload, "official")?.clone()),
        ])),
        // PAYMENT_INTENT / ACK: the dict as-is.
        _ => Ok(payload.clone()),
    }
}

/// Largest TTL a packet may carry. The TTL hash chain below is
/// built for exactly this bound: an originated packet starts at
/// `MAX_PACKET_TTL` and each relay spends one hop.
pub const MAX_PACKET_TTL: i32 = 5;

/// One step of the TTL hash chain: the first 16 bytes of
/// SHA-256. The originator draws a random 16-byte seed, signs
/// `packet_id = hex(step^6(seed))` as a commitment to that seed,
/// and sends the seed itself as the (unsigned) `ttl_proof` at
/// TTL 5. Each relay forwards `ttl - 1` with
/// `ttl_proof = step(ttl_proof)`, so at TTL `t` the proof is
/// `step^(5-t)(seed)` and a receiver checks
/// `step^(t+1)(proof) == bytes(packet_id)`. A relay can spend
/// hops but can never mint them back: raising the TTL would
/// need a preimage of the proof it holds.
pub fn ttl_chain_step(value: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(value);
    digest[..16].try_into().unwrap()
}

/// The `packet_id` an originator signs for a TTL-chain `seed`:
/// `hex(step^(MAX_PACKET_TTL+1)(seed))`, 32 lowercase hex
/// characters. The seed itself is the TTL-`MAX_PACKET_TTL`
/// proof; it is never signed and never sent again once relays
/// have advanced it.
pub fn ttl_chain_packet_id(seed: &[u8; 16]) -> String {
    let mut value = *seed;
    for _ in 0..=MAX_PACKET_TTL {
        value = ttl_chain_step(&value);
    }
    to_hex(&value)
}

/// A packet in either wire encoding. `payload` is the JSON-shaped
/// object (a [`Value::Map`] with text keys) in both encodings; the
/// CBOR per-type payload forms are converted on decode/encode.
/// `ttl_proof` is the unsigned TTL hash-chain proof for the
/// packet's current `ttl` (see [`ttl_chain_step`]): 16 bytes,
/// JSON field `ttl_proof` (canonical base64), CBOR key 10.
#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub packet_type: String,
    pub packet_id: String,
    pub origin: String,
    pub origin_pubkey: Vec<u8>,
    pub destination: String,
    pub ttl: i32,
    pub ttl_proof: Vec<u8>,
    pub timestamp: String,
    pub payload: Value,
    pub signature: Option<Vec<u8>>,
}

impl Packet {
    /// Dispatch on the first byte: `{` is JSON, anything else CBOR.
    pub fn from_bytes(buf: &[u8]) -> Result<Packet> {
        if buf.first() == Some(&b'{') {
            Packet::from_json_bytes(buf)
        } else {
            Packet::from_cbor_bytes(buf)
        }
    }

    pub fn from_cbor_bytes(buf: &[u8]) -> Result<Packet> {
        let decoded = decode_cbor(buf)?;
        let map = require_map(&decoded, "packet")?;
        require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], "packet")?;
        let version = require_int(map_field(map, 1, "packet")?, "packet version")?;
        if version != 2 {
            return fail(format!("unsupported CBOR packet version {version}"));
        }
        let type_code = require_int(map_field(map, 2, "packet")?, "packet type code")?;
        if !(0..PACKET_TYPES.len() as i128).contains(&type_code) {
            return fail(format!("unknown packet type code {type_code}"));
        }
        let packet_type = PACKET_TYPES[type_code as usize];
        let packet_id = match map_field(map, 3, "packet")? {
            Value::Bytes(_) => to_hex(require_bytes(
                map_field(map, 3, "packet")?,
                Some(16),
                "packet_id",
            )?),
            other => require_text(other, "packet_id")?.to_string(),
        };
        let origin_pubkey =
            require_bytes(map_field(map, 4, "packet")?, Some(32), "origin_pubkey")?.to_vec();
        let destination = match map_field(map, 5, "packet")? {
            Value::Bytes(_) => to_hex(require_bytes(
                map_field(map, 5, "packet")?,
                Some(32),
                "destination",
            )?),
            other => require_text(other, "destination")?.to_string(),
        };
        let ttl = require_int32(map_field(map, 6, "packet")?, "ttl")?;
        let timestamp_us = require_int(map_field(map, 7, "packet")?, "timestamp")?;
        let payload = payload_from_cbor(packet_type, map_field(map, 8, "packet")?)?;
        // Key 9 is always present; null is unsigned, a missing key is
        // not a second spelling of unsigned.
        let signature = match map_field(map, 9, "packet")? {
            Value::Null => None,
            other => Some(require_bytes(other, Some(64), "signature")?.to_vec()),
        };
        // Key 10, the TTL hash-chain proof, is always present and
        // always exactly 16 bytes; a packet without it predates
        // authenticated TTL and is malformed, not a second
        // spelling of a packet with one.
        let ttl_proof =
            require_bytes(map_field(map, 10, "packet")?, Some(16), "ttl_proof")?.to_vec();
        let packet = Packet {
            packet_type: packet_type.to_string(),
            packet_id,
            origin: node_id_from_public_key(&origin_pubkey),
            origin_pubkey,
            destination,
            ttl,
            ttl_proof,
            timestamp: micros_to_iso(timestamp_us),
            payload,
            signature,
        };
        if !packet.ttl_proof_valid() {
            return fail("ttl_proof does not authenticate the ttl");
        }
        Ok(packet)
    }

    pub fn from_json_bytes(buf: &[u8]) -> Result<Packet> {
        let text = match std::str::from_utf8(buf) {
            Ok(t) => t,
            Err(_) => return fail("JSON packet is not valid UTF-8"),
        };
        Packet::from_dict(&parse_json_strict_capped(text, Some(MAX_FRAME_ENTRIES))?)
    }

    /// Rebuild a packet from its JSON dict form ([`Packet::to_dict`]),
    /// with the same exact-type rules as the JSON wire encoding —
    /// this is how a stored packet comes back from the
    /// store-and-forward file ([`crate::store`]), whose packet dict
    /// is the Python reference's `Packet.to_dict` shape.
    pub fn from_dict(obj: &Value) -> Result<Packet> {
        let entries = match obj {
            Value::Map(entries) => entries,
            _ => return fail("JSON packet is not an object"),
        };
        const ALLOWED: [&str; 11] = [
            "version",
            "type",
            "packet_id",
            "origin",
            "origin_pubkey",
            "destination",
            "ttl",
            "ttl_proof",
            "timestamp",
            "payload",
            "signature",
        ];
        for (key, _) in entries {
            match key {
                Value::Text(k) if ALLOWED.contains(&k.as_str()) => {}
                other => {
                    return fail(format!(
                        "JSON packet carries unknown field {}",
                        bounded_value_token(other)
                    ))
                }
            }
        }
        for key in ALLOWED {
            if obj.get_text_key(key).is_none() {
                return fail(format!("JSON packet is missing field {key}"));
            }
        }
        let field = |key: &str| obj.get_text_key(key).unwrap();
        if field("version") != &Value::Int(1) {
            return fail(format!(
                "unsupported JSON packet version {}",
                bounded_value_token(field("version"))
            ));
        }
        let packet_type = match field("type") {
            Value::Text(t) if PACKET_TYPES.contains(&t.as_str()) => t.clone(),
            other => {
                return fail(format!(
                    "unknown packet type {}",
                    bounded_value_token(other)
                ))
            }
        };
        let origin_pubkey = decode_base64_canonical(
            require_text(field("origin_pubkey"), "origin_pubkey")?,
            "origin_pubkey",
        )?;
        if origin_pubkey.len() != 32 {
            return fail("origin_pubkey is not 32 bytes");
        }
        let signature = match field("signature") {
            Value::Null => None,
            other => {
                let bytes =
                    decode_base64_canonical(require_text(other, "signature")?, "signature")?;
                if bytes.len() != 64 {
                    return fail("signature is not 64 bytes");
                }
                Some(bytes)
            }
        };
        if !matches!(field("payload"), Value::Map(_)) {
            return fail("payload is not an object");
        }
        // Required, canonical base64, exactly 16 bytes — a stored
        // packet from before authenticated TTL has no ttl_proof
        // and is dropped on load, never resurrected without one.
        let ttl_proof =
            decode_base64_canonical(require_text(field("ttl_proof"), "ttl_proof")?, "ttl_proof")?;
        if ttl_proof.len() != 16 {
            return fail("ttl_proof is not 16 bytes");
        }
        let packet = Packet {
            packet_type,
            packet_id: require_text(field("packet_id"), "packet_id")?.to_string(),
            origin: require_text(field("origin"), "origin")?.to_string(),
            origin_pubkey,
            destination: require_text(field("destination"), "destination")?.to_string(),
            ttl: require_int32(field("ttl"), "ttl")?,
            ttl_proof,
            timestamp: require_text(field("timestamp"), "timestamp")?.to_string(),
            payload: field("payload").clone(),
            signature,
        };
        if !packet.ttl_proof_valid() {
            return fail("ttl_proof does not authenticate the ttl");
        }
        Ok(packet)
    }

    fn fields_for_signing(&self) -> Value {
        text_map(vec![
            ("destination", Value::Text(self.destination.clone())),
            ("origin", Value::Text(self.origin.clone())),
            (
                "origin_pubkey",
                Value::Text(encode_base64(&self.origin_pubkey)),
            ),
            ("packet_id", Value::Text(self.packet_id.clone())),
            ("payload", self.payload.clone()),
            ("timestamp", Value::Text(self.timestamp.clone())),
            ("type", Value::Text(self.packet_type.clone())),
        ])
    }

    /// The canonical-JSON bytes the signature covers (ttl,
    /// ttl_proof, version and the signature itself are left out,
    /// SPEC section 2): the TTL is authenticated by the hash
    /// chain against the signed `packet_id` commitment instead,
    /// so a relay can spend a hop without re-signing.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json(&self.fields_for_signing(), false)?.into_bytes())
    }

    /// True when `ttl_proof` authenticates this packet's `ttl`
    /// against the signed `packet_id` commitment:
    /// `0 <= ttl <= MAX_PACKET_TTL`, the proof is 16 bytes, and
    /// `step^(ttl+1)(proof) == bytes(packet_id)` with `packet_id`
    /// in its canonical lowercase-hex spelling. An inflated TTL
    /// fails here — the copy holds only the advanced proof, and
    /// the earlier chain values are preimages it cannot produce.
    pub fn ttl_proof_valid(&self) -> bool {
        if !(0..=MAX_PACKET_TTL).contains(&self.ttl) || self.ttl_proof.len() != 16 {
            return false;
        }
        let Ok(packet_id) = from_hex(&self.packet_id, "packet_id") else {
            return false;
        };
        if packet_id.len() != 16 || to_hex(&packet_id) != self.packet_id {
            return false;
        }
        let mut value: [u8; 16] = self.ttl_proof.as_slice().try_into().unwrap();
        for _ in 0..=self.ttl {
            value = ttl_chain_step(&value);
        }
        value.as_slice() == packet_id.as_slice()
    }

    /// The copy a relay forwards: one hop spent (`ttl - 1`) and
    /// the proof advanced one chain step, so the forwarded copy
    /// still authenticates its (lower) TTL. There is no inverse:
    /// no relay can raise a packet's TTL back up.
    pub fn forwarded(&self) -> Packet {
        let mut forwarded = self.clone();
        forwarded.ttl -= 1;
        forwarded.ttl_proof = ttl_chain_step(&self.ttl_proof).to_vec();
        forwarded
    }

    /// True only when the signature verifies AND the TTL proof
    /// authenticates the TTL: either one alone is not a genuine
    /// packet copy.
    pub fn verify(&self) -> bool {
        let Some(signature) = &self.signature else {
            return false;
        };
        if node_id_from_public_key(&self.origin_pubkey) != self.origin {
            return false;
        }
        if !self.ttl_proof_valid() {
            return false;
        }
        match self.signing_bytes() {
            Ok(bytes) => verify_signature(&self.origin_pubkey, &bytes, signature),
            Err(_) => false,
        }
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let type_code = PACKET_TYPES
            .iter()
            .position(|t| *t == self.packet_type)
            .ok_or_else(|| {
                Malformed(format!(
                    "unknown packet type {}",
                    bounded_error_token(&self.packet_type)
                ))
            })?;
        let destination = if self.destination == "*" {
            Value::Text("*".to_string())
        } else {
            Value::Bytes(from_hex(&self.destination, "destination")?)
        };
        let map = Value::Map(vec![
            (Value::Int(1), Value::Int(2)),
            (Value::Int(2), Value::Int(type_code as i128)),
            (
                Value::Int(3),
                Value::Bytes(from_hex(&self.packet_id, "packet_id")?),
            ),
            (Value::Int(4), Value::Bytes(self.origin_pubkey.clone())),
            (Value::Int(5), destination),
            (Value::Int(6), Value::Int(self.ttl as i128)),
            (Value::Int(7), Value::Int(iso_to_micros(&self.timestamp)?)),
            (
                Value::Int(8),
                payload_to_cbor(&self.packet_type, &self.payload)?,
            ),
            (
                Value::Int(9),
                match &self.signature {
                    Some(sig) => Value::Bytes(sig.clone()),
                    None => Value::Null,
                },
            ),
            (Value::Int(10), Value::Bytes(self.ttl_proof.clone())),
        ]);
        encode_cbor(&map)
    }

    /// The packet as a JSON-ready dict (bytes become base64), the
    /// Python reference's `Packet.to_dict` shape — what the
    /// store-and-forward file holds ([`crate::store`]). The payload
    /// keeps its exact [`Value`] types, so a float payload value
    /// stays a float and a big integer stays exact: the signature
    /// covers that spelling.
    pub fn to_dict(&self) -> Value {
        text_map(vec![
            ("type", Value::Text(self.packet_type.clone())),
            ("packet_id", Value::Text(self.packet_id.clone())),
            ("origin", Value::Text(self.origin.clone())),
            (
                "origin_pubkey",
                Value::Text(encode_base64(&self.origin_pubkey)),
            ),
            ("destination", Value::Text(self.destination.clone())),
            ("timestamp", Value::Text(self.timestamp.clone())),
            ("payload", self.payload.clone()),
            ("version", Value::Int(1)),
            ("ttl", Value::Int(self.ttl as i128)),
            ("ttl_proof", Value::Text(encode_base64(&self.ttl_proof))),
            (
                "signature",
                match &self.signature {
                    Some(sig) => Value::Text(encode_base64(sig)),
                    None => Value::Null,
                },
            ),
        ])
    }

    pub fn to_json(&self) -> Result<String> {
        canonical_json(&self.to_dict(), true)
    }

    // A frame that carries this packet whole, or `None` when no
    // spelling this crate writes does. CBOR first, as the compact
    // form, but only when it is proved faithful: the per-type CBOR
    // payload forms have no room for a newer sender's extra field,
    // spell the bare TEXT form older senders use with an explicit
    // `encrypted: false`, and re-spell a `Z` timestamp `+00:00` --
    // all signed content, so that frame verifies nowhere, and a
    // relay emitting it claimed a neighbor reached with a packet
    // no downstream node could accept. A schema-valid packet can
    // also have no CBOR spelling at all (a BROADCAST without
    // category/official, an envelope that is text but not base64,
    // a timestamp spelling the encoder cannot read, an integer
    // past CBOR's 64-bit argument). Either way the JSON form is
    // the spelling, itself proved faithful -- a hand-built packet
    // whose payload carries a byte string, a non-text key, a
    // repeated key or a non-finite float has no JSON frame a
    // receiver accepts either, and answers `None` rather than
    // bytes that die downstream. The proof is a round trip, not a
    // list of the shapes above, so a spelling nobody has thought
    // of yet cannot slip a lossy frame past it; its price is one
    // decode of the frame just written, on the transmit and
    // queue-load paths only. Size is not judged here: the caller
    // holds the frame to its own cap.
    pub(crate) fn faithful_frame(&self) -> Option<Vec<u8>> {
        let lower_hex = |text: &str, len: usize| {
            text.len() == len
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        // The CBOR form spells packet_id/destination as raw bytes,
        // so it only represents the canonical hex forms.
        if lower_hex(&self.packet_id, 32)
            && (self.destination == "*" || lower_hex(&self.destination, 64))
        {
            if let Ok(frame) = self.to_cbor() {
                if self.frame_carries_whole(&frame) {
                    return Some(frame);
                }
            }
        }
        let frame = self.to_json().ok()?.into_bytes();
        self.frame_carries_whole(&frame).then_some(frame)
    }

    // Whether decoding `frame` gives this packet back whole: the
    // unsigned fields (ttl, its proof, the signature) exactly, and
    // the signed content as the signing bytes themselves, which
    // is the one comparison the signature cares about -- map
    // construction order and a NaN's payload bits are not signed
    // content, and every signed field is in there. Exact struct
    // equality answers first, so an ordinary canonical packet
    // pays no signing-form serialization for the proof.
    fn frame_carries_whole(&self, frame: &[u8]) -> bool {
        let Ok(decoded) = Packet::from_bytes(frame) else {
            return false;
        };
        if decoded == *self {
            return true;
        }
        decoded.ttl == self.ttl
            && decoded.ttl_proof == self.ttl_proof
            && decoded.signature == self.signature
            && matches!(
                (decoded.signing_bytes(), self.signing_bytes()),
                (Ok(decoded), Ok(own)) if decoded == own
            )
    }
}

// ---------------------------------------------------------------------------
// Fragments (SPEC 6.5): {1:"RMP-FRAG", 2:packet_id, 3:index, 4:total,
// 5:chunk, 6:crc32(chunk), 7:destination?, 8:ttl?}. Keys 7/8 are
// optional for older implementations; when present they carry their
// exact type — a null is not a second spelling of absent.

pub fn crc32(buf: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, entry) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb88320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *entry = c;
    }
    let mut c = 0xffffffffu32;
    for &byte in buf {
        c = table[((c ^ byte as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffffffff
}

/// Largest frame a fragment may occupy (the LoRa frame size,
/// SPEC 6.3/6.5).
pub const MAX_FRAGMENT_BYTES: usize = 200;
/// Bytes of original packet carried per fragment. The fragment
/// header (marker, packet_id, index, total, CRC, destination, TTL)
/// costs ~82 bytes, so 118 bytes of payload keeps every fragment
/// under 200 bytes; `fragment_bytes` shrinks the chunk and retries
/// if a fragment ever comes out too large for a smaller frame cap.
pub const FRAGMENT_PAYLOAD_BYTES: usize = 118;
/// Hard cap on fragments per packet: 128 x 118 = 15,104 bytes of
/// encoded packet. Anything larger is a file transfer, not a message.
pub const MAX_FRAGMENTS_PER_PACKET: usize = 128;
/// Largest encoded packet fragmentation can carry: 15,104 bytes.
/// `fragment_bytes` refuses anything longer before copying or
/// slicing it, and the reliable send path caps originated packets
/// at the same bound, so a sender is told plainly instead of
/// minting a packet no fragment round could ever deliver.
pub const MAX_FRAGMENTED_PACKET_BYTES: usize =
    MAX_FRAGMENTS_PER_PACKET * FRAGMENT_PAYLOAD_BYTES;
/// Hard cap on the total size of one reassembled packet (bytes).
pub const MAX_REASSEMBLED_BYTES: usize = 1_000_000;
/// Reassembler limits (SPEC 6.5): simultaneous incomplete
/// reassemblies, total bytes held, and incomplete lifetime.
pub const MAX_CONCURRENT_REASSEMBLIES: usize = 16;
pub const REASSEMBLY_TIMEOUT_MS: i64 = 60_000;
/// Largest TTL a fragment version may carry (the packet TTL bound).
pub const MAX_FRAGMENT_TTL: i32 = MAX_PACKET_TTL;

#[derive(Debug, Clone, PartialEq)]
pub struct Fragment {
    pub packet_id: String,
    pub index: i128,
    pub total: i128,
    pub chunk: Vec<u8>,
    pub destination: Option<String>,
    pub ttl: Option<i32>,
}

pub fn decode_fragment(buf: &[u8]) -> Result<Fragment> {
    require_frame_len(buf, MAX_FRAGMENT_BYTES, "fragment")?;
    let decoded = decode_cbor(buf)?;
    let map = require_map(&decoded, "fragment")?;
    require_exact_keys(map, &[1, 2, 3, 4, 5, 6], &[7, 8], "fragment")?;
    if map_field(map, 1, "fragment")? != &Value::text("RMP-FRAG") {
        return fail("not a fragment frame");
    }
    let packet_id = to_hex(require_bytes(
        map_field(map, 2, "fragment")?,
        Some(16),
        "fragment packet_id",
    )?);
    let index = require_int(map_field(map, 3, "fragment")?, "fragment index")?;
    let total = require_int(map_field(map, 4, "fragment")?, "fragment total")?;
    let chunk = require_bytes(map_field(map, 5, "fragment")?, None, "fragment chunk")?.to_vec();
    let crc = require_int(map_field(map, 6, "fragment")?, "fragment crc")?;
    if crc != crc32(&chunk) as i128 {
        return fail("fragment CRC mismatch");
    }
    let destination = match decoded.get_int_key(7) {
        Some(v) => Some(to_hex(require_bytes(v, Some(32), "fragment destination")?)),
        None => None,
    };
    let ttl = match decoded.get_int_key(8) {
        Some(v) => Some(require_int32(v, "fragment ttl")?),
        None => None,
    };
    // Range validation, mirroring rmp/fragment.py decode_fragment:
    // a fragment outside these bounds is malformed, never coerced
    // into a reassembly slot.
    if !(1..=MAX_FRAGMENTS_PER_PACKET as i128).contains(&total) {
        return fail(format!("fragment total out of range: {total}"));
    }
    if index < 0 || index >= total {
        return fail(format!("fragment index out of range: {index} of {total}"));
    }
    if chunk.len() > FRAGMENT_PAYLOAD_BYTES {
        return fail(format!("fragment chunk too large: {} bytes", chunk.len()));
    }
    if let Some(ttl) = ttl {
        if !(0..=MAX_FRAGMENT_TTL).contains(&ttl) {
            return fail(format!("fragment TTL out of range: {ttl}"));
        }
    }
    Ok(Fragment {
        packet_id,
        index,
        total,
        chunk,
        destination,
        ttl,
    })
}

pub fn encode_fragment(fragment: &Fragment) -> Result<Vec<u8>> {
    let packet_id = from_hex(&fragment.packet_id, "fragment packet_id")?;
    if packet_id.len() != 16 {
        return fail(format!(
            "fragment packet_id must be 16 bytes, got {}",
            packet_id.len()
        ));
    }
    let mut entries = vec![
        (Value::Int(1), Value::text("RMP-FRAG")),
        (Value::Int(2), Value::Bytes(packet_id)),
        (Value::Int(3), Value::Int(fragment.index)),
        (Value::Int(4), Value::Int(fragment.total)),
        (Value::Int(5), Value::Bytes(fragment.chunk.clone())),
        (Value::Int(6), Value::Int(crc32(&fragment.chunk) as i128)),
    ];
    // Broadcast ("*") has no single destination to ACK: omit key 7,
    // as in rmp/fragment.py encode_fragment.
    if let Some(destination) = &fragment.destination {
        if destination != "*" {
            let destination = from_hex(destination, "fragment destination")?;
            if destination.len() != 32 {
                return fail(format!(
                    "fragment destination must be 32 bytes, got {}",
                    destination.len()
                ));
            }
            entries.push((Value::Int(7), Value::Bytes(destination)));
        }
    }
    if let Some(ttl) = fragment.ttl {
        entries.push((Value::Int(8), Value::Int(ttl as i128)));
    }
    encode_cbor(&Value::Map(entries))
}

/// True if `data` does not fit in one frame of `max_bytes`.
pub fn needs_fragmentation(data: &[u8], max_bytes: usize) -> bool {
    data.len() > max_bytes
}

/// Split encoded packet `data` into fragment frames of at most
/// `max_bytes` each, mirroring `rmp/fragment.py fragment_bytes`:
/// 118-byte payload chunks, the destination written into every
/// fragment for unicast packets (omitted for broadcasts, so the
/// destination can ACK a partial reassembly), and `ttl` — the TTL
/// of the packet version being fragmented — written as key 8 so
/// the reassembler only mixes fragments of the same version. The
/// chunk size shrinks by 16 and retries if a fragment ever comes
/// out too large for `max_bytes`, so the size guarantee holds for
/// smaller frame caps too (down to a 16-byte chunk; a cap below
/// the fragment header itself cannot be met and the smallest
/// fragments are returned anyway, as in the Python reference).
/// Data that already fits is returned as a single fragment —
/// callers that only fragment when needed check
/// `needs_fragmentation` first. Empty data is an error, data over
/// `MAX_FRAGMENTED_PACKET_BYTES` is refused by length before any
/// of it is copied or sliced (never truncated), and within that
/// cap a smaller frame cap that would need more than
/// `MAX_FRAGMENTS_PER_PACKET` fragments is still an error.
pub fn fragment_bytes(
    data: &[u8],
    packet_id: &str,
    max_bytes: usize,
    destination: Option<&str>,
    ttl: Option<i32>,
) -> Result<Vec<Vec<u8>>> {
    if data.is_empty() {
        return fail("cannot fragment empty data");
    }
    // The byte cap first, on the length alone: chunking a huge
    // packet just to count the chunks built one slice per 118
    // bytes before the fragment-count error below could fire
    // (a 100 MB packet collected some 847,000 slices, measured
    // Dec/2026). Exactly the cap still fragments at the default
    // chunk size; one byte past it is refused whole.
    if data.len() > MAX_FRAGMENTED_PACKET_BYTES {
        return fail(format!(
            "packet is {} bytes, over the {MAX_FRAGMENTED_PACKET_BYTES}-byte \
             fragmentation cap ({MAX_FRAGMENTS_PER_PACKET} fragments of \
             {FRAGMENT_PAYLOAD_BYTES} bytes)",
            data.len()
        ));
    }
    let mut chunk_size = FRAGMENT_PAYLOAD_BYTES;
    loop {
        let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
        let total = chunks.len();
        if total > MAX_FRAGMENTS_PER_PACKET {
            return fail(format!(
                "packet needs {total} fragments, over the limit of {MAX_FRAGMENTS_PER_PACKET}"
            ));
        }
        let mut encoded = Vec::with_capacity(total);
        for (index, chunk) in chunks.iter().enumerate() {
            encoded.push(encode_fragment(&Fragment {
                packet_id: packet_id.to_string(),
                index: index as i128,
                total: total as i128,
                chunk: chunk.to_vec(),
                destination: destination.map(str::to_string),
                ttl,
            })?);
        }
        if encoded.iter().all(|frag| frag.len() <= max_bytes) || chunk_size <= 16 {
            return Ok(encoded);
        }
        chunk_size -= 16; // header grew (or the cap is small); retry smaller
    }
}

/// One reassembly version: (packet_id, TTL, total, destination).
type PartialKey = (String, Option<i32>, usize, Option<String>);

/// A completed reassembly: the packet bytes and the chunks they
/// were joined from, in index order.
pub type CompletedReassembly = (Vec<u8>, Vec<Vec<u8>>);

struct PartialReassembly {
    received_at_ms: i64,
    chunks: HashMap<usize, Vec<u8>>,
}

/// Fragment reassembly with the SPEC 6.5 limits, mirroring
/// `rmp/fragment.py FragmentReassembler`: one partial per
/// (packet_id, TTL, total, destination) version — fragments of
/// different TTL versions, different fragment counts, or different
/// destinations never mix (a packet_id is only unique per origin,
/// and the destination travels in the fragment header; legacy
/// fragments without key 8 key under TTL `None`). At most
/// `MAX_CONCURRENT_REASSEMBLIES` incomplete reassemblies and
/// `MAX_REASSEMBLED_BYTES` held bytes. Fragments are
/// unauthenticated, so refusing every new packet while the table
/// is full would let a handful of junk first-fragments block all
/// legitimate fragmented traffic until the timeout: instead, a
/// fragment that needs a new partial while the table is full
/// evicts the partial holding the fewest chunks (ties: the
/// oldest, then the earliest inserted) and takes its slot. A
/// partial with more chunks is therefore protected until every
/// other partial catches up with it, and an evicted packet's
/// reliable retransmission or flood copies simply re-create its
/// partial. This does not make flooding free of effect — a
/// sustained flood still churns the slots, so a packet whose
/// fragments arrive slowly can lose its partial repeatedly —
/// but no fixed set of junk partials can lock the table. The
/// byte budget is checked before any eviction: a fragment that
/// would exceed it even after evicting is refused without
/// evicting or creating anything. An incomplete reassembly
/// older than `REASSEMBLY_TIMEOUT_MS` is discarded. Times are
/// milliseconds; the `*_at` forms take the caller's clock (the
/// node passes its own, so tests control expiry), the plain forms
/// read the system clock.
pub struct FragmentReassembler {
    max_concurrent: usize,
    max_total_bytes: usize,
    timeout_ms: i64,
    // (packet_id, ttl, total, destination) -> partial, in arrival
    // order of the first fragment (expiry scans it).
    partials: Vec<(PartialKey, PartialReassembly)>,
}

impl Default for FragmentReassembler {
    fn default() -> FragmentReassembler {
        FragmentReassembler::new()
    }
}

impl FragmentReassembler {
    pub fn new() -> FragmentReassembler {
        FragmentReassembler::with_limits(
            MAX_CONCURRENT_REASSEMBLIES,
            MAX_REASSEMBLED_BYTES,
            REASSEMBLY_TIMEOUT_MS,
        )
    }

    pub fn with_limits(
        max_concurrent: usize,
        max_total_bytes: usize,
        timeout_ms: i64,
    ) -> FragmentReassembler {
        FragmentReassembler {
            max_concurrent,
            max_total_bytes,
            timeout_ms,
            partials: Vec::new(),
        }
    }

    fn system_now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Feed one fragment frame; returns the reassembled packet
    /// bytes once every chunk of its version has arrived, else
    /// `None` (incomplete, duplicate, or rejected by the limits).
    pub fn add(&mut self, buf: &[u8]) -> Result<Option<Vec<u8>>> {
        self.add_at(buf, Self::system_now_ms())
    }

    pub fn add_at(&mut self, buf: &[u8], now_ms: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .add_with_chunks_at(buf, now_ms)?
            .map(|(completed, _)| completed))
    }

    /// Like `add`, but a completion also returns the chunks it was
    /// reassembled from, in index order. The node hashes them into
    /// its completed-fragment table, so a late fragment is
    /// answered as a duplicate only when its chunk really is a
    /// chunk of the packet that completed.
    pub fn add_with_chunks(&mut self, buf: &[u8]) -> Result<Option<CompletedReassembly>> {
        self.add_with_chunks_at(buf, Self::system_now_ms())
    }

    pub fn add_with_chunks_at(
        &mut self,
        buf: &[u8],
        now_ms: i64,
    ) -> Result<Option<CompletedReassembly>> {
        let fragment = decode_fragment(buf)?;
        self.expire(now_ms);
        let total = fragment.total as usize;
        let index = fragment.index as usize;
        let key = (
            fragment.packet_id.clone(),
            fragment.ttl,
            total,
            fragment.destination.clone(),
        );
        let bytes_held: usize = self
            .partials
            .iter()
            .flat_map(|(_, partial)| partial.chunks.values())
            .map(Vec::len)
            .sum();
        let pos = match self.partials.iter().position(|(k, _)| k == &key) {
            Some(pos) => {
                if self.partials[pos].1.chunks.contains_key(&index) {
                    return Ok(None); // duplicate fragment: harmless, ignore
                }
                if bytes_held + fragment.chunk.len() > self.max_total_bytes {
                    // Would exceed the memory budget: ignore,
                    // leaving the partial intact.
                    return Ok(None);
                }
                pos
            }
            None => {
                // A new packet version (DoS protection): with no
                // slots at all there is nothing to evict into.
                if self.max_concurrent == 0 {
                    return Ok(None);
                }
                // When the table is full, the victim is the
                // partial with the fewest chunks held; ties go
                // to the oldest, then the earliest inserted.
                let victim = if self.partials.len() >= self.max_concurrent {
                    match self
                        .partials
                        .iter()
                        .enumerate()
                        .min_by_key(|(pos, (_, partial))| {
                            (partial.chunks.len(), partial.received_at_ms, *pos)
                        })
                        .map(|(pos, _)| pos)
                    {
                        Some(victim) => Some(victim),
                        None => return Ok(None),
                    }
                } else {
                    None
                };
                let victim_bytes: usize = victim
                    .map(|victim| self.partials[victim].1.chunks.values().map(Vec::len).sum())
                    .unwrap_or(0);
                if bytes_held - victim_bytes + fragment.chunk.len() > self.max_total_bytes {
                    // Would exceed the memory budget even after
                    // evicting: refuse without evicting anything
                    // and without creating a partial.
                    return Ok(None);
                }
                if let Some(victim) = victim {
                    self.partials.remove(victim);
                }
                self.partials.push((
                    key,
                    PartialReassembly {
                        received_at_ms: now_ms,
                        chunks: HashMap::new(),
                    },
                ));
                self.partials.len() - 1
            }
        };
        self.partials[pos].1.chunks.insert(index, fragment.chunk);
        if self.partials[pos].1.chunks.len() != total {
            return Ok(None);
        }
        let (_, partial) = self.partials.remove(pos);
        let chunks: Vec<Vec<u8>> = (0..total)
            .map(|i| partial.chunks.get(&i).cloned().unwrap_or_default())
            .collect();
        let completed: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        Ok(Some((completed, chunks)))
    }

    /// Discard incomplete reassemblies older than the timeout.
    /// Returns how many were discarded.
    pub fn expire(&mut self, now_ms: i64) -> usize {
        let before = self.partials.len();
        self.partials
            .retain(|(_, partial)| now_ms - partial.received_at_ms <= self.timeout_ms);
        before - self.partials.len()
    }

    /// How many incomplete reassemblies are held right now (one
    /// per (packet_id, TTL, total, destination) version).
    pub fn pending_count(&self) -> usize {
        self.partials.len()
    }

    /// What has arrived for one exact packet version:
    /// `(total, {indices})`, or `None` when nothing has arrived
    /// for it (or it already completed). Used by the ACK sender:
    /// the destination reports exactly which fragments of the
    /// version that just arrived it holds, naming its own
    /// destination so a same-id packet addressed elsewhere cannot
    /// lend it a bitmap. The Python reference folds this and
    /// `snapshot_best` into one `snapshot` call; a legacy version
    /// (TTL `None`) is exact here rather than falling back to the
    /// best version, so its ACK never describes another version.
    pub fn snapshot_version(
        &self,
        packet_id: &str,
        ttl: Option<i32>,
        total: usize,
        destination: Option<&str>,
    ) -> Option<(usize, BTreeSet<usize>)> {
        let key = (
            packet_id.to_string(),
            ttl,
            total,
            destination.map(str::to_string),
        );
        self.partials
            .iter()
            .find(|(k, _)| k == &key)
            .map(|(_, partial)| (total, partial.chunks.keys().copied().collect()))
    }

    /// The best version held for `packet_id` addressed to
    /// `destination`: the most fragments received, ties broken
    /// toward the highest TTL (the version that traveled the
    /// fewest hops; a legacy partial ranks below any versioned
    /// one). `None` when nothing has arrived.
    pub fn snapshot_best(
        &self,
        packet_id: &str,
        destination: Option<&str>,
    ) -> Option<(usize, BTreeSet<usize>)> {
        // First best wins on ties, as in the Python reference.
        let mut best: Option<&(PartialKey, PartialReassembly)> = None;
        for entry in self
            .partials
            .iter()
            .filter(|((id, _, _, dest), _)| id == packet_id && dest.as_deref() == destination)
        {
            let rank = (entry.1.chunks.len(), entry.0 .1.unwrap_or(-1));
            let best_rank = best.map(|best| (best.1.chunks.len(), best.0 .1.unwrap_or(-1)));
            if best_rank.is_none_or(|best_rank| rank > best_rank) {
                best = Some(entry);
            }
        }
        best.map(|((_, _, total, _), partial)| (*total, partial.chunks.keys().copied().collect()))
    }
}

// ---------------------------------------------------------------------------
// Signed link-layer frames. Each is a CBOR map whose key 1 is a marker
// string; the signature covers a prefix of the keys as canonical CBOR
// (the ttl, where present, is unsigned so relays can decrement it).

fn signed_frame(buf: &[u8], marker: &str, what: &str, max_bytes: usize) -> Result<Value> {
    require_frame_len(buf, max_bytes, what)?;
    let decoded = decode_cbor(buf)?;
    let map = require_map(&decoded, what)?;
    if map_field(map, 1, what)? != &Value::text(marker) {
        return fail(format!("not a {what} frame"));
    }
    Ok(decoded)
}

fn prefix_signing_bytes(entries: Vec<(i128, Value)>) -> Result<Vec<u8>> {
    let map = Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Int(k), v))
            .collect(),
    );
    encode_cbor(&map)
}

/// Largest frame an ACK may occupy (the LoRa frame size): a signed
/// bitmap ACK for the maximum 128 fragments is ~153 bytes.
pub const MAX_ACK_BYTES: usize = 200;
/// Hard cap on fragments an ACK can describe (same as fragmentation).
pub const MAX_ACK_FRAGMENTS: i128 = MAX_FRAGMENTS_PER_PACKET as i128;
/// Maximum hops an ACK travels (same bound as packet TTL).
pub const MAX_ACK_TTL: i32 = 5;

/// Received fragment indices -> compact bitmap bytes: bit `i`
/// (least-significant-bit first within each byte) is set when
/// fragment `i` is held; `total` decides the length
/// (`ceil(total / 8)` bytes), mirroring `rmp/ack.py`.
pub fn bitmap_from_indices(received: &[i128], total: i128) -> Result<Vec<u8>> {
    if !(1..=MAX_ACK_FRAGMENTS).contains(&total) {
        return fail(format!("ACK total out of range: {total}"));
    }
    let mut bitmap = vec![0u8; (total as usize).div_ceil(8)];
    for &index in received {
        if index < 0 || index >= total {
            return fail(format!(
                "ACK fragment index out of range: {index} of {total}"
            ));
        }
        bitmap[(index >> 3) as usize] |= 1 << (index & 7);
    }
    Ok(bitmap)
}

/// Bitmap bytes -> received fragment indices. The bitmap must be
/// exactly `ceil(total / 8)` bytes with no bits set past `total`:
/// a bitmap claiming fragments that do not exist is malformed.
pub fn indices_from_bitmap(bitmap: &[u8], total: i128) -> Result<Vec<i128>> {
    if !(1..=MAX_ACK_FRAGMENTS).contains(&total) {
        return fail(format!("ACK total out of range: {total}"));
    }
    let expected = (total as usize).div_ceil(8);
    if bitmap.len() != expected {
        return fail(format!(
            "ACK bitmap has {} bytes, expected {expected} for {total} fragments",
            bitmap.len()
        ));
    }
    let excess_bits = bitmap.len() * 8 - total as usize;
    if excess_bits > 0 && bitmap[bitmap.len() - 1] >> (8 - excess_bits) != 0 {
        return fail("ACK bitmap has bits set past the fragment count");
    }
    let mut received = Vec::new();
    for index in 0..total {
        if bitmap[(index >> 3) as usize] & (1 << (index & 7)) != 0 {
            received.push(index);
        }
    }
    Ok(received)
}

/// ACK (SPEC 6.6): {1:"RMP-ACK", 2:packet_id, 3:total, 4:bitmap,
/// 5:ttl, 6:signer_pubkey, 7:signature over keys 1-4}. Only the
/// packet's destination may ACK it; the TTL is not signed, so
/// forwarders decrease it without invalidating the signature.
#[derive(Debug, Clone, PartialEq)]
pub struct Ack {
    pub packet_id: String,
    pub total: i128,
    pub bitmap: Vec<u8>,
    pub received: Vec<i128>,
    pub ttl: i32,
    pub signer_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Ack {
    /// An unsigned ACK for `received` of `total` fragments (the
    /// bitmap is derived). Sign it before encoding: `encode_ack`
    /// rejects an unsigned ACK, as in the Python reference.
    pub fn new(packet_id: String, total: i128, received: Vec<i128>, ttl: i32) -> Result<Ack> {
        let bitmap = bitmap_from_indices(&received, total)?;
        let mut received = received;
        received.sort_unstable();
        received.dedup();
        Ok(Ack {
            packet_id,
            total,
            bitmap,
            received,
            ttl,
            signer_pubkey: Vec::new(),
            signature: Vec::new(),
        })
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        prefix_signing_bytes(vec![
            (1, Value::text("RMP-ACK")),
            (2, Value::Bytes(from_hex(&self.packet_id, "ACK packet_id")?)),
            (3, Value::Int(self.total)),
            (4, Value::Bytes(self.bitmap.clone())),
        ])
    }

    /// True when every fragment is confirmed received.
    pub fn is_complete(&self) -> bool {
        self.total >= 1 && self.received.len() as i128 == self.total
    }

    /// Indices still missing, in order.
    pub fn missing(&self) -> Vec<i128> {
        (0..self.total)
            .filter(|index| !self.received.contains(index))
            .collect()
    }

    /// Copy with TTL decreased by 1, ready to forward. The
    /// signature is preserved: it does not cover the TTL.
    pub fn forwarded(&self) -> Ack {
        let mut forwarded = self.clone();
        forwarded.ttl -= 1;
        forwarded
    }

    /// True when this ACK genuinely comes from
    /// `destination_node_id`: the signer key must hash to the
    /// destination (an attacker signing with their own key fails)
    /// and the signature must verify. Never panics on bad lengths.
    pub fn verify(&self, destination_node_id: &str) -> bool {
        if self.signer_pubkey.len() != 32 || self.signature.len() != 64 {
            return false;
        }
        node_id_from_public_key(&self.signer_pubkey) == destination_node_id
            && match self.signing_bytes() {
                Ok(bytes) => verify_signature(&self.signer_pubkey, &bytes, &self.signature),
                Err(_) => false,
            }
    }

    /// True when the signature is valid for the signer key in the
    /// frame — whoever that signer is. A relay does not know the
    /// packet's destination, so this is the check it runs before
    /// remembering or forwarding an ACK: it stops the
    /// copy-the-destination's-public-key forgery (garbage
    /// signature, genuine-looking signer) at the relay, while an
    /// ACK signed with an attacker's own key passes here but is
    /// deduplicated under that key and still dies at the origin.
    pub fn verify_signer(&self) -> bool {
        if self.signer_pubkey.len() != 32 {
            return false;
        }
        self.verify(&node_id_from_public_key(&self.signer_pubkey))
    }
}

pub fn decode_ack(buf: &[u8]) -> Result<Ack> {
    let decoded = signed_frame(buf, "RMP-ACK", "ACK", MAX_ACK_BYTES)?;
    let map = require_map(&decoded, "ACK")?;
    require_exact_keys(map, &[1, 2, 3, 4, 5, 6, 7], &[], "ACK")?;
    let packet_id = to_hex(require_bytes(
        map_field(map, 2, "ACK")?,
        Some(16),
        "ACK packet_id",
    )?);
    let total = require_int(map_field(map, 3, "ACK")?, "ACK total")?;
    let bitmap = require_bytes(map_field(map, 4, "ACK")?, None, "ACK bitmap")?.to_vec();
    let ttl = require_int32(map_field(map, 5, "ACK")?, "ACK ttl")?;
    let signer_pubkey =
        require_bytes(map_field(map, 6, "ACK")?, Some(32), "ACK signer_pubkey")?.to_vec();
    let signature = require_bytes(map_field(map, 7, "ACK")?, Some(64), "ACK signature")?.to_vec();
    // Structure validation mirroring rmp/ack.py decode_ack: total
    // and TTL in range, bitmap exactly the right length with no
    // bits past `total`. Whether the signature is genuine is
    // `Ack::verify`'s decision, not the decoder's.
    if !(0..=MAX_ACK_TTL).contains(&ttl) {
        return fail(format!("ACK TTL out of range: {ttl}"));
    }
    let received = indices_from_bitmap(&bitmap, total)?;
    Ok(Ack {
        packet_id,
        total,
        bitmap,
        received,
        ttl,
        signer_pubkey,
        signature,
    })
}

pub fn encode_ack(ack: &Ack) -> Result<Vec<u8>> {
    // ACKs are always signed (SPEC 6.6): an unsigned ACK never
    // goes on the wire, so a receiver never has to guess whether
    // to trust one. The bitmap is rebuilt from `received`.
    if ack.signer_pubkey.len() != 32 || ack.signature.len() != 64 {
        return fail("ACK must be signed before encoding");
    }
    let bitmap = bitmap_from_indices(&ack.received, ack.total)?;
    encode_cbor(&Value::Map(vec![
        (Value::Int(1), Value::text("RMP-ACK")),
        (
            Value::Int(2),
            Value::Bytes(from_hex(&ack.packet_id, "ACK packet_id")?),
        ),
        (Value::Int(3), Value::Int(ack.total)),
        (Value::Int(4), Value::Bytes(bitmap)),
        (Value::Int(5), Value::Int(ack.ttl as i128)),
        (Value::Int(6), Value::Bytes(ack.signer_pubkey.clone())),
        (Value::Int(7), Value::Bytes(ack.signature.clone())),
    ]))
}

/// Largest beacon counter (SPEC 4.4) or route sequence number
/// (SPEC 4.7) the wire carries: both fields are positive int32,
/// `1..=MAX_WIRE_COUNTER`, in every implementation. The bound is
/// conformance, not authentication — a malicious neighbor can
/// still advertise an in-range generation nobody issued — but
/// without one shared range, a crafted over-cap route accepted
/// here was re-advertised in two-entry chunks a stricter peer
/// dropped whole, innocent route included, so the
/// implementations silently diverged on reachability. Rejected
/// at decode, whole frame, never clamped: a clamped value is a
/// counter or generation no origin issued. No legitimate frame
/// comes near it (millennia of beacon rounds; nothing bumps a
/// route sequence number periodically). `i128`, the
/// wire integer type, so the range check runs before any
/// narrowing cast and nothing can wrap or truncate into range.
pub const MAX_WIRE_COUNTER: i128 = 2_147_483_647;

// A beacon counter / route sequence number in the normative
// positive-int32 range, or a malformed frame. Shared by decode
// and creation, so this node never emits what it would refuse.
fn require_wire_counter(value: i128, what: &str) -> Result<i128> {
    if !(1..=MAX_WIRE_COUNTER).contains(&value) {
        return fail(format!("{what} out of range: {value}"));
    }
    Ok(value)
}

/// Largest frame a presence beacon may occupy (the LoRa frame
/// size, SPEC 6.3). A beacon with a short name is ~165 bytes;
/// `send_beacon` truncates the name (whole characters) so the
/// encoded frame never exceeds this, however many bytes each
/// name character takes.
pub const MAX_BEACON_BYTES: usize = 200;

/// Presence beacon (SPEC 4.4): {1:"RMP-BEACON", 2:signing_pubkey,
/// 3:encryption_pubkey, 4:counter, 5:timestamp_us, 6:name,
/// 7:signature over keys 1-6}.
#[derive(Debug, Clone, PartialEq)]
pub struct Beacon {
    pub node_id: String,
    pub signing_pubkey: Vec<u8>,
    pub encryption_pubkey: Vec<u8>,
    pub counter: i128,
    pub timestamp_us: i128,
    pub name: String,
    pub signature: Vec<u8>,
}

impl Beacon {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        prefix_signing_bytes(vec![
            (1, Value::text("RMP-BEACON")),
            (2, Value::Bytes(self.signing_pubkey.clone())),
            (3, Value::Bytes(self.encryption_pubkey.clone())),
            (4, Value::Int(self.counter)),
            (5, Value::Int(self.timestamp_us)),
            (6, Value::Text(self.name.clone())),
        ])
    }

    pub fn verify(&self) -> bool {
        matches!(self.signing_bytes(), Ok(bytes) if verify_signature(&self.signing_pubkey, &bytes, &self.signature))
    }
}

pub fn decode_beacon(buf: &[u8]) -> Result<Beacon> {
    let decoded = signed_frame(buf, "RMP-BEACON", "beacon", MAX_BEACON_BYTES)?;
    let map = require_map(&decoded, "beacon")?;
    require_exact_keys(map, &[1, 2, 3, 4, 5, 6, 7], &[], "beacon")?;
    let signing_pubkey = require_bytes(
        map_field(map, 2, "beacon")?,
        Some(32),
        "beacon signing_pubkey",
    )?
    .to_vec();
    let encryption_pubkey = require_bytes(
        map_field(map, 3, "beacon")?,
        Some(32),
        "beacon encryption_pubkey",
    )?
    .to_vec();
    let counter = require_wire_counter(
        require_int(map_field(map, 4, "beacon")?, "beacon counter")?,
        "beacon counter",
    )?;
    let timestamp_us = require_int(map_field(map, 5, "beacon")?, "beacon timestamp_us")?;
    let name = require_text(map_field(map, 6, "beacon")?, "beacon name")?.to_string();
    let signature =
        require_bytes(map_field(map, 7, "beacon")?, Some(64), "beacon signature")?.to_vec();
    Ok(Beacon {
        node_id: node_id_from_public_key(&signing_pubkey),
        signing_pubkey,
        encryption_pubkey,
        counter,
        timestamp_us,
        name,
        signature,
    })
}

pub fn encode_beacon(beacon: &Beacon) -> Result<Vec<u8>> {
    require_wire_counter(beacon.counter, "beacon counter")?;
    encode_cbor(&Value::Map(vec![
        (Value::Int(1), Value::text("RMP-BEACON")),
        (Value::Int(2), Value::Bytes(beacon.signing_pubkey.clone())),
        (
            Value::Int(3),
            Value::Bytes(beacon.encryption_pubkey.clone()),
        ),
        (Value::Int(4), Value::Int(beacon.counter)),
        (Value::Int(5), Value::Int(beacon.timestamp_us)),
        (Value::Int(6), Value::Text(beacon.name.clone())),
        (Value::Int(7), Value::Bytes(beacon.signature.clone())),
    ]))
}

/// Largest frame a rotation announcement may occupy (the LoRa
/// frame size, SPEC 6.3). A rotation is 197 bytes.
pub const MAX_ROTATION_BYTES: usize = 200;

/// Key rotation (SPEC 4.6): {1:"RMP-ROTATE", 2:old_pubkey,
/// 3:new_pubkey, 4:new_enc_pubkey, 5:timestamp_us, 6:ttl,
/// 7:signature by the old key over keys 1-5}.
#[derive(Debug, Clone, PartialEq)]
pub struct Rotation {
    pub old_node_id: String,
    pub new_node_id: String,
    pub old_pubkey: Vec<u8>,
    pub new_pubkey: Vec<u8>,
    pub new_enc_pubkey: Vec<u8>,
    pub timestamp_us: i128,
    pub ttl: i32,
    pub signature: Vec<u8>,
}

impl Rotation {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        prefix_signing_bytes(vec![
            (1, Value::text("RMP-ROTATE")),
            (2, Value::Bytes(self.old_pubkey.clone())),
            (3, Value::Bytes(self.new_pubkey.clone())),
            (4, Value::Bytes(self.new_enc_pubkey.clone())),
            (5, Value::Int(self.timestamp_us)),
        ])
    }

    /// True when this rotation is genuine, as in the Python
    /// reference: the new key differs from the old one (a
    /// rotation to the same key is not a rotation), the key and
    /// signature lengths are exact, and the Ed25519 signature
    /// by the OLD key is valid for these fields.
    pub fn verify(&self) -> bool {
        self.old_pubkey.len() == 32
            && self.new_pubkey.len() == 32
            && self.new_enc_pubkey.len() == 32
            && self.signature.len() == 64
            && self.new_pubkey != self.old_pubkey
            && matches!(self.signing_bytes(), Ok(bytes) if verify_signature(&self.old_pubkey, &bytes, &self.signature))
    }

    /// Copy with TTL decreased by 1, ready to forward. The
    /// signature is preserved: it does not cover the TTL, so a
    /// forwarder decreases it without invalidating the
    /// signature.
    pub fn forwarded(&self) -> Rotation {
        let mut forwarded = self.clone();
        forwarded.ttl -= 1;
        forwarded
    }
}

pub fn decode_rotation(buf: &[u8]) -> Result<Rotation> {
    let decoded = signed_frame(buf, "RMP-ROTATE", "rotation", MAX_ROTATION_BYTES)?;
    let map = require_map(&decoded, "rotation")?;
    require_exact_keys(map, &[1, 2, 3, 4, 5, 6, 7], &[], "rotation")?;
    let old_pubkey = require_bytes(
        map_field(map, 2, "rotation")?,
        Some(32),
        "rotation old_pubkey",
    )?
    .to_vec();
    let new_pubkey = require_bytes(
        map_field(map, 3, "rotation")?,
        Some(32),
        "rotation new_pubkey",
    )?
    .to_vec();
    let new_enc_pubkey = require_bytes(
        map_field(map, 4, "rotation")?,
        Some(32),
        "rotation new_enc_pubkey",
    )?
    .to_vec();
    let timestamp_us = require_int(map_field(map, 5, "rotation")?, "rotation timestamp_us")?;
    let ttl = require_int32(map_field(map, 6, "rotation")?, "rotation ttl")?;
    let signature = require_bytes(
        map_field(map, 7, "rotation")?,
        Some(64),
        "rotation signature",
    )?
    .to_vec();
    Ok(Rotation {
        old_node_id: node_id_from_public_key(&old_pubkey),
        new_node_id: node_id_from_public_key(&new_pubkey),
        old_pubkey,
        new_pubkey,
        new_enc_pubkey,
        timestamp_us,
        ttl,
        signature,
    })
}

pub fn encode_rotation(rotation: &Rotation) -> Result<Vec<u8>> {
    encode_cbor(&Value::Map(vec![
        (Value::Int(1), Value::text("RMP-ROTATE")),
        (Value::Int(2), Value::Bytes(rotation.old_pubkey.clone())),
        (Value::Int(3), Value::Bytes(rotation.new_pubkey.clone())),
        (Value::Int(4), Value::Bytes(rotation.new_enc_pubkey.clone())),
        (Value::Int(5), Value::Int(rotation.timestamp_us)),
        (Value::Int(6), Value::Int(rotation.ttl as i128)),
        (Value::Int(7), Value::Bytes(rotation.signature.clone())),
    ]))
}

/// Largest frame a revocation may occupy (the LoRa frame size,
/// SPEC 6.3). A revocation with a short reason is ~175 bytes;
/// creation truncates the reason (whole characters) so the
/// encoded frame never exceeds this, however many bytes each
/// reason character takes.
pub const MAX_REVOCATION_BYTES: usize = 200;

/// Revocation (SPEC 4.6): {1:"RMP-REVOKE", 2:pubkey, 3:revoker_pubkey,
/// 4:reason, 5:timestamp_us, 6:ttl, 7:signature by the revoker over
/// keys 1-5}. Counts only when the revoker is the key itself or a
/// trusted official key.
#[derive(Debug, Clone, PartialEq)]
pub struct Revocation {
    pub node_id: String,
    pub pubkey: Vec<u8>,
    pub revoker_pubkey: Vec<u8>,
    pub reason: String,
    pub timestamp_us: i128,
    pub ttl: i32,
    pub signature: Vec<u8>,
}

impl Revocation {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        prefix_signing_bytes(vec![
            (1, Value::text("RMP-REVOKE")),
            (2, Value::Bytes(self.pubkey.clone())),
            (3, Value::Bytes(self.revoker_pubkey.clone())),
            (4, Value::Text(self.reason.clone())),
            (5, Value::Int(self.timestamp_us)),
        ])
    }

    /// `trusted_officials` holds raw official public keys. True
    /// when this revocation is genuine, as in the Python
    /// reference: exact key/signature lengths, the signature
    /// valid under the revoker key, and the revoker authorized —
    /// either the revoked key itself (self-revocation) or a
    /// trusted official key. A revocation signed by a stranger
    /// is not trusted, however valid its signature.
    pub fn verify(&self, trusted_officials: &[&[u8]]) -> bool {
        let authorized = self.revoker_pubkey == self.pubkey
            || trusted_officials
                .iter()
                .any(|key| *key == self.revoker_pubkey.as_slice());
        self.pubkey.len() == 32
            && self.revoker_pubkey.len() == 32
            && self.signature.len() == 64
            && authorized
            && matches!(self.signing_bytes(), Ok(bytes) if verify_signature(&self.revoker_pubkey, &bytes, &self.signature))
    }

    /// Copy with TTL decreased by 1, ready to forward. The
    /// signature is preserved: it does not cover the TTL.
    pub fn forwarded(&self) -> Revocation {
        let mut forwarded = self.clone();
        forwarded.ttl -= 1;
        forwarded
    }
}

pub fn decode_revocation(buf: &[u8]) -> Result<Revocation> {
    let decoded = signed_frame(buf, "RMP-REVOKE", "revocation", MAX_REVOCATION_BYTES)?;
    let map = require_map(&decoded, "revocation")?;
    require_exact_keys(map, &[1, 2, 3, 4, 5, 6, 7], &[], "revocation")?;
    let pubkey = require_bytes(
        map_field(map, 2, "revocation")?,
        Some(32),
        "revocation pubkey",
    )?
    .to_vec();
    let revoker_pubkey = require_bytes(
        map_field(map, 3, "revocation")?,
        Some(32),
        "revocation revoker_pubkey",
    )?
    .to_vec();
    let reason = require_text(map_field(map, 4, "revocation")?, "revocation reason")?.to_string();
    let timestamp_us = require_int(map_field(map, 5, "revocation")?, "revocation timestamp_us")?;
    let ttl = require_int32(map_field(map, 6, "revocation")?, "revocation ttl")?;
    let signature = require_bytes(
        map_field(map, 7, "revocation")?,
        Some(64),
        "revocation signature",
    )?
    .to_vec();
    Ok(Revocation {
        node_id: node_id_from_public_key(&pubkey),
        pubkey,
        revoker_pubkey,
        reason,
        timestamp_us,
        ttl,
        signature,
    })
}

pub fn encode_revocation(revocation: &Revocation) -> Result<Vec<u8>> {
    encode_cbor(&Value::Map(vec![
        (Value::Int(1), Value::text("RMP-REVOKE")),
        (Value::Int(2), Value::Bytes(revocation.pubkey.clone())),
        (
            Value::Int(3),
            Value::Bytes(revocation.revoker_pubkey.clone()),
        ),
        (Value::Int(4), Value::Text(revocation.reason.clone())),
        (Value::Int(5), Value::Int(revocation.timestamp_us)),
        (Value::Int(6), Value::Int(revocation.ttl as i128)),
        (Value::Int(7), Value::Bytes(revocation.signature.clone())),
    ]))
}

/// Largest frame a route update may occupy (the LoRa frame
/// size, SPEC 6.3): two entries are ~192 bytes, three do not
/// fit, so an update carries at most two entries.
pub const MAX_ROUTE_UPDATE_BYTES: usize = 200;

/// Route update (SPEC 4.7): {1:"RMP-ROUTE", 2:signer_pubkey,
/// 3:[[destination, metric, seqno], ...], 4:signature over keys 1-3}.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteEntry {
    pub destination: String,
    pub metric: i128,
    pub seqno: i128,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteUpdate {
    pub signer_pubkey: Vec<u8>,
    pub entries: Vec<RouteEntry>,
    pub signature: Vec<u8>,
}

impl RouteUpdate {
    fn entries_value(&self) -> Result<Value> {
        let mut out = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            out.push(Value::Array(vec![
                Value::Bytes(from_hex(&entry.destination, "route destination")?),
                Value::Int(entry.metric),
                Value::Int(entry.seqno),
            ]));
        }
        Ok(Value::Array(out))
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        prefix_signing_bytes(vec![
            (1, Value::text("RMP-ROUTE")),
            (2, Value::Bytes(self.signer_pubkey.clone())),
            (3, self.entries_value()?),
        ])
    }

    pub fn verify(&self, signer_node_id: &str) -> bool {
        node_id_from_public_key(&self.signer_pubkey) == signer_node_id
            && match self.signing_bytes() {
                Ok(bytes) => verify_signature(&self.signer_pubkey, &bytes, &self.signature),
                Err(_) => false,
            }
    }
}

pub fn decode_route_update(buf: &[u8]) -> Result<RouteUpdate> {
    let decoded = signed_frame(buf, "RMP-ROUTE", "route update", MAX_ROUTE_UPDATE_BYTES)?;
    let map = require_map(&decoded, "route update")?;
    require_exact_keys(map, &[1, 2, 3, 4], &[], "route update")?;
    let signer_pubkey = require_bytes(
        map_field(map, 2, "route update")?,
        Some(32),
        "route signer_pubkey",
    )?
    .to_vec();
    let raw_entries = match map_field(map, 3, "route update")? {
        Value::Array(items) => items,
        _ => return fail("route entries are not an array"),
    };
    let mut entries = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        let items = match entry {
            Value::Array(items) if items.len() == 3 => items,
            _ => return fail("route entry is not a 3-element array"),
        };
        entries.push(RouteEntry {
            destination: to_hex(require_bytes(&items[0], Some(32), "route destination")?),
            metric: require_int(&items[1], "route metric")?,
            // One entry past the cap makes the whole frame
            // malformed, innocent entries included (see
            // MAX_WIRE_COUNTER).
            seqno: require_wire_counter(require_int(&items[2], "route seqno")?, "route seqno")?,
        });
    }
    let signature = require_bytes(
        map_field(map, 4, "route update")?,
        Some(64),
        "route signature",
    )?
    .to_vec();
    Ok(RouteUpdate {
        signer_pubkey,
        entries,
        signature,
    })
}

pub fn encode_route_update(update: &RouteUpdate) -> Result<Vec<u8>> {
    for entry in &update.entries {
        require_wire_counter(entry.seqno, "route seqno")?;
    }
    encode_cbor(&Value::Map(vec![
        (Value::Int(1), Value::text("RMP-ROUTE")),
        (Value::Int(2), Value::Bytes(update.signer_pubkey.clone())),
        (Value::Int(3), update.entries_value()?),
        (Value::Int(4), Value::Bytes(update.signature.clone())),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_integer_extremes_round_trip() {
        for (value, hex) in [
            (Value::Int(0), "00"),
            (Value::Int(23), "17"),
            (Value::Int(24), "1818"),
            (Value::Int(-1), "20"),
            (Value::Int(-24), "37"),
            (Value::Int(-25), "3818"),
            (Value::Int(u64::MAX as i128), "1bffffffffffffffff"),
            (Value::Int(i64::MIN as i128), "3b7fffffffffffffff"),
            (Value::Int(-1 - u64::MAX as i128), "3bffffffffffffffff"),
        ] {
            let encoded = encode_cbor(&value).unwrap();
            assert_eq!(to_hex(&encoded), hex);
            assert_eq!(decode_cbor(&encoded).unwrap(), value);
        }
        assert!(encode_cbor(&Value::Int(u64::MAX as i128 + 1)).is_err());
        assert!(encode_cbor(&Value::Int(-2 - u64::MAX as i128)).is_err());
    }

    #[test]
    fn cbor_float_shortest_exact_form() {
        for (value, hex) in [
            (1.0, "f93c00"),
            (-0.0, "f98000"),
            (0.5, "f93800"),
            (65504.0, "f97bff"),
            (f64::INFINITY, "f97c00"),
            (f64::NAN, "f97e00"),
            (1.1, "fb3ff199999999999a"),
            // Exact in f32 but not f16.
            (0.10000000149011612, "fa3dcccccd"),
        ] {
            let encoded = encode_cbor(&Value::Float(value)).unwrap();
            assert_eq!(to_hex(&encoded), hex, "value {value}");
            match decode_cbor(&encoded).unwrap() {
                Value::Float(decoded) => {
                    assert!(decoded == value || (decoded.is_nan() && value.is_nan()))
                }
                other => panic!("decoded as {other:?}"),
            }
        }
        // Non-shortest forms still decode.
        assert_eq!(
            decode_cbor(&from_hex("fb3ff0000000000000", "x").unwrap()).unwrap(),
            Value::Float(1.0)
        );
        assert_eq!(
            decode_cbor(&from_hex("1a00000001", "x").unwrap()).unwrap(),
            Value::Int(1)
        );
    }

    #[test]
    fn canonical_json_float_spelling_is_python_style() {
        for (value, spelling) in [
            (1.0, "1.0"),
            (-0.0, "-0.0"),
            (0.0, "0.0"),
            (-15.7801, "-15.7801"),
            (1796123456.789, "1796123456.789"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.23e-7, "1.23e-07"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (f64::NAN, "NaN"),
        ] {
            assert_eq!(format_json_float(value), spelling, "value {value}");
        }
    }

    #[test]
    fn canonical_json_escapes_and_sorts() {
        let value = text_map(vec![
            ("b", Value::text("é🎉\u{7f}\n")),
            ("a", Value::Int(1)),
        ]);
        assert_eq!(
            canonical_json(&value, false).unwrap(),
            "{\"a\":1,\"b\":\"\\u00e9\\ud83c\\udf89\\u007f\\n\"}"
        );
        assert_eq!(
            canonical_json(&value, true).unwrap(),
            "{\"a\": 1, \"b\": \"\\u00e9\\ud83c\\udf89\\u007f\\n\"}"
        );
    }

    #[test]
    fn base64_canonical_only() {
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        assert_eq!(decode_base64_canonical("aGVsbG8=", "x").unwrap(), b"hello");
        assert_eq!(decode_base64_canonical("", "x").unwrap(), b"");
        for bad in [
            "aGVsbG8",
            "aGVsbG8==",
            "aGVs bG8=",
            "QR==",
            "QUJ=",
            "====",
            "QQ=Q",
        ] {
            assert!(decode_base64_canonical(bad, "x").is_err(), "{bad}");
        }
        assert_eq!(decode_base64_canonical("QQ==", "x").unwrap(), b"A");
        assert_eq!(decode_base64_canonical("QUI=", "x").unwrap(), b"AB");
    }

    #[test]
    fn timestamp_conversions() {
        assert_eq!(micros_to_iso(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(micros_to_iso(1), "1970-01-01T00:00:00.000001+00:00");
        assert_eq!(micros_to_iso(1_500_000), "1970-01-01T00:00:01.500000+00:00");
        assert_eq!(micros_to_iso(-1), "1969-12-31T23:59:59.999999+00:00");
        assert_eq!(iso_to_micros("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(
            iso_to_micros("1970-01-01T00:00:00.5+00:00").unwrap(),
            500_000
        );
        assert_eq!(
            iso_to_micros("2024-02-29T12:00:00+00:00").unwrap(),
            iso_to_micros(&micros_to_iso(
                iso_to_micros("2024-02-29T12:00:00Z").unwrap()
            ))
            .unwrap()
        );
        for bad in [
            "2023-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-07T25:00:00Z",
            "2026-12-07 12:00:00Z",
            "2026-12-07T12:00:00+03:00",
            "2026-12-07T12:00:00.1234567Z",
            "2026-12-07T12:00:00",
        ] {
            assert!(iso_to_micros(bad).is_err(), "{bad}");
        }
        // Round-trip across a spread of instants, both directions.
        for micros in [
            -62_167_219_200_000_000i128,
            -1,
            0,
            1,
            1_796_123_456_789_012,
            253_402_300_799_999_999,
        ] {
            assert_eq!(iso_to_micros(&micros_to_iso(micros)).unwrap(), micros);
        }
    }

    // A JSON packet dict carrying every allowed field, with the
    // version and type the caller chooses: enough for `from_dict`
    // to reach its version and type refusals.
    fn packet_dict_with(version: Value, packet_type: Value) -> Value {
        Value::Map(
            [
                ("version", version),
                ("type", packet_type),
                ("packet_id", Value::text("")),
                ("origin", Value::text("")),
                ("origin_pubkey", Value::text("")),
                ("destination", Value::text("*")),
                ("ttl", Value::Int(1)),
                ("ttl_proof", Value::text("")),
                ("timestamp", Value::text("")),
                ("payload", Value::Map(vec![])),
                ("signature", Value::Null),
            ]
            .into_iter()
            .map(|(key, value)| (Value::text(key), value))
            .collect(),
        )
    }

    fn packet_with_type(packet_type: String) -> Packet {
        Packet {
            packet_type,
            packet_id: String::new(),
            origin: String::new(),
            origin_pubkey: vec![],
            destination: "*".to_string(),
            ttl: 1,
            ttl_proof: vec![],
            timestamp: String::new(),
            payload: Value::Map(vec![]),
            signature: None,
        }
    }

    #[test]
    fn long_untrusted_error_tokens_are_truncated_with_the_exact_total() {
        // A plain token: the timestamp, kept to its first 64
        // characters with the exact count named.
        assert_eq!(
            iso_to_micros(&"x".repeat(10_000)).unwrap_err().0,
            format!(
                "timestamp is not ISO 8601 UTC: {}... (10000 characters total)",
                "x".repeat(64)
            )
        );
        // A text value's token is its own string, so the count is
        // the string's and the head stays quoted as `Debug` had it.
        let dict = Value::Map(vec![(Value::Text("y".repeat(100)), Value::Int(1))]);
        assert_eq!(
            Packet::from_dict(&dict).unwrap_err().0,
            format!(
                "JSON packet carries unknown field Text({:?})",
                format!("{}... (100 characters total)", "y".repeat(64))
            )
        );
        assert_eq!(
            Packet::from_dict(&packet_dict_with(
                Value::Text("v".repeat(100)),
                Value::text("TEXT")
            ))
            .unwrap_err()
            .0,
            format!(
                "unsupported JSON packet version Text({:?})",
                format!("{}... (100 characters total)", "v".repeat(64))
            )
        );
        assert_eq!(
            Packet::from_dict(&packet_dict_with(
                Value::Int(1),
                Value::Text("t".repeat(100))
            ))
            .unwrap_err()
            .0,
            format!(
                "unknown packet type Text({:?})",
                format!("{}... (100 characters total)", "t".repeat(64))
            )
        );
        assert_eq!(
            packet_with_type("z".repeat(100)).to_cbor().unwrap_err().0,
            format!(
                "unknown packet type {}... (100 characters total)",
                "z".repeat(64)
            )
        );
        // A byte-string CBOR key has no string of its own: its
        // token is the `Debug` rendering, `Bytes([1, 1, ...])`
        // for 100 ones — 7 + 100 digits + 99 separators of 2 + 2
        // = 307 characters, of which the first 64 are `Bytes([`
        // and nineteen `1, `.
        let frame = encode_cbor(&Value::Map(vec![(
            Value::Bytes(vec![1u8; 100]),
            Value::Int(1),
        )]))
        .unwrap();
        assert_eq!(
            Packet::from_cbor_bytes(&frame).unwrap_err().0,
            format!(
                "packet carries unknown key Bytes([{}... (307 characters total)",
                "1, ".repeat(19)
            )
        );
        // A control frame's exact-keys refusal bounds its key the
        // same way (the frame still fits its 200-byte cap).
        let frame = encode_cbor(&Value::Map(vec![
            (Value::Int(1), Value::text("RMP-ACK")),
            (Value::Text("k".repeat(100)), Value::Int(1)),
        ]))
        .unwrap();
        assert!(frame.len() <= MAX_ACK_BYTES);
        assert_eq!(
            decode_ack(&frame).unwrap_err().0,
            format!(
                "ACK carries unknown key Text({:?})",
                format!("{}... (100 characters total)", "k".repeat(64))
            )
        );
    }

    #[test]
    fn short_untrusted_error_tokens_keep_their_exact_old_messages() {
        // Hand-written expected messages: what interpolating the
        // token raw (or with `{:?}`) always produced.
        assert_eq!(
            iso_to_micros("tomorrow").unwrap_err().0,
            "timestamp is not ISO 8601 UTC: tomorrow"
        );
        let dict = Value::Map(vec![(Value::text("extra"), Value::Int(1))]);
        assert_eq!(
            Packet::from_dict(&dict).unwrap_err().0,
            "JSON packet carries unknown field Text(\"extra\")"
        );
        // Quoting and escaping included: a newline in the key
        // stays the two characters `Debug` spells it as.
        let dict = Value::Map(vec![(Value::text("a\nb"), Value::Int(1))]);
        assert_eq!(
            Packet::from_dict(&dict).unwrap_err().0,
            "JSON packet carries unknown field Text(\"a\\nb\")"
        );
        let frame = encode_cbor(&Value::Map(vec![(Value::Int(99), Value::Int(1))])).unwrap();
        assert_eq!(
            Packet::from_cbor_bytes(&frame).unwrap_err().0,
            "packet carries unknown key Int(99)"
        );
        assert_eq!(
            Packet::from_dict(&packet_dict_with(Value::Int(2), Value::text("TEXT")))
                .unwrap_err()
                .0,
            "unsupported JSON packet version Int(2)"
        );
        assert_eq!(
            Packet::from_dict(&packet_dict_with(Value::Int(1), Value::text("PIGEON")))
                .unwrap_err()
                .0,
            "unknown packet type Text(\"PIGEON\")"
        );
        assert_eq!(
            packet_with_type("PIGEON".to_string())
                .to_cbor()
                .unwrap_err()
                .0,
            "unknown packet type PIGEON"
        );
    }

    #[test]
    fn error_token_boundary_is_64_characters_kept_65_truncated() {
        // 64 characters verbatim, no suffix; 65 keeps the same 64
        // and names the total.
        assert_eq!(
            iso_to_micros(&"x".repeat(64)).unwrap_err().0,
            format!("timestamp is not ISO 8601 UTC: {}", "x".repeat(64))
        );
        assert_eq!(
            iso_to_micros(&"x".repeat(65)).unwrap_err().0,
            format!(
                "timestamp is not ISO 8601 UTC: {}... (65 characters total)",
                "x".repeat(64)
            )
        );
        // The same boundary on a text value's own string, not on
        // its quoted rendering.
        let dict = Value::Map(vec![(Value::Text("y".repeat(64)), Value::Int(1))]);
        assert_eq!(
            Packet::from_dict(&dict).unwrap_err().0,
            format!(
                "JSON packet carries unknown field Text({:?})",
                "y".repeat(64)
            )
        );
        let dict = Value::Map(vec![(Value::Text("y".repeat(65)), Value::Int(1))]);
        assert_eq!(
            Packet::from_dict(&dict).unwrap_err().0,
            format!(
                "JSON packet carries unknown field Text({:?})",
                format!("{}... (65 characters total)", "y".repeat(64))
            )
        );
        // Characters, not bytes: 65 four-byte characters keep 64
        // whole characters, never a cut one.
        assert_eq!(
            iso_to_micros(&"🦀".repeat(65)).unwrap_err().0,
            format!(
                "timestamp is not ISO 8601 UTC: {}... (65 characters total)",
                "🦀".repeat(64)
            )
        );
    }

    #[test]
    fn json_parser_keeps_int_and_float_apart() {
        assert_eq!(parse_json_strict("5").unwrap(), Value::Int(5));
        assert_eq!(parse_json_strict("5.0").unwrap(), Value::Float(5.0));
        assert_eq!(parse_json_strict("5e0").unwrap(), Value::Float(5.0));
        assert_eq!(
            parse_json_strict("-9223372036854775809").unwrap(),
            Value::Int(-9223372036854775809)
        );
        assert_eq!(
            parse_json_strict("\"\\ud83c\\udf89\"").unwrap(),
            Value::text("🎉")
        );
        for bad in [
            "{\"a\":1,\"a\":2}",
            "{\"a\":{\"b\":1,\"b\":2}}",
            "NaN",
            "Infinity",
            "-Infinity",
            "01",
            "1.",
            "1e",
            "+1",
            "\"bad\\x\"",
            "\"\\ud83c\"",
            "\"raw\u{01}control\"",
            "[1,]",
            "{} trailing",
        ] {
            assert!(parse_json_strict(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn json_parser_byte_indexed_keeps_values_and_char_positions() {
        // The parser runs over the caller's bytes, not a collected
        // Vec<char>; every expected value and position below is
        // written by hand from the JSON grammar and the parser's
        // long-standing contract (positions are character indexes,
        // never byte indexes), so a byte/char confusion fails here
        // rather than agreeing with itself.
        assert_eq!(
            parse_json_strict("{\"é🎉\":[\"日本語\",\"e\u{301}\",\"\u{7f}\"]}").unwrap(),
            Value::Map(vec![(
                Value::text("é🎉"),
                Value::Array(vec![
                    Value::text("日本語"),
                    Value::text("e\u{301}"),
                    Value::text("\u{7f}"),
                ]),
            )])
        );
        // Escapes: the surrogate pair edges, controls by escape,
        // and every one-character escape.
        assert_eq!(
            parse_json_strict("\"\\ud800\\udc00\\udbff\\udfff\"").unwrap(),
            Value::text("\u{10000}\u{10ffff}")
        );
        assert_eq!(
            parse_json_strict("\"\\u0000\\u001f\\u007f\\uffff\"").unwrap(),
            Value::text("\u{0}\u{1f}\u{7f}\u{ffff}")
        );
        assert_eq!(
            parse_json_strict("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"").unwrap(),
            Value::text("\"\\/\u{08}\u{0c}\n\r\t")
        );
        // A key repeated through its escape spelling is repeated.
        assert!(parse_json_strict("{\"é\":1,\"\\u00e9\":2}").is_err());
        // Numbers at the grammar's edges.
        assert_eq!(parse_json_strict("-0").unwrap(), Value::Int(0));
        assert_eq!(
            parse_json_strict("170141183460469231731687303715884105727").unwrap(),
            Value::Int(i128::MAX)
        );
        assert_eq!(
            parse_json_strict("-170141183460469231731687303715884105728").unwrap(),
            Value::Int(i128::MIN)
        );
        assert_eq!(
            parse_json_strict("1e999").unwrap(),
            Value::Float(f64::INFINITY)
        );
        assert_eq!(parse_json_strict("0.5e-2").unwrap(), Value::Float(0.005));
        for bad in [
            "170141183460469231731687303715884105728",
            "-170141183460469231731687303715884105729",
            "-.5",
            "1.e5",
            "1e+",
            "00",
            "-",
            "\"\\udc00\"",
            "\"\\ud800\\u0041\"",
            "\"\\ud800x\"",
            "\"\\ud800é\"",
            "é",
            "[é]",
            "{\"é\" 1}",
        ] {
            assert!(parse_json_strict(bad).is_err(), "{bad:?}");
        }
        // Error positions count characters: each input below puts
        // multibyte characters before the damage, so the byte index
        // would be larger than the position asserted.
        for (bad, message) in [
            ("\"é🎉\\x\"", "malformed JSON: bad escape at 5"),
            // A bad escape spelled with a multibyte character is
            // refused past that whole character.
            ("\"é\\🎉\"", "malformed JSON: bad escape at 4"),
            (
                "\"é\u{01}\"",
                "malformed JSON: raw control character in string at 3",
            ),
            ("\"é🎉", "malformed JSON: unterminated string at 3"),
            ("[\"é🎉\",]", "malformed JSON: not a JSON value at 6"),
            (" \"é\" x", "malformed JSON: trailing characters at 5"),
            ("\"\\u00é0\"", "malformed JSON: bad \\u escape at 5"),
            (
                "\"é\\ud83c\"",
                "malformed JSON: lone surrogate in string at 8",
            ),
        ] {
            assert_eq!(parse_json_strict(bad).unwrap_err().0, message, "{bad:?}");
        }
        // Depth: 64 nested containers parse, 65 are refused, with
        // a multibyte value at the bottom either way.
        let at_cap = "[".repeat(64) + "\"é🎉\"" + &"]".repeat(64);
        assert!(parse_json_strict(&at_cap).is_ok());
        let past_cap = "[".repeat(65) + "\"é🎉\"" + &"]".repeat(65);
        assert!(parse_json_strict(&past_cap)
            .unwrap_err()
            .0
            .contains("nesting deeper than 64"));
    }

    #[test]
    fn json_entry_caps_exact_and_one_past_byte_indexed() {
        // Total cap: exactly at it parses, one entry past stops.
        assert!(parse_json_strict_capped("[\"é\",\"🎉\",0]", Some(3)).is_ok());
        assert_eq!(
            parse_json_strict_capped("[\"é\",\"🎉\",0]", Some(2))
                .unwrap_err()
                .0,
            "JSON packet carries more than 2 container entries"
        );
        // Store caps, both kinds, exact and one past; a member
        // crossing both at once is judged by the top level first.
        let two = "{\"é\":[1],\"b\":2}"; // 2 top members, 3 entries
        assert!(matches!(parse_json_store_capped(two, 2, 3), Ok(_)));
        assert!(matches!(
            parse_json_store_capped(two, 1, 99),
            Err(CappedJsonError::EntryCap(JsonEntryCap::TopObjectMembers(1)))
        ));
        assert!(matches!(
            parse_json_store_capped(two, 99, 2),
            Err(CappedJsonError::EntryCap(JsonEntryCap::TotalEntries(2)))
        ));
        assert!(matches!(
            parse_json_store_capped("{\"a\":1,\"b\":2}", 1, 1),
            Err(CappedJsonError::EntryCap(JsonEntryCap::TopObjectMembers(1)))
        ));
        // Damage after the crossing entry is never reached, and a
        // repeated key one past a cap stops at the cap; malformed
        // before any crossing stays malformed.
        assert!(matches!(
            parse_json_store_capped("{\"a\":1,\"b\":###}", 1, 99),
            Err(CappedJsonError::EntryCap(_))
        ));
        assert!(matches!(
            parse_json_store_capped("{\"é\":1,\"é\":2}", 1, 99),
            Err(CappedJsonError::EntryCap(_))
        ));
        assert!(matches!(
            parse_json_store_capped("{\"é\":###,\"b\":2}", 1, 99),
            Err(CappedJsonError::Malformed(_))
        ));
    }

    #[test]
    fn canonical_json_escape_spellings_at_the_edges() {
        // Hand-written spellings: controls, DEL, the BMP top and
        // both astral ends, four lowercase hex digits each.
        assert_eq!(
            canonical_json(
                &Value::text("\u{0}\u{1f}\u{7f}é\u{ffff}\u{10000}\u{10ffff}"),
                false
            )
            .unwrap(),
            "\"\\u0000\\u001f\\u007f\\u00e9\\uffff\\ud800\\udc00\\udbff\\udfff\""
        );
    }
    #[test]
    fn fragment_bytes_splits_like_the_python_reference() {
        let packet_id = "0123456789abcdef0123456789abcdef";
        let destination = "ab".repeat(32);
        let data: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let frames = fragment_bytes(
            &data,
            packet_id,
            MAX_FRAGMENT_BYTES,
            Some(&destination),
            Some(5),
        )
        .unwrap();
        // 118-byte payload chunks: 500 bytes take 5 fragments, each
        // inside a 200-byte LoRa frame, destination and TTL version
        // carried in every fragment.
        assert_eq!(frames.len(), 5);
        let mut joined = Vec::new();
        for (index, frame) in frames.iter().enumerate() {
            assert!(frame.len() <= MAX_FRAGMENT_BYTES);
            let fragment = decode_fragment(frame).unwrap();
            assert_eq!(fragment.packet_id, packet_id);
            assert_eq!(fragment.index, index as i128);
            assert_eq!(fragment.total, 5);
            assert_eq!(fragment.destination.as_deref(), Some(destination.as_str()));
            assert_eq!(fragment.ttl, Some(5));
            joined.extend_from_slice(&fragment.chunk);
        }
        assert_eq!(joined, data);
        // A broadcast fragment omits the destination (nobody ACKs a
        // broadcast); data that fits is a single fragment.
        let frames =
            fragment_bytes(b"short", packet_id, MAX_FRAGMENT_BYTES, Some("*"), None).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(decode_fragment(&frames[0]).unwrap().destination, None);
        assert!(!needs_fragmentation(b"short", MAX_FRAGMENT_BYTES));
        assert!(needs_fragmentation(&data, MAX_FRAGMENT_BYTES));
        // A smaller frame cap shrinks the chunk until frames fit.
        let frames = fragment_bytes(&data, packet_id, 100, Some(&destination), Some(5)).unwrap();
        assert!(frames.iter().all(|frame| frame.len() <= 100));
        // Empty data and over-cap packets are errors, as in Python.
        assert!(fragment_bytes(b"", packet_id, MAX_FRAGMENT_BYTES, None, None).is_err());
        let huge = vec![0u8; MAX_FRAGMENTS_PER_PACKET * FRAGMENT_PAYLOAD_BYTES + 1];
        assert!(fragment_bytes(&huge, packet_id, MAX_FRAGMENT_BYTES, None, None).is_err());
    }

    #[test]
    fn fragment_bytes_cap_exact_accepted_one_past_refused_before_copying() {
        assert_eq!(MAX_FRAGMENTED_PACKET_BYTES, 15_104);
        let packet_id = "0123456789abcdef0123456789abcdef";
        let destination = "ab".repeat(32);
        // Exactly the cap at the default frame size: 128 fragments,
        // every one inside the LoRa frame, joining back to the
        // packet byte for byte.
        let data: Vec<u8> = (0..MAX_FRAGMENTED_PACKET_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();
        let frames = fragment_bytes(
            &data,
            packet_id,
            MAX_FRAGMENT_BYTES,
            Some(&destination),
            Some(5),
        )
        .unwrap();
        assert_eq!(frames.len(), MAX_FRAGMENTS_PER_PACKET);
        assert!(frames.iter().all(|frame| frame.len() <= MAX_FRAGMENT_BYTES));
        let mut joined = Vec::new();
        for frame in &frames {
            joined.extend_from_slice(&decode_fragment(frame).unwrap().chunk);
        }
        assert_eq!(joined, data);
        // One byte past it, and a giant packet, are refused by
        // length alone — the error names the exact size and the
        // cap, and no fragment of a truncated packet exists. The
        // refusal precedes the chunking loop in the code, so the
        // giant case copies and slices nothing; that order is what
        // this pins, not a timing.
        for size in [MAX_FRAGMENTED_PACKET_BYTES + 1, 10_000_000] {
            let error = fragment_bytes(
                &vec![7u8; size],
                packet_id,
                MAX_FRAGMENT_BYTES,
                Some(&destination),
                Some(5),
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains(&size.to_string()), "{error}");
            assert!(error.contains("15104"), "{error}");
        }
        // A larger frame cap does not widen the bound: the chunk
        // and the fragment count are the protocol's, not the
        // transport's.
        assert!(fragment_bytes(
            &vec![7u8; MAX_FRAGMENTED_PACKET_BYTES + 1],
            packet_id,
            usize::MAX,
            None,
            None,
        )
        .is_err());
        // Within the cap a smaller custom frame keeps the old
        // behavior: the chunk shrinks until the frames fit, and a
        // frame so small that even the cap-sized packet would need
        // more than 128 fragments is still the fragment-count
        // error, not a silent truncation.
        let small = &data[..2_000];
        let frames = fragment_bytes(small, packet_id, 150, Some(&destination), Some(5)).unwrap();
        assert!(frames.iter().all(|frame| frame.len() <= 150));
        let mut joined = Vec::new();
        for frame in &frames {
            joined.extend_from_slice(&decode_fragment(frame).unwrap().chunk);
        }
        assert_eq!(joined, small);
        let error = fragment_bytes(&data, packet_id, 150, Some(&destination), Some(5))
            .unwrap_err()
            .to_string();
        assert!(error.contains("fragments"), "{error}");
    }

    #[test]
    fn decode_fragment_rejects_out_of_range_fields() {
        let base = Fragment {
            packet_id: "0123456789abcdef0123456789abcdef".to_string(),
            index: 0,
            total: 2,
            chunk: vec![1, 2, 3],
            destination: Some("ab".repeat(32)),
            ttl: Some(5),
        };
        assert!(decode_fragment(&encode_fragment(&base).unwrap()).is_ok());
        for bad in [
            Fragment {
                index: 2,
                ..base.clone()
            },
            Fragment {
                index: -1,
                ..base.clone()
            },
            Fragment {
                total: 0,
                ..base.clone()
            },
            Fragment {
                total: MAX_FRAGMENTS_PER_PACKET as i128 + 1,
                ..base.clone()
            },
            Fragment {
                chunk: vec![0u8; FRAGMENT_PAYLOAD_BYTES + 1],
                ..base.clone()
            },
            Fragment {
                ttl: Some(6),
                ..base.clone()
            },
            Fragment {
                ttl: Some(-1),
                ..base.clone()
            },
        ] {
            assert!(decode_fragment(&encode_fragment(&bad).unwrap()).is_err());
        }
    }

    #[test]
    fn ack_bitmap_round_trip_and_validation() {
        let bitmap = bitmap_from_indices(&[0, 2, 7, 8, 127], 128).unwrap();
        assert_eq!(bitmap.len(), 16);
        assert_eq!(
            indices_from_bitmap(&bitmap, 128).unwrap(),
            vec![0, 2, 7, 8, 127]
        );
        assert!(bitmap_from_indices(&[6], 6).is_err());
        assert!(bitmap_from_indices(&[], 0).is_err());
        assert!(bitmap_from_indices(&[], 129).is_err());
        assert!(indices_from_bitmap(&[0b1100_0000], 6).is_err()); // bits past total
        assert!(indices_from_bitmap(&[0, 0], 6).is_err()); // wrong length
                                                           // An unsigned ACK never encodes; a signed-shaped one (dummy
                                                           // key/signature bytes) round-trips but verifies for nobody.
        let mut ack = Ack::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            6,
            vec![0, 1, 3],
            MAX_ACK_TTL,
        )
        .unwrap();
        assert!(encode_ack(&ack).is_err());
        assert!(!ack.is_complete());
        assert_eq!(ack.missing(), vec![2, 4, 5]);
        ack.signer_pubkey = vec![7u8; 32];
        ack.signature = vec![9u8; 64];
        let frame = encode_ack(&ack).unwrap();
        assert!(frame.len() <= MAX_ACK_BYTES);
        let decoded = decode_ack(&frame).unwrap();
        assert_eq!(decoded, ack);
        assert!(!decoded.verify_signer());
        assert_eq!(decoded.forwarded().ttl, MAX_ACK_TTL - 1);
        // Out-of-range total/TTL are malformed on decode.
        for bad in [
            Ack {
                total: 129,
                bitmap: vec![0u8; 17],
                ..ack.clone()
            },
            Ack {
                ttl: 6,
                ..ack.clone()
            },
            Ack {
                ttl: -1,
                ..ack.clone()
            },
        ] {
            // encode_ack refuses total 129 itself; craft via the
            // raw map for that case, encode normally for TTL.
            let frame = match encode_ack(&bad) {
                Ok(frame) => frame,
                Err(_) => encode_cbor(&Value::Map(vec![
                    (Value::Int(1), Value::text("RMP-ACK")),
                    (
                        Value::Int(2),
                        Value::Bytes(from_hex(&bad.packet_id, "x").unwrap()),
                    ),
                    (Value::Int(3), Value::Int(bad.total)),
                    (Value::Int(4), Value::Bytes(bad.bitmap.clone())),
                    (Value::Int(5), Value::Int(bad.ttl as i128)),
                    (Value::Int(6), Value::Bytes(bad.signer_pubkey.clone())),
                    (Value::Int(7), Value::Bytes(bad.signature.clone())),
                ]))
                .unwrap(),
            };
            assert!(decode_ack(&frame).is_err());
        }
    }

    #[test]
    fn reassembler_limits_expiry_and_snapshots() {
        let packet_id = "0123456789abcdef0123456789abcdef";
        let destination = "ab".repeat(32);
        let frame = |index: i128, total: i128, ttl: Option<i32>| {
            encode_fragment(&Fragment {
                packet_id: packet_id.to_string(),
                index,
                total,
                chunk: vec![index as u8; 10],
                destination: Some(destination.clone()),
                ttl,
            })
            .unwrap()
        };
        let mut reassembler = FragmentReassembler::with_limits(2, 25, 60_000);
        assert_eq!(
            reassembler.add_at(&frame(0, 3, Some(5)), 1_000).unwrap(),
            None
        );
        // Duplicate fragment: ignored, snapshot unchanged.
        assert_eq!(
            reassembler.add_at(&frame(0, 3, Some(5)), 1_000).unwrap(),
            None
        );
        assert_eq!(
            reassembler.snapshot_version(packet_id, Some(5), 3, Some(&destination)),
            Some((3, BTreeSet::from([0])))
        );
        // A different TTL version is a different partial, and the
        // byte budget (25) refuses a third 10-byte chunk.
        assert_eq!(
            reassembler.add_at(&frame(0, 3, Some(4)), 1_000).unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(
            reassembler.add_at(&frame(1, 3, Some(5)), 1_000).unwrap(),
            None
        );
        assert_eq!(
            reassembler.snapshot_best(packet_id, Some(&destination)),
            Some((3, BTreeSet::from([0])))
        );
        // After the timeout both partials expire and the version
        // can start again.
        assert_eq!(reassembler.expire(1_000 + 60_001), 2);
        assert_eq!(reassembler.pending_count(), 0);
        assert_eq!(
            reassembler.snapshot_version(packet_id, Some(5), 3, Some(&destination)),
            None
        );
        // Concurrency cap: a third simultaneous reassembly is
        // not refused while the first two are held; it evicts
        // the least-progress partial (both hold one chunk and
        // arrived together, so the earliest inserted goes) and
        // takes its slot.
        let other = |id: &str| {
            encode_fragment(&Fragment {
                packet_id: id.to_string(),
                index: 0,
                total: 2,
                chunk: vec![1],
                destination: None,
                ttl: None,
            })
            .unwrap()
        };
        let mut reassembler = FragmentReassembler::with_limits(2, 1_000_000, 60_000);
        reassembler
            .add_at(&other("00".repeat(16).as_str()), 0)
            .unwrap();
        reassembler
            .add_at(&other("11".repeat(16).as_str()), 0)
            .unwrap();
        reassembler
            .add_at(&other("22".repeat(16).as_str()), 0)
            .unwrap();
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(
            reassembler.snapshot_version(&"00".repeat(16), None, 2, None),
            None
        );
        assert_eq!(
            reassembler.snapshot_version(&"11".repeat(16), None, 2, None),
            Some((2, BTreeSet::from([0])))
        );
        assert_eq!(
            reassembler.snapshot_version(&"22".repeat(16), None, 2, None),
            Some((2, BTreeSet::from([0])))
        );
    }

    #[test]
    fn reassembly_slot_eviction_under_first_fragment_flood() {
        // Fragments are unauthenticated: junk first-fragments
        // must not lock the reassembly table against legitimate
        // fragmented packets for the whole timeout.
        let frame = |id: &str, index: i128, total: i128, chunk: &[u8]| {
            encode_fragment(&Fragment {
                packet_id: id.to_string(),
                index,
                total,
                chunk: chunk.to_vec(),
                destination: None,
                ttl: None,
            })
            .unwrap()
        };
        let junk_a = "aa".repeat(16);
        let junk_b = "bb".repeat(16);
        let junk_c = "cc".repeat(16);
        let legit = "dd".repeat(16);

        // (a) A table full of 1-chunk junk partials: a
        // legitimate multi-fragment packet still completes,
        // evicting the oldest junk partial for its first chunk.
        let mut reassembler = FragmentReassembler::with_limits(3, 1_000_000, 60_000);
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_a, 0, 4, b"junk"), 1_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_b, 0, 4, b"junk"), 2_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_c, 0, 4, b"junk"), 3_000)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 3);
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 0, 3, b"aa"), 4_000)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.snapshot_version(&junk_a, None, 4, None), None);
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 1, 3, b"bb"), 4_100)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 2, 3, b"cc"), 4_200)
                .unwrap(),
            Some(b"aabbcc".to_vec())
        );
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(
            reassembler.snapshot_version(&junk_b, None, 4, None),
            Some((4, BTreeSet::from([0])))
        );
        assert_eq!(
            reassembler.snapshot_version(&junk_c, None, 4, None),
            Some((4, BTreeSet::from([0])))
        );

        // (b) Least progress is evicted: a partial holding two
        // chunks is not the victim while a 1-chunk partial
        // exists, and the advanced partial later completes.
        let advanced = "ee".repeat(16);
        let newcomer = "ff".repeat(16);
        let mut reassembler = FragmentReassembler::with_limits(2, 1_000_000, 60_000);
        assert_eq!(
            reassembler
                .add_at(&frame(&advanced, 0, 3, b"A1"), 1_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&advanced, 1, 3, b"A2"), 1_100)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_a, 0, 4, b"junk"), 1_200)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&newcomer, 0, 2, b"N1"), 1_300)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(reassembler.snapshot_version(&junk_a, None, 4, None), None);
        assert_eq!(
            reassembler.snapshot_version(&advanced, None, 3, None),
            Some((3, BTreeSet::from([0, 1])))
        );
        assert_eq!(
            reassembler.snapshot_version(&newcomer, None, 2, None),
            Some((2, BTreeSet::from([0])))
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&advanced, 2, 3, b"A3"), 1_400)
                .unwrap(),
            Some(b"A1A2A3".to_vec())
        );
        assert_eq!(reassembler.pending_count(), 1);

        // (c) A tie on chunks held evicts the oldest partial.
        let mut reassembler = FragmentReassembler::with_limits(2, 1_000_000, 60_000);
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_a, 0, 4, b"junk"), 10_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_b, 0, 4, b"junk"), 20_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 0, 3, b"aa"), 30_000)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(reassembler.snapshot_version(&junk_a, None, 4, None), None);
        assert_eq!(
            reassembler.snapshot_version(&junk_b, None, 4, None),
            Some((4, BTreeSet::from([0])))
        );
        assert_eq!(
            reassembler.snapshot_version(&legit, None, 3, None),
            Some((3, BTreeSet::from([0])))
        );

        // (d) A byte-budget refusal of a new fragment creates
        // no partial and evicts none — neither when the table
        // is full (10 bytes held, the 6-byte victim would not
        // free enough for an 11-byte chunk) nor when a slot is
        // free (6 bytes held of a 10-byte budget, a 5-byte
        // chunk does not fit).
        let mut reassembler = FragmentReassembler::with_limits(2, 10, 60_000);
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_a, 0, 2, b"123456"), 1_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_b, 0, 2, b"1234"), 2_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 0, 2, b"12345678901"), 3_000)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(
            reassembler.snapshot_version(&junk_a, None, 2, None),
            Some((2, BTreeSet::from([0])))
        );
        assert_eq!(
            reassembler.snapshot_version(&junk_b, None, 2, None),
            Some((2, BTreeSet::from([0])))
        );
        assert_eq!(reassembler.snapshot_version(&legit, None, 2, None), None);

        let mut reassembler = FragmentReassembler::with_limits(3, 10, 60_000);
        assert_eq!(
            reassembler
                .add_at(&frame(&junk_a, 0, 2, b"123456"), 1_000)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 0, 2, b"12345"), 2_000)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 1);
        assert_eq!(
            reassembler.snapshot_version(&junk_a, None, 2, None),
            Some((2, BTreeSet::from([0])))
        );
        assert_eq!(reassembler.snapshot_version(&legit, None, 2, None), None);

        // No slots at all: refuse and create nothing.
        let mut reassembler = FragmentReassembler::with_limits(0, 1_000_000, 60_000);
        assert_eq!(
            reassembler
                .add_at(&frame(&legit, 0, 2, b"aa"), 1_000)
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 0);
        assert_eq!(reassembler.snapshot_version(&legit, None, 2, None), None);
    }
}
