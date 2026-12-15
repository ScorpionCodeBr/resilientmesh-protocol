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
//! limiting, fragment reassembly on receive, minimal
//! store-and-forward. It has no transports and no radio, no
//! sending-side fragmentation or reliable ACKs, no routing tables,
//! no key rotation or revocation handling, and no persistence.
//! Nothing here has ever run on a phone; the evidence is the
//! conformance-vector suite, the node unit tests, and the live
//! exchange with the Python reference in `tests/test_rs_interop.py`
//! (`cargo test`, simulation only).

pub mod node;

pub use node::MeshNode;

use std::collections::{HashMap, HashSet};
use std::fmt;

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
// indefinite lengths, tags, `undefined`, invalid UTF-8 and nesting
// deeper than 64 are malformed. Non-canonical map order and
// non-shortest float/int forms are accepted on decode (older frames
// still verify and relay, and come out canonical).

const MAX_DEPTH: usize = 64;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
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
            let len = reader.length(info)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_value(reader, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        5 => {
            let len = reader.length(info)?;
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
    let mut reader = Reader { buf, pos: 0 };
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

fn escape_json_string(s: &str, out: &mut String) {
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
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    // Astral characters escape as a UTF-16 surrogate pair,
                    // the way Python's json (ensure_ascii) and JS spell them.
                    let v = code - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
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
fn format_json_float(value: f64) -> String {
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
struct JsonParser<'a> {
    chars: Vec<char>,
    pos: usize,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl JsonParser<'_> {
    fn err<T>(&self, message: &str) -> Result<T> {
        fail(format!("malformed JSON: {message} at {}", self.pos))
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn starts_with(&self, literal: &str) -> bool {
        literal
            .chars()
            .enumerate()
            .all(|(i, c)| self.chars.get(self.pos + i) == Some(&c))
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return self.err("nesting deeper than 64");
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => self.parse_object(depth),
            Some('[') => self.parse_array(depth),
            Some('"') => Ok(Value::Text(self.parse_string()?)),
            Some(_) if self.starts_with("true") => {
                self.pos += 4;
                Ok(Value::Bool(true))
            }
            Some(_) if self.starts_with("false") => {
                self.pos += 5;
                Ok(Value::Bool(false))
            }
            Some(_) if self.starts_with("null") => {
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
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(Value::Map(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some('"') {
                return self.err("object key is not a string");
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return self.err("repeated JSON object key");
            }
            self.skip_ws();
            if self.peek() != Some(':') {
                return self.err("expected ':'");
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            entries.push((Value::Text(key), value));
            self.skip_ws();
            match self.peek() {
                Some(',') => self.pos += 1,
                Some('}') => {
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
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(',') => self.pos += 1,
                Some(']') => {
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
            match self.peek().and_then(|c| c.to_digit(16)) {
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
            let Some(ch) = self.peek() else {
                return self.err("unterminated string");
            };
            self.pos += 1;
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = self.peek() else {
                        return self.err("unterminated string");
                    };
                    self.pos += 1;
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
                                if self.peek() == Some('\\')
                                    && self.chars.get(self.pos + 1) == Some(&'u')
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
                c if (c as u32) < 0x20 => {
                    return self.err("raw control character in string");
                }
                c => out.push(c),
            }
        }
    }

    fn parse_number(&mut self) -> Result<Value> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        // Integer part: 0, or a non-zero digit followed by digits.
        match self.peek() {
            Some('0') => self.pos += 1,
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return self.err("not a JSON value"),
        }
        let mut is_float = false;
        if self.peek() == Some('.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return self.err("not a JSON value");
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return self.err("not a JSON value");
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let text: String = self.chars[start..self.pos].iter().collect();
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
    let mut parser = JsonParser {
        chars: text.chars().collect(),
        pos: 0,
        _marker: std::marker::PhantomData,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return parser.err("trailing characters");
    }
    Ok(value)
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
            other => return fail(format!("{what} carries unknown key {other:?}")),
        }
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
    let bad = || Malformed(format!("timestamp is not ISO 8601 UTC: {iso}"));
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

/// A packet in either wire encoding. `payload` is the JSON-shaped
/// object (a [`Value::Map`] with text keys) in both encodings; the
/// CBOR per-type payload forms are converted on decode/encode.
#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub packet_type: String,
    pub packet_id: String,
    pub origin: String,
    pub origin_pubkey: Vec<u8>,
    pub destination: String,
    pub ttl: i32,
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
        require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7, 8, 9], "packet")?;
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
        Ok(Packet {
            packet_type: packet_type.to_string(),
            packet_id,
            origin: node_id_from_public_key(&origin_pubkey),
            origin_pubkey,
            destination,
            ttl,
            timestamp: micros_to_iso(timestamp_us),
            payload,
            signature,
        })
    }

    pub fn from_json_bytes(buf: &[u8]) -> Result<Packet> {
        let text = match std::str::from_utf8(buf) {
            Ok(t) => t,
            Err(_) => return fail("JSON packet is not valid UTF-8"),
        };
        let obj = parse_json_strict(text)?;
        let entries = match &obj {
            Value::Map(entries) => entries,
            _ => return fail("JSON packet is not an object"),
        };
        const ALLOWED: [&str; 10] = [
            "version",
            "type",
            "packet_id",
            "origin",
            "origin_pubkey",
            "destination",
            "ttl",
            "timestamp",
            "payload",
            "signature",
        ];
        for (key, _) in entries {
            match key {
                Value::Text(k) if ALLOWED.contains(&k.as_str()) => {}
                other => return fail(format!("JSON packet carries unknown field {other:?}")),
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
                "unsupported JSON packet version {:?}",
                field("version")
            ));
        }
        let packet_type = match field("type") {
            Value::Text(t) if PACKET_TYPES.contains(&t.as_str()) => t.clone(),
            other => return fail(format!("unknown packet type {other:?}")),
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
        Ok(Packet {
            packet_type,
            packet_id: require_text(field("packet_id"), "packet_id")?.to_string(),
            origin: require_text(field("origin"), "origin")?.to_string(),
            origin_pubkey,
            destination: require_text(field("destination"), "destination")?.to_string(),
            ttl: require_int32(field("ttl"), "ttl")?,
            timestamp: require_text(field("timestamp"), "timestamp")?.to_string(),
            payload: field("payload").clone(),
            signature,
        })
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

    /// The canonical-JSON bytes the signature covers (ttl, version
    /// and the signature itself are left out, SPEC section 2).
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json(&self.fields_for_signing(), false)?.into_bytes())
    }

    pub fn verify(&self) -> bool {
        let Some(signature) = &self.signature else {
            return false;
        };
        if node_id_from_public_key(&self.origin_pubkey) != self.origin {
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
            .ok_or_else(|| Malformed(format!("unknown packet type {}", self.packet_type)))?;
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
        ]);
        encode_cbor(&map)
    }

    pub fn to_json(&self) -> Result<String> {
        canonical_json(
            &text_map(vec![
                ("version", Value::Int(1)),
                ("type", Value::Text(self.packet_type.clone())),
                ("packet_id", Value::Text(self.packet_id.clone())),
                ("origin", Value::Text(self.origin.clone())),
                (
                    "origin_pubkey",
                    Value::Text(encode_base64(&self.origin_pubkey)),
                ),
                ("destination", Value::Text(self.destination.clone())),
                ("ttl", Value::Int(self.ttl as i128)),
                ("timestamp", Value::Text(self.timestamp.clone())),
                ("payload", self.payload.clone()),
                (
                    "signature",
                    match &self.signature {
                        Some(sig) => Value::Text(encode_base64(sig)),
                        None => Value::Null,
                    },
                ),
            ]),
            true,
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
    let decoded = decode_cbor(buf)?;
    let map = require_map(&decoded, "fragment")?;
    require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7, 8], "fragment")?;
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
    let mut entries = vec![
        (Value::Int(1), Value::text("RMP-FRAG")),
        (
            Value::Int(2),
            Value::Bytes(from_hex(&fragment.packet_id, "fragment packet_id")?),
        ),
        (Value::Int(3), Value::Int(fragment.index)),
        (Value::Int(4), Value::Int(fragment.total)),
        (Value::Int(5), Value::Bytes(fragment.chunk.clone())),
        (Value::Int(6), Value::Int(crc32(&fragment.chunk) as i128)),
    ];
    if let Some(destination) = &fragment.destination {
        entries.push((
            Value::Int(7),
            Value::Bytes(from_hex(destination, "fragment destination")?),
        ));
    }
    if let Some(ttl) = fragment.ttl {
        entries.push((Value::Int(8), Value::Int(ttl as i128)));
    }
    encode_cbor(&Value::Map(entries))
}

/// Minimal reassembly: chunks of one (packet_id, total, destination,
/// ttl) version, duplicates ignored, out-of-order fine. Caps, expiry
/// and ACK policy are node behaviour and out of this layer's scope.
#[derive(Debug, Default)]
pub struct FragmentReassembler {
    partials: HashMap<(String, i128, Option<String>, Option<i32>), HashMap<i128, Vec<u8>>>,
}

impl FragmentReassembler {
    pub fn new() -> FragmentReassembler {
        FragmentReassembler::default()
    }

    /// Feed one fragment frame; returns the reassembled packet bytes
    /// once every chunk of its version has arrived.
    pub fn add(&mut self, buf: &[u8]) -> Result<Option<Vec<u8>>> {
        let fragment = decode_fragment(buf)?;
        let key = (
            fragment.packet_id.clone(),
            fragment.total,
            fragment.destination.clone(),
            fragment.ttl,
        );
        let chunks = self.partials.entry(key.clone()).or_default();
        chunks.entry(fragment.index).or_insert(fragment.chunk);
        if chunks.len() as i128 != fragment.total {
            return Ok(None);
        }
        let mut ordered = Vec::new();
        for i in 0..fragment.total {
            match chunks.get(&i) {
                Some(chunk) => ordered.extend_from_slice(chunk),
                None => return Ok(None),
            }
        }
        self.partials.remove(&key);
        Ok(Some(ordered))
    }
}

// ---------------------------------------------------------------------------
// Signed link-layer frames. Each is a CBOR map whose key 1 is a marker
// string; the signature covers a prefix of the keys as canonical CBOR
// (the ttl, where present, is unsigned so relays can decrement it).

fn signed_frame(buf: &[u8], marker: &str, what: &str) -> Result<Value> {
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

/// ACK (SPEC 6.6): {1:"RMP-ACK", 2:packet_id, 3:total, 4:bitmap,
/// 5:ttl, 6:signer_pubkey, 7:signature over keys 1-4}. Only the
/// packet's destination may ACK it.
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
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        prefix_signing_bytes(vec![
            (1, Value::text("RMP-ACK")),
            (2, Value::Bytes(from_hex(&self.packet_id, "ACK packet_id")?)),
            (3, Value::Int(self.total)),
            (4, Value::Bytes(self.bitmap.clone())),
        ])
    }

    pub fn verify(&self, destination_node_id: &str) -> bool {
        node_id_from_public_key(&self.signer_pubkey) == destination_node_id
            && match self.signing_bytes() {
                Ok(bytes) => verify_signature(&self.signer_pubkey, &bytes, &self.signature),
                Err(_) => false,
            }
    }
}

pub fn decode_ack(buf: &[u8]) -> Result<Ack> {
    let decoded = signed_frame(buf, "RMP-ACK", "ACK")?;
    let map = require_map(&decoded, "ACK")?;
    require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7], "ACK")?;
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
    // Bits past the bitmap (or past `total`) name nothing received.
    let mut received = Vec::new();
    let limit = total.min(bitmap.len() as i128 * 8);
    for i in 0..limit {
        if bitmap[(i >> 3) as usize] & (1 << (i & 7)) != 0 {
            received.push(i);
        }
    }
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
    // The bitmap is rebuilt from `received`, as in the JavaScript
    // wire layer; a total that would need an absurd bitmap is
    // malformed rather than an allocation attempt.
    if ack.total < 0 || ack.total > 100_000_000 {
        return fail("ACK total is out of range");
    }
    let mut bitmap = vec![0u8; (ack.total as usize).div_ceil(8)];
    for &i in &ack.received {
        if i < 0 || i >= ack.total {
            return fail("ACK received index is out of range");
        }
        bitmap[(i >> 3) as usize] |= 1 << (i & 7);
    }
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
    let decoded = signed_frame(buf, "RMP-BEACON", "beacon")?;
    let map = require_map(&decoded, "beacon")?;
    require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7], "beacon")?;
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
    let counter = require_int(map_field(map, 4, "beacon")?, "beacon counter")?;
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

    pub fn verify(&self) -> bool {
        matches!(self.signing_bytes(), Ok(bytes) if verify_signature(&self.old_pubkey, &bytes, &self.signature))
    }
}

pub fn decode_rotation(buf: &[u8]) -> Result<Rotation> {
    let decoded = signed_frame(buf, "RMP-ROTATE", "rotation")?;
    let map = require_map(&decoded, "rotation")?;
    require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7], "rotation")?;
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

    /// `trusted_officials` holds raw official public keys.
    pub fn verify(&self, trusted_officials: &[&[u8]]) -> bool {
        let authorized = self.revoker_pubkey == self.pubkey
            || trusted_officials
                .iter()
                .any(|key| *key == self.revoker_pubkey.as_slice());
        authorized
            && matches!(self.signing_bytes(), Ok(bytes) if verify_signature(&self.revoker_pubkey, &bytes, &self.signature))
    }
}

pub fn decode_revocation(buf: &[u8]) -> Result<Revocation> {
    let decoded = signed_frame(buf, "RMP-REVOKE", "revocation")?;
    let map = require_map(&decoded, "revocation")?;
    require_only_keys(map, &[1, 2, 3, 4, 5, 6, 7], "revocation")?;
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
    let decoded = signed_frame(buf, "RMP-ROUTE", "route update")?;
    let map = require_map(&decoded, "route update")?;
    require_only_keys(map, &[1, 2, 3, 4], "route update")?;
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
            seqno: require_int(&items[2], "route seqno")?,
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
}
