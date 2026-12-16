# RMP :core — pure-Kotlin port of the Python reference implementation

This module ports `rmp/` (Python, v1.0 freeze candidate) to Kotlin
with **byte-identical
wire formats**. A packet encoded by the Python node must decode on the
Kotlin node, and vice versa — including signature verification. That is
the whole point of this module: the Android app must speak the same
protocol as the Python reference, not a look-alike.

## Quickstart

Two nodes over an in-memory wire (simulation; no radio). This exact
code is kept compiling and passing as `QuickstartTest` in
`src/test/`, so the snippet cannot rot:

```kotlin
/** In-memory wire: broadcast delivers synchronously to the peer. */
class LoopbackTransport(override val name: String) : RmpTransport {
    override val maxPayloadBytes: Int = 1_000_000
    var peer: LoopbackTransport? = null
    private var onReceive: ((ByteArray) -> Unit)? = null

    override fun start(onReceive: (ByteArray) -> Unit) {
        this.onReceive = onReceive
    }

    override fun stop() {
        onReceive = null
    }

    override fun broadcast(data: ByteArray): Boolean {
        val target = peer ?: return false
        target.onReceive?.invoke(data) ?: return false
        return true
    }
}

val aliceWire = LoopbackTransport("alice-wire")
val bobWire = LoopbackTransport("bob-wire")
aliceWire.peer = bobWire
bobWire.peer = aliceWire

val alice = MeshNode(Identity.generate("alice"), listOf(aliceWire))
val bob = MeshNode(Identity.generate("bob"), listOf(bobWire))

// Signed presence beacons teach each node the other's X25519
// key, so the text below is encrypted end to end.
alice.sendBeacon()
bob.sendBeacon()

alice.sendText(bob.nodeId, "hello from alice")
// bob.inbox.size == 1
// bob.decryptText(bob.inbox[0]) == "hello from alice"

alice.stop()
bob.stop()
```

Run the `:core` suite (334 tests, counted from the `@Test`
annotations and the Gradle test reports on 2026-12-16) from
`android/` with Gradle 8.5
(`gradle :core:test`; there is no `gradlew` script in the repo yet
— see `android/BUILD.md` for the toolchain). The Android app module
(`:app`, minSdk 33) supplies the real BLE/Wi-Fi Direct transports
behind the same `RmpTransport` interface; they compile here but
have never run on a phone.

## Wire formats (read the Python sources first)

| Frame | Marker (CBOR key 1) | Python source |
|---|---|---|
| Packet (CBOR v2) | int `2` | `rmp/codec.py` |
| Fragment | string `"RMP-FRAG"` | `rmp/fragment.py` |
| ACK | string `"RMP-ACK"` | `rmp/ack.py` |
| Beacon | string `"RMP-BEACON"` | `rmp/presence.py` |
| Packet (JSON v1) | starts with `{` | `rmp/packet.py` |

Key rules that are easy to get wrong:

- **CBOR packet** (`rmp/codec.py`): map keys 1–9, integer keys.
  `1` version (`2`), `2` type code (TEXT 0, LOCATION 1, SOS 2,
  BROADCAST 3, PAYMENT_INTENT 4, ACK 5), `3` packet_id (16 raw bytes),
  `4` origin_pubkey (32 raw bytes), `5` destination (32 raw bytes, or
  `"*"` for broadcast), `6` ttl, `7` timestamp (int, microseconds
  since the Unix epoch), `8` payload (per type, see below), `9`
  signature (64 raw bytes). The origin is NOT encoded: it is the
  SHA-256 of the origin_pubkey, recomputed on decode.
- **Payloads**: TEXT plain is a string, encrypted TEXT is an array of
  3 byte strings (ephemeral pubkey, nonce, ciphertext). LOCATION is a
  map `{1: latitude, 2: longitude, 3: note}`. SOS with location is a
  map `{1: text, 2: latitude, 3: longitude}`, without location a
  string. BROADCAST is a map `{1: text, 2: category, 3: official}`.
  Anything else travels as the dict as-is.
- **Signature (the hard part)**: the Ed25519 signature covers the
  *canonical JSON* of the semantic fields — `type`, `packet_id`,
  `origin`, `origin_pubkey` (base64), `destination`, `timestamp`
  (ISO 8601 string), `payload` — with keys sorted, compact separators
  (`,` and `:`), no spaces, exactly as Python's
  `json.dumps(fields, sort_keys=True, separators=(",", ":"))`
  produces it, **including `ensure_ascii=True`** (non-ASCII escaped
  as `\uXXXX`). TTL and version are NOT signed. A Kotlin
  implementation must reproduce those exact bytes or signatures made
  by Python will not verify — and vice versa. Floats (latitude,
  longitude) use Python's `repr` formatting; test with vectors.
- **Beacon signing bytes**: canonical CBOR (`cbor2.dumps(...,
  canonical=True)`) of the map keys 1–6 (marker, signing key,
  encryption key, counter, timestamp_us, name). Canonical CBOR means
  deterministic encoding: map keys sorted, shortest integer/float
  forms. Reproduce it exactly or cross-language beacon verification
  fails.
- **Fragment** (`rmp/fragment.py`): CBOR map, `1` `"RMP-FRAG"`,
  `2` packet_id (16 bytes), `3` index, `4` total, `5` chunk
  (≤118 bytes), `6` CRC32 of the chunk (zlib.crc32), `7` destination
  (32 bytes, unicast only, omitted for broadcasts).
- **ACK** (`rmp/ack.py`): CBOR map, `1` `"RMP-ACK"`, `2` packet_id
  (16 bytes), `3` total, `4` bitmap (bit `i`, LSB-first per byte, set
  when fragment `i` arrived), `5` ttl.
- **Beacon** (`rmp/presence.py`): CBOR map, `1` `"RMP-BEACON"`,
  `2` signing pubkey (32 bytes), `3` encryption pubkey (32 bytes),
  `4` counter, `5` timestamp_us, `6` name (≤32 chars),
  `7` signature (64 bytes).

## Crypto (JDK, no extra dependency)

- Ed25519 sign/verify: `java.security` (`KeyFactory`/`Signature`
  with `"Ed25519"`, JDK 15+). Keys are raw 32-byte public keys.
- X25519: `java.security` (`KeyAgreement` with `"X25519"`, JDK 11+).
- Key derivation: HKDF-SHA256, salt `null`, info `"rmp-v1-e2ee"`,
  32 bytes — implemented by hand on `javax.crypto.Mac`
  (HmacSHA256); there is no HKDF in the JDK.
- ChaCha20-Poly1305: `javax.crypto.Cipher` with
  `"ChaCha20-Poly1305"`, 12-byte nonce (JDK 11+).
- No BouncyCastle: the JDK already has everything; adding a
  dependency would only complicate the Android build.

## Cross-language vectors

`scripts/gen_vectors.py` (Python) generates test vectors from the
Python implementation: packets, fragments, ACKs and beacons, in both
encodings, with known keys. The Kotlin tests in `src/test` read
`core/src/test/resources/vectors.json` and must decode and verify
every vector — and re-encode packets to byte-identical CBOR. If a
vector fails, the port is wrong, not the vector.
