# RMP v0.6 — Building the Android app

> **Honest status (updated 2026-12-16): the app COMPILES here now —
> `:app:assembleDebug` succeeded and produced a signed debug APK
> (see below). It has still never run on a phone.** An Android SDK
> was installed on this machine (platform 34, build-tools 34.0.0,
> platform-tools, cmdline-tools under `~/workspace/.toolchain/android-sdk/`;
> Gradle 8.5 under `~/workspace/.toolchain/gradle-8.5/`). What *was* compiled
> and tested here is the `:core` module (pure Kotlin/JVM, 328 tests
> — see below) plus the full `:app` module (BLE + Wi-Fi Direct + UI).
> The `:app` module is written against the Android SDK 34 APIs and
> still carries `VERIFY IN ANDROID STUDIO` markers where a signature
> was uncertain — those are runtime behaviors, not compile errors.
> Build it in Android Studio and resolve those items, then run the
> field test, before claiming anything works on a real phone.
>
> Rebuild on this machine with one command (it works around this
> VM's sandbox proxy/loopback quirks — see the script's comments):
>
> ```bash
> ~/workspace/.toolchain/build-rmp.sh :core:test :app:assembleDebug
> # APK: android/app/build/outputs/apk/debug/app-debug.apk
> # Verified 2026-12-16: BUILD SUCCESSFUL, 7,878,020 bytes,
> # sha256 6896294ab9b3e88cb1c5d49a727d8a8205105c5ef3c33ed9058e3e0100af2f02,
> # package br.dev.scorpioncode.rmp 1.0.0-rc.1, minSdk 33, targetSdk 34,
> # apksigner v2 verified, launchable MainActivity.
> ```

## What you need

- Android Studio (Hedgehog or newer) with Android SDK 34.
- JDK 17 (the Gradle toolchain is 17; the project was developed
  against Temurin 17.0.21).
- Two Android phones, API 33+ (Android 13 or newer) — the APK
  declares minSdk 33 and does not install on older Android,
  because Ed25519 / X25519 only exist in `java.security` from
  API 33 and no pure-Kotlin crypto fallback is carried
  (inference from the platform API levels, not a phone
  measurement). One phone with BLE and one with Wi-Fi
  Direct at minimum — ideally both with both radios.
- There is **no `gradlew` script in the repo yet** (only
  `gradle/wrapper/gradle-wrapper.properties`), so `./gradlew` does
  not work from a fresh clone. Open the `android/` folder in
  Android Studio (it generates/uses its own wrapper and downloads
  Gradle 8.5, internet required), or install Gradle 8.5 yourself
  and run `gradle` in place of `./gradlew` below.

## Build the core only (no Android SDK needed)

The `:core` module is pure Kotlin/JVM. It was built and tested here
with `kotlinc` directly (same versions as the Gradle files: Kotlin
1.9.22, JUnit 5.10.2):

```bash
# JDK 17 + kotlinc 1.9.22 + junit-platform-console-standalone 1.10.2
kotlinc -jvm-target 17 -d /tmp/rmp-build/main \
  core/src/main/kotlin/br/dev/scorpioncode/rmp/*.kt
kotlinc -jvm-target 17 \
  -cp "/tmp/rmp-build/main:junit-platform-console-standalone-1.10.2.jar" \
  -d /tmp/rmp-build/test \
  core/src/test/kotlin/br/dev/scorpioncode/rmp/*.kt
java -jar junit-platform-console-standalone-1.10.2.jar \
  --class-path "/tmp/rmp-build/main:/tmp/rmp-build/test:core/src/test/resources:/path/to/kotlin-stdlib.jar" \
  --scan-class-path /tmp/rmp-build/test
# Verified Dec/2026: 126 tests found, 126 successful, 0 failed.
# (kotlin-stdlib.jar is required on the runtime classpath — without
# it every test fails with NoClassDefFoundError: kotlin/jvm/internal/Intrinsics.)
```

In Android Studio the same tests run as the `:core` unit tests
(`./gradlew :core:test`). They also run here via the Gradle build
(see the one-command rebuild above): verified 2026-12-15, 306 tests,
0 failures — 302 plus 4 payment-intent tests (SPEC section 8:
sendPaymentIntent double-signs the intent, and a forged, inflated
or expired intent is counted in `paymentDropped` and never
delivered locally, relaying continues); before that, 302 — 300 plus
1 official-announcement delivery-gate test and 1 broadcast-send
test
(SPEC section 9: an official claim from an untrusted key is
counted and never delivered locally, relaying continues); before
that, 300 — 298 plus 2 rotation-persistence tests (a rotation
re-saves `identity.pem` before announcing, so STOP/START cannot
resurrect the retired key); before that, 298 — 287 plus 11
store-and-forward persistence tests (the
Kotlin `PacketStore` now persists the queue in the Python
reference's JSON format, and `MeshService` passes `store.json` in
the private files dir, so queued packets survive STOP/START and
process death); before that, 287 — 281 plus 6 peer-handle binding
tests (directed sends on the real radios: binding only from a
verified beacon, routed unicast and breadcrumb ACK directed to
the bound peer, flood fallback, rebind/expiry/cap); before that,
up from 221 on 2026-12-09 (field-test hardening:
table caps, neighbor/contact-key expiry, relay-client cap);
before that, 221 tests, 0 failures — 220 with the v0.8 store-staleness
fix (PacketStore keeps the best-TTL copy) and 221 with the v0.8
gap fix (flood fallback restarts the TTL; the new test waits
for Bob's route via Vic and Dave's via Eve to settle — reachability
alone is not enough, a better path rides the next periodic
advertisement), and from 197 with the v0.7 routed-ACKs
tests (ACK unicast along the return path, no-breadcrumb flood
fallback, origin stops best-effort ACKs) and from 190 with the
v0.7 routed-fragments tests (fragment unicast per hop, flood
fallback, no-route flood, reliable send) and from 164 with the
v0.7 distance-vector routing tests (route table, route-update
frame, node wiring, cross-language vectors) and from 128 with
the v0.7 key-rotation and revocation tests (frames, registry, node
wiring, cross-language vectors) and the v0.7 router TTL fix tests.

## Build the app (Android Studio, SDK 34)

1. Open the `android/` folder in Android Studio (not the repo root).
2. Let it sync Gradle and download the SDK components it asks for.
3. Resolve every `VERIFY IN ANDROID STUDIO` marker in
   `app/src/main/java/br/dev/scorpioncode/rmp/transport/` and in
   `AndroidManifest.xml` (6 items: BLE `sendResponse` /
   `notifyCharacteristicChanged` / `writeCharacteristic` signatures,
   Wi-Fi Direct `EXTRA_WIFI_P2P_INFO` and `WifiP2pConfig` on API 34,
   and whether the foreground service also needs `dataSync`).
4. `./gradlew :app:assembleDebug`, install the APK on two phones.

## Regenerate the cross-language vectors

`scripts/gen_vectors.py` generates `core/src/test/resources/vectors.json`
from the real Python implementation (fixed keys, deterministic —
running it twice produces identical output). Re-run it whenever the
Python wire format changes, then re-run the Kotlin tests:

```bash
cd ~/workspace/mensageiro-mesh  # repo root
.venv/bin/python android/scripts/gen_vectors.py
```

## Project layout

```
android/
  settings.gradle.kts / build.gradle.kts / gradle.properties
  gradle/wrapper/gradle-wrapper.properties   (Gradle 8.5)
  core/            pure Kotlin/JVM port of rmp/ (packet, CBOR, crypto,
                   fragment, ACK, presence, limits, MeshNode) + 328 tests
  core/README.md   wire-format contract (read before touching :core)
  app/             Android app: BLE + Wi-Fi Direct transports,
                   foreground MeshService, one-screen UI
  app/Battery.md   battery notes + field-test table
  scripts/
    gen_vectors.py cross-language test vectors (Python -> Kotlin)
```

## What is NOT built here

- The `:app` module compiles here now (see the status at the top),
  but the 6 `VERIFY IN ANDROID STUDIO` items are still unverified
  at runtime; there may be more.
- Nothing has run on a phone. The field test in
  `docs/FIELD_TEST.md` is the first thing to run once the app builds.
- The Kotlin `PacketStore` persists the queue to `store.json` in
  the app's private files dir, in the Python reference's JSON
  format (atomic temp-file-plus-rename saves; a corrupt file starts
  empty). Queued packets therefore survive STOP/START and process
  death; the inbox, seen ids and neighbor state are still
  in-memory only. Still never run on a phone — inference from the
  code, not a phone measurement.
