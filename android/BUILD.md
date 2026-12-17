# Building the Android app

> **Honest status (updated 2026-12-17): the app COMPILES —
> `:app:assembleDebug` succeeded and produced a signed debug APK
> (see below). It has still never run on a phone.** What was
> compiled and tested is the `:core` module (pure Kotlin/JVM,
> 410 tests — counted from the `@Test` annotations and the Gradle
> test reports on 2026-12-17) plus the full `:app` module
> (BLE + Wi-Fi Direct + UI). The `:app` module is written against
> the Android SDK 34 APIs and still carries
> `VERIFY IN ANDROID STUDIO` markers where a signature was
> uncertain — those are runtime behaviors, not compile errors.
> Build it in Android Studio and resolve those items, then run the
> field test, before claiming anything works on a real phone.
>
> To rebuild, open `android/` in Android Studio, or install
> Gradle 8.5 yourself and run from `android/`:
>
> ```bash
> gradle :core:test :app:assembleDebug
> # APK: android/app/build/outputs/apk/debug/app-debug.apk
> # Verified 2026-12-17 (clean rebuild of the frozen v1.0 tree):
> # BUILD SUCCESSFUL, 7,624,532 bytes,
> # sha256 74cf2cab29605c070fafe86c3c9c2f41e59d9348888f380e6df2e38d4791ad32
> # (size/hash vary per build — debug signing and zip timestamps;
> # they identify that build, not a reproducible artifact),
> # package br.dev.scorpioncode.rmp 1.0.0, minSdk 33, targetSdk 34,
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

The `:core` module is pure Kotlin/JVM. It can also be built and
tested with `kotlinc` directly (same versions as the Gradle files: Kotlin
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
# (kotlin-stdlib.jar is required on the runtime classpath — without
# it every test fails with NoClassDefFoundError: kotlin/jvm/internal/Intrinsics.)
```

In Android Studio the same tests run as the `:core` unit tests.
From `android/` with Gradle 8.5 installed yourself, the same
suite runs as `gradle :core:test` (there is no `gradlew` script in
the repo yet — see "What you need" above). Current count:
**410 tests**, counted from the `@Test` annotations under
`core/src/test/` and matching the Gradle test reports
(2026-12-17), 0 failures, 0 skipped. Older per-round counts are
in the git history; they are not repeated here, where they only
went stale.

## Build the app (Android Studio, SDK 34)

1. Open the `android/` folder in Android Studio (not the repo root).
2. Let it sync Gradle and download the SDK components it asks for.
3. Resolve every `VERIFY IN ANDROID STUDIO` marker in
   `app/src/main/java/br/dev/scorpioncode/rmp/transport/` and in
   `AndroidManifest.xml` (6 items: BLE `sendResponse` /
   `notifyCharacteristicChanged` / `writeCharacteristic` signatures,
   Wi-Fi Direct `EXTRA_WIFI_P2P_INFO` and `WifiP2pConfig` on API 34,
   and whether the foreground service also needs `dataSync`).
4. Build the debug APK (`gradle :app:assembleDebug` from
   `android/`, or the equivalent Android Studio action; there is
   no `gradlew` script in the repo yet), then install it on two
   phones.

## Regenerate the cross-language vectors

`scripts/gen_vectors.py` generates `core/src/test/resources/vectors.json`
from the real Python implementation (fixed keys, deterministic —
running it twice produces identical output). Re-run it whenever the
Python wire format changes, then re-run the Kotlin tests:

```bash
# from the repo root:
.venv/bin/python android/scripts/gen_vectors.py
```

## Project layout

```
android/
  settings.gradle.kts / build.gradle.kts / gradle.properties
  gradle/wrapper/gradle-wrapper.properties   (Gradle 8.5)
  core/            pure Kotlin/JVM port of rmp/ (packet, CBOR, crypto,
                   fragment, ACK, presence, limits, MeshNode) + 410 tests
  core/README.md   wire-format contract (read before touching :core)
  app/             Android app: BLE + Wi-Fi Direct transports,
                   foreground MeshService, one-screen UI
  app/Battery.md   battery notes + field-test table
  scripts/
    gen_vectors.py cross-language test vectors (Python -> Kotlin)
```

## What is NOT verified yet

- The `:app` module compiles (see the status at the top),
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
