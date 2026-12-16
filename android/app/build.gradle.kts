// RMP :app — the Android app (v0.6): real BLE + Wi-Fi Direct transports
// and a one-screen UI, on top of :core. Needs the Android SDK
// (see android/BUILD.md); it cannot be built on a plain JVM.
plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "br.dev.scorpioncode.rmp"
    compileSdk = 34

    defaultConfig {
        applicationId = "br.dev.scorpioncode.rmp"
        // Android 13 (API 33) is the floor: Ed25519/X25519 only
        // exist in java.security from API 33, and no pure-Kotlin
        // crypto fallback is carried for older phones.
        minSdk = 33
        targetSdk = 34
        versionCode = 2
        versionName = "1.0.0-rc.1"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(project(":core"))
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
}
