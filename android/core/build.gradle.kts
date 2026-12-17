// RMP :core — pure Kotlin/JVM, no Android APIs.
// This module ports the Python reference implementation (rmp/) to Kotlin
// with byte-identical wire formats (see core README). It compiles and
// tests with a plain JDK + kotlinc, no Android SDK needed.
plugins {
    kotlin("jvm")
}

group = "br.dev.scorpioncode.rmp"
version = "1.0.0"

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.junit.jupiter:junit-jupiter-params:5.10.2")
}

tasks.test {
    useJUnitPlatform()
}

// Interop harness (src/interop): one MeshNode driven over
// stdin/stdout JSON lines for the Python cross-implementation
// suite (tests/test_kt_interop.py), mirroring the JavaScript and
// Rust harnesses. It is a separate source set, not part of main,
// so the harness never ships in the :core jar or the Android app.
// Build it with :core:compileInteropKotlin; the classes land in
// build/classes/kotlin/interop next to build/classes/kotlin/main.
sourceSets {
    create("interop") {
        kotlin.srcDirs("src/interop/kotlin")
        compileClasspath += sourceSets.main.get().output
        runtimeClasspath += sourceSets.main.get().output
    }
}

dependencies {
    "interopImplementation"(kotlin("stdlib"))
}

tasks.register<JavaExec>("runInteropHarness") {
    group = "interop"
    description = "Run the stdin/stdout JSON-lines interop harness node."
    mainClass.set("br.dev.scorpioncode.rmp.InteropHarnessKt")
    classpath = sourceSets["interop"].runtimeClasspath
    standardInput = System.`in`
}

// The harness is our own test code and needs main's internal
// sameFilePath guard (identity and store must be different files,
// checked before PacketStore construction can touch either file).
// Associating the compilation makes it a friend of main, like the
// test compilation already is, without widening the public API.
kotlin {
    target.compilations.getByName("interop")
        .associateWith(target.compilations.getByName("main"))
}
