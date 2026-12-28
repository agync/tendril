// Runs the TendrilConnection tests on a plain JVM, also against a host on loopback with the host's
// libtendril_jni (make bindings/jni-lib). Android apps use the AAR, not this build.
plugins {
  kotlin("jvm") version "2.3.21"
}

sourceSets {
  main {
    java.srcDir("../src/main/java")
    kotlin.srcDirs("../src/main/kotlin", "src/stubs/kotlin")
  }
  test {
    kotlin.srcDir("../src/test/kotlin")
    // The other unit tests need the Android classes that are left out above.
    kotlin.include("**/TendrilConnection*Test.kt")
  }
}

kotlin {
  sourceSets.main {
    // The files that need the Android framework. The network monitor builds against the stubs.
    kotlin.exclude("**/KeystoreStateCipher.kt", "**/TendrilForegroundService.kt")
  }
}

java {
  sourceCompatibility = JavaVersion.VERSION_17
  targetCompatibility = JavaVersion.VERSION_17
}

kotlin.compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)

dependencies {
  implementation("org.json:json:20250517")
  testImplementation("junit:junit:4.13.2")
}

tasks.test {
  systemProperty("java.library.path", file("../build-jni").absolutePath)
  jvmArgs("--enable-native-access=ALL-UNNAMED")
  testLogging {
    events("failed", "passed")
    exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.SHORT
  }
  // The native library is not a Gradle input.
  outputs.upToDateWhen { false }
}
