// Runs the Android binding's Kotlin API on a plain JVM, against the host's libtendril_jni.
// Android apps depend on the published AAR instead: see ../android.
plugins {
  kotlin("jvm") version "2.3.21"
  application
}

val binding = "../../bindings/kotlin/src/main"

sourceSets {
  main {
    java.srcDir("$binding/java")
    kotlin.srcDirs("$binding/kotlin", "src/shared", "src/jvm", "src/http")
  }
}

kotlin {
  sourceSets.main {
    // The files that need the Android framework.
    kotlin.exclude(
      "**/KeystoreStateCipher.kt",
      "**/TendrilForegroundService.kt",
      "**/TendrilNetworkMonitor.kt",
    )
  }
}

java {
  sourceCompatibility = JavaVersion.VERSION_17
  targetCompatibility = JavaVersion.VERSION_17
}

kotlin.compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)

dependencies {
  implementation("org.json:json:20250517")
  // For the HTTP sample in src/http only: Tendril does not depend on it.
  implementation("com.squareup.okhttp3:okhttp:5.5.1")
}

application {
  mainClass.set("HostKt")
}
