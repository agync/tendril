plugins {
  alias(libs.plugins.android.application)
}

android {
  namespace = "dev.tendril.quickstart"
  compileSdk = 35

  defaultConfig {
    applicationId = "dev.tendril.quickstart"
    minSdk = 26
    targetSdk = 35
    versionCode = 1
    versionName = "1"
  }

  // The client calls are the ones the JVM quick start runs.
  sourceSets["main"].kotlin.directories.add("../kotlin/src/shared")

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }
}

dependencies {
  implementation("dev.agync:tendril-android")
}
