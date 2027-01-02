plugins {
  alias(libs.plugins.android.library)
  id("maven-publish")
  id("signing")
}

android {
  namespace = "dev.tendril"
  compileSdk = 35

  defaultConfig {
    minSdk = 26
    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    consumerProguardFiles("consumer-rules.pro")
    ndk {
      abiFilters += listOf("arm64-v8a", "x86_64")
    }
  }

  if (!hasProperty("prebuiltAar")) {
    externalNativeBuild {
      cmake {
        path = file("jni/CMakeLists.txt")
        version = "3.22.1"
      }
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  publishing {
    singleVariant("release") {
      withSourcesJar()
      withJavadocJar()
    }
  }
}

afterEvaluate {
  val prebuiltAar = (findProperty("prebuiltAar") as String?)?.takeIf { it.isNotBlank() }
  val resolvedVersion = (findProperty("tendrilVersion") as String?) ?: "0.10.0" // x-release-please-version

  fun MavenPublication.configureTendrilPublication() {
    groupId = "dev.agync"
    artifactId = "tendril-android"
    version = resolvedVersion
    pom {
      name.set("Tendril Android SDK")
      description.set("Android Kotlin JNI bindings for Tendril private device-to-device links.")
      url.set("https://tendril.agync.dev")
      inceptionYear.set("2026")
      licenses {
        license {
          name.set("Apache-2.0")
          url.set("https://www.apache.org/licenses/LICENSE-2.0")
        }
      }
      developers {
        developer {
          id.set("agync")
          name.set("Tendril maintainers")
          url.set("https://github.com/agync")
          organization.set("agync")
          organizationUrl.set("https://github.com/agync")
        }
      }
      scm {
        url.set("https://github.com/agync/tendril")
        connection.set("scm:git:https://github.com/agync/tendril.git")
        developerConnection.set("scm:git:ssh://git@github.com/agync/tendril.git")
      }
    }
  }

  publishing {
    publications {
      if (prebuiltAar != null) {
        // The AAR is the one already built and checksummed; the sources jar, javadoc jar and POM
        // dependencies still come from this checkout.
        register<MavenPublication>("prebuiltRelease") {
          configureTendrilPublication()
          from(components["release"])
          artifacts.removeIf { it.extension == "aar" }
          artifact(file(prebuiltAar)) {
            extension = "aar"
          }
        }
      } else {
        register<MavenPublication>("release") {
          configureTendrilPublication()
          from(components["release"])
        }
      }
    }
    repositories {
      maven {
        name = "GitHubPackages"
        url = uri("https://maven.pkg.github.com/agync/tendril")
        credentials {
          username = System.getenv("GITHUB_ACTOR") ?: ""
          password = System.getenv("GITHUB_TOKEN") ?: ""
        }
      }
      // Local dry run, and the layout a Maven Central bundle is zipped from.
      maven {
        name = "Staging"
        url = uri(layout.buildDirectory.dir("staging-repo"))
      }
    }
  }

  // Signs only when a key is given: -PsigningKey or ORG_GRADLE_PROJECT_signingKey, ASCII armored.
  (findProperty("signingKey") as String?)?.takeIf { it.isNotBlank() }?.let { key ->
    signing {
      useInMemoryPgpKeys(key, findProperty("signingPassword") as String?)
      sign(publishing.publications)
    }
  }
}

// Gradle rejects module metadata for a component whose artifact was swapped, so the prebuilt
// publication ships the POM alone.
if (hasProperty("prebuiltAar")) {
  tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
}

dependencies {
  testImplementation("junit:junit:4.13.2")
  androidTestImplementation("androidx.test.ext:junit:1.2.1")
  androidTestImplementation("androidx.test:runner:1.6.2")
  androidTestImplementation("androidx.test:rules:1.6.1")
  androidTestImplementation("com.google.zxing:core:3.6.0")
  androidTestImplementation("com.google.mlkit:barcode-scanning:17.3.0")
}
