pluginManagement {
  repositories {
    google()
    mavenCentral()
    gradlePluginPortal()
  }
}

dependencyResolutionManagement {
  repositories {
    google()
    mavenCentral()
  }
  versionCatalogs { create("libs") { from(files("../../bindings/kotlin/gradle/libs.versions.toml")) } }
}

rootProject.name = "tendril-quickstart-android"

// Builds the SDK from this checkout. Without it, the dependency resolves to the published AAR
// and needs a version.
includeBuild("../../bindings/kotlin") {
  dependencySubstitution {
    substitute(module("dev.agync:tendril-android")).using(project(":"))
  }
}
