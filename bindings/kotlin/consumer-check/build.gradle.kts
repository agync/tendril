import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

plugins {
  alias(libs.plugins.android.application)
}

android {
  namespace = "com.example.app"
  compileSdk = 35

  defaultConfig {
    minSdk = 26
  }
}

dependencies {
  implementation("dev.agync:tendril-android")
}

// The merge fails when the library sets an <application> attribute that the app also sets. What
// would merge silently is caught on the library's own manifest.
tasks.register("checkManifest") {
  dependsOn("processDebugMainManifest")
  dependsOn(gradle.includedBuild("kotlin").task(":processReleaseManifest"))
  val library =
    rootDir.resolve(
      "../build/intermediates/merged_manifest/release/processReleaseManifest/AndroidManifest.xml"
    )
  doLast {
    fun Element.children() =
      (0 until childNodes.length).map { childNodes.item(it) }.filterIsInstance<Element>()
    val manifest =
      DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(library).documentElement
    val permissions = mutableListOf<String>()
    val extra = mutableListOf<String>()
    for (element in manifest.children()) {
      when (element.tagName) {
        "uses-sdk" -> {}
        "uses-permission" -> permissions += element.getAttribute("android:name")
        "application" -> {
          val attributes = element.attributes
          extra += (0 until attributes.length).map { attributes.item(it).nodeName }
          extra += element.children().map { "<${it.tagName}>" }
        }
        else -> extra += "<${element.tagName}>"
      }
    }
    check(extra.isEmpty()) { "the library manifest adds more than permissions: $extra" }
    check(permissions == listOf("android.permission.INTERNET")) {
      "the library manifest must ask for INTERNET only, not $permissions"
    }
  }
}
