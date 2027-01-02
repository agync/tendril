// swift-tools-version: 5.9
// Builds against the local binding. Apps depend on the released package instead:
//   .package(url: "https://github.com/agync/tendril", from: "0.10.0") // x-release-please-version
import PackageDescription

// SwiftPM names a path package after its folder, so this one must not be "swift" like the binding.

let tendril: Target.Dependency = .product(name: "Tendril", package: "swift")

let package = Package(
  name: "Quickstart",
  platforms: [.macOS(.v13)],
  dependencies: [.package(path: "../../../bindings/swift")],
  targets: [
    .target(name: "Quickstart", dependencies: [tendril]),
    .executableTarget(name: "Host", dependencies: ["Quickstart", tendril]),
    .executableTarget(name: "Client", dependencies: ["Quickstart", tendril]),
  ]
)
