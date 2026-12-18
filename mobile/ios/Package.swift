// swift-tools-version: 5.9
import PackageDescription

// LensMate native companion (iOS-first). The package holds the testable core;
// the SwiftUI app target is added in Xcode (see App/README.md) so this package
// stays buildable with `swift test` on macOS without a simulator.
// NOT device-verified: no BLE radio, Keychain, or audio-route behaviour in
// this package has run on a physical iPhone or real glasses yet.
let package = Package(
    name: "LensMate",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "LensMateCore", targets: ["LensMateCore"]),
        .library(name: "LensMateBLE", targets: ["LensMateBLE"]),
        .library(name: "LensMateBroker", targets: ["LensMateBroker"]),
        .library(name: "LensMateSecurity", targets: ["LensMateSecurity"]),
        .library(name: "LensMateAudio", targets: ["LensMateAudio"]),
    ],
    targets: [
        .target(name: "LensMateCore"),
        .target(name: "LensMateBLE", dependencies: ["LensMateCore"]),
        .target(name: "LensMateBroker", dependencies: ["LensMateCore"]),
        .target(name: "LensMateSecurity", dependencies: ["LensMateCore", "LensMateBroker", "LensMateBLE"]),
        .target(name: "LensMateAudio", dependencies: ["LensMateCore"]),
        .testTarget(
            name: "LensMateCoreTests",
            dependencies: ["LensMateCore", "LensMateAudio", "LensMateBLE", "LensMateBroker", "LensMateSecurity"],
            resources: [.copy("Resources/protocol-vectors.json"), .copy("Resources/session-vectors.json")]
        ),
    ]
)
