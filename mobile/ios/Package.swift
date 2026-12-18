// swift-tools-version: 5.9
import PackageDescription

// LensMate native companion (iOS-first). The package holds the testable core
// plus the SwiftUI app sources in App/ as an executable target, so a Mac can
// type-check the app with `swift build` and run the core tests with
// `swift test` without a simulator. The installable iOS app is generated
// from project.yml (XcodeGen) — see docs/ios-app-target.md. App code uses
// cross-platform SwiftUI only (no UIKit, no iOS-only modifiers) so the
// macOS build stays valid; if that ever breaks, remove the LensMateApp
// product/target below and the package tests are unaffected.
// NOT device-verified: no BLE radio, Keychain, or audio-route behaviour in
// this package has run on a physical iPhone or real glasses yet, and no
// Swift toolchain exists in this repository's Linux CI.
let package = Package(
    name: "LensMate",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "LensMateCore", targets: ["LensMateCore"]),
        .library(name: "LensMateBLE", targets: ["LensMateBLE"]),
        .library(name: "LensMateBroker", targets: ["LensMateBroker"]),
        .library(name: "LensMateSecurity", targets: ["LensMateSecurity"]),
        .library(name: "LensMateAudio", targets: ["LensMateAudio"]),
        .executable(name: "LensMateApp", targets: ["LensMateApp"]),
    ],
    targets: [
        .target(name: "LensMateCore"),
        .target(name: "LensMateBLE", dependencies: ["LensMateCore"]),
        .target(name: "LensMateBroker", dependencies: ["LensMateCore"]),
        .target(name: "LensMateSecurity", dependencies: ["LensMateCore", "LensMateBroker", "LensMateBLE"]),
        .target(name: "LensMateAudio", dependencies: ["LensMateCore"]),
        .executableTarget(
            name: "LensMateApp",
            dependencies: ["LensMateCore", "LensMateBLE", "LensMateBroker", "LensMateSecurity", "LensMateAudio"],
            path: "App",
            exclude: ["README.md", "Info.plist", "LensMate.entitlements", "PrivacyInfo.xcprivacy", "Assets.xcassets"]
        ),
        .testTarget(
            name: "LensMateCoreTests",
            dependencies: ["LensMateCore", "LensMateAudio", "LensMateBLE", "LensMateBroker", "LensMateSecurity"],
            resources: [.copy("Resources/protocol-vectors.json"), .copy("Resources/session-vectors.json")]
        ),
    ]
)
