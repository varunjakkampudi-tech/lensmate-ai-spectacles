import SwiftUI

/// LensMate companion app entry point (iOS 17+, SwiftUI lifecycle).
///
/// The app is a thin shell over the package boundaries: LensMateCore
/// (state, tokens), LensMateBLE (glasses link), LensMateBroker (consented
/// asks), LensMateSecurity (Keychain, encrypted memories) and
/// LensMateAudio (private-audio fail-closed policy). No business rule
/// lives in a view.
///
/// NOT compiled or device-verified yet: this repository's CI has no Swift
/// toolchain. First verification is `swift build` / Xcode on a Mac — see
/// docs/ios-app-target.md.
@main
struct LensMateApp: App {
    @StateObject private var app: AppModel
    @StateObject private var ask: AskViewModel
    @StateObject private var memories: MemoriesViewModel
    @StateObject private var settings: SettingsViewModel

    init() {
        let dependencies = AppDependencies.production()
        let appModel = AppModel(dependencies: dependencies)
        _app = StateObject(wrappedValue: appModel)
        _ask = StateObject(wrappedValue: AskViewModel(app: appModel, dependencies: dependencies))
        _memories = StateObject(wrappedValue: MemoriesViewModel(dependencies: dependencies))
        _settings = StateObject(wrappedValue: SettingsViewModel(dependencies: dependencies))
    }

    var body: some Scene {
        WindowGroup {
            RootView(app: app, ask: ask, memories: memories, settings: settings)
        }
    }
}
