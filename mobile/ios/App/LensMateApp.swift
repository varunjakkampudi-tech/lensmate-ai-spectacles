import LensMateCore
import SwiftUI
#if canImport(UIKit)
import UIKit

/// LensMate companion app entry point (iOS 17+, SwiftUI lifecycle).
///
/// The app is a thin shell over the package boundaries: LensMateCore
/// (state, tokens), LensMateBLE (glasses link), LensMateBroker (consented
/// asks), LensMateSecurity (Keychain, encrypted memories) and
/// LensMateAudio (private-audio fail-closed policy). No business rule
/// lives in a view.
///
/// Compiled in macOS CI and launched in an iOS Simulator. Physical-device
/// behavior remains unverified; see docs/ios-app-target.md.
/// Window-level appearance: paper background and light style on the
/// UIWindow itself, so no black shows in safe-area/status/home regions
/// before or behind SwiftUI content. (The letterbox root cause was the
/// missing launch screen; see UILaunchScreen in Info.plist.)
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let paper = UIColor(
            red: LensMateTheme.paper.red,
            green: LensMateTheme.paper.green,
            blue: LensMateTheme.paper.blue,
            alpha: 1
        )
        UIWindow.appearance().backgroundColor = paper
        UIWindow.appearance().overrideUserInterfaceStyle = .light
        UIWindow.appearance().tintColor = UIColor(
            red: LensMateTheme.accent.red,
            green: LensMateTheme.accent.green,
            blue: LensMateTheme.accent.blue,
            alpha: 1
        )
        return true
    }
}

#endif
@main
struct LensMateApp: App {
#if canImport(UIKit)
  @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
  #endif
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
                .background(AppTheme.paper.ignoresSafeArea())
        }
    }
}
