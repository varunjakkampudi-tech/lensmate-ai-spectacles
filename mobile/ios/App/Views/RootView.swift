import SwiftUI

/// Five tabs, simple tasks only: Home, Ask, Memories, Device, Settings.
/// No display, calls, messages, social, shopping, or ambient features.
struct RootView: View {
    @ObservedObject var app: AppModel
    @ObservedObject var ask: AskViewModel
    @ObservedObject var memories: MemoriesViewModel
    @ObservedObject var settings: SettingsViewModel
    @State private var selectedTab = RootView.initialTab

    /// CI screenshot support: `--lensmate-tab=ask|memories|device|settings`
    /// opens that tab on launch so every native screen is captured and
    /// pixel-gated in CI, not only Home. Unknown/absent = Home.
    private static var initialTab: Int {
        for arg in ProcessInfo.processInfo.arguments where arg.hasPrefix("--lensmate-tab=") {
            switch String(arg.dropFirst("--lensmate-tab=".count)) {
            case "ask": return 1
            case "memories": return 2
            case "device": return 3
            case "settings": return 4
            default: return 0
            }
        }
        return 0
    }

    /// CI accessibility capture: `--lensmate-dynamic-type=accessibility`
    /// renders at the largest accessibility Dynamic Type size.
    private static var forceAccessibilityType: Bool {
        ProcessInfo.processInfo.arguments.contains("--lensmate-dynamic-type=accessibility")
    }

    var body: some View {
        ZStack {
            // Paper fills the whole window, including status-bar and
            // home-indicator regions: no dark bands above/below.
            AppTheme.paper.ignoresSafeArea()
            TabView(selection: $selectedTab) {
                HomeView(app: app, selectedTab: $selectedTab)
                    .tabItem { Label("Home", systemImage: "house") }
                    .tag(0)
                AskView(app: app, ask: ask)
                    .tabItem { Label("Ask", systemImage: "text.bubble") }
                    .tag(1)
                MemoriesView(memories: memories)
                    .tabItem { Label("Memories", systemImage: "bookmark") }
                    .tag(2)
                DeviceView(app: app)
                    .tabItem { Label("Device", systemImage: "eyeglasses") }
                    .tag(3)
                SettingsView(app: app, settings: settings)
                    .tabItem { Label("Settings", systemImage: "gearshape") }
                    .tag(4)
            }
            .tint(AppTheme.accent)
            // Opaque paper tab bar: no dark gap behind/under the tab bar
            // and no content showing through it.
            #if os(iOS)
          .toolbarBackground(AppTheme.paper, for: .tabBar)
            .toolbarBackground(.visible, for: .tabBar)
          #endif
        }
        // Theme A is a light paper theme in both system appearances.
        .preferredColorScheme(.light)
        .modifier(AccessibilityTypeOverride(enabled: RootView.forceAccessibilityType))
    }
}

/// Forces the largest accessibility Dynamic Type size only for CI
/// captures; normal launches keep the user's system setting untouched.
private struct AccessibilityTypeOverride: ViewModifier {
    let enabled: Bool
    func body(content: Content) -> some View {
        if enabled {
            content.dynamicTypeSize(.accessibility5)
        } else {
            content
        }
    }
}
