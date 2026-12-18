import Foundation

/// LensMate Theme A — Swiss instrument (owner-selected 2026-12-18).
///
/// Warm off-white paper, near-black ink, one restrained deep-teal accent,
/// hairline dividers, small-caps labels, precise grid, SF typography.
/// No gradients, glassmorphism, purple, or glow anywhere in the app.
///
/// These tokens mirror `mobile/prototype-pwa/styles.css` exactly so the
/// PWA and the native app cannot drift. They are plain sRGB values with
/// no SwiftUI dependency, keeping this package testable with `swift test`
/// on macOS; the SwiftUI app target maps them to `Color` in one place.
/// NOT compiled or device-verified yet (no Swift toolchain in CI here).
public enum LensMateTheme {
    /// An sRGB colour as 0...1 components.
    public struct RGB: Equatable, Sendable {
        public let red: Double
        public let green: Double
        public let blue: Double

        public init(hex: UInt32) {
            red = Double((hex >> 16) & 0xFF) / 255
            green = Double((hex >> 8) & 0xFF) / 255
            blue = Double(hex & 0xFF) / 255
        }
    }

    // MARK: Colour (hex values identical to the PWA custom properties)

    public static let paper = RGB(hex: 0xF7F4EE)
    public static let surface = RGB(hex: 0xFFFDF8)
    public static let field = RGB(hex: 0xFFFFFF)
    public static let ink = RGB(hex: 0x16181A)
    /// Secondary text; >= 7:1 on both paper and surface.
    public static let muted = RGB(hex: 0x4D5450)
    /// The single accent: deep teal. >= 7:1 on surface; white on it >= 7:1.
    public static let accent = RGB(hex: 0x0B5E57)
    public static let accentTint = RGB(hex: 0xE2EFEC)
    public static let onAccent = RGB(hex: 0xFFFFFF)
    public static let danger = RGB(hex: 0x9C2B2B)
    public static let dangerTint = RGB(hex: 0xF9ECE7)
    public static let warn = RGB(hex: 0x7A5200)
    public static let warnTint = RGB(hex: 0xF6EAD0)
    public static let hairline = RGB(hex: 0xDDD6C9)
    public static let hairlineStrong = RGB(hex: 0xC9C0AC)

    // MARK: Layout

    /// Corner radius for controls and ruled sections. Small, never pill
    /// except status pills.
    public static let cornerRadius: Double = 6
    public static let hairlineWidth: Double = 1
    /// Minimum touch target (points), matching the PWA's 48px.
    public static let minimumTarget: Double = 48
    public static let pagePadding: Double = 20
    public static let sectionSpacing: Double = 22

    // MARK: Typography
    //
    // SF Pro (system font) throughout. Labels/eyebrows are small caps:
    // 12pt semibold, uppercase, tracked. Body text is never smaller
    // than 15pt; Dynamic Type must scale every style.

    public static let labelPointSize: Double = 12
    public static let labelTracking: Double = 1.4
    public static let bodyPointSize: Double = 17
    public static let titlePointSize: Double = 32
}
