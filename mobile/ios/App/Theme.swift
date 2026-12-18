import LensMateCore
import SwiftUI

/// The one place Theme A tokens (`LensMateTheme`, LensMateCore) become
/// SwiftUI colours. Views must use `AppTheme` only — never hard-code a
/// hex value or a system accent in a view.
///
/// Theme A — Swiss instrument: warm off-white paper, near-black ink, one
/// deep-teal accent, hairline dividers, small-caps labels. Flat colours
/// only: no gradients, glassmorphism, purple, or glow.
enum AppTheme {
    static let paper = Color(LensMateTheme.paper)
    static let surface = Color(LensMateTheme.surface)
    static let field = Color(LensMateTheme.field)
    static let ink = Color(LensMateTheme.ink)
    static let muted = Color(LensMateTheme.muted)
    static let accent = Color(LensMateTheme.accent)
    static let accentTint = Color(LensMateTheme.accentTint)
    static let onAccent = Color(LensMateTheme.onAccent)
    static let danger = Color(LensMateTheme.danger)
    static let dangerTint = Color(LensMateTheme.dangerTint)
    static let warn = Color(LensMateTheme.warn)
    static let warnTint = Color(LensMateTheme.warnTint)
    static let hairline = Color(LensMateTheme.hairline)
    static let hairlineStrong = Color(LensMateTheme.hairlineStrong)

    static let cornerRadius = CGFloat(LensMateTheme.cornerRadius)
    static let hairlineWidth = CGFloat(LensMateTheme.hairlineWidth)
    static let minimumTarget = CGFloat(LensMateTheme.minimumTarget)
    static let pagePadding = CGFloat(LensMateTheme.pagePadding)
    static let sectionSpacing = CGFloat(LensMateTheme.sectionSpacing)
    static let labelTracking = CGFloat(LensMateTheme.labelTracking)
}

extension Color {
    init(_ rgb: LensMateTheme.RGB) {
        self.init(.sRGB, red: rgb.red, green: rgb.green, blue: rgb.blue, opacity: 1)
    }
}

extension View {
    /// Paper background for every screen; content sits on ruled sections,
    /// not floating cards.
    func appPage() -> some View {
        background(AppTheme.paper.ignoresSafeArea())
            .foregroundStyle(AppTheme.ink)
    }

    /// Small-caps eyebrow label: uppercase, tracked, muted. Semantic font
    /// size so Dynamic Type scales it.
    func sectionLabelStyle() -> some View {
        font(.caption.weight(.semibold))
            .tracking(AppTheme.labelTracking)
            .foregroundStyle(AppTheme.muted)
            .textCase(.uppercase)
    }
}
