import LensMateCore
import SwiftUI

/// Shared Theme A building blocks: ruled sections with small-caps
/// labels, hairline dividers, status rows that never rely on colour
/// alone, and 48pt-minimum controls.

struct RuledSection<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .sectionLabelStyle()
                .accessibilityAddTraits(.isHeader)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 14)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(AppTheme.hairline)
                .frame(height: AppTheme.hairlineWidth)
        }
    }
}

/// One label/value line. Combined into a single VoiceOver element so
/// status is read as words, never colour alone.
struct StatusRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(AppTheme.muted)
            Spacer()
            Text(value)
                .fontWeight(.semibold)
                .monospacedDigit()
                .multilineTextAlignment(.trailing)
        }
        .font(.body)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label): \(value)")
    }
}

/// Plain-language banner from a core `StatusPresentation`.
struct StatusBanner: View {
    let presentation: StatusPresentation

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(presentation.label).sectionLabelStyle()
            Text(presentation.detail).font(.body)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(presentation.background))
        .foregroundStyle(Color(presentation.foreground))
        .overlay {
            RoundedRectangle(cornerRadius: AppTheme.cornerRadius)
                .stroke(Color(presentation.border), lineWidth: AppTheme.hairlineWidth)
        }
        .clipShape(RoundedRectangle(cornerRadius: AppTheme.cornerRadius))
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(presentation.label). \(presentation.detail)")
    }
}

struct PrimaryButton: View {
    let title: String
    var isEnabled = true
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: AppTheme.minimumTarget)
            .background(isEnabled ? AppTheme.accent : AppTheme.hairline)
            .foregroundStyle(isEnabled ? AppTheme.onAccent : AppTheme.muted)
            .clipShape(RoundedRectangle(cornerRadius: AppTheme.cornerRadius))
            .disabled(!isEnabled)
    }
}

struct SecondaryButton: View {
    let title: String
    var isDestructive = false
    var isEnabled = true
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: AppTheme.minimumTarget)
            .background(AppTheme.surface)
            .foregroundStyle(isDestructive ? AppTheme.danger : AppTheme.accent)
            .overlay {
                RoundedRectangle(cornerRadius: AppTheme.cornerRadius)
                    .stroke(AppTheme.hairlineStrong, lineWidth: AppTheme.hairlineWidth)
            }
            .clipShape(RoundedRectangle(cornerRadius: AppTheme.cornerRadius))
            .disabled(!isEnabled)
            .opacity(isEnabled ? 1 : 0.5)
    }
}

/// Standard screen scaffold: paper background, page padding, scroll.
struct Screen<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    /// End-of-scroll clearance above the tab bar, scaled with Dynamic
    /// Type so accessibility sizes keep the same breathing room.
    @ScaledMetric(relativeTo: .body) private var bottomClearance: CGFloat = 88

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: AppTheme.sectionSpacing) {
                    content
                }
                .padding(.horizontal, AppTheme.pagePadding)
                .padding(.top, 16)
                // Clearance so the last section never sits under the
                // bottom tab bar.
                .padding(.bottom, bottomClearance)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollContentBackground(.hidden)
            .background(AppTheme.paper.ignoresSafeArea())
            .appPage()
            .navigationTitle(title)
            #if os(iOS)
          .toolbarBackground(AppTheme.paper, for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
          #endif
        }
    }
}
