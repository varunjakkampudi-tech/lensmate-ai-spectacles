import Foundation

/// UI-facing constants for media transfer and memories, expressed
/// only through Theme A — Swiss instrument tokens (`LensMateTheme`):
/// warm off-white paper, near-black ink, one deep-teal accent,
/// hairline dividers, small-caps labels. No gradients, glassmorphism,
/// purple, or glow; no hard-coded colours outside the tokens; no
/// personal names in any copy. The SwiftUI app target maps these
/// values to `Color` in one place. No new screens are defined here.
/// NOT compiled or device-verified yet (no Swift toolchain in CI here).
public struct StatusPresentation: Sendable, Equatable {
    /// Small-caps eyebrow label (rendered uppercase, tracked).
    public let label: String
    /// Plain-language detail; status is never colour-only.
    public let detail: String
    public let foreground: LensMateTheme.RGB
    public let background: LensMateTheme.RGB
    public let border: LensMateTheme.RGB

    public init(
        label: String,
        detail: String,
        foreground: LensMateTheme.RGB,
        background: LensMateTheme.RGB,
        border: LensMateTheme.RGB = LensMateTheme.hairline
    ) {
        self.label = label
        self.detail = detail
        self.foreground = foreground
        self.background = background
        self.border = border
    }
}

public enum MediaMemoryPresentation {
    // MARK: Layout/typography (token pass-throughs for views)

    public static let cornerRadius = LensMateTheme.cornerRadius
    public static let hairlineWidth = LensMateTheme.hairlineWidth
    public static let minimumTarget = LensMateTheme.minimumTarget
    public static let pagePadding = LensMateTheme.pagePadding
    public static let sectionSpacing = LensMateTheme.sectionSpacing
    public static let labelPointSize = LensMateTheme.labelPointSize
    public static let labelTracking = LensMateTheme.labelTracking
    public static let bodyPointSize = LensMateTheme.bodyPointSize

    // MARK: Media transfer status

    public static func transfer(_ state: MediaTransferState) -> StatusPresentation {
        switch state {
        case .receiving:
            return StatusPresentation(
                label: "Receiving",
                detail: "Receiving your capture from the glasses.",
                foreground: LensMateTheme.accent,
                background: LensMateTheme.accentTint
            )
        case .complete:
            return StatusPresentation(
                label: "Received",
                detail: "Capture received and verified.",
                foreground: LensMateTheme.accent,
                background: LensMateTheme.accentTint
            )
        case .cancelled:
            return StatusPresentation(
                label: "Cancelled",
                detail: "Transfer cancelled. Nothing was saved.",
                foreground: LensMateTheme.muted,
                background: LensMateTheme.surface
            )
        case .expired:
            return StatusPresentation(
                label: "Expired",
                detail: "Transfer timed out. Nothing was saved. Try again.",
                foreground: LensMateTheme.warn,
                background: LensMateTheme.warnTint
            )
        case .failed:
            return StatusPresentation(
                label: "Failed",
                detail: "Capture could not be verified. Nothing was saved.",
                foreground: LensMateTheme.danger,
                background: LensMateTheme.dangerTint
            )
        }
    }

    // MARK: Memory status

    public static let memoriesTitle = "Memories"
    public static let searchPlaceholder = "Search saved memories"
    public static let emptyMemoriesDetail =
        "No saved memories yet. Saved memories stay encrypted on this phone."
    public static let deleteMemoryLabel = "Delete memory"
    public static let deleteMemoryDetail =
        "This deletes the encrypted memory from this phone. "
        + "It cannot be undone."

    public static func exportWarning() -> StatusPresentation {
        StatusPresentation(
            label: MemoryExportWarning.title,
            detail: MemoryExportWarning.body,
            foreground: LensMateTheme.warn,
            background: LensMateTheme.warnTint
        )
    }

    // MARK: Private audio (fail-closed, text is first-class)

    /// Shown whenever speech cannot use a verified private route.
    /// The phone speaker is never a fallback.
    public static func privateAudioTextOnly(reason: String) -> StatusPresentation {
        StatusPresentation(
            label: "Text only",
            detail: reason,
            foreground: LensMateTheme.warn,
            background: LensMateTheme.warnTint
        )
    }

    public static func privateAudioReady() -> StatusPresentation {
        StatusPresentation(
            label: "Private audio",
            detail: "Answers play through the glasses only.",
            foreground: LensMateTheme.accent,
            background: LensMateTheme.accentTint
        )
    }
}
