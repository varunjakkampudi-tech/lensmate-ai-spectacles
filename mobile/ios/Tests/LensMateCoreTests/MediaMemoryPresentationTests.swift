import XCTest
@testable import LensMateCore
import LensMateAudio

/// Theme A (Swiss instrument) presentation constants for media/memory,
/// plus the private-audio fail-closed rule they must never weaken:
/// answers play only through a verified private route, never the
/// phone speaker.
final class MediaMemoryPresentationTests: XCTestCase {
    func testTransferStatesUseThemeATokens() {
        let receiving = MediaMemoryPresentation.transfer(.receiving)
        XCTAssertEqual(receiving.foreground, LensMateTheme.accent)
        XCTAssertEqual(receiving.background, LensMateTheme.accentTint)
        XCTAssertEqual(receiving.border, LensMateTheme.hairline)

        let failed = MediaMemoryPresentation.transfer(.failed)
        XCTAssertEqual(failed.foreground, LensMateTheme.danger)
        XCTAssertEqual(failed.background, LensMateTheme.dangerTint)
        XCTAssertTrue(failed.detail.contains("Nothing was saved"))

        let expired = MediaMemoryPresentation.transfer(.expired)
        XCTAssertEqual(expired.foreground, LensMateTheme.warn)
        XCTAssertEqual(expired.background, LensMateTheme.warnTint)

        let cancelled = MediaMemoryPresentation.transfer(.cancelled)
        XCTAssertEqual(cancelled.foreground, LensMateTheme.muted)
        XCTAssertEqual(cancelled.background, LensMateTheme.surface)
    }

    func testLayoutConstantsPassThroughThemeA() {
        XCTAssertEqual(
            MediaMemoryPresentation.cornerRadius,
            LensMateTheme.cornerRadius
        )
        XCTAssertEqual(
            MediaMemoryPresentation.minimumTarget,
            LensMateTheme.minimumTarget
        )
        XCTAssertGreaterThanOrEqual(MediaMemoryPresentation.minimumTarget, 44)
        XCTAssertEqual(
            MediaMemoryPresentation.labelPointSize,
            LensMateTheme.labelPointSize
        )
        XCTAssertEqual(
            MediaMemoryPresentation.labelTracking,
            LensMateTheme.labelTracking
        )
    }

    func testExportWarningPresentationIsPlainAndGeneric() {
        let warning = MediaMemoryPresentation.exportWarning()
        XCTAssertEqual(warning.label, MemoryExportWarning.title)
        XCTAssertTrue(warning.detail.contains("not encrypted")
            || warning.detail.contains("plain text"))
        XCTAssertEqual(warning.foreground, LensMateTheme.warn)
        XCTAssertEqual(warning.background, LensMateTheme.warnTint)
        XCTAssertEqual(MemoryExportWarning.confirmLabel, "Export anyway")
        XCTAssertEqual(MemoryExportWarning.cancelLabel, "Cancel")
    }

    func testPrivateAudioNeverFallsBackToPhoneSpeaker() {
        var device = deviceTransition(DeviceState(), .startPairing)
        device = deviceTransition(
            device,
            .pairSuccess(deviceID: "glasses-1", batteryPercent: 80)
        )
        device = deviceTransition(device, .setPrivateAudio(true))

        // Even paired with private audio connected, a phone-speaker
        // route is text-only, and the presentation says so plainly.
        let decision = playbackDecision(device: device, currentRoute: .phoneSpeaker)
        guard case .textOnly(let reason) = decision else {
            return XCTFail("Phone speaker must never speak")
        }
        let presentation = MediaMemoryPresentation.privateAudioTextOnly(
            reason: reason
        )
        XCTAssertEqual(presentation.label, "Text only")
        XCTAssertEqual(presentation.foreground, LensMateTheme.warn)
        XCTAssertEqual(
            routeChangeAction(device: device, newRoute: .phoneSpeaker),
            .stopAndShowText
        )
        XCTAssertEqual(
            playbackDecision(device: device, currentRoute: .glasses),
            .speak(route: .glasses)
        )
        XCTAssertEqual(
            MediaMemoryPresentation.privateAudioReady().foreground,
            LensMateTheme.accent
        )
    }
}
