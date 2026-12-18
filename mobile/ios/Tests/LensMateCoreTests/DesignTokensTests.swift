import XCTest
@testable import LensMateCore

/// Theme A token sanity: values mirror the PWA custom properties in
/// mobile/prototype-pwa/styles.css. Contrast itself is asserted in the
/// PWA accessibility test; here we pin the exact sRGB values so the two
/// surfaces cannot silently drift.
final class DesignTokensTests: XCTestCase {
    func testPaperAndInkMatchPWA() {
        XCTAssertEqual(LensMateTheme.paper, LensMateTheme.RGB(hex: 0xF7F4EE))
        XCTAssertEqual(LensMateTheme.ink, LensMateTheme.RGB(hex: 0x16181A))
        XCTAssertEqual(LensMateTheme.accent, LensMateTheme.RGB(hex: 0x0B5E57))
    }

    func testRGBComponentsAreNormalised() {
        let white = LensMateTheme.RGB(hex: 0xFFFFFF)
        XCTAssertEqual(white.red, 1, accuracy: 0.0001)
        XCTAssertEqual(white.green, 1, accuracy: 0.0001)
        XCTAssertEqual(white.blue, 1, accuracy: 0.0001)
    }

    func testMinimumTargetMeetsAccessibilityFloor() {
        XCTAssertGreaterThanOrEqual(LensMateTheme.minimumTarget, 44)
    }
}
