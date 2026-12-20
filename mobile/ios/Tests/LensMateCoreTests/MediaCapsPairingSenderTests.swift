import XCTest
@testable import LensMateCore

/// Media caps wire validation/negotiation and the explicit
/// owner-decision pairing sender, mirroring
/// media/negotiation-vectors.json wire cases and
/// protocol/src/pairing-sender.test.mjs. Digest expectations are
/// pinned to the JS reference builders. Not run in this
/// repository's Linux CI (no Swift toolchain).
final class MediaCapsPairingSenderTests: XCTestCase {
    private final class TestClock: @unchecked Sendable {
        private let lock = NSLock()
        private var date: Date

        init(_ date: Date) { self.date = date }

        var now: Date { lock.withLock { date } }

        func advance(by interval: TimeInterval) {
            lock.withLock { date.addTimeInterval(interval) }
        }
    }

    private var binding: PairingAttemptBinding {
        PairingAttemptBinding(
            sessionID: 305419896,
            glassesFingerprintHex: String(repeating: "11", count: 32),
            phoneFingerprintHex: String(repeating: "22", count: 32),
            glassesEphemeralPublicKeyHex: String(repeating: "33", count: 32),
            phoneEphemeralPublicKeyHex: String(repeating: "44", count: 32))
    }

    func testDigestsMatchJSReference() throws {
        XCTAssertEqual(
            try PhonePairingSender.confirmationDigestHex(
                binding: binding, confirmed: true, expiresInMs: 30000),
            "8eb71555fc01e85d0a1f76daf8e69a6a2de540b39d380791ac554ea6c96e8b6f")
        XCTAssertEqual(
            try PhonePairingSender.repeatDigestHex(
                binding: binding, requestID: 1, expiresInMs: 30000),
            "9e24d7aa27fcf93946434881103dec324c8a87b89a8b30a7628278d690f596ea")
    }

    func testSenderRepeatCapRateAndSingleDecision() throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1000))
        let sender = try PhonePairingSender(
            binding: binding,
            deadline: clock.now.addingTimeInterval(60),
            now: { clock.now })
        // Construction sends nothing; immediate repeat is too soon.
        XCTAssertThrowsError(try sender.ownerDecision(.repeatCode)) { error in
            XCTAssertEqual(error as? PhonePairingSenderError, .repeatRateLimited)
        }
        clock.advance(by: 1)
        guard case .repeatRequest(let first) = try sender.ownerDecision(.repeatCode)
        else { return XCTFail("expected repeat request") }
        XCTAssertEqual(first.requestID, 1)
        XCTAssertEqual(sender.repeatsRemaining, 1)
        clock.advance(by: 1)
        guard case .repeatRequest(let second) = try sender.ownerDecision(.repeatCode)
        else { return XCTFail("expected repeat request") }
        XCTAssertEqual(second.requestID, 2)
        clock.advance(by: 1)
        XCTAssertThrowsError(try sender.ownerDecision(.repeatCode)) { error in
            XCTAssertEqual(error as? PhonePairingSenderError, .repeatLimit)
        }
        guard case .confirmation(let confirmation) =
            try sender.ownerDecision(.codesMatch)
        else { return XCTFail("expected confirmation") }
        XCTAssertTrue(confirmation.confirmed)
        XCTAssertThrowsError(try sender.ownerDecision(.codesMismatch)) { error in
            XCTAssertEqual(
                error as? PhonePairingSenderError, .decisionAlreadySent)
        }
    }

    func testSenderExpiredDeadlineSendsNothing() throws {
        let clock = Date(timeIntervalSince1970: 1000)
        let sender = try PhonePairingSender(
            binding: binding, deadline: clock.addingTimeInterval(0.5),
            now: { clock })
        XCTAssertThrowsError(try sender.ownerDecision(.codesMatch)) { error in
            XCTAssertEqual(error as? PhonePairingSenderError, .expired)
        }
    }

    func testWireNegotiationProducerSubsetAndReporting() throws {
        // Shared vector wire-producer-subset-negotiates-only-offered-kinds.
        let glasses = MediaCaps(
            photo: [MediaPhotoOffer(
                codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152)],
            audio: [MediaAudioOffer(
                codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000)])
        let phone = MediaCaps(
            photo: [MediaPhotoOffer(
                codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152)],
            video: [MediaVideoOffer(
                codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
                maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432)],
            audio: [MediaAudioOffer(
                codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 16000)])
        let result = try MediaNegotiation.negotiateWire(
            glassesCaps: glasses, phoneCaps: phone)
        XCTAssertEqual(result.photo?.codec, "jpeg")
        XCTAssertEqual(result.photo?.capsReduced, false)
        XCTAssertNil(result.video)
        XCTAssertEqual(result.audio?.codec, "opus")
        XCTAssertEqual(result.audio?.capsReduced, true)
    }

    func testWireNegotiationFailClosed() {
        let glasses = MediaCaps(photo: [MediaPhotoOffer(
            codec: "png", maxWidth: 1920, maxHeight: 1440, maxBytes: 4194304)])
        let phone = MediaCaps(photo: [MediaPhotoOffer(
            codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152)])
        XCTAssertThrowsError(
            try MediaNegotiation.negotiateWire(
                glassesCaps: glasses, phoneCaps: phone)
        ) { error in
            XCTAssertEqual(
                error as? MediaNegotiationError,
                .failure(code: "no_common_codec", kind: "photo"))
        }
        // Glasses offering no kind is invalid on the wire.
        XCTAssertThrowsError(
            try MediaNegotiation.negotiateWire(
                glassesCaps: MediaCaps(), phoneCaps: phone)
        ) { error in
            XCTAssertEqual(
                error as? MediaNegotiationError,
                .failure(code: "invalid_caps", kind: nil))
        }
        // Duplicate codec offers are invalid, never deduplicated.
        let duplicate = MediaCaps(photo: [
            MediaPhotoOffer(codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152),
            MediaPhotoOffer(codec: "jpeg", maxWidth: 1280, maxHeight: 960, maxBytes: 1048576),
        ])
        XCTAssertThrowsError(try duplicate.validate())
    }

    func testMediaCapsStrictDecode() throws {
        // Irrelevant cap field (shared vector) fails closed.
        let irrelevant = Data(
            #"{"selectedVersion":2,"appVersion":"1.0.0","capabilities":[],"pairingRequired":true,"maxFrameBytes":16384,"maxChunkBytes":8192,"mediaCaps":{"version":1,"photo":[{"codec":"jpeg","maxWidth":1920,"maxHeight":1440,"maxBytes":2097152,"maxFps":30}]}}"#
                .utf8)
        XCTAssertThrowsError(try HelloResponse.decode(jsonData: irrelevant))
        // Absent caps fail closed; never defaulted.
        let absent = Data(
            #"{"selectedVersion":2,"appVersion":"1.0.0","capabilities":[],"pairingRequired":true,"maxFrameBytes":16384,"maxChunkBytes":8192}"#
                .utf8)
        XCTAssertThrowsError(try HelloResponse.decode(jsonData: absent))
        // Duplicate nested key fails closed.
        let duplicateKey = Data(
            #"{"selectedVersion":2,"appVersion":"1.0.0","capabilities":[],"pairingRequired":true,"maxFrameBytes":16384,"maxChunkBytes":8192,"mediaCaps":{"version":1,"photo":[{"codec":"jpeg","maxWidth":1920,"maxWidth":1280,"maxHeight":1440,"maxBytes":2097152}]}}"#
                .utf8)
        XCTAssertThrowsError(try HelloResponse.decode(jsonData: duplicateKey)) { error in
            XCTAssertEqual(error as? ProtocolCodecError, .invalidJSON)
        }
        // Rejected pairing must not carry caps.
        XCTAssertThrowsError(try PairingResponse(
            accepted: false, sessionID: 0, reason: "user_rejected",
            mediaCaps: .phoneDefault
        ).validate())
    }
}
