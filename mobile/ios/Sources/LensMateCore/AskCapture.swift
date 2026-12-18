import Foundation

/// One deliberate capture attached to a single ask.
///
/// Sources are kept distinct and labelled truthfully in the UI: a photo
/// the owner deliberately picked or took on the phone is never presented
/// as a glasses capture, and a glasses capture is only accepted through
/// the verified sealed-media path (`SealedMediaIngestion.assemble()`
/// after SHA-256 release, inside an authenticated session, answering a
/// non-zero request ID). There is no ambient, background, or bulk path:
/// every value here exists because the owner took one explicit action.
///
/// Attaching a phone photo does not bypass any other gate. Pairing,
/// physical mute, per-send cloud consent, and broker configuration are
/// still checked in that order by `AskViewModel` and again by the broker
/// client before any token or network access.
public enum AskCaptureSource: String, Sendable, Equatable {
    /// Deliberate glasses capture, integrity-verified before release.
    case glassesVerified
    /// One photo the owner explicitly chose in the system picker.
    case phoneLibraryDeliberate
    /// One photo the owner explicitly took with the phone camera.
    case phoneCameraDeliberate

    /// Truthful source label for the UI. No personal names.
    public var label: String {
        switch self {
        case .glassesVerified:
            return "Glasses capture, received and verified"
        case .phoneLibraryDeliberate:
            return "Photo you chose on this phone"
        case .phoneCameraDeliberate:
            return "Photo you took on this phone"
        }
    }

    public var isPhoneCapture: Bool { self != .glassesVerified }
}

public enum AskCaptureError: Error, Sendable, Equatable {
    case empty
    /// Larger than the broker's default image cap; refused before
    /// consent or network so an oversize capture never travels.
    case tooLarge(byteCount: Int, maxBytes: Int)
    /// Not JPEG bytes. Picker/camera images are re-encoded to JPEG by
    /// the app layer (which also strips EXIF/location metadata); raw
    /// HEIC/PNG bytes are refused here rather than mislabelled.
    case notJPEG
    /// Glasses media without an authenticated session and a deliberate
    /// request ID is unsolicited and has no path into Ask.
    case unverifiedGlassesCapture
}

public struct AskCapture: Sendable, Equatable {
    /// Matches the broker default `BROKER_MAX_IMAGE_BYTES` (6,000,000).
    /// A broker configured lower still refuses server-side; this cap
    /// only fails earlier and more clearly.
    public static let maxJPEGBytes = 6_000_000

    public let jpegData: Data
    public let source: AskCaptureSource
    /// SHA-256 of the exact bytes, so consent can be bound to this
    /// capture: replacing the capture invalidates earlier consent.
    public let sha256Hex: String

    public init(jpegData: Data, source: AskCaptureSource) throws {
        guard !jpegData.isEmpty else { throw AskCaptureError.empty }
        guard jpegData.count <= Self.maxJPEGBytes else {
            throw AskCaptureError.tooLarge(
                byteCount: jpegData.count, maxBytes: Self.maxJPEGBytes)
        }
        guard Self.hasJPEGMagic(jpegData) else {
            throw AskCaptureError.notJPEG
        }
        self.jpegData = jpegData
        self.source = source
        self.sha256Hex = LensMateSHA256.hexDigest(jpegData)
    }

    /// The only glasses entry point. `assembledJPEG` must come from
    /// `SealedMediaIngestion.assemble()` (SHA-256 already verified);
    /// session and request IDs must both be non-zero, mirroring the
    /// ingestion boundary. Anything else is refused, never downgraded
    /// to a phone capture.
    public static func verifiedGlassesCapture(
        assembledJPEG: Data,
        authenticatedSessionID: UInt32,
        requestID: UInt32
    ) throws -> AskCapture {
        guard authenticatedSessionID >= 1, requestID >= 1 else {
            throw AskCaptureError.unverifiedGlassesCapture
        }
        return try AskCapture(jpegData: assembledJPEG, source: .glassesVerified)
    }

    /// JPEG SOI + marker prefix and EOI suffix. This is a labelling
    /// check, not a decode: the broker re-sniffs magic bytes and the
    /// provider decodes. Truncated files without EOI are refused.
    static func hasJPEGMagic(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let head = [UInt8](data.prefix(3))
        let tail = [UInt8](data.suffix(2))
        return head == [0xFF, 0xD8, 0xFF] && tail == [0xFF, 0xD9]
    }
}

/// Consent bound to one capture and one question. Changing either the
/// capture or the question after consent is given invalidates it, so a
/// stale toggle can never authorise sending different content. There
/// is deliberately no persistent or "always allow" state.
public struct AskConsentBinding: Sendable, Equatable {
    public let captureSHA256Hex: String
    public let question: String

    public init(capture: AskCapture, question: String) {
        self.captureSHA256Hex = capture.sha256Hex
        self.question = question.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func matches(capture: AskCapture?, question: String) -> Bool {
        guard let capture else { return false }
        return capture.sha256Hex == captureSHA256Hex
            && question.trimmingCharacters(in: .whitespacesAndNewlines) == self.question
    }
}
