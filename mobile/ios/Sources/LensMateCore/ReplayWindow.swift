import Foundation

// Port of `protocol/src/replay.mjs`: a monotonic sequence window, one
// per (direction, session). Sequence numbers start at 1 per direction,
// 0 is reserved, a sequence is accepted once, duplicates inside the
// window are replays, older sequences are too old to distinguish from
// replays, and implausible forward jumps mean desync or forgery.
// Rejected sequences never mutate state, so an attacker cannot burn
// window slots. The window only resets for a brand-new sessionId;
// sequence wrap is handled by re-authenticating long before exhaustion,
// never by wrapping.
//
// One deliberate narrowing versus the JS reference: the bitmap is a
// single UInt64, so windowSize is 1...64 (the protocol uses 64; see
// protocol/README.md). The JS module additionally permits up to 1024
// for other callers, which no LensMate session uses.

public enum ReplayStatus: String, Sendable, Equatable {
    case accepted
    case replay
    case tooOld = "too_old"
    case invalid
    case jumpTooLarge = "jump_too_large"
    case badStart = "bad_start"
    case wrongSession = "wrong_session"
}

public struct ReplayCheckResult: Sendable, Equatable {
    public let accepted: Bool
    public let status: ReplayStatus
    public let highestAccepted: UInt32
}

public struct SequenceWindow: Sendable, Equatable {
    public let sessionID: UInt32
    public let windowSize: Int
    public let maxForwardJump: UInt32
    public let requireStartAtOne: Bool

    /// Highest accepted sequence, or 0 before the first frame.
    public private(set) var highestAccepted: UInt32 = 0
    /// Bit i (0 = highest) records acceptance of sequence (highest - i).
    private var bitmap: UInt64 = 0
    private var mask: UInt64 {
        windowSize == 64 ? UInt64.max : (UInt64(1) << UInt64(windowSize)) - 1
    }

    public init(
        sessionID: UInt32,
        windowSize: Int = 64,
        maxForwardJump: UInt32 = 1_048_576,
        requireStartAtOne: Bool = true
    ) throws {
        guard windowSize >= 1, windowSize <= 64 else {
            throw ProtocolCodecError.validation(field: "windowSize")
        }
        guard maxForwardJump >= 1 else {
            throw ProtocolCodecError.validation(field: "maxForwardJump")
        }
        self.sessionID = sessionID
        self.windowSize = windowSize
        self.maxForwardJump = maxForwardJump
        self.requireStartAtOne = requireStartAtOne
    }

    /// Classify a sequence without mutating state. `.accepted` means
    /// `check` would accept it now.
    public func peek(_ sequence: UInt32) -> ReplayStatus {
        guard sequence >= 1 else { return .invalid }
        if highestAccepted == 0 {
            if requireStartAtOne, sequence != 1 { return .badStart }
            return .accepted
        }
        if sequence > highestAccepted {
            return sequence - highestAccepted > maxForwardJump
                ? .jumpTooLarge : .accepted
        }
        let age = highestAccepted - sequence
        if age >= UInt32(windowSize) { return .tooOld }
        return (bitmap >> UInt64(age)) & 1 == 1 ? .replay : .accepted
    }

    /// Check a sequence and record it if accepted.
    public mutating func check(_ sequence: UInt32) -> ReplayCheckResult {
        let status = peek(sequence)
        guard status == .accepted else {
            return ReplayCheckResult(
                accepted: false, status: status, highestAccepted: highestAccepted)
        }
        if highestAccepted == 0 || sequence > highestAccepted {
            let shift = highestAccepted == 0
                ? windowSize : Int(sequence - highestAccepted)
            bitmap = shift >= windowSize
                ? 1 : ((bitmap << UInt64(shift)) | 1) & mask
            highestAccepted = sequence
        } else {
            bitmap |= UInt64(1) << UInt64(highestAccepted - sequence)
        }
        return ReplayCheckResult(
            accepted: true, status: status, highestAccepted: highestAccepted)
    }

    /// Check a decoded frame, including that it belongs to this
    /// session. Bootstrap/auth sequence spaces span sessionId 0 and
    /// the assigned sessionId on one connection, so the authenticator
    /// uses `check` directly for those; sealed session traffic uses
    /// the window inside the session crypto.
    public mutating func checkFrame(
        sessionID: UInt32, sequence: UInt32
    ) -> ReplayCheckResult {
        guard sessionID == self.sessionID else {
            return ReplayCheckResult(
                accepted: false, status: .wrongSession,
                highestAccepted: highestAccepted)
        }
        return check(sequence)
    }
}
