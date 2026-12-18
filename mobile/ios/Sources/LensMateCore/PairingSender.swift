import Foundation

// Phone-side pairing owner-decision sender, mirroring
// `protocol/src/pairing-sender.mjs`. Construction sends nothing;
// the ONLY way to produce a pairing_confirmation or
// pairing_repeat_request payload is an explicit `ownerDecision`
// call, which the app must make only from the owner's tap on the
// confirmation dialog — never from frame receipt, code derivation,
// a timer, or reconnect. The 8-digit code itself is never sent;
// both messages carry a domain-separated SHA-256 digest binding
// the attempt (session, both identity fingerprints, both
// ephemeral public keys). Repeat requests (D3) are capped at
// `pairingRepeatMaxRequestsPerAttempt` (3 code plays total
// including the initial play), at least
// `pairingRepeatMinIntervalMs` apart, and inside the attempt
// deadline; the glasses replay the digits on their private
// speaker only, never the phone speaker. A repeat/decision is
// consumed before the caller attempts transport, so a transport
// failure cannot be retried into an extra replay or a second
// decision. Not compiled in this repository's Linux CI (no Swift
// toolchain) nor device-verified.

/// One explicit owner decision on the pairing confirmation dialog.
public enum PairingOwnerDecision: Sendable, Equatable {
    case codesMatch
    case codesMismatch
    case repeatCode
}

/// What the confirmation dialog shows for one decision round.
public struct PairingConfirmationPrompt: Sendable, Equatable {
    public let code: String
    public let repeatsRemaining: Int
    public init(code: String, repeatsRemaining: Int) {
        self.code = code
        self.repeatsRemaining = repeatsRemaining
    }
}

/// Public binding values of one pairing attempt. Contains no
/// private key or seed material.
public struct PairingAttemptBinding: Sendable, Equatable {
    public let sessionID: UInt32
    public let glassesFingerprintHex: String
    public let phoneFingerprintHex: String
    public let glassesEphemeralPublicKeyHex: String
    public let phoneEphemeralPublicKeyHex: String
    public init(
        sessionID: UInt32, glassesFingerprintHex: String,
        phoneFingerprintHex: String, glassesEphemeralPublicKeyHex: String,
        phoneEphemeralPublicKeyHex: String
    ) {
        self.sessionID = sessionID
        self.glassesFingerprintHex = glassesFingerprintHex
        self.phoneFingerprintHex = phoneFingerprintHex
        self.glassesEphemeralPublicKeyHex = glassesEphemeralPublicKeyHex
        self.phoneEphemeralPublicKeyHex = phoneEphemeralPublicKeyHex
    }
}

public enum PhonePairingSenderError: Error, Sendable, Equatable {
    case decisionAlreadySent
    case repeatLimit
    case repeatRateLimited
    case expired
    case closed
}

/// Payload produced by one owner decision; the caller sends it as
/// a bootstrap v1 frame with header sessionId 0.
public enum PairingOwnerMessage: Sendable, Equatable {
    case confirmation(PairingConfirmation)
    case repeatRequest(PairingRepeatRequest)

    public var typeName: String {
        switch self {
        case .confirmation: return "pairing_confirmation"
        case .repeatRequest: return "pairing_repeat_request"
        }
    }

    public func jsonData() throws -> Data {
        switch self {
        case .confirmation(let payload): return try payload.jsonData()
        case .repeatRequest(let payload): return try payload.jsonData()
        }
    }
}

public final class PhonePairingSender: @unchecked Sendable {
    private let binding: PairingAttemptBinding
    private let deadline: Date
    private let now: @Sendable () -> Date
    private let expiresInMs: Int

    private let lock = NSLock()
    private var repeatsSentValue = 0
    private var lastPlayOrRepeatAt: Date
    private var decisionSent = false
    private var closedValue = false
    private var expiredValue = false

    public init(
        binding: PairingAttemptBinding, deadline: Date,
        expiresInMs: Int = 30000,
        now: @escaping @Sendable () -> Date = { Date() }
    ) throws {
        // Reuse the payload validator so a malformed binding fails
        // before any owner prompt is shown.
        try PairingConfirmation(
            confirmed: true, sessionID: binding.sessionID,
            glassesFingerprintHex: binding.glassesFingerprintHex,
            phoneFingerprintHex: binding.phoneFingerprintHex,
            glassesEphemeralPublicKeyHex: binding.glassesEphemeralPublicKeyHex,
            phoneEphemeralPublicKeyHex: binding.phoneEphemeralPublicKeyHex,
            expiresInMs: expiresInMs,
            attemptDigestHex: String(repeating: "0", count: 64)
        ).validate()
        self.binding = binding
        self.deadline = deadline
        self.expiresInMs = expiresInMs
        self.now = now
        // The initial code play anchors the repeat interval.
        self.lastPlayOrRepeatAt = now()
    }

    public var repeatsSent: Int {
        lock.lock()
        defer { lock.unlock() }
        return repeatsSentValue
    }

    public var repeatsRemaining: Int {
        max(0, ProtocolConstants.pairingRepeatMaxRequestsPerAttempt - repeatsSent)
    }

    /// Prevent any further sending (link down / attempt abandoned).
    public func close() {
        lock.lock()
        closedValue = true
        lock.unlock()
    }

    /// The single sending entry point. Call only from the owner's
    /// explicit dialog decision.
    public func ownerDecision(
        _ decision: PairingOwnerDecision
    ) throws -> PairingOwnerMessage {
        lock.lock()
        defer { lock.unlock() }
        if decisionSent { throw PhonePairingSenderError.decisionAlreadySent }
        if closedValue { throw PhonePairingSenderError.closed }
        if expiredValue { throw PhonePairingSenderError.expired }
        let current = now()
        let remainingMs = Int(deadline.timeIntervalSince(current) * 1000)
        guard remainingMs >= ProtocolConstants.pairingConfirmationMinExpiresInMs
        else {
            expiredValue = true
            throw PhonePairingSenderError.expired
        }
        let wireExpires = min(
            expiresInMs, remainingMs,
            ProtocolConstants.pairingConfirmationMaxExpiresInMs)

        switch decision {
        case .repeatCode:
            guard repeatsSentValue
                    < ProtocolConstants.pairingRepeatMaxRequestsPerAttempt
            else { throw PhonePairingSenderError.repeatLimit }
            let intervalMs = Int(
                current.timeIntervalSince(lastPlayOrRepeatAt) * 1000)
            guard intervalMs >= ProtocolConstants.pairingRepeatMinIntervalMs
            else { throw PhonePairingSenderError.repeatRateLimited }
            let requestID = repeatsSentValue + 1
            let payload = PairingRepeatRequest(
                sessionID: binding.sessionID, requestID: requestID,
                glassesFingerprintHex: binding.glassesFingerprintHex,
                phoneFingerprintHex: binding.phoneFingerprintHex,
                glassesEphemeralPublicKeyHex: binding.glassesEphemeralPublicKeyHex,
                phoneEphemeralPublicKeyHex: binding.phoneEphemeralPublicKeyHex,
                expiresInMs: wireExpires,
                requestDigestHex: try Self.repeatDigestHex(
                    binding: binding, requestID: requestID,
                    expiresInMs: wireExpires))
            try payload.validate()
            // Consume before transport: a send failure must not be
            // retryable into an extra private-speaker replay.
            repeatsSentValue += 1
            lastPlayOrRepeatAt = current
            return .repeatRequest(payload)
        case .codesMatch, .codesMismatch:
            let confirmed = decision == .codesMatch
            let payload = PairingConfirmation(
                confirmed: confirmed, sessionID: binding.sessionID,
                glassesFingerprintHex: binding.glassesFingerprintHex,
                phoneFingerprintHex: binding.phoneFingerprintHex,
                glassesEphemeralPublicKeyHex: binding.glassesEphemeralPublicKeyHex,
                phoneEphemeralPublicKeyHex: binding.phoneEphemeralPublicKeyHex,
                expiresInMs: wireExpires,
                attemptDigestHex: try Self.confirmationDigestHex(
                    binding: binding, confirmed: confirmed,
                    expiresInMs: wireExpires))
            try payload.validate()
            decisionSent = true
            return .confirmation(payload)
        }
    }

    // MARK: - Digests (protocol/schema.json layouts)

    public static func confirmationDigestHex(
        binding: PairingAttemptBinding, confirmed: Bool, expiresInMs: Int
    ) throws -> String {
        var input = Data(ProtocolConstants.pairingConfirmationDomain.utf8)
        input.append(confirmed ? 1 : 0)
        appendUInt32BE(binding.sessionID, to: &input)
        appendUInt32BE(UInt32(expiresInMs), to: &input)
        try appendBindingHex(binding, to: &input)
        return LensMateSHA256.hexDigest(input)
    }

    public static func repeatDigestHex(
        binding: PairingAttemptBinding, requestID: Int, expiresInMs: Int
    ) throws -> String {
        var input = Data(ProtocolConstants.pairingRepeatRequestDomain.utf8)
        appendUInt32BE(binding.sessionID, to: &input)
        appendUInt32BE(UInt32(requestID), to: &input)
        appendUInt32BE(UInt32(expiresInMs), to: &input)
        try appendBindingHex(binding, to: &input)
        return LensMateSHA256.hexDigest(input)
    }

    private static func appendBindingHex(
        _ binding: PairingAttemptBinding, to input: inout Data
    ) throws {
        for hex in [
            binding.glassesFingerprintHex, binding.phoneFingerprintHex,
            binding.glassesEphemeralPublicKeyHex,
            binding.phoneEphemeralPublicKeyHex,
        ] {
            input.append(try Hex.decode(hex, expectedBytes: 32))
        }
    }

    private static func appendUInt32BE(_ value: UInt32, to input: inout Data) {
        input.append(UInt8((value >> 24) & 0xFF))
        input.append(UInt8((value >> 16) & 0xFF))
        input.append(UInt8((value >> 8) & 0xFF))
        input.append(UInt8(value & 0xFF))
    }
}
