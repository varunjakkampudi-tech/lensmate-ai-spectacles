import Foundation
import LensMateCore

// One session-establishment attempt, mirroring `SessionHandshake` in
// `protocol/src/session.mjs`: an internally generated ephemeral pair
// plus the mutual signed-ephemeral auth exchange. The ephemeral
// private key is never exposed, the attempt is single-use
// (complete/abort discards it, success or failure), and complete()
// refuses to derive session keys until BOTH directions of auth have
// succeeded: this side verified the peer's signature over both
// ephemeral keys, and this side answered the peer's challenge. The
// peer ephemeral key is pinned on first sight (pairing code,
// challenge, or response); any later change aborts the attempt, so
// the key that was authenticated is the key session keys derive from.
//
// Frame encoding/decoding of the payloads exchanged here lives in
// ProtocolCodec; transport, challenge-expiry timing, rate limiting,
// and owner-confirmation UI are the authenticator's job. Any throw
// from respond/verify aborts the attempt: retry means a fresh
// sessionId and fresh ephemeral keys, rate-limited by the caller.
//
// Not compiled in this repository's Linux CI and not device-verified;
// see SessionCrypto.swift header.

public final class SessionHandshake: @unchecked Sendable {
    public enum State: String, Sendable, Equatable {
        case pending, completed, aborted
    }

    public let role: SessionRole
    public let sessionID: UInt32
    /// Raw ephemeral public key hex to send to the peer (public value).
    public let ephemeralPublicKeyHex: String

    private let lock = NSLock()
    private var identity: IdentityKeyPair?
    private let localIdentityFingerprintHex: String
    private let peerIdentityPublicKeyHex: String
    private let peerIdentityFingerprintHex: String
    private var ephemeral: EphemeralKeyPair?
    private var peerEphemeralPublicKeyHex: String?
    private var outstandingChallenge: AuthChallengePayload?
    private var respondedChallengeIDs: Set<UInt32> = []
    private var peerAuthenticatedValue = false
    private var respondedValue = false
    private var stateValue: State = .pending

    public var state: State {
        lock.lock()
        defer { lock.unlock() }
        return stateValue
    }

    /// True once the peer's signed auth response has verified.
    public var peerAuthenticated: Bool {
        lock.lock()
        defer { lock.unlock() }
        return peerAuthenticatedValue
    }

    /// True once this side has answered the peer's challenge.
    public var responded: Bool {
        lock.lock()
        defer { lock.unlock() }
        return respondedValue
    }

    /// Begin one attempt. Fingerprints are derived from the keys
    /// themselves, never trusted from caller-supplied strings; when
    /// the caller also knows the expected peer fingerprint (from
    /// pairing), pass it and a mismatch is refused before any auth
    /// traffic.
    public convenience init(
        role: SessionRole, sessionID: UInt32,
        identity: IdentityKeyPair,
        peerIdentityPublicKeyHex: String,
        peerIdentityFingerprintHex: String? = nil
    ) throws {
        try self.init(
            role: role, sessionID: sessionID, identity: identity,
            peerIdentityPublicKeyHex: peerIdentityPublicKeyHex,
            peerIdentityFingerprintHex: peerIdentityFingerprintHex,
            ephemeral: EphemeralKeyPair())
    }

    /// Deterministic-ephemeral construction for test vectors.
    /// Production code uses the convenience initializer; a fixed
    /// ephemeral key destroys forward secrecy.
    init(
        role: SessionRole, sessionID: UInt32,
        identity: IdentityKeyPair,
        peerIdentityPublicKeyHex: String,
        peerIdentityFingerprintHex: String? = nil,
        ephemeral: EphemeralKeyPair
    ) throws {
        guard sessionID != 0 else { throw sessionValidation("sessionId") }
        let peerFingerprint = try SessionAuth.fingerprintHex(
            publicKeyHex: peerIdentityPublicKeyHex)
        if let peerIdentityFingerprintHex {
            _ = try sessionHexDecode(
                peerIdentityFingerprintHex,
                expectedBytes: ProtocolConstants.Session.fingerprintBytes,
                field: "peerIdentityFingerprintHex")
            guard peerIdentityFingerprintHex == peerFingerprint else {
                throw SessionError.fingerprintMismatch
            }
        }
        let localFingerprint = identity.fingerprintHex
        guard !localFingerprint.isEmpty else { throw SessionError.unavailable }
        guard localFingerprint != peerFingerprint else {
            throw sessionValidation("peerIdentityPublicKeyHex")
        }
        self.role = role
        self.sessionID = sessionID
        self.identity = identity
        self.localIdentityFingerprintHex = localFingerprint
        self.peerIdentityPublicKeyHex = peerIdentityPublicKeyHex
        self.peerIdentityFingerprintHex = peerFingerprint
        self.ephemeral = ephemeral
        self.ephemeralPublicKeyHex = ephemeral.publicKeyHex
    }

    private func requirePending(_ action: String) throws {
        guard stateValue == .pending else {
            throw SessionError.state(
                "cannot \(action): handshake is \(stateValue.rawValue); start a new one")
        }
    }

    private func abortLocked() {
        if stateValue == .pending { stateValue = .aborted }
        ephemeral = nil
        identity = nil
        outstandingChallenge = nil
    }

    /// Abort the attempt and discard key references. Idempotent.
    public func abort() {
        lock.lock()
        defer { lock.unlock() }
        abortLocked()
    }

    /// Pin the peer ephemeral key on first sight; a different key
    /// later is a substitution attempt and aborts the whole attempt.
    private func pinPeerEphemeral(_ peerEphemeralHex: String) throws -> String {
        _ = try sessionHexDecode(
            peerEphemeralHex,
            expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
            field: "peerEphemeralPublicKeyHex")
        if peerEphemeralHex == ephemeralPublicKeyHex {
            abortLocked()
            throw SessionError.keyAgreement
        }
        if let pinned = peerEphemeralPublicKeyHex {
            guard pinned == peerEphemeralHex else {
                abortLocked()
                throw SessionError.state(
                    "peer ephemeral key changed during the handshake; handshake aborted")
            }
            return pinned
        }
        peerEphemeralPublicKeyHex = peerEphemeralHex
        return peerEphemeralHex
    }

    /// Pairing confirmation code for the peer ephemeral key
    /// received. Show it to the owner for comparison with the peer
    /// device during first pairing BEFORE complete(); abort on
    /// mismatch. Calling this pins the peer ephemeral key, so the
    /// value the owner compared cannot be swapped afterwards.
    public func pairingConfirmationCode(
        peerEphemeralPublicKeyHex: String? = nil
    ) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        try requirePending("derive a pairing code")
        let peerEphemeral: String
        if let peerEphemeralPublicKeyHex {
            peerEphemeral = try pinPeerEphemeral(peerEphemeralPublicKeyHex)
        } else if let pinned = self.peerEphemeralPublicKeyHex {
            peerEphemeral = pinned
        } else {
            throw sessionValidation("peerEphemeralPublicKeyHex")
        }
        let glasses = role == .glasses
        return try SessionAuth.derivePairingConfirmationCode(
            glassesFingerprintHex: glasses
                ? localIdentityFingerprintHex : peerIdentityFingerprintHex,
            phoneFingerprintHex: glasses
                ? peerIdentityFingerprintHex : localIdentityFingerprintHex,
            glassesEphemeralPublicKeyHex: glasses
                ? ephemeralPublicKeyHex : peerEphemeral,
            phoneEphemeralPublicKeyHex: glasses
                ? peerEphemeral : ephemeralPublicKeyHex)
    }

    /// Public attempt binding for the phone-side owner-decision
    /// sender (pairing_confirmation / pairing_repeat_request
    /// digests). Phone role only, and only after the peer
    /// ephemeral key is pinned by a verified glasses auth
    /// response; contains no private key or seed material.
    public func pairingAttemptBinding() throws -> PairingAttemptBinding {
        lock.lock()
        defer { lock.unlock() }
        try requirePending("build a pairing attempt binding")
        guard role == .phone, let peerEphemeral = peerEphemeralPublicKeyHex
        else { throw sessionValidation("peerEphemeralPublicKeyHex") }
        return PairingAttemptBinding(
            sessionID: sessionID,
            glassesFingerprintHex: peerIdentityFingerprintHex,
            phoneFingerprintHex: localIdentityFingerprintHex,
            glassesEphemeralPublicKeyHex: peerEphemeral,
            phoneEphemeralPublicKeyHex: ephemeralPublicKeyHex)
    }

    /// Issue this side's auth challenge payload. One outstanding
    /// challenge per attempt: issuing a second before the first is
    /// answered is a state error, and a timed-out attempt must
    /// restart with a fresh sessionId and ephemeral keys rather than
    /// re-challenging inside the same attempt. The caller enforces
    /// expiry from issue and rate-limits attempts.
    public func createChallenge(expiresInMs: Int = 30000) throws -> AuthChallengePayload {
        try createChallenge(
            expiresInMs: expiresInMs, challengeID: nil, nonceHex: nil)
    }

    /// Deterministic-challenge construction for test vectors.
    func createChallenge(
        expiresInMs: Int, challengeID: UInt32?, nonceHex: String?
    ) throws -> AuthChallengePayload {
        lock.lock()
        defer { lock.unlock() }
        try requirePending("create a challenge")
        guard outstandingChallenge == nil, !peerAuthenticatedValue else {
            throw SessionError.state(
                "a challenge is already outstanding or answered; start a new handshake")
        }
        guard expiresInMs >= 1000, expiresInMs <= 60000 else {
            throw sessionValidation("expiresInMs")
        }
        let resolvedChallengeID = try challengeID ?? SessionAuth.generateSessionID()
        guard resolvedChallengeID != 0 else {
            throw sessionValidation("challengeId")
        }
        let resolvedNonceHex: String
        if let nonceHex {
            _ = try sessionHexDecode(
                nonceHex,
                expectedBytes: ProtocolConstants.Session.authNonceBytes,
                field: "nonceHex")
            resolvedNonceHex = nonceHex
        } else {
            resolvedNonceHex = Hex.encode(
                try SessionAuth.randomBytes(
                    count: ProtocolConstants.Session.authNonceBytes))
        }
        let challenge = AuthChallengePayload(
            challengeID: resolvedChallengeID,
            nonceHex: resolvedNonceHex,
            expiresInMs: expiresInMs,
            keyAlgorithm: ProtocolConstants.Session.keyAlgorithm,
            ephemeralPublicKeyHex: ephemeralPublicKeyHex,
            ephemeralKeyAlgorithm: ProtocolConstants.Session.ephemeralKeyAlgorithm)
        try challenge.validate()
        outstandingChallenge = challenge
        return challenge
    }

    /// Answer the peer's auth challenge. Validates the payload,
    /// pins the challenger's ephemeral key, refuses reflected or
    /// replayed challenges, and signs the v2 transcript with the
    /// local identity key. The caller must enforce expiresInMs from
    /// receipt and rate-limit attempts; single-use per challengeId
    /// is enforced here. Any failure aborts the attempt.
    public func respondToChallenge(
        _ challenge: AuthChallengePayload
    ) throws -> AuthResponsePayload {
        lock.lock()
        defer { lock.unlock() }
        try requirePending("respond to a challenge")
        do {
            try challenge.validate()
            if let outstanding = outstandingChallenge,
               challenge.challengeID == outstanding.challengeID,
               challenge.nonceHex == outstanding.nonceHex
            {
                throw SessionError.authFailed
            }
            guard !respondedChallengeIDs.contains(challenge.challengeID) else {
                throw SessionError.authFailed
            }
            guard let identity else {
                throw SessionError.state("handshake identity discarded")
            }
            let peerEphemeral = try pinPeerEphemeral(challenge.ephemeralPublicKeyHex)
            let signatureHex = try SessionAuth.signAuthChallenge(
                identity: identity,
                params: AuthTranscriptParams(
                    sessionID: sessionID,
                    challengeID: challenge.challengeID,
                    nonceHex: challenge.nonceHex,
                    expiresInMs: challenge.expiresInMs,
                    signerFingerprintHex: localIdentityFingerprintHex,
                    peerFingerprintHex: peerIdentityFingerprintHex,
                    signerEphemeralPublicKeyHex: ephemeralPublicKeyHex,
                    peerEphemeralPublicKeyHex: peerEphemeral))
            respondedChallengeIDs.insert(challenge.challengeID)
            respondedValue = true
            return AuthResponsePayload(
                challengeID: challenge.challengeID,
                signatureHex: signatureHex,
                keyAlgorithm: ProtocolConstants.Session.keyAlgorithm,
                ephemeralPublicKeyHex: ephemeralPublicKeyHex,
                ephemeralKeyAlgorithm: ProtocolConstants.Session.ephemeralKeyAlgorithm)
        } catch let error as ProtocolCodecError {
            abortLocked()
            throw mapCodecError(error)
        } catch {
            abortLocked()
            throw error
        }
    }

    /// Verify the peer's auth response to this side's outstanding
    /// challenge. The signature must verify against the paired peer
    /// identity key over the transcript binding both ephemeral keys;
    /// the response ephemeral key must match the pinned one.
    /// Single-use: the challenge is consumed whether verification
    /// passes or fails, and any failure aborts the whole attempt.
    /// The caller must enforce challenge expiry before calling this.
    public func verifyResponse(_ response: AuthResponsePayload) throws {
        lock.lock()
        defer { lock.unlock() }
        try requirePending("verify a response")
        guard let challenge = outstandingChallenge else {
            throw SessionError.state("no outstanding challenge to verify against")
        }
        outstandingChallenge = nil // single-use, pass or fail
        do {
            try response.validate()
            guard response.challengeID == challenge.challengeID else {
                throw SessionError.authFailed
            }
            let peerEphemeral = try pinPeerEphemeral(response.ephemeralPublicKeyHex)
            let verified = try SessionAuth.verifyAuthResponse(
                publicKeyHex: peerIdentityPublicKeyHex,
                params: AuthTranscriptParams(
                    sessionID: sessionID,
                    challengeID: challenge.challengeID,
                    nonceHex: challenge.nonceHex,
                    expiresInMs: challenge.expiresInMs,
                    signerFingerprintHex: peerIdentityFingerprintHex,
                    peerFingerprintHex: localIdentityFingerprintHex,
                    signerEphemeralPublicKeyHex: peerEphemeral,
                    peerEphemeralPublicKeyHex: ephemeralPublicKeyHex),
                signatureHex: response.signatureHex)
            guard verified else { throw SessionError.authFailed }
        } catch let error as ProtocolCodecError {
            abortLocked()
            throw mapCodecError(error)
        } catch {
            abortLocked()
            throw error
        }
        peerAuthenticatedValue = true
    }

    /// Complete the handshake into an established session. Requires
    /// mutual auth: verifyResponse succeeded for the peer AND
    /// respondToChallenge answered the peer. Single-use: key
    /// references are discarded whether this succeeds or throws, and
    /// a failed attempt must restart with fresh ephemeral keys (and,
    /// for pairing, a fresh owner comparison).
    public func complete(
        maxFramesPerDirection: Int? = nil
    ) throws -> SessionCrypto {
        lock.lock()
        defer { lock.unlock() }
        try requirePending("complete")
        defer {
            // Best-effort: CryptoKit key objects cannot be wiped, so
            // drop the only references this type holds.
            ephemeral = nil
            identity = nil
        }
        do {
            guard peerAuthenticatedValue, respondedValue,
                  let ephemeral, let peerEphemeralPublicKeyHex
            else {
                throw SessionError.state(
                    "mutual signed-ephemeral auth has not completed; "
                        + "refusing to derive session keys")
            }
            let session = try establishSession(
                role: role, sessionID: sessionID,
                localEphemeral: ephemeral,
                peerEphemeralPublicKeyHex: peerEphemeralPublicKeyHex,
                localIdentityFingerprintHex: localIdentityFingerprintHex,
                peerIdentityFingerprintHex: peerIdentityFingerprintHex,
                maxFramesPerDirection: maxFramesPerDirection)
            stateValue = .completed
            return session
        } catch {
            stateValue = .aborted
            throw error
        }
    }
}

/// Payload validation failures surface as session validation errors,
/// mirroring session.mjs where codec validation inside the handshake
/// is an auth-attempt failure, not a separate error family.
func mapCodecError(_ error: ProtocolCodecError) -> SessionError {
    if case .validation(let field) = error {
        return .validation(field: field)
    }
    return .protocolViolation("\(error)")
}
