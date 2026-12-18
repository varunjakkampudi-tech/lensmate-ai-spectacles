import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
import LensMateCore

// Protocol v2 session cryptography for the phone companion, mirroring
// `protocol/src/session.mjs` + `protocol/src/wire.mjs` byte-for-byte:
//
// - Ed25519 identity via CryptoKit `Curve25519.Signing`; the stored
//   private material is the 32-byte RFC 8032 seed (CryptoKit
//   rawRepresentation), never transmitted.
// - X25519 ephemeral agreement via `Curve25519.KeyAgreement`, each
//   ephemeral public key authenticated by the peer's Ed25519 signature
//   over the v2 transcript (both identities, both ephemerals, session,
//   challenge, nonce, expiry).
// - HKDF-SHA256 deriving two directional AES-256-GCM keys, salted with
//   sessionId + both fingerprints + both ephemeral public keys in
//   fixed glasses-then-phone order.
// - Sealed frames: AES-256-GCM over the complete inner v2 frame, AAD =
//   domain || directionCode || exact outer header, deterministic
//   counter nonce directionCode || 0x000000 || sequence(u64 BE),
//   replay rejection via SequenceWindow after tag verification.
// - 8-digit numeric-comparison pairing code from both fingerprints
//   and both ephemeral public keys.
//
// Fail-closed contract: any error from the handshake or from opening a
// sealed frame means the attempt/session is dead. Stop capture and
// speech, close the session, drop the connection, and re-authenticate
// with a fresh sessionId and fresh ephemeral keys. Never fall back to
// plaintext session traffic, and never fall back from private glasses
// audio to the phone speaker.
//
// Honest boundary: this has not been compiled in this repository's
// Linux CI (no Swift toolchain), has not run on an iPhone, and has not
// talked to glasses. Byte compatibility with the JS reference is
// pinned by SessionVectorTests (deterministic vectors generated from
// protocol/src/*.mjs); that proves construction parity, not device
// behaviour. Zeroization is best-effort: key bytes owned here are
// overwritten on close, but CryptoKit key objects and Data copies made
// by the runtime cannot be reliably wiped.

/// Typed session failure mirroring the stable codes of session.mjs.
/// No case carries key material, plaintext, or other secrets.
public enum SessionError: Error, Sendable, Equatable {
    /// `ERR_SESSION_VALIDATION` for a named field.
    case validation(field: String)
    /// `ERR_SESSION_AUTH_FAILED`: signature or AEAD tag failure.
    /// Deliberately generic; no oracle distinguishing the cause.
    case authFailed
    /// `ERR_SESSION_REPLAY` with the replay-window status.
    case replay(status: String)
    /// `ERR_SESSION_WRONG_SESSION`.
    case wrongSession
    /// `ERR_SESSION_WRONG_DIRECTION`.
    case wrongDirection
    /// `ERR_SESSION_EXHAUSTED`: frame cap reached; re-authenticate.
    case exhausted
    /// `ERR_SESSION_CLOSED`.
    case closed
    /// `ERR_SESSION_STATE`: operation not legal in the current
    /// handshake/session state.
    case state(String)
    /// `ERR_SESSION_KEY_AGREEMENT`: X25519 failure or low-order peer key.
    case keyAgreement
    /// CryptoKit unavailable on this platform; fail closed.
    case unavailable
    case pairingRejected
    case fingerprintMismatch
    case unsupportedVersion
    case timeout
    case disconnected
    case notPaired
    case alreadyPaired
    case protocolViolation(String)
}

public enum SessionRole: String, Sendable, Equatable {
    case glasses
    case phone

    public var sendDirection: SessionDirection {
        self == .glasses ? .glassesToPhone : .phoneToGlasses
    }
    public var receiveDirection: SessionDirection {
        self == .glasses ? .phoneToGlasses : .glassesToPhone
    }
}

/// Directional keys are named by role, never by initiator. Codes are
/// stable wire values (GCM nonce + AAD); never renumber.
public enum SessionDirection: String, Sendable, Equatable {
    case glassesToPhone = "glasses_to_phone"
    case phoneToGlasses = "phone_to_glasses"

    public var code: UInt8 {
        switch self {
        case .glassesToPhone: return 1
        case .phoneToGlasses: return 2
        }
    }
}

/// HKDF salt domain from session.mjs (not exported there and not in
/// constants.json; pinned here by the sealed-frame vectors).
let hkdfSaltDomain = "lensmate-session-salt-v2"

func sessionValidation(_ field: String) -> SessionError {
    .validation(field: field)
}

/// Hex decoding with session-layer error typing: malformed hex in a
/// session construction is ERR_SESSION_VALIDATION, matching
/// session.mjs parseHex, not a codec error.
func sessionHexDecode(_ hex: String, expectedBytes: Int, field: String) throws -> Data {
    do {
        return try sessionHexDecode(hex, expectedBytes: expectedBytes, field: field)
    } catch {
        throw sessionValidation(field)
    }
}

func requireCryptoKit() throws {
    #if !canImport(CryptoKit)
    throw SessionError.unavailable
    #endif
}

/// Constant-time equality for equal-length public digests/codes.
/// Length mismatch is public information and returns immediately.
func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
    guard lhs.count == rhs.count else { return false }
    var difference: UInt8 = 0
    for index in lhs.indices {
        difference |= lhs[index] ^ rhs[index]
    }
    return difference == 0
}

func uint32BEData(_ value: UInt32) -> Data {
    var data = Data(count: 4)
    data[0] = UInt8((value >> 24) & 0xFF)
    data[1] = UInt8((value >> 16) & 0xFF)
    data[2] = UInt8((value >> 8) & 0xFF)
    data[3] = UInt8(value & 0xFF)
    return data
}

#if canImport(CryptoKit)
func sha256(_ parts: [Data]) -> Data {
    var hasher = SHA256()
    for part in parts { hasher.update(data: part) }
    return Data(hasher.finalize())
}
#endif

// MARK: - Identity (Ed25519)

/// Local Ed25519 identity. Generate on-device; store only the seed in
/// the Keychain boundary (`IdentityStoring`); never transmit it. Only
/// the public key and fingerprint travel in pairing messages.
public struct IdentityKeyPair: Sendable {
    /// 32-byte RFC 8032 seed. Internal: the identity store persists
    /// it; no public API exports private material.
    let seed: Data
    public let publicKeyData: Data

    public var publicKeyHex: String { Hex.encode(publicKeyData) }
    public var fingerprintHex: String {
        // Fingerprint derivation cannot fail for a well-formed key;
        // the throwing path is exercised at construction instead.
        (try? SessionAuth.fingerprintHex(publicKeyHex: publicKeyHex)) ?? ""
    }

    /// Generate a fresh identity from the platform CSPRNG.
    public init() throws {
        #if canImport(CryptoKit)
        let privateKey = Curve25519.Signing.PrivateKey()
        self.seed = privateKey.rawRepresentation
        self.publicKeyData = privateKey.publicKey.rawRepresentation
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Restore an identity from its stored 32-byte seed. A seed of
    /// any other length is a storage corruption and fails closed;
    /// callers must not silently generate a replacement identity over
    /// an existing pairing.
    public init(seed: Data) throws {
        guard seed.count == ProtocolConstants.Session.identityPublicKeyBytes else {
            throw sessionValidation("identitySeed")
        }
        #if canImport(CryptoKit)
        do {
            let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            self.seed = seed
            self.publicKeyData = privateKey.publicKey.rawRepresentation
        } catch {
            throw sessionValidation("identitySeed")
        }
        #else
        throw SessionError.unavailable
        #endif
    }

    func sign(_ message: Data) throws -> Data {
        #if canImport(CryptoKit)
        do {
            let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            return try privateKey.signature(for: message)
        } catch {
            throw SessionError.authFailed
        }
        #else
        throw SessionError.unavailable
        #endif
    }
}

// MARK: - Ephemeral (X25519)

/// One session attempt's X25519 ephemeral pair. Never reuse across
/// sessions or peers; the handshake discards it after one attempt,
/// success or failure.
public struct EphemeralKeyPair: Sendable {
    let privateKeyRaw: Data
    public let publicKeyData: Data

    public var publicKeyHex: String { Hex.encode(publicKeyData) }

    public init() throws {
        #if canImport(CryptoKit)
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        self.privateKeyRaw = privateKey.rawRepresentation
        self.publicKeyData = privateKey.publicKey.rawRepresentation
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Deterministic construction for test vectors. Production code
    /// uses `init()`; a fixed ephemeral key destroys forward secrecy.
    init(rawPrivateKey: Data) throws {
        guard rawPrivateKey.count == ProtocolConstants.Session.ephemeralPublicKeyBytes else {
            throw sessionValidation("ephemeralPrivateKey")
        }
        #if canImport(CryptoKit)
        do {
            let privateKey = try Curve25519.KeyAgreement.PrivateKey(
                rawRepresentation: rawPrivateKey)
            self.privateKeyRaw = rawPrivateKey
            self.publicKeyData = privateKey.publicKey.rawRepresentation
        } catch {
            throw sessionValidation("ephemeralPrivateKey")
        }
        #else
        throw SessionError.unavailable
        #endif
    }
}

// MARK: - Auth transcript, pairing code, AAD/nonce constructions

/// Inputs to the version 2 auth transcript. The signer is the device
/// answering the challenge; the peer is the challenger.
public struct AuthTranscriptParams: Sendable, Equatable {
    public var sessionID: UInt32
    public var challengeID: UInt32
    public var nonceHex: String
    public var expiresInMs: Int
    public var signerFingerprintHex: String
    public var peerFingerprintHex: String
    public var signerEphemeralPublicKeyHex: String
    public var peerEphemeralPublicKeyHex: String

    public init(
        sessionID: UInt32, challengeID: UInt32, nonceHex: String, expiresInMs: Int,
        signerFingerprintHex: String, peerFingerprintHex: String,
        signerEphemeralPublicKeyHex: String, peerEphemeralPublicKeyHex: String
    ) {
        self.sessionID = sessionID
        self.challengeID = challengeID
        self.nonceHex = nonceHex
        self.expiresInMs = expiresInMs
        self.signerFingerprintHex = signerFingerprintHex
        self.peerFingerprintHex = peerFingerprintHex
        self.signerEphemeralPublicKeyHex = signerEphemeralPublicKeyHex
        self.peerEphemeralPublicKeyHex = peerEphemeralPublicKeyHex
    }
}

/// Stateless constructions shared by the handshake and the session,
/// each byte-identical to its session.mjs counterpart.
public enum SessionAuth {
    /// SHA-256 fingerprint of a raw Ed25519 public key, as carried in
    /// pairing messages.
    public static func fingerprintHex(publicKeyHex: String) throws -> String {
        let raw = try sessionHexDecode(
            publicKeyHex,
            expectedBytes: ProtocolConstants.Session.identityPublicKeyBytes,
            field: "publicKeyHex")
        #if canImport(CryptoKit)
        return Hex.encode(sha256([raw]))
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Constant-time fingerprint check. A mismatch must abort
    /// pairing, never warn-and-continue. Malformed hex throws.
    public static func fingerprintMatches(
        publicKeyHex: String, fingerprintHex: String
    ) throws -> Bool {
        let claimed = try sessionHexDecode(
            fingerprintHex,
            expectedBytes: ProtocolConstants.Session.fingerprintBytes,
            field: "fingerprintHex")
        let actual = try sessionHexDecode(
            try self.fingerprintHex(publicKeyHex: publicKeyHex),
            expectedBytes: ProtocolConstants.Session.fingerprintBytes,
            field: "fingerprintHex")
        return constantTimeEqual(actual, claimed)
    }

    /// The exact bytes to sign/verify:
    /// "lensmate-auth-v2" || sessionId(u32 BE) || challengeId(u32 BE)
    /// || expiresInMs(u32 BE) || nonce(32) || signerFingerprint(32)
    /// || peerFingerprint(32) || signerEphemeralPublic(32)
    /// || peerEphemeralPublic(32). Every field after the domain is
    /// fixed-length, so the encoding is unambiguous. Binding both
    /// fingerprints and BOTH ephemeral keys is what authenticates the
    /// ephemeral exchange: substitution, reflection, replay into
    /// another session/challenge, or an extended expiry all change
    /// the transcript and fail verification.
    public static func buildAuthTranscript(_ params: AuthTranscriptParams) throws -> Data {
        guard params.sessionID != 0 else { throw sessionValidation("sessionId") }
        guard params.challengeID != 0 else { throw sessionValidation("challengeId") }
        guard params.expiresInMs >= 1000, params.expiresInMs <= 60000 else {
            throw sessionValidation("expiresInMs")
        }
        let nonce = try sessionHexDecode(
            params.nonceHex, expectedBytes: ProtocolConstants.Session.authNonceBytes,
            field: "nonceHex")
        let signerFingerprint = try sessionHexDecode(
            params.signerFingerprintHex,
            expectedBytes: ProtocolConstants.Session.fingerprintBytes,
            field: "signerFingerprintHex")
        let peerFingerprint = try sessionHexDecode(
            params.peerFingerprintHex,
            expectedBytes: ProtocolConstants.Session.fingerprintBytes,
            field: "peerFingerprintHex")
        let signerEphemeral = try sessionHexDecode(
            params.signerEphemeralPublicKeyHex,
            expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
            field: "signerEphemeralPublicKeyHex")
        let peerEphemeral = try sessionHexDecode(
            params.peerEphemeralPublicKeyHex,
            expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
            field: "peerEphemeralPublicKeyHex")
        guard params.signerFingerprintHex != params.peerFingerprintHex else {
            throw sessionValidation("peerFingerprintHex")
        }
        guard params.signerEphemeralPublicKeyHex != params.peerEphemeralPublicKeyHex else {
            throw sessionValidation("peerEphemeralPublicKeyHex")
        }
        var transcript = Data(ProtocolConstants.Session.authDomain.utf8)
        transcript.append(uint32BEData(params.sessionID))
        transcript.append(uint32BEData(params.challengeID))
        transcript.append(uint32BEData(UInt32(params.expiresInMs)))
        transcript.append(nonce)
        transcript.append(signerFingerprint)
        transcript.append(peerFingerprint)
        transcript.append(signerEphemeral)
        transcript.append(peerEphemeral)
        return transcript
    }

    /// Sign an auth challenge with the local identity key. Returns
    /// the signature as 128 lowercase hex chars (auth_response).
    public static func signAuthChallenge(
        identity: IdentityKeyPair, params: AuthTranscriptParams
    ) throws -> String {
        Hex.encode(try identity.sign(buildAuthTranscript(params)))
    }

    /// Verify an auth response against the paired identity public
    /// key. Fail closed: a malformed signature, a wrong key, or any
    /// transcript mismatch returns false. Malformed transcript
    /// parameters or a malformed paired key throw; callers must treat
    /// a throw during auth as auth failure and end the attempt.
    public static func verifyAuthResponse(
        publicKeyHex: String, params: AuthTranscriptParams, signatureHex: String
    ) throws -> Bool {
        let publicKeyData = try sessionHexDecode(
            publicKeyHex,
            expectedBytes: ProtocolConstants.Session.identityPublicKeyBytes,
            field: "publicKeyHex")
        let transcript = try buildAuthTranscript(params)
        guard Hex.isLowerHex(
            signatureHex, chars: ProtocolConstants.Session.signatureBytes * 2),
            let signature = try? Hex.decode(
                signatureHex,
                expectedBytes: ProtocolConstants.Session.signatureBytes,
                field: "signatureHex")
        else { return false }
        #if canImport(CryptoKit)
        do {
            let publicKey = try Curve25519.Signing.PublicKey(
                rawRepresentation: publicKeyData)
            return publicKey.isValidSignature(signature, for: transcript)
        } catch {
            return false
        }
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Numeric-comparison pairing confirmation code. Order is fixed
    /// (glasses first, then phone) so both sides agree regardless of
    /// who computes it:
    /// SHA-256("lensmate-pairing-code-v1" || glassesFingerprint(32)
    /// || phoneFingerprint(32) || glassesEphemeralPublic(32)
    /// || phoneEphemeralPublic(32)), first 8 bytes BE modulo 10^8,
    /// zero-padded to 8 digits. The code is public (derived from
    /// public values); it only helps if the owner actually compares
    /// it and aborts on mismatch, one attempt, short expiry.
    public static func derivePairingConfirmationCode(
        glassesFingerprintHex: String, phoneFingerprintHex: String,
        glassesEphemeralPublicKeyHex: String, phoneEphemeralPublicKeyHex: String
    ) throws -> String {
        let parts = [
            Data(ProtocolConstants.Session.pairingCodeDomain.utf8),
            try sessionHexDecode(
                glassesFingerprintHex,
                expectedBytes: ProtocolConstants.Session.fingerprintBytes,
                field: "glassesFingerprintHex"),
            try sessionHexDecode(
                phoneFingerprintHex,
                expectedBytes: ProtocolConstants.Session.fingerprintBytes,
                field: "phoneFingerprintHex"),
            try sessionHexDecode(
                glassesEphemeralPublicKeyHex,
                expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
                field: "glassesEphemeralPublicKeyHex"),
            try sessionHexDecode(
                phoneEphemeralPublicKeyHex,
                expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
                field: "phoneEphemeralPublicKeyHex"),
        ]
        #if canImport(CryptoKit)
        let digest = [UInt8](sha256(parts))
        var value: UInt64 = 0
        for index in 0..<8 {
            value = (value << 8) | UInt64(digest[index])
        }
        let code = value % 100_000_000
        let digits = String(code)
        return String(repeating: "0", count: ProtocolConstants.Session.pairingCodeDigits - digits.count)
            + digits
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Constant-time pairing-code comparison. Malformed codes never match.
    public static func pairingCodesMatch(_ lhs: String, _ rhs: String) -> Bool {
        let patternOK = { (code: String) in
            code.count == ProtocolConstants.Session.pairingCodeDigits
                && code.allSatisfy({ ("0"..."9").contains($0) })
        }
        guard patternOK(lhs), patternOK(rhs) else { return false }
        return constantTimeEqual(Data(lhs.utf8), Data(rhs.utf8))
    }

    /// Additional authenticated data for one sealed frame:
    /// "lensmate-session-frame-v2" || directionCode(u8) || outerHeader(18).
    /// The outer header is authenticated exactly as transmitted, so a
    /// sealed payload cannot be replayed into another session,
    /// reflected, renumbered, retyped, or resized without failing tag
    /// verification. The CRC trailer is deliberately not covered.
    public static func buildSessionAad(
        direction: SessionDirection, headerBytes: Data
    ) throws -> Data {
        _ = try parseSealedHeader(headerBytes)
        var aad = Data(ProtocolConstants.Session.sessionAadDomain.utf8)
        aad.append(direction.code)
        aad.append(headerBytes)
        return aad
    }

    /// Deterministic GCM nonce: directionCode(u8) || 0x000000 ||
    /// sequence(u64 BE). Never transmitted; the receiver rebuilds it
    /// from direction + sequence. Uniqueness rests on per-direction
    /// keys, fresh ephemerals per session, and a send counter that
    /// never resets or wraps inside a session.
    static func gcmNonce(direction: SessionDirection, sequence: UInt32) -> Data {
        var nonce = Data(count: ProtocolConstants.Session.gcmNonceBytes)
        nonce[0] = direction.code
        var remaining = UInt64(sequence)
        for index in stride(from: 11, through: 4, by: -1) {
            nonce[index] = UInt8(remaining & 0xFF)
            remaining >>= 8
        }
        return nonce
    }

    /// HKDF salt: SHA-256("lensmate-session-salt-v2" || sessionId(u32 BE)
    /// || glassesFingerprint || phoneFingerprint
    /// || glassesEphemeralPublic || phoneEphemeralPublic), fixed
    /// glasses-then-phone order so both sides derive identically.
    static func hkdfSalt(
        sessionID: UInt32,
        glassesFingerprintHex: String, phoneFingerprintHex: String,
        glassesEphemeralPublicKeyHex: String, phoneEphemeralPublicKeyHex: String
    ) throws -> Data {
        let parts = [
            Data(hkdfSaltDomain.utf8),
            uint32BEData(sessionID),
            try sessionHexDecode(
                glassesFingerprintHex,
                expectedBytes: ProtocolConstants.Session.fingerprintBytes,
                field: "glassesFingerprintHex"),
            try sessionHexDecode(
                phoneFingerprintHex,
                expectedBytes: ProtocolConstants.Session.fingerprintBytes,
                field: "phoneFingerprintHex"),
            try sessionHexDecode(
                glassesEphemeralPublicKeyHex,
                expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
                field: "glassesEphemeralPublicKeyHex"),
            try sessionHexDecode(
                phoneEphemeralPublicKeyHex,
                expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
                field: "phoneEphemeralPublicKeyHex"),
        ]
        #if canImport(CryptoKit)
        return sha256(parts)
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Fresh, unpredictable, non-zero sessionId from the CSPRNG.
    public static func generateSessionID() throws -> UInt32 {
        while true {
            let bytes = try randomBytes(count: 4)
            let value = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16)
                | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
            if value != 0 { return value }
        }
    }

    static func randomBytes(count: Int) throws -> Data {
        #if canImport(CryptoKit)
        // SymmetricKey generation is CryptoKit's CSPRNG surface.
        let key = SymmetricKey(size: SymmetricKeySize(bitCount: count * 8))
        return key.withUnsafeBytes { Data(Array($0)) }
        #else
        throw SessionError.unavailable
        #endif
    }
}

/// Parse and strictly check an outer sealed_frame header (the exact
/// 18 bytes as transmitted) before it can reach the AEAD.
func parseSealedHeader(
    _ headerBytes: Data
) throws -> (sessionID: UInt32, sequence: UInt32, payloadLength: Int) {
    let bytes = [UInt8](headerBytes)
    guard bytes.count == ProtocolConstants.headerBytes else {
        throw sessionValidation("headerBytes")
    }
    guard bytes[0] == ProtocolConstants.magicBytes[0],
          bytes[1] == ProtocolConstants.magicBytes[1]
    else { throw sessionValidation("headerBytes") }
    guard bytes[2] == ProtocolConstants.protocolVersion else {
        throw sessionValidation("headerBytes")
    }
    guard bytes[3] == ProtocolConstants.messageTypes["sealed_frame"] else {
        throw sessionValidation("headerBytes")
    }
    guard bytes[4] == 0 else { throw sessionValidation("headerBytes") }
    guard bytes[5] == 0 else { throw sessionValidation("headerBytes") }
    func uint32BE(at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
    }
    let sessionID = uint32BE(at: 6)
    let sequence = uint32BE(at: 10)
    let payloadLength = Int(uint32BE(at: 14))
    guard sessionID != 0 else { throw sessionValidation("headerBytes.sessionId") }
    guard sequence != 0 else { throw sessionValidation("headerBytes.sequence") }
    guard payloadLength >= ProtocolConstants.Session.gcmTagBytes + 1,
          payloadLength <= ProtocolConstants.maxSealedPlaintextBytes
              + ProtocolConstants.Session.gcmTagBytes
    else { throw sessionValidation("headerBytes.payloadLength") }
    return (sessionID, sequence, payloadLength)
}

// MARK: - Established session (directional sealing)

/// One sealed envelope, as produced by `SessionCrypto.seal`. On the
/// wire it is the sealed_frame payload: ciphertext followed by tag.
public struct SealedEnvelope: Sendable, Equatable {
    public let version: Int
    public let sessionID: UInt32
    public let direction: SessionDirection
    public let sequence: UInt32
    public let ciphertext: Data
    public let authTag: Data

    public init(
        version: Int, sessionID: UInt32, direction: SessionDirection,
        sequence: UInt32, ciphertext: Data, authTag: Data
    ) {
        self.version = version
        self.sessionID = sessionID
        self.direction = direction
        self.sequence = sequence
        self.ciphertext = ciphertext
        self.authTag = authTag
    }
}

/// One established session's directional sealing state. Construct
/// only via `SessionHandshake.complete()` (preferred: mutual auth is
/// enforced) or the low-level `establishSession` below; raw keys are
/// never accepted from or exposed to callers. Thread-safe: seal/open
/// serialise on an internal lock so the send counter can never issue
/// the same (key, nonce) pair twice.
public final class SessionCrypto: @unchecked Sendable {
    public let sessionID: UInt32
    public let role: SessionRole
    public var sendDirection: SessionDirection { role.sendDirection }
    public var receiveDirection: SessionDirection { role.receiveDirection }

    private let lock = NSRecursiveLock()
    private var sendKey: [UInt8]
    private var receiveKey: [UInt8]
    private let maxFrames: Int
    private var nextSendSequenceValue: UInt32 = 1
    private var receiveWindow: SequenceWindow
    private var closedValue = false

    init(
        sessionID: UInt32, role: SessionRole,
        sendKey: [UInt8], receiveKey: [UInt8], maxFrames: Int
    ) throws {
        self.sessionID = sessionID
        self.role = role
        self.sendKey = sendKey
        self.receiveKey = receiveKey
        self.maxFrames = maxFrames
        self.receiveWindow = try SequenceWindow(sessionID: sessionID)
    }

    /// Next sequence seal will use; sequences start at 1 per direction.
    public var nextSendSequence: UInt32 {
        lock.lock()
        defer { lock.unlock() }
        return nextSendSequenceValue
    }

    /// Highest peer sequence accepted by open, or 0 if none yet.
    public var highestReceivedSequence: UInt32 {
        lock.lock()
        defer { lock.unlock() }
        return receiveWindow.highestAccepted
    }

    public var closed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closedValue
    }

    /// Seal one inner frame for the peer. `headerBytes` is the exact
    /// outer sealed_frame header that will be transmitted; it is
    /// authenticated as AAD and must already carry this session's id,
    /// the next send sequence, and payloadLength = plaintext length +
    /// tag length. Prefer `sealInnerFrame`, which builds it.
    public func seal(plaintext: Data, headerBytes: Data) throws -> SealedEnvelope {
        lock.lock()
        defer { lock.unlock() }
        guard !closedValue else { throw SessionError.closed }
        guard plaintext.count <= ProtocolConstants.maxSealedPlaintextBytes else {
            throw sessionValidation("plaintext")
        }
        guard Int(nextSendSequenceValue) <= maxFrames else {
            throw SessionError.exhausted
        }
        let header = try parseSealedHeader(headerBytes)
        guard header.sessionID == sessionID else { throw SessionError.wrongSession }
        guard header.sequence == nextSendSequenceValue else {
            throw sessionValidation("headerBytes.sequence")
        }
        guard header.payloadLength
            == plaintext.count + ProtocolConstants.Session.gcmTagBytes
        else { throw sessionValidation("headerBytes.payloadLength") }

        let sequence = nextSendSequenceValue
        let aad = try SessionAuth.buildSessionAad(
            direction: sendDirection, headerBytes: headerBytes)
        #if canImport(CryptoKit)
        let sealedBox: AES.GCM.SealedBox
        do {
            sealedBox = try AES.GCM.seal(
                plaintext,
                using: SymmetricKey(data: Data(sendKey)),
                nonce: AES.GCM.Nonce(
                    data: SessionAuth.gcmNonce(
                        direction: sendDirection, sequence: sequence)),
                authenticating: aad)
        } catch {
            throw SessionError.authFailed
        }
        // Consume the sequence only after successful encryption, so
        // a failure can never cause the same (key, nonce) pair to
        // seal two plaintexts.
        nextSendSequenceValue += 1
        return SealedEnvelope(
            version: ProtocolConstants.Session.sessionCryptoVersion,
            sessionID: sessionID,
            direction: sendDirection,
            sequence: sequence,
            ciphertext: sealedBox.ciphertext,
            authTag: sealedBox.tag)
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Open one sealed envelope from the peer. Verification order
    /// matters: shape, session, direction, and header are checked,
    /// then the AES-GCM tag, and only then is the replay window
    /// consulted and mutated. A forged frame therefore cannot burn
    /// sequence slots, and rejected frames never mutate receive
    /// state. Any throw is fatal to the session (see file header);
    /// the caller closes and re-authenticates.
    public func open(_ sealed: SealedEnvelope, headerBytes: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !closedValue else { throw SessionError.closed }
        guard sealed.version == ProtocolConstants.Session.sessionCryptoVersion else {
            throw sessionValidation("sealed.version")
        }
        guard sealed.sessionID != 0 else { throw sessionValidation("sealed.sessionId") }
        guard sealed.sessionID == sessionID else { throw SessionError.wrongSession }
        guard sealed.direction == receiveDirection else {
            throw SessionError.wrongDirection
        }
        guard sealed.sequence != 0 else { throw sessionValidation("sealed.sequence") }
        guard Int(sealed.sequence) <= maxFrames else { throw SessionError.exhausted }
        guard sealed.ciphertext.count <= ProtocolConstants.maxSealedPlaintextBytes else {
            throw sessionValidation("sealed.ciphertext")
        }
        guard sealed.authTag.count == ProtocolConstants.Session.gcmTagBytes else {
            throw sessionValidation("sealed.authTag")
        }
        let header = try parseSealedHeader(headerBytes)
        guard header.sessionID == sealed.sessionID else {
            throw SessionError.wrongSession
        }
        guard header.sequence == sealed.sequence else {
            throw sessionValidation("headerBytes.sequence")
        }
        guard header.payloadLength
            == sealed.ciphertext.count + ProtocolConstants.Session.gcmTagBytes
        else { throw sessionValidation("headerBytes.payloadLength") }

        let aad = try SessionAuth.buildSessionAad(
            direction: sealed.direction, headerBytes: headerBytes)
        #if canImport(CryptoKit)
        let plaintext: Data
        do {
            let sealedBox = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(
                    data: SessionAuth.gcmNonce(
                        direction: sealed.direction, sequence: sealed.sequence)),
                ciphertext: sealed.ciphertext,
                tag: sealed.authTag)
            plaintext = try AES.GCM.open(
                sealedBox,
                using: SymmetricKey(data: Data(receiveKey)),
                authenticating: aad)
        } catch {
            // Generic failure: no oracle distinguishing tag, key, or
            // AAD errors.
            throw SessionError.authFailed
        }
        let replay = receiveWindow.check(sealed.sequence)
        guard replay.accepted else {
            throw SessionError.replay(status: replay.status.rawValue)
        }
        return plaintext
        #else
        throw SessionError.unavailable
        #endif
    }

    /// Seal one inner session message into one outer sealed_frame
    /// wire frame (wire.mjs sealInnerFrame). The inner type must be a
    /// sealed-inner type; bootstrap, auth, and nested sealed frames
    /// are refused. The session sequence is assigned here and is
    /// identical on the inner and outer headers. `payload` is the
    /// inner payload bytes (JSON object for control types, binary
    /// for media_chunk); it is validated by the codec on encode.
    public func sealInnerFrame(
        typeName: String, flags: UInt8 = 0, payload: Data
    ) throws -> Data {
        // Hold the (recursive) lock across sequence assignment and
        // sealing so concurrent callers cannot race for a sequence.
        lock.lock()
        defer { lock.unlock() }
        guard ProtocolConstants.sealedInnerTypes.contains(typeName) else {
            throw sessionValidation("type")
        }
        let sequence = nextSendSequence
        let innerBytes: Data
        do {
            innerBytes = try ProtocolCodec.encodeFrame(
                typeName: typeName,
                version: ProtocolConstants.protocolVersion,
                sessionID: sessionID,
                sequence: sequence,
                flags: flags,
                payload: payload)
        } catch let error as ProtocolCodecError {
            throw SessionError.protocolViolation("\(error)")
        }
        guard innerBytes.count <= ProtocolConstants.maxSealedPlaintextBytes else {
            throw SessionError.protocolViolation("inner frame too large to seal")
        }
        var headerBytes = Data(count: ProtocolConstants.headerBytes)
        headerBytes[0] = ProtocolConstants.magicBytes[0]
        headerBytes[1] = ProtocolConstants.magicBytes[1]
        headerBytes[2] = ProtocolConstants.protocolVersion
        headerBytes[3] = ProtocolConstants.messageTypes["sealed_frame"] ?? 19
        headerBytes[4] = 0 // outer flags: semantics live on the inner frame
        headerBytes[5] = 0 // reserved
        headerBytes.replaceSubrange(6..<10, with: uint32BEData(sessionID))
        headerBytes.replaceSubrange(10..<14, with: uint32BEData(sequence))
        headerBytes.replaceSubrange(
            14..<18,
            with: uint32BEData(
                UInt32(innerBytes.count + ProtocolConstants.Session.gcmTagBytes)))
        let sealed = try seal(plaintext: innerBytes, headerBytes: headerBytes)
        let outerBytes: Data
        do {
            outerBytes = try ProtocolCodec.encodeFrame(
                typeName: "sealed_frame",
                version: ProtocolConstants.protocolVersion,
                sessionID: sessionID,
                sequence: sealed.sequence,
                flags: 0,
                payload: sealed.ciphertext + sealed.authTag)
        } catch let error as ProtocolCodecError {
            throw SessionError.protocolViolation("\(error)")
        }
        // The header authenticated as AAD must be the header on the wire.
        guard outerBytes.prefix(ProtocolConstants.headerBytes) == headerBytes else {
            throw SessionError.protocolViolation("outer header mismatch")
        }
        return outerBytes
    }

    /// Open one outer sealed_frame wire frame and return the decoded
    /// inner frame (wire.mjs openSealedFrame). Plaintext session
    /// frames, including version 1 downgrades, are refused even
    /// though the codec can parse some of them as inner plaintext.
    /// Inner payload field validation beyond the handshake types is
    /// the receiving feature's job (see ProtocolCodec header).
    public func openSealedFrame(_ bytes: Data) throws -> DecodedFrame {
        lock.lock()
        defer { lock.unlock() }
        let outer: DecodedFrame
        do {
            outer = try ProtocolCodec.decodeFrame(bytes)
        } catch let error as ProtocolCodecError {
            throw SessionError.protocolViolation("\(error)")
        }
        guard outer.typeName == "sealed_frame" else {
            throw SessionError.protocolViolation(
                "plaintext \(outer.typeName) received; session traffic must be sealed")
        }
        guard outer.sessionID == sessionID else { throw SessionError.wrongSession }
        let tagBytes = ProtocolConstants.Session.gcmTagBytes
        let ciphertext = outer.payload.prefix(outer.payload.count - tagBytes)
        let authTag = outer.payload.suffix(tagBytes)
        let plaintext = try open(
            SealedEnvelope(
                version: ProtocolConstants.Session.sessionCryptoVersion,
                sessionID: outer.sessionID,
                direction: receiveDirection,
                sequence: outer.sequence,
                ciphertext: Data(ciphertext),
                authTag: Data(authTag)),
            headerBytes: Data(bytes.prefix(ProtocolConstants.headerBytes)))
        let inner: DecodedFrame
        do {
            inner = try ProtocolCodec.decodeFrame(plaintext)
        } catch let error as ProtocolCodecError {
            throw SessionError.protocolViolation("\(error)")
        }
        guard inner.header.version == ProtocolConstants.protocolVersion else {
            throw SessionError.unsupportedVersion
        }
        guard ProtocolConstants.sealedInnerTypes.contains(inner.typeName) else {
            throw SessionError.protocolViolation(
                "\(inner.typeName) must not appear inside a sealed_frame")
        }
        guard inner.sessionID == outer.sessionID else {
            throw SessionError.wrongSession
        }
        guard inner.sequence == outer.sequence else {
            throw SessionError.protocolViolation("inner/outer sequence mismatch")
        }
        return inner
    }

    /// Close the session and best-effort zeroize both directional
    /// keys. Idempotent. After close, seal/open throw `.closed` and
    /// a fresh session (new sessionId, new ephemerals) is required.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        guard !closedValue else { return }
        closedValue = true
        for index in sendKey.indices { sendKey[index] = 0 }
        for index in receiveKey.indices { receiveKey[index] = 0 }
    }
}

/// Derive the two directional keys: HKDF-SHA256 with IKM = X25519
/// shared secret (checked non-zero), the salt above, and
/// info = "lensmate-session-v2:" || direction. Authentication of the
/// ephemeral exchange itself comes from the signed transcript; this
/// function alone does not authenticate the peer key.
func deriveDirectionalKeys(
    role: SessionRole, sessionID: UInt32,
    localEphemeral: EphemeralKeyPair, peerEphemeralPublicKeyHex: String,
    localIdentityFingerprintHex: String, peerIdentityFingerprintHex: String
) throws -> [SessionDirection: [UInt8]] {
    let glassesFingerprintHex = role == .glasses
        ? localIdentityFingerprintHex : peerIdentityFingerprintHex
    let phoneFingerprintHex = role == .glasses
        ? peerIdentityFingerprintHex : localIdentityFingerprintHex
    let glassesEphemeralHex = role == .glasses
        ? localEphemeral.publicKeyHex : peerEphemeralPublicKeyHex
    let phoneEphemeralHex = role == .glasses
        ? peerEphemeralPublicKeyHex : localEphemeral.publicKeyHex

    let peerPublicKeyData = try sessionHexDecode(
        peerEphemeralPublicKeyHex,
        expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
        field: "peerEphemeralPublicKeyHex")
    #if canImport(CryptoKit)
    var sharedSecretBytes: [UInt8]
    do {
        let privateKey = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: localEphemeral.privateKeyRaw)
        let peerPublicKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: peerPublicKeyData)
        let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(
            with: peerPublicKey)
        sharedSecretBytes = sharedSecret.withUnsafeBytes { Array($0) }
    } catch {
        throw SessionError.keyAgreement
    }
    defer {
        for index in sharedSecretBytes.indices { sharedSecretBytes[index] = 0 }
    }
    // All-zero output means a low-order peer public key; abort,
    // never derive keys from a known shared secret.
    guard sharedSecretBytes.contains(where: { $0 != 0 }) else {
        throw SessionError.keyAgreement
    }
    let salt = try SessionAuth.hkdfSalt(
        sessionID: sessionID,
        glassesFingerprintHex: glassesFingerprintHex,
        phoneFingerprintHex: phoneFingerprintHex,
        glassesEphemeralPublicKeyHex: glassesEphemeralHex,
        phoneEphemeralPublicKeyHex: phoneEphemeralHex)
    var keys: [SessionDirection: [UInt8]] = [:]
    for direction in [SessionDirection.glassesToPhone, .phoneToGlasses] {
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data(sharedSecretBytes)),
            salt: salt,
            info: Data(
                "\(ProtocolConstants.Session.hkdfInfoPrefix):\(direction.rawValue)".utf8),
            outputByteCount: ProtocolConstants.Session.sessionKeyBytes)
        keys[direction] = derived.withUnsafeBytes { Array($0) }
    }
    return keys
    #else
    throw SessionError.unavailable
    #endif
}

/// Establish a session from an ephemeral pair the caller generated.
/// Low-level: the peer ephemeral key must already be authenticated by
/// a verified signed transcript, which this function cannot check.
/// Prefer `SessionHandshake`, which enforces mutual auth and never
/// exposes the ephemeral private key. `maxFramesPerDirection` may
/// only lower the protocol cap, never raise it.
public func establishSession(
    role: SessionRole, sessionID: UInt32,
    localEphemeral: EphemeralKeyPair, peerEphemeralPublicKeyHex: String,
    localIdentityFingerprintHex: String, peerIdentityFingerprintHex: String,
    maxFramesPerDirection: Int? = nil
) throws -> SessionCrypto {
    guard sessionID != 0 else { throw sessionValidation("sessionId") }
    _ = try sessionHexDecode(
        peerEphemeralPublicKeyHex,
        expectedBytes: ProtocolConstants.Session.ephemeralPublicKeyBytes,
        field: "peerEphemeralPublicKeyHex")
    _ = try sessionHexDecode(
        localIdentityFingerprintHex,
        expectedBytes: ProtocolConstants.Session.fingerprintBytes,
        field: "localIdentityFingerprintHex")
    _ = try sessionHexDecode(
        peerIdentityFingerprintHex,
        expectedBytes: ProtocolConstants.Session.fingerprintBytes,
        field: "peerIdentityFingerprintHex")
    let maxFrames = maxFramesPerDirection
        ?? ProtocolConstants.Session.maxSessionFramesPerDirection
    guard maxFrames >= 1,
          maxFrames <= ProtocolConstants.Session.maxSessionFramesPerDirection
    else { throw sessionValidation("maxFramesPerDirection") }
    guard localEphemeral.publicKeyHex != peerEphemeralPublicKeyHex else {
        throw SessionError.keyAgreement
    }
    guard localIdentityFingerprintHex != peerIdentityFingerprintHex else {
        throw sessionValidation("peerIdentityFingerprintHex")
    }
    let keys = try deriveDirectionalKeys(
        role: role, sessionID: sessionID,
        localEphemeral: localEphemeral,
        peerEphemeralPublicKeyHex: peerEphemeralPublicKeyHex,
        localIdentityFingerprintHex: localIdentityFingerprintHex,
        peerIdentityFingerprintHex: peerIdentityFingerprintHex)
    guard let sendKey = keys[role.sendDirection],
          let receiveKey = keys[role.receiveDirection]
    else { throw SessionError.keyAgreement }
    return try SessionCrypto(
        sessionID: sessionID, role: role,
        sendKey: sendKey, receiveKey: receiveKey, maxFrames: maxFrames)
}
