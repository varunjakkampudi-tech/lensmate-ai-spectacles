import XCTest
@testable import LensMateCore
@testable import LensMateSecurity

/// Byte-compatibility pins against the JS protocol reference.
/// `session-vectors.json` is generated deterministically from
/// `protocol/src/codec.mjs` + `session.mjs` + `wire.mjs` by
/// `Scripts/generate-session-vectors.mjs`; regenerate it there,
/// never hand-edit hex. All seeds/private keys in the fixture are
/// published sequential-byte test values, never real device keys.
/// These tests have not run in this repository's Linux CI (no Swift
/// toolchain); they are the contract a Mac `swift test` must satisfy.
final class SessionVectorTests: XCTestCase {
    struct Fixture: Decodable {
        struct Inputs: Decodable {
            let sessionId: UInt32
            let expiresInMs: Int
            let phoneChallengeId: UInt32
            let glassesChallengeId: UInt32
            let phoneNonceHex: String
            let glassesNonceHex: String
            let deviceId: String
        }
        struct Party: Decodable {
            let identitySeedHex: String
            let identityPublicKeyHex: String
            let fingerprintHex: String
            let ephemeralPrivateKeyHex: String
            let ephemeralPublicKeyHex: String
            let transcriptHex: String
            let signatureHex: String
        }
        struct SessionReady: Decodable {
            let heartbeatIntervalMs: Int
            let maxFrameBytes: Int
            let maxChunkBytes: Int
            let authMethod: String
            let aadHex: String
            let gcmNonceHex: String
            let sealedFrameHex: String
        }
        struct Frames: Decodable {
            let helloRequest: String
            let helloResponse: String
            let pairingRequest: String
            let pairingResponse: String
            let phoneAuthChallenge: String
            let glassesAuthResponse: String
            let glassesAuthChallenge: String
            let phoneAuthResponse: String
        }
        let inputs: Inputs
        let phone: Party
        let glasses: Party
        let pairingConfirmationCode: String
        let sharedSecretHex: String
        let hkdfSaltHex: String
        let sessionReady: SessionReady
        let sealedHeartbeatFrameHex: String
        let frames: Frames
    }

    private func loadFixture() throws -> Fixture {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: "session-vectors", withExtension: "json")
                ?? Bundle.module.url(
                    forResource: "session-vectors",
                    withExtension: "json",
                    subdirectory: "Resources"),
            "session-vectors.json missing from test bundle")
        return try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    }

    private func data(fromHex hex: String) throws -> Data {
        try Hex.decode(hex)
    }

    func testSessionHexDecoderUsesSessionValidationAndSharedLowercaseRules() throws {
        XCTAssertEqual(
            try sessionHexDecode("00ab", expectedBytes: 2, field: "nonceHex"),
            Data([0x00, 0xab]))
        for invalid in ["00AB", "0", "zz", "0000"] {
            XCTAssertThrowsError(
                try sessionHexDecode(invalid, expectedBytes: 1, field: "nonceHex")) { error in
                    XCTAssertEqual(error as? SessionError, .validation(field: "nonceHex"))
                }
        }
    }

    private func requireCryptoKit() throws {
        #if !canImport(CryptoKit)
        throw XCTSkip("CryptoKit unavailable on this platform")
        #endif
    }

    private func phoneIdentity(_ fixture: Fixture) throws -> IdentityKeyPair {
        try IdentityKeyPair(seed: data(fromHex: fixture.phone.identitySeedHex))
    }

    private func glassesIdentity(_ fixture: Fixture) throws -> IdentityKeyPair {
        try IdentityKeyPair(seed: data(fromHex: fixture.glasses.identitySeedHex))
    }

    private func phoneEphemeral(_ fixture: Fixture) throws -> EphemeralKeyPair {
        try EphemeralKeyPair(
            rawPrivateKey: data(fromHex: fixture.phone.ephemeralPrivateKeyHex))
    }

    private func glassesEphemeral(_ fixture: Fixture) throws -> EphemeralKeyPair {
        try EphemeralKeyPair(
            rawPrivateKey: data(fromHex: fixture.glasses.ephemeralPrivateKeyHex))
    }

    private func establishedPair(
        _ fixture: Fixture
    ) throws -> (phone: SessionCrypto, glasses: SessionCrypto) {
        let phone = try establishSession(
            role: .phone, sessionID: fixture.inputs.sessionId,
            localEphemeral: phoneEphemeral(fixture),
            peerEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
            localIdentityFingerprintHex: fixture.phone.fingerprintHex,
            peerIdentityFingerprintHex: fixture.glasses.fingerprintHex)
        let glasses = try establishSession(
            role: .glasses, sessionID: fixture.inputs.sessionId,
            localEphemeral: glassesEphemeral(fixture),
            peerEphemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex,
            localIdentityFingerprintHex: fixture.glasses.fingerprintHex,
            peerIdentityFingerprintHex: fixture.phone.fingerprintHex)
        return (phone, glasses)
    }

    // MARK: - Identity, transcript, signatures, pairing code

    func testIdentityKeysAndFingerprintsMatchVectors() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let phone = try phoneIdentity(fixture)
        let glasses = try glassesIdentity(fixture)
        XCTAssertEqual(phone.publicKeyHex, fixture.phone.identityPublicKeyHex)
        XCTAssertEqual(glasses.publicKeyHex, fixture.glasses.identityPublicKeyHex)
        XCTAssertEqual(phone.fingerprintHex, fixture.phone.fingerprintHex)
        XCTAssertEqual(glasses.fingerprintHex, fixture.glasses.fingerprintHex)
        XCTAssertTrue(try SessionAuth.fingerprintMatches(
            publicKeyHex: fixture.phone.identityPublicKeyHex,
            fingerprintHex: fixture.phone.fingerprintHex))
        XCTAssertFalse(try SessionAuth.fingerprintMatches(
            publicKeyHex: fixture.phone.identityPublicKeyHex,
            fingerprintHex: fixture.glasses.fingerprintHex))
        // Ephemeral public keys derive from the fixed private keys.
        XCTAssertEqual(
            try phoneEphemeral(fixture).publicKeyHex,
            fixture.phone.ephemeralPublicKeyHex)
        XCTAssertEqual(
            try glassesEphemeral(fixture).publicKeyHex,
            fixture.glasses.ephemeralPublicKeyHex)
    }

    func testAuthTranscriptsAndSignaturesMatchVectors() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let glassesParams = AuthTranscriptParams(
            sessionID: fixture.inputs.sessionId,
            challengeID: fixture.inputs.phoneChallengeId,
            nonceHex: fixture.inputs.phoneNonceHex,
            expiresInMs: fixture.inputs.expiresInMs,
            signerFingerprintHex: fixture.glasses.fingerprintHex,
            peerFingerprintHex: fixture.phone.fingerprintHex,
            signerEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
            peerEphemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex)
        let phoneParams = AuthTranscriptParams(
            sessionID: fixture.inputs.sessionId,
            challengeID: fixture.inputs.glassesChallengeId,
            nonceHex: fixture.inputs.glassesNonceHex,
            expiresInMs: fixture.inputs.expiresInMs,
            signerFingerprintHex: fixture.phone.fingerprintHex,
            peerFingerprintHex: fixture.glasses.fingerprintHex,
            signerEphemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex,
            peerEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex)

        XCTAssertEqual(
            Hex.encode(try SessionAuth.buildAuthTranscript(glassesParams)),
            fixture.glasses.transcriptHex)
        XCTAssertEqual(
            Hex.encode(try SessionAuth.buildAuthTranscript(phoneParams)),
            fixture.phone.transcriptHex)
        // Verify the JS reference signatures and verify signatures
        // produced by CryptoKit. Do not require byte-identical signing
        // output across crypto providers.
        let glassesSignature = try SessionAuth.signAuthChallenge(
            identity: glassesIdentity(fixture), params: glassesParams)
        let phoneSignature = try SessionAuth.signAuthChallenge(
            identity: phoneIdentity(fixture), params: phoneParams)
        XCTAssertTrue(try SessionAuth.verifyAuthResponse(
            publicKeyHex: fixture.glasses.identityPublicKeyHex,
            params: glassesParams, signatureHex: glassesSignature))
        XCTAssertTrue(try SessionAuth.verifyAuthResponse(
            publicKeyHex: fixture.phone.identityPublicKeyHex,
            params: phoneParams, signatureHex: phoneSignature))
        XCTAssertTrue(try SessionAuth.verifyAuthResponse(
            publicKeyHex: fixture.glasses.identityPublicKeyHex,
            params: glassesParams, signatureHex: fixture.glasses.signatureHex))
        // Ephemeral substitution changes the transcript and fails.
        var substituted = glassesParams
        substituted.signerEphemeralPublicKeyHex = fixture.phone.ephemeralPublicKeyHex
        substituted.peerEphemeralPublicKeyHex = fixture.glasses.ephemeralPublicKeyHex
        XCTAssertFalse(try SessionAuth.verifyAuthResponse(
            publicKeyHex: fixture.glasses.identityPublicKeyHex,
            params: substituted, signatureHex: fixture.glasses.signatureHex))
        // Malformed signature fails closed without throwing.
        XCTAssertFalse(try SessionAuth.verifyAuthResponse(
            publicKeyHex: fixture.glasses.identityPublicKeyHex,
            params: glassesParams, signatureHex: "zz"))
    }

    func testPairingConfirmationCodeMatchesVector() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let code = try SessionAuth.derivePairingConfirmationCode(
            glassesFingerprintHex: fixture.glasses.fingerprintHex,
            phoneFingerprintHex: fixture.phone.fingerprintHex,
            glassesEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
            phoneEphemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex)
        XCTAssertEqual(code, fixture.pairingConfirmationCode)
        XCTAssertTrue(SessionAuth.pairingCodesMatch(code, fixture.pairingConfirmationCode))
        XCTAssertFalse(SessionAuth.pairingCodesMatch(code, "00000000"))
        XCTAssertFalse(SessionAuth.pairingCodesMatch(code, "1234567"))
    }

    /// mediaCaps in the generated session vectors.
    private var vectorCaps: MediaCaps {
        MediaCaps(
            photo: [MediaPhotoOffer(
                codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152)],
            video: [MediaVideoOffer(
                codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
                maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432)],
            audio: [MediaAudioOffer(
                codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000)])
    }

    // MARK: - Handshake frame bytes

    func testHandshakeFramesMatchVectorsByteForByte() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let sessionID = fixture.inputs.sessionId

        let helloRequest = try ProtocolCodec.encodeFrame(
            typeName: "hello_request", sessionID: 0, sequence: 1,
            payload: HelloRequest(
                deviceID: fixture.inputs.deviceId,
                supportedVersions: [1, 2],
                capabilities: ["capture", "audio"],
                firmwareVersion: "1.0.0",
                hardwareRevision: "rev-a", mediaCaps: vectorCaps).jsonData())
        XCTAssertEqual(Hex.encode(helloRequest), fixture.frames.helloRequest)

        let helloResponse = try ProtocolCodec.encodeFrame(
            typeName: "hello_response", sessionID: 0, sequence: 1,
            payload: HelloResponse(
                selectedVersion: 2, appVersion: "1.0.0", capabilities: [],
                pairingRequired: true, maxFrameBytes: 16384, maxChunkBytes: 8192,
                mediaCaps: vectorCaps
            ).jsonData())
        XCTAssertEqual(Hex.encode(helloResponse), fixture.frames.helloResponse)

        let pairingRequest = try ProtocolCodec.encodeFrame(
            typeName: "pairing_request", sessionID: 0, sequence: 2,
            payload: PairingRequest(
                deviceID: fixture.inputs.deviceId,
                publicKeyHex: fixture.glasses.identityPublicKeyHex,
                fingerprintHex: fixture.glasses.fingerprintHex,
                keyAlgorithm: "ed25519",
                pairingMethod: "numeric_comparison",
                requestedCapabilities: ["capture", "audio"],
                mediaCaps: vectorCaps).jsonData())
        XCTAssertEqual(Hex.encode(pairingRequest), fixture.frames.pairingRequest)

        let pairingResponse = try ProtocolCodec.encodeFrame(
            typeName: "pairing_response", sessionID: 0, sequence: 2,
            payload: PairingResponse(
                accepted: true, sessionID: sessionID,
                phonePublicKeyHex: fixture.phone.identityPublicKeyHex,
                phoneFingerprintHex: fixture.phone.fingerprintHex,
                keyAlgorithm: "ed25519", mediaCaps: vectorCaps).jsonData())
        XCTAssertEqual(Hex.encode(pairingResponse), fixture.frames.pairingResponse)

        let phoneChallenge = try ProtocolCodec.encodeFrame(
            typeName: "auth_challenge", sessionID: sessionID, sequence: 3,
            payload: AuthChallengePayload(
                challengeID: fixture.inputs.phoneChallengeId,
                nonceHex: fixture.inputs.phoneNonceHex,
                expiresInMs: fixture.inputs.expiresInMs,
                keyAlgorithm: "ed25519",
                ephemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex,
                ephemeralKeyAlgorithm: "x25519").jsonData())
        XCTAssertEqual(Hex.encode(phoneChallenge), fixture.frames.phoneAuthChallenge)

        let glassesResponse = try ProtocolCodec.encodeFrame(
            typeName: "auth_response", sessionID: sessionID, sequence: 3,
            payload: AuthResponsePayload(
                challengeID: fixture.inputs.phoneChallengeId,
                signatureHex: fixture.glasses.signatureHex,
                keyAlgorithm: "ed25519",
                ephemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
                ephemeralKeyAlgorithm: "x25519").jsonData())
        XCTAssertEqual(Hex.encode(glassesResponse), fixture.frames.glassesAuthResponse)

        let glassesChallenge = try ProtocolCodec.encodeFrame(
            typeName: "auth_challenge", sessionID: sessionID, sequence: 4,
            payload: AuthChallengePayload(
                challengeID: fixture.inputs.glassesChallengeId,
                nonceHex: fixture.inputs.glassesNonceHex,
                expiresInMs: fixture.inputs.expiresInMs,
                keyAlgorithm: "ed25519",
                ephemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
                ephemeralKeyAlgorithm: "x25519").jsonData())
        XCTAssertEqual(Hex.encode(glassesChallenge), fixture.frames.glassesAuthChallenge)

        let phoneResponse = try ProtocolCodec.encodeFrame(
            typeName: "auth_response", sessionID: sessionID, sequence: 4,
            payload: AuthResponsePayload(
                challengeID: fixture.inputs.glassesChallengeId,
                signatureHex: fixture.phone.signatureHex,
                keyAlgorithm: "ed25519",
                ephemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex,
                ephemeralKeyAlgorithm: "x25519").jsonData())
        XCTAssertEqual(Hex.encode(phoneResponse), fixture.frames.phoneAuthResponse)

        // And every vector frame decodes with the expected context.
        for (hex, typeName, version) in [
            (fixture.frames.helloRequest, "hello_request", UInt8(1)),
            (fixture.frames.pairingResponse, "pairing_response", UInt8(1)),
            (fixture.frames.phoneAuthChallenge, "auth_challenge", UInt8(2)),
            (fixture.frames.phoneAuthResponse, "auth_response", UInt8(2)),
        ] {
            let decoded = try ProtocolCodec.decodeFrame(data(fromHex: hex))
            XCTAssertEqual(decoded.typeName, typeName)
            XCTAssertEqual(decoded.header.version, version)
        }
    }

    // MARK: - Sealed frames

    func testSealedSessionReadyMatchesVectorByteForByte() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let pair = try establishedPair(fixture)

        // Salt/AAD/nonce intermediates pin the HKDF and AEAD inputs.
        XCTAssertEqual(
            Hex.encode(try SessionAuth.hkdfSalt(
                sessionID: fixture.inputs.sessionId,
                glassesFingerprintHex: fixture.glasses.fingerprintHex,
                phoneFingerprintHex: fixture.phone.fingerprintHex,
                glassesEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
                phoneEphemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex)),
            fixture.hkdfSaltHex)
        let sealedVector = try data(fromHex: fixture.sessionReady.sealedFrameHex)
        XCTAssertEqual(
            Hex.encode(try SessionAuth.buildSessionAad(
                direction: .phoneToGlasses,
                headerBytes: Data(sealedVector.prefix(ProtocolConstants.headerBytes)))),
            fixture.sessionReady.aadHex)
        XCTAssertEqual(
            Hex.encode(SessionAuth.gcmNonce(direction: .phoneToGlasses, sequence: 1)),
            fixture.sessionReady.gcmNonceHex)

        let ready = SessionReadyPayload(
            heartbeatIntervalMs: fixture.sessionReady.heartbeatIntervalMs,
            maxFrameBytes: fixture.sessionReady.maxFrameBytes,
            maxChunkBytes: fixture.sessionReady.maxChunkBytes,
            authMethod: fixture.sessionReady.authMethod)
        let sealed = try pair.phone.sealInnerFrame(
            typeName: "session_ready", payload: ready.jsonData())
        XCTAssertEqual(Hex.encode(sealed), fixture.sessionReady.sealedFrameHex)

        let inner = try pair.glasses.openSealedFrame(sealedVector)
        XCTAssertEqual(inner.typeName, "session_ready")
        XCTAssertEqual(
            try SessionReadyPayload.decode(jsonData: inner.payload), ready)
    }

    func testSealedHeartbeatFromGlassesOpensAndReplaysAreRejected() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let pair = try establishedPair(fixture)
        let sealedHeartbeat = try data(fromHex: fixture.sealedHeartbeatFrameHex)

        let inner = try pair.phone.openSealedFrame(sealedHeartbeat)
        XCTAssertEqual(inner.typeName, "heartbeat")
        XCTAssertEqual(inner.sequence, 1)
        XCTAssertEqual(pair.phone.highestReceivedSequence, 1)

        // Exact replay decrypts but is rejected by the window.
        XCTAssertThrowsError(try pair.phone.openSealedFrame(sealedHeartbeat)) { error in
            XCTAssertEqual(error as? SessionError, .replay(status: "replay"))
        }
    }

    func testTamperedSealedFrameFailsAuthentication() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let pair = try establishedPair(fixture)
        var tampered = try data(fromHex: fixture.sealedHeartbeatFrameHex)
        // Flip a ciphertext byte, then repair the CRC so only the
        // AEAD tag can catch it (CRC is not authentication).
        tampered[ProtocolConstants.headerBytes] ^= 0xFF
        let crc = crc32([UInt8](tampered.dropLast(ProtocolConstants.crcBytes)))
        for index in 0..<4 {
            tampered[tampered.count - 4 + index] =
                UInt8((crc >> UInt32(24 - index * 8)) & 0xFF)
        }
        XCTAssertThrowsError(try pair.phone.openSealedFrame(tampered)) { error in
            XCTAssertEqual(error as? SessionError, .authFailed)
        }
        // A forged frame must not burn the sequence slot: the genuine
        // frame still opens afterwards.
        let inner = try pair.phone.openSealedFrame(
            data(fromHex: fixture.sealedHeartbeatFrameHex))
        XCTAssertEqual(inner.typeName, "heartbeat")
    }

    func testPlaintextSessionFrameIsRefusedByOpenSealedFrame() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let pair = try establishedPair(fixture)
        let plaintextHeartbeat = try ProtocolCodec.encodeFrame(
            typeName: "heartbeat", sessionID: fixture.inputs.sessionId, sequence: 1,
            payload: Data("{\"uptimeMs\":1}".utf8))
        XCTAssertThrowsError(try pair.phone.openSealedFrame(plaintextHeartbeat)) { error in
            guard case .protocolViolation = error as? SessionError else {
                return XCTFail("expected protocolViolation, got \(error)")
            }
        }
    }

    func testSealSequenceCapAndCloseFailClosed() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let phone = try establishSession(
            role: .phone, sessionID: fixture.inputs.sessionId,
            localEphemeral: phoneEphemeral(fixture),
            peerEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex,
            localIdentityFingerprintHex: fixture.phone.fingerprintHex,
            peerIdentityFingerprintHex: fixture.glasses.fingerprintHex,
            maxFramesPerDirection: 1)
        _ = try phone.sealInnerFrame(
            typeName: "heartbeat", payload: Data("{\"uptimeMs\":1}".utf8))
        XCTAssertThrowsError(try phone.sealInnerFrame(
            typeName: "heartbeat", payload: Data("{\"uptimeMs\":2}".utf8))
        ) { error in
            XCTAssertEqual(error as? SessionError, .exhausted)
        }
        phone.close()
        XCTAssertTrue(phone.closed)
        XCTAssertThrowsError(try phone.sealInnerFrame(
            typeName: "heartbeat", payload: Data("{\"uptimeMs\":3}".utf8))
        ) { error in
            XCTAssertEqual(error as? SessionError, .closed)
        }
    }

    // MARK: - Codec strictness

    func testDowngradeAndBootstrapVersionViolationsAreRejected() throws {
        let fixture = try loadFixture()
        // auth_challenge in v1 framing is a downgrade attempt.
        XCTAssertThrowsError(try ProtocolCodec.encodeFrame(
            typeName: "auth_challenge", version: 1,
            sessionID: fixture.inputs.sessionId, sequence: 1,
            payload: AuthChallengePayload(
                challengeID: 1, nonceHex: fixture.inputs.phoneNonceHex,
                expiresInMs: 30000, keyAlgorithm: "ed25519",
                ephemeralPublicKeyHex: fixture.phone.ephemeralPublicKeyHex,
                ephemeralKeyAlgorithm: "x25519").jsonData())
        ) { error in
            XCTAssertEqual(error as? ProtocolCodecError, .unsupportedVersion(1))
        }
        // hello_request in v2 framing breaks the bootstrap anchor.
        XCTAssertThrowsError(try ProtocolCodec.encodeFrame(
            typeName: "hello_request", version: 2, sessionID: 0, sequence: 1,
            payload: HelloRequest(
                deviceID: fixture.inputs.deviceId, supportedVersions: [1, 2],
                capabilities: [], firmwareVersion: "1.0.0",
                hardwareRevision: "rev-a", mediaCaps: vectorCaps).jsonData())
        ) { error in
            XCTAssertEqual(error as? ProtocolCodecError, .unsupportedVersion(2))
        }
        // Bootstrap frame with a sessionId, session frame without one.
        XCTAssertThrowsError(try ProtocolCodec.encodeFrame(
            typeName: "hello_request", sessionID: 7, sequence: 1,
            payload: HelloRequest(
                deviceID: fixture.inputs.deviceId, supportedVersions: [1, 2],
                capabilities: [], firmwareVersion: "1.0.0",
                hardwareRevision: "rev-a", mediaCaps: vectorCaps).jsonData())
        ) { error in
            XCTAssertEqual(error as? ProtocolCodecError, .invalidSession)
        }
    }

    func testDuplicateKeysUnknownFieldsAndUppercaseHexAreRejected() throws {
        let fixture = try loadFixture()
        let duplicate = Data(
            "{\"challengeId\":1,\"challengeId\":2,\"nonceHex\":\"\(fixture.inputs.phoneNonceHex)\",\"expiresInMs\":30000,\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"\(fixture.phone.ephemeralPublicKeyHex)\",\"ephemeralKeyAlgorithm\":\"x25519\"}".utf8)
        XCTAssertThrowsError(try AuthChallengePayload.decode(jsonData: duplicate)) { error in
            XCTAssertEqual(error as? ProtocolCodecError, .invalidJSON)
        }
        let unknownField = Data(
            "{\"challengeId\":1,\"nonceHex\":\"\(fixture.inputs.phoneNonceHex)\",\"expiresInMs\":30000,\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"\(fixture.phone.ephemeralPublicKeyHex)\",\"ephemeralKeyAlgorithm\":\"x25519\",\"extra\":1}".utf8)
        XCTAssertThrowsError(try AuthChallengePayload.decode(jsonData: unknownField))
        let uppercaseHex = Data(
            "{\"challengeId\":1,\"nonceHex\":\"\(fixture.inputs.phoneNonceHex.uppercased())\",\"expiresInMs\":30000,\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"\(fixture.phone.ephemeralPublicKeyHex)\",\"ephemeralKeyAlgorithm\":\"x25519\"}".utf8)
        XCTAssertThrowsError(try AuthChallengePayload.decode(jsonData: uppercaseHex))
        // Boolean masquerading as an integer must not pass.
        let boolAsInt = Data(
            "{\"selectedVersion\":true,\"appVersion\":\"1.0.0\",\"capabilities\":[],\"pairingRequired\":true,\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"jpeg\",\"maxWidth\":1920,\"maxHeight\":1440,\"maxBytes\":2097152}]}}".utf8)
        XCTAssertThrowsError(try HelloResponse.decode(jsonData: boolAsInt))
    }

    // MARK: - Replay window

    func testSequenceWindowRules() throws {
        var window = try SequenceWindow(sessionID: 42)
        XCTAssertEqual(window.peek(2), .badStart)
        XCTAssertTrue(window.check(1).accepted)
        XCTAssertEqual(window.check(1).status, .replay)
        XCTAssertTrue(window.check(3).accepted)
        // Out-of-order inside the window is accepted once.
        XCTAssertTrue(window.check(2).accepted)
        XCTAssertEqual(window.check(2).status, .replay)
        XCTAssertEqual(window.check(3 + 1_048_577).status, .jumpTooLarge)
        XCTAssertEqual(window.highestAccepted, 3)
        // Rejected sequences never mutate state.
        XCTAssertTrue(window.check(4).accepted)

        var small = try SequenceWindow(sessionID: 42, windowSize: 4)
        for sequence: UInt32 in 1...8 {
            XCTAssertTrue(small.check(sequence).accepted)
        }
        XCTAssertEqual(small.check(4).status, .tooOld)
        XCTAssertEqual(small.checkFrame(sessionID: 7, sequence: 9).status, .wrongSession)
        XCTAssertEqual(small.peek(0), .invalid)
    }

    // MARK: - Handshake state machine

    func testMutualHandshakeCompletesAndSealsBothWays() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()
        let phoneHandshake = try SessionHandshake(
            role: .phone, sessionID: fixture.inputs.sessionId,
            identity: phoneIdentity(fixture),
            peerIdentityPublicKeyHex: fixture.glasses.identityPublicKeyHex,
            peerIdentityFingerprintHex: fixture.glasses.fingerprintHex,
            ephemeral: phoneEphemeral(fixture))
        let glassesHandshake = try SessionHandshake(
            role: .glasses, sessionID: fixture.inputs.sessionId,
            identity: glassesIdentity(fixture),
            peerIdentityPublicKeyHex: fixture.phone.identityPublicKeyHex,
            peerIdentityFingerprintHex: fixture.phone.fingerprintHex,
            ephemeral: glassesEphemeral(fixture))

        // Keys must not derive before mutual auth; a premature
        // complete() is single-use and aborts that attempt, so check
        // it on a throwaway handshake.
        let premature = try SessionHandshake(
            role: .phone, sessionID: fixture.inputs.sessionId,
            identity: phoneIdentity(fixture),
            peerIdentityPublicKeyHex: fixture.glasses.identityPublicKeyHex,
            ephemeral: phoneEphemeral(fixture))
        XCTAssertThrowsError(try premature.complete())
        XCTAssertEqual(premature.state, .aborted)

        let phoneChallenge = try phoneHandshake.createChallenge(
            expiresInMs: fixture.inputs.expiresInMs,
            challengeID: fixture.inputs.phoneChallengeId,
            nonceHex: fixture.inputs.phoneNonceHex)
        XCTAssertEqual(
            phoneChallenge.ephemeralPublicKeyHex, fixture.phone.ephemeralPublicKeyHex)
        let glassesResponse = try glassesHandshake.respondToChallenge(phoneChallenge)
        try phoneHandshake.verifyResponse(glassesResponse)
        XCTAssertTrue(phoneHandshake.peerAuthenticated)
        XCTAssertFalse(phoneHandshake.responded)

        let glassesChallenge = try glassesHandshake.createChallenge(
            expiresInMs: fixture.inputs.expiresInMs,
            challengeID: fixture.inputs.glassesChallengeId,
            nonceHex: fixture.inputs.glassesNonceHex)
        let phoneResponse = try phoneHandshake.respondToChallenge(glassesChallenge)
        try glassesHandshake.verifyResponse(phoneResponse)

        XCTAssertEqual(
            try phoneHandshake.pairingConfirmationCode(),
            fixture.pairingConfirmationCode)
        XCTAssertEqual(
            try glassesHandshake.pairingConfirmationCode(),
            fixture.pairingConfirmationCode)

        let phoneSession = try phoneHandshake.complete()
        let glassesSession = try glassesHandshake.complete()
        XCTAssertEqual(phoneHandshake.state, .completed)
        // Single-use: a second complete is a state error.
        XCTAssertThrowsError(try phoneHandshake.complete())

        let sealed = try phoneSession.sealInnerFrame(
            typeName: "session_ready",
            payload: SessionReadyPayload(
                heartbeatIntervalMs: fixture.sessionReady.heartbeatIntervalMs,
                maxFrameBytes: fixture.sessionReady.maxFrameBytes,
                maxChunkBytes: fixture.sessionReady.maxChunkBytes,
                authMethod: fixture.sessionReady.authMethod).jsonData())
        XCTAssertEqual(Hex.encode(sealed), fixture.sessionReady.sealedFrameHex)
        XCTAssertEqual(
            try glassesSession.openSealedFrame(sealed).typeName, "session_ready")
    }

    func testHandshakeAbortsOnTamperedSignatureAndEphemeralSubstitution() throws {
        try requireCryptoKit()
        let fixture = try loadFixture()

        func makePair() throws -> (SessionHandshake, SessionHandshake) {
            (
                try SessionHandshake(
                    role: .phone, sessionID: fixture.inputs.sessionId,
                    identity: phoneIdentity(fixture),
                    peerIdentityPublicKeyHex: fixture.glasses.identityPublicKeyHex,
                    ephemeral: phoneEphemeral(fixture)),
                try SessionHandshake(
                    role: .glasses, sessionID: fixture.inputs.sessionId,
                    identity: glassesIdentity(fixture),
                    peerIdentityPublicKeyHex: fixture.phone.identityPublicKeyHex,
                    ephemeral: glassesEphemeral(fixture))
            )
        }

        // Tampered signature: verify fails and the attempt is dead.
        var (phoneHandshake, glassesHandshake) = try makePair()
        var challenge = try phoneHandshake.createChallenge(expiresInMs: 30000)
        var response = try glassesHandshake.respondToChallenge(challenge)
        response.signatureHex = String(repeating: "00", count: 64)
        XCTAssertThrowsError(try phoneHandshake.verifyResponse(response)) { error in
            XCTAssertEqual(error as? SessionError, .authFailed)
        }
        XCTAssertEqual(phoneHandshake.state, .aborted)
        XCTAssertThrowsError(try phoneHandshake.complete())

        // Peer ephemeral pinned by the pairing code cannot change.
        (phoneHandshake, glassesHandshake) = try makePair()
        _ = try phoneHandshake.pairingConfirmationCode(
            peerEphemeralPublicKeyHex: fixture.glasses.ephemeralPublicKeyHex)
        challenge = try phoneHandshake.createChallenge(expiresInMs: 30000)
        response = try glassesHandshake.respondToChallenge(challenge)
        response.ephemeralPublicKeyHex = fixture.phone.ephemeralPublicKeyHex
        XCTAssertThrowsError(try phoneHandshake.verifyResponse(response))
        XCTAssertEqual(phoneHandshake.state, .aborted)

        // Reflected challenge is refused by the responder.
        (phoneHandshake, _) = try makePair()
        let ownChallenge = try phoneHandshake.createChallenge(expiresInMs: 30000)
        XCTAssertThrowsError(try phoneHandshake.respondToChallenge(ownChallenge))
        XCTAssertEqual(phoneHandshake.state, .aborted)
    }
}
