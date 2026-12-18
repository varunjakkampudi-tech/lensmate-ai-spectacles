import XCTest
@testable import LensMateBLE
@testable import LensMateCore
@testable import LensMateSecurity

/// End-to-end authenticator tests against a scripted glasses peer
/// over an in-memory GlassesLink. The simulator speaks the real
/// protocol (SessionHandshake glasses role + ProtocolCodec), so these
/// pin flow/ordering/fail-closed behaviour; byte compatibility with
/// the JS reference is pinned separately by SessionVectorTests.
/// Fixed seeds are published test values, never real device keys.
/// Not run in this repository's Linux CI (no Swift toolchain).
final class SessionAuthenticatorTests: XCTestCase {
    private func requireCryptoKit() throws {
        #if !canImport(CryptoKit)
        throw XCTSkip("CryptoKit unavailable on this platform")
        #endif
    }

    private func seed(start: UInt8) -> Data {
        Data((0..<32).map { start &+ UInt8($0) })
    }

    // MARK: - Fake link + glasses simulator

    /// In-memory link: test yields inbound frames, records outbound
    /// frames, and synchronously runs the simulator on each send.
    final class FakeGlassesLink: GlassesLink, @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: AsyncStream<Data>.Continuation?
        private(set) var stream: AsyncStream<Data>!
        private(set) var sentFrames: [Data] = []
        var onSend: ((Data) throws -> Void)?

        init() {
            stream = AsyncStream { continuation in
                self.continuation = continuation
            }
        }

        var inboundFrames: AsyncStream<Data> { stream }
        var state: DeviceState { get async { DeviceState() } }

        func yieldInbound(_ frame: Data) {
            continuation?.yield(frame)
        }

        func finishInbound() {
            continuation?.finish()
        }

        func scan(timeout: TimeInterval) async throws -> [DiscoveredGlasses] { [] }
        func pair(
            _ device: DiscoveredGlasses,
            confirmCode: @Sendable (String) async -> Bool
        ) async throws -> DeviceState { throw GlassesLinkError.notPaired }
        func reconnect() async throws -> DeviceState {
            throw GlassesLinkError.notPaired
        }
        func disconnect() async { finishInbound() }
        func forget() async throws {}

        func send(frame: Data) async throws {
            lock.lock()
            sentFrames.append(frame)
            lock.unlock()
            try onSend?(frame)
        }
    }

    /// Scripted glasses: hello -> (pairing) -> mutual auth -> sealed
    /// session_ready, using the real handshake/codec.
    final class GlassesSimulator: @unchecked Sendable {
        let identity: IdentityKeyPair
        let phonePublicKeyHex: String
        var supportedVersions: [Int] = [1, 2]
        var tamperSignature = false
        var fingerprintOverride: String?
        private(set) var session: SessionCrypto?
        private(set) var openedInnerTypes: [String] = []
        private(set) var receivedErrorCodes: [String] = []
        private(set) var pairingRejected = false

        private let link: FakeGlassesLink
        private var handshake: SessionHandshake?
        private var sessionID: UInt32 = 0
        private var nextSequence: UInt32 = 1
        private var pairingRequired = false

        init(link: FakeGlassesLink, identity: IdentityKeyPair, phonePublicKeyHex: String) {
            self.link = link
            self.identity = identity
            self.phonePublicKeyHex = phonePublicKeyHex
        }

        func start() throws {
            try send(
                typeName: "hello_request", sessionID: 0,
                payload: HelloRequest(
                    deviceID: "glasses-0001",
                    supportedVersions: supportedVersions,
                    capabilities: ["capture", "audio"],
                    firmwareVersion: "1.0.0",
                    hardwareRevision: "rev-a").jsonData())
        }

        private func send(typeName: String, sessionID: UInt32, payload: Data) throws {
            let frame = try ProtocolCodec.encodeFrame(
                typeName: typeName, sessionID: sessionID,
                sequence: nextSequence, payload: payload)
            nextSequence += 1
            link.yieldInbound(frame)
        }

        func handlePhoneFrame(_ raw: Data) throws {
            let frame = try ProtocolCodec.decodeFrame(raw)
            switch frame.typeName {
            case "hello_response":
                let hello = try HelloResponse.decode(jsonData: frame.payload)
                pairingRequired = hello.pairingRequired
                if pairingRequired {
                    try send(
                        typeName: "pairing_request", sessionID: 0,
                        payload: PairingRequest(
                            deviceID: "glasses-0001",
                            publicKeyHex: identity.publicKeyHex,
                            fingerprintHex: fingerprintOverride ?? identity.fingerprintHex,
                            keyAlgorithm: "ed25519",
                            pairingMethod: "numeric_comparison",
                            requestedCapabilities: ["capture", "audio"]).jsonData())
                }
            case "pairing_response":
                let pairing = try PairingResponse.decode(jsonData: frame.payload)
                if pairing.accepted {
                    sessionID = pairing.sessionID
                    handshake = try SessionHandshake(
                        role: .glasses, sessionID: sessionID, identity: identity,
                        peerIdentityPublicKeyHex: phonePublicKeyHex)
                } else {
                    pairingRejected = true
                }
            case "auth_challenge":
                if handshake == nil {
                    // Reconnect: sessionId arrives in the challenge header.
                    sessionID = frame.sessionID
                    handshake = try SessionHandshake(
                        role: .glasses, sessionID: sessionID, identity: identity,
                        peerIdentityPublicKeyHex: phonePublicKeyHex)
                }
                guard let handshake else { return }
                let challenge = try AuthChallengePayload.decode(jsonData: frame.payload)
                var response = try handshake.respondToChallenge(challenge)
                if tamperSignature {
                    response.signatureHex = String(repeating: "00", count: 64)
                }
                try send(
                    typeName: "auth_response", sessionID: sessionID,
                    payload: response.jsonData())
                let ownChallenge = try handshake.createChallenge(expiresInMs: 30000)
                try send(
                    typeName: "auth_challenge", sessionID: sessionID,
                    payload: ownChallenge.jsonData())
            case "auth_response":
                guard let handshake else { return }
                try handshake.verifyResponse(
                    AuthResponsePayload.decode(jsonData: frame.payload))
                session = try handshake.complete()
            case "sealed_frame":
                guard let session else {
                    throw SessionError.state("sealed frame before session established")
                }
                let inner = try session.openSealedFrame(raw)
                openedInnerTypes.append(inner.typeName)
                if inner.typeName == "session_ready" {
                    _ = try SessionReadyPayload.decode(jsonData: inner.payload)
                }
            case "error":
                receivedErrorCodes.append(
                    try ProtocolErrorPayload.decode(jsonData: frame.payload).code)
            default:
                throw SessionError.protocolViolation(
                    "simulator received unexpected \(frame.typeName)")
            }
        }

        /// Seal a heartbeat glasses->phone for the authenticator to open.
        func sealedHeartbeat() throws -> Data {
            guard let session else { throw SessionError.state("no session") }
            return try session.sealInnerFrame(
                typeName: "heartbeat", payload: Data("{\"uptimeMs\":7}".utf8))
        }
    }

    private struct Rig {
        let link: FakeGlassesLink
        let simulator: GlassesSimulator
        let store: InMemoryIdentityStore
        let authenticator: LensMateSessionAuthenticator
        let phoneIdentity: IdentityKeyPair
        let glassesIdentity: IdentityKeyPair
    }

    private func makeRig(
        storedPeer: Bool = false
    ) throws -> Rig {
        let phoneIdentity = try IdentityKeyPair(seed: seed(start: 0x00))
        let glassesIdentity = try IdentityKeyPair(seed: seed(start: 0x20))
        let store = InMemoryIdentityStore(
            seed: seed(start: 0x00),
            pairedGlasses: storedPeer
                ? PairedGlassesIdentity(
                    deviceID: "glasses-0001",
                    publicKeyHex: glassesIdentity.publicKeyHex,
                    fingerprintHex: glassesIdentity.fingerprintHex)
                : nil)
        let link = FakeGlassesLink()
        let simulator = GlassesSimulator(
            link: link, identity: glassesIdentity,
            phonePublicKeyHex: phoneIdentity.publicKeyHex)
        link.onSend = { frame in try simulator.handlePhoneFrame(frame) }
        let authenticator = LensMateSessionAuthenticator(identityStore: store)
        return Rig(
            link: link, simulator: simulator, store: store,
            authenticator: authenticator,
            phoneIdentity: phoneIdentity, glassesIdentity: glassesIdentity)
    }

    // MARK: - Flows

    func testFirstPairingCompletesWithOwnerConfirmation() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        try rig.simulator.start()

        let confirmRecorder = ConfirmRecorder()
        let fingerprint = try await rig.authenticator.runHandshake(
            link: rig.link, isFirstPairing: true,
            confirmCode: { code in
                confirmRecorder.record(code)
                return true
            })

        XCTAssertEqual(fingerprint, rig.glassesIdentity.fingerprintHex)
        XCTAssertEqual(confirmRecorder.codes.count, 1)
        XCTAssertEqual(confirmRecorder.codes.first?.count, 8)
        XCTAssertTrue(rig.authenticator.isSessionEstablished)
        // Peer identity persisted only after confirmation + mutual auth.
        XCTAssertEqual(
            try rig.store.loadPairedGlasses()?.fingerprintHex,
            rig.glassesIdentity.fingerprintHex)
        // Glasses opened sealed session_ready (sequence 1 phone->glasses).
        XCTAssertEqual(rig.simulator.openedInnerTypes, ["session_ready"])

        // Session traffic both ways through the authenticator.
        let heartbeat = try rig.simulator.sealedHeartbeat()
        let inner = try rig.authenticator.openSealedFrame(heartbeat)
        XCTAssertEqual(inner.typeName, "heartbeat")
        let sealed = try rig.authenticator.sealInnerFrame(
            typeName: "heartbeat", payload: Data("{\"uptimeMs\":9}".utf8))
        try rig.simulator.handlePhoneFrame(sealed)
        XCTAssertEqual(rig.simulator.openedInnerTypes, ["session_ready", "heartbeat"])

        // Replay of the glasses heartbeat is fatal and closes the session.
        XCTAssertThrowsError(try rig.authenticator.openSealedFrame(heartbeat))
        XCTAssertFalse(rig.authenticator.isSessionEstablished)
    }

    func testReconnectCompletesWithoutConfirmation() async throws {
        try requireCryptoKit()
        let rig = try makeRig(storedPeer: true)
        try rig.simulator.start()

        let confirmRecorder = ConfirmRecorder()
        let fingerprint = try await rig.authenticator.runHandshake(
            link: rig.link, isFirstPairing: false,
            confirmCode: { code in
                confirmRecorder.record(code)
                return false // must never be called on reconnect
            })
        XCTAssertEqual(fingerprint, rig.glassesIdentity.fingerprintHex)
        XCTAssertTrue(confirmRecorder.codes.isEmpty)
        XCTAssertTrue(rig.authenticator.isSessionEstablished)
        XCTAssertEqual(rig.simulator.openedInnerTypes, ["session_ready"])
    }

    func testOwnerRejectionPersistsNothingAndSendsNoSessionReady() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        try rig.simulator.start()

        do {
            _ = try await rig.authenticator.runHandshake(
                link: rig.link, isFirstPairing: true,
                confirmCode: { _ in false })
            XCTFail("expected pairingRejected")
        } catch let error as SessionError {
            XCTAssertEqual(error, .pairingRejected)
        }
        XCTAssertNil(try rig.store.loadPairedGlasses())
        XCTAssertFalse(rig.authenticator.isSessionEstablished)
        XCTAssertTrue(rig.simulator.openedInnerTypes.isEmpty)
        XCTAssertEqual(rig.simulator.receivedErrorCodes, ["pairing_rejected"])
    }

    func testTamperedGlassesSignatureAbortsPairing() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        rig.simulator.tamperSignature = true
        try rig.simulator.start()

        do {
            _ = try await rig.authenticator.runHandshake(
                link: rig.link, isFirstPairing: true,
                confirmCode: { _ in true })
            XCTFail("expected authFailed")
        } catch let error as SessionError {
            XCTAssertEqual(error, .authFailed)
        }
        XCTAssertNil(try rig.store.loadPairedGlasses())
        XCTAssertFalse(rig.authenticator.isSessionEstablished)
    }

    func testVersion1OnlyPeerIsRefusedWithUnsupportedVersion() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        rig.simulator.supportedVersions = [1]
        try rig.simulator.start()

        do {
            _ = try await rig.authenticator.runHandshake(
                link: rig.link, isFirstPairing: true,
                confirmCode: { _ in true })
            XCTFail("expected unsupportedVersion")
        } catch let error as SessionError {
            XCTAssertEqual(error, .unsupportedVersion)
        }
        XCTAssertEqual(rig.simulator.receivedErrorCodes, ["unsupported_version"])
        XCTAssertFalse(rig.authenticator.isSessionEstablished)
    }

    func testFingerprintMismatchAbortsPairing() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        rig.simulator.fingerprintOverride = rig.phoneIdentity.fingerprintHex
        try rig.simulator.start()

        do {
            _ = try await rig.authenticator.runHandshake(
                link: rig.link, isFirstPairing: true,
                confirmCode: { _ in true })
            XCTFail("expected fingerprintMismatch")
        } catch let error as SessionError {
            XCTAssertEqual(error, .fingerprintMismatch)
        }
        XCTAssertTrue(rig.simulator.pairingRejected)
        XCTAssertNil(try rig.store.loadPairedGlasses())
    }

    func testReconnectWithoutStoredPeerAndPairingOverExistingPeerFailClosed() async throws {
        try requireCryptoKit()
        let unpaired = try makeRig(storedPeer: false)
        do {
            _ = try await unpaired.authenticator.runHandshake(
                link: unpaired.link, isFirstPairing: false,
                confirmCode: { _ in false })
            XCTFail("expected notPaired")
        } catch let error as SessionError {
            XCTAssertEqual(error, .notPaired)
        }

        let paired = try makeRig(storedPeer: true)
        do {
            _ = try await paired.authenticator.runHandshake(
                link: paired.link, isFirstPairing: true,
                confirmCode: { _ in true })
            XCTFail("expected alreadyPaired")
        } catch let error as SessionError {
            XCTAssertEqual(error, .alreadyPaired)
        }
    }

    func testInvalidateAndForgetDiscardSessionAndPairing() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        try rig.simulator.start()
        _ = try await rig.authenticator.runHandshake(
            link: rig.link, isFirstPairing: true, confirmCode: { _ in true })
        XCTAssertTrue(rig.authenticator.isSessionEstablished)

        rig.authenticator.invalidateSession()
        XCTAssertFalse(rig.authenticator.isSessionEstablished)
        XCTAssertThrowsError(try rig.authenticator.sealInnerFrame(
            typeName: "heartbeat", payload: Data("{\"uptimeMs\":1}".utf8)))

        try await rig.authenticator.forgetPairing()
        XCTAssertNil(try rig.store.loadPairedGlasses())
        // Identity seed deleted too: next load generates a fresh identity.
        let fresh = try rig.store.loadOrCreateIdentity()
        XCTAssertNotEqual(fresh.publicKeyHex, rig.phoneIdentity.publicKeyHex)
    }

    func testPlaintextFrameDuringHandshakeAborts() async throws {
        try requireCryptoKit()
        let rig = try makeRig()
        // Glasses send a plaintext heartbeat instead of hello_request.
        rig.link.yieldInbound(try ProtocolCodec.encodeFrame(
            typeName: "heartbeat", sessionID: 1234, sequence: 1,
            payload: Data("{\"uptimeMs\":1}".utf8)))
        do {
            _ = try await rig.authenticator.runHandshake(
                link: rig.link, isFirstPairing: true,
                confirmCode: { _ in true })
            XCTFail("expected protocolViolation")
        } catch let error as SessionError {
            guard case .protocolViolation = error else {
                return XCTFail("expected protocolViolation, got \(error)")
            }
        }
        XCTAssertFalse(rig.authenticator.isSessionEstablished)
    }

    final class ConfirmRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private(set) var codes: [String] = []
        func record(_ code: String) {
            lock.lock()
            codes.append(code)
            lock.unlock()
        }
    }
}
