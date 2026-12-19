import Foundation
import LensMateBLE
import LensMateCore

// Phone-side protocol v2 session authenticator: drives hello /
// pairing / mutual signed-ephemeral auth / sealed session_ready over
// a GlassesLink, mirroring the session flow in protocol/README.md and
// the SessionHandshake rules in protocol/src/session.mjs.
//
// Flow (phone role):
//   hello_request (v1) -> hello_response (v1, selectedVersion 2;
//   a peer without v2 gets error/unsupported_version and teardown,
//   never a plaintext session)
//   first pairing only: pairing_request (v1) -> pairing_response
//   (v1, provisional acceptance + assigned sessionId; no trust is
//   persisted and no session keys exist yet)
//   auth_challenge (v2, phone ephemeral) -> auth_response (v2,
//   glasses signature over both ephemerals; verified against the
//   pairing/stored identity, challenge expiry enforced, single-use)
//   first pairing only: owner compares the 8-digit pairing code
//   and decides explicitly (ownerDecision): repeat sends a
//   rate/time-bounded pairing_repeat_request (glasses replay the
//   digits on their private speaker only), match/mismatch sends
//   pairing_confirmation with the attempt digest. The glasses
//   withhold their auth challenge until dual confirmation, so
//   this runs after the glasses auth response is verified and
//   BEFORE the glasses challenge is answered, before session
//   keys are derived, and before the peer identity is persisted.
//   Nothing is ever auto-confirmed; reconnect never sends a
//   confirmation or repeat.
//   auth_challenge (v2, glasses ephemeral) -> auth_response (v2,
//   phone signature)
// Media caps ride hello/pairing: glasses caps are negotiated
// (glasses preference order, producer kinds, quality floors)
// before hello_response is sent, the identical phone caps are
// repeated in accepted pairing_response, and pairing caps must
// exactly equal hello caps. Negotiation failure refuses the
// whole attempt; the reported selection (rank/unavailable/
// below-floor/reduced) is exposed, never silently downgraded.
//   complete() -> persist peer identity (first pairing) ->
//   sealed_frame(session_ready), sequence 1 phone->glasses.
//
// Sequence spaces: plaintext bootstrap/auth frames use the
// per-direction bootstrap sequence starting at 1 on this connection,
// guarded inbound by a SequenceWindow; sealed frames use the session
// sequence owned by SessionCrypto. Plaintext session frames, replayed
// bootstrap sequences, reflected/replayed challenges, ephemeral
// substitution, fingerprint mismatch, and any auth failure abort the
// attempt: the caller disconnects and any retry uses a fresh
// sessionId and fresh ephemeral keys. Rate limiting across attempts
// is the caller's job (pair/reconnect entry points).
//
// After runHandshake returns, this authenticator owns the established
// session: sealInnerFrame/openSealedFrame are the only session
// traffic path, any open error closes the session (fatal per
// protocol), and invalidateSession (wired to every disconnect path in
// CoreBluetoothGlassesLink) discards the keys. Inbound stream
// ownership hands back to the app, which must create exactly one
// iterator for sealed frames; frames buffered during the handoff are
// retained by the stream.
//
// Not compiled in this repository's Linux CI and not device-verified;
// see SessionCrypto.swift header.

public struct SessionAuthenticatorConfiguration: Sendable, Equatable {
    public var appVersion: String
    public var capabilities: [String]
    public var maxFrameBytes: Int
    public var maxChunkBytes: Int
    public var heartbeatIntervalMs: Int
    /// Expiry for the challenge this phone issues (1000...60000).
    public var challengeExpiresInMs: Int
    /// Overall handshake deadline, including owner confirmation.
    public var handshakeTimeout: TimeInterval
    /// Phone consumer media caps advertised identically in
    /// hello_response and accepted pairing_response.
    public var mediaCaps: MediaCaps

    public init(
        appVersion: String = "1.0.0",
        capabilities: [String] = [],
        maxFrameBytes: Int = ProtocolConstants.maxFrameBytes,
        maxChunkBytes: Int = ProtocolConstants.maxChunkDataBytes,
        heartbeatIntervalMs: Int = 5000,
        challengeExpiresInMs: Int = 30000,
        handshakeTimeout: TimeInterval = 90,
        mediaCaps: MediaCaps = .phoneDefault
    ) {
        self.appVersion = appVersion
        self.capabilities = capabilities
        self.maxFrameBytes = maxFrameBytes
        self.maxChunkBytes = maxChunkBytes
        self.heartbeatIntervalMs = heartbeatIntervalMs
        self.challengeExpiresInMs = challengeExpiresInMs
        self.handshakeTimeout = handshakeTimeout
        self.mediaCaps = mediaCaps
    }

    func validate() throws {
        // Field-level rules are enforced again by the payload
        // validators on encode; check the values with no payload
        // home here so a bad configuration fails before any traffic.
        guard challengeExpiresInMs >= 1000, challengeExpiresInMs <= 60000 else {
            throw sessionValidation("challengeExpiresInMs")
        }
        guard handshakeTimeout > 0 else {
            throw sessionValidation("handshakeTimeout")
        }
        try HelloResponse(
            selectedVersion: Int(ProtocolConstants.protocolVersion),
            appVersion: appVersion, capabilities: capabilities,
            pairingRequired: false,
            maxFrameBytes: maxFrameBytes, maxChunkBytes: maxChunkBytes,
            mediaCaps: mediaCaps
        ).validate()
        try SessionReadyPayload(
            heartbeatIntervalMs: heartbeatIntervalMs,
            maxFrameBytes: maxFrameBytes, maxChunkBytes: maxChunkBytes,
            authMethod: "signed_ephemeral_x25519"
        ).validate()
    }
}

public final class LensMateSessionAuthenticator: GlassesSessionAuthenticating,
    @unchecked Sendable
{
    private let identityStore: any IdentityStoring
    private let configuration: SessionAuthenticatorConfiguration
    private let now: @Sendable () -> Date

    private let lock = NSLock()
    private var handshakeInProgress = false
    private var activeHandshake: SessionHandshake?
    private var establishedSession: SessionCrypto?
    private var peerFingerprintHex: String?
    private var negotiatedMediaValue: MediaNegotiationResult?

    public init(
        identityStore: any IdentityStoring,
        configuration: SessionAuthenticatorConfiguration = .init()
    ) {
        self.identityStore = identityStore
        self.configuration = configuration
        self.now = { Date() }
    }

    /// Production wiring: Keychain identity storage.
    public static func production(
        configuration: SessionAuthenticatorConfiguration = .init()
    ) -> LensMateSessionAuthenticator {
        LensMateSessionAuthenticator(
            identityStore: KeychainIdentityStore(), configuration: configuration)
    }

    /// The established session, if mutual auth completed and the
    /// session has not been invalidated/closed since.
    public var session: SessionCrypto? {
        lock.lock()
        defer { lock.unlock() }
        return establishedSession
    }

    public var isSessionEstablished: Bool { session != nil }

    /// Reported media selection from hello negotiation, if any.
    /// Callers must accept this selection (including any reported
    /// fallback/reduction) before capture starts.
    public var negotiatedMedia: MediaNegotiationResult? {
        lock.lock()
        defer { lock.unlock() }
        return negotiatedMediaValue
    }

    /// Fingerprint of the peer for the established session, if any.
    public var establishedPeerFingerprintHex: String? {
        lock.lock()
        defer { lock.unlock() }
        return peerFingerprintHex
    }

    /// Seal one inner session frame for transmission. Throws
    /// `.state` when no session is established: plaintext session
    /// traffic is never an option. A `.exhausted` session is
    /// discarded; re-authenticate into a fresh session.
    public func sealInnerFrame(
        typeName: String, flags: UInt8 = 0, payload: Data
    ) throws -> Data {
        guard let session else {
            throw SessionError.state("no established session; authenticate first")
        }
        do {
            return try session.sealInnerFrame(
                typeName: typeName, flags: flags, payload: payload)
        } catch SessionError.exhausted {
            invalidateSession()
            throw SessionError.exhausted
        }
    }

    /// Open one sealed frame from the glasses. Any error is fatal
    /// to the session (tag failure, replay, inner/outer mismatch,
    /// plaintext session frame): the session is closed and
    /// discarded before the error propagates, and the caller must
    /// disconnect and re-authenticate fresh.
    public func openSealedFrame(_ bytes: Data) throws -> DecodedFrame {
        guard let session else {
            throw SessionError.state("no established session; authenticate first")
        }
        do {
            return try session.openSealedFrame(bytes)
        } catch {
            invalidateSession()
            throw error
        }
    }

    public func invalidateSession() {
        let (handshake, session) = lock.withLock {
            let handshake = activeHandshake
            let session = establishedSession
            activeHandshake = nil
            establishedSession = nil
            peerFingerprintHex = nil
            negotiatedMediaValue = nil
            return (handshake, session)
        }
        handshake?.abort()
        session?.close()
    }

    public func forgetPairing() async throws {
        invalidateSession()
        try identityStore.deletePairing()
    }

    // MARK: - Handshake

    public func runHandshake(
        link: any GlassesLink,
        isFirstPairing: Bool,
        ownerDecision: @escaping @Sendable (PairingConfirmationPrompt) async
            -> PairingOwnerDecision
    ) async throws -> String {
        do {
            try configuration.validate()
        } catch let error as ProtocolCodecError {
            throw mapCodecError(error)
        }
        let didStart = lock.withLock { () -> Bool in
            guard !handshakeInProgress, establishedSession == nil else { return false }
            handshakeInProgress = true
            return true
        }
        guard didStart else {
            throw SessionError.state(
                "a handshake or session is already active; disconnect first")
        }
        defer {
            lock.withLock {
                handshakeInProgress = false
                activeHandshake = nil
            }
        }

        let identity = try identityStore.loadOrCreateIdentity()
        let storedPeer = try identityStore.loadPairedGlasses()
        if isFirstPairing, storedPeer != nil {
            // Never silently overwrite an existing pairing trust
            // anchor; forget first.
            throw SessionError.alreadyPaired
        }
        if !isFirstPairing, storedPeer == nil {
            throw SessionError.notPaired
        }

        let channel = try HandshakeChannel(
            link: link, deadline: now().addingTimeInterval(configuration.handshakeTimeout))
        var handshake: SessionHandshake?
        do {
            let peer = try await exchangeHelloAndPairing(
                channel: channel, identity: identity,
                storedPeer: storedPeer, isFirstPairing: isFirstPairing)
            let attempt = try SessionHandshake(
                role: .phone, sessionID: peer.sessionID, identity: identity,
                peerIdentityPublicKeyHex: peer.identity.publicKeyHex,
                peerIdentityFingerprintHex: peer.identity.fingerprintHex)
            handshake = attempt
            lock.withLock { activeHandshake = attempt }

            try await exchangePhoneChallenge(
                channel: channel, handshake: attempt, sessionID: peer.sessionID)

            if isFirstPairing {
                try await runOwnerDecisionLoop(
                    channel: channel, handshake: attempt,
                    ownerDecision: ownerDecision)
            }

            try await exchangePeerChallenge(
                channel: channel, handshake: attempt, sessionID: peer.sessionID)

            let session = try attempt.complete()
            if isFirstPairing {
                do {
                    try identityStore.savePairedGlasses(peer.identity)
                } catch {
                    session.close()
                    throw error
                }
            }
            lock.withLock {
                establishedSession = session
                peerFingerprintHex = peer.identity.fingerprintHex
                activeHandshake = nil
            }

            do {
                let ready = SessionReadyPayload(
                    heartbeatIntervalMs: configuration.heartbeatIntervalMs,
                    maxFrameBytes: configuration.maxFrameBytes,
                    maxChunkBytes: configuration.maxChunkBytes,
                    authMethod: "signed_ephemeral_x25519")
                let sealedReady = try session.sealInnerFrame(
                    typeName: "session_ready", payload: ready.jsonData())
                try await channel.sendRaw(sealedReady)
            } catch {
                // session_ready is the proof of key derivation; if it
                // cannot be sent the session must not be reported.
                invalidateSession()
                throw error
            }
            return peer.identity.fingerprintHex
        } catch let error as ProtocolCodecError {
            handshake?.abort()
            throw mapCodecError(error)
        } catch {
            handshake?.abort()
            throw error
        }
    }

    private struct PeerContext {
        let identity: PairedGlassesIdentity
        let sessionID: UInt32
    }

    /// hello exchange plus, on first pairing, the pairing exchange.
    /// Returns the (provisional or stored) peer identity and the
    /// phone-assigned sessionId.
    private func exchangeHelloAndPairing(
        channel: HandshakeChannel, identity: IdentityKeyPair,
        storedPeer: PairedGlassesIdentity?, isFirstPairing: Bool
    ) async throws -> PeerContext {
        let helloFrame = try await channel.nextFrame(
            expectedTypes: ["hello_request"], sessionID: 0)
        let hello = try HelloRequest.decode(jsonData: helloFrame.payload)
        guard hello.supportedVersions.contains(Int(ProtocolConstants.protocolVersion))
        else {
            // No version 2, no session. Polite refusal in bootstrap
            // framing, then teardown by the caller.
            try? await channel.sendError(
                code: "unsupported_version",
                message: "Protocol version 2 is required.",
                version: ProtocolConstants.bootstrapProtocolVersion, sessionID: 0)
            throw SessionError.unsupportedVersion
        }
        let negotiation: MediaNegotiationResult
        do {
            negotiation = try MediaNegotiation.negotiateWire(
                glassesCaps: hello.mediaCaps, phoneCaps: configuration.mediaCaps)
        } catch let error as MediaNegotiationError {
            try? await channel.sendError(
                code: "protocol_violation",
                message: "Media negotiation failed.",
                version: ProtocolConstants.bootstrapProtocolVersion, sessionID: 0)
            throw SessionError.protocolViolation(
                "media negotiation failed: \(error)")
        }
        lock.withLock { negotiatedMediaValue = negotiation }
        try await channel.send(
            typeName: "hello_response", sessionID: 0,
            payload: HelloResponse(
                selectedVersion: Int(ProtocolConstants.protocolVersion),
                appVersion: configuration.appVersion,
                capabilities: configuration.capabilities,
                pairingRequired: isFirstPairing,
                maxFrameBytes: configuration.maxFrameBytes,
                maxChunkBytes: configuration.maxChunkBytes,
                mediaCaps: configuration.mediaCaps
            ).jsonData())

        if let storedPeer {
            // Already paired: hello goes straight to phone-initiated
            // mutual auth. A different deviceId is a different
            // device; do not run auth (or sign anything) for it.
            guard hello.deviceID == storedPeer.deviceID else {
                try? await channel.sendError(
                    code: "unauthenticated",
                    message: "Device is not the paired glasses.",
                    version: ProtocolConstants.bootstrapProtocolVersion, sessionID: 0)
                throw SessionError.protocolViolation("hello deviceId is not the paired device")
            }
            return PeerContext(
                identity: storedPeer, sessionID: try SessionAuth.generateSessionID())
        }

        let pairingFrame = try await channel.nextFrame(
            expectedTypes: ["pairing_request"], sessionID: 0)
        let pairing = try PairingRequest.decode(jsonData: pairingFrame.payload)
        func reject(_ reason: String, _ error: SessionError) async throws -> Never {
            try? await channel.send(
                typeName: "pairing_response", sessionID: 0,
                payload: PairingResponse(
                    accepted: false, sessionID: 0, reason: reason
                ).jsonData())
            throw error
        }
        if pairing.mediaCaps != hello.mediaCaps {
            // Caps changed mid-attempt: no silent downgrade.
            try await reject(
                "user_rejected",
                .protocolViolation("pairing mediaCaps differ from hello mediaCaps"))
        }
        if pairing.deviceID != hello.deviceID {
            try await reject(
                "user_rejected",
                .protocolViolation("pairing deviceId does not match hello deviceId"))
        }
        if pairing.keyAlgorithm != ProtocolConstants.Session.keyAlgorithm
            || !Hex.isLowerHex(
                pairing.publicKeyHex,
                chars: ProtocolConstants.Session.identityPublicKeyBytes * 2)
        {
            // Version 2 identity is Ed25519 only; the reserved
            // ecdsa_p256_sha256 value is rejected, not negotiated.
            try await reject("unsupported_key", .protocolViolation("unsupported identity key"))
        }
        if pairing.pairingMethod != "numeric_comparison" {
            // The owner-confirmation UI this authenticator drives is
            // numeric comparison; other methods fail closed until
            // the app implements them.
            try await reject("user_rejected", .pairingRejected)
        }
        if try !SessionAuth.fingerprintMatches(
            publicKeyHex: pairing.publicKeyHex,
            fingerprintHex: pairing.fingerprintHex)
        {
            try await reject("user_rejected", .fingerprintMismatch)
        }

        let sessionID = try SessionAuth.generateSessionID()
        try await channel.send(
            typeName: "pairing_response", sessionID: 0,
            payload: PairingResponse(
                accepted: true, sessionID: sessionID,
                phonePublicKeyHex: identity.publicKeyHex,
                phoneFingerprintHex: identity.fingerprintHex,
                keyAlgorithm: ProtocolConstants.Session.keyAlgorithm,
                mediaCaps: configuration.mediaCaps
            ).jsonData())
        return PeerContext(
            identity: PairedGlassesIdentity(
                deviceID: pairing.deviceID,
                publicKeyHex: pairing.publicKeyHex,
                fingerprintHex: pairing.fingerprintHex),
            sessionID: sessionID)
    }

    /// Phone challenge -> glasses response (verified, peer
    /// ephemeral pinned). Challenge expiry is enforced; any
    /// failure aborts the attempt inside SessionHandshake.
    private func exchangePhoneChallenge(
        channel: HandshakeChannel, handshake: SessionHandshake, sessionID: UInt32
    ) async throws {
        let challenge = try handshake.createChallenge(
            expiresInMs: configuration.challengeExpiresInMs)
        let issuedAt = now()
        try await channel.send(
            typeName: "auth_challenge", sessionID: sessionID,
            payload: challenge.jsonData())
        let responseFrame = try await channel.nextFrame(
            expectedTypes: ["auth_response"], sessionID: sessionID)
        guard now() <= issuedAt.addingTimeInterval(
            TimeInterval(challenge.expiresInMs) / 1000)
        else {
            handshake.abort()
            throw SessionError.timeout
        }
        try handshake.verifyResponse(
            AuthResponsePayload.decode(jsonData: responseFrame.payload))
    }

    /// Owner-decision loop (first pairing only). Each prompt is
    /// one explicit owner decision; repeat sends the bounded
    /// repeat request and re-prompts, match/mismatch sends the
    /// digest-bound confirmation exactly once. Mismatch throws
    /// pairingRejected after sending confirmed=false; no peer
    /// identity is persisted and no session keys are derived.
    private func runOwnerDecisionLoop(
        channel: HandshakeChannel, handshake: SessionHandshake,
        ownerDecision: @escaping @Sendable (PairingConfirmationPrompt) async
            -> PairingOwnerDecision
    ) async throws {
        let code = try handshake.pairingConfirmationCode()
        let sender = try PhonePairingSender(
            binding: try handshake.pairingAttemptBinding(),
            deadline: channel.deadline, now: now)
        defer { sender.close() }
        while true {
            let prompt = PairingConfirmationPrompt(
                code: code, repeatsRemaining: sender.repeatsRemaining)
            let decision = try await withDeadline(channel.deadline) {
                await ownerDecision(prompt)
            }
            let message: PairingOwnerMessage
            do {
                message = try sender.ownerDecision(decision)
            } catch PhonePairingSenderError.repeatRateLimited {
                // Too soon after the last play; nothing was sent.
                // Wait out the interval and let the owner decide
                // again rather than replaying early.
                try await Task.sleep(
                    nanoseconds: UInt64(
                        ProtocolConstants.pairingRepeatMinIntervalMs)
                        * 1_000_000)
                continue
            } catch PhonePairingSenderError.repeatLimit {
                continue
            } catch PhonePairingSenderError.expired {
                throw SessionError.timeout
            }
            try await channel.send(
                typeName: message.typeName, sessionID: 0,
                payload: message.jsonData())
            switch decision {
            case .repeatCode:
                continue
            case .codesMatch:
                return
            case .codesMismatch:
                throw SessionError.pairingRejected
            }
        }
    }

    /// Glasses challenge -> phone response. On first pairing the
    /// glasses issue this only after dual confirmation.
    private func exchangePeerChallenge(
        channel: HandshakeChannel, handshake: SessionHandshake, sessionID: UInt32
    ) async throws {
        let peerChallengeFrame = try await channel.nextFrame(
            expectedTypes: ["auth_challenge"], sessionID: sessionID)
        let receivedAt = now()
        let peerChallenge = try AuthChallengePayload.decode(
            jsonData: peerChallengeFrame.payload)
        let response = try handshake.respondToChallenge(peerChallenge)
        guard now() <= receivedAt.addingTimeInterval(
            TimeInterval(peerChallenge.expiresInMs) / 1000)
        else {
            handshake.abort()
            throw SessionError.timeout
        }
        try await channel.send(
            typeName: "auth_response", sessionID: sessionID,
            payload: response.jsonData())
    }

    private func withDeadline<T: Sendable>(
        _ deadline: Date,
        operation: @escaping @Sendable () async -> T
    ) async throws -> T {
        let remaining = deadline.timeIntervalSince(now())
        guard remaining > 0 else { throw SessionError.timeout }
        return try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { await operation() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000))
                throw SessionError.timeout
            }
            defer { group.cancelAll() }
            guard let result = try await group.next() else {
                throw SessionError.timeout
            }
            return result
        }
    }
}

/// One handshake's frame channel: bootstrap sequence assignment,
/// inbound replay window, strict frame decode, expected-type/session
/// checks, and deadline-bounded waits. Used sequentially by the
/// authenticator; the only concurrent access is the timeout race
/// cancelling a pending stream read, which the task group joins
/// before returning.
private final class HandshakeChannel: @unchecked Sendable {
    let deadline: Date
    private let link: any GlassesLink
    private var iterator: AsyncStream<Data>.AsyncIterator
    private var nextSendSequence: UInt32 = 1
    private var receiveWindow: SequenceWindow

    init(link: any GlassesLink, deadline: Date) throws {
        self.link = link
        self.deadline = deadline
        self.iterator = link.inboundFrames.makeAsyncIterator()
        // Bootstrap/auth sequence space for this connection. The
        // window is keyed by sequence only: frames span sessionId 0
        // (bootstrap) and the assigned sessionId (auth), checked
        // separately per frame below.
        do {
            self.receiveWindow = try SequenceWindow(sessionID: 0)
        } catch {
            throw SessionError.state("replay window configuration invalid")
        }
    }

    func send(typeName: String, sessionID: UInt32, payload: Data) async throws {
        let frame: Data
        do {
            frame = try ProtocolCodec.encodeFrame(
                typeName: typeName, sessionID: sessionID,
                sequence: nextSendSequence, payload: payload)
        } catch let error as ProtocolCodecError {
            throw SessionError.protocolViolation("\(error)")
        }
        try await sendRaw(frame)
        nextSendSequence += 1
    }

    func sendRaw(_ frame: Data) async throws {
        do {
            try await link.send(frame: frame)
        } catch let error as SessionError {
            throw error
        } catch {
            throw SessionError.disconnected
        }
    }

    func sendError(
        code: String, message: String, version: UInt8, sessionID: UInt32
    ) async throws {
        let payload = try ProtocolErrorPayload(
            code: code, message: message, retryable: false).jsonData()
        let frame = try ProtocolCodec.encodeFrame(
            typeName: "error", version: version, sessionID: sessionID,
            sequence: nextSendSequence, payload: payload)
        try await sendRaw(frame)
        nextSendSequence += 1
    }

    /// Wait for the next plaintext handshake frame. Anything else —
    /// a plaintext session frame, a sealed frame before session_ready,
    /// a replayed bootstrap sequence, the wrong session — aborts the
    /// attempt. Pre-session error/disconnect are teardown hints and
    /// also abort; they are never treated as success.
    func nextFrame(expectedTypes: Set<String>, sessionID: UInt32) async throws -> DecodedFrame {
        let raw = try await nextRawFrame()
        let frame: DecodedFrame
        do {
            frame = try ProtocolCodec.decodeFrame(raw)
        } catch let error as ProtocolCodecError {
            throw SessionError.protocolViolation("\(error)")
        }
        let replay = receiveWindow.check(frame.sequence)
        guard replay.accepted else {
            throw SessionError.replay(status: replay.status.rawValue)
        }
        if frame.typeName == "error" || frame.typeName == "disconnect" {
            throw SessionError.protocolViolation(
                "peer sent \(frame.typeName) during handshake")
        }
        guard expectedTypes.contains(frame.typeName) else {
            throw SessionError.protocolViolation(
                "expected \(expectedTypes.sorted().joined(separator: "/")), "
                    + "received plaintext \(frame.typeName)")
        }
        guard frame.sessionID == sessionID else {
            throw SessionError.wrongSession
        }
        return frame
    }

    private func nextRawFrame() async throws -> Data {
        let remaining = deadline.timeIntervalSince(Date())
        guard remaining > 0 else { throw SessionError.timeout }
        return try await withThrowingTaskGroup(of: Data?.self) { group in
            group.addTask { await self.iterator.next() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000))
                throw SessionError.timeout
            }
            defer { group.cancelAll() }
            guard let result = try await group.next() else {
                throw SessionError.timeout
            }
            guard let frame = result else {
                throw SessionError.disconnected
            }
            return frame
        }
    }
}
