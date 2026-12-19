import Foundation

/// Mirror of `protocol/constants.json` + `protocol/src/codec.mjs` +
/// `protocol/src/session.mjs` constants. Those files are the source of
/// truth; if this file disagrees with them, this file is the bug.
/// `ProtocolVectorTests` pins every value here against
/// `Tests/LensMateCoreTests/Resources/protocol-vectors.json`, which is
/// generated from the protocol sources. Regenerate that fixture on any
/// protocol change instead of editing numbers by hand in two places.
/// Type codes and field meanings are never reused; incompatible changes
/// get a new protocol version.
public enum ProtocolConstants {
    public static let protocolVersion: UInt8 = 2
    /// Bootstrap (hello/pairing) framing stays at version 1; there is
    /// no version 1 session fallback (protocol v2, no downgrade).
    public static let bootstrapProtocolVersion: UInt8 = 1
    public static let supportedProtocolVersions: [UInt8] = [1, 2]
    /// Frame magic, ASCII "LM", stored big-endian.
    public static let magic: UInt16 = 0x4C4D
    public static let magicBytes: [UInt8] = [76, 77]
    public static let headerBytes = 18
    public static let crcBytes = 4
    public static let frameOverheadBytes = headerBytes + crcBytes

    public static let maxFrameBytes = 16384
    public static let maxControlPayloadBytes = 4096
    public static let maxChunkDataBytes = 8192
    public static let maxChunksPerTransfer = 8192
    public static let maxMediaBytes = 67108864
    public static let maxMediaBytesByKind: [String: Int] = [
        "photo": 33554432,
        "video": 67108864,
        "audio": 16777216,
    ]
    public static let maxDurationMs = 600000
    public static let maxResumeBitmapBytes = 1024
    public static let maxSealedPlaintextBytes = 16346
    public static let minSealedPlaintextBytes = 23
    public static let sealedFrameOverheadBytes = 38

    public struct Flags: OptionSet, Sendable, Equatable {
        public let rawValue: UInt8
        public init(rawValue: UInt8) { self.rawValue = rawValue }
        public static let ackRequested = Flags(rawValue: 0x01)
        public static let retransmit = Flags(rawValue: 0x02)
        /// Unknown bits are rejected in versions 1 and 2.
        public static let knownMask: UInt8 = 0x03
    }

    /// Message type codes. Never renumbered or reused.
    public static let messageTypes: [String: UInt8] = [
        "hello_request": 1,
        "hello_response": 2,
        "pairing_request": 3,
        "pairing_response": 4,
        "auth_challenge": 5,
        "auth_response": 6,
        "session_ready": 7,
        "heartbeat": 8,
        "device_status": 9,
        "control_event": 10,
        "capture_state": 11,
        "media_metadata": 12,
        "media_chunk": 13,
        "ack": 14,
        "nack": 15,
        "cancel": 16,
        "error": 17,
        "disconnect": 18,
        "sealed_frame": 19,
        "pairing_confirmation": 20,
        "pairing_repeat_request": 21,
    ]

    public static let typeNames: [UInt8: String] = Dictionary(
        uniqueKeysWithValues: messageTypes.map { ($0.value, $0.key) }
    )

    /// Types whose payload is binary instead of JSON.
    public static let binaryPayloadTypes: [String] = ["media_chunk", "sealed_frame"]

    /// Bootstrap types, always version 1 framing with sessionId 0.
    public static let bootstrapTypes: [String] = [
        "hello_request", "hello_response", "pairing_request", "pairing_response",
        "pairing_confirmation", "pairing_repeat_request",
    ]

    /// Pairing-confirmation attempt binding: `attemptDigestHex` is
    /// SHA-256 over the domain-separated input in
    /// `protocol/schema.json`; the 8-digit code itself is never sent.
    public static let pairingConfirmationDomain = "lensmate-pairing-confirmation-v1"
    public static let pairingConfirmationAttemptDigestBytes = 32
    public static let pairingConfirmationMinExpiresInMs = 1000
    public static let pairingConfirmationMaxExpiresInMs = 60000

    /// D3 repeat-code request: at most 2 requests per attempt (3
    /// code plays total including the initial play), at least
    /// 1000 ms apart, digest-bound like the confirmation. The
    /// glasses replay digits on their private speaker only.
    public static let pairingRepeatRequestDomain = "lensmate-pairing-repeat-request-v1"
    public static let pairingRepeatRequestDigestBytes = 32
    public static let pairingRepeatMinExpiresInMs = 1000
    public static let pairingRepeatMaxExpiresInMs = 60000
    public static let pairingRepeatMaxRequestsPerAttempt = 2
    public static let pairingRepeatMinIntervalMs = 1000

    /// Media caps carried as `mediaCaps` in hello/pairing
    /// (media/negotiation.mjs, firmware lm_media_negotiation).
    public static let mediaCapsVersion = 1
    public static let mediaCapsKinds = ["photo", "video", "audio"]
    public static let mediaCapsCodecs: [String: [String]] = [
        "photo": ["jpeg", "png"],
        "video": ["mp4"],
        "audio": ["opus", "pcm-wav"],
    ]
    public static let mediaCapsMaxOffersPerKind = 4
    public static let mediaCapsAudioSampleRateHz = 16000
    public static let mediaCapsAudioChannels = 1
    public static let mediaCapsPcmBitsPerSample = 16
    public static let mediaCapsOpusBitratesBps = [16000, 24000, 32000]

    /// Plaintext version 2 types carrying signed ephemeral keys.
    public static let authTypes: [String] = ["auth_challenge", "auth_response"]

    /// Inner types allowed inside a sealed_frame; bootstrap/auth/sealed
    /// nesting is refused.
    public static let sealedInnerTypes: [String] = [
        "session_ready", "heartbeat", "device_status", "control_event",
        "capture_state", "media_metadata", "media_chunk", "ack", "nack",
        "cancel", "error", "disconnect",
    ]

    /// Types allowed before an authenticated session exists.
    public static let preSessionTypes: [String] = [
        "hello_request",
        "hello_response",
        "pairing_request",
        "pairing_response",
        "pairing_confirmation",
        "pairing_repeat_request",
        "error",
        "disconnect",
    ]

    /// Closed value sets. Adding a value is a protocol change.
    public static let enums: [String: [String]] = [
        "ackStatus": ["ok", "complete"],
        "authMethod": [
            "paired_key_signature", "transport_bonded_plus_signature",
            "signed_ephemeral_x25519",
        ],
        "ephemeralKeyAlgorithm": ["x25519"],
        "cancelReason": ["user_cancelled", "timeout", "disconnect", "muted", "superseded", "error"],
        "cancelTarget": ["transfer", "request", "capture", "playback", "session"],
        "captureState": [
            "idle", "listening", "capturing_photo", "recording_video",
            "recording_audio", "processing", "playing_answer", "error",
        ],
        "controlEvent": ["ask", "photo", "video_start", "video_stop", "cancel", "stop_speech", "remember"],
        "disconnectReason": [
            "user_requested", "session_expired", "auth_failed", "protocol_error",
            "low_battery", "shutdown", "transport_lost",
        ],
        "errorCode": [
            "unsupported_version", "invalid_frame", "crc_mismatch", "replay_detected",
            "unauthenticated", "pairing_rejected", "muted", "busy", "capture_failed",
            "transfer_failed", "hash_mismatch", "resource_limit", "protocol_violation",
            "internal_error",
        ],
        "keyAlgorithm": ["ed25519", "ecdsa_p256_sha256"],
        "mediaKind": ["photo", "video", "audio"],
        "mimeType": ["image/jpeg", "image/png", "video/mp4", "audio/wav", "audio/opus"],
        "muteState": ["muted", "unmuted"],
        "nackReason": [
            "missing_chunk", "hash_mismatch", "busy", "unsupported",
            "invalid_payload", "expired", "resource_limit",
        ],
        "pairingMethod": ["ble_oob", "qr_code", "numeric_comparison"],
        "pairingRejectReason": [
            "user_rejected", "timeout", "unsupported_key", "already_paired", "internal_error",
        ],
    ]

    /// Session-crypto constants mirrored from `protocol/src/session.mjs`.
    /// The cryptography itself lives in LensMateSecurity
    /// (SessionCrypto/SessionHandshake/SessionAuthenticator), pinned
    /// to JS-generated vectors; built and tested in macOS CI, not device-verified.
    public enum Session {
        public static let sessionCryptoVersion = 2
        public static let keyAlgorithm = "ed25519"
        public static let ephemeralKeyAlgorithm = "x25519"
        public static let aeadAlgorithm = "aes-256-gcm"
        public static let authDomain = "lensmate-auth-v2"
        public static let pairingCodeDomain = "lensmate-pairing-code-v1"
        public static let sessionAadDomain = "lensmate-session-frame-v2"
        public static let hkdfInfoPrefix = "lensmate-session-v2"
        public static let identityPublicKeyBytes = 32
        public static let signatureBytes = 64
        public static let authNonceBytes = 32
        public static let fingerprintBytes = 32
        public static let ephemeralPublicKeyBytes = 32
        public static let sessionKeyBytes = 32
        public static let gcmNonceBytes = 12
        public static let gcmTagBytes = 16
        public static let pairingCodeDigits = 8
        public static let roles = ["glasses", "phone"]
        public static let directions = ["glasses_to_phone", "phone_to_glasses"]
        /// Stable direction codes used in the GCM nonce and AAD. Never renumber.
        public static let directionCodes: [String: Int] = [
            "glasses_to_phone": 1,
            "phone_to_glasses": 2,
        ]
        public static let maxSealedPlaintextBytes = ProtocolConstants.maxSealedPlaintextBytes
        public static let maxSessionFramesPerDirection = 1048576
    }
}
