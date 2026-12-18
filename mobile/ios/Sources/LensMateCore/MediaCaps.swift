import Foundation

// Media capability caps carried on the wire as `mediaCaps` in
// hello_request/hello_response/pairing_request and accepted
// pairing_response (protocol/schema.json `$defs.media_caps`), plus
// the wire negotiation mirroring `media/negotiation.mjs`
// `negotiateWireMediaCaps` and firmware `lm_media_negotiation`.
// Strict and fail-closed: unknown kinds/codecs/fields, duplicate
// codec offers, irrelevant cap fields, empty/oversize offer lists,
// and out-of-bounds caps are all invalid; absent caps are never
// defaulted by the codec. Negotiation kinds are the kinds the
// glasses (producer) offer, glasses offer order is the preference
// order on both peers, every offered kind must find a common codec
// meeting the quality floor, and any failure refuses the whole
// negotiation — no partial selection, no silent downgrade. A
// successful selection reports preferenceRank,
// preferredUnavailable, skippedBelowFloor, and capsReduced; the
// caller must accept that reported selection before capture.
// Not compiled in this repository's Linux CI (no Swift toolchain)
// nor device-verified; shared vectors live in
// media/negotiation-vectors.json.

public struct MediaPhotoOffer: Sendable, Equatable {
    public var codec: String
    public var maxWidth: Int
    public var maxHeight: Int
    public var maxBytes: Int
    public init(codec: String, maxWidth: Int, maxHeight: Int, maxBytes: Int) {
        self.codec = codec
        self.maxWidth = maxWidth
        self.maxHeight = maxHeight
        self.maxBytes = maxBytes
    }
}

public struct MediaVideoOffer: Sendable, Equatable {
    public var codec: String
    public var maxWidth: Int
    public var maxHeight: Int
    public var maxFps: Int
    public var maxDurationMs: Int
    public var maxBitrateBps: Int
    public var maxBytes: Int
    public init(
        codec: String, maxWidth: Int, maxHeight: Int, maxFps: Int,
        maxDurationMs: Int, maxBitrateBps: Int, maxBytes: Int
    ) {
        self.codec = codec
        self.maxWidth = maxWidth
        self.maxHeight = maxHeight
        self.maxFps = maxFps
        self.maxDurationMs = maxDurationMs
        self.maxBitrateBps = maxBitrateBps
        self.maxBytes = maxBytes
    }
}

public struct MediaAudioOffer: Sendable, Equatable {
    public var codec: String
    public var sampleRateHz: Int
    public var channels: Int
    /// Opus only; must be nil for pcm-wav.
    public var bitrateBps: Int?
    /// pcm-wav only; must be nil for opus.
    public var bitsPerSample: Int?
    public init(
        codec: String, sampleRateHz: Int, channels: Int,
        bitrateBps: Int? = nil, bitsPerSample: Int? = nil
    ) {
        self.codec = codec
        self.sampleRateHz = sampleRateHz
        self.channels = channels
        self.bitrateBps = bitrateBps
        self.bitsPerSample = bitsPerSample
    }
}

public struct MediaCaps: Sendable, Equatable {
    public var version: Int
    public var photo: [MediaPhotoOffer]
    public var video: [MediaVideoOffer]
    public var audio: [MediaAudioOffer]

    public init(
        version: Int = ProtocolConstants.mediaCapsVersion,
        photo: [MediaPhotoOffer] = [],
        video: [MediaVideoOffer] = [],
        audio: [MediaAudioOffer] = []
    ) {
        self.version = version
        self.photo = photo
        self.video = video
        self.audio = audio
    }

    /// Phone consumer caps this app advertises in hello_response and
    /// accepted pairing_response (identical in both; the glasses
    /// refuse a mid-attempt change). Decoder capability claims only;
    /// confirm on device before widening.
    public static let phoneDefault = MediaCaps(
        photo: [
            MediaPhotoOffer(codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152),
            MediaPhotoOffer(codec: "png", maxWidth: 1920, maxHeight: 1440, maxBytes: 4194304),
        ],
        video: [
            MediaVideoOffer(
                codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
                maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432)
        ],
        audio: [
            MediaAudioOffer(
                codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000),
            MediaAudioOffer(
                codec: "pcm-wav", sampleRateHz: 16000, channels: 1, bitsPerSample: 16),
        ])

    /// Kinds offered, canonical order. An empty offer list means the
    /// kind is not offered and is omitted on the wire, never sent
    /// as an empty array.
    public var kindsOffered: [String] {
        var kinds: [String] = []
        if !photo.isEmpty { kinds.append("photo") }
        if !video.isEmpty { kinds.append("video") }
        if !audio.isEmpty { kinds.append("audio") }
        return kinds
    }

    public func validate(fieldPrefix: String = "mediaCaps") throws {
        func fail(_ field: String) -> ProtocolCodecError {
            .validation(field: "\(fieldPrefix).\(field)")
        }
        guard version == ProtocolConstants.mediaCapsVersion else {
            throw fail("version")
        }
        let maxOffers = ProtocolConstants.mediaCapsMaxOffersPerKind
        guard photo.count <= maxOffers, video.count <= maxOffers,
              audio.count <= maxOffers
        else { throw fail("offers") }
        guard Set(photo.map(\.codec)).count == photo.count,
              Set(video.map(\.codec)).count == video.count,
              Set(audio.map(\.codec)).count == audio.count
        else { throw fail("codec") }
        for offer in photo {
            guard ProtocolConstants.mediaCapsCodecs["photo"]?.contains(offer.codec) == true,
                  Self.dimensionOK(offer.maxWidth), Self.dimensionOK(offer.maxHeight),
                  offer.maxWidth * offer.maxHeight <= 8192 * 4096,
                  offer.maxBytes >= 1024, offer.maxBytes <= 67108864
            else { throw fail("photo") }
        }
        for offer in video {
            guard ProtocolConstants.mediaCapsCodecs["video"]?.contains(offer.codec) == true,
                  Self.dimensionOK(offer.maxWidth), Self.dimensionOK(offer.maxHeight),
                  offer.maxWidth * offer.maxHeight <= 8192 * 4096,
                  offer.maxFps >= 1, offer.maxFps <= 60,
                  offer.maxDurationMs >= 100, offer.maxDurationMs <= 600000,
                  offer.maxBitrateBps >= 50000, offer.maxBitrateBps <= 50000000,
                  offer.maxBytes >= 1024, offer.maxBytes <= 536870912
            else { throw fail("video") }
        }
        for offer in audio {
            guard ProtocolConstants.mediaCapsCodecs["audio"]?.contains(offer.codec) == true,
                  offer.sampleRateHz == ProtocolConstants.mediaCapsAudioSampleRateHz,
                  offer.channels == ProtocolConstants.mediaCapsAudioChannels
            else { throw fail("audio") }
            if offer.codec == "opus" {
                guard let bitrate = offer.bitrateBps, offer.bitsPerSample == nil,
                      ProtocolConstants.mediaCapsOpusBitratesBps.contains(bitrate)
                else { throw fail("audio") }
            } else {
                guard offer.bitrateBps == nil,
                      offer.bitsPerSample == ProtocolConstants.mediaCapsPcmBitsPerSample
                else { throw fail("audio") }
            }
        }
    }

    private static func dimensionOK(_ value: Int) -> Bool {
        value >= 16 && value <= 8192
    }

    // MARK: - Wire decode/encode (codec.mjs validateMediaCaps)

    static func decode(value: Any, field: String) throws -> MediaCaps {
        func fail() -> ProtocolCodecError { .validation(field: field) }
        guard let object = value as? [String: Any] else { throw fail() }
        for key in object.keys
        where !["version", "photo", "video", "audio"].contains(key) {
            throw fail()
        }
        guard let versionValue = object["version"] else { throw fail() }
        let version = try Self.checkedInt(versionValue, field: field)
        func offers(_ kind: String) throws -> [[String: Any]] {
            guard let raw = object[kind] else { return [] }
            guard let list = raw as? [Any], !list.isEmpty,
                  list.count <= ProtocolConstants.mediaCapsMaxOffersPerKind
            else { throw fail() }
            return try list.map { item in
                guard let offer = item as? [String: Any] else { throw fail() }
                return offer
            }
        }
        func exactFields(
            _ offer: [String: Any], _ fields: [String]
        ) throws {
            guard Set(offer.keys) == Set(["codec"] + fields) else {
                throw fail()
            }
        }
        func codec(_ offer: [String: Any], kind: String) throws -> String {
            guard let codec = offer["codec"] as? String,
                  ProtocolConstants.mediaCapsCodecs[kind]?.contains(codec) == true
            else { throw fail() }
            return codec
        }
        func int(_ offer: [String: Any], _ name: String) throws -> Int {
            guard let raw = offer[name] else { throw fail() }
            return try Self.checkedInt(raw, field: field)
        }

        var caps = MediaCaps(version: version)
        for offer in try offers("photo") {
            try exactFields(offer, ["maxWidth", "maxHeight", "maxBytes"])
            caps.photo.append(MediaPhotoOffer(
                codec: try codec(offer, kind: "photo"),
                maxWidth: try int(offer, "maxWidth"),
                maxHeight: try int(offer, "maxHeight"),
                maxBytes: try int(offer, "maxBytes")))
        }
        for offer in try offers("video") {
            try exactFields(offer, [
                "maxWidth", "maxHeight", "maxFps", "maxDurationMs",
                "maxBitrateBps", "maxBytes",
            ])
            caps.video.append(MediaVideoOffer(
                codec: try codec(offer, kind: "video"),
                maxWidth: try int(offer, "maxWidth"),
                maxHeight: try int(offer, "maxHeight"),
                maxFps: try int(offer, "maxFps"),
                maxDurationMs: try int(offer, "maxDurationMs"),
                maxBitrateBps: try int(offer, "maxBitrateBps"),
                maxBytes: try int(offer, "maxBytes")))
        }
        for offer in try offers("audio") {
            let codec = try codec(offer, kind: "audio")
            if codec == "opus" {
                try exactFields(offer, ["sampleRateHz", "channels", "bitrateBps"])
                caps.audio.append(MediaAudioOffer(
                    codec: codec,
                    sampleRateHz: try int(offer, "sampleRateHz"),
                    channels: try int(offer, "channels"),
                    bitrateBps: try int(offer, "bitrateBps")))
            } else {
                try exactFields(offer, ["sampleRateHz", "channels", "bitsPerSample"])
                caps.audio.append(MediaAudioOffer(
                    codec: codec,
                    sampleRateHz: try int(offer, "sampleRateHz"),
                    channels: try int(offer, "channels"),
                    bitsPerSample: try int(offer, "bitsPerSample")))
            }
        }
        try caps.validate(fieldPrefix: field)
        return caps
    }

    private static func checkedInt(_ value: Any, field: String) throws -> Int {
        guard CFGetTypeID(value as CFTypeRef) != CFBooleanGetTypeID(),
              let number = value as? NSNumber
        else { throw ProtocolCodecError.validation(field: field) }
        let double = number.doubleValue
        guard double.isFinite, double == double.rounded(),
              double >= -2147483648, double <= 2147483647
        else { throw ProtocolCodecError.validation(field: field) }
        return Int(double)
    }

    func orderedJSONValue() -> OrderedJSON.Value {
        var fields: [(String, OrderedJSON.Value)] = [("version", .int(Int64(version)))]
        if !photo.isEmpty {
            fields.append(("photo", .array(photo.map { offer in
                .object([
                    ("codec", .string(offer.codec)),
                    ("maxWidth", .int(Int64(offer.maxWidth))),
                    ("maxHeight", .int(Int64(offer.maxHeight))),
                    ("maxBytes", .int(Int64(offer.maxBytes))),
                ])
            })))
        }
        if !video.isEmpty {
            fields.append(("video", .array(video.map { offer in
                .object([
                    ("codec", .string(offer.codec)),
                    ("maxWidth", .int(Int64(offer.maxWidth))),
                    ("maxHeight", .int(Int64(offer.maxHeight))),
                    ("maxFps", .int(Int64(offer.maxFps))),
                    ("maxDurationMs", .int(Int64(offer.maxDurationMs))),
                    ("maxBitrateBps", .int(Int64(offer.maxBitrateBps))),
                    ("maxBytes", .int(Int64(offer.maxBytes))),
                ])
            })))
        }
        if !audio.isEmpty {
            fields.append(("audio", .array(audio.map { offer in
                var offerFields: [(String, OrderedJSON.Value)] = [
                    ("codec", .string(offer.codec)),
                    ("sampleRateHz", .int(Int64(offer.sampleRateHz))),
                    ("channels", .int(Int64(offer.channels))),
                ]
                if let bitrate = offer.bitrateBps {
                    offerFields.append(("bitrateBps", .int(Int64(bitrate))))
                }
                if let bits = offer.bitsPerSample {
                    offerFields.append(("bitsPerSample", .int(Int64(bits))))
                }
                return .object(offerFields)
            })))
        }
        return .object(fields)
    }
}

// MARK: - Wire negotiation (negotiateWireMediaCaps)

public enum MediaNegotiationError: Error, Sendable, Equatable {
    /// Mirrors the JS/C failure codes: invalid_caps,
    /// unsupported_version, invalid_request, no_common_codec,
    /// caps_below_floor, required_codec_unavailable.
    case failure(code: String, kind: String?)
}

public struct MediaSelection: Sendable, Equatable {
    public enum Caps: Sendable, Equatable {
        case photo(MediaPhotoOffer)
        case video(MediaVideoOffer)
        case audio(MediaAudioOffer)
    }
    public let kind: String
    public let codec: String
    public let caps: Caps
    public let preferenceRank: Int
    public let preferredUnavailable: [String]
    public let skippedBelowFloor: [String]
    public let capsReduced: Bool
}

public struct MediaNegotiationResult: Sendable, Equatable {
    public let version: Int
    public let photo: MediaSelection?
    public let video: MediaSelection?
    public let audio: MediaSelection?
}

public enum MediaNegotiation {
    public static func negotiateWire(
        glassesCaps: MediaCaps, phoneCaps: MediaCaps,
        require: [String: String] = [:]
    ) throws -> MediaNegotiationResult {
        for (kind, codec) in require {
            guard glassesCaps.kindsOffered.contains(kind),
                  ProtocolConstants.mediaCapsCodecs[kind]?.contains(codec) == true
            else {
                throw MediaNegotiationError.failure(
                    code: "invalid_request",
                    kind: ProtocolConstants.mediaCapsKinds.contains(kind) ? kind : nil)
            }
        }
        for caps in [glassesCaps, phoneCaps] {
            if caps.version > ProtocolConstants.mediaCapsVersion {
                throw MediaNegotiationError.failure(
                    code: "unsupported_version", kind: nil)
            }
            do {
                try caps.validate()
            } catch {
                throw MediaNegotiationError.failure(code: "invalid_caps", kind: nil)
            }
        }
        guard !glassesCaps.kindsOffered.isEmpty else {
            throw MediaNegotiationError.failure(code: "invalid_caps", kind: nil)
        }

        var selections: [String: MediaSelection] = [:]
        for kind in glassesCaps.kindsOffered {
            selections[kind] = try negotiateKind(
                kind: kind, glasses: glassesCaps, phone: phoneCaps,
                required: require[kind])
        }
        return MediaNegotiationResult(
            version: min(glassesCaps.version, phoneCaps.version),
            photo: selections["photo"], video: selections["video"],
            audio: selections["audio"])
    }

    private static func negotiateKind(
        kind: String, glasses: MediaCaps, phone: MediaCaps, required: String?
    ) throws -> MediaSelection {
        // Candidate (codec, intersected caps, reduced, meetsFloor) in
        // glasses preference order.
        var candidates: [(codec: String, caps: MediaSelection.Caps,
                          reduced: Bool, meetsFloor: Bool)] = []
        var phoneCodecs: Set<String> = []
        switch kind {
        case "photo":
            phoneCodecs = Set(phone.photo.map(\.codec))
            for offer in glasses.photo {
                guard let remote = phone.photo.first(where: { $0.codec == offer.codec })
                else { continue }
                let caps = MediaPhotoOffer(
                    codec: offer.codec,
                    maxWidth: min(offer.maxWidth, remote.maxWidth),
                    maxHeight: min(offer.maxHeight, remote.maxHeight),
                    maxBytes: min(offer.maxBytes, remote.maxBytes))
                candidates.append((
                    offer.codec, .photo(caps),
                    caps.maxWidth < offer.maxWidth
                        || caps.maxHeight < offer.maxHeight
                        || caps.maxBytes < offer.maxBytes,
                    caps.maxWidth >= 640 && caps.maxHeight >= 480
                        && caps.maxBytes >= 65536))
            }
        case "video":
            phoneCodecs = Set(phone.video.map(\.codec))
            for offer in glasses.video {
                guard let remote = phone.video.first(where: { $0.codec == offer.codec })
                else { continue }
                let caps = MediaVideoOffer(
                    codec: offer.codec,
                    maxWidth: min(offer.maxWidth, remote.maxWidth),
                    maxHeight: min(offer.maxHeight, remote.maxHeight),
                    maxFps: min(offer.maxFps, remote.maxFps),
                    maxDurationMs: min(offer.maxDurationMs, remote.maxDurationMs),
                    maxBitrateBps: min(offer.maxBitrateBps, remote.maxBitrateBps),
                    maxBytes: min(offer.maxBytes, remote.maxBytes))
                candidates.append((
                    offer.codec, .video(caps),
                    caps.maxWidth < offer.maxWidth
                        || caps.maxHeight < offer.maxHeight
                        || caps.maxFps < offer.maxFps
                        || caps.maxDurationMs < offer.maxDurationMs
                        || caps.maxBitrateBps < offer.maxBitrateBps
                        || caps.maxBytes < offer.maxBytes,
                    caps.maxWidth >= 640 && caps.maxHeight >= 360
                        && caps.maxFps >= 15 && caps.maxDurationMs >= 1000
                        && caps.maxBitrateBps >= 400000
                        && caps.maxBytes >= 262144))
            }
        default:
            phoneCodecs = Set(phone.audio.map(\.codec))
            for offer in glasses.audio {
                guard let remote = phone.audio.first(where: { $0.codec == offer.codec })
                else { continue }
                var caps = offer
                var reduced = false
                if let local = offer.bitrateBps, let remoteBitrate = remote.bitrateBps {
                    caps.bitrateBps = min(local, remoteBitrate)
                    reduced = (caps.bitrateBps ?? local) < local
                }
                candidates.append((
                    offer.codec, .audio(caps), reduced,
                    offer.codec != "opus" || (caps.bitrateBps ?? 0) >= 16000))
            }
        }

        let glassesCodecs: [String]
        switch kind {
        case "photo": glassesCodecs = glasses.photo.map(\.codec)
        case "video": glassesCodecs = glasses.video.map(\.codec)
        default: glassesCodecs = glasses.audio.map(\.codec)
        }
        if let required,
           !glassesCodecs.contains(required) || !phoneCodecs.contains(required)
        {
            throw MediaNegotiationError.failure(
                code: "required_codec_unavailable", kind: kind)
        }
        var preferredUnavailable: [String] = []
        var skippedBelowFloor: [String] = []
        for (rank, codec) in glassesCodecs.enumerated() {
            if let required, codec != required { continue }
            guard let candidate = candidates.first(where: { $0.codec == codec })
            else {
                preferredUnavailable.append(codec)
                continue
            }
            guard candidate.meetsFloor else {
                skippedBelowFloor.append(codec)
                continue
            }
            return MediaSelection(
                kind: kind, codec: codec, caps: candidate.caps,
                preferenceRank: rank,
                preferredUnavailable: preferredUnavailable,
                skippedBelowFloor: skippedBelowFloor,
                capsReduced: candidate.reduced)
        }
        throw MediaNegotiationError.failure(
            code: skippedBelowFloor.isEmpty ? "no_common_codec" : "caps_below_floor",
            kind: kind)
    }
}
