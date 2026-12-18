import Foundation

// Swift port of the protocol v2 frame codec rules in
// `protocol/src/codec.mjs` that the session authenticator depends on:
// version-in-context (v1 bootstrap only, v2 auth/sealed/inner, no
// downgrade), session/sequence rules, flag rules, payload size limits,
// duplicate-JSON-key rejection, and strict field validation for the
// handshake payloads (hello, pairing, auth, session_ready, error,
// disconnect).
//
// Honest boundary: payload validators for the remaining sealed-inner
// types (device_status, media_metadata, ack/nack, ...) are NOT ported
// yet. `decodeFrame` checks those payloads only for size, UTF-8, JSON
// object shape, and duplicate keys; the receiving feature code must
// validate fields before trusting them, exactly as it must not trust a
// parsed header alone. This file has not been compiled in this
// repository's Linux CI (no Swift toolchain) nor run on a device;
// byte compatibility is pinned by `SessionVectorTests` against vectors
// generated from the JS reference.

/// Typed codec failure, mirroring the stable error codes of
/// `protocol/src/codec.mjs`. Messages/fields never carry secrets.
public enum ProtocolCodecError: Error, Sendable, Equatable {
    /// `ERR_VALIDATION`: a named field failed shape validation.
    case validation(field: String)
    /// `ERR_UNSUPPORTED_VERSION`, including v1-session downgrades and
    /// v2 bootstrap frames.
    case unsupportedVersion(UInt8)
    /// `ERR_INVALID_SESSION`: sessionId 0 where a session is required,
    /// or non-zero on a bootstrap frame.
    case invalidSession
    /// `ERR_UNKNOWN_FLAGS`, including sealed outer flags and
    /// ack/nack requesting an ack.
    case unknownFlags(UInt8)
    case frameTooLarge
    case payloadTooLarge
    case truncated
    case trailingBytes
    case badMagic
    case unknownType(UInt8)
    case reservedNonZero
    case crcMismatch
    case invalidJSON
    case invalidUTF8
}

/// Lowercase-only hex, so one value has exactly one wire spelling
/// (mirrors the `hexLower` pattern in codec.mjs). Uppercase or odd
/// length input is rejected, never normalised.
public enum Hex {
    public static func encode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func decode(
        _ hex: String,
        expectedBytes: Int? = nil,
        field: String = "hex"
    ) throws -> Data {
        guard hex.count % 2 == 0,
              expectedBytes == nil || hex.count == expectedBytes! * 2,
              hex.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) })
        else {
            throw ProtocolCodecError.validation(field: field)
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else {
                throw ProtocolCodecError.validation(field: field)
            }
            bytes.append(byte)
            index = next
        }
        return Data(bytes)
    }

    public static func isLowerHex(_ value: String, chars: Int) -> Bool {
        value.count == chars
            && value.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
    }
}

/// One decoded frame: validated header plus payload bytes. For JSON
/// control types the payload is the raw JSON object bytes; decode it
/// with the payload struct for the type (handshake types) before use.
public struct DecodedFrame: Sendable, Equatable {
    public let header: ProtocolFrameHeader
    public let payload: Data

    public init(header: ProtocolFrameHeader, payload: Data) {
        self.header = header
        self.payload = payload
    }

    public var typeName: String { header.typeName }
    public var sessionID: UInt32 { header.sessionID }
    public var sequence: UInt32 { header.sequence }
}

public enum ProtocolCodec {
    /// The only legal version for a type when the caller does not
    /// specify one: bootstrap 1, everything else 2 (error/disconnect
    /// default to 2 and may explicitly use 1 pre-session).
    public static func defaultVersion(typeName: String) -> UInt8 {
        ProtocolConstants.bootstrapTypes.contains(typeName)
            ? ProtocolConstants.bootstrapProtocolVersion
            : ProtocolConstants.protocolVersion
    }

    /// Encode one complete frame (header + payload + CRC). Session
    /// inner types encode the *inner* plaintext frame here; it must be
    /// sealed by the session layer before transmission, never sent
    /// as-is. Handshake JSON payloads are fully validated on encode so
    /// this side cannot emit a frame its own decoder would refuse.
    public static func encodeFrame(
        typeName: String,
        version: UInt8? = nil,
        sessionID: UInt32,
        sequence: UInt32,
        flags: UInt8 = 0,
        payload: Data
    ) throws -> Data {
        guard let typeCode = ProtocolConstants.messageTypes[typeName] else {
            throw ProtocolCodecError.validation(field: "type")
        }
        let frameVersion = version ?? defaultVersion(typeName: typeName)
        try checkFrameVersion(typeName: typeName, version: frameVersion)
        try checkSessionAndSequence(
            typeName: typeName, sessionID: sessionID, sequence: sequence)
        try checkFlags(typeName: typeName, flags: flags)
        try validatePayloadBytes(typeName: typeName, payload: payload)

        let frameLength = ProtocolConstants.frameOverheadBytes + payload.count
        guard frameLength <= ProtocolConstants.maxFrameBytes else {
            throw ProtocolCodecError.frameTooLarge
        }
        var frame = Data(count: frameLength)
        frame[0] = ProtocolConstants.magicBytes[0]
        frame[1] = ProtocolConstants.magicBytes[1]
        frame[2] = frameVersion
        frame[3] = typeCode
        frame[4] = flags
        frame[5] = 0
        writeUInt32BE(sessionID, into: &frame, at: 6)
        writeUInt32BE(sequence, into: &frame, at: 10)
        writeUInt32BE(UInt32(payload.count), into: &frame, at: 14)
        frame.replaceSubrange(
            ProtocolConstants.headerBytes..<(ProtocolConstants.headerBytes + payload.count),
            with: payload)
        let crc = crc32([UInt8](frame.dropLast(ProtocolConstants.crcBytes)))
        writeUInt32BE(crc, into: &frame, at: frameLength - ProtocolConstants.crcBytes)
        return frame
    }

    /// Decode exactly one complete frame. Trailing or missing bytes,
    /// unknown versions/types/flags, version-in-context violations
    /// (downgrade attempts), and session/sequence violations are all
    /// rejected before the payload is handed to the caller.
    public static func decodeFrame(_ data: Data) throws -> DecodedFrame {
        let header: ProtocolFrameHeader
        let payload: Data
        do {
            (header, payload) = try ProtocolFrameHeader.parse(data)
        } catch let error as ProtocolFrameError {
            throw map(error)
        }
        try checkFrameVersion(typeName: header.typeName, version: header.version)
        try checkSessionAndSequence(
            typeName: header.typeName,
            sessionID: header.sessionID,
            sequence: header.sequence)
        try checkFlags(typeName: header.typeName, flags: header.flags.rawValue)
        try validatePayloadBytes(typeName: header.typeName, payload: payload)
        return DecodedFrame(header: header, payload: payload)
    }

    // MARK: - Context rules (codec.mjs checkFrameVersion et al.)

    static func checkFrameVersion(typeName: String, version: UInt8) throws {
        guard ProtocolConstants.supportedProtocolVersions.contains(version) else {
            throw ProtocolCodecError.unsupportedVersion(version)
        }
        if ProtocolConstants.bootstrapTypes.contains(typeName),
           version != ProtocolConstants.bootstrapProtocolVersion
        {
            throw ProtocolCodecError.unsupportedVersion(version)
        }
        let versionAny = typeName == "error" || typeName == "disconnect"
        if !ProtocolConstants.bootstrapTypes.contains(typeName), !versionAny,
           version != ProtocolConstants.protocolVersion
        {
            // A version 1 session/auth/sealed frame is a downgrade
            // attempt; there is no plaintext session fallback.
            throw ProtocolCodecError.unsupportedVersion(version)
        }
    }

    static func checkSessionAndSequence(
        typeName: String, sessionID: UInt32, sequence: UInt32
    ) throws {
        guard sequence >= 1 else {
            throw ProtocolCodecError.validation(field: "sequence")
        }
        let bootstrap = ProtocolConstants.bootstrapTypes.contains(typeName)
        let sessionAny = typeName == "error" || typeName == "disconnect"
        if bootstrap, sessionID != 0 {
            throw ProtocolCodecError.invalidSession
        }
        if !bootstrap, !sessionAny, sessionID == 0 {
            throw ProtocolCodecError.invalidSession
        }
    }

    static func checkFlags(typeName: String, flags: UInt8) throws {
        guard flags & ~ProtocolConstants.Flags.knownMask == 0 else {
            throw ProtocolCodecError.unknownFlags(flags)
        }
        if (typeName == "ack" || typeName == "nack"),
           flags & ProtocolConstants.Flags.ackRequested.rawValue != 0
        {
            throw ProtocolCodecError.unknownFlags(flags)
        }
        if typeName == "sealed_frame", flags != 0 {
            // Flag semantics live on the inner frame; the outer header
            // carries none.
            throw ProtocolCodecError.unknownFlags(flags)
        }
    }

    /// Payload size/shape rules that apply before field validation.
    /// Handshake JSON types are fully field-validated; other JSON
    /// types get size/UTF-8/object/duplicate-key checks only (see the
    /// file header for that boundary).
    static func validatePayloadBytes(typeName: String, payload: Data) throws {
        switch typeName {
        case "media_chunk":
            guard payload.count >= 9,
                  payload.count <= 8 + ProtocolConstants.maxChunkDataBytes
            else {
                throw ProtocolCodecError.payloadTooLarge
            }
            let bytes = [UInt8](payload)
            let transferID = readUInt32BE(bytes, at: 0)
            let chunkIndex = readUInt32BE(bytes, at: 4)
            guard transferID >= 1 else {
                throw ProtocolCodecError.validation(field: "media_chunk.transferId")
            }
            guard chunkIndex < UInt32(ProtocolConstants.maxChunksPerTransfer) else {
                throw ProtocolCodecError.validation(field: "media_chunk.chunkIndex")
            }
        case "sealed_frame":
            let minimum = ProtocolConstants.minSealedPlaintextBytes
                + ProtocolConstants.Session.gcmTagBytes
            let maximum = ProtocolConstants.maxSealedPlaintextBytes
                + ProtocolConstants.Session.gcmTagBytes
            guard payload.count >= minimum, payload.count <= maximum else {
                throw ProtocolCodecError.payloadTooLarge
            }
        default:
            guard payload.count <= ProtocolConstants.maxControlPayloadBytes else {
                throw ProtocolCodecError.payloadTooLarge
            }
            let object = try parseJSONObject(payload)
            try validateHandshakePayload(typeName: typeName, object: object)
        }
    }

    static func validateHandshakePayload(
        typeName: String, object: [String: Any]
    ) throws {
        switch typeName {
        case "hello_request": _ = try HelloRequest.decode(object: object)
        case "hello_response": _ = try HelloResponse.decode(object: object)
        case "pairing_request": _ = try PairingRequest.decode(object: object)
        case "pairing_response": _ = try PairingResponse.decode(object: object)
        case "pairing_confirmation": _ = try PairingConfirmation.decode(object: object)
        case "pairing_repeat_request": _ = try PairingRepeatRequest.decode(object: object)
        case "auth_challenge": _ = try AuthChallengePayload.decode(object: object)
        case "auth_response": _ = try AuthResponsePayload.decode(object: object)
        case "session_ready": _ = try SessionReadyPayload.decode(object: object)
        case "error": _ = try ProtocolErrorPayload.decode(object: object)
        case "disconnect": _ = try DisconnectPayload.decode(object: object)
        default: break
        }
    }

    private static func map(_ error: ProtocolFrameError) -> ProtocolCodecError {
        switch error {
        case .frameTooLarge: return .frameTooLarge
        case .truncated: return .truncated
        case .trailingBytes: return .trailingBytes
        case .badMagic: return .badMagic
        case .unsupportedVersion(let version): return .unsupportedVersion(version)
        case .unknownType(let code): return .unknownType(code)
        case .unknownFlags(let flags): return .unknownFlags(flags)
        case .reservedNonZero: return .reservedNonZero
        case .crcMismatch: return .crcMismatch
        }
    }

    static func writeUInt32BE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8((value >> 24) & 0xFF)
        data[offset + 1] = UInt8((value >> 16) & 0xFF)
        data[offset + 2] = UInt8((value >> 8) & 0xFF)
        data[offset + 3] = UInt8(value & 0xFF)
    }

    static func readUInt32BE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }
}

// MARK: - Strict JSON object handling
//
// Mirrors codec.mjs decodePayload: fatal UTF-8, duplicate top-level
// keys rejected (no "last key wins" ambiguity), payload must be a
// flat JSON object. Unknown fields are rejected by each payload
// struct, never silently ignored.

func parseJSONObject(_ payload: Data) throws -> [String: Any] {
    guard let text = String(data: payload, encoding: .utf8) else {
        throw ProtocolCodecError.invalidUTF8
    }
    guard !hasDuplicateJSONKeys(text) else {
        throw ProtocolCodecError.invalidJSON
    }
    let parsed: Any
    do {
        parsed = try JSONSerialization.jsonObject(with: payload, options: [])
    } catch {
        throw ProtocolCodecError.invalidJSON
    }
    guard let object = parsed as? [String: Any] else {
        throw ProtocolCodecError.invalidJSON
    }
    return object
}

/// Duplicate-key detection at EVERY object level (mediaCaps nests
/// objects), decoded spellings included, mirroring codec.mjs.
/// Malformed input yields false and JSONSerialization reports the
/// real error.
func hasDuplicateJSONKeys(_ text: String) -> Bool {
    let chars = Array(text)
    var i = 0
    let n = chars.count
    func skipWhitespace() {
        while i < n, chars[i] == " " || chars[i] == "\t" || chars[i] == "\n" || chars[i] == "\r" {
            i += 1
        }
    }
    func readString() -> String? {
        guard i < n, chars[i] == "\"" else { return nil }
        var out = ""
        i += 1
        while i < n, chars[i] != "\"" {
            if chars[i] == "\\", i + 1 < n {
                let esc = chars[i + 1]
                if esc == "u", i + 5 < n,
                   let code = UInt32(String(chars[(i + 2)...(i + 5)]), radix: 16),
                   let scalar = Unicode.Scalar(code)
                {
                    out.append(Character(scalar))
                    i += 6
                } else {
                    switch esc {
                    case "n": out.append("\n")
                    case "t": out.append("\t")
                    case "r": out.append("\r")
                    case "b": out.append("\u{08}")
                    case "f": out.append("\u{0C}")
                    default: out.append(esc)
                    }
                    i += 2
                }
            } else {
                out.append(chars[i])
                i += 1
            }
        }
        guard i < n else { return nil }
        i += 1
        return out
    }
    func scanValue() -> Bool {
        skipWhitespace()
        guard i < n else { return false }
        switch chars[i] {
        case "{":
            i += 1
            var seen = Set<String>()
            skipWhitespace()
            if i < n, chars[i] == "}" { i += 1; return false }
            while i < n {
                skipWhitespace()
                guard let key = readString() else { return false }
                if !seen.insert(key).inserted { return true }
                skipWhitespace()
                guard i < n, chars[i] == ":" else { return false }
                i += 1
                if scanValue() { return true }
                skipWhitespace()
                if i < n, chars[i] == "," { i += 1; continue }
                if i < n, chars[i] == "}" { i += 1 }
                return false
            }
            return false
        case "[":
            i += 1
            skipWhitespace()
            if i < n, chars[i] == "]" { i += 1; return false }
            while i < n {
                if scanValue() { return true }
                skipWhitespace()
                if i < n, chars[i] == "," { i += 1; continue }
                if i < n, chars[i] == "]" { i += 1 }
                return false
            }
            return false
        case "\"":
            _ = readString()
            return false
        default:
            while i < n, ![",", "]", "}", " ", "\t", "\n", "\r"].contains(chars[i]) {
                i += 1
            }
            return false
        }
    }
    return scanValue()
}

/// Extract top-level keys of a JSON object text (kept for callers
/// that need the key list; duplicate rejection is above).
func topLevelJSONKeys(_ text: String) -> [String] {
    let chars = Array(text)
    var keys: [String] = []
    var i = 0
    let n = chars.count

    func skipWhitespace() {
        while i < n, chars[i] == " " || chars[i] == "\t" || chars[i] == "\n" || chars[i] == "\r" {
            i += 1
        }
    }
    func readString() -> String {
        var out = ""
        i += 1 // opening quote
        while i < n, chars[i] != "\"" {
            if chars[i] == "\\", i + 1 < n {
                let esc = chars[i + 1]
                if esc == "u", i + 5 < n,
                   let code = UInt32(String(chars[(i + 2)...(i + 5)]), radix: 16),
                   let scalar = Unicode.Scalar(code)
                {
                    out.append(Character(scalar))
                    i += 6
                } else {
                    out.append(esc)
                    i += 2
                }
            } else {
                out.append(chars[i])
                i += 1
            }
        }
        i += 1 // closing quote
        return out
    }

    skipWhitespace()
    guard i < n, chars[i] == "{" else { return keys }
    i += 1
    skipWhitespace()
    if i < n, chars[i] == "}" { return keys }
    while i < n {
        skipWhitespace()
        guard i < n, chars[i] == "\"" else { return keys }
        keys.append(readString())
        skipWhitespace()
        guard i < n, chars[i] == ":" else { return keys }
        i += 1
        // Skip the value, tracking nesting and strings.
        var depth = 0
        while i < n {
            let ch = chars[i]
            if ch == "\"" {
                _ = readString()
                continue
            }
            if ch == "{" || ch == "[" {
                depth += 1
            } else if ch == "}" || ch == "]" {
                if depth == 0 { break }
                depth -= 1
            } else if ch == ",", depth == 0 {
                break
            }
            i += 1
        }
        if i < n, chars[i] == "," {
            i += 1
            continue
        }
        return keys
    }
    return keys
}

/// Ordered JSON object writer. Field order is part of the byte-exact
/// vectors (JS `JSON.stringify` preserves insertion order), so payload
/// structs list fields in the same order the JS reference constructs
/// them. String escaping matches JSON.stringify for the restricted
/// alphabets these payloads allow.
enum OrderedJSON {
    indirect enum Value {
        case string(String)
        case int(Int64)
        case bool(Bool)
        case stringArray([String])
        case intArray([Int])
        case object([(String, Value)])
        case array([Value])
    }

    static func object(_ fields: [(String, Value)]) -> Data {
        Data(render(.object(fields)).utf8)
    }

    static func render(_ value: Value) -> String {
        switch value {
        case .string(let value): return escape(value)
        case .int(let value): return String(value)
        case .bool(let value): return value ? "true" : "false"
        case .stringArray(let values):
            return "[" + values.map(escape).joined(separator: ",") + "]"
        case .intArray(let values):
            return "[" + values.map(String.init).joined(separator: ",") + "]"
        case .object(let fields):
            let body = fields
                .map { escape($0.0) + ":" + render($0.1) }
                .joined(separator: ",")
            return "{" + body + "}"
        case .array(let values):
            return "[" + values.map(render).joined(separator: ",") + "]"
        }
    }

    static func escape(_ value: String) -> String {
        var out = "\""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if scalar.value < 0x20 {
                    out += String(format: "\\u%04x", scalar.value)
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        out += "\""
        return out
    }
}

// MARK: - Payload field extraction (codec.mjs field checkers)

struct PayloadFields {
    let typeName: String
    let object: [String: Any]

    init(typeName: String, object: [String: Any], required: [String], optional: [String] = []) throws {
        let allowed = Set(required + optional)
        for key in object.keys where !allowed.contains(key) {
            throw ProtocolCodecError.validation(field: "\(typeName).\(key)")
        }
        for key in required where object[key] == nil {
            throw ProtocolCodecError.validation(field: "\(typeName).\(key)")
        }
        self.typeName = typeName
        self.object = object
    }

    private func fail(_ name: String) -> ProtocolCodecError {
        .validation(field: "\(typeName).\(name)")
    }

    func int(_ name: String, min: Int64, max: Int64) throws -> Int64 {
        guard let value = object[name] else { throw fail(name) }
        return try checkedInt(value, name: name, min: min, max: max)
    }

    func optionalInt(_ name: String, min: Int64, max: Int64) throws -> Int64? {
        guard let value = object[name] else { return nil }
        return try checkedInt(value, name: name, min: min, max: max)
    }

    private func checkedInt(_ value: Any, name: String, min: Int64, max: Int64) throws -> Int64 {
        // JSONSerialization bridges booleans to NSNumber; distinguish
        // them so `true` can never pass as the integer 1.
        guard CFGetTypeID(value as CFTypeRef) != CFBooleanGetTypeID(),
              let number = value as? NSNumber
        else { throw fail(name) }
        let double = number.doubleValue
        guard double.isFinite, double == double.rounded(),
              double >= Double(min), double <= Double(max)
        else { throw fail(name) }
        return Int64(double)
    }

    func bool(_ name: String) throws -> Bool {
        guard let value = object[name],
              CFGetTypeID(value as CFTypeRef) == CFBooleanGetTypeID(),
              let number = value as? NSNumber
        else { throw fail(name) }
        return number.boolValue
    }

    func string(_ name: String, minLength: Int, maxLength: Int, pattern: String? = nil) throws -> String {
        guard let value = object[name] as? String else { throw fail(name) }
        return try checkedString(value, name: name, minLength: minLength, maxLength: maxLength, pattern: pattern)
    }

    func optionalString(
        _ name: String, minLength: Int, maxLength: Int, pattern: String? = nil
    ) throws -> String? {
        guard let raw = object[name] else { return nil }
        guard let value = raw as? String else { throw fail(name) }
        return try checkedString(value, name: name, minLength: minLength, maxLength: maxLength, pattern: pattern)
    }

    private func checkedString(
        _ value: String, name: String, minLength: Int, maxLength: Int, pattern: String?
    ) throws -> String {
        // JS string length is UTF-16 code units; match it exactly.
        guard value.utf16.count >= minLength, value.utf16.count <= maxLength else {
            throw fail(name)
        }
        if let pattern {
            let range = NSRange(value.startIndex..., in: value)
            guard let regex = try? NSRegularExpression(pattern: pattern),
                  regex.firstMatch(in: value, options: [], range: range)?.range == range
            else { throw fail(name) }
        }
        return value
    }

    func hex(_ name: String, chars: Int) throws -> String {
        let value = try string(name, minLength: chars, maxLength: chars)
        guard Hex.isLowerHex(value, chars: chars) else { throw fail(name) }
        return value
    }

    func optionalHex(_ name: String, minChars: Int, maxChars: Int) throws -> String? {
        guard let value = try optionalString(name, minLength: minChars, maxLength: maxChars)
        else { return nil }
        guard value.count % 2 == 0,
              value.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) })
        else { throw fail(name) }
        return value
    }

    func enumeration(_ name: String, values: [String]) throws -> String {
        let value = try string(name, minLength: 1, maxLength: 64)
        guard values.contains(value) else { throw fail(name) }
        return value
    }

    func optionalEnumeration(_ name: String, values: [String]) throws -> String? {
        guard let value = try optionalString(name, minLength: 1, maxLength: 64)
        else { return nil }
        guard values.contains(value) else { throw fail(name) }
        return value
    }

    func capabilities(_ name: String) throws -> [String] {
        guard let raw = object[name] as? [Any], raw.count <= 16 else {
            throw fail(name)
        }
        var seen = Set<String>()
        var values: [String] = []
        for item in raw {
            guard let value = item as? String else { throw fail(name) }
            _ = try checkedString(
                value, name: name, minLength: 1, maxLength: 32,
                pattern: "^[a-z][a-z0-9_]{0,31}$")
            guard seen.insert(value).inserted else { throw fail(name) }
            values.append(value)
        }
        return values
    }

    func mediaCaps(_ name: String) throws -> MediaCaps {
        guard let value = object[name] else { throw fail(name) }
        return try MediaCaps.decode(value: value, field: "\(typeName).\(name)")
    }

    func optionalMediaCaps(_ name: String) throws -> MediaCaps? {
        guard let value = object[name] else { return nil }
        return try MediaCaps.decode(value: value, field: "\(typeName).\(name)")
    }

    func versionList(_ name: String) throws -> [Int] {
        guard let raw = object[name] as? [Any], raw.count >= 1, raw.count <= 16 else {
            throw fail(name)
        }
        var values: [Int] = []
        for item in raw {
            let value = try checkedInt(item, name: name, min: 1, max: 255)
            if let last = values.last, value <= Int64(last) { throw fail(name) }
            values.append(Int(value))
        }
        return values
    }
}

/// Shared validators for values constructed locally (encode path), so
/// a struct built in Swift is held to the same rules as one decoded
/// from the wire. Each payload's `validate()` mirrors its codec.mjs
/// validator; `jsonData()` calls it before encoding.
enum PayloadValidation {
    static func check(_ condition: Bool, field: String) throws {
        if !condition { throw ProtocolCodecError.validation(field: field) }
    }

    static func string(
        _ value: String, field: String, minLength: Int, maxLength: Int, pattern: String? = nil
    ) throws {
        try check(
            value.utf16.count >= minLength && value.utf16.count <= maxLength, field: field)
        if let pattern {
            let range = NSRange(value.startIndex..., in: value)
            let regex = try? NSRegularExpression(pattern: pattern)
            try check(
                regex?.firstMatch(in: value, options: [], range: range)?.range == range,
                field: field)
        }
    }

    static func capabilities(_ values: [String], field: String) throws {
        try check(values.count <= 16, field: field)
        try check(Set(values).count == values.count, field: field)
        for value in values {
            try string(value, field: field, minLength: 1, maxLength: 32,
                       pattern: "^[a-z][a-z0-9_]{0,31}$")
        }
    }

    static func versionList(_ values: [Int], field: String) throws {
        try check(values.count >= 1 && values.count <= 16, field: field)
        for (index, value) in values.enumerated() {
            try check(value >= 1 && value <= 255, field: field)
            if index > 0 { try check(value > values[index - 1], field: field) }
        }
    }

    /// Negotiated sizes: a media chunk plus inner and sealed framing
    /// must fit the negotiated outer frame (codec.mjs
    /// checkNegotiatedChunkFits).
    static func negotiatedChunkFits(
        typeName: String, maxFrameBytes: Int, maxChunkBytes: Int
    ) throws {
        try check(maxFrameBytes >= 1024 && maxFrameBytes <= ProtocolConstants.maxFrameBytes,
                  field: "\(typeName).maxFrameBytes")
        try check(maxChunkBytes >= 256 && maxChunkBytes <= ProtocolConstants.maxChunkDataBytes,
                  field: "\(typeName).maxChunkBytes")
        let needed = maxChunkBytes + 8 + ProtocolConstants.frameOverheadBytes
            + ProtocolConstants.sealedFrameOverheadBytes
        try check(needed <= maxFrameBytes, field: "\(typeName).maxChunkBytes")
    }
}

let deviceIDPattern = "^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$"
let versionStringPattern = "^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-.+][A-Za-z0-9.-]+)?$"
let hardwareRevisionPattern = "^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$"

// MARK: - Handshake payloads (codec.mjs validators, field-for-field)

public struct HelloRequest: Sendable, Equatable {
    public var deviceID: String
    public var supportedVersions: [Int]
    public var capabilities: [String]
    public var firmwareVersion: String
    public var hardwareRevision: String
    /// Glasses producer media caps; required, never defaulted.
    public var mediaCaps: MediaCaps

    public init(
        deviceID: String, supportedVersions: [Int], capabilities: [String],
        firmwareVersion: String, hardwareRevision: String, mediaCaps: MediaCaps
    ) {
        self.deviceID = deviceID
        self.supportedVersions = supportedVersions
        self.capabilities = capabilities
        self.firmwareVersion = firmwareVersion
        self.hardwareRevision = hardwareRevision
        self.mediaCaps = mediaCaps
    }

    public func validate() throws {
        try PayloadValidation.string(
            deviceID, field: "hello_request.deviceId",
            minLength: 8, maxLength: 64, pattern: deviceIDPattern)
        try PayloadValidation.versionList(
            supportedVersions, field: "hello_request.supportedVersions")
        try PayloadValidation.capabilities(capabilities, field: "hello_request.capabilities")
        try PayloadValidation.string(
            firmwareVersion, field: "hello_request.firmwareVersion",
            minLength: 5, maxLength: 32, pattern: versionStringPattern)
        try PayloadValidation.string(
            hardwareRevision, field: "hello_request.hardwareRevision",
            minLength: 1, maxLength: 32, pattern: hardwareRevisionPattern)
        try mediaCaps.validate(fieldPrefix: "hello_request.mediaCaps")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("deviceId", .string(deviceID)),
            ("supportedVersions", .intArray(supportedVersions)),
            ("capabilities", .stringArray(capabilities)),
            ("firmwareVersion", .string(firmwareVersion)),
            ("hardwareRevision", .string(hardwareRevision)),
            ("mediaCaps", mediaCaps.orderedJSONValue()),
        ])
    }

    public static func decode(jsonData: Data) throws -> HelloRequest {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> HelloRequest {
        let fields = try PayloadFields(
            typeName: "hello_request", object: object,
            required: ["deviceId", "supportedVersions", "capabilities",
                       "firmwareVersion", "hardwareRevision", "mediaCaps"])
        let value = HelloRequest(
            deviceID: try fields.string(
                "deviceId", minLength: 8, maxLength: 64, pattern: deviceIDPattern),
            supportedVersions: try fields.versionList("supportedVersions"),
            capabilities: try fields.capabilities("capabilities"),
            firmwareVersion: try fields.string(
                "firmwareVersion", minLength: 5, maxLength: 32, pattern: versionStringPattern),
            hardwareRevision: try fields.string(
                "hardwareRevision", minLength: 1, maxLength: 32,
                pattern: hardwareRevisionPattern),
            mediaCaps: try fields.mediaCaps("mediaCaps"))
        try value.validate()
        return value
    }
}

public struct HelloResponse: Sendable, Equatable {
    public var selectedVersion: Int
    public var appVersion: String
    public var capabilities: [String]
    public var pairingRequired: Bool
    public var maxFrameBytes: Int
    public var maxChunkBytes: Int
    /// Phone consumer media caps; required, never defaulted.
    public var mediaCaps: MediaCaps

    public init(
        selectedVersion: Int, appVersion: String, capabilities: [String],
        pairingRequired: Bool, maxFrameBytes: Int, maxChunkBytes: Int,
        mediaCaps: MediaCaps
    ) {
        self.selectedVersion = selectedVersion
        self.appVersion = appVersion
        self.capabilities = capabilities
        self.pairingRequired = pairingRequired
        self.maxFrameBytes = maxFrameBytes
        self.maxChunkBytes = maxChunkBytes
        self.mediaCaps = mediaCaps
    }

    public func validate() throws {
        // Fail closed on downgrade: version 2 sessions only.
        try PayloadValidation.check(
            selectedVersion == Int(ProtocolConstants.protocolVersion),
            field: "hello_response.selectedVersion")
        try PayloadValidation.string(
            appVersion, field: "hello_response.appVersion",
            minLength: 5, maxLength: 32, pattern: versionStringPattern)
        try PayloadValidation.capabilities(capabilities, field: "hello_response.capabilities")
        try PayloadValidation.negotiatedChunkFits(
            typeName: "hello_response",
            maxFrameBytes: maxFrameBytes, maxChunkBytes: maxChunkBytes)
        try mediaCaps.validate(fieldPrefix: "hello_response.mediaCaps")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("selectedVersion", .int(Int64(selectedVersion))),
            ("appVersion", .string(appVersion)),
            ("capabilities", .stringArray(capabilities)),
            ("pairingRequired", .bool(pairingRequired)),
            ("maxFrameBytes", .int(Int64(maxFrameBytes))),
            ("maxChunkBytes", .int(Int64(maxChunkBytes))),
            ("mediaCaps", mediaCaps.orderedJSONValue()),
        ])
    }

    public static func decode(jsonData: Data) throws -> HelloResponse {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> HelloResponse {
        let fields = try PayloadFields(
            typeName: "hello_response", object: object,
            required: ["selectedVersion", "appVersion", "capabilities",
                       "pairingRequired", "maxFrameBytes", "maxChunkBytes",
                       "mediaCaps"])
        let value = HelloResponse(
            selectedVersion: Int(try fields.int("selectedVersion", min: 1, max: 255)),
            appVersion: try fields.string(
                "appVersion", minLength: 5, maxLength: 32, pattern: versionStringPattern),
            capabilities: try fields.capabilities("capabilities"),
            pairingRequired: try fields.bool("pairingRequired"),
            maxFrameBytes: Int(try fields.int(
                "maxFrameBytes", min: 1024, max: Int64(ProtocolConstants.maxFrameBytes))),
            maxChunkBytes: Int(try fields.int(
                "maxChunkBytes", min: 256, max: Int64(ProtocolConstants.maxChunkDataBytes))),
            mediaCaps: try fields.mediaCaps("mediaCaps"))
        try value.validate()
        return value
    }
}

public struct PairingRequest: Sendable, Equatable {
    public var deviceID: String
    /// Identity public key only; a private key or secret must never
    /// appear in this (or any) message.
    public var publicKeyHex: String
    public var fingerprintHex: String
    public var keyAlgorithm: String
    public var pairingMethod: String
    public var requestedCapabilities: [String]
    /// Must exactly equal hello_request mediaCaps for the attempt.
    public var mediaCaps: MediaCaps

    public init(
        deviceID: String, publicKeyHex: String, fingerprintHex: String,
        keyAlgorithm: String, pairingMethod: String,
        requestedCapabilities: [String], mediaCaps: MediaCaps
    ) {
        self.deviceID = deviceID
        self.publicKeyHex = publicKeyHex
        self.fingerprintHex = fingerprintHex
        self.keyAlgorithm = keyAlgorithm
        self.pairingMethod = pairingMethod
        self.requestedCapabilities = requestedCapabilities
        self.mediaCaps = mediaCaps
    }

    public func validate() throws {
        try PayloadValidation.string(
            deviceID, field: "pairing_request.deviceId",
            minLength: 8, maxLength: 64, pattern: deviceIDPattern)
        try PayloadValidation.check(
            publicKeyHex.count >= 64 && publicKeyHex.count <= 256
                && publicKeyHex.count % 2 == 0
                && publicKeyHex.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }),
            field: "pairing_request.publicKeyHex")
        try PayloadValidation.check(
            Hex.isLowerHex(fingerprintHex, chars: 64),
            field: "pairing_request.fingerprintHex")
        try PayloadValidation.check(
            ProtocolConstants.enums["keyAlgorithm"]?.contains(keyAlgorithm) == true,
            field: "pairing_request.keyAlgorithm")
        try PayloadValidation.check(
            ProtocolConstants.enums["pairingMethod"]?.contains(pairingMethod) == true,
            field: "pairing_request.pairingMethod")
        try PayloadValidation.capabilities(
            requestedCapabilities, field: "pairing_request.requestedCapabilities")
        try mediaCaps.validate(fieldPrefix: "pairing_request.mediaCaps")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("deviceId", .string(deviceID)),
            ("publicKeyHex", .string(publicKeyHex)),
            ("fingerprintHex", .string(fingerprintHex)),
            ("keyAlgorithm", .string(keyAlgorithm)),
            ("pairingMethod", .string(pairingMethod)),
            ("requestedCapabilities", .stringArray(requestedCapabilities)),
            ("mediaCaps", mediaCaps.orderedJSONValue()),
        ])
    }

    public static func decode(jsonData: Data) throws -> PairingRequest {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> PairingRequest {
        let fields = try PayloadFields(
            typeName: "pairing_request", object: object,
            required: ["deviceId", "publicKeyHex", "fingerprintHex", "keyAlgorithm",
                       "pairingMethod", "requestedCapabilities", "mediaCaps"])
        let value = PairingRequest(
            deviceID: try fields.string(
                "deviceId", minLength: 8, maxLength: 64, pattern: deviceIDPattern),
            publicKeyHex: try fields.optionalHex(
                "publicKeyHex", minChars: 64, maxChars: 256) ?? "",
            fingerprintHex: try fields.hex("fingerprintHex", chars: 64),
            keyAlgorithm: try fields.enumeration(
                "keyAlgorithm", values: ProtocolConstants.enums["keyAlgorithm"] ?? []),
            pairingMethod: try fields.enumeration(
                "pairingMethod", values: ProtocolConstants.enums["pairingMethod"] ?? []),
            requestedCapabilities: try fields.capabilities("requestedCapabilities"),
            mediaCaps: try fields.mediaCaps("mediaCaps"))
        try value.validate()
        return value
    }
}

public struct PairingResponse: Sendable, Equatable {
    public var accepted: Bool
    /// Assigned sessionId when accepted; 0 when rejected.
    public var sessionID: UInt32
    public var phonePublicKeyHex: String?
    public var phoneFingerprintHex: String?
    public var keyAlgorithm: String?
    public var reason: String?
    /// Phone caps: required when accepted (exactly the
    /// hello_response caps), forbidden when rejected.
    public var mediaCaps: MediaCaps?

    public init(
        accepted: Bool, sessionID: UInt32,
        phonePublicKeyHex: String? = nil, phoneFingerprintHex: String? = nil,
        keyAlgorithm: String? = nil, reason: String? = nil,
        mediaCaps: MediaCaps? = nil
    ) {
        self.accepted = accepted
        self.sessionID = sessionID
        self.phonePublicKeyHex = phonePublicKeyHex
        self.phoneFingerprintHex = phoneFingerprintHex
        self.keyAlgorithm = keyAlgorithm
        self.reason = reason
        self.mediaCaps = mediaCaps
    }

    public func validate() throws {
        if accepted {
            try PayloadValidation.check(sessionID != 0, field: "pairing_response.sessionId")
            guard let phonePublicKeyHex, let phoneFingerprintHex, let keyAlgorithm else {
                throw ProtocolCodecError.validation(field: "pairing_response.phonePublicKeyHex")
            }
            try PayloadValidation.check(
                phonePublicKeyHex.count >= 64 && phonePublicKeyHex.count <= 256
                    && phonePublicKeyHex.count % 2 == 0
                    && phonePublicKeyHex.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }),
                field: "pairing_response.phonePublicKeyHex")
            try PayloadValidation.check(
                Hex.isLowerHex(phoneFingerprintHex, chars: 64),
                field: "pairing_response.phoneFingerprintHex")
            try PayloadValidation.check(
                ProtocolConstants.enums["keyAlgorithm"]?.contains(keyAlgorithm) == true,
                field: "pairing_response.keyAlgorithm")
            try PayloadValidation.check(reason == nil, field: "pairing_response.reason")
            guard let mediaCaps else {
                throw ProtocolCodecError.validation(field: "pairing_response.mediaCaps")
            }
            try mediaCaps.validate(fieldPrefix: "pairing_response.mediaCaps")
        } else {
            try PayloadValidation.check(sessionID == 0, field: "pairing_response.sessionId")
            guard let reason else {
                throw ProtocolCodecError.validation(field: "pairing_response.reason")
            }
            try PayloadValidation.check(
                ProtocolConstants.enums["pairingRejectReason"]?.contains(reason) == true,
                field: "pairing_response.reason")
            try PayloadValidation.check(
                phonePublicKeyHex == nil && phoneFingerprintHex == nil && keyAlgorithm == nil,
                field: "pairing_response.phonePublicKeyHex")
            try PayloadValidation.check(
                mediaCaps == nil, field: "pairing_response.mediaCaps")
        }
    }

    public func jsonData() throws -> Data {
        try validate()
        var fields: [(String, OrderedJSON.Value)] = [
            ("accepted", .bool(accepted)),
            ("sessionId", .int(Int64(sessionID))),
        ]
        if let phonePublicKeyHex { fields.append(("phonePublicKeyHex", .string(phonePublicKeyHex))) }
        if let phoneFingerprintHex { fields.append(("phoneFingerprintHex", .string(phoneFingerprintHex))) }
        if let keyAlgorithm { fields.append(("keyAlgorithm", .string(keyAlgorithm))) }
        if let reason { fields.append(("reason", .string(reason))) }
        if let mediaCaps { fields.append(("mediaCaps", mediaCaps.orderedJSONValue())) }
        return OrderedJSON.object(fields)
    }

    public static func decode(jsonData: Data) throws -> PairingResponse {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> PairingResponse {
        let fields = try PayloadFields(
            typeName: "pairing_response", object: object,
            required: ["accepted", "sessionId"],
            optional: ["phonePublicKeyHex", "phoneFingerprintHex", "keyAlgorithm",
                       "reason", "mediaCaps"])
        let value = PairingResponse(
            accepted: try fields.bool("accepted"),
            sessionID: UInt32(try fields.int("sessionId", min: 0, max: Int64(UInt32.max))),
            phonePublicKeyHex: try fields.optionalHex(
                "phonePublicKeyHex", minChars: 64, maxChars: 256),
            phoneFingerprintHex: try fields.optionalString(
                "phoneFingerprintHex", minLength: 64, maxLength: 64),
            keyAlgorithm: try fields.optionalEnumeration(
                "keyAlgorithm", values: ProtocolConstants.enums["keyAlgorithm"] ?? []),
            reason: try fields.optionalEnumeration(
                "reason", values: ProtocolConstants.enums["pairingRejectReason"] ?? []),
            mediaCaps: try fields.optionalMediaCaps("mediaCaps"))
        try value.validate()
        return value
    }
}

/// Phone-to-glasses owner decision for one pairing attempt
/// (bootstrap v1, header sessionId 0). Build only after the owner
/// explicitly confirms or rejects the code comparison; the 8-digit
/// code itself is never sent. `attemptDigestHex` is SHA-256 over
/// `ProtocolConstants.pairingConfirmationDomain` || confirmed (0/1)
/// || sessionId (u32 BE) || expiresInMs (u32 BE) || glasses
/// fingerprint || phone fingerprint || glasses ephemeral || phone
/// ephemeral (see protocol/schema.json). Shape validation here does
/// not prove the digest or the attempt binding; the glasses verify
/// both and abort on duplicate/replay/wrong-attempt/expired input.
public struct PairingConfirmation: Sendable, Equatable {
    public var confirmed: Bool
    /// Attempt sessionId from pairing_response (header stays 0).
    public var sessionID: UInt32
    public var glassesFingerprintHex: String
    public var phoneFingerprintHex: String
    public var glassesEphemeralPublicKeyHex: String
    public var phoneEphemeralPublicKeyHex: String
    public var expiresInMs: Int
    public var attemptDigestHex: String

    public init(
        confirmed: Bool, sessionID: UInt32,
        glassesFingerprintHex: String, phoneFingerprintHex: String,
        glassesEphemeralPublicKeyHex: String,
        phoneEphemeralPublicKeyHex: String,
        expiresInMs: Int, attemptDigestHex: String
    ) {
        self.confirmed = confirmed
        self.sessionID = sessionID
        self.glassesFingerprintHex = glassesFingerprintHex
        self.phoneFingerprintHex = phoneFingerprintHex
        self.glassesEphemeralPublicKeyHex = glassesEphemeralPublicKeyHex
        self.phoneEphemeralPublicKeyHex = phoneEphemeralPublicKeyHex
        self.expiresInMs = expiresInMs
        self.attemptDigestHex = attemptDigestHex
    }

    public func validate() throws {
        try PayloadValidation.check(
            sessionID != 0, field: "pairing_confirmation.sessionId")
        try PayloadValidation.check(
            Hex.isLowerHex(glassesFingerprintHex, chars: 64),
            field: "pairing_confirmation.glassesFingerprintHex")
        try PayloadValidation.check(
            Hex.isLowerHex(phoneFingerprintHex, chars: 64),
            field: "pairing_confirmation.phoneFingerprintHex")
        try PayloadValidation.check(
            Hex.isLowerHex(glassesEphemeralPublicKeyHex, chars: 64),
            field: "pairing_confirmation.glassesEphemeralPublicKeyHex")
        try PayloadValidation.check(
            Hex.isLowerHex(phoneEphemeralPublicKeyHex, chars: 64),
            field: "pairing_confirmation.phoneEphemeralPublicKeyHex")
        try PayloadValidation.check(
            expiresInMs >= ProtocolConstants.pairingConfirmationMinExpiresInMs
                && expiresInMs
                    <= ProtocolConstants.pairingConfirmationMaxExpiresInMs,
            field: "pairing_confirmation.expiresInMs")
        try PayloadValidation.check(
            Hex.isLowerHex(attemptDigestHex, chars: 64),
            field: "pairing_confirmation.attemptDigestHex")
        try PayloadValidation.check(
            glassesFingerprintHex != phoneFingerprintHex,
            field: "pairing_confirmation.phoneFingerprintHex")
        try PayloadValidation.check(
            glassesEphemeralPublicKeyHex != phoneEphemeralPublicKeyHex,
            field: "pairing_confirmation.phoneEphemeralPublicKeyHex")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("confirmed", .bool(confirmed)),
            ("sessionId", .int(Int64(sessionID))),
            ("glassesFingerprintHex", .string(glassesFingerprintHex)),
            ("phoneFingerprintHex", .string(phoneFingerprintHex)),
            ("glassesEphemeralPublicKeyHex",
             .string(glassesEphemeralPublicKeyHex)),
            ("phoneEphemeralPublicKeyHex",
             .string(phoneEphemeralPublicKeyHex)),
            ("expiresInMs", .int(Int64(expiresInMs))),
            ("attemptDigestHex", .string(attemptDigestHex)),
        ])
    }

    public static func decode(jsonData: Data) throws -> PairingConfirmation {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> PairingConfirmation {
        let fields = try PayloadFields(
            typeName: "pairing_confirmation", object: object,
            required: ["confirmed", "sessionId", "glassesFingerprintHex",
                       "phoneFingerprintHex",
                       "glassesEphemeralPublicKeyHex",
                       "phoneEphemeralPublicKeyHex", "expiresInMs",
                       "attemptDigestHex"])
        let value = PairingConfirmation(
            confirmed: try fields.bool("confirmed"),
            sessionID: UInt32(try fields.int(
                "sessionId", min: 1, max: Int64(UInt32.max))),
            glassesFingerprintHex: try fields.hex(
                "glassesFingerprintHex", chars: 64),
            phoneFingerprintHex: try fields.hex(
                "phoneFingerprintHex", chars: 64),
            glassesEphemeralPublicKeyHex: try fields.hex(
                "glassesEphemeralPublicKeyHex", chars: 64),
            phoneEphemeralPublicKeyHex: try fields.hex(
                "phoneEphemeralPublicKeyHex", chars: 64),
            expiresInMs: Int(try fields.int(
                "expiresInMs",
                min: Int64(
                    ProtocolConstants.pairingConfirmationMinExpiresInMs),
                max: Int64(
                    ProtocolConstants.pairingConfirmationMaxExpiresInMs))),
            attemptDigestHex: try fields.hex("attemptDigestHex", chars: 64))
        try value.validate()
        return value
    }
}

/// Phone-to-glasses D3 repeat-code request (bootstrap v1, header
/// sessionId 0). Build only from the owner's explicit repeat tap
/// (see PhonePairingSender); `requestID` is the repeat ordinal
/// (1, then 2), rate/time bounded by the sender and re-checked by
/// the glasses. The glasses replay the digits on their private
/// speaker only — never the phone speaker — and the code itself
/// is never sent. `requestDigestHex` is SHA-256 over
/// `pairingRepeatRequestDomain` || sessionId || requestId ||
/// expiresInMs (u32 BE each) || glasses fingerprint || phone
/// fingerprint || glasses ephemeral || phone ephemeral.
public struct PairingRepeatRequest: Sendable, Equatable {
    public var sessionID: UInt32
    public var requestID: Int
    public var glassesFingerprintHex: String
    public var phoneFingerprintHex: String
    public var glassesEphemeralPublicKeyHex: String
    public var phoneEphemeralPublicKeyHex: String
    public var expiresInMs: Int
    public var requestDigestHex: String

    public init(
        sessionID: UInt32, requestID: Int,
        glassesFingerprintHex: String, phoneFingerprintHex: String,
        glassesEphemeralPublicKeyHex: String,
        phoneEphemeralPublicKeyHex: String,
        expiresInMs: Int, requestDigestHex: String
    ) {
        self.sessionID = sessionID
        self.requestID = requestID
        self.glassesFingerprintHex = glassesFingerprintHex
        self.phoneFingerprintHex = phoneFingerprintHex
        self.glassesEphemeralPublicKeyHex = glassesEphemeralPublicKeyHex
        self.phoneEphemeralPublicKeyHex = phoneEphemeralPublicKeyHex
        self.expiresInMs = expiresInMs
        self.requestDigestHex = requestDigestHex
    }

    public func validate() throws {
        try PayloadValidation.check(
            sessionID != 0, field: "pairing_repeat_request.sessionId")
        try PayloadValidation.check(
            requestID >= 1
                && requestID
                    <= ProtocolConstants.pairingRepeatMaxRequestsPerAttempt,
            field: "pairing_repeat_request.requestId")
        try PayloadValidation.check(
            Hex.isLowerHex(glassesFingerprintHex, chars: 64),
            field: "pairing_repeat_request.glassesFingerprintHex")
        try PayloadValidation.check(
            Hex.isLowerHex(phoneFingerprintHex, chars: 64),
            field: "pairing_repeat_request.phoneFingerprintHex")
        try PayloadValidation.check(
            Hex.isLowerHex(glassesEphemeralPublicKeyHex, chars: 64),
            field: "pairing_repeat_request.glassesEphemeralPublicKeyHex")
        try PayloadValidation.check(
            Hex.isLowerHex(phoneEphemeralPublicKeyHex, chars: 64),
            field: "pairing_repeat_request.phoneEphemeralPublicKeyHex")
        try PayloadValidation.check(
            expiresInMs >= ProtocolConstants.pairingRepeatMinExpiresInMs
                && expiresInMs
                    <= ProtocolConstants.pairingRepeatMaxExpiresInMs,
            field: "pairing_repeat_request.expiresInMs")
        try PayloadValidation.check(
            Hex.isLowerHex(requestDigestHex, chars: 64),
            field: "pairing_repeat_request.requestDigestHex")
        try PayloadValidation.check(
            glassesFingerprintHex != phoneFingerprintHex,
            field: "pairing_repeat_request.phoneFingerprintHex")
        try PayloadValidation.check(
            glassesEphemeralPublicKeyHex != phoneEphemeralPublicKeyHex,
            field: "pairing_repeat_request.phoneEphemeralPublicKeyHex")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("sessionId", .int(Int64(sessionID))),
            ("requestId", .int(Int64(requestID))),
            ("glassesFingerprintHex", .string(glassesFingerprintHex)),
            ("phoneFingerprintHex", .string(phoneFingerprintHex)),
            ("glassesEphemeralPublicKeyHex",
             .string(glassesEphemeralPublicKeyHex)),
            ("phoneEphemeralPublicKeyHex",
             .string(phoneEphemeralPublicKeyHex)),
            ("expiresInMs", .int(Int64(expiresInMs))),
            ("requestDigestHex", .string(requestDigestHex)),
        ])
    }

    public static func decode(jsonData: Data) throws -> PairingRepeatRequest {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> PairingRepeatRequest {
        let fields = try PayloadFields(
            typeName: "pairing_repeat_request", object: object,
            required: ["sessionId", "requestId", "glassesFingerprintHex",
                       "phoneFingerprintHex",
                       "glassesEphemeralPublicKeyHex",
                       "phoneEphemeralPublicKeyHex", "expiresInMs",
                       "requestDigestHex"])
        let value = PairingRepeatRequest(
            sessionID: UInt32(try fields.int(
                "sessionId", min: 1, max: Int64(UInt32.max))),
            requestID: Int(try fields.int(
                "requestId", min: 1,
                max: Int64(
                    ProtocolConstants.pairingRepeatMaxRequestsPerAttempt))),
            glassesFingerprintHex: try fields.hex(
                "glassesFingerprintHex", chars: 64),
            phoneFingerprintHex: try fields.hex(
                "phoneFingerprintHex", chars: 64),
            glassesEphemeralPublicKeyHex: try fields.hex(
                "glassesEphemeralPublicKeyHex", chars: 64),
            phoneEphemeralPublicKeyHex: try fields.hex(
                "phoneEphemeralPublicKeyHex", chars: 64),
            expiresInMs: Int(try fields.int(
                "expiresInMs",
                min: Int64(ProtocolConstants.pairingRepeatMinExpiresInMs),
                max: Int64(ProtocolConstants.pairingRepeatMaxExpiresInMs))),
            requestDigestHex: try fields.hex("requestDigestHex", chars: 64))
        try value.validate()
        return value
    }
}

public struct AuthChallengePayload: Sendable, Equatable {
    public var challengeID: UInt32
    public var nonceHex: String
    public var expiresInMs: Int
    public var keyAlgorithm: String
    public var ephemeralPublicKeyHex: String
    public var ephemeralKeyAlgorithm: String

    public init(
        challengeID: UInt32, nonceHex: String, expiresInMs: Int,
        keyAlgorithm: String, ephemeralPublicKeyHex: String, ephemeralKeyAlgorithm: String
    ) {
        self.challengeID = challengeID
        self.nonceHex = nonceHex
        self.expiresInMs = expiresInMs
        self.keyAlgorithm = keyAlgorithm
        self.ephemeralPublicKeyHex = ephemeralPublicKeyHex
        self.ephemeralKeyAlgorithm = ephemeralKeyAlgorithm
    }

    public func validate() throws {
        try PayloadValidation.check(challengeID != 0, field: "auth_challenge.challengeId")
        try PayloadValidation.check(
            Hex.isLowerHex(nonceHex, chars: 64), field: "auth_challenge.nonceHex")
        try PayloadValidation.check(
            expiresInMs >= 1000 && expiresInMs <= 60000,
            field: "auth_challenge.expiresInMs")
        // Version 2 auth is exactly Ed25519 identity + X25519
        // ephemeral; anything else fails closed, never negotiated.
        try PayloadValidation.check(
            keyAlgorithm == ProtocolConstants.Session.keyAlgorithm,
            field: "auth_challenge.keyAlgorithm")
        try PayloadValidation.check(
            Hex.isLowerHex(ephemeralPublicKeyHex, chars: 64),
            field: "auth_challenge.ephemeralPublicKeyHex")
        try PayloadValidation.check(
            ephemeralKeyAlgorithm == ProtocolConstants.Session.ephemeralKeyAlgorithm,
            field: "auth_challenge.ephemeralKeyAlgorithm")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("challengeId", .int(Int64(challengeID))),
            ("nonceHex", .string(nonceHex)),
            ("expiresInMs", .int(Int64(expiresInMs))),
            ("keyAlgorithm", .string(keyAlgorithm)),
            ("ephemeralPublicKeyHex", .string(ephemeralPublicKeyHex)),
            ("ephemeralKeyAlgorithm", .string(ephemeralKeyAlgorithm)),
        ])
    }

    public static func decode(jsonData: Data) throws -> AuthChallengePayload {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> AuthChallengePayload {
        let fields = try PayloadFields(
            typeName: "auth_challenge", object: object,
            required: ["challengeId", "nonceHex", "expiresInMs", "keyAlgorithm",
                       "ephemeralPublicKeyHex", "ephemeralKeyAlgorithm"])
        let value = AuthChallengePayload(
            challengeID: UInt32(try fields.int(
                "challengeId", min: 1, max: Int64(UInt32.max))),
            nonceHex: try fields.hex("nonceHex", chars: 64),
            expiresInMs: Int(try fields.int("expiresInMs", min: 1000, max: 60000)),
            keyAlgorithm: try fields.string("keyAlgorithm", minLength: 1, maxLength: 64),
            ephemeralPublicKeyHex: try fields.hex("ephemeralPublicKeyHex", chars: 64),
            ephemeralKeyAlgorithm: try fields.enumeration(
                "ephemeralKeyAlgorithm",
                values: ProtocolConstants.enums["ephemeralKeyAlgorithm"] ?? []))
        try value.validate()
        return value
    }
}

public struct AuthResponsePayload: Sendable, Equatable {
    public var challengeID: UInt32
    public var signatureHex: String
    public var keyAlgorithm: String
    public var ephemeralPublicKeyHex: String
    public var ephemeralKeyAlgorithm: String

    public init(
        challengeID: UInt32, signatureHex: String, keyAlgorithm: String,
        ephemeralPublicKeyHex: String, ephemeralKeyAlgorithm: String
    ) {
        self.challengeID = challengeID
        self.signatureHex = signatureHex
        self.keyAlgorithm = keyAlgorithm
        self.ephemeralPublicKeyHex = ephemeralPublicKeyHex
        self.ephemeralKeyAlgorithm = ephemeralKeyAlgorithm
    }

    public func validate() throws {
        try PayloadValidation.check(challengeID != 0, field: "auth_response.challengeId")
        try PayloadValidation.check(
            Hex.isLowerHex(signatureHex, chars: 128), field: "auth_response.signatureHex")
        try PayloadValidation.check(
            keyAlgorithm == ProtocolConstants.Session.keyAlgorithm,
            field: "auth_response.keyAlgorithm")
        try PayloadValidation.check(
            Hex.isLowerHex(ephemeralPublicKeyHex, chars: 64),
            field: "auth_response.ephemeralPublicKeyHex")
        try PayloadValidation.check(
            ephemeralKeyAlgorithm == ProtocolConstants.Session.ephemeralKeyAlgorithm,
            field: "auth_response.ephemeralKeyAlgorithm")
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("challengeId", .int(Int64(challengeID))),
            ("signatureHex", .string(signatureHex)),
            ("keyAlgorithm", .string(keyAlgorithm)),
            ("ephemeralPublicKeyHex", .string(ephemeralPublicKeyHex)),
            ("ephemeralKeyAlgorithm", .string(ephemeralKeyAlgorithm)),
        ])
    }

    public static func decode(jsonData: Data) throws -> AuthResponsePayload {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> AuthResponsePayload {
        let fields = try PayloadFields(
            typeName: "auth_response", object: object,
            required: ["challengeId", "signatureHex", "keyAlgorithm",
                       "ephemeralPublicKeyHex", "ephemeralKeyAlgorithm"])
        let value = AuthResponsePayload(
            challengeID: UInt32(try fields.int(
                "challengeId", min: 1, max: Int64(UInt32.max))),
            signatureHex: try fields.hex("signatureHex", chars: 128),
            keyAlgorithm: try fields.string("keyAlgorithm", minLength: 1, maxLength: 64),
            ephemeralPublicKeyHex: try fields.hex("ephemeralPublicKeyHex", chars: 64),
            ephemeralKeyAlgorithm: try fields.enumeration(
                "ephemeralKeyAlgorithm",
                values: ProtocolConstants.enums["ephemeralKeyAlgorithm"] ?? []))
        try value.validate()
        return value
    }
}

public struct SessionReadyPayload: Sendable, Equatable {
    public var heartbeatIntervalMs: Int
    public var maxFrameBytes: Int
    public var maxChunkBytes: Int
    public var authMethod: String

    public init(
        heartbeatIntervalMs: Int, maxFrameBytes: Int, maxChunkBytes: Int, authMethod: String
    ) {
        self.heartbeatIntervalMs = heartbeatIntervalMs
        self.maxFrameBytes = maxFrameBytes
        self.maxChunkBytes = maxChunkBytes
        self.authMethod = authMethod
    }

    public func validate() throws {
        try PayloadValidation.check(
            heartbeatIntervalMs >= 1000 && heartbeatIntervalMs <= 60000,
            field: "session_ready.heartbeatIntervalMs")
        // Retired v1 authMethod values stay reserved; v2 must carry
        // signed_ephemeral_x25519.
        try PayloadValidation.check(
            authMethod == "signed_ephemeral_x25519", field: "session_ready.authMethod")
        try PayloadValidation.negotiatedChunkFits(
            typeName: "session_ready",
            maxFrameBytes: maxFrameBytes, maxChunkBytes: maxChunkBytes)
    }

    public func jsonData() throws -> Data {
        try validate()
        return OrderedJSON.object([
            ("heartbeatIntervalMs", .int(Int64(heartbeatIntervalMs))),
            ("maxFrameBytes", .int(Int64(maxFrameBytes))),
            ("maxChunkBytes", .int(Int64(maxChunkBytes))),
            ("authMethod", .string(authMethod)),
        ])
    }

    public static func decode(jsonData: Data) throws -> SessionReadyPayload {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> SessionReadyPayload {
        let fields = try PayloadFields(
            typeName: "session_ready", object: object,
            required: ["heartbeatIntervalMs", "maxFrameBytes", "maxChunkBytes", "authMethod"])
        let value = SessionReadyPayload(
            heartbeatIntervalMs: Int(try fields.int(
                "heartbeatIntervalMs", min: 1000, max: 60000)),
            maxFrameBytes: Int(try fields.int(
                "maxFrameBytes", min: 1024, max: Int64(ProtocolConstants.maxFrameBytes))),
            maxChunkBytes: Int(try fields.int(
                "maxChunkBytes", min: 256, max: Int64(ProtocolConstants.maxChunkDataBytes))),
            authMethod: try fields.string("authMethod", minLength: 1, maxLength: 64))
        try value.validate()
        return value
    }
}

public struct ProtocolErrorPayload: Sendable, Equatable {
    public var code: String
    /// Diagnostics only: bounded, no control characters, and never
    /// personal data or secrets.
    public var message: String
    public var retryable: Bool
    public var relatedSequence: UInt32?

    public init(code: String, message: String, retryable: Bool, relatedSequence: UInt32? = nil) {
        self.code = code
        self.message = message
        self.retryable = retryable
        self.relatedSequence = relatedSequence
    }

    public func validate() throws {
        try PayloadValidation.check(
            ProtocolConstants.enums["errorCode"]?.contains(code) == true,
            field: "error.code")
        try PayloadValidation.string(
            message, field: "error.message", minLength: 1, maxLength: 256)
        try PayloadValidation.check(
            !message.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }),
            field: "error.message")
        if let relatedSequence {
            try PayloadValidation.check(
                relatedSequence != 0, field: "error.relatedSequence")
        }
    }

    public func jsonData() throws -> Data {
        try validate()
        var fields: [(String, OrderedJSON.Value)] = [
            ("code", .string(code)),
            ("message", .string(message)),
            ("retryable", .bool(retryable)),
        ]
        if let relatedSequence {
            fields.append(("relatedSequence", .int(Int64(relatedSequence))))
        }
        return OrderedJSON.object(fields)
    }

    public static func decode(jsonData: Data) throws -> ProtocolErrorPayload {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> ProtocolErrorPayload {
        let fields = try PayloadFields(
            typeName: "error", object: object,
            required: ["code", "message", "retryable"], optional: ["relatedSequence"])
        let value = ProtocolErrorPayload(
            code: try fields.enumeration(
                "code", values: ProtocolConstants.enums["errorCode"] ?? []),
            message: try fields.string("message", minLength: 1, maxLength: 256),
            retryable: try fields.bool("retryable"),
            relatedSequence: try fields.optionalInt(
                "relatedSequence", min: 1, max: Int64(UInt32.max)).map(UInt32.init))
        try value.validate()
        return value
    }
}

public struct DisconnectPayload: Sendable, Equatable {
    public var reason: String
    public var willReconnect: Bool
    public var retryAfterMs: Int?

    public init(reason: String, willReconnect: Bool, retryAfterMs: Int? = nil) {
        self.reason = reason
        self.willReconnect = willReconnect
        self.retryAfterMs = retryAfterMs
    }

    public func validate() throws {
        try PayloadValidation.check(
            ProtocolConstants.enums["disconnectReason"]?.contains(reason) == true,
            field: "disconnect.reason")
        if let retryAfterMs {
            try PayloadValidation.check(
                retryAfterMs >= 0 && retryAfterMs <= 3_600_000,
                field: "disconnect.retryAfterMs")
            try PayloadValidation.check(willReconnect, field: "disconnect.retryAfterMs")
        }
    }

    public func jsonData() throws -> Data {
        try validate()
        var fields: [(String, OrderedJSON.Value)] = [
            ("reason", .string(reason)),
            ("willReconnect", .bool(willReconnect)),
        ]
        if let retryAfterMs {
            fields.append(("retryAfterMs", .int(Int64(retryAfterMs))))
        }
        return OrderedJSON.object(fields)
    }

    public static func decode(jsonData: Data) throws -> DisconnectPayload {
        try decode(object: parseJSONObject(jsonData))
    }

    static func decode(object: [String: Any]) throws -> DisconnectPayload {
        let fields = try PayloadFields(
            typeName: "disconnect", object: object,
            required: ["reason", "willReconnect"], optional: ["retryAfterMs"])
        let value = DisconnectPayload(
            reason: try fields.enumeration(
                "reason", values: ProtocolConstants.enums["disconnectReason"] ?? []),
            willReconnect: try fields.bool("willReconnect"),
            retryAfterMs: try fields.optionalInt(
                "retryAfterMs", min: 0, max: 3_600_000).map(Int.init))
        try value.validate()
        return value
    }
}
