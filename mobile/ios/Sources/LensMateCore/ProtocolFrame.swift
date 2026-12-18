import Foundation

/// Minimal frame-header parsing so the shared protocol test vectors are
/// executable on iOS. This alone is NOT the full codec: use
/// `ProtocolCodec.decodeFrame` (version-in-context, session/sequence
/// and flag rules, handshake payload validation) and `SequenceWindow`
/// before trusting any frame from a radio, and the session layer in
/// LensMateSecurity for authentication. A parsed header by itself is
/// unvalidated wire data; reassembly and non-handshake payload
/// validators are still not ported.
public enum ProtocolFrameError: Error, Sendable, Equatable {
    case frameTooLarge
    case truncated
    case trailingBytes
    case badMagic
    case unsupportedVersion(UInt8)
    case unknownType(UInt8)
    case unknownFlags(UInt8)
    case reservedNonZero
    case crcMismatch
}

public struct ProtocolFrameHeader: Sendable, Equatable {
    public let version: UInt8
    public let typeCode: UInt8
    public let typeName: String
    public let flags: ProtocolConstants.Flags
    public let sessionID: UInt32
    public let sequence: UInt32
    public let payloadLength: Int

    /// Parse and CRC-check exactly one complete frame, mirroring the
    /// header rules of `decodeFrame` in `protocol/src/codec.mjs`
    /// (big-endian fields, reserved byte zero, unknown flag bits and
    /// unknown type codes rejected, no silent truncation or padding).
    /// Returns the header and the still-unvalidated payload bytes.
    public static func parse(_ frame: Data) throws -> (header: ProtocolFrameHeader, payload: Data) {
        let bytes = [UInt8](frame)
        if bytes.count > ProtocolConstants.maxFrameBytes {
            throw ProtocolFrameError.frameTooLarge
        }
        if bytes.count < ProtocolConstants.frameOverheadBytes + 1 {
            throw ProtocolFrameError.truncated
        }
        func uint16BE(at offset: Int) -> UInt16 {
            (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
        }
        func uint32BE(at offset: Int) -> UInt32 {
            (UInt32(bytes[offset]) << 24)
                | (UInt32(bytes[offset + 1]) << 16)
                | (UInt32(bytes[offset + 2]) << 8)
                | UInt32(bytes[offset + 3])
        }
        guard uint16BE(at: 0) == ProtocolConstants.magic else {
            throw ProtocolFrameError.badMagic
        }
        let version = bytes[2]
        guard ProtocolConstants.supportedProtocolVersions.contains(version) else {
            throw ProtocolFrameError.unsupportedVersion(version)
        }
        let typeCode = bytes[3]
        guard let typeName = ProtocolConstants.typeNames[typeCode] else {
            throw ProtocolFrameError.unknownType(typeCode)
        }
        let rawFlags = bytes[4]
        guard rawFlags & ~ProtocolConstants.Flags.knownMask == 0 else {
            throw ProtocolFrameError.unknownFlags(rawFlags)
        }
        guard bytes[5] == 0 else {
            throw ProtocolFrameError.reservedNonZero
        }
        let payloadLength = Int(uint32BE(at: 14))
        let expectedLength = ProtocolConstants.frameOverheadBytes + payloadLength
        if expectedLength > ProtocolConstants.maxFrameBytes {
            throw ProtocolFrameError.frameTooLarge
        }
        if bytes.count < expectedLength {
            throw ProtocolFrameError.truncated
        }
        if bytes.count > expectedLength {
            throw ProtocolFrameError.trailingBytes
        }
        let expectedCRC = uint32BE(at: bytes.count - ProtocolConstants.crcBytes)
        let actualCRC = crc32(Array(bytes.dropLast(ProtocolConstants.crcBytes)))
        guard actualCRC == expectedCRC else {
            throw ProtocolFrameError.crcMismatch
        }
        let header = ProtocolFrameHeader(
            version: version,
            typeCode: typeCode,
            typeName: typeName,
            flags: ProtocolConstants.Flags(rawValue: rawFlags),
            sessionID: uint32BE(at: 6),
            sequence: uint32BE(at: 10),
            payloadLength: payloadLength
        )
        let payloadStart = ProtocolConstants.headerBytes
        let payload = Data(bytes[payloadStart..<(payloadStart + payloadLength)])
        return (header, payload)
    }
}

/// CRC-32 (IEEE, reflected) as used by the wire format; mirrors
/// `crc32` in `protocol/src/codec.mjs`. Integrity check only — it is
/// not authentication and must never be described as such.
public func crc32(_ bytes: [UInt8]) -> UInt32 {
    var crc: UInt32 = 0xFFFF_FFFF
    for byte in bytes {
        crc ^= UInt32(byte)
        for _ in 0..<8 {
            crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB8_8320 : crc >> 1
        }
    }
    return crc ^ 0xFFFF_FFFF
}
