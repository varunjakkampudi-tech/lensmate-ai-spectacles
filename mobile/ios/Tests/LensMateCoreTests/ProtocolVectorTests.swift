import XCTest
@testable import LensMateCore

/// Pins the Swift protocol mirror against the shared vectors fixture,
/// which mirrors `protocol/constants.json`, `protocol/src/codec.mjs`,
/// and `protocol/src/session.mjs`. If this test fails after a protocol
/// change, regenerate the fixture from the protocol sources and update
/// `ProtocolConstants` — never edit the fixture hex by hand.
final class ProtocolVectorTests: XCTestCase {
    private struct Fixture: Decodable {
        struct Codec: Decodable {
            struct Limits: Decodable {
                let maxChunkDataBytes: Int
                let maxChunksPerTransfer: Int
                let maxControlPayloadBytes: Int
                let maxDurationMs: Int
                let maxFrameBytes: Int
                let maxMediaBytes: Int
                let maxMediaBytesByKind: [String: Int]
                let maxResumeBitmapBytes: Int
                let maxSealedPlaintextBytes: Int
                let minSealedPlaintextBytes: Int
                let sealedFrameOverheadBytes: Int
            }
            struct Flags: Decodable {
                let ackRequested: Int
                let retransmit: Int
            }
            let protocolVersion: Int
            let bootstrapProtocolVersion: Int
            let supportedProtocolVersions: [Int]
            let magic: String
            let magicBytes: [Int]
            let headerBytes: Int
            let crcBytes: Int
            let frameOverheadBytes: Int
            let flags: Flags
            let limits: Limits
            let messageTypes: [String: Int]
            let binaryPayloadTypes: [String]
            let bootstrapTypes: [String]
            let authTypes: [String]
            let preSessionTypes: [String]
            let sealedInnerTypes: [String]
            let enums: [String: [String]]
            struct PairingRepeatRequest: Decodable {
                let domain: String
                let digestBytes: Int
                let minExpiresInMs: Int
                let maxExpiresInMs: Int
                let maxRequestsPerAttempt: Int
                let minIntervalMs: Int
            }
            let pairingRepeatRequest: PairingRepeatRequest
            struct MediaCaps: Decodable {
                let version: Int
                let kinds: [String]
                let codecs: [String: [String]]
                let maxOffersPerKind: Int
                let audioSampleRateHz: Int
                let audioChannels: Int
                let pcmBitsPerSample: Int
                let opusBitratesBps: [Int]
            }
            let mediaCaps: MediaCaps
        }
        struct Session: Decodable {
            let sessionCryptoVersion: Int
            let keyAlgorithm: String
            let ephemeralKeyAlgorithm: String
            let aeadAlgorithm: String
            let authDomain: String
            let pairingCodeDomain: String
            let sessionAadDomain: String
            let hkdfInfoPrefix: String
            let identityPublicKeyBytes: Int
            let signatureBytes: Int
            let authNonceBytes: Int
            let fingerprintBytes: Int
            let ephemeralPublicKeyBytes: Int
            let sessionKeyBytes: Int
            let gcmNonceBytes: Int
            let gcmTagBytes: Int
            let pairingCodeDigits: Int
            let roles: [String]
            let directions: [String]
            let directionCodes: [String: Int]
            let maxSealedPlaintextBytes: Int
            let maxSessionFramesPerDirection: Int
        }
        struct Frame: Decodable {
            let name: String
            let type: String
            let typeCode: Int
            let sessionId: UInt32
            let sequence: UInt32
            let flags: Int
            let payloadJSON: String?
            let mediaDataHex: String?
            let transferId: UInt32?
            let chunkIndex: UInt32?
            let frameHex: String
            let crc32Hex: String
        }
        let codec: Codec
        let session: Session
        let frames: [Frame]
    }

    private func loadFixture() throws -> Fixture {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: "protocol-vectors", withExtension: "json")
                ?? Bundle.module.url(
                    forResource: "protocol-vectors",
                    withExtension: "json",
                    subdirectory: "Resources"
                ),
            "protocol-vectors.json missing from test bundle"
        )
        return try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    }

    private func data(fromHex hex: String) throws -> Data {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            let byte = try XCTUnwrap(UInt8(hex[index..<next], radix: 16))
            bytes.append(byte)
            index = next
        }
        return Data(bytes)
    }

    func testCodecConstantsMatchFixture() throws {
        let codec = try loadFixture().codec
        XCTAssertEqual(Int(ProtocolConstants.protocolVersion), codec.protocolVersion)
        XCTAssertEqual(Int(ProtocolConstants.bootstrapProtocolVersion), codec.bootstrapProtocolVersion)
        XCTAssertEqual(ProtocolConstants.supportedProtocolVersions.map(Int.init), codec.supportedProtocolVersions)
        XCTAssertEqual(codec.magic, "0x4C4D")
        XCTAssertEqual(ProtocolConstants.magic, 0x4C4D)
        XCTAssertEqual(ProtocolConstants.magicBytes.map(Int.init), codec.magicBytes)
        XCTAssertEqual(ProtocolConstants.headerBytes, codec.headerBytes)
        XCTAssertEqual(ProtocolConstants.crcBytes, codec.crcBytes)
        XCTAssertEqual(ProtocolConstants.frameOverheadBytes, codec.frameOverheadBytes)
        XCTAssertEqual(Int(ProtocolConstants.Flags.ackRequested.rawValue), codec.flags.ackRequested)
        XCTAssertEqual(Int(ProtocolConstants.Flags.retransmit.rawValue), codec.flags.retransmit)
        XCTAssertEqual(ProtocolConstants.maxFrameBytes, codec.limits.maxFrameBytes)
        XCTAssertEqual(ProtocolConstants.maxControlPayloadBytes, codec.limits.maxControlPayloadBytes)
        XCTAssertEqual(ProtocolConstants.maxChunkDataBytes, codec.limits.maxChunkDataBytes)
        XCTAssertEqual(ProtocolConstants.maxChunksPerTransfer, codec.limits.maxChunksPerTransfer)
        XCTAssertEqual(ProtocolConstants.maxMediaBytes, codec.limits.maxMediaBytes)
        XCTAssertEqual(ProtocolConstants.maxMediaBytesByKind, codec.limits.maxMediaBytesByKind)
        XCTAssertEqual(ProtocolConstants.maxDurationMs, codec.limits.maxDurationMs)
        XCTAssertEqual(ProtocolConstants.maxResumeBitmapBytes, codec.limits.maxResumeBitmapBytes)
        XCTAssertEqual(ProtocolConstants.maxSealedPlaintextBytes, codec.limits.maxSealedPlaintextBytes)
        XCTAssertEqual(ProtocolConstants.minSealedPlaintextBytes, codec.limits.minSealedPlaintextBytes)
        XCTAssertEqual(ProtocolConstants.sealedFrameOverheadBytes, codec.limits.sealedFrameOverheadBytes)
        XCTAssertEqual(
            ProtocolConstants.messageTypes.mapValues(Int.init),
            codec.messageTypes
        )
        XCTAssertEqual(ProtocolConstants.binaryPayloadTypes, codec.binaryPayloadTypes)
        XCTAssertEqual(ProtocolConstants.bootstrapTypes, codec.bootstrapTypes)
        XCTAssertEqual(ProtocolConstants.authTypes, codec.authTypes)
        XCTAssertEqual(ProtocolConstants.preSessionTypes, codec.preSessionTypes)
        XCTAssertEqual(ProtocolConstants.sealedInnerTypes, codec.sealedInnerTypes)
        XCTAssertEqual(ProtocolConstants.enums, codec.enums)
        XCTAssertEqual(
            ProtocolConstants.pairingRepeatRequestDomain,
            codec.pairingRepeatRequest.domain)
        XCTAssertEqual(
            ProtocolConstants.pairingRepeatRequestDigestBytes,
            codec.pairingRepeatRequest.digestBytes)
        XCTAssertEqual(
            ProtocolConstants.pairingRepeatMinExpiresInMs,
            codec.pairingRepeatRequest.minExpiresInMs)
        XCTAssertEqual(
            ProtocolConstants.pairingRepeatMaxExpiresInMs,
            codec.pairingRepeatRequest.maxExpiresInMs)
        XCTAssertEqual(
            ProtocolConstants.pairingRepeatMaxRequestsPerAttempt,
            codec.pairingRepeatRequest.maxRequestsPerAttempt)
        XCTAssertEqual(
            ProtocolConstants.pairingRepeatMinIntervalMs,
            codec.pairingRepeatRequest.minIntervalMs)
        XCTAssertEqual(ProtocolConstants.mediaCapsVersion, codec.mediaCaps.version)
        XCTAssertEqual(ProtocolConstants.mediaCapsKinds, codec.mediaCaps.kinds)
        XCTAssertEqual(ProtocolConstants.mediaCapsCodecs, codec.mediaCaps.codecs)
        XCTAssertEqual(
            ProtocolConstants.mediaCapsMaxOffersPerKind,
            codec.mediaCaps.maxOffersPerKind)
        XCTAssertEqual(
            ProtocolConstants.mediaCapsAudioSampleRateHz,
            codec.mediaCaps.audioSampleRateHz)
        XCTAssertEqual(
            ProtocolConstants.mediaCapsAudioChannels,
            codec.mediaCaps.audioChannels)
        XCTAssertEqual(
            ProtocolConstants.mediaCapsPcmBitsPerSample,
            codec.mediaCaps.pcmBitsPerSample)
        XCTAssertEqual(
            ProtocolConstants.mediaCapsOpusBitratesBps,
            codec.mediaCaps.opusBitratesBps)
    }

    func testSessionConstantsMatchFixture() throws {
        let session = try loadFixture().session
        XCTAssertEqual(ProtocolConstants.Session.sessionCryptoVersion, session.sessionCryptoVersion)
        XCTAssertEqual(ProtocolConstants.Session.keyAlgorithm, session.keyAlgorithm)
        XCTAssertEqual(ProtocolConstants.Session.ephemeralKeyAlgorithm, session.ephemeralKeyAlgorithm)
        XCTAssertEqual(ProtocolConstants.Session.aeadAlgorithm, session.aeadAlgorithm)
        XCTAssertEqual(ProtocolConstants.Session.authDomain, session.authDomain)
        XCTAssertEqual(ProtocolConstants.Session.pairingCodeDomain, session.pairingCodeDomain)
        XCTAssertEqual(ProtocolConstants.Session.sessionAadDomain, session.sessionAadDomain)
        XCTAssertEqual(ProtocolConstants.Session.hkdfInfoPrefix, session.hkdfInfoPrefix)
        XCTAssertEqual(ProtocolConstants.Session.identityPublicKeyBytes, session.identityPublicKeyBytes)
        XCTAssertEqual(ProtocolConstants.Session.signatureBytes, session.signatureBytes)
        XCTAssertEqual(ProtocolConstants.Session.authNonceBytes, session.authNonceBytes)
        XCTAssertEqual(ProtocolConstants.Session.fingerprintBytes, session.fingerprintBytes)
        XCTAssertEqual(ProtocolConstants.Session.ephemeralPublicKeyBytes, session.ephemeralPublicKeyBytes)
        XCTAssertEqual(ProtocolConstants.Session.sessionKeyBytes, session.sessionKeyBytes)
        XCTAssertEqual(ProtocolConstants.Session.gcmNonceBytes, session.gcmNonceBytes)
        XCTAssertEqual(ProtocolConstants.Session.gcmTagBytes, session.gcmTagBytes)
        XCTAssertEqual(ProtocolConstants.Session.pairingCodeDigits, session.pairingCodeDigits)
        XCTAssertEqual(ProtocolConstants.Session.roles, session.roles)
        XCTAssertEqual(ProtocolConstants.Session.directions, session.directions)
        XCTAssertEqual(ProtocolConstants.Session.directionCodes, session.directionCodes)
        XCTAssertEqual(ProtocolConstants.Session.maxSealedPlaintextBytes, session.maxSealedPlaintextBytes)
        XCTAssertEqual(
            ProtocolConstants.Session.maxSessionFramesPerDirection,
            session.maxSessionFramesPerDirection
        )
    }

    func testFrameVectorsParseWithMatchingHeaderPayloadAndCRC() throws {
        let fixture = try loadFixture()
        XCTAssertFalse(fixture.frames.isEmpty)
        for vector in fixture.frames {
            let frame = try data(fromHex: vector.frameHex)
            let (header, payload) = try ProtocolFrameHeader.parse(frame)
            XCTAssertEqual(header.version, ProtocolConstants.protocolVersion, vector.name)
            XCTAssertEqual(Int(header.typeCode), vector.typeCode, vector.name)
            XCTAssertEqual(header.typeName, vector.type, vector.name)
            XCTAssertEqual(Int(header.flags.rawValue), vector.flags, vector.name)
            XCTAssertEqual(header.sessionID, vector.sessionId, vector.name)
            XCTAssertEqual(header.sequence, vector.sequence, vector.name)
            XCTAssertEqual(header.payloadLength, payload.count, vector.name)

            let crc = crc32([UInt8](frame.dropLast(ProtocolConstants.crcBytes)))
            XCTAssertEqual(String(format: "%08x", crc), vector.crc32Hex, vector.name)

            if let payloadJSON = vector.payloadJSON {
                XCTAssertEqual(payload, Data(payloadJSON.utf8), vector.name)
            }
            if let mediaDataHex = vector.mediaDataHex {
                // media_chunk payload: transferId + chunkIndex, both
                // big-endian UInt32, then the raw chunk bytes.
                let bytes = [UInt8](payload)
                XCTAssertGreaterThanOrEqual(bytes.count, 9, vector.name)
                let transferID = bytes[0..<4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                let chunkIndex = bytes[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                XCTAssertEqual(transferID, vector.transferId, vector.name)
                XCTAssertEqual(chunkIndex, vector.chunkIndex, vector.name)
                XCTAssertEqual(Data(bytes[8...]), try data(fromHex: mediaDataHex), vector.name)
            }
        }
    }

    func testTamperedFrameFailsCRC() throws {
        let vector = try XCTUnwrap(loadFixture().frames.first)
        var frame = try data(fromHex: vector.frameHex)
        frame[frame.count - ProtocolConstants.crcBytes - 1] ^= 0xFF
        XCTAssertThrowsError(try ProtocolFrameHeader.parse(frame)) { error in
            XCTAssertEqual(error as? ProtocolFrameError, .crcMismatch)
        }
    }

    func testUnknownFlagBitIsRejected() throws {
        let vector = try XCTUnwrap(loadFixture().frames.first)
        var frame = try data(fromHex: vector.frameHex)
        frame[4] = 0x04
        XCTAssertThrowsError(try ProtocolFrameHeader.parse(frame)) { error in
            XCTAssertEqual(error as? ProtocolFrameError, .unknownFlags(0x04))
        }
    }
}
