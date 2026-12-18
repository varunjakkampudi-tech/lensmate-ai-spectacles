import XCTest
@testable import LensMateCore

/// Sealed media ingestion: mirrors `protocol/src/reassembly.mjs`
/// behaviour. Fixture bytes and hashes are deterministic: byte i is
/// (i * 31 + 7) mod 256, and the SHA-256 values below were computed
/// independently of the Swift implementation.
final class MediaIngestionTests: XCTestCase {
    /// 10,000 fixture bytes; SHA-256 pinned below.
    private func fixtureBytes() -> Data {
        Data((0..<10_000).map { UInt8(($0 * 31 + 7) % 256) })
    }

    private let fixtureSHA256 =
        "470b2cd71bff57ce8be0be3fc23df273052c4bb10a1235fddb8f158d6f928546"

    private func fixtureMetadata(
        sha256Hex: String? = nil
    ) throws -> MediaMetadata {
        try MediaMetadata(
            transferID: 7,
            requestID: 9,
            kind: .photo,
            mimeType: .jpeg,
            totalBytes: 10_000,
            chunkSize: 4_096,
            chunkCount: 3,
            sha256Hex: sha256Hex ?? fixtureSHA256,
            width: 100,
            height: 100
        )
    }

    private func fixtureChunks() throws -> [MediaChunk] {
        let bytes = fixtureBytes()
        return try [
            MediaChunk(transferID: 7, chunkIndex: 0, data: bytes.subdata(in: 0..<4_096)),
            MediaChunk(transferID: 7, chunkIndex: 1, data: bytes.subdata(in: 4_096..<8_192)),
            MediaChunk(transferID: 7, chunkIndex: 2, data: bytes.subdata(in: 8_192..<10_000)),
        ]
    }

    // MARK: SHA-256 FIPS 180-4 vectors

    func testSHA256MatchesFIPSVectors() {
        XCTAssertEqual(
            LensMateSHA256.hexDigest(Data()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        XCTAssertEqual(
            LensMateSHA256.hexDigest(Data("abc".utf8)),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        XCTAssertEqual(
            LensMateSHA256.hexDigest(
                Data("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8)
            ),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        )
        let rangeBytes = Data((0..<3).flatMap { _ in (0...255).map { UInt8($0) } })
        XCTAssertEqual(
            LensMateSHA256.hexDigest(rangeBytes),
            "f3a25aa93aa2fbba28d79260535bbd6a5eb0fc1c24a8b0f04e12b484c1dfe363"
        )
        XCTAssertEqual(LensMateSHA256.hexDigest(fixtureBytes()), fixtureSHA256)
    }

    // MARK: Metadata validation (mirrors codec.mjs media_metadata)

    func testMetadataRejectsInvalidFields() {
        func expectInvalid(
            _ field: String,
            _ build: () throws -> MediaMetadata
        ) {
            XCTAssertThrowsError(try build()) { error in
                XCTAssertEqual(
                    error as? MediaIngestionError,
                    .validation(field: "media_metadata.\(field)")
                )
            }
        }
        let sha = fixtureSHA256
        // Unsolicited media has no path: requestId 0 is refused.
        expectInvalid("requestId") {
            try MediaMetadata(
                transferID: 7, requestID: 0, kind: .photo, mimeType: .jpeg,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 3,
                sha256Hex: sha, width: 100, height: 100
            )
        }
        expectInvalid("mimeType") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .photo, mimeType: .mp4,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 3,
                sha256Hex: sha, width: 100, height: 100
            )
        }
        // Photo cap is 32 MiB even though the overall cap is 64 MiB.
        expectInvalid("totalBytes") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .photo, mimeType: .jpeg,
                totalBytes: 33_554_433, chunkSize: 8_192, chunkCount: 4_097,
                sha256Hex: sha, width: 100, height: 100
            )
        }
        expectInvalid("chunkCount") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .photo, mimeType: .jpeg,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 2,
                sha256Hex: sha, width: 100, height: 100
            )
        }
        // Uppercase hex is a different spelling and is rejected.
        expectInvalid("sha256Hex") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .photo, mimeType: .jpeg,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 3,
                sha256Hex: sha.uppercased(), width: 100, height: 100
            )
        }
        expectInvalid("durationMs") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .photo, mimeType: .jpeg,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 3,
                sha256Hex: sha, width: 100, height: 100, durationMs: 1_000
            )
        }
        expectInvalid("width") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .audio, mimeType: .opus,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 3,
                sha256Hex: sha, width: 100, durationMs: 1_000
            )
        }
        expectInvalid("durationMs") {
            try MediaMetadata(
                transferID: 7, requestID: 9, kind: .video, mimeType: .mp4,
                totalBytes: 10_000, chunkSize: 4_096, chunkCount: 3,
                sha256Hex: sha, width: 100, height: 100
            )
        }
    }

    func testExpectedChunkLengths() throws {
        let metadata = try fixtureMetadata()
        XCTAssertEqual(metadata.expectedChunkLength(index: 0), 4_096)
        XCTAssertEqual(metadata.expectedChunkLength(index: 2), 1_808)
        XCTAssertNil(metadata.expectedChunkLength(index: 3))
        XCTAssertNil(metadata.expectedChunkLength(index: -1))
    }

    // MARK: Ingestion boundary

    func testIngestionRefusesUnauthenticatedSessionAndOverBudget() throws {
        let metadata = try fixtureMetadata()
        XCTAssertThrowsError(
            try SealedMediaIngestion(metadata: metadata, authenticatedSessionID: 0)
        ) { error in
            XCTAssertEqual(error as? MediaIngestionError, .unauthenticatedSession)
        }
        XCTAssertThrowsError(
            try SealedMediaIngestion(
                metadata: metadata,
                authenticatedSessionID: 42,
                maxTotalBytes: 9_999
            )
        ) { error in
            XCTAssertEqual(error as? MediaIngestionError, .resourceLimit)
        }
        XCTAssertThrowsError(
            try SealedMediaIngestion(
                metadata: metadata,
                authenticatedSessionID: 42,
                ttlMilliseconds: 999
            )
        ) { error in
            XCTAssertEqual(
                error as? MediaIngestionError,
                .validation(field: "ttlMs")
            )
        }
    }

    func testOutOfOrderChunksAssembleAndVerify() throws {
        let ingestion = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42
        )
        let chunks = try fixtureChunks()
        let first = try ingestion.addChunk(chunks[2])
        XCTAssertEqual(first.status, .accepted)
        XCTAssertEqual(first.missingCount, 2)
        XCTAssertFalse(first.isComplete)
        _ = try ingestion.addChunk(chunks[0])
        // Identical duplicate (resume after a lost ack) is harmless.
        let duplicate = try ingestion.addChunk(chunks[0])
        XCTAssertEqual(duplicate.status, .duplicate)
        XCTAssertEqual(duplicate.receivedCount, 2)
        XCTAssertEqual(ingestion.missingChunks(), [1])
        XCTAssertEqual(ingestion.nextExpectedChunk(), 1)
        XCTAssertEqual(ingestion.storedBytes, 4_096 + 1_808)
        _ = try ingestion.addChunk(chunks[1])
        XCTAssertTrue(ingestion.isComplete)
        XCTAssertEqual(try ingestion.assemble(), fixtureBytes())
        XCTAssertEqual(ingestion.state, .complete)
        XCTAssertEqual(ingestion.storedBytes, 0)
        // Released exactly once.
        XCTAssertThrowsError(try ingestion.assemble()) { error in
            XCTAssertEqual(error as? MediaIngestionError, .alreadyComplete)
        }
        XCTAssertThrowsError(try ingestion.addChunk(chunks[0])) { error in
            XCTAssertEqual(error as? MediaIngestionError, .alreadyComplete)
        }
    }

    func testIncompleteTransferReleasesNothing() throws {
        let ingestion = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42
        )
        _ = try ingestion.addChunk(fixtureChunks()[0])
        XCTAssertThrowsError(try ingestion.assemble()) { error in
            XCTAssertEqual(
                error as? MediaIngestionError,
                .incomplete(missingCount: 2, nextExpectedChunk: 1)
            )
        }
        // Still receiving: the missing chunks can still arrive.
        XCTAssertEqual(ingestion.state, .receiving)
    }

    func testTamperedChunkFailsHashAndFreesMemory() throws {
        let ingestion = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42
        )
        var chunks = try fixtureChunks()
        var tampered = chunks[1].data
        tampered[0] ^= 0xFF
        chunks[1] = try MediaChunk(transferID: 7, chunkIndex: 1, data: tampered)
        for chunk in chunks {
            _ = try ingestion.addChunk(chunk)
        }
        XCTAssertThrowsError(try ingestion.assemble()) { error in
            XCTAssertEqual(error as? MediaIngestionError, .hashMismatch)
        }
        XCTAssertEqual(ingestion.state, .failed)
        XCTAssertEqual(ingestion.storedBytes, 0)
        XCTAssertThrowsError(try ingestion.addChunk(chunks[0])) { error in
            XCTAssertEqual(error as? MediaIngestionError, .failed)
        }
    }

    func testChunkValidationConflictsAndWrongTransfer() throws {
        let ingestion = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42
        )
        let chunks = try fixtureChunks()
        _ = try ingestion.addChunk(chunks[0])

        let wrongTransfer = try MediaChunk(
            transferID: 8, chunkIndex: 1, data: chunks[1].data
        )
        XCTAssertThrowsError(try ingestion.addChunk(wrongTransfer)) { error in
            XCTAssertEqual(error as? MediaIngestionError, .wrongTransfer)
        }

        let outOfRange = try MediaChunk(
            transferID: 7, chunkIndex: 3, data: Data([0x01])
        )
        XCTAssertThrowsError(try ingestion.addChunk(outOfRange)) { error in
            XCTAssertEqual(error as? MediaIngestionError, .chunkIndexOutOfRange)
        }

        let shortChunk = try MediaChunk(
            transferID: 7, chunkIndex: 1, data: Data(repeating: 0x01, count: 100)
        )
        XCTAssertThrowsError(try ingestion.addChunk(shortChunk)) { error in
            XCTAssertEqual(
                error as? MediaIngestionError,
                .chunkLength(expected: 4_096, actual: 100)
            )
        }

        var conflicting = chunks[0].data
        conflicting[0] ^= 0xFF
        let conflict = try MediaChunk(transferID: 7, chunkIndex: 0, data: conflicting)
        XCTAssertThrowsError(try ingestion.addChunk(conflict)) { error in
            XCTAssertEqual(
                error as? MediaIngestionError,
                .conflictingChunk(index: 0)
            )
        }
        // Original bytes are kept; the transfer can still complete.
        _ = try ingestion.addChunk(chunks[1])
        _ = try ingestion.addChunk(chunks[2])
        XCTAssertEqual(try ingestion.assemble(), fixtureBytes())
    }

    func testExpiryAndCancelFailClosed() throws {
        final class Clock: @unchecked Sendable {
            var current = Date(timeIntervalSince1970: 1_700_000_000)
        }
        let clock = Clock()
        let expiring = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42,
            ttlMilliseconds: 60_000,
            now: { clock.current }
        )
        _ = try expiring.addChunk(fixtureChunks()[0])
        clock.current = clock.current.addingTimeInterval(61)
        XCTAssertEqual(expiring.state, .expired)
        XCTAssertEqual(expiring.storedBytes, 0)
        XCTAssertThrowsError(try expiring.assemble()) { error in
            XCTAssertEqual(error as? MediaIngestionError, .expired)
        }

        let cancelled = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42
        )
        _ = try cancelled.addChunk(fixtureChunks()[0])
        XCTAssertEqual(cancelled.cancel(), .cancelled)
        XCTAssertEqual(cancelled.cancel(), .cancelled)
        XCTAssertEqual(cancelled.storedBytes, 0)
        XCTAssertThrowsError(try cancelled.assemble()) { error in
            XCTAssertEqual(error as? MediaIngestionError, .cancelled)
        }
    }

    // MARK: Resume bitmap

    func testResumeBitmapRoundTripAndStrictness() throws {
        XCTAssertEqual(
            try ResumeBitmap.encode(received: [0, 2, 9], chunkCount: 10),
            "0502"
        )
        let decoded = try ResumeBitmap.decode("0502", chunkCount: 10)
        XCTAssertEqual(decoded.receivedIndices, [0, 2, 9])
        XCTAssertEqual(decoded.missingIndices, [1, 3, 4, 5, 6, 7, 8])
        XCTAssertEqual(decoded.nextExpectedChunk, 1)
        // Padding bits beyond chunkCount must be zero.
        XCTAssertThrowsError(try ResumeBitmap.decode("05fe", chunkCount: 10)) { error in
            XCTAssertEqual(error as? MediaIngestionError, .invalidBitmap)
        }
        // Uppercase / wrong length are rejected, never normalised.
        XCTAssertThrowsError(try ResumeBitmap.decode("050A", chunkCount: 10))
        XCTAssertThrowsError(try ResumeBitmap.decode("05", chunkCount: 10))

        let ingestion = try SealedMediaIngestion(
            metadata: fixtureMetadata(),
            authenticatedSessionID: 42
        )
        _ = try ingestion.addChunk(fixtureChunks()[0])
        _ = try ingestion.addChunk(fixtureChunks()[2])
        XCTAssertEqual(try ingestion.receivedBitmapHex(), "05")
        XCTAssertTrue(try ingestion.matchesBitmap("05"))
        XCTAssertFalse(try ingestion.matchesBitmap("07"))
    }
}
