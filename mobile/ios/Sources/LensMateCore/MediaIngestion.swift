import Foundation

// Sealed media ingestion boundary: the phone-side mirror of the
// firmware/protocol media transfer (`protocol/src/codec.mjs`
// media_metadata/media_chunk validators + `protocol/src/reassembly.mjs`
// ChunkReassembler). Those files are the source of truth; if this file
// disagrees with them, this file is the bug.
//
// Safety properties, identical to the protocol reference:
// - Media only exists inside an authenticated sealed session:
//   media_metadata/media_chunk are sealed-inner types, so ingestion
//   refuses a zero (unauthenticated) session ID up front.
// - Metadata is fully validated before anything is stored, and a
//   transfer larger than the caller's byte budget is refused before
//   any chunk is accepted. Nothing is pre-allocated from an untrusted
//   totalBytes claim; memory grows only as real chunks arrive and can
//   never exceed totalBytes.
// - Every chunk must have exactly the length the metadata implies for
//   its index. Short or long chunks are rejected, never padded or
//   truncated. An identical duplicate is harmless (resume after a
//   lost ack); a duplicate with different bytes is a conflict and
//   fails loudly instead of silently overwriting.
// - Assembled bytes are released only after SHA-256 matches the
//   metadata. Incomplete, expired, cancelled, or hash-mismatched
//   transfers release nothing (fail closed); a hash mismatch also
//   frees the stored chunks and the sender must restart under a new
//   transferId.
// - Capture is deliberate only: a non-zero requestId is required, so
//   unsolicited media has no ingestion path. There is no capture
//   light and no ambient capture anywhere in this flow.
// NOT compiled or device-verified yet (no Swift toolchain in CI here).

/// Closed media kind set (`mediaKind` in protocol/constants.json).
public enum MediaKind: String, Sendable, Equatable, Codable {
    case photo
    case video
    case audio

    /// Per-kind size cap, mirroring `maxMediaBytesByKind`.
    public var maxBytes: Int {
        ProtocolConstants.maxMediaBytesByKind[rawValue]
            ?? ProtocolConstants.maxMediaBytes
    }

    var mimePrefix: String {
        switch self {
        case .photo: return "image/"
        case .video: return "video/"
        case .audio: return "audio/"
        }
    }
}

/// Closed MIME set (`mimeType` in protocol/constants.json).
public enum MediaMimeType: String, Sendable, Equatable, Codable {
    case jpeg = "image/jpeg"
    case png = "image/png"
    case mp4 = "video/mp4"
    case wav = "audio/wav"
    case opus = "audio/opus"
}

/// Typed ingestion failure, mirroring the stable error codes of
/// `protocol/src/reassembly.mjs`. Never carries media bytes or secrets.
public enum MediaIngestionError: Error, Sendable, Equatable {
    /// `ERR_VALIDATION`: a named field failed shape validation.
    case validation(field: String)
    /// `ERR_RESOURCE_LIMIT`: transfer exceeds the caller's byte budget.
    case resourceLimit
    /// Media arrived outside an authenticated sealed session.
    case unauthenticatedSession
    /// `ERR_WRONG_TRANSFER`
    case wrongTransfer
    case chunkIndexOutOfRange
    /// `ERR_CHUNK_LENGTH`
    case chunkLength(expected: Int, actual: Int)
    /// `ERR_CONFLICTING_CHUNK`
    case conflictingChunk(index: Int)
    /// `ERR_TRANSFER_INCOMPLETE`
    case incomplete(missingCount: Int, nextExpectedChunk: Int)
    /// `ERR_HASH_MISMATCH`
    case hashMismatch
    /// `ERR_TRANSFER_EXPIRED`
    case expired
    /// `ERR_TRANSFER_CANCELLED`
    case cancelled
    /// `ERR_TRANSFER_FAILED`
    case failed
    /// `ERR_TRANSFER_COMPLETE`
    case alreadyComplete
    case invalidBitmap
}

/// Validated `media_metadata` payload. Construction performs every
/// check the protocol validator performs; an instance is trustworthy.
public struct MediaMetadata: Sendable, Equatable {
    /// Bounds image decode work on the phone (codec.mjs MAX_PIXELS).
    public static let maxPixels = 100_000_000
    /// 2100-01-01T00:00:00Z (codec.mjs MAX_EPOCH_MS).
    public static let maxCapturedAtEpochMs: Int64 = 4_102_444_800_000

    public let transferID: UInt32
    public let requestID: UInt32
    public let kind: MediaKind
    public let mimeType: MediaMimeType
    public let totalBytes: Int
    public let chunkSize: Int
    public let chunkCount: Int
    /// Lowercase hex SHA-256 of the complete media, exactly 64 chars.
    public let sha256Hex: String
    public let width: Int?
    public let height: Int?
    public let durationMs: Int?
    public let capturedAtEpochMs: Int64?

    public init(
        transferID: UInt32,
        requestID: UInt32,
        kind: MediaKind,
        mimeType: MediaMimeType,
        totalBytes: Int,
        chunkSize: Int,
        chunkCount: Int,
        sha256Hex: String,
        width: Int? = nil,
        height: Int? = nil,
        durationMs: Int? = nil,
        capturedAtEpochMs: Int64? = nil
    ) throws {
        func fail(_ field: String) -> MediaIngestionError {
            .validation(field: "media_metadata.\(field)")
        }
        guard transferID >= 1 else { throw fail("transferId") }
        // Deliberate capture only: media must answer a real request.
        guard requestID >= 1 else { throw fail("requestId") }
        guard mimeType.rawValue.hasPrefix(kind.mimePrefix) else {
            throw fail("mimeType")
        }
        guard totalBytes >= 1, totalBytes <= kind.maxBytes else {
            throw fail("totalBytes")
        }
        guard chunkSize >= 1,
              chunkSize <= ProtocolConstants.maxChunkDataBytes
        else { throw fail("chunkSize") }
        guard chunkCount >= 1,
              chunkCount <= ProtocolConstants.maxChunksPerTransfer,
              chunkCount == (totalBytes + chunkSize - 1) / chunkSize
        else { throw fail("chunkCount") }
        guard Hex.isLowerHex(sha256Hex, chars: 64) else {
            throw fail("sha256Hex")
        }
        if let capturedAtEpochMs {
            guard capturedAtEpochMs >= 0,
                  capturedAtEpochMs <= Self.maxCapturedAtEpochMs
            else { throw fail("capturedAtEpochMs") }
        }
        switch kind {
        case .audio:
            guard width == nil, height == nil else { throw fail("width") }
        case .photo, .video:
            guard let width, (16...16384).contains(width) else {
                throw fail("width")
            }
            guard let height, (16...16384).contains(height) else {
                throw fail("height")
            }
            guard width * height <= Self.maxPixels else { throw fail("width") }
        }
        if kind == .photo {
            guard durationMs == nil else { throw fail("durationMs") }
        } else {
            guard let durationMs,
                  (1...ProtocolConstants.maxDurationMs).contains(durationMs)
            else { throw fail("durationMs") }
        }
        self.transferID = transferID
        self.requestID = requestID
        self.kind = kind
        self.mimeType = mimeType
        self.totalBytes = totalBytes
        self.chunkSize = chunkSize
        self.chunkCount = chunkCount
        self.sha256Hex = sha256Hex
        self.width = width
        self.height = height
        self.durationMs = durationMs
        self.capturedAtEpochMs = capturedAtEpochMs
    }

    /// Exact byte length the metadata implies for a chunk index:
    /// `chunkSize`, except the final chunk carries the remainder.
    public func expectedChunkLength(index: Int) -> Int? {
        guard index >= 0, index < chunkCount else { return nil }
        if index == chunkCount - 1 {
            return totalBytes - chunkSize * (chunkCount - 1)
        }
        return chunkSize
    }
}

/// One decoded `media_chunk` payload (8-byte sub-header already parsed
/// by the codec: transferId + chunkIndex, both big-endian UInt32).
public struct MediaChunk: Sendable, Equatable {
    public let transferID: UInt32
    public let chunkIndex: Int
    public let data: Data

    public init(transferID: UInt32, chunkIndex: Int, data: Data) throws {
        guard transferID >= 1 else {
            throw MediaIngestionError.validation(field: "media_chunk.transferId")
        }
        guard chunkIndex >= 0,
              chunkIndex < ProtocolConstants.maxChunksPerTransfer
        else {
            throw MediaIngestionError.validation(field: "media_chunk.chunkIndex")
        }
        guard data.count >= 1,
              data.count <= ProtocolConstants.maxChunkDataBytes
        else {
            throw MediaIngestionError.validation(field: "media_chunk.data")
        }
        self.transferID = transferID
        self.chunkIndex = chunkIndex
        self.data = data
    }
}

public enum MediaTransferState: String, Sendable, Equatable {
    case receiving
    case complete
    case cancelled
    case expired
    case failed
}

public struct MediaChunkProgress: Sendable, Equatable {
    public enum Status: String, Sendable, Equatable {
        case accepted
        case duplicate
    }

    public let status: Status
    public let receivedCount: Int
    public let missingCount: Int
    public let isComplete: Bool
}

/// Resume bitmap in the codec's format: chunk i is byte floor(i/8),
/// bit (i mod 8), least-significant bit first; lowercase hex of
/// exactly ceil(chunkCount/8) bytes; padding bits must be zero so one
/// state has one spelling.
public enum ResumeBitmap {
    public static func encode(received: Set<Int>, chunkCount: Int) throws -> String {
        guard chunkCount >= 1,
              chunkCount <= ProtocolConstants.maxChunksPerTransfer
        else { throw MediaIngestionError.invalidBitmap }
        var bytes = [UInt8](repeating: 0, count: (chunkCount + 7) / 8)
        for index in received {
            guard index >= 0, index < chunkCount else {
                throw MediaIngestionError.invalidBitmap
            }
            bytes[index >> 3] |= UInt8(1 << (index & 7))
        }
        return Hex.encode(Data(bytes))
    }

    public struct Decoded: Sendable, Equatable {
        public let receivedIndices: [Int]
        public let missingIndices: [Int]
        /// First missing index, or chunkCount when complete.
        public let nextExpectedChunk: Int
    }

    public static func decode(_ bitmapHex: String, chunkCount: Int) throws -> Decoded {
        guard chunkCount >= 1,
              chunkCount <= ProtocolConstants.maxChunksPerTransfer
        else { throw MediaIngestionError.invalidBitmap }
        let expectedBytes = (chunkCount + 7) / 8
        let bytes: Data
        do {
            bytes = try Hex.decode(
                bitmapHex,
                expectedBytes: expectedBytes,
                field: "receivedBitmapHex"
            )
        } catch {
            throw MediaIngestionError.invalidBitmap
        }
        let byteArray = [UInt8](bytes)
        let usedBitsInLastByte = chunkCount % 8
        if usedBitsInLastByte != 0,
           byteArray[expectedBytes - 1] >> UInt8(usedBitsInLastByte) != 0 {
            throw MediaIngestionError.invalidBitmap
        }
        var received: [Int] = []
        var missing: [Int] = []
        for index in 0..<chunkCount {
            if byteArray[index >> 3] & UInt8(1 << (index & 7)) != 0 {
                received.append(index)
            } else {
                missing.append(index)
            }
        }
        return Decoded(
            receivedIndices: received,
            missingIndices: missing,
            nextExpectedChunk: missing.first ?? chunkCount
        )
    }
}

/// Bounded reassembly for one sealed media transfer. Thread-safe;
/// every public entry point serialises on an internal lock. The
/// assembled media is released exactly once, only from `assemble()`,
/// only when every chunk is present and the SHA-256 matches.
public final class SealedMediaIngestion: @unchecked Sendable {
    public let metadata: MediaMetadata
    /// Non-zero session the metadata arrived in (sealed inner frame).
    public let authenticatedSessionID: UInt32

    private let lock = NSLock()
    private let expiresAt: Date
    private let now: @Sendable () -> Date
    private var chunks: [Int: Data] = [:]
    private var storedByteCount = 0
    private var currentState: MediaTransferState = .receiving

    /// - Parameters:
    ///   - ttlMilliseconds: lifetime before the transfer expires,
    ///     1_000...3_600_000 (default 5 minutes, as in the reference).
    ///   - maxTotalBytes: caller budget; metadata above it is refused
    ///     before any chunk is accepted.
    ///   - now: clock injection for tests.
    public init(
        metadata: MediaMetadata,
        authenticatedSessionID: UInt32,
        ttlMilliseconds: Int = 300_000,
        maxTotalBytes: Int = ProtocolConstants.maxMediaBytes,
        now: @escaping @Sendable () -> Date = { Date() }
    ) throws {
        guard authenticatedSessionID >= 1 else {
            throw MediaIngestionError.unauthenticatedSession
        }
        guard (1_000...3_600_000).contains(ttlMilliseconds) else {
            throw MediaIngestionError.validation(field: "ttlMs")
        }
        guard maxTotalBytes >= 1,
              maxTotalBytes <= ProtocolConstants.maxMediaBytes
        else {
            throw MediaIngestionError.validation(field: "maxTotalBytes")
        }
        guard metadata.totalBytes <= maxTotalBytes else {
            throw MediaIngestionError.resourceLimit
        }
        self.metadata = metadata
        self.authenticatedSessionID = authenticatedSessionID
        self.now = now
        self.expiresAt = now().addingTimeInterval(
            TimeInterval(ttlMilliseconds) / 1_000
        )
    }

    public var state: MediaTransferState {
        lock.lock()
        defer { lock.unlock() }
        checkExpiryLocked()
        return currentState
    }

    public var receivedCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return chunks.count
    }

    public var storedBytes: Int {
        lock.lock()
        defer { lock.unlock() }
        return storedByteCount
    }

    public var isComplete: Bool {
        lock.lock()
        defer { lock.unlock() }
        return chunks.count == metadata.chunkCount
    }

    /// Accept one chunk. Identical repeats report `.duplicate`;
    /// conflicting repeats throw and keep the original bytes.
    @discardableResult
    public func addChunk(_ chunk: MediaChunk) throws -> MediaChunkProgress {
        lock.lock()
        defer { lock.unlock() }
        try requireReceivingLocked()
        guard chunk.transferID == metadata.transferID else {
            throw MediaIngestionError.wrongTransfer
        }
        guard let expectedLength = metadata.expectedChunkLength(
            index: chunk.chunkIndex
        ) else {
            throw MediaIngestionError.chunkIndexOutOfRange
        }
        guard chunk.data.count == expectedLength else {
            throw MediaIngestionError.chunkLength(
                expected: expectedLength,
                actual: chunk.data.count
            )
        }
        if let existing = chunks[chunk.chunkIndex] {
            guard existing == chunk.data else {
                throw MediaIngestionError.conflictingChunk(index: chunk.chunkIndex)
            }
            return progressLocked(status: .duplicate)
        }
        // Copy: the caller may reuse its receive buffer.
        chunks[chunk.chunkIndex] = Data(chunk.data)
        storedByteCount += chunk.data.count
        return progressLocked(status: .accepted)
    }

    /// Chunk indexes still needed, ascending. Empty when complete.
    public func missingChunks() -> [Int] {
        lock.lock()
        defer { lock.unlock() }
        return missingLocked()
    }

    /// First missing chunk index, or chunkCount when complete.
    public func nextExpectedChunk() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return missingLocked().first ?? metadata.chunkCount
    }

    /// Resume bitmap hex for ack/nack, in the codec's bitmap format.
    public func receivedBitmapHex() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return try ResumeBitmap.encode(
            received: Set(chunks.keys),
            chunkCount: metadata.chunkCount
        )
    }

    /// Cross-check a resume bitmap from the peer against local state.
    public func matchesBitmap(_ bitmapHex: String) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let decoded = try ResumeBitmap.decode(
            bitmapHex,
            chunkCount: metadata.chunkCount
        )
        return decoded.receivedIndices.count == chunks.count
            && decoded.receivedIndices.allSatisfy { chunks[$0] != nil }
    }

    /// Assemble and verify the media. Only succeeds when every chunk
    /// is present and SHA-256 matches the metadata; otherwise nothing
    /// is released. The caller owns retention: store encrypted only
    /// if saving was explicitly requested, else drop the bytes.
    public func assemble() throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        try requireReceivingLocked()
        guard chunks.count == metadata.chunkCount else {
            let missing = missingLocked()
            throw MediaIngestionError.incomplete(
                missingCount: missing.count,
                nextExpectedChunk: missing.first ?? metadata.chunkCount
            )
        }
        var assembled = Data()
        assembled.reserveCapacity(metadata.totalBytes)
        for index in 0..<metadata.chunkCount {
            guard let chunk = chunks[index] else {
                // Unreachable given the count check; fail closed anyway.
                throw MediaIngestionError.incomplete(
                    missingCount: 1,
                    nextExpectedChunk: index
                )
            }
            assembled.append(chunk)
        }
        guard assembled.count == metadata.totalBytes,
              LensMateSHA256.hexDigest(assembled) == metadata.sha256Hex
        else {
            currentState = .failed
            releaseLocked()
            throw MediaIngestionError.hashMismatch
        }
        currentState = .complete
        releaseLocked()
        return assembled
    }

    /// Cancel the transfer and free all stored chunks. Idempotent.
    @discardableResult
    public func cancel() -> MediaTransferState {
        lock.lock()
        defer { lock.unlock() }
        checkExpiryLocked()
        if currentState == .receiving {
            currentState = .cancelled
            releaseLocked()
        }
        return currentState
    }

    // MARK: - Locked helpers (call only with `lock` held)

    private func checkExpiryLocked() {
        if currentState == .receiving, now() >= expiresAt {
            currentState = .expired
            releaseLocked()
        }
    }

    private func releaseLocked() {
        chunks.removeAll()
        storedByteCount = 0
    }

    private func requireReceivingLocked() throws {
        checkExpiryLocked()
        switch currentState {
        case .receiving:
            return
        case .expired:
            throw MediaIngestionError.expired
        case .cancelled:
            throw MediaIngestionError.cancelled
        case .failed:
            throw MediaIngestionError.failed
        case .complete:
            throw MediaIngestionError.alreadyComplete
        }
    }

    private func missingLocked() -> [Int] {
        (0..<metadata.chunkCount).filter { chunks[$0] == nil }
    }

    private func progressLocked(
        status: MediaChunkProgress.Status
    ) -> MediaChunkProgress {
        MediaChunkProgress(
            status: status,
            receivedCount: chunks.count,
            missingCount: metadata.chunkCount - chunks.count,
            isComplete: chunks.count == metadata.chunkCount
        )
    }
}
