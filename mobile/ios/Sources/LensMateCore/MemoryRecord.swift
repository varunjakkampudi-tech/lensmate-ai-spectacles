import Foundation

/// One saved memory. Only ciphertext is ever persisted; plaintext exists
/// transiently in memory after explicit recall. The encryption key lives in
/// the Keychain (LensMateSecurity), never beside the records.
public struct MemoryRecord: Codable, Sendable, Equatable, Identifiable {
    public let id: UUID
    public let createdAt: Date
    /// AES-GCM combined box (nonce || ciphertext || tag) of the JSON payload.
    public let ciphertext: Data
    /// Non-sensitive label the owner typed; never derived from image content.
    public var label: String

    public init(id: UUID = UUID(), createdAt: Date = Date(), ciphertext: Data, label: String) {
        self.id = id
        self.createdAt = createdAt
        self.ciphertext = ciphertext
        self.label = label
    }
}

public struct MemoryPayload: Codable, Sendable, Equatable {
    public var note: String
    /// JPEG/PNG bytes of the saved photo, if any. Stored only encrypted.
    public var photoData: Data?
    public var answerText: String?

    public init(note: String, photoData: Data? = nil, answerText: String? = nil) {
        self.note = note
        self.photoData = photoData
        self.answerText = answerText
    }
}

/// Storage boundary. Production implementation encrypts with a Keychain-held
/// key and writes records to app-private storage with complete file
/// protection. Tests use an in-memory fake; no fake may ship in the app.
public protocol MemoryStore: Sendable {
    func save(_ payload: MemoryPayload, label: String) async throws -> MemoryRecord
    func recall(id: UUID) async throws -> MemoryPayload
    func list() async throws -> [MemoryRecord]
    func delete(id: UUID) async throws
    /// Explicit owner export. Returns plaintext JSON; the UI must warn first.
    func exportAll() async throws -> Data
}
