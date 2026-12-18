import Foundation
import LensMateCore

// Encrypted memory store completion: search / edit / export-with-
// warning / import / delete over the existing boundaries —
// `MemoryRecordCipher` (CryptoKit AES-GCM, Keychain-held key, record
// ID bound as associated data) and ciphertext-only `MemoryRecord`s.
//
// Invariants:
// - Persistence only ever sees `MemoryRecord` ciphertext. Plaintext
//   exists transiently in memory during recall/search/export.
// - No plaintext fallback: any record that fails to open aborts the
//   operation with the cipher error; results are never partial.
// - Export requires a `MemoryExportAcknowledgement`; the
//   parameterless `exportAll()` from `MemoryStore` fails closed.
// - Import validates and re-seals everything before persisting, so
//   it is all-or-nothing. Edit re-seals under the same record ID and
//   creation date, preserving the associated-data binding.
// - Delete is explicit and total for the record; deleting the
//   Keychain key (separate owner action) makes all records
//   unrecoverable by design.
// NOT compiled or device-verified yet (no Swift toolchain in CI
// here, no physical iPhone run).

/// Ciphertext-only persistence boundary. Implementations store
/// `MemoryRecord` values exactly as given; they must never see
/// plaintext, keys, or payloads.
public protocol MemoryRecordPersisting: Sendable {
    /// All stored records. A missing store reads as empty; a corrupt
    /// store throws `MemoryStoreError.persistenceCorrupt` rather
    /// than silently reading as empty.
    func loadRecords() throws -> [MemoryRecord]
    /// Replace the whole record set atomically where the platform
    /// allows, so a crash cannot leave a half-written store.
    func saveRecords(_ records: [MemoryRecord]) throws
}

/// App-private file persistence for ciphertext records. The file is
/// written atomically and marked complete file protection
/// (`NSFileProtectionComplete`); on iOS it is unreadable while the
/// device is locked. The encryption key is never in this file — it
/// lives in the Keychain (`SecretAccount.memoryKey`).
public struct FileMemoryRecordPersistence: MemoryRecordPersisting {
    public let fileURL: URL

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    /// Default location inside the app's Application Support folder.
    public static func applicationSupport() throws -> FileMemoryRecordPersistence {
        let directory = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        return FileMemoryRecordPersistence(
            fileURL: directory.appendingPathComponent("memories.json")
        )
    }

    public func loadRecords() throws -> [MemoryRecord] {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return []
        }
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            throw MemoryStoreError.persistenceFailed
        }
        do {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            return try decoder.decode([MemoryRecord].self, from: data)
        } catch {
            // Fail closed: corruption is not an empty store, and the
            // file must not be overwritten by a later save.
            throw MemoryStoreError.persistenceCorrupt
        }
    }

    public func saveRecords(_ records: [MemoryRecord]) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data: Data
        do {
            data = try encoder.encode(records)
        } catch {
            throw MemoryStoreError.persistenceFailed
        }
        do {
            try FileManager.default.createDirectory(
                at: fileURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try data.write(to: fileURL, options: [.atomic])
            #if os(iOS)
            // Complete file protection: unreadable while locked.
            // (macOS has no equivalent per-file class to set.)
            try FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.complete],
                ofItemAtPath: fileURL.path
            )
            #endif
        } catch {
            throw MemoryStoreError.persistenceFailed
        }
    }
}

/// The production `MemoryStore`: an actor so save/edit/import/delete
/// serialise and cannot interleave into a lost update.
public actor EncryptedMemoryStore: MemoryStore {
    private let persistence: any MemoryRecordPersisting
    private let recordCipher: MemoryRecordCipher
    private let now: @Sendable () -> Date
    private let makeID: @Sendable () -> UUID

    public init(
        persistence: any MemoryRecordPersisting,
        recordCipher: MemoryRecordCipher,
        now: @escaping @Sendable () -> Date = { Date() },
        makeID: @escaping @Sendable () -> UUID = { UUID() }
    ) {
        self.persistence = persistence
        self.recordCipher = recordCipher
        self.now = now
        self.makeID = makeID
    }

    /// Keychain-keyed store with file persistence, for the app target.
    public static func production() throws -> EncryptedMemoryStore {
        EncryptedMemoryStore(
            persistence: try FileMemoryRecordPersistence.applicationSupport(),
            recordCipher: MemoryRecordCipher.production()
        )
    }

    // MARK: MemoryStore

    public func save(_ payload: MemoryPayload, label: String) async throws -> MemoryRecord {
        try MemoryValidation.validatePayload(payload)
        let normalisedLabel = try MemoryValidation.normalisedLabel(label)
        var records = try persistence.loadRecords()
        guard records.count < MemoryLimits.maxRecords else {
            throw MemoryStoreError.tooManyRecords
        }
        let record = try recordCipher.sealRecord(
            payload,
            label: normalisedLabel,
            id: makeID(),
            createdAt: now()
        )
        records.append(record)
        try persistence.saveRecords(records)
        return record
    }

    public func recall(id: UUID) async throws -> MemoryPayload {
        let records = try persistence.loadRecords()
        guard let record = records.first(where: { $0.id == id }) else {
            throw MemoryStoreError.notFound
        }
        // Cipher errors propagate: no partial/plaintext fallback.
        return try recordCipher.openRecord(record)
    }

    /// Newest first. Ciphertext records only; labels are the only
    /// owner-visible text until an explicit recall/search.
    public func list() async throws -> [MemoryRecord] {
        try persistence.loadRecords()
            .sorted { $0.createdAt > $1.createdAt }
    }

    public func delete(id: UUID) async throws {
        var records = try persistence.loadRecords()
        guard records.contains(where: { $0.id == id }) else {
            throw MemoryStoreError.notFound
        }
        records.removeAll { $0.id == id }
        try persistence.saveRecords(records)
    }

    /// Fail closed: plaintext export is only available through
    /// `export(acknowledgement:)` after the owner confirms the
    /// warning. This parameterless form never exports anything.
    public func exportAll() async throws -> Data {
        throw MemoryStoreError.exportWarningNotAcknowledged
    }

    // MARK: Completion: search / edit / export / import / delete-all

    /// Decrypt transiently in memory and match label/note/answer.
    /// If any record fails to open the search throws instead of
    /// silently omitting it. Nothing plaintext is persisted.
    public func search(_ query: MemorySearchQuery) async throws -> [MemorySearchResult] {
        let records = try await list()
        var results: [MemorySearchResult] = []
        for record in records {
            let payload = try recordCipher.openRecord(record)
            if query.matches(label: record.label, payload: payload) {
                results.append(MemorySearchResult(record: record, payload: payload))
            }
        }
        return results
    }

    /// Replace a memory's payload/label, re-sealed under the same ID
    /// and creation date. The stored record is replaced only after
    /// the new ciphertext exists and persistence succeeds.
    @discardableResult
    public func edit(
        id: UUID,
        payload: MemoryPayload,
        label: String
    ) async throws -> MemoryRecord {
        try MemoryValidation.validatePayload(payload)
        let normalisedLabel = try MemoryValidation.normalisedLabel(label)
        var records = try persistence.loadRecords()
        guard let index = records.firstIndex(where: { $0.id == id }) else {
            throw MemoryStoreError.notFound
        }
        let existing = records[index]
        // Refuse to edit over a record that no longer opens: that is
        // tampering or a wrong key, not an editable memory.
        _ = try recordCipher.openRecord(existing)
        let updated = try recordCipher.sealRecord(
            payload,
            label: normalisedLabel,
            id: existing.id,
            createdAt: existing.createdAt
        )
        records[index] = updated
        try persistence.saveRecords(records)
        return updated
    }

    /// Plaintext JSON bundle, only with explicit owner acknowledgement
    /// of `MemoryExportWarning`. Any record that fails to open aborts
    /// the export; a partial bundle is never produced.
    public func export(
        acknowledgement: MemoryExportAcknowledgement
    ) async throws -> Data {
        _ = acknowledgement
        let records = try await list()
        var entries: [MemoryExportBundle.Entry] = []
        entries.reserveCapacity(records.count)
        for record in records {
            let payload = try recordCipher.openRecord(record)
            entries.append(
                MemoryExportBundle.Entry(
                    id: record.id,
                    createdAt: record.createdAt,
                    label: record.label,
                    payload: payload
                )
            )
        }
        return try MemoryExportBundle(
            exportedAt: now(),
            records: entries
        ).encoded()
    }

    /// Import a previously exported bundle. The bundle is fully
    /// validated and every record re-sealed under the current
    /// Keychain key before anything is persisted (all-or-nothing).
    @discardableResult
    public func importBundle(
        _ data: Data,
        mode: MemoryImportMode = .rejectDuplicates
    ) async throws -> MemoryImportSummary {
        let bundle = try MemoryExportBundle.decode(data)
        var records = try persistence.loadRecords()
        let existingIDs = Set(records.map { $0.id })

        var toImport: [MemoryExportBundle.Entry] = []
        var skippedCount = 0
        for entry in bundle.records {
            if existingIDs.contains(entry.id) {
                switch mode {
                case .rejectDuplicates:
                    throw MemoryStoreError.importConflict(id: entry.id)
                case .skipDuplicates:
                    skippedCount += 1
                }
            } else {
                toImport.append(entry)
            }
        }
        guard records.count + toImport.count <= MemoryLimits.maxRecords else {
            throw MemoryStoreError.tooManyRecords
        }
        // Seal everything first; persist once at the end.
        var sealed: [MemoryRecord] = []
        sealed.reserveCapacity(toImport.count)
        for entry in toImport {
            sealed.append(
                try recordCipher.sealRecord(
                    entry.payload,
                    label: try MemoryValidation.normalisedLabel(entry.label),
                    id: entry.id,
                    createdAt: entry.createdAt
                )
            )
        }
        records.append(contentsOf: sealed)
        try persistence.saveRecords(records)
        return MemoryImportSummary(
            importedCount: sealed.count,
            skippedCount: skippedCount
        )
    }

    /// Delete every memory. The Keychain key is untouched, so the
    /// store remains usable; removing the key is a separate,
    /// separately warned owner action.
    public func deleteAll() async throws {
        try persistence.saveRecords([])
    }
}
