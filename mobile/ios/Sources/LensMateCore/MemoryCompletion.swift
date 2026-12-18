import Foundation

// Encrypted-memory completion structure: search, edit, export with an
// explicit warning acknowledgement, import, and delete, layered over
// the existing `MemoryStore` boundary (MemoryRecord.swift) and the
// Keychain/CryptoKit cipher boundary in LensMateSecurity.
//
// Rules that must hold in every implementation:
// - Ciphertext only at rest. Search decrypts transiently in memory;
//   no plaintext index, cache file, or fallback copy is ever written.
// - No plaintext fallback: a record that fails to open (wrong key,
//   tampered ciphertext, transplanted record) is an error, never a
//   partial or skipped result presented as success.
// - Export is plaintext JSON, so it is impossible without an explicit
//   owner acknowledgement of the warning below. The parameterless
//   `MemoryStore.exportAll()` therefore fails closed.
// - Import validates the whole bundle (version, caps, duplicate IDs)
//   and re-seals every record under the current Keychain key before
//   anything is persisted: all-or-nothing, never a partial import.
// NOT compiled or device-verified yet (no Swift toolchain in CI here).

/// Hard caps so a hostile or corrupt bundle/record cannot exhaust
/// memory or storage. Generous for Version 1 simple tasks, finite
/// by design.
public enum MemoryLimits {
    public static let maxRecords = 10_000
    public static let maxLabelCharacters = 200
    public static let maxNoteCharacters = 20_000
    public static let maxAnswerCharacters = 20_000
    /// One saved photo, matching the protocol photo cap.
    public static let maxPhotoBytes = 33_554_432
    /// Whole export/import bundle file.
    public static let maxBundleBytes = 67_108_864
}

public enum MemoryStoreError: Error, Sendable, Equatable {
    case notFound
    /// Export was attempted without the owner acknowledging the
    /// plaintext warning. Nothing was exported.
    case exportWarningNotAcknowledged
    case invalidBundle(field: String)
    case bundleTooLarge
    case tooManyRecords
    case recordTooLarge(field: String)
    /// An imported record ID already exists (reject-duplicates mode).
    case importConflict(id: UUID)
    /// Persisted records could not be read back. Fail closed: never
    /// silently treat corruption as an empty store and overwrite it.
    case persistenceCorrupt
    case persistenceFailed
}

/// One search hit: the ciphertext record plus its transiently
/// decrypted payload. The payload must not be persisted by callers.
public struct MemorySearchResult: Sendable, Equatable {
    public let record: MemoryRecord
    public let payload: MemoryPayload

    public init(record: MemoryRecord, payload: MemoryPayload) {
        self.record = record
        self.payload = payload
    }
}

/// Case- and diacritic-insensitive substring search over the label,
/// note, and answer text. An empty query matches everything (the
/// plain list). Matching runs on transient plaintext in memory only.
public struct MemorySearchQuery: Sendable, Equatable {
    public let text: String

    public init(_ text: String) {
        self.text = text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var isEmpty: Bool { text.isEmpty }

    public func matches(label: String, payload: MemoryPayload) -> Bool {
        if text.isEmpty { return true }
        let options: String.CompareOptions = [.caseInsensitive, .diacriticInsensitive]
        if label.range(of: text, options: options) != nil { return true }
        if payload.note.range(of: text, options: options) != nil { return true }
        if let answer = payload.answerText,
           answer.range(of: text, options: options) != nil {
            return true
        }
        return false
    }
}

/// The warning the UI must show before any plaintext export. Copy is
/// generic (no personal names) and states the consequence plainly.
public enum MemoryExportWarning {
    public static let title = "Export is not encrypted"
    public static let body =
        "The export file contains your saved memories in plain text, "
        + "including notes and photos. Anyone who gets the file can read "
        + "it. Keep it somewhere private, and delete copies you no "
        + "longer need."
    public static let confirmLabel = "Export anyway"
    public static let cancelLabel = "Cancel"
}

/// Proof the owner saw and confirmed `MemoryExportWarning`. There is
/// no default or implicit value: the only way to obtain one is the
/// explicit `ownerConfirmed()` call at the confirmation action, so
/// an export path cannot be reached by accident.
public struct MemoryExportAcknowledgement: Sendable, Equatable {
    private init() {}

    public static func ownerConfirmed() -> MemoryExportAcknowledgement {
        MemoryExportAcknowledgement()
    }
}

/// Versioned plaintext export/import bundle. This is the ONLY
/// plaintext serialisation of memories; it exists solely behind the
/// export warning, and import re-encrypts before persisting.
public struct MemoryExportBundle: Codable, Sendable, Equatable {
    public static let currentFormatVersion = 1

    public struct Entry: Codable, Sendable, Equatable {
        public let id: UUID
        public let createdAt: Date
        public let label: String
        public let payload: MemoryPayload

        public init(
            id: UUID,
            createdAt: Date,
            label: String,
            payload: MemoryPayload
        ) {
            self.id = id
            self.createdAt = createdAt
            self.label = label
            self.payload = payload
        }
    }

    public let formatVersion: Int
    public let exportedAt: Date
    public let records: [Entry]

    public init(exportedAt: Date, records: [Entry]) {
        self.formatVersion = Self.currentFormatVersion
        self.exportedAt = exportedAt
        self.records = records
    }

    private enum CodingKeys: String, CodingKey {
        case formatVersion
        case exportedAt
        case records
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        formatVersion = try container.decode(Int.self, forKey: .formatVersion)
        exportedAt = try container.decode(Date.self, forKey: .exportedAt)
        records = try container.decode([Entry].self, forKey: .records)
    }

    /// Every structural check an imported bundle must pass before any
    /// record is re-sealed or persisted.
    public func validate() throws {
        guard formatVersion == Self.currentFormatVersion else {
            throw MemoryStoreError.invalidBundle(field: "formatVersion")
        }
        guard records.count <= MemoryLimits.maxRecords else {
            throw MemoryStoreError.tooManyRecords
        }
        var seenIDs = Set<UUID>()
        for entry in records {
            guard seenIDs.insert(entry.id).inserted else {
                throw MemoryStoreError.invalidBundle(field: "records.id")
            }
            try MemoryValidation.validateLabel(entry.label)
            try MemoryValidation.validatePayload(entry.payload)
        }
    }

    public func encoded() throws -> Data {
        try validate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        do {
            return try encoder.encode(self)
        } catch {
            throw MemoryStoreError.invalidBundle(field: "encode")
        }
    }

    /// Decode an untrusted bundle file: size-capped before parsing,
    /// fully validated after. Throws; never returns a partial bundle.
    public static func decode(_ data: Data) throws -> MemoryExportBundle {
        guard data.count <= MemoryLimits.maxBundleBytes else {
            throw MemoryStoreError.bundleTooLarge
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let bundle: MemoryExportBundle
        do {
            bundle = try decoder.decode(MemoryExportBundle.self, from: data)
        } catch {
            throw MemoryStoreError.invalidBundle(field: "json")
        }
        try bundle.validate()
        return bundle
    }
}

/// How import treats a record ID that already exists in the store.
public enum MemoryImportMode: String, Sendable, Equatable {
    /// Refuse the whole import (default; nothing is overwritten).
    case rejectDuplicates
    /// Keep the existing record, import the rest.
    case skipDuplicates
}

public struct MemoryImportSummary: Sendable, Equatable {
    public let importedCount: Int
    public let skippedCount: Int

    public init(importedCount: Int, skippedCount: Int) {
        self.importedCount = importedCount
        self.skippedCount = skippedCount
    }
}

/// Shared label/payload validation for save, edit, and import.
public enum MemoryValidation {
    /// Generic label used when the owner saves without typing one.
    public static let defaultLabel = "Saved memory"

    /// Trimmed label, or the generic default when blank.
    public static func normalisedLabel(_ label: String) throws -> String {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let result = trimmed.isEmpty ? defaultLabel : trimmed
        try validateLabel(result)
        return result
    }

    public static func validateLabel(_ label: String) throws {
        guard label.count <= MemoryLimits.maxLabelCharacters else {
            throw MemoryStoreError.recordTooLarge(field: "label")
        }
    }

    public static func validatePayload(_ payload: MemoryPayload) throws {
        guard payload.note.count <= MemoryLimits.maxNoteCharacters else {
            throw MemoryStoreError.recordTooLarge(field: "note")
        }
        if let answer = payload.answerText,
           answer.count > MemoryLimits.maxAnswerCharacters {
            throw MemoryStoreError.recordTooLarge(field: "answerText")
        }
        if let photo = payload.photoData,
           photo.count > MemoryLimits.maxPhotoBytes {
            throw MemoryStoreError.recordTooLarge(field: "photoData")
        }
    }
}
