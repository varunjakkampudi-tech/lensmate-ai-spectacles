import XCTest
@testable import LensMateCore
import LensMateSecurity

/// Encrypted memory store completion: search/edit/export-with-warning/
/// import/delete over the existing MemoryCrypto/Keychain boundaries.
/// Keys, IDs, and dates are deterministic fixtures; no real secret or
/// personal data appears anywhere in this suite.
final class EncryptedMemoryStoreTests: XCTestCase {
    private struct FixedKeyProvider: MemoryKeyProviding {
        let keyData: Data
        func memoryKeyData() throws -> Data { keyData }
    }

    /// Ciphertext-only in-memory persistence fake (tests only).
    private final class FakePersistence: MemoryRecordPersisting, @unchecked Sendable {
        private let lock = NSLock()
        private var records: [MemoryRecord] = []

        func loadRecords() throws -> [MemoryRecord] {
            lock.lock()
            defer { lock.unlock() }
            return records
        }

        func saveRecords(_ newRecords: [MemoryRecord]) throws {
            lock.lock()
            defer { lock.unlock() }
            records = newRecords
        }

        func tamperFirstRecord() {
            lock.lock()
            defer { lock.unlock() }
            guard let first = records.first else { return }
            var ciphertext = first.ciphertext
            ciphertext[ciphertext.count - 1] ^= 0xFF
            records[0] = MemoryRecord(
                id: first.id,
                createdAt: first.createdAt,
                ciphertext: ciphertext,
                label: first.label
            )
        }
    }

    private final class DeterministicIDs: @unchecked Sendable {
        private var counter = 0
        func next() -> UUID {
            counter += 1
            return UUID(
                uuidString: String(
                    format: "00000000-0000-4000-8000-%012d",
                    counter
                )
            )!
        }
    }

    private func makeStore(
        persistence: FakePersistence,
        keyByte: UInt8 = 0x2A
    ) -> EncryptedMemoryStore {
        let ids = DeterministicIDs()
        return EncryptedMemoryStore(
            persistence: persistence,
            recordCipher: MemoryRecordCipher(
                cipher: CryptoKitMemoryCipher(
                    keyProvider: FixedKeyProvider(
                        keyData: Data(
                            repeating: keyByte,
                            count: CryptoKitMemoryCipher.keyBytes
                        )
                    )
                )
            ),
            now: { Date(timeIntervalSince1970: 1_700_000_000) },
            makeID: { ids.next() }
        )
    }

    private func requireCryptoKit() throws {
        #if !canImport(CryptoKit)
        throw XCTSkip("CryptoKit unavailable on this platform")
        #endif
    }

    private func assertThrows<T>(
        _ expected: MemoryStoreError,
        _ operation: () async throws -> T
    ) async {
        do {
            _ = try await operation()
            XCTFail("Expected \(expected)")
        } catch let error as MemoryStoreError {
            XCTAssertEqual(error, expected)
        } catch {
            XCTFail("Expected \(expected), got \(error)")
        }
    }

    func testSaveListRecallPersistsCiphertextOnly() async throws {
        try requireCryptoKit()
        let persistence = FakePersistence()
        let store = makeStore(persistence: persistence)
        let payload = MemoryPayload(
            note: "A saved note about a blue door.",
            photoData: Data([0xFF, 0xD8, 0xFF, 0xE0]),
            answerText: "A short answer."
        )
        let record = try await store.save(payload, label: "  Front door  ")
        XCTAssertEqual(record.label, "Front door")
        let listed = try await store.list()
        XCTAssertEqual(listed.map { $0.id }, [record.id])
        // At rest: neither note nor answer appears in stored records.
        let stored = try persistence.loadRecords()
        XCTAssertEqual(stored.count, 1)
        XCTAssertNil(stored[0].ciphertext.range(of: Data("blue door".utf8)))
        XCTAssertNil(stored[0].ciphertext.range(of: Data("short answer".utf8)))
        let recalled = try await store.recall(id: record.id)
        XCTAssertEqual(recalled, payload)
        await assertThrows(.notFound) {
            try await store.recall(id: UUID())
        }
    }

    func testSearchMatchesLabelNoteAndAnswer() async throws {
        try requireCryptoKit()
        let store = makeStore(persistence: FakePersistence())
        _ = try await store.save(
            MemoryPayload(note: "Keys are in the top drawer."),
            label: "Keys"
        )
        _ = try await store.save(
            MemoryPayload(
                note: "A saved note.",
                answerText: "The drawer is wooden."
            ),
            label: "Furniture"
        )
        _ = try await store.save(
            MemoryPayload(note: "Water the plants."),
            label: "Plants"
        )
        // Case-insensitive across label, note, and answer text.
        let drawerHits = try await store.search(MemorySearchQuery("DRAWER"))
        XCTAssertEqual(drawerHits.count, 2)
        let labelHits = try await store.search(MemorySearchQuery("plants"))
        XCTAssertEqual(labelHits.map { $0.record.label }, ["Plants"])
        let all = try await store.search(MemorySearchQuery("  "))
        XCTAssertEqual(all.count, 3)
        let none = try await store.search(MemorySearchQuery("absent"))
        XCTAssertTrue(none.isEmpty)
    }

    func testEditPreservesIdentityAndDeleteIsExplicit() async throws {
        try requireCryptoKit()
        let store = makeStore(persistence: FakePersistence())
        let record = try await store.save(
            MemoryPayload(note: "First version."),
            label: "Draft"
        )
        let edited = try await store.edit(
            id: record.id,
            payload: MemoryPayload(note: "Second version."),
            label: "Final"
        )
        XCTAssertEqual(edited.id, record.id)
        XCTAssertEqual(edited.createdAt, record.createdAt)
        XCTAssertEqual(edited.label, "Final")
        XCTAssertNotEqual(edited.ciphertext, record.ciphertext)
        let recalled = try await store.recall(id: record.id)
        XCTAssertEqual(recalled.note, "Second version.")

        await assertThrows(.notFound) {
            try await store.edit(
                id: UUID(),
                payload: MemoryPayload(note: "Nope."),
                label: "Nope"
            )
        }
        try await store.delete(id: record.id)
        let remaining = try await store.list()
        XCTAssertTrue(remaining.isEmpty)
        await assertThrows(.notFound) {
            try await store.delete(id: record.id)
        }
    }

    func testExportRequiresAcknowledgementAndRoundTripsViaImport() async throws {
        try requireCryptoKit()
        let source = makeStore(persistence: FakePersistence())
        _ = try await source.save(
            MemoryPayload(note: "Exportable note."),
            label: "Export me"
        )
        // The parameterless form fails closed, always.
        await assertThrows(.exportWarningNotAcknowledged) {
            try await source.exportAll()
        }
        let bundleData = try await source.export(
            acknowledgement: .ownerConfirmed()
        )
        let bundle = try MemoryExportBundle.decode(bundleData)
        XCTAssertEqual(bundle.formatVersion, MemoryExportBundle.currentFormatVersion)
        XCTAssertEqual(bundle.records.count, 1)
        XCTAssertEqual(bundle.records[0].payload.note, "Exportable note.")

        // Import re-seals under the destination key: a store with a
        // different key can import and then recall.
        let destinationPersistence = FakePersistence()
        let destination = makeStore(
            persistence: destinationPersistence,
            keyByte: 0x2B
        )
        let summary = try await destination.importBundle(bundleData)
        XCTAssertEqual(summary, MemoryImportSummary(importedCount: 1, skippedCount: 0))
        let imported = try await destination.list()
        XCTAssertEqual(imported.count, 1)
        let recalled = try await destination.recall(id: imported[0].id)
        XCTAssertEqual(recalled.note, "Exportable note.")
        let stored = try destinationPersistence.loadRecords()
        XCTAssertNil(stored[0].ciphertext.range(of: Data("Exportable".utf8)))
    }

    func testImportDuplicatesRejectOrSkip() async throws {
        try requireCryptoKit()
        let store = makeStore(persistence: FakePersistence())
        _ = try await store.save(MemoryPayload(note: "Original."), label: "One")
        let bundleData = try await store.export(
            acknowledgement: .ownerConfirmed()
        )
        // Default: refuse the whole import, store unchanged.
        let existingID = try await store.list()[0].id
        await assertThrows(.importConflict(id: existingID)) {
            try await store.importBundle(bundleData)
        }
        let afterReject = try await store.list()
        XCTAssertEqual(afterReject.count, 1)
        // Skip mode keeps the existing record and imports the rest.
        let summary = try await store.importBundle(
            bundleData,
            mode: .skipDuplicates
        )
        XCTAssertEqual(summary, MemoryImportSummary(importedCount: 0, skippedCount: 1))
    }

    func testImportRejectsInvalidBundles() async throws {
        try requireCryptoKit()
        let store = makeStore(persistence: FakePersistence())
        await assertThrows(.invalidBundle(field: "json")) {
            try await store.importBundle(Data("not json".utf8))
        }
        let wrongVersion = """
        {"exportedAt":"2023-11-14T22:13:20Z","formatVersion":99,"records":[]}
        """
        await assertThrows(.invalidBundle(field: "formatVersion")) {
            try await store.importBundle(Data(wrongVersion.utf8))
        }
        let entry = MemoryExportBundle.Entry(
            id: UUID(uuidString: "00000000-0000-4000-8000-000000000001")!,
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            label: "One",
            payload: MemoryPayload(note: "Note.")
        )
        let duplicateBundle = MemoryExportBundle(
            exportedAt: Date(timeIntervalSince1970: 1_700_000_000),
            records: [entry, entry]
        )
        XCTAssertThrowsError(try duplicateBundle.encoded()) { error in
            XCTAssertEqual(
                error as? MemoryStoreError,
                .invalidBundle(field: "records.id")
            )
        }
        let remaining = try await store.list()
        XCTAssertTrue(remaining.isEmpty)
    }

    func testTamperedOrWrongKeyRecordFailsClosedEverywhere() async throws {
        try requireCryptoKit()
        let persistence = FakePersistence()
        let store = makeStore(persistence: persistence)
        let record = try await store.save(
            MemoryPayload(note: "Protected note."),
            label: "Protected"
        )
        persistence.tamperFirstRecord()
        do {
            _ = try await store.recall(id: record.id)
            XCTFail("Tampered record must not open")
        } catch let error as MemoryCryptoError {
            XCTAssertEqual(error, .openFailed)
        }
        // Search and export abort rather than skipping the bad record.
        do {
            _ = try await store.search(MemorySearchQuery("Protected"))
            XCTFail("Search must fail closed on a tampered record")
        } catch let error as MemoryCryptoError {
            XCTAssertEqual(error, .openFailed)
        }
        do {
            _ = try await store.export(acknowledgement: .ownerConfirmed())
            XCTFail("Export must fail closed on a tampered record")
        } catch let error as MemoryCryptoError {
            XCTAssertEqual(error, .openFailed)
        }
    }

    func testLabelDefaultsAndCaps() async throws {
        try requireCryptoKit()
        let store = makeStore(persistence: FakePersistence())
        let record = try await store.save(
            MemoryPayload(note: "Unlabelled."),
            label: "   "
        )
        XCTAssertEqual(record.label, MemoryValidation.defaultLabel)
        await assertThrows(.recordTooLarge(field: "label")) {
            try await store.save(
                MemoryPayload(note: "Note."),
                label: String(repeating: "a", count: MemoryLimits.maxLabelCharacters + 1)
            )
        }
        await assertThrows(.recordTooLarge(field: "note")) {
            try await store.save(
                MemoryPayload(
                    note: String(
                        repeating: "a",
                        count: MemoryLimits.maxNoteCharacters + 1
                    )
                ),
                label: "Long"
            )
        }
    }

    func testFilePersistenceRoundTripAndCorruptionFailsClosed() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("lensmate-memory-tests-\(UUID().uuidString)")
        let fileURL = directory.appendingPathComponent("memories.json")
        let persistence = FileMemoryRecordPersistence(fileURL: fileURL)
        XCTAssertEqual(try persistence.loadRecords(), [])
        let record = MemoryRecord(
            id: UUID(uuidString: "00000000-0000-4000-8000-000000000001")!,
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            ciphertext: Data([0x01, 0x02, 0x03]),
            label: "Saved item"
        )
        try persistence.saveRecords([record])
        XCTAssertEqual(try persistence.loadRecords(), [record])
        // Corruption reads as an error, never as an empty store.
        try Data("corrupt".utf8).write(to: fileURL)
        XCTAssertThrowsError(try persistence.loadRecords()) { error in
            XCTAssertEqual(error as? MemoryStoreError, .persistenceCorrupt)
        }
        try? FileManager.default.removeItem(at: directory)
    }

    func testDeleteAllEmptiesStore() async throws {
        try requireCryptoKit()
        let store = makeStore(persistence: FakePersistence())
        _ = try await store.save(MemoryPayload(note: "One."), label: "One")
        _ = try await store.save(MemoryPayload(note: "Two."), label: "Two")
        try await store.deleteAll()
        let remaining = try await store.list()
        XCTAssertTrue(remaining.isEmpty)
    }
}
