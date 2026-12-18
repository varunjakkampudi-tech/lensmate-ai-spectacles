import Foundation
import LensMateCore

/// Encrypted memories over the `MemoryStore` boundary. Plaintext exists
/// only transiently after an explicit recall or a warned export. If the
/// encrypted store cannot open, every action refuses — there is no
/// plaintext fallback store.
@MainActor
final class MemoriesViewModel: ObservableObject {
    @Published private(set) var records: [MemoryRecord] = []
    @Published var searchText = ""
    @Published var newLabel = ""
    @Published var newNote = ""
    @Published private(set) var recalledTitle = ""
    @Published private(set) var recalledText = ""
    @Published private(set) var exportedText: String?
    @Published private(set) var message = ""
    @Published private(set) var isBusy = false

    private let dependencies: AppDependencies
    private var store: (any MemoryStore)?

    init(dependencies: AppDependencies) {
        self.dependencies = dependencies
    }

    var filteredRecords: [MemoryRecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return records }
        return records.filter { $0.label.localizedCaseInsensitiveContains(query) }
    }

    private func requireStore() -> (any MemoryStore)? {
        if let store { return store }
        store = dependencies.makeMemoryStore()
        if store == nil {
            message = "Encrypted storage is unavailable. Memories are refused, not stored in plain text."
        }
        return store
    }

    func load() async {
        guard let store = requireStore(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            records = try await store.list()
        } catch {
            message = "Memories could not be read. Nothing was changed."
        }
    }

    func saveNew() async {
        guard let store = requireStore(), !isBusy else { return }
        let label = newLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let note = newNote.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !label.isEmpty, !note.isEmpty else {
            message = "Add a label and a note first."
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            _ = try await store.save(MemoryPayload(note: note), label: label)
            newLabel = ""
            newNote = ""
            message = "Memory saved encrypted on this phone."
            records = try await store.list()
        } catch {
            message = "Memory could not be saved. Nothing was stored."
        }
    }

    func recall(_ record: MemoryRecord) async {
        guard let store = requireStore(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let payload = try await store.recall(id: record.id)
            recalledTitle = record.label
            recalledText = [payload.note, payload.answerText ?? ""]
                .filter { !$0.isEmpty }
                .joined(separator: "\n\n")
            message = ""
        } catch {
            recalledTitle = ""
            recalledText = ""
            message = "This memory could not be decrypted. It was left unchanged."
        }
    }

    func delete(_ record: MemoryRecord) async {
        guard let store = requireStore(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            try await store.delete(id: record.id)
            if recalledTitle == record.label {
                recalledTitle = ""
                recalledText = ""
            }
            records = try await store.list()
            message = "Memory deleted."
        } catch {
            message = "Memory could not be deleted."
        }
    }

    /// Plaintext export. The view shows the export warning and gets an
    /// explicit acknowledgement before calling this.
    func exportAll() async {
        guard let store = requireStore(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let data = try await store.exportAll()
            exportedText = String(data: data, encoding: .utf8)
            message = exportedText == nil
                ? "Export could not be prepared."
                : "Export ready. It is plain text — share it only where you trust."
        } catch {
            exportedText = nil
            message = "Export failed. Nothing left this phone."
        }
    }
}
