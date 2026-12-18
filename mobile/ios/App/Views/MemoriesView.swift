import LensMateCore
import SwiftUI

/// Encrypted memories: search by label, recall on explicit tap, delete
/// with confirmation, export only after the plain-text warning is
/// acknowledged. Labels are typed by the owner, never derived from
/// image content.
struct MemoriesView: View {
    @ObservedObject var memories: MemoriesViewModel
    @State private var recordToDelete: MemoryRecord?
    @State private var showExportWarning = false

    var body: some View {
        Screen(title: MediaMemoryPresentation.memoriesTitle) {
            RuledSection(title: "Saved") {
                TextField(MediaMemoryPresentation.searchPlaceholder, text: $memories.searchText)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .accessibilityLabel("Search saved memories by label")
                if memories.filteredRecords.isEmpty {
                    Text(MediaMemoryPresentation.emptyMemoriesDetail)
                        .font(.body)
                        .foregroundStyle(AppTheme.muted)
                }
                ForEach(memories.filteredRecords) { record in
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(record.label).font(.body.weight(.semibold))
                            Text(record.createdAt, style: .date)
                                .font(.caption)
                                .foregroundStyle(AppTheme.muted)
                        }
                        Spacer()
                        Button("Recall") { Task { await memories.recall(record) } }
                            .frame(minHeight: AppTheme.minimumTarget)
                            .accessibilityLabel("Recall memory \(record.label)")
                        Button("Delete") { recordToDelete = record }
                            .frame(minHeight: AppTheme.minimumTarget)
                            .foregroundStyle(AppTheme.danger)
                            .accessibilityLabel("Delete memory \(record.label)")
                    }
                    Divider().overlay(AppTheme.hairline)
                }
            }

            if !memories.recalledText.isEmpty {
                RuledSection(title: memories.recalledTitle) {
                    Text(memories.recalledText)
                        .font(.body)
                        .textSelection(.enabled)
                }
            }

            RuledSection(title: "Remember something") {
                TextField("Label", text: $memories.newLabel)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .accessibilityLabel("Memory label")
                TextField("Note", text: $memories.newNote, axis: .vertical)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .accessibilityLabel("Memory note")
                PrimaryButton(title: "Save encrypted", isEnabled: !memories.isBusy) {
                    Task { await memories.saveNew() }
                }
                .accessibilityHint("Saves the note encrypted on this phone only")
            }

            RuledSection(title: "Export") {
                Text("Export creates plain text outside the encrypted store.")
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                SecondaryButton(title: "Export all memories", isEnabled: !memories.isBusy) {
                    showExportWarning = true
                }
                if let exported = memories.exportedText {
                    ShareLink(item: exported) {
                        Text("Share exported memories")
                            .font(.body.weight(.semibold))
                            .frame(maxWidth: .infinity, minHeight: AppTheme.minimumTarget)
                    }
                    .accessibilityHint("Shares the plain-text export you just created")
                }
            }

            if !memories.message.isEmpty {
                Text(memories.message)
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                    .accessibilityLabel(memories.message)
            }
        }
        .task { await memories.load() }
        .confirmationDialog(
            MediaMemoryPresentation.deleteMemoryLabel,
            isPresented: Binding(
                get: { recordToDelete != nil },
                set: { if !$0 { recordToDelete = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Delete", role: .destructive) {
                if let record = recordToDelete {
                    Task { await memories.delete(record) }
                }
                recordToDelete = nil
            }
            Button("Cancel", role: .cancel) { recordToDelete = nil }
        } message: {
            Text(MediaMemoryPresentation.deleteMemoryDetail)
        }
        .confirmationDialog(
            MemoryExportWarning.title,
            isPresented: $showExportWarning,
            titleVisibility: .visible
        ) {
            Button("I understand — export plain text") {
                Task { await memories.exportAll() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(MemoryExportWarning.body)
        }
    }
}
