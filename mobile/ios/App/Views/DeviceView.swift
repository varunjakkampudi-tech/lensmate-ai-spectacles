import SwiftUI

/// Pairing and link control. Pairing needs owner confirmation of the
/// numeric comparison code; a mismatch or rejection pairs nothing.
/// Forget deletes bonding and pairing keys and is confirmed first.
struct DeviceView: View {
    @ObservedObject var app: AppModel
    @State private var showForgetConfirmation = false

    var body: some View {
        Screen(title: "Device") {
            RuledSection(title: "Status") {
                StatusRow(label: "Link", value: app.linkDescription)
                StatusRow(
                    label: "Battery",
                    value: app.device.batteryPercent.map { "\($0) percent" } ?? "Not reported")
                StatusRow(
                    label: "Microphone",
                    value: app.device.isPaired
                        ? (app.device.microphoneMuted ? "Muted (physical switch)" : "Not muted")
                        : "Not reported")
                StatusRow(
                    label: "Private audio",
                    value: app.device.privateAudioConnected
                        ? "Connected" : "Not connected — answers as text")
                if !app.device.lastError.isEmpty {
                    Text(app.device.lastError)
                        .font(.body)
                        .foregroundStyle(AppTheme.danger)
                }
            }

            if app.device.link == .unpaired || app.device.link == .error {
                RuledSection(title: "Pair") {
                    PrimaryButton(
                        title: app.isBusy ? "Scanning…" : "Scan for glasses",
                        isEnabled: !app.isBusy
                    ) {
                        Task { await app.scan() }
                    }
                    .accessibilityHint("Searches nearby for glasses for 15 seconds")
                    ForEach(app.discovered) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.advertisedName ?? "Glasses")
                                    .font(.body.weight(.semibold))
                                Text("Signal \(item.rssi)")
                                    .font(.caption)
                                    .foregroundStyle(AppTheme.muted)
                                    .monospacedDigit()
                            }
                            Spacer()
                            Button("Pair") { Task { await app.pair(item) } }
                                .frame(minHeight: AppTheme.minimumTarget)
                                .disabled(app.isBusy)
                                .accessibilityLabel(
                                    "Pair with \(item.advertisedName ?? "glasses")")
                        }
                        Divider().overlay(AppTheme.hairline)
                    }
                }
            }

            if app.device.link == .disconnected {
                RuledSection(title: "Reconnect") {
                    PrimaryButton(title: "Reconnect", isEnabled: !app.isBusy) {
                        Task { await app.reconnect() }
                    }
                    .accessibilityHint("Reconnects and re-authenticates the glasses")
                }
            }

            if app.device.link != .unpaired {
                RuledSection(title: "Manage") {
                    if app.device.isPaired {
                        SecondaryButton(title: "Disconnect", isEnabled: !app.isBusy) {
                            Task { await app.disconnect() }
                        }
                        .accessibilityHint("Stops capture and private audio")
                    }
                    SecondaryButton(
                        title: "Forget glasses", isDestructive: true, isEnabled: !app.isBusy
                    ) {
                        showForgetConfirmation = true
                    }
                    .accessibilityHint("Deletes pairing keys. Pairing again is required")
                }
            }

            if !app.message.isEmpty {
                Text(app.message)
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                    .accessibilityLabel(app.message)
            }
        }
        .task { await app.refresh() }
        .confirmationDialog(
            "Confirm pairing code",
            isPresented: Binding(
                get: { app.pendingPairingCode != nil },
                set: { if !$0 { app.resolvePairingConfirmation(.codesMismatch) } }
            ),
            titleVisibility: .visible
        ) {
            Button("Codes match — pair") { app.resolvePairingConfirmation(.codesMatch) }
            if (app.pendingPairingPrompt?.repeatsRemaining ?? 0) > 0 {
                Button("Repeat code on glasses") {
                    app.resolvePairingConfirmation(.repeatCode)
                }
            }
            Button("Codes do not match", role: .destructive) {
                app.resolvePairingConfirmation(.codesMismatch)
            }
        } message: {
            Text("Check this code matches the glasses, then confirm: \(app.pendingPairingCode ?? "")")
        }
        .confirmationDialog(
            "Forget glasses?",
            isPresented: $showForgetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Forget", role: .destructive) { Task { await app.forget() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This deletes the pairing and its keys from this phone. The glasses must forget this phone too, and pairing again is required.")
        }
    }
}
