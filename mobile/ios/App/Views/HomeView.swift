import SwiftUI

/// Truthful status at a glance. Unpaired, muted, disconnected, and
/// text-only are first-class visible states; nothing here is simulated
/// or filled in when the glasses have not reported it.
struct HomeView: View {
    @ObservedObject var app: AppModel
    @Binding var selectedTab: Int

    var body: some View {
        Screen(title: "LensMate") {
            Text("Ask about what you see. Capture is deliberate, answers stay private, and memories are saved only when you choose.")
                .font(.body)

            RuledSection(title: "Glasses") {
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
                if let reason = app.device.askBlockReason {
                    Text(reason)
                        .font(.body)
                        .foregroundStyle(AppTheme.warn)
                }
            }

            RuledSection(title: "Do") {
                PrimaryButton(title: "Ask a question") { selectedTab = 1 }
                    .accessibilityHint("Opens the Ask tab")
                SecondaryButton(title: app.device.isPaired ? "Device settings" : "Pair glasses") {
                    selectedTab = 3
                }
                .accessibilityHint("Opens the Device tab")
                SecondaryButton(title: "Saved memories") { selectedTab = 2 }
                    .accessibilityHint("Opens the Memories tab")
            }

            RuledSection(title: "Privacy") {
                Text("No always-on recording. No capture light. A muted microphone refuses the question before any capture. Answers never play on the phone speaker.")
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
            }
        }
        .task { await app.refresh() }
    }
}
