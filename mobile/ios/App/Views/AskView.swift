import LensMateCore
import SwiftUI

/// Deliberate ask. Capture starts only from the glasses control; this
/// screen holds the question, the per-send cloud consent (default off),
/// and the answer as text. Speech is private-route-only and currently
/// text-only until route detection is device-proven — never the phone
/// speaker.
struct AskView: View {
    @ObservedObject var app: AppModel
    @ObservedObject var ask: AskViewModel

    var body: some View {
        Screen(title: "Ask") {
            RuledSection(title: "Capture") {
                StatusRow(
                    label: "Capture",
                    value: ask.captureJPEG == nil ? "None yet" : "Received and verified")
                Text("Use the glasses control to capture. The phone cannot start a capture.")
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                if app.device.microphoneMuted && app.device.isPaired {
                    StatusBanner(presentation: MediaMemoryPresentation.privateAudioTextOnly(
                        reason: "Microphone is muted. Questions are refused before capture."))
                }
            }

            RuledSection(title: "Question") {
                TextField("What do you want to ask?", text: $ask.question, axis: .vertical)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .accessibilityLabel("Question")
                Toggle("Send this capture to the cloud for this ask only", isOn: $ask.consentGranted)
                    .font(.body)
                    .tint(AppTheme.accent)
                    .accessibilityHint("Consent applies to one send and turns itself off")
                if let reason = ask.blockReason {
                    Text(reason)
                        .font(.body)
                        .foregroundStyle(AppTheme.warn)
                        .accessibilityLabel("Ask is blocked. \(reason)")
                }
                PrimaryButton(title: ask.isSending ? "Asking…" : "Ask", isEnabled: ask.canSend) {
                    Task { await ask.send() }
                }
                .accessibilityHint("Sends the question and capture only if consent is on")
            }

            if !ask.answerText.isEmpty {
                RuledSection(title: "Answer") {
                    Text(ask.answerText)
                        .font(.body)
                        .textSelection(.enabled)
                        .accessibilityLabel("Answer. \(ask.answerText)")
                    StatusBanner(presentation: MediaMemoryPresentation.privateAudioTextOnly(
                        reason: ask.audioStatus))
                }
            }

            if !ask.message.isEmpty {
                Text(ask.message)
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                    .accessibilityLabel(ask.message)
            }
        }
    }
}
