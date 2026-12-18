import SwiftUI

/// Broker configuration and privacy facts. The token field is never
/// prefilled; the token lives only in the Keychain. Cloud consent is
/// per-send on the Ask tab — there is no always-allow switch here.
struct SettingsView: View {
    @ObservedObject var app: AppModel
    @ObservedObject var settings: SettingsViewModel

    var body: some View {
        Screen(title: "Settings") {
            RuledSection(title: "Broker") {
                Text("The broker answers consented asks. Provider keys stay on the broker, never on this phone.")
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                TextField("Broker address (https://…)", text: $settings.brokerURLText)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .autocorrectionDisabled()
                    .accessibilityLabel("Broker HTTPS address")
                SecondaryButton(title: "Save broker address") { settings.saveBrokerURL() }
                StatusRow(
                    label: "Device token",
                    value: settings.hasStoredToken ? "Saved in Keychain" : "Not saved")
                SecureField("Broker device token", text: $settings.tokenText)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .accessibilityLabel("Broker device token")
                    .accessibilityHint("Stored only in the Keychain, never shown again")
                SecondaryButton(title: "Save token in Keychain") { settings.saveToken() }
                if settings.hasStoredToken {
                    SecondaryButton(title: "Remove token", isDestructive: true) {
                        settings.removeToken()
                    }
                }
            }

            RuledSection(title: "Cloud consent") {
                Text("Consent is asked on every send and turns itself off after. Nothing is sent without it, and a muted microphone refuses the question before capture.")
                    .font(.body)
            }

            RuledSection(title: "Privacy") {
                StatusRow(label: "Memories", value: "Encrypted on this phone")
                StatusRow(label: "Audio", value: "Private route or text, never phone speaker")
                StatusRow(label: "Capture", value: "Deliberate only, from the glasses")
                StatusRow(label: "Tracking", value: "None")
            }

            RuledSection(title: "Diagnostics") {
                StatusRow(label: "Glasses link", value: app.linkDescription)
                StatusRow(
                    label: "App version",
                    value: Bundle.main.infoDictionary?["CFBundleShortVersionString"]
                        as? String ?? "Unknown")
                Text("Diagnostics contain no token, question, answer, or memory content.")
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
            }

            if !settings.message.isEmpty {
                Text(settings.message)
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                    .accessibilityLabel(settings.message)
            }
        }
    }
}
