import Foundation
import LensMateSecurity

/// Broker configuration. The base URL is not a secret and lives in user
/// defaults; the device token is a secret and lives only in the
/// Keychain (`SecretAccount.brokerDeviceToken`). The token field is
/// never prefilled, never logged, and is cleared after saving. Provider
/// API keys never reach the phone at all.
@MainActor
final class SettingsViewModel: ObservableObject {
    @Published var brokerURLText: String
    @Published var tokenText = ""
    @Published private(set) var hasStoredToken = false
    @Published private(set) var message = ""

    private let dependencies: AppDependencies

    init(dependencies: AppDependencies) {
        self.dependencies = dependencies
        brokerURLText = UserDefaults.standard.string(
            forKey: AppDependencies.brokerURLDefaultsKey) ?? ""
        refreshTokenState()
    }

    func saveBrokerURL() {
        let text = brokerURLText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: text), url.scheme == "https", url.host != nil else {
            message = "Enter a valid HTTPS broker address. Plain HTTP is refused."
            return
        }
        UserDefaults.standard.set(text, forKey: AppDependencies.brokerURLDefaultsKey)
        message = "Broker address saved."
    }

    func saveToken() {
        let token = tokenText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !token.isEmpty else {
            message = "Paste the broker device token first."
            return
        }
        do {
            try dependencies.keychain.set(
                Data(token.utf8), account: SecretAccount.brokerDeviceToken)
            tokenText = ""
            refreshTokenState()
            message = "Device token saved in the Keychain."
        } catch {
            message = "Token could not be saved in the Keychain."
        }
    }

    func removeToken() {
        do {
            try dependencies.keychain.delete(account: SecretAccount.brokerDeviceToken)
            tokenText = ""
            refreshTokenState()
            message = "Device token removed. Asks will be refused until one is saved."
        } catch {
            message = "Token could not be removed."
        }
    }

    private func refreshTokenState() {
        hasStoredToken = (try? dependencies.keychain.get(
            account: SecretAccount.brokerDeviceToken)) != nil
    }
}
