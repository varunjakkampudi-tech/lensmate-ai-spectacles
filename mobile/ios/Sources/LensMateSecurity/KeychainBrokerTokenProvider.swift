import Foundation
import LensMateBroker

/// Broker device token from the Keychain boundary. The token is read
/// per send, held only for the request, and never logged, persisted
/// elsewhere, or included in an error. Provider API keys never reach
/// the phone at all; this token only authenticates the device to the
/// broker.
public struct KeychainBrokerTokenProvider: BrokerTokenProviding {
    private let store: KeychainStore

    public init(store: KeychainStore = KeychainStore()) {
        self.store = store
    }

    public func brokerToken() async throws -> String {
        let data = try store.get(account: SecretAccount.brokerDeviceToken)
        guard let token = String(data: data, encoding: .utf8), !token.isEmpty else {
            throw BrokerError.tokenUnavailable
        }
        return token
    }
}
