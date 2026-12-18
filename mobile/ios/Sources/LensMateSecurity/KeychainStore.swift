import Foundation
#if canImport(Security)
import Security
#endif
import LensMateCore

// Keychain-backed secret storage. Production rules:
// - Memory encryption key, pairing private key, and broker device token live
//   ONLY here (kSecAttrAccessibleWhenUnlockedThisDeviceOnly, no iCloud sync,
//   no backup export). Never in UserDefaults, files, logs, or the repo.
// - Provider API keys never reach the phone at all (broker holds them).
// This file compiles on Apple platforms; it has NOT been device-verified yet.

public enum KeychainError: Error, Sendable, Equatable {
    case unavailable
    case status(OSStatus)
    case notFound
}

public struct KeychainStore: Sendable {
    public let service: String
    public init(service: String = "tech.lensmate.companion") {
        self.service = service
    }

    private func baseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    public func set(_ data: Data, account: String) throws {
        #if canImport(Security)
        var query = baseQuery(account: account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let updateStatus = SecItemUpdate(
                baseQuery(account: account) as CFDictionary,
                [kSecValueData as String: data] as CFDictionary
            )
            guard updateStatus == errSecSuccess else { throw KeychainError.status(updateStatus) }
            return
        }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        #else
        throw KeychainError.unavailable
        #endif
    }

    public func get(account: String) throws -> Data {
        #if canImport(Security)
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { throw KeychainError.notFound }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainError.status(status)
        }
        return data
        #else
        throw KeychainError.unavailable
        #endif
    }

    public func delete(account: String) throws {
        #if canImport(Security)
        let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status)
        }
        #else
        throw KeychainError.unavailable
        #endif
    }
}

public enum SecretAccount {
    public static let memoryKey = "memory-encryption-key"
    /// 32-byte Ed25519 identity seed (IdentityStore.swift). The only
    /// long-term protocol secret on the phone; never transmitted.
    public static let pairingPrivateKey = "pairing-private-key"
    /// Paired glasses identity record (public key + fingerprint;
    /// stored in the Keychain for integrity, see IdentityStore.swift).
    public static let pairedGlassesIdentity = "paired-glasses-identity"
    public static let brokerDeviceToken = "broker-device-token"
}
