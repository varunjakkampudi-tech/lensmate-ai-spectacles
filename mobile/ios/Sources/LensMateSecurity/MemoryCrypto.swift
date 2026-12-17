import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
import LensMateCore

// Memory encryption boundary. Records persist ciphertext only
// (`MemoryRecord.ciphertext`); plaintext exists transiently in memory
// after explicit recall. The 256-bit key lives in the Keychain
// (`SecretAccount.memoryKey`, WhenUnlockedThisDeviceOnly) and is never
// stored beside the records, logged, or included in an error.
// Not device-verified: CryptoKit/Keychain behaviour here has not run
// on a physical iPhone in this repository's Linux CI.

public enum MemoryCryptoError: Error, Sendable, Equatable {
    case unavailable
    case invalidKeyLength
    case emptyPlaintext
    case ciphertextTooShort
    case sealFailed
    /// Authentication failed: wrong key, wrong record binding, or
    /// tampered ciphertext. Never fall back to partial plaintext.
    case openFailed
    case payloadEncodingFailed
    case payloadDecodingFailed
}

/// Source of the raw 32-byte memory key. Production conformance is
/// `KeychainMemoryKeyProvider`; tests inject a fixed fake key.
public protocol MemoryKeyProviding: Sendable {
    func memoryKeyData() throws -> Data
}

/// Seal/open boundary so storage code never touches key material or
/// cipher details directly. `associatedData` binds a ciphertext to its
/// record; opening with different associated data must fail.
public protocol MemoryCipher: Sendable {
    /// Returns the AES-GCM combined box: nonce || ciphertext || tag,
    /// with a fresh random nonce per seal.
    func seal(_ plaintext: Data, associatedData: Data) throws -> Data
    func open(_ combinedBox: Data, associatedData: Data) throws -> Data
}

public struct CryptoKitMemoryCipher: MemoryCipher {
    public static let keyBytes = 32
    public static let nonceBytes = 12
    public static let tagBytes = 16

    private let keyProvider: any MemoryKeyProviding

    public init(keyProvider: any MemoryKeyProviding) {
        self.keyProvider = keyProvider
    }

    public func seal(_ plaintext: Data, associatedData: Data) throws -> Data {
        guard !plaintext.isEmpty else {
            throw MemoryCryptoError.emptyPlaintext
        }
        #if canImport(CryptoKit)
        let key = try symmetricKey()
        do {
            let sealedBox = try AES.GCM.seal(
                plaintext,
                using: key,
                authenticating: associatedData
            )
            guard let combined = sealedBox.combined else {
                throw MemoryCryptoError.sealFailed
            }
            return combined
        } catch let error as MemoryCryptoError {
            throw error
        } catch {
            throw MemoryCryptoError.sealFailed
        }
        #else
        throw MemoryCryptoError.unavailable
        #endif
    }

    public func open(_ combinedBox: Data, associatedData: Data) throws -> Data {
        let minimumBytes = Self.nonceBytes + Self.tagBytes + 1
        guard combinedBox.count >= minimumBytes else {
            throw MemoryCryptoError.ciphertextTooShort
        }
        #if canImport(CryptoKit)
        let key = try symmetricKey()
        do {
            let sealedBox = try AES.GCM.SealedBox(combined: combinedBox)
            return try AES.GCM.open(
                sealedBox,
                using: key,
                authenticating: associatedData
            )
        } catch let error as MemoryCryptoError {
            throw error
        } catch {
            throw MemoryCryptoError.openFailed
        }
        #else
        throw MemoryCryptoError.unavailable
        #endif
    }

    #if canImport(CryptoKit)
    private func symmetricKey() throws -> SymmetricKey {
        let keyData = try keyProvider.memoryKeyData()
        guard keyData.count == Self.keyBytes else {
            throw MemoryCryptoError.invalidKeyLength
        }
        return SymmetricKey(data: keyData)
    }
    #endif
}

/// Keychain-backed key provider. Generates the key once, on first use,
/// and stores only the raw key bytes in the Keychain. Deleting that
/// Keychain item makes existing records unrecoverable by design; the
/// UI must say so before any "forget"/reset action that removes it.
public struct KeychainMemoryKeyProvider: MemoryKeyProviding {
    private let store: KeychainStore

    public init(store: KeychainStore = KeychainStore()) {
        self.store = store
    }

    public func memoryKeyData() throws -> Data {
        do {
            let existing = try store.get(account: SecretAccount.memoryKey)
            guard existing.count == CryptoKitMemoryCipher.keyBytes else {
                throw MemoryCryptoError.invalidKeyLength
            }
            return existing
        } catch KeychainError.notFound {
            #if canImport(CryptoKit)
            let generated = SymmetricKey(size: .bits256)
            let keyData = generated.withUnsafeBytes { Data(Array($0)) }
            try store.set(keyData, account: SecretAccount.memoryKey)
            return keyData
            #else
            throw MemoryCryptoError.unavailable
            #endif
        }
    }
}

/// Ciphertext-only record construction/recall. The record ID is bound
/// as associated data so a ciphertext cannot be transplanted into a
/// different record and still open.
public struct MemoryRecordCipher: Sendable {
    private let cipher: any MemoryCipher

    public init(cipher: any MemoryCipher) {
        self.cipher = cipher
    }

    public static func production() -> MemoryRecordCipher {
        MemoryRecordCipher(
            cipher: CryptoKitMemoryCipher(keyProvider: KeychainMemoryKeyProvider())
        )
    }

    private func associatedData(for recordID: UUID) -> Data {
        Data("lensmate-memory-v1:\(recordID.uuidString)".utf8)
    }

    public func sealRecord(
        _ payload: MemoryPayload,
        label: String,
        id: UUID = UUID(),
        createdAt: Date = Date()
    ) throws -> MemoryRecord {
        let plaintext: Data
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            plaintext = try encoder.encode(payload)
        } catch {
            throw MemoryCryptoError.payloadEncodingFailed
        }
        let ciphertext = try cipher.seal(
            plaintext,
            associatedData: associatedData(for: id)
        )
        return MemoryRecord(
            id: id,
            createdAt: createdAt,
            ciphertext: ciphertext,
            label: label
        )
    }

    public func openRecord(_ record: MemoryRecord) throws -> MemoryPayload {
        let plaintext = try cipher.open(
            record.ciphertext,
            associatedData: associatedData(for: record.id)
        )
        do {
            return try JSONDecoder().decode(MemoryPayload.self, from: plaintext)
        } catch {
            throw MemoryCryptoError.payloadDecodingFailed
        }
    }
}
