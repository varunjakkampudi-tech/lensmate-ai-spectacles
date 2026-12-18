import Foundation
import LensMateCore

// Identity storage boundary for the session authenticator.
//
// What is stored, and where:
// - The phone's Ed25519 identity seed (the only long-term secret on
//   the phone for this protocol) in the Keychain under
//   `SecretAccount.pairingPrivateKey`, WhenUnlockedThisDeviceOnly,
//   no iCloud sync, no backup export (KeychainStore rules). It is
//   generated on-device on first use and never transmitted; there is
//   no backup/export by design, so losing it means forget + re-pair
//   with a fresh identity.
// - The paired glasses identity (deviceId + public key + fingerprint;
//   public values whose *integrity* is the security property:
//   swapping the public key re-pairs the phone) in the Keychain under
//   `SecretAccount.pairedGlassesIdentity`, for the same protection.
//
// Not stored: session keys (memory only, zeroized on close),
// ephemeral keys (single attempt), pairing codes, media.
//
// Fail-closed rules: a stored seed of the wrong length, an
// undecodable peer record, or a peer record whose fingerprint does
// not match its public key is corruption/tampering and throws; the
// store never silently generates a replacement identity over an
// existing pairing or trusts a mismatched record. The peer record is
// written only after owner-confirmed first pairing completes mutual
// auth (SessionAuthenticator), never on first sight of a
// pairing_request.
//
// Not device-verified: Keychain behaviour here has not run on a
// physical iPhone in this repository's Linux CI.

/// The paired glasses identity as persisted after owner-confirmed
/// pairing. Public values only.
public struct PairedGlassesIdentity: Codable, Sendable, Equatable {
    public var deviceID: String
    public var publicKeyHex: String
    public var fingerprintHex: String

    public init(deviceID: String, publicKeyHex: String, fingerprintHex: String) {
        self.deviceID = deviceID
        self.publicKeyHex = publicKeyHex
        self.fingerprintHex = fingerprintHex
    }

    /// Shape + fingerprint-binding check. Ed25519 public keys are
    /// exactly 32 bytes in protocol v2; the wider codec range exists
    /// for the reserved ecdsa_p256_sha256 value, which v2 auth
    /// rejects, so a longer key here is never acceptable.
    public func validate() throws {
        guard Hex.isLowerHex(
            publicKeyHex,
            chars: ProtocolConstants.Session.identityPublicKeyBytes * 2)
        else { throw sessionValidation("pairedGlasses.publicKeyHex") }
        guard Hex.isLowerHex(
            fingerprintHex,
            chars: ProtocolConstants.Session.fingerprintBytes * 2)
        else { throw sessionValidation("pairedGlasses.fingerprintHex") }
        guard try SessionAuth.fingerprintMatches(
            publicKeyHex: publicKeyHex, fingerprintHex: fingerprintHex)
        else { throw SessionError.fingerprintMismatch }
    }
}

/// Storage the authenticator depends on. Production conformance is
/// `KeychainIdentityStore`; tests inject `InMemoryIdentityStore`.
public protocol IdentityStoring: Sendable {
    /// Load the phone identity, generating and persisting it on
    /// first use. Throws on corrupt stored material instead of
    /// replacing it.
    func loadOrCreateIdentity() throws -> IdentityKeyPair
    /// The paired glasses identity, or nil when unpaired. Throws on
    /// a corrupt/mismatched record instead of returning it.
    func loadPairedGlasses() throws -> PairedGlassesIdentity?
    /// Persist the paired glasses identity. Call only after
    /// owner-confirmed pairing and mutual auth have succeeded.
    func savePairedGlasses(_ identity: PairedGlassesIdentity) throws
    /// Delete the paired glasses identity AND the phone identity
    /// seed (forget/unpair). Re-pairing afterwards starts from a
    /// fresh phone identity; the glasses must forget their side too.
    func deletePairing() throws
}

public struct KeychainIdentityStore: IdentityStoring {
    private let store: KeychainStore

    public init(store: KeychainStore = KeychainStore()) {
        self.store = store
    }

    public func loadOrCreateIdentity() throws -> IdentityKeyPair {
        do {
            let seed = try store.get(account: SecretAccount.pairingPrivateKey)
            // Wrong-length seed throws in IdentityKeyPair(seed:) and
            // is never overwritten here.
            return try IdentityKeyPair(seed: seed)
        } catch KeychainError.notFound {
            let identity = try IdentityKeyPair()
            try store.set(identity.seed, account: SecretAccount.pairingPrivateKey)
            return identity
        }
    }

    public func loadPairedGlasses() throws -> PairedGlassesIdentity? {
        let data: Data
        do {
            data = try store.get(account: SecretAccount.pairedGlassesIdentity)
        } catch KeychainError.notFound {
            return nil
        }
        let identity: PairedGlassesIdentity
        do {
            identity = try JSONDecoder().decode(PairedGlassesIdentity.self, from: data)
        } catch {
            throw sessionValidation("pairedGlasses")
        }
        try identity.validate()
        return identity
    }

    public func savePairedGlasses(_ identity: PairedGlassesIdentity) throws {
        try identity.validate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data: Data
        do {
            data = try encoder.encode(identity)
        } catch {
            throw sessionValidation("pairedGlasses")
        }
        try store.set(data, account: SecretAccount.pairedGlassesIdentity)
    }

    public func deletePairing() throws {
        // Delete the peer record first: if seed deletion then fails,
        // the phone is unpaired (safe) rather than paired to a
        // glasses identity whose phone key is gone.
        try store.delete(account: SecretAccount.pairedGlassesIdentity)
        try store.delete(account: SecretAccount.pairingPrivateKey)
    }
}

/// In-memory store for tests and previews. Holds the identity seed in
/// process memory only; never use in production.
public final class InMemoryIdentityStore: IdentityStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var seed: Data?
    private var pairedGlasses: PairedGlassesIdentity?

    public init(seed: Data? = nil, pairedGlasses: PairedGlassesIdentity? = nil) {
        self.seed = seed
        self.pairedGlasses = pairedGlasses
    }

    public func loadOrCreateIdentity() throws -> IdentityKeyPair {
        lock.lock()
        defer { lock.unlock() }
        if let seed {
            return try IdentityKeyPair(seed: seed)
        }
        let identity = try IdentityKeyPair()
        seed = identity.seed
        return identity
    }

    public func loadPairedGlasses() throws -> PairedGlassesIdentity? {
        lock.lock()
        defer { lock.unlock() }
        try pairedGlasses?.validate()
        return pairedGlasses
    }

    public func savePairedGlasses(_ identity: PairedGlassesIdentity) throws {
        try identity.validate()
        lock.lock()
        defer { lock.unlock() }
        pairedGlasses = identity
    }

    public func deletePairing() throws {
        lock.lock()
        defer { lock.unlock() }
        pairedGlasses = nil
        seed = nil
    }
}
