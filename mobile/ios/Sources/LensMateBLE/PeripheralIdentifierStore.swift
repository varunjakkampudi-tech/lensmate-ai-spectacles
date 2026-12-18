import Foundation

/// Persistence for the opaque CBPeripheral identifier used to reconnect
/// without scanning, bound to the paired glasses identity fingerprint.
///
/// Storage choice: UserDefaults, not the Keychain. The identifier is a
/// per-phone opaque UUID — not a credential, not the glasses MAC
/// address, and useless off this phone — and background state
/// restoration may need it before first unlock, where a
/// `WhenUnlockedThisDeviceOnly` Keychain item is unavailable. Integrity
/// does not come from storage: reconnect always re-runs mutual
/// authentication and checks the handshake fingerprint against the
/// stored one, so a tampered identifier can only cause a refused
/// reconnect, never a trusted link. The identifier must never leave
/// the phone (no broker, no logs, no analytics).
///
/// No silent replacement: saving a different identifier or fingerprint
/// over an existing record is refused unless the caller passes
/// `replacingExisting: true`, which only an explicit owner-confirmed
/// re-pair after forget may do. A corrupt record is also never
/// silently overwritten or deleted; it blocks saving until forget.
public struct PeripheralIdentifierRecord: Codable, Sendable, Equatable {
    /// Canonical UUID string of the CBPeripheral identifier.
    public let identifier: String
    /// Paired glasses identity fingerprint (hex) from the handshake,
    /// when known. Reconnect must match it exactly.
    public let identityFingerprint: String?
    public let savedAtEpochSeconds: Double

    public init(
        identifier: String,
        identityFingerprint: String?,
        savedAtEpochSeconds: Double
    ) {
        self.identifier = identifier
        self.identityFingerprint = identityFingerprint
        self.savedAtEpochSeconds = savedAtEpochSeconds
    }
}

public protocol PeripheralIdentifierStoring: Sendable {
    func loadRecord() -> PeripheralIdentifierRecord?
    /// True when stored bytes exist but do not decode/validate.
    /// Saving over them without explicit replacement is refused.
    var hasCorruptRecord: Bool { get }
    /// Save, refusing silent replacement of a different record.
    /// Returns whether the record was stored.
    @discardableResult
    func save(
        identifier: String,
        identityFingerprint: String?,
        replacingExisting: Bool
    ) -> Bool
    /// Forget: remove the record. Only from the owner-confirmed
    /// forget flow, together with pairing-key deletion.
    func clear()
}

extension PeripheralIdentifierStoring {
    public func load() -> String? { loadRecord()?.identifier }

    /// Shared replacement policy so every store behaves identically.
    func maySave(
        identifier: String,
        identityFingerprint: String?,
        replacingExisting: Bool
    ) -> Bool {
        guard UUID(uuidString: identifier) != nil else { return false }
        if hasCorruptRecord { return replacingExisting }
        guard let existing = loadRecord() else { return true }
        if replacingExisting { return true }
        guard existing.identifier == identifier else { return false }
        // Same peripheral: fingerprint may be filled in once, never
        // changed silently.
        if let stored = existing.identityFingerprint,
           let incoming = identityFingerprint,
           stored != incoming {
            return false
        }
        return true
    }
}

public final class InMemoryPeripheralIdentifierStore: PeripheralIdentifierStoring,
    @unchecked Sendable
{
    private let lock = NSLock()
    private var record: PeripheralIdentifierRecord?
    public init() {}

    public func loadRecord() -> PeripheralIdentifierRecord? {
        lock.lock()
        defer { lock.unlock() }
        return record
    }

    public var hasCorruptRecord: Bool { false }

    @discardableResult
    public func save(
        identifier: String,
        identityFingerprint: String?,
        replacingExisting: Bool = false
    ) -> Bool {
        guard maySave(
            identifier: identifier,
            identityFingerprint: identityFingerprint,
            replacingExisting: replacingExisting)
        else { return false }
        lock.lock()
        defer { lock.unlock() }
        record = PeripheralIdentifierRecord(
            identifier: identifier,
            identityFingerprint: identityFingerprint ?? record?.identityFingerprint,
            savedAtEpochSeconds: Date().timeIntervalSince1970)
        return true
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        record = nil
    }
}

/// Production store. One JSON record under one key in the app's own
/// defaults (privacy-manifest reason CA92.1 covers this access).
public final class UserDefaultsPeripheralIdentifierStore:
    PeripheralIdentifierStoring, @unchecked Sendable
{
    public static let defaultsKey = "pairedPeripheralIdentifierRecord.v1"

    private let defaults: UserDefaults
    private let lock = NSLock()

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public func loadRecord() -> PeripheralIdentifierRecord? {
        lock.lock()
        defer { lock.unlock() }
        return decodedRecordLocked()
    }

    public var hasCorruptRecord: Bool {
        lock.lock()
        defer { lock.unlock() }
        guard defaults.data(forKey: Self.defaultsKey) != nil else {
            return false
        }
        return decodedRecordLocked() == nil
    }

    @discardableResult
    public func save(
        identifier: String,
        identityFingerprint: String?,
        replacingExisting: Bool = false
    ) -> Bool {
        guard maySave(
            identifier: identifier,
            identityFingerprint: identityFingerprint,
            replacingExisting: replacingExisting)
        else { return false }
        lock.lock()
        defer { lock.unlock() }
        let record = PeripheralIdentifierRecord(
            identifier: identifier,
            identityFingerprint: identityFingerprint
                ?? decodedRecordLocked()?.identityFingerprint,
            savedAtEpochSeconds: Date().timeIntervalSince1970)
        guard let data = try? JSONEncoder().encode(record) else {
            return false
        }
        defaults.set(data, forKey: Self.defaultsKey)
        return true
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        defaults.removeObject(forKey: Self.defaultsKey)
    }

    private func decodedRecordLocked() -> PeripheralIdentifierRecord? {
        guard let data = defaults.data(forKey: Self.defaultsKey),
              let record = try? JSONDecoder().decode(
                PeripheralIdentifierRecord.self, from: data),
              UUID(uuidString: record.identifier) != nil,
              record.identityFingerprint?.isEmpty != true
        else { return nil }
        return record
    }
}
