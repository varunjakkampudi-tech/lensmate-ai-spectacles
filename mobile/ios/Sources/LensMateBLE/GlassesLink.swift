import Foundation
import LensMateCore

// BLE transport boundary. CoreBluetooth types are deliberately kept behind
// this protocol so LensMateCore stays testable without a radio. The real
// implementation (CBCentralManager, LE Secure Connections bonding, GATT
// characteristics for protocol frames, MTU negotiation, background restore)
// is pending hardware and MUST be device-verified before any claim is made.
//
// Security requirements for the implementation (docs/security.md):
// - Authenticated, encrypted link only; reject unpaired/replayed senders.
// - Pairing requires owner confirmation (numeric comparison) and fingerprint
//   match; mismatch aborts.
// - No capture/media/speech before session_ready; disconnect stops both.
// - Capture starts only from the glasses' physical control. The phone may
//   send only stop_speech / cancel control events.

public struct DiscoveredGlasses: Sendable, Equatable, Identifiable {
    public let id: String
    public let advertisedName: String?
    public let rssi: Int
    public init(id: String, advertisedName: String?, rssi: Int) {
        self.id = id
        self.advertisedName = advertisedName
        self.rssi = rssi
    }
}

public enum GlassesLinkError: Error, Sendable, Equatable {
    case bluetoothUnavailable
    case pairingRejected
    case fingerprintMismatch
    case authenticationFailed
    case disconnected
    case protocolViolation(String)
}

public protocol GlassesLink: Sendable {
    /// Scan for unpaired glasses. Must time out; never scan indefinitely.
    func scan(timeout: TimeInterval) async throws -> [DiscoveredGlasses]
    /// Pair with owner confirmation. `confirmCode` shows the numeric
    /// comparison code and returns the owner's decision.
    func pair(
        _ device: DiscoveredGlasses,
        confirmCode: @Sendable (String) async -> Bool
    ) async throws -> DeviceState
    /// Reconnect to the bonded glasses and re-authenticate a fresh session.
    func reconnect() async throws -> DeviceState
    func disconnect() async
    /// Forget bonding and delete pairing keys. Irreversible without re-pairing.
    func forget() async throws
    /// Send one encoded protocol frame (protocol/ codec). Frames are
    /// session-encrypted by the session layer before reaching the radio.
    func send(frame: Data) async throws
    /// Stream of decoded inbound frames. Ends on disconnect.
    var inboundFrames: AsyncStream<Data> { get }
    var state: DeviceState { get async }
}
