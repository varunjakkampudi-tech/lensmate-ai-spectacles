import Foundation
import LensMateCore

// BLE transport boundary. CoreBluetooth types are deliberately kept behind
// this protocol so LensMateCore stays testable without a radio. The GATT
// profile and fragmentation are defined in docs/ble-gatt.md; the pure
// fragment mirror is GATTProfile.swift and the CoreBluetooth central
// structure is CoreBluetoothGlassesLink.swift. Neither is compiled in
// this repository's Linux CI (no Swift toolchain) nor device-verified:
// pairing, bonding, MTU, and background behaviour MUST be proven on an
// iPhone with real glasses before any claim is made.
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
    case notPaired
    case timeout
    /// Protocol session layer (hello/pairing/auth/sealed frames) not
    /// available, so pairing/reconnect fail closed instead of reporting
    /// a bonded-but-unauthenticated link as paired.
    case sessionLayerUnavailable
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
    /// Send one encoded protocol frame (protocol/ codec) on the control
    /// channel. Frames are session-encrypted by the session layer
    /// before reaching the radio.
    func send(frame: Data) async throws
    /// Send on a scheduling channel (docs/ble-gatt.md): sealed
    /// media_chunk frames are bulk; everything else is control, so
    /// cancel/stop_speech can overtake a fragmenting bulk frame.
    func send(frame: Data, channel: BLEChannel) async throws
    /// Stream of decoded inbound frames. Ends on disconnect.
    var inboundFrames: AsyncStream<Data> { get }
    var state: DeviceState { get async }
}

extension GlassesLink {
    public func send(frame: Data, channel: BLEChannel) async throws {
        // Default for links without channel scheduling. The
        // CoreBluetooth central overrides this with real channels.
        _ = channel
        try await send(frame: frame)
    }
}
