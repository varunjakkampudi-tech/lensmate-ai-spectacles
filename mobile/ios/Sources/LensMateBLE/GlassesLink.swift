import Foundation
import LensMateCore

// BLE transport boundary. CoreBluetooth types are deliberately kept behind
// this protocol so LensMateCore stays testable without a radio. The GATT
// profile and fragmentation are defined in docs/ble-gatt.md; the pure
// fragment mirror is GATTProfile.swift and the CoreBluetooth central
// structure is CoreBluetoothGlassesLink.swift. The protocol v2 session
// authenticator (hello/pairing/mutual auth/sealed session_ready) is
// LensMateSessionAuthenticator in LensMateSecurity. None of this is
// compiled in Linux CI; it is built in the iOS Simulator target but not
// device-verified: pairing, bonding, MTU, and background behaviour MUST
// be proven on an iPhone with real glasses before any claim is made.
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
    /// Pair with owner confirmation. `ownerDecision` shows the
    /// numeric comparison code (and repeats remaining) and returns
    /// the owner's explicit decision: codes match, codes mismatch,
    /// or repeat the code on the glasses' private speaker.
    func pair(
        _ device: DiscoveredGlasses,
        ownerDecision: @escaping @Sendable (PairingConfirmationPrompt) async
            -> PairingOwnerDecision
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

/// Runs the protocol v2 handshake over an established GATT link and
/// returns the paired device identifier (glasses identity fingerprint
/// hex) only after mutual signed-ephemeral auth and sealed
/// session_ready. Implementations must enforce owner confirmation on
/// first pairing (ownerDecision), fingerprint match, challenge expiry,
/// and abort-on-mismatch; a bonded BLE link alone never reports
/// "paired", and no capture/media/speech may flow before this
/// returns. The established session stays owned by the authenticator
/// (seal/open) until `invalidateSession`.
public protocol GlassesSessionAuthenticating: Sendable {
    func runHandshake(
        link: any GlassesLink,
        isFirstPairing: Bool,
        ownerDecision: @escaping @Sendable (PairingConfirmationPrompt) async
            -> PairingOwnerDecision
    ) async throws -> String
    /// Synchronously abort any pending handshake and close/discard
    /// the established session keys. Called on every disconnect path;
    /// must be safe to call from any queue and must not block on I/O.
    func invalidateSession()
    /// Forget pairing: invalidate the session and delete the stored
    /// peer identity and local identity seed. Irreversible without
    /// re-pairing (the glasses must forget their side too).
    func forgetPairing() async throws
}
