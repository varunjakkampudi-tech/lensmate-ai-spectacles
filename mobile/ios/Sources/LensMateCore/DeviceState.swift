import Foundation

/// Glasses link state machine. Pure value type: every transition is a
/// function, illegal events are no-ops, and disconnect always ends capture
/// and the private-audio route. Mirrors the PWA device model so behaviour
/// cannot drift between prototype and native app.
public enum LinkState: String, Sendable, Equatable {
    case unpaired, pairing, paired, disconnected, error
}

public enum CaptureState: String, Sendable, Equatable {
    case idle, listening, capturingPhoto, recordingVideo, recordingAudio, processing, playingAnswer, error
}

public struct DeviceState: Sendable, Equatable {
    public var link: LinkState = .unpaired
    public var deviceID: String?
    public var batteryPercent: Int?
    /// Physical mute switch state as reported by the glasses. The switch
    /// cuts microphone power in hardware; this flag only mirrors it.
    public var microphoneMuted: Bool = false
    public var captureState: CaptureState = .idle
    public var privateAudioConnected: Bool = false
    public var lastError: String = ""

    public init() {}

    public var isPaired: Bool { link == .paired }

    /// Why an ask must be refused right now, or nil when it may proceed.
    /// Mute is checked before capture: a muted question never reaches the camera.
    public var askBlockReason: String? {
        switch link {
        case .unpaired: return "Glasses are not paired. Pair first."
        case .pairing: return "Pairing is still in progress."
        case .disconnected: return "Glasses are disconnected. Reconnect first."
        case .error: return "Glasses link is in an error state. Forget and pair again."
        case .paired:
            return microphoneMuted ? "Microphone is muted. Question refused before capture." : nil
        }
    }
}

public enum DeviceEvent: Sendable, Equatable {
    case startPairing
    case pairSuccess(deviceID: String, batteryPercent: Int?)
    case pairFailure(message: String)
    case pairCancel
    case disconnect(message: String = "")
    case reconnect
    case forget
    case setMuted(Bool)
    case setPrivateAudio(Bool)
    case setCaptureState(CaptureState)
    case error(message: String)
    case reset
}

public func deviceTransition(_ device: DeviceState, _ event: DeviceEvent) -> DeviceState {
    var next = device
    switch event {
    case .startPairing:
        guard device.link == .unpaired || device.link == .error else { return device }
        next.link = .pairing
        next.lastError = ""
    case .pairSuccess(let deviceID, let battery):
        guard device.link == .pairing else { return device }
        next.link = .paired
        next.deviceID = deviceID
        next.batteryPercent = battery
        next.privateAudioConnected = true
        next.captureState = .idle
        next.lastError = ""
    case .pairFailure(let message):
        guard device.link == .pairing else { return device }
        next = DeviceState()
        next.link = .error
        next.lastError = message.isEmpty ? "Pairing failed." : message
    case .pairCancel:
        guard device.link == .pairing else { return device }
        next = DeviceState()
    case .disconnect(let message):
        guard device.link == .paired else { return device }
        next.link = .disconnected
        next.privateAudioConnected = false
        next.captureState = .idle
        next.lastError = message
    case .reconnect:
        guard device.link == .disconnected else { return device }
        next.link = .paired
        next.privateAudioConnected = true
        next.captureState = .idle
        next.lastError = ""
    case .forget:
        guard device.link != .unpaired else { return device }
        next = DeviceState()
    case .setMuted(let muted):
        guard device.link == .paired else { return device }
        next.microphoneMuted = muted
        if muted && (next.captureState == .listening || next.captureState == .recordingAudio) {
            next.captureState = .idle
        }
    case .setPrivateAudio(let connected):
        guard device.link == .paired else { return device }
        next.privateAudioConnected = connected
        if !connected && next.captureState == .playingAnswer {
            next.captureState = .idle
        }
    case .setCaptureState(let state):
        guard device.link == .paired else { return device }
        next.captureState = state
    case .error(let message):
        guard device.link != .unpaired else { return device }
        next.link = .error
        next.privateAudioConnected = false
        next.captureState = .idle
        next.lastError = message
    case .reset:
        next = DeviceState()
    }
    return next
}
